import math
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sqlalchemy.orm import Session

from app.engine.rule_engine import is_persistence_artifact, is_rare_or_unexpected_location
from app.models import Artifact, ModelExecutionRecord


FEATURE_NAMES = [
    "value_length",
    "has_ip",
    "is_failed_auth",
    "is_rare_path",
    "is_persistence",
    "entity_frequency",
    "hour_of_day",
    "bytes_sent_log",
]


def _extract_feature_vector(artifact: Artifact, entity_counts: Counter) -> List[float]:
    meta = artifact.metadata_json or {}
    val_len = float(min(len(artifact.value or ""), 500))
    has_ip = 1.0 if (meta.get("source_ip") or meta.get("dst_ip") or meta.get("all_ips")) else 0.0
    is_failed = 1.0 if meta.get("outcome") == "failed" else 0.0
    is_rare = 1.0 if is_rare_or_unexpected_location(artifact) else 0.0
    is_pers = 1.0 if is_persistence_artifact(artifact) else 0.0

    key = str(meta.get("source_ip") or meta.get("dst_ip") or meta.get("domain") or artifact.normalized_value)[:120]
    freq = float(entity_counts.get(key, 1))

    hour = -1.0
    if artifact.event_time_sort is not None:
        try:
            dt = datetime.fromtimestamp(artifact.event_time_sort, tz=timezone.utc)
            hour = float(dt.hour)
        except Exception:
            hour = -1.0

    bytes_raw = meta.get("bytes_sent")
    try:
        bytes_log = math.log1p(max(0.0, float(bytes_raw))) if bytes_raw is not None else 0.0
    except (ValueError, TypeError):
        bytes_log = 0.0

    return [val_len, has_ip, is_failed, is_rare, is_pers, freq, hour, bytes_log]


def run_isolation_forest_analysis(
    db: Session,
    case_id: int,
    job_id: int | None = None,
    contamination: float = 0.15,
) -> ModelExecutionRecord | None:
    """
    Evaluate numeric artifact features with Scikit-learn IsolationForest.
    If fewer than 5 artifacts exist, clearly records a statistical z-score baseline
    instead of pretending a tiny dataset is a trained ML model.
    """
    artifacts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.id.asc()).all()
    if not artifacts:
        return None

    entity_counts: Counter = Counter()
    for art in artifacts:
        meta = art.metadata_json or {}
        key = str(meta.get("source_ip") or meta.get("dst_ip") or meta.get("domain") or art.normalized_value)[:120]
        entity_counts[key] += 1

    matrix = np.array([_extract_feature_vector(a, entity_counts) for a in artifacts], dtype=float)

    if len(artifacts) < 5:
        # Clearly labelled rule/statistical fallback when sample count is insufficient for IsolationForest
        results = []
        for idx, art in enumerate(artifacts):
            vec = matrix[idx]
            heuristic_score = float(vec[2] * 0.4 + vec[3] * 0.3 + vec[4] * 0.3)
            if heuristic_score > 0.3:
                results.append(
                    {
                        "artifact_id": art.id,
                        "artifact_code": art.artifact_code,
                        "artifact_type": art.artifact_type,
                        "value": art.value[:160],
                        "source_reference": f"{art.source_path} ({art.record_offset})",
                        "anomaly_score": round(heuristic_score, 4),
                        "decision_score": round(-heuristic_score, 4),
                        "feature_values": dict(zip(FEATURE_NAMES, [round(float(x), 3) for x in vec])),
                        "explanation": "Statistical baseline fallback (<5 artifacts): flagged due to failed auth, rare path, or persistence feature.",
                    }
                )
        rec = ModelExecutionRecord(
            case_id=case_id,
            job_id=job_id,
            model_name="Rule-Based Statistical Baseline (Insufficient Samples for IsolationForest)",
            model_version="baseline-1.0",
            input_features=FEATURE_NAMES,
            threshold=0.3,
            samples_evaluated=len(artifacts),
            anomalies_flagged=len(results),
            results_summary=results[:15],
            limitations=(
                "Fewer than 5 artifacts were available; IsolationForest requires larger event sets to form meaningful "
                "isolation trees. Used clearly labelled statistical baseline instead. Advisory only."
            ),
        )
        db.add(rec)
        db.flush()
        return rec

    model = IsolationForest(
        n_estimators=100,
        contamination=min(0.45, max(0.05, contamination)),
        random_state=42,
    )
    preds = model.fit_predict(matrix)
    # decision_function: negative values are more anomalous; invert for intuitive higher=more anomalous
    decision_scores = model.decision_function(matrix)

    anomalies: List[Dict[str, Any]] = []
    for idx, art in enumerate(artifacts):
        dec = float(decision_scores[idx])
        is_outlier = int(preds[idx]) == -1
        norm_anomaly = round(max(0.0, min(1.0, 0.5 - dec)), 4)
        if is_outlier:
            vec = matrix[idx]
            reasons = []
            if vec[2] > 0:
                reasons.append("failed authentication event")
            if vec[3] > 0:
                reasons.append("uncommon path marker")
            if vec[4] > 0:
                reasons.append("persistence indicator")
            if vec[5] >= 3:
                reasons.append(f"elevated entity frequency ({int(vec[5])})")
            if vec[7] > 8:
                reasons.append("high outbound byte volume")
            if not reasons:
                reasons.append("multivariate feature combination deviates from case baseline")

            anomalies.append(
                {
                    "artifact_id": art.id,
                    "artifact_code": art.artifact_code,
                    "artifact_type": art.artifact_type,
                    "value": art.value[:160],
                    "source_reference": f"{art.source_path} ({art.record_offset})",
                    "anomaly_score": norm_anomaly,
                    "decision_score": round(dec, 4),
                    "feature_values": dict(zip(FEATURE_NAMES, [round(float(x), 3) for x in vec])),
                    "explanation": f"IsolationForest statistical outlier ({'; '.join(reasons)}). Advisory ranking only.",
                }
            )

    anomalies.sort(key=lambda x: x["anomaly_score"], reverse=True)

    rec = ModelExecutionRecord(
        case_id=case_id,
        job_id=job_id,
        model_name="Scikit-learn IsolationForest",
        model_version=sklearn.__version__,
        input_features=FEATURE_NAMES,
        threshold=0.0,
        samples_evaluated=len(artifacts),
        anomalies_flagged=len(anomalies),
        results_summary=anomalies[:20],
        limitations=(
            "Unsupervised statistical anomaly detection identifies records that differ from the rest of the case "
            "distribution across 8 numeric features. Anomalies are NOT proof of compromise and may reflect benign "
            "administrative or rare legitimate activity. Human verification is required."
        ),
    )
    db.add(rec)
    db.flush()
    return rec
