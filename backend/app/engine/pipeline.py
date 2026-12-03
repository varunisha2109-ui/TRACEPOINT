import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.engine.correlation import (
    artifact_has_corroboration,
    build_corroboration_index,
    rebuild_case_relationships,
)
from app.engine.ioc_engine import match_artifact_against_iocs
from app.engine.ml_anomaly import run_isolation_forest_analysis
from app.engine.rule_engine import (
    build_frequency_counters,
    evaluate_rule_on_artifact,
    is_persistence_artifact,
    is_rare_or_unexpected_location,
)
from app.engine.scoring_engine import compute_explainable_score, get_active_scoring_weights
from app.evidence_vault import verify_evidence_integrity
from app.models import (
    AnalysisJob,
    Artifact,
    DetectionRule,
    Evidence,
    Finding,
    IocIndicator,
)
from app.parsers import parser_registry
from app.parsers.base import CorruptEvidenceError


def run_case_analysis_pipeline(
    db: Session,
    case_id: int,
    job_id: int,
    evidence_id: Optional[int] = None,
    run_ml_anomaly: bool = True,
    examiner: str = "examiner",
) -> AnalysisJob:
    """
    Execute complete forensic analysis pipeline on verified working copies:
    1. Verify SHA-256 integrity before processing.
    2. Parse working copies via modular ParserRegistry.
    3. Deduplicate and persist extracted Artifacts.
    4. Run IOC matching, deterministic rules, corroboration, and official explainable scoring.
    5. Deduplicate and persist Findings.
    6. Rebuild ArtifactRelationship graph.
    7. Optionally execute IsolationForest ML anomaly detection.
    8. Verify original vault SHA-256 post-analysis to guarantee read-only preservation.
    """
    job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
    if not job:
        raise ValueError(f"AnalysisJob {job_id} not found")

    job.status = "RUNNING"
    job.started_at = datetime.now(timezone.utc)
    job.progress_pct = 5
    job.current_stage = "Verifying evidence integrity"
    db.commit()

    record_audit_event(
        db,
        action="ANALYSIS_STARTED",
        user=examiner,
        case_id=case_id,
        evidence_id=evidence_id,
        details={"job_code": job.job_code, "run_ml_anomaly": run_ml_anomaly},
        commit=True,
    )

    try:
        query = db.query(Evidence).filter(Evidence.case_id == case_id)
        if evidence_id is not None:
            query = query.filter(Evidence.id == evidence_id)
        evidences = query.all()

        if not evidences:
            raise ValueError("No evidence items found to analyze.")

        parsers_executed_summary: List[Dict[str, str]] = []
        total_new_artifacts = 0
        total_ev = len(evidences)

        for idx, ev in enumerate(evidences):
            ev.processing_status = "ANALYZING"
            db.flush()

            vault_h, work_h, status = verify_evidence_integrity(
                ev.vault_path, ev.working_path, ev.sha256_import
            )
            ev.integrity_status = status
            ev.verified_at = datetime.now(timezone.utc)
            if status != "VERIFIED":
                ev.processing_status = "FAILED"
                ev.error_details = f"Pre-analysis integrity check failed: {status}"
                db.commit()
                raise CorruptEvidenceError(ev.error_details)

            job.progress_pct = 15 + int((idx / max(total_ev, 1)) * 35)
            job.current_stage = f"Parsing {ev.filename}"
            db.commit()

            try:
                parsed_list, executed = parser_registry.parse_file(Path(ev.working_path), ev.filename)
            except CorruptEvidenceError as exc:
                ev.processing_status = "FAILED"
                ev.error_details = str(exc)
                db.commit()
                record_audit_event(
                    db,
                    action="PARSER_FAILED",
                    user=examiner,
                    case_id=case_id,
                    evidence_id=ev.id,
                    details={"filename": ev.filename, "error": str(exc)},
                    commit=True,
                )
                raise

            parsers_executed_summary.extend(executed)
            for p_info in executed:
                record_audit_event(
                    db,
                    action="PARSER_EXECUTED",
                    user=examiner,
                    case_id=case_id,
                    evidence_id=ev.id,
                    details={"parser": p_info, "artifacts_found": len(parsed_list)},
                )

            existing_dedups = {
                a.dedup_hash
                for a in db.query(Artifact.dedup_hash).filter(Artifact.evidence_id == ev.id).all()
            }

            for pa in parsed_list:
                if pa.dedup_hash in existing_dedups:
                    continue
                existing_dedups.add(pa.dedup_hash)
                art = Artifact(
                    artifact_code=f"ART-{uuid.uuid4().hex[:8].upper()}",
                    case_id=case_id,
                    evidence_id=ev.id,
                    artifact_type=pa.artifact_type,
                    category=pa.category,
                    value=pa.value,
                    normalized_value=pa.normalized_value,
                    metadata_json=pa.metadata_json,
                    source_path=pa.source_path,
                    record_offset=pa.record_offset,
                    event_time=pa.event_time,
                    event_time_sort=pa.event_time_sort,
                    timezone_info=pa.timezone_info,
                    parser_id=pa.parser_id,
                    parser_version=pa.parser_version,
                    dedup_hash=pa.dedup_hash,
                    is_demo=ev.is_demo,
                )
                db.add(art)
                total_new_artifacts += 1

            ev.processing_status = "COMPLETED"
            ev.error_details = None
            db.flush()

        # Stage 2: IOC & Rule Detection + Explainable Scoring across case artifacts
        job.progress_pct = 60
        job.current_stage = "Running IOC detection and explainable scoring"
        db.commit()

        case_artifacts = db.query(Artifact).filter(Artifact.case_id == case_id).all()
        active_iocs = db.query(IocIndicator).filter(IocIndicator.active.is_(True)).all()
        ioc_index = {(ioc.indicator_type, ioc.normalized_value): ioc for ioc in active_iocs}
        active_rules = db.query(DetectionRule).filter(DetectionRule.active.is_(True)).all()
        weights = get_active_scoring_weights(db)

        freq_counts = build_frequency_counters(case_artifacts)
        corr_index = build_corroboration_index(case_artifacts)

        existing_finding_keys = {
            f.dedup_key
            for f in db.query(Finding.dedup_key).filter(Finding.case_id == case_id).all()
        }
        ev_map = {e.id: e for e in db.query(Evidence).filter(Evidence.case_id == case_id).all()}

        new_findings_count = 0
        for art in case_artifacts:
            ioc_hit = match_artifact_against_iocs(db, art, ioc_index=ioc_index)
            matched_rules: List[tuple[DetectionRule, str]] = []
            for rule in active_rules:
                hit, rule_reason = evaluate_rule_on_artifact(rule, art, freq_counts)
                if hit:
                    matched_rules.append((rule, rule_reason))

            if not ioc_hit and not matched_rules:
                continue

            # Determine which of the 5 official factors apply (each at most once per finding)
            factors: Dict[str, str] = {}
            if ioc_hit:
                factors["known_ioc_match"] = ioc_hit[1]

            pers_reason = is_persistence_artifact(art)
            if pers_reason:
                factors["persistence_related"] = pers_reason

            freq_reasons = [r_txt for r_obj, r_txt in matched_rules if (r_obj.rule_definition or {}).get("match_type") in {"failed_auth_burst", "network_burst"}]
            if freq_reasons:
                factors["unusual_frequency"] = freq_reasons[0]

            corr_reason = artifact_has_corroboration(art, corr_index)
            if corr_reason:
                factors["corroborating_evidence"] = corr_reason

            rare_reason = is_rare_or_unexpected_location(art)
            if rare_reason:
                factors["rare_location"] = rare_reason

            # Ensure at least one descriptive explanation if triggered solely by a custom keyword rule
            score_info = compute_explainable_score(factors, weights)
            primary_rule = matched_rules[0][0] if matched_rules else None

            dedup_seed = f"{case_id}|{art.id}|{primary_rule.rule_code if primary_rule else 'IOC'}|{ioc_hit[0].ioc_code if ioc_hit else ''}"
            dedup_key = hashlib.sha256(dedup_seed.encode("utf-8")).hexdigest()[:48]
            if dedup_key in existing_finding_keys:
                continue
            existing_finding_keys.add(dedup_key)

            ev_obj = ev_map.get(art.evidence_id)
            src_ref = f"{art.source_path} ({art.record_offset})"

            if ioc_hit and primary_rule:
                title = f"{primary_rule.name} + IOC Match ({ioc_hit[0].value})"
            elif ioc_hit:
                title = f"Known IOC Match: {ioc_hit[0].indicator_type.upper()} {ioc_hit[0].value}"
            else:
                title = f"{primary_rule.name}: {art.value[:80]}"

            desc_parts = [r_txt for _, r_txt in matched_rules]
            if ioc_hit:
                desc_parts.append(ioc_hit[1])
            description = " | ".join(desc_parts)

            confidence = "HIGH" if (ioc_hit or len(factors) >= 2) else ("MEDIUM" if score_info["total_score"] >= 40 else "LOW")

            finding = Finding(
                finding_code=f"FND-{uuid.uuid4().hex[:8].upper()}",
                case_id=case_id,
                evidence_id=art.evidence_id,
                artifact_id=art.id,
                rule_id=primary_rule.id if primary_rule else None,
                ioc_id=ioc_hit[0].id if ioc_hit else None,
                title=title[:250],
                description=description,
                artifact_category=art.category,
                event_time=art.event_time,
                source_reference=src_ref,
                ioc_match_value=ioc_hit[0].value if ioc_hit else None,
                ioc_match_reason=ioc_hit[1] if ioc_hit else None,
                score=score_info["total_score"],
                severity=score_info["priority_band"],
                confidence=confidence,
                score_breakdown={
                    **score_info,
                    "matched_rules": [
                        {"rule_code": r.rule_code, "name": r.name, "version": r.version, "reason": txt}
                        for r, txt in matched_rules
                    ],
                },
                review_status="Needs Review",
                dedup_key=dedup_key,
                is_demo=ev_obj.is_demo if ev_obj else False,
            )
            db.add(finding)
            new_findings_count += 1

        db.flush()

        # Stage 3: Relationship graph
        job.progress_pct = 80
        job.current_stage = "Correlating evidence relationships"
        db.commit()
        rebuild_case_relationships(db, case_id)

        # Stage 4: Optional ML IsolationForest anomaly detection
        if run_ml_anomaly:
            job.progress_pct = 90
            job.current_stage = "Executing IsolationForest anomaly analysis"
            db.commit()
            run_isolation_forest_analysis(db, case_id=case_id, job_id=job.id)

        # Stage 5: Post-analysis original vault verification
        for ev in evidences:
            vault_h, _, post_status = verify_evidence_integrity(
                ev.vault_path, ev.working_path, ev.sha256_import
            )
            ev.sha256_post_analysis = vault_h
            ev.integrity_status = post_status
            ev.verified_at = datetime.now(timezone.utc)

        job.status = "COMPLETED"
        job.progress_pct = 100
        job.current_stage = "Completed"
        job.parsers_executed = parsers_executed_summary
        job.artifacts_extracted = total_new_artifacts
        job.findings_generated = new_findings_count
        job.completed_at = datetime.now(timezone.utc)
        db.commit()

        record_audit_event(
            db,
            action="ANALYSIS_COMPLETED",
            user=examiner,
            case_id=case_id,
            evidence_id=evidence_id,
            details={
                "job_code": job.job_code,
                "artifacts_extracted": total_new_artifacts,
                "findings_generated": new_findings_count,
                "parsers_executed": parsers_executed_summary,
            },
            commit=True,
        )
        return job

    except Exception as exc:
        job.status = "FAILED"
        job.error_message = str(exc)
        job.current_stage = "Failed"
        job.completed_at = datetime.now(timezone.utc)
        db.commit()
        return job
