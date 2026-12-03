import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.config import APP_NAME, APP_VERSION, SUPPORTED_EXTENSIONS
from app.models import (
    AnalysisJob,
    Artifact,
    AuditEvent,
    Case,
    DetectionRule,
    Evidence,
    ExaminerNote,
    Finding,
    ModelExecutionRecord,
)
from app.reporting.privacy_shield import apply_redactions, redact_dict


def assemble_case_report_payload(
    db: Session,
    case_id: int,
    report_code: str,
    examiner: str,
    redact_sensitive: bool = False,
    redaction_fields: Optional[List[str]] = None,
    finding_ids: Optional[List[int]] = None,
) -> Dict[str, Any]:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise ValueError(f"Case {case_id} not found")

    evidences = db.query(Evidence).filter(Evidence.case_id == case_id).order_by(Evidence.id.asc()).all()
    artifacts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.event_time_sort.asc().nullslast()).all()
    findings_q = db.query(Finding).filter(Finding.case_id == case_id)
    if finding_ids:
        findings_q = findings_q.filter(Finding.id.in_(finding_ids))
    findings = findings_q.order_by(Finding.score.desc()).all()

    notes = db.query(ExaminerNote).filter(ExaminerNote.case_id == case_id).order_by(ExaminerNote.created_at.desc()).all()
    audit_events = db.query(AuditEvent).filter(AuditEvent.case_id == case_id).order_by(AuditEvent.timestamp.desc()).all()
    ml_records = db.query(ModelExecutionRecord).filter(ModelExecutionRecord.case_id == case_id).order_by(ModelExecutionRecord.executed_at.desc()).all()
    jobs = db.query(AnalysisJob).filter(AnalysisJob.case_id == case_id).all()
    active_rules = db.query(DetectionRule).filter(DetectionRule.active.is_(True)).all()

    parser_versions = sorted(
        {
            f"{p.get('parser_id')} v{p.get('version')}"
            for j in jobs
            for p in (j.parsers_executed or [])
        }
    )
    rule_versions = [f"{r.rule_code} v{r.version}" for r in active_rules]

    payload: Dict[str, Any] = {
        "report_metadata": {
            "report_code": report_code,
            "tool": APP_NAME,
            "tool_version": APP_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "examiner": examiner,
            "redacted": redact_sensitive,
            "redaction_fields": redaction_fields or [],
            "analysis_scope": f"Supported triage formats: {', '.join(sorted(SUPPORTED_EXTENSIONS.keys()))}",
            "epistemic_separation": "Observed forensic facts, deterministic rule alerts, ML anomaly scores (advisory), and human analyst notes are explicitly separated.",
        },
        "case": {
            "id": case.id,
            "case_code": case.case_code,
            "title": case.title,
            "description": case.description,
            "examiner": case.examiner,
            "team": case.team or [],
            "status": case.status,
            "notes": case.notes,
            "is_demo": case.is_demo,
            "created_at": case.created_at.isoformat(),
            "updated_at": case.updated_at.isoformat(),
        },
        "summary": {
            "evidence_count": len(evidences),
            "artifact_count": len(artifacts),
            "finding_count": len(findings),
            "high_count": sum(1 for f in findings if f.severity == "HIGH"),
            "medium_count": sum(1 for f in findings if f.severity == "MEDIUM"),
            "low_count": sum(1 for f in findings if f.severity == "LOW"),
            "confirmed_count": sum(1 for f in findings if f.review_status == "Confirmed"),
            "needs_review_count": sum(1 for f in findings if f.review_status == "Needs Review"),
        },
        "evidences": [
            {
                "evidence_code": e.evidence_code,
                "filename": e.filename,
                "file_size": e.file_size,
                "file_type": e.file_type,
                "source": e.source,
                "examiner": e.examiner,
                "sha256_import": e.sha256_import,
                "sha256_working": e.sha256_working,
                "sha256_post_analysis": e.sha256_post_analysis,
                "integrity_status": e.integrity_status,
                "imported_at": e.imported_at.isoformat(),
                "verified_at": e.verified_at.isoformat(),
            }
            for e in evidences
        ],
        "parser_versions": parser_versions,
        "rule_versions": rule_versions,
        "artifacts": [
            {
                "artifact_code": a.artifact_code,
                "evidence_id": a.evidence_id,
                "artifact_type": a.artifact_type,
                "category": a.category,
                "value": a.value,
                "source_path": a.source_path,
                "record_offset": a.record_offset,
                "event_time": a.event_time,
                "timezone_info": a.timezone_info,
                "parser_id": a.parser_id,
                "parser_version": a.parser_version,
            }
            for a in artifacts
        ],
        "findings": [
            {
                "finding_code": f.finding_code,
                "evidence_id": f.evidence_id,
                "artifact_id": f.artifact_id,
                "title": f.title,
                "description": f.description,
                "artifact_category": f.artifact_category,
                "event_time": f.event_time,
                "source_reference": f.source_reference,
                "ioc_match_value": f.ioc_match_value,
                "ioc_match_reason": f.ioc_match_reason,
                "score": f.score,
                "severity": f.severity,
                "confidence": f.confidence,
                "score_breakdown": f.score_breakdown,
                "review_status": f.review_status,
                "reviewed_by": f.reviewed_by,
            }
            for f in findings
        ],
        "timeline_snapshot": [
            {
                "artifact_code": a.artifact_code,
                "event_time": a.event_time,
                "timezone_info": a.timezone_info,
                "category": a.category,
                "value": a.value,
                "source_reference": f"{a.source_path} ({a.record_offset})",
            }
            for a in artifacts
            if a.event_time
        ][:50],
        "ml_records": [
            {
                "model_name": m.model_name,
                "model_version": m.model_version,
                "samples_evaluated": m.samples_evaluated,
                "anomalies_flagged": m.anomalies_flagged,
                "threshold": m.threshold,
                "limitations": m.limitations,
                "executed_at": m.executed_at.isoformat(),
            }
            for m in ml_records
        ],
        "notes": [
            {
                "author": n.author,
                "note_type": n.note_type,
                "content": n.content,
                "created_at": n.created_at.isoformat(),
            }
            for n in notes
        ],
        "audit_events": [
            {
                "event_code": a.event_code,
                "user": a.user,
                "action": a.action,
                "timestamp": a.timestamp.isoformat(),
                "details": a.details,
            }
            for a in audit_events
        ],
        "limitations": [
            "A SHA-256 hash proves byte-level identity at the time measured; it does not prove external authenticity or maliciousness.",
            "Supported formats are strictly limited to documented exports (.csv, .json, .log, .txt, .reg, .xml, .raw/.dd/.img bounded triage, .zip). Unsupported binaries/executables are rejected.",
            "RAW disk/memory images undergo bounded read-only header and ASCII string triage, not full live filesystem mounting.",
            "ML anomaly scores (IsolationForest) are advisory statistical outliers and not definitive classifications.",
            "Timestamps without explicit timezone offsets are labelled UNSPECIFIED and not assumed to be UTC.",
            "Audit logs are append-only in the local database; tamper-evidence requires external WORM/signing infrastructure.",
        ],
    }

    if redact_sensitive and redaction_fields:
        # Redact descriptive text fields while preserving structural IDs and hashes
        for section in ("findings", "artifacts", "timeline_snapshot", "notes"):
            payload[section] = redact_dict(payload[section], redaction_fields)
        payload["case"]["description"] = apply_redactions(payload["case"]["description"], redaction_fields)
        payload["case"]["notes"] = apply_redactions(payload["case"]["notes"], redaction_fields)

    return payload


def write_json_report(output_path: Path, payload: Dict[str, Any]) -> Path:
    output_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return output_path


def write_csv_report(output_path: Path, payload: Dict[str, Any]) -> Path:
    meta = payload["report_metadata"]
    case = payload["case"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        # Provenance header comments
        writer.writerow([
            "report_code",
            "case_code",
            "generated_at",
            "tool_version",
            "finding_code",
            "title",
            "artifact_category",
            "event_time",
            "source_reference",
            "ioc_match",
            "score",
            "severity",
            "confidence",
            "review_status",
            "score_explanation",
            "evidence_hashes",
            "limitations_note",
        ])
        ev_hashes = "; ".join(f"{e['evidence_code']}:{e['sha256_import']}" for e in payload["evidences"])
        lim_summary = "Triage findings require human verification; hashes prove byte identity only."

        for fnd in payload["findings"]:
            factors = (fnd.get("score_breakdown") or {}).get("applied_factors", [])
            score_exp = " | ".join(f"+{af['points']} {af['label']}: {af['reason']}" for af in factors) or fnd["description"]
            writer.writerow([
                meta["report_code"],
                case["case_code"],
                meta["generated_at"],
                f"{meta['tool']} v{meta['tool_version']}",
                fnd["finding_code"],
                fnd["title"],
                fnd["artifact_category"],
                fnd.get("event_time") or "Unspecified",
                fnd["source_reference"],
                fnd.get("ioc_match_value") or "",
                fnd["score"],
                fnd["severity"],
                fnd["confidence"],
                fnd["review_status"],
                score_exp,
                ev_hashes,
                lim_summary,
            ])
    return output_path
