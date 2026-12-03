from collections import Counter
from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AnalysisJob, Artifact, AuditEvent, Case, Evidence, Finding

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("")
def get_dashboard_metrics(
    case_id: Optional[int] = Query(None),
    include_demo: bool = Query(True),
    db: Session = Depends(get_db),
):
    cases_q = db.query(Case)
    ev_q = db.query(Evidence)
    art_q = db.query(Artifact)
    fnd_q = db.query(Finding)
    aud_q = db.query(AuditEvent)
    job_q = db.query(AnalysisJob)

    if not include_demo:
        cases_q = cases_q.filter(Case.is_demo.is_(False))
        ev_q = ev_q.filter(Evidence.is_demo.is_(False))
        art_q = art_q.filter(Artifact.is_demo.is_(False))
        fnd_q = fnd_q.filter(Finding.is_demo.is_(False))

    if case_id is not None:
        ev_q = ev_q.filter(Evidence.case_id == case_id)
        art_q = art_q.filter(Artifact.case_id == case_id)
        fnd_q = fnd_q.filter(Finding.case_id == case_id)
        aud_q = aud_q.filter(AuditEvent.case_id == case_id)
        job_q = job_q.filter(AnalysisJob.case_id == case_id)

    all_cases = cases_q.all()
    all_ev = ev_q.all()
    all_art = art_q.all()
    all_fnd = fnd_q.all()
    recent_audit = aud_q.order_by(AuditEvent.timestamp.desc()).limit(12).all()
    recent_jobs = job_q.order_by(AnalysisJob.created_at.desc()).limit(6).all()

    high_f = [f for f in all_fnd if f.severity == "HIGH"]
    med_f = [f for f in all_fnd if f.severity == "MEDIUM"]
    low_f = [f for f in all_fnd if f.severity == "LOW"]
    ioc_matches = sum(1 for f in all_fnd if f.ioc_id is not None)
    pending_reviews = sum(1 for f in all_fnd if f.review_status == "Needs Review")

    verified_ev = sum(1 for e in all_ev if e.integrity_status == "VERIFIED")
    mismatch_ev = sum(1 for e in all_ev if e.integrity_status != "VERIFIED")

    cat_counts = Counter(a.category for a in all_art)
    status_counts = Counter(c.status for c in all_cases)

    # Activity histogram by action type from real audit logs
    action_counts = Counter(a.action for a in aud_q.all())

    return {
        "metrics": {
            "total_investigations": len(all_cases),
            "active_investigations": sum(1 for c in all_cases if c.status == "Active"),
            "total_evidence_sources": len(all_ev),
            "total_extracted_artifacts": len(all_art),
            "total_findings": len(all_fnd),
            "high_priority_findings": len(high_f),
            "medium_priority_findings": len(med_f),
            "low_priority_findings": len(low_f),
            "ioc_matches": ioc_matches,
            "pending_reviews": pending_reviews,
            "verified_evidence": verified_ev,
            "integrity_mismatches": mismatch_ev,
            "has_demo_data": any(c.is_demo for c in all_cases),
        },
        "severity_distribution": [
            {"name": "HIGH (70-100)", "value": len(high_f), "color": "#EF5350"},
            {"name": "MEDIUM (40-69)", "value": len(med_f), "color": "#F5B942"},
            {"name": "LOW (0-39)", "value": len(low_f), "color": "#42B883"},
        ],
        "artifact_categories": [
            {"category": k, "count": v}
            for k, v in sorted(cat_counts.items(), key=lambda x: -x[1])
        ],
        "investigation_activity": [
            {"action": k, "count": v}
            for k, v in sorted(action_counts.items(), key=lambda x: -x[1])[:8]
        ],
        "investigation_status_overview": [
            {"status": k, "count": v}
            for k, v in status_counts.items()
        ],
        "recent_investigations": [
            {
                "id": c.id,
                "case_code": c.case_code,
                "title": c.title,
                "examiner": c.examiner,
                "status": c.status,
                "is_demo": c.is_demo,
                "updated_at": c.updated_at,
            }
            for c in sorted(all_cases, key=lambda x: x.updated_at, reverse=True)[:5]
        ],
        "recent_critical_findings": [
            {
                "id": f.id,
                "finding_code": f.finding_code,
                "case_id": f.case_id,
                "title": f.title,
                "score": f.score,
                "severity": f.severity,
                "review_status": f.review_status,
                "source_reference": f.source_reference,
                "event_time": f.event_time,
                "is_demo": f.is_demo,
            }
            for f in sorted(all_fnd, key=lambda x: x.score, reverse=True)[:8]
        ],
        "recent_activity": [
            {
                "event_code": a.event_code,
                "user": a.user,
                "action": a.action,
                "case_id": a.case_id,
                "timestamp": a.timestamp,
                "details": a.details,
            }
            for a in recent_audit
        ],
        "evidence_processing_progress": [
            {
                "job_code": j.job_code,
                "case_id": j.case_id,
                "status": j.status,
                "progress_pct": j.progress_pct,
                "current_stage": j.current_stage,
                "artifacts_extracted": j.artifacts_extracted,
                "findings_generated": j.findings_generated,
            }
            for j in recent_jobs
        ],
        "latest_hash_verifications": [
            {
                "id": e.id,
                "evidence_code": e.evidence_code,
                "filename": e.filename,
                "sha256_import": e.sha256_import,
                "integrity_status": e.integrity_status,
                "verified_at": e.verified_at,
                "is_demo": e.is_demo,
            }
            for e in sorted(all_ev, key=lambda x: x.verified_at, reverse=True)[:6]
        ],
    }
