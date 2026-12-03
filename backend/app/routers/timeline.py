from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Artifact, Evidence, Finding
from app.parsers.base import parse_timestamp_preserve_tz

router = APIRouter(prefix="/api/timeline", tags=["Timeline"])


@router.get("")
def get_timeline(
    case_id: int = Query(...),
    evidence_id: Optional[int] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    review_status: Optional[str] = Query(None),
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    q = db.query(Artifact).filter(Artifact.case_id == case_id)
    if evidence_id is not None:
        q = q.filter(Artifact.evidence_id == evidence_id)
    if category and category != "ALL":
        q = q.filter(Artifact.category == category)

    if start_time:
        _, _, s_epoch = parse_timestamp_preserve_tz(start_time)
        if s_epoch is not None:
            q = q.filter(Artifact.event_time_sort >= s_epoch)
    if end_time:
        _, _, e_epoch = parse_timestamp_preserve_tz(end_time)
        if e_epoch is not None:
            q = q.filter(Artifact.event_time_sort <= e_epoch)

    artifacts = q.order_by(Artifact.event_time_sort.asc().nullslast(), Artifact.id.asc()).all()
    evidences = {e.id: e for e in db.query(Evidence).filter(Evidence.case_id == case_id).all()}
    findings = db.query(Finding).filter(Finding.case_id == case_id).all()
    finding_map = {}
    for f in findings:
        finding_map.setdefault(f.artifact_id, []).append(f)

    events = []
    for art in artifacts:
        linked = finding_map.get(art.id, [])
        top_f = max(linked, key=lambda x: x.score) if linked else None

        if severity and severity != "ALL":
            if not top_f or top_f.severity != severity.upper():
                continue
        if review_status and review_status != "ALL":
            if not top_f or top_f.review_status != review_status:
                continue

        ev = evidences.get(art.evidence_id)
        events.append(
            {
                "artifact_id": art.id,
                "artifact_code": art.artifact_code,
                "event_time": art.event_time,
                "event_time_sort": art.event_time_sort,
                "timezone_info": art.timezone_info,
                "category": art.category,
                "artifact_type": art.artifact_type,
                "evidence_id": art.evidence_id,
                "evidence_code": ev.evidence_code if ev else None,
                "evidence_name": ev.filename if ev else art.source_path,
                "source_reference": f"{art.source_path} ({art.record_offset})",
                "description": art.value,
                "finding_id": top_f.id if top_f else None,
                "finding_code": top_f.finding_code if top_f else None,
                "score": top_f.score if top_f else None,
                "severity": top_f.severity if top_f else "OBSERVED",
                "review_status": top_f.review_status if top_f else "Observed Only",
            }
        )

    return {
        "case_id": case_id,
        "total": len(events),
        "events": events,
    }
