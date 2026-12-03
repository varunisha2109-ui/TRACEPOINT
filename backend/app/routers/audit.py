from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditEvent

router = APIRouter(prefix="/api/audit", tags=["Chain of Custody & Replay"])


@router.get("")
def list_audit_events(
    case_id: Optional[int] = Query(None),
    action: Optional[str] = Query(None),
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    q = db.query(AuditEvent)
    if case_id is not None:
        q = q.filter(AuditEvent.case_id == case_id)
    if action and action != "ALL":
        q = q.filter(AuditEvent.action == action)
    items = q.order_by(AuditEvent.timestamp.desc(), AuditEvent.id.desc()).limit(limit).all()
    return {
        "integrity_disclosure": (
            "Chronological Chain of Custody log persisted in SQLite/SQLAlchemy. "
            "Events are append-only in application logic; external WORM storage or cryptographic signing "
            "is required for hardware tamper-proofing."
        ),
        "events": [
            {
                "id": a.id,
                "event_code": a.event_code,
                "case_id": a.case_id,
                "evidence_id": a.evidence_id,
                "finding_id": a.finding_id,
                "user": a.user,
                "action": a.action,
                "details": a.details,
                "timestamp": a.timestamp,
            }
            for a in items
        ],
    }


@router.get("/replay/{case_id}")
def get_investigation_replay(case_id: int, db: Session = Depends(get_db)):
    events = (
        db.query(AuditEvent)
        .filter(AuditEvent.case_id == case_id)
        .order_by(AuditEvent.timestamp.asc(), AuditEvent.id.asc())
        .all()
    )
    return {
        "case_id": case_id,
        "total_steps": len(events),
        "note": "Investigation Replay reconstructs ONLY recorded investigation audit events in chronological order.",
        "steps": [
            {
                "step_index": idx + 1,
                "event_code": e.event_code,
                "action": e.action,
                "user": e.user,
                "timestamp": e.timestamp,
                "evidence_id": e.evidence_id,
                "finding_id": e.finding_id,
                "details": e.details,
            }
            for idx, e in enumerate(events)
        ],
    }
