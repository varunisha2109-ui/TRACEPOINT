import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.models import AuditEvent


def record_audit_event(
    db: Session,
    action: str,
    user: str = "examiner",
    case_id: Optional[int] = None,
    evidence_id: Optional[int] = None,
    finding_id: Optional[int] = None,
    details: Optional[Dict[str, Any]] = None,
    commit: bool = False,
) -> AuditEvent:
    """
    Append an immutable-style timestamped Chain of Custody / Audit event.
    Note: SQLite/local audit trail is append-only in application logic;
    we explicitly note in UI/reports that it is an application audit log
    unless external cryptographic signing/WORM storage is enabled.
    """
    event_code = f"AUD-{uuid.uuid4().hex[:10].upper()}"
    event = AuditEvent(
        event_code=event_code,
        case_id=case_id,
        evidence_id=evidence_id,
        finding_id=finding_id,
        user=user or "examiner",
        action=action,
        details=details or {},
        timestamp=datetime.now(timezone.utc),
    )
    db.add(event)
    if commit:
        db.commit()
        db.refresh(event)
    else:
        db.flush()
    return event
