import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.database import get_db
from app.engine.ioc_engine import normalize_ioc_value
from app.models import Finding, IocIndicator
from app.schemas import IocCreate, IocOut

router = APIRouter(prefix="/api/iocs", tags=["IOC Intelligence"])


@router.get("", response_model=List[IocOut])
def list_iocs(
    indicator_type: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    query = db.query(IocIndicator)
    if indicator_type and indicator_type != "ALL":
        query = query.filter(IocIndicator.indicator_type == indicator_type)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (IocIndicator.value.ilike(like))
            | (IocIndicator.description.ilike(like))
            | (IocIndicator.source.ilike(like))
        )
    return query.order_by(IocIndicator.id.desc()).all()


@router.post("", response_model=IocOut, status_code=201)
def create_ioc(payload: IocCreate, db: Session = Depends(get_db)):
    norm = normalize_ioc_value(payload.indicator_type, payload.value)
    existing = (
        db.query(IocIndicator)
        .filter(IocIndicator.indicator_type == payload.indicator_type, IocIndicator.normalized_value == norm)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail=f"IOC indicator already exists as {existing.ioc_code}.")

    ioc = IocIndicator(
        ioc_code=f"IOC-{uuid.uuid4().hex[:6].upper()}",
        indicator_type=payload.indicator_type,
        value=payload.value.strip(),
        normalized_value=norm,
        source=payload.source.strip(),
        confidence=payload.confidence,
        description=payload.description.strip(),
        tags=payload.tags,
        is_synthetic=payload.is_synthetic,
        active=True,
    )
    db.add(ioc)
    db.flush()
    record_audit_event(
        db,
        action="IOC_ADDED",
        user="examiner",
        details={"ioc_code": ioc.ioc_code, "type": ioc.indicator_type, "value": ioc.value},
        commit=True,
    )
    db.refresh(ioc)
    return ioc


@router.get("/matches")
def list_ioc_matches(case_id: Optional[int] = Query(None), db: Session = Depends(get_db)):
    q = db.query(Finding).filter(Finding.ioc_id.isnot(None))
    if case_id is not None:
        q = q.filter(Finding.case_id == case_id)
    findings = q.order_by(Finding.score.desc()).all()
    return [
        {
            "finding_id": f.id,
            "finding_code": f.finding_code,
            "case_id": f.case_id,
            "evidence_id": f.evidence_id,
            "artifact_id": f.artifact_id,
            "ioc_id": f.ioc_id,
            "ioc_value": f.ioc_match_value,
            "reason": f.ioc_match_reason,
            "source_reference": f.source_reference,
            "score": f.score,
            "severity": f.severity,
            "confidence": f.confidence,
            "review_status": f.review_status,
        }
        for f in findings
    ]
