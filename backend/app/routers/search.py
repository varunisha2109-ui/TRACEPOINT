from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Artifact, AuditEvent, Case, Evidence, ExaminerNote, Finding, IocIndicator

router = APIRouter(prefix="/api/search", tags=["Search"])


@router.get("")
def global_search(
    q: str = Query(..., min_length=1),
    case_id: Optional[int] = Query(None),
    category: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    like = f"%{q.strip()}%"
    results = []

    if not category or category in {"ALL", "cases"}:
        cq = db.query(Case).filter(
            (Case.title.ilike(like)) | (Case.case_code.ilike(like)) | (Case.description.ilike(like)) | (Case.examiner.ilike(like))
        )
        if case_id:
            cq = cq.filter(Case.id == case_id)
        for c in cq.limit(10).all():
            results.append({"entity_type": "Case", "id": c.id, "code": c.case_code, "title": c.title, "subtitle": f"Status: {c.status} | Examiner: {c.examiner}", "route": "/investigations", "case_id": c.id})

    if not category or category in {"ALL", "evidence"}:
        eq = db.query(Evidence).filter((Evidence.filename.ilike(like)) | (Evidence.evidence_code.ilike(like)) | (Evidence.sha256_import.ilike(like)) | (Evidence.source.ilike(like)))
        if case_id:
            eq = eq.filter(Evidence.case_id == case_id)
        for e in eq.limit(10).all():
            results.append({"entity_type": "Evidence", "id": e.id, "code": e.evidence_code, "title": e.filename, "subtitle": f"SHA-256: {e.sha256_import[:18]}... | {e.integrity_status}", "route": "/evidence", "case_id": e.case_id})

    if not category or category in {"ALL", "findings"}:
        fq = db.query(Finding).filter((Finding.title.ilike(like)) | (Finding.finding_code.ilike(like)) | (Finding.description.ilike(like)) | (Finding.ioc_match_value.ilike(like)))
        if case_id:
            fq = fq.filter(Finding.case_id == case_id)
        for f in fq.limit(15).all():
            results.append({"entity_type": "Finding", "id": f.id, "code": f.finding_code, "title": f.title, "subtitle": f"{f.severity} ({f.score}/100) | {f.source_reference}", "route": "/findings", "case_id": f.case_id})

    if not category or category in {"ALL", "artifacts"}:
        aq = db.query(Artifact).filter((Artifact.value.ilike(like)) | (Artifact.artifact_code.ilike(like)) | (Artifact.source_path.ilike(like)))
        if case_id:
            aq = aq.filter(Artifact.case_id == case_id)
        for a in aq.limit(15).all():
            results.append({"entity_type": "Artifact", "id": a.id, "code": a.artifact_code, "title": a.value[:100], "subtitle": f"{a.category} | {a.source_path} ({a.record_offset})", "route": "/artifacts", "case_id": a.case_id})

    if not category or category in {"ALL", "iocs"}:
        iq = db.query(IocIndicator).filter((IocIndicator.value.ilike(like)) | (IocIndicator.ioc_code.ilike(like)) | (IocIndicator.description.ilike(like)))
        for i in iq.limit(10).all():
            results.append({"entity_type": "IOC", "id": i.id, "code": i.ioc_code, "title": i.value, "subtitle": f"{i.indicator_type} | {i.source}", "route": "/ioc", "case_id": case_id})

    if not category or category in {"ALL", "notes"}:
        nq = db.query(ExaminerNote).filter(ExaminerNote.content.ilike(like))
        if case_id:
            nq = nq.filter(ExaminerNote.case_id == case_id)
        for n in nq.limit(10).all():
            results.append({"entity_type": "Note", "id": n.id, "code": f"NOTE-{n.id}", "title": n.content[:100], "subtitle": f"Author: {n.author} ({n.note_type})", "route": "/investigations", "case_id": n.case_id})

    if not category or category in {"ALL", "audit"}:
        auq = db.query(AuditEvent).filter((AuditEvent.action.ilike(like)) | (AuditEvent.event_code.ilike(like)))
        if case_id:
            auq = auq.filter(AuditEvent.case_id == case_id)
        for au in auq.limit(10).all():
            results.append({"entity_type": "Audit", "id": au.id, "code": au.event_code, "title": au.action, "subtitle": f"User: {au.user} | {au.timestamp.isoformat()}", "route": "/custody", "case_id": au.case_id})

    return {"query": q, "total": len(results), "results": results}
