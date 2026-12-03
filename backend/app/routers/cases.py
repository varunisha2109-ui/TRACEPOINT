import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.database import get_db
from app.models import Artifact, Case, Evidence, ExaminerNote, Finding
from app.schemas import CaseCreate, CaseOut, CaseUpdate, NoteCreate, NoteOut

router = APIRouter(prefix="/api/cases", tags=["Cases"])


def _enrich_case(db: Session, c: Case) -> dict:
    ev_cnt = db.query(Evidence).filter(Evidence.case_id == c.id).count()
    art_cnt = db.query(Artifact).filter(Artifact.case_id == c.id).count()
    fnd_cnt = db.query(Finding).filter(Finding.case_id == c.id).count()
    return {
        "id": c.id,
        "case_code": c.case_code,
        "title": c.title,
        "description": c.description,
        "examiner": c.examiner,
        "team": c.team or [],
        "status": c.status,
        "notes": c.notes,
        "is_demo": c.is_demo,
        "created_at": c.created_at,
        "updated_at": c.updated_at,
        "evidence_count": ev_cnt,
        "artifact_count": art_cnt,
        "finding_count": fnd_cnt,
    }


@router.get("", response_model=List[CaseOut])
def list_cases(
    status: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    include_demo: bool = Query(True),
    db: Session = Depends(get_db),
):
    query = db.query(Case)
    if not include_demo:
        query = query.filter(Case.is_demo.is_(False))
    if status and status != "ALL":
        query = query.filter(Case.status == status)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (Case.title.ilike(like)) | (Case.case_code.ilike(like)) | (Case.examiner.ilike(like))
        )
    cases = query.order_by(Case.updated_at.desc()).all()
    return [_enrich_case(db, c) for c in cases]


@router.post("", response_model=CaseOut, status_code=201)
def create_case(payload: CaseCreate, db: Session = Depends(get_db)):
    case_code = f"TP-2026-{uuid.uuid4().hex[:6].upper()}"
    c = Case(
        case_code=case_code,
        title=payload.title.strip(),
        description=payload.description.strip(),
        examiner=payload.examiner.strip(),
        team=payload.team or [payload.examiner.strip()],
        status=payload.status,
        notes=payload.notes.strip(),
        is_demo=False,
    )
    db.add(c)
    db.flush()
    record_audit_event(
        db,
        action="CASE_CREATED",
        user=payload.examiner,
        case_id=c.id,
        details={"case_code": case_code, "title": c.title},
        commit=True,
    )
    db.refresh(c)
    return _enrich_case(db, c)


@router.get("/compare")
def compare_investigations(
    case_a_id: int = Query(...),
    case_b_id: int = Query(...),
    db: Session = Depends(get_db),
):
    ca = db.query(Case).filter(Case.id == case_a_id).first()
    cb = db.query(Case).filter(Case.id == case_b_id).first()
    if not ca or not cb:
        raise HTTPException(status_code=404, detail="One or both cases not found for comparison.")

    arts_a = db.query(Artifact).filter(Artifact.case_id == ca.id).all()
    arts_b = db.query(Artifact).filter(Artifact.case_id == cb.id).all()
    fnds_a = db.query(Finding).filter(Finding.case_id == ca.id).all()
    fnds_b = db.query(Finding).filter(Finding.case_id == cb.id).all()

    def _extract_sets(arts: List[Artifact]):
        ips, domains, hashes, procs, vals = set(), set(), set(), set(), set()
        for a in arts:
            meta = a.metadata_json or {}
            if meta.get("dst_ip"):
                ips.add(str(meta["dst_ip"]).lower())
            if meta.get("source_ip"):
                ips.add(str(meta["source_ip"]).lower())
            if meta.get("domain"):
                domains.add(str(meta["domain"]).lower())
            if meta.get("sha256"):
                hashes.add(str(meta["sha256"]).lower())
            if meta.get("process_name"):
                procs.add(str(meta["process_name"]).lower())
            if a.normalized_value:
                vals.add(a.normalized_value)
        return ips, domains, hashes, procs, vals

    ips_a, dom_a, hash_a, proc_a, val_a = _extract_sets(arts_a)
    ips_b, dom_b, hash_b, proc_b, val_b = _extract_sets(arts_b)

    return {
        "case_a": _enrich_case(db, ca),
        "case_b": _enrich_case(db, cb),
        "shared_ips": sorted(ips_a & ips_b),
        "shared_domains": sorted(dom_a & dom_b),
        "matching_hashes": sorted(hash_a & hash_b),
        "shared_processes": sorted(proc_a & proc_b),
        "common_indicators": sorted((val_a & val_b))[:50],
        "unique_to_case_a_count": len(val_a - val_b),
        "unique_to_case_b_count": len(val_b - val_a),
        "findings_comparison": {
            "case_a_findings": [{"finding_code": f.finding_code, "title": f.title, "score": f.score, "severity": f.severity} for f in fnds_a],
            "case_b_findings": [{"finding_code": f.finding_code, "title": f.title, "score": f.score, "severity": f.severity} for f in fnds_b],
        },
        "timeline_range": {
            "case_a_earliest": min((a.event_time for a in arts_a if a.event_time), default=None),
            "case_a_latest": max((a.event_time for a in arts_a if a.event_time), default=None),
            "case_b_earliest": min((a.event_time for a in arts_b if a.event_time), default=None),
            "case_b_latest": max((a.event_time for a in arts_b if a.event_time), default=None),
        },
    }


@router.get("/{case_id}", response_model=CaseOut)
def get_case(case_id: int, db: Session = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    return _enrich_case(db, c)


@router.patch("/{case_id}", response_model=CaseOut)
def update_case(case_id: int, payload: CaseUpdate, db: Session = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    changes = {}
    for field in ("title", "description", "examiner", "team", "status", "notes"):
        val = getattr(payload, field)
        if val is not None:
            setattr(c, field, val)
            changes[field] = val
    db.flush()
    record_audit_event(
        db,
        action="CASE_UPDATED",
        user=c.examiner,
        case_id=c.id,
        details={"changes": changes},
        commit=True,
    )
    db.refresh(c)
    return _enrich_case(db, c)


@router.post("/{case_id}/archive", response_model=CaseOut)
def archive_case(case_id: int, examiner: str = "examiner", db: Session = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    c.status = "Archived"
    db.flush()
    record_audit_event(
        db,
        action="CASE_ARCHIVED",
        user=examiner,
        case_id=c.id,
        details={"case_code": c.case_code},
        commit=True,
    )
    db.refresh(c)
    return _enrich_case(db, c)


@router.delete("/{case_id}")
def delete_case(case_id: int, examiner: str = "examiner", db: Session = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    case_code = c.case_code
    title = c.title
    record_audit_event(
        db,
        action="CASE_DELETED",
        user=examiner,
        case_id=None,
        details={"deleted_case_id": case_id, "case_code": case_code, "title": title},
    )
    db.delete(c)
    db.commit()
    return {"status": "deleted", "case_id": case_id, "case_code": case_code}


@router.get("/{case_id}/notes", response_model=List[NoteOut])
def list_case_notes(case_id: int, db: Session = Depends(get_db)):
    return (
        db.query(ExaminerNote)
        .filter(ExaminerNote.case_id == case_id)
        .order_by(ExaminerNote.created_at.desc())
        .all()
    )


@router.post("/{case_id}/notes", response_model=NoteOut, status_code=201)
def add_case_note(case_id: int, payload: NoteCreate, db: Session = Depends(get_db)):
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    note = ExaminerNote(
        case_id=case_id,
        finding_id=payload.finding_id,
        evidence_id=payload.evidence_id,
        author=payload.author,
        note_type=payload.note_type,
        content=payload.content,
    )
    db.add(note)
    db.flush()
    record_audit_event(
        db,
        action="EXAMINER_NOTE_ADDED",
        user=payload.author,
        case_id=case_id,
        evidence_id=payload.evidence_id,
        finding_id=payload.finding_id,
        details={"note_type": payload.note_type, "preview": payload.content[:120]},
        commit=True,
    )
    db.refresh(note)
    return note
