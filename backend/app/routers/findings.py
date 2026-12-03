from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.database import get_db
from app.models import (
    Artifact,
    Evidence,
    ExaminerNote,
    Finding,
    InvestigatorFeedback,
    ReviewHistory,
)
from app.schemas import FindingOut, FindingReviewRequest

router = APIRouter(prefix="/api/findings", tags=["Findings"])


@router.get("")
def list_findings(
    case_id: Optional[int] = Query(None),
    evidence_id: Optional[int] = Query(None),
    severity: Optional[str] = Query(None),
    review_status: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Finding)
    if case_id is not None:
        query = query.filter(Finding.case_id == case_id)
    if evidence_id is not None:
        query = query.filter(Finding.evidence_id == evidence_id)
    if severity and severity != "ALL":
        query = query.filter(Finding.severity == severity.upper())
    if review_status and review_status != "ALL":
        query = query.filter(Finding.review_status == review_status)
    if category and category != "ALL":
        query = query.filter(Finding.artifact_category == category)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (Finding.title.ilike(like))
            | (Finding.description.ilike(like))
            | (Finding.finding_code.ilike(like))
            | (Finding.source_reference.ilike(like))
            | (Finding.ioc_match_value.ilike(like))
        )

    total = query.count()
    items = query.order_by(Finding.score.desc(), Finding.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [FindingOut.from_orm(f).dict() for f in items],
    }


@router.get("/false-positive-intelligence")
def get_false_positive_intelligence(case_id: Optional[int] = Query(None), db: Session = Depends(get_db)):
    q = db.query(InvestigatorFeedback)
    if case_id is not None:
        q = q.filter(InvestigatorFeedback.case_id == case_id)
    feedbacks = q.order_by(InvestigatorFeedback.created_at.desc()).all()

    rule_counts = {}
    for fb in feedbacks:
        if fb.feedback_type in {"false_positive", "dismissal"} and fb.rule_code:
            rule_counts[fb.rule_code] = rule_counts.get(fb.rule_code, 0) + 1

    return {
        "total_feedback": len(feedbacks),
        "repeated_false_positive_rules": [
            {"rule_code": rc, "count": cnt, "note": "Requires manual rule review; official scoring & ML models are NOT silently altered."}
            for rc, cnt in sorted(rule_counts.items(), key=lambda x: -x[1])
        ],
        "records": [
            {
                "id": fb.id,
                "finding_id": fb.finding_id,
                "case_id": fb.case_id,
                "rule_code": fb.rule_code,
                "feedback_type": fb.feedback_type,
                "reason": fb.reason,
                "context": fb.context,
                "suggested_refinement": fb.suggested_refinement,
                "examiner": fb.examiner,
                "created_at": fb.created_at,
            }
            for fb in feedbacks
        ],
    }


@router.get("/{finding_id}")
def get_finding_detail(finding_id: int, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    artifact = db.query(Artifact).filter(Artifact.id == f.artifact_id).first()
    evidence = db.query(Evidence).filter(Evidence.id == f.evidence_id).first()
    history = (
        db.query(ReviewHistory)
        .filter(ReviewHistory.finding_id == f.id)
        .order_by(ReviewHistory.created_at.desc())
        .all()
    )
    notes = (
        db.query(ExaminerNote)
        .filter(ExaminerNote.finding_id == f.id)
        .order_by(ExaminerNote.created_at.desc())
        .all()
    )

    return {
        "finding": FindingOut.from_orm(f).dict(),
        "artifact": {
            "id": artifact.id,
            "artifact_code": artifact.artifact_code,
            "artifact_type": artifact.artifact_type,
            "category": artifact.category,
            "value": artifact.value,
            "source_path": artifact.source_path,
            "record_offset": artifact.record_offset,
            "event_time": artifact.event_time,
            "timezone_info": artifact.timezone_info,
            "metadata_json": artifact.metadata_json,
        } if artifact else None,
        "evidence": {
            "id": evidence.id,
            "evidence_code": evidence.evidence_code,
            "filename": evidence.filename,
            "sha256_import": evidence.sha256_import,
            "integrity_status": evidence.integrity_status,
            "source": evidence.source,
        } if evidence else None,
        "review_history": [
            {
                "id": h.id,
                "previous_status": h.previous_status,
                "new_status": h.new_status,
                "reviewer": h.reviewer,
                "reason": h.reason,
                "created_at": h.created_at,
            }
            for h in history
        ],
        "notes": [
            {
                "id": n.id,
                "author": n.author,
                "note_type": n.note_type,
                "content": n.content,
                "created_at": n.created_at,
            }
            for n in notes
        ],
    }


@router.post("/{finding_id}/review", response_model=FindingOut)
def review_finding(finding_id: int, payload: FindingReviewRequest, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")

    if payload.review_status in {"Dismissed", "False Positive"} and not payload.reason.strip():
        raise HTTPException(
            status_code=400,
            detail="A reason or examiner note is mandatory when marking a finding Dismissed or False Positive.",
        )

    prev = f.review_status
    f.review_status = payload.review_status
    f.reviewed_by = payload.reviewer
    f.reviewed_at = datetime.now(timezone.utc)

    db.add(
        ReviewHistory(
            finding_id=f.id,
            case_id=f.case_id,
            previous_status=prev,
            new_status=payload.review_status,
            reviewer=payload.reviewer,
            reason=payload.reason.strip(),
        )
    )

    if payload.reason.strip():
        db.add(
            ExaminerNote(
                case_id=f.case_id,
                finding_id=f.id,
                evidence_id=f.evidence_id,
                author=payload.reviewer,
                note_type="review",
                content=f"[{payload.review_status}] {payload.reason.strip()}",
            )
        )

    matched_rules = (f.score_breakdown or {}).get("matched_rules", [])
    rule_code = matched_rules[0]["rule_code"] if matched_rules else None

    if payload.review_status in {"Dismissed", "False Positive", "Confirmed"}:
        fb_type = (
            "false_positive"
            if payload.review_status == "False Positive"
            else ("dismissal" if payload.review_status == "Dismissed" else "confirmed")
        )
        db.add(
            InvestigatorFeedback(
                finding_id=f.id,
                case_id=f.case_id,
                rule_code=rule_code,
                feedback_type=fb_type,
                reason=payload.reason.strip() or f"Marked {payload.review_status}",
                context=payload.context.strip(),
                suggested_refinement=payload.suggested_refinement.strip(),
                examiner=payload.reviewer,
            )
        )

    db.flush()
    record_audit_event(
        db,
        action="FINDING_REVIEWED",
        user=payload.reviewer,
        case_id=f.case_id,
        evidence_id=f.evidence_id,
        finding_id=f.id,
        details={
            "finding_code": f.finding_code,
            "previous_status": prev,
            "new_status": payload.review_status,
            "reason": payload.reason.strip(),
        },
        commit=True,
    )
    db.refresh(f)
    return FindingOut.from_orm(f)
