from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.database import get_db
from app.engine.copilot import answer_copilot_question
from app.schemas import CopilotQueryRequest

router = APIRouter(prefix="/api/copilot", tags=["Copilot"])


@router.post("/query")
def query_copilot(payload: CopilotQueryRequest, db: Session = Depends(get_db)):
    result = answer_copilot_question(
        db=db,
        case_id=payload.case_id,
        question=payload.question,
        compare_evidence_a_id=payload.compare_evidence_a_id,
        compare_evidence_b_id=payload.compare_evidence_b_id,
    )
    record_audit_event(
        db,
        action="COPILOT_QUERIED",
        user="examiner",
        case_id=payload.case_id,
        details={"question": payload.question[:160], "citations_count": len(result.get("citations", []))},
        commit=True,
    )
    return result
