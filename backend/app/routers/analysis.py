import uuid
from typing import List, Optional
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import SessionLocal, get_db
from app.engine.correlation import build_attack_storyline
from app.engine.pipeline import run_case_analysis_pipeline
from app.models import AnalysisJob, Case, ModelExecutionRecord
from app.parsers import parser_registry
from app.schemas import AnalysisJobOut, AnalysisStartRequest

router = APIRouter(prefix="/api/analysis", tags=["Analysis"])


def _run_job_bg(case_id: int, job_id: int, evidence_id: Optional[int], run_ml_anomaly: bool, examiner: str):
    db = SessionLocal()
    try:
        run_case_analysis_pipeline(
            db=db,
            case_id=case_id,
            job_id=job_id,
            evidence_id=evidence_id,
            run_ml_anomaly=run_ml_anomaly,
            examiner=examiner,
        )
    finally:
        db.close()


@router.get("/parsers")
def list_parsers():
    return parser_registry.list_parsers()


@router.post("/cases/{case_id}/run", response_model=AnalysisJobOut)
def start_case_analysis(
    case_id: int,
    payload: AnalysisStartRequest,
    background_tasks: BackgroundTasks,
    sync: bool = Query(False, description="Run synchronously when true (useful for deterministic tests or quick triage)"),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    job = AnalysisJob(
        job_code=f"JOB-{uuid.uuid4().hex[:8].upper()}",
        case_id=case_id,
        evidence_id=payload.evidence_id,
        status="PENDING",
        progress_pct=0,
        current_stage="Queued",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    if sync:
        run_case_analysis_pipeline(
            db=db,
            case_id=case_id,
            job_id=job.id,
            evidence_id=payload.evidence_id,
            run_ml_anomaly=payload.run_ml_anomaly,
            examiner=payload.examiner,
        )
        db.refresh(job)
        return job

    background_tasks.add_task(
        _run_job_bg,
        case_id,
        job.id,
        payload.evidence_id,
        payload.run_ml_anomaly,
        payload.examiner,
    )
    return job


@router.get("/jobs", response_model=List[AnalysisJobOut])
def list_analysis_jobs(case_id: Optional[int] = Query(None), db: Session = Depends(get_db)):
    q = db.query(AnalysisJob)
    if case_id is not None:
        q = q.filter(AnalysisJob.case_id == case_id)
    return q.order_by(AnalysisJob.created_at.desc()).all()


@router.get("/jobs/{job_id}", response_model=AnalysisJobOut)
def get_analysis_job(job_id: int, db: Session = Depends(get_db)):
    job = db.query(AnalysisJob).filter(AnalysisJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Analysis job not found")
    return job


@router.get("/cases/{case_id}/ml")
def get_case_ml_records(case_id: int, db: Session = Depends(get_db)):
    records = (
        db.query(ModelExecutionRecord)
        .filter(ModelExecutionRecord.case_id == case_id)
        .order_by(ModelExecutionRecord.executed_at.desc())
        .all()
    )
    return [
        {
            "id": r.id,
            "case_id": r.case_id,
            "job_id": r.job_id,
            "model_name": r.model_name,
            "model_version": r.model_version,
            "input_features": r.input_features,
            "threshold": r.threshold,
            "samples_evaluated": r.samples_evaluated,
            "anomalies_flagged": r.anomalies_flagged,
            "results_summary": r.results_summary,
            "limitations": r.limitations,
            "executed_at": r.executed_at,
        }
        for r in records
    ]


@router.get("/cases/{case_id}/storyline")
def get_case_storyline(case_id: int, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return build_attack_storyline(db, case_id)
