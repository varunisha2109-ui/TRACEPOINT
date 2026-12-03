import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.config import REPORTS_DIR
from app.database import get_db
from app.evidence_vault import calculate_sha256
from app.models import Case, ExaminerNote, Finding, Report
from app.reporting.exporters import (
    assemble_case_report_payload,
    write_csv_report,
    write_json_report,
)
from app.reporting.pdf_report import generate_forensic_pdf
from app.reporting.privacy_shield import detect_sensitive_fields
from app.schemas import ReportGenerateRequest
from app.security import ensure_within_directory

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("")
def list_reports(case_id: Optional[int] = Query(None), db: Session = Depends(get_db)):
    q = db.query(Report)
    if case_id is not None:
        q = q.filter(Report.case_id == case_id)
    reports = q.order_by(Report.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "report_code": r.report_code,
            "case_id": r.case_id,
            "title": r.title,
            "format": r.format,
            "examiner": r.examiner,
            "redacted": r.redacted,
            "redaction_rules": r.redaction_rules,
            "file_size": r.file_size,
            "sha256": r.sha256,
            "created_at": r.created_at,
        }
        for r in reports
    ]


@router.get("/cases/{case_id}/privacy-scan")
def scan_case_privacy(case_id: int, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    findings = db.query(Finding).filter(Finding.case_id == case_id).all()
    notes = db.query(ExaminerNote).filter(ExaminerNote.case_id == case_id).all()
    blocks = [case.description, case.notes] + [f.description for f in findings] + [n.content for n in notes]
    detected = detect_sensitive_fields(blocks)
    return {
        "case_id": case_id,
        "detected_sensitive_fields": detected,
        "available_redaction_keys": ["email", "ipv4", "username_field", "token_secret"],
        "note": "Privacy Shield redacts exported report copies only; original evidence and stored database records remain untouched.",
    }


@router.post("/generate", status_code=201)
def generate_report(payload: ReportGenerateRequest, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == payload.case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    report_code = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    ext = payload.format.lower()
    filename = f"{case.case_code}_{report_code}{'_REDACTED' if payload.redact_sensitive else ''}.{ext}"
    output_path = ensure_within_directory(REPORTS_DIR, REPORTS_DIR / filename)

    report_payload = assemble_case_report_payload(
        db=db,
        case_id=case.id,
        report_code=report_code,
        examiner=payload.examiner,
        redact_sensitive=payload.redact_sensitive,
        redaction_fields=payload.redaction_fields,
        finding_ids=payload.finding_ids,
    )

    if payload.format == "PDF":
        generate_forensic_pdf(output_path, report_payload)
    elif payload.format == "JSON":
        write_json_report(output_path, report_payload)
    elif payload.format == "CSV":
        write_csv_report(output_path, report_payload)

    file_size = output_path.stat().st_size
    sha256 = calculate_sha256(output_path)

    rpt = Report(
        report_code=report_code,
        case_id=case.id,
        title=payload.title or f"{case.case_code} Forensic Triage Report ({payload.format})",
        format=payload.format,
        examiner=payload.examiner,
        redacted=payload.redact_sensitive,
        redaction_rules=payload.redaction_fields if payload.redact_sensitive else [],
        file_path=str(output_path),
        file_size=file_size,
        sha256=sha256,
        metadata_json={"summary": report_payload["summary"]},
    )
    db.add(rpt)
    db.flush()

    record_audit_event(
        db,
        action="REPORT_GENERATED",
        user=payload.examiner,
        case_id=case.id,
        details={
            "report_code": report_code,
            "format": payload.format,
            "redacted": payload.redact_sensitive,
            "redaction_fields": payload.redaction_fields,
            "sha256": sha256,
        },
        commit=True,
    )
    db.refresh(rpt)

    return {
        "id": rpt.id,
        "report_code": rpt.report_code,
        "case_id": rpt.case_id,
        "title": rpt.title,
        "format": rpt.format,
        "examiner": rpt.examiner,
        "redacted": rpt.redacted,
        "redaction_rules": rpt.redaction_rules,
        "file_size": rpt.file_size,
        "sha256": rpt.sha256,
        "created_at": rpt.created_at,
        "download_url": f"/api/reports/{rpt.id}/download",
    }


@router.get("/{report_id}/download")
def download_report(report_id: int, db: Session = Depends(get_db)):
    rpt = db.query(Report).filter(Report.id == report_id).first()
    if not rpt:
        raise HTTPException(status_code=404, detail="Report not found")
    path = ensure_within_directory(REPORTS_DIR, REPORTS_DIR / Path_name(rpt.file_path))
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing on disk")
    media = {
        "PDF": "application/pdf",
        "JSON": "application/json",
        "CSV": "text/csv",
    }.get(rpt.format, "application/octet-stream")
    return FileResponse(path=str(path), media_type=media, filename=path.name)


def Path_name(p: str) -> str:
    from pathlib import Path
    return Path(p).name
