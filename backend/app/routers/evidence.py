import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.config import MAX_UPLOAD_BYTES, MAX_UPLOAD_MB, SUPPORTED_EXTENSIONS
from app.database import get_db
from app.evidence_vault import calculate_sha256_bytes, preserve_evidence_in_vault, verify_evidence_integrity
from app.models import Artifact, Case, Evidence
from app.parsers import parser_registry
from app.schemas import EvidenceOut, EvidenceVerifyResult
from app.security import SecurityValidationError, http_security_error, validate_file_type_and_size

router = APIRouter(prefix="/api/evidence", tags=["Evidence"])


@router.get("/supported-formats")
def get_supported_formats():
    return {
        "max_upload_mb": MAX_UPLOAD_MB,
        "formats": [{"extension": ext, "description": desc} for ext, desc in SUPPORTED_EXTENSIONS.items()],
        "read_only_policy": "Original evidence files are stored with 0o444 read-only permissions and never modified during parsing.",
    }


@router.get("", response_model=List[EvidenceOut])
def list_evidence(
    case_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
):
    q = db.query(Evidence)
    if case_id is not None:
        q = q.filter(Evidence.case_id == case_id)
    return q.order_by(Evidence.imported_at.desc()).all()


@router.get("/compare")
def compare_evidence_sources(
    evidence_a_id: int = Query(...),
    evidence_b_id: int = Query(...),
    db: Session = Depends(get_db),
):
    ea = db.query(Evidence).filter(Evidence.id == evidence_a_id).first()
    eb = db.query(Evidence).filter(Evidence.id == evidence_b_id).first()
    if not ea or not eb:
        raise HTTPException(status_code=404, detail="One or both evidence records not found.")

    arts_a = db.query(Artifact).filter(Artifact.evidence_id == ea.id).all()
    arts_b = db.query(Artifact).filter(Artifact.evidence_id == eb.id).all()
    vals_a = {a.normalized_value for a in arts_a if a.normalized_value}
    vals_b = {a.normalized_value for a in arts_b if a.normalized_value}

    return {
        "evidence_a": {"evidence_code": ea.evidence_code, "filename": ea.filename, "artifact_count": len(arts_a)},
        "evidence_b": {"evidence_code": eb.evidence_code, "filename": eb.filename, "artifact_count": len(arts_b)},
        "common_indicators": sorted(vals_a & vals_b)[:50],
        "unique_to_a": sorted(vals_a - vals_b)[:30],
        "unique_to_b": sorted(vals_b - vals_a)[:30],
    }


@router.get("/{evidence_id}", response_model=EvidenceOut)
def get_evidence(evidence_id: int, db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return ev


@router.post("/import", response_model=EvidenceOut, status_code=201)
async def import_evidence(
    case_id: int = Form(...),
    source: str = Form(...),
    examiner: str = Form("examiner"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Target investigation case not found.")

    raw_bytes = await file.read()
    try:
        safe_name, ext = validate_file_type_and_size(file.filename or "", len(raw_bytes), MAX_UPLOAD_BYTES)
    except SecurityValidationError as exc:
        record_audit_event(
            db,
            action="EVIDENCE_IMPORT_REJECTED",
            user=examiner,
            case_id=case_id,
            details={"filename": file.filename, "size": len(raw_bytes), "reason": str(exc)},
            commit=True,
        )
        raise http_security_error(exc)

    incoming_sha256 = calculate_sha256_bytes(raw_bytes)
    duplicate = (
        db.query(Evidence)
        .filter(Evidence.case_id == case.id, Evidence.sha256_import == incoming_sha256)
        .first()
    )
    if duplicate:
        record_audit_event(
            db,
            action="EVIDENCE_DUPLICATE_DETECTED",
            user=examiner,
            case_id=case.id,
            evidence_id=duplicate.id,
            details={
                "filename": safe_name,
                "existing_evidence_code": duplicate.evidence_code,
                "sha256": incoming_sha256,
            },
            commit=True,
        )
        raise HTTPException(
            status_code=409,
            detail=(
                f"Duplicate evidence detected: file with identical SHA-256 ({incoming_sha256[:16]}...) "
                f"is already preserved in this case as {duplicate.evidence_code} ({duplicate.filename})."
            ),
        )

    ev_code = f"EVD-{uuid.uuid4().hex[:8].upper()}"

    # Write temporary inspection path or inspect compatibility via extension/working copy
    vault_info = preserve_evidence_in_vault(
        case_code=case.case_code,
        evidence_code=ev_code,
        sanitized_filename=safe_name,
        raw_bytes=raw_bytes,
        source=source.strip(),
        examiner=examiner.strip(),
        file_type=ext,
        parser_compatibility=[],
    )
    compat = parser_registry.compatible_parser_ids(Path(vault_info["working_path"]), ext)
    vault_info["evidence_dna"]["parser_compatibility"] = compat

    ev = Evidence(
        evidence_code=ev_code,
        case_id=case.id,
        filename=file.filename or safe_name,
        sanitized_filename=safe_name,
        file_size=len(raw_bytes),
        file_type=ext,
        mime_type=vault_info["mime_type"],
        source=source.strip(),
        examiner=examiner.strip(),
        sha256_import=vault_info["sha256_import"],
        sha256_working=vault_info["sha256_working"],
        integrity_status=vault_info["integrity_status"],
        processing_status="IMPORTED",
        parser_compatibility=compat,
        vault_path=vault_info["vault_path"],
        working_path=vault_info["working_path"],
        evidence_dna=vault_info["evidence_dna"],
        is_demo=case.is_demo,
    )
    db.add(ev)
    db.flush()

    record_audit_event(
        db,
        action="EVIDENCE_IMPORTED",
        user=examiner,
        case_id=case.id,
        evidence_id=ev.id,
        details={
            "evidence_code": ev_code,
            "filename": safe_name,
            "file_size": len(raw_bytes),
            "sha256": vault_info["sha256_import"],
            "integrity_status": vault_info["integrity_status"],
        },
        commit=True,
    )
    db.refresh(ev)
    return ev


@router.post("/{evidence_id}/verify", response_model=EvidenceVerifyResult)
def verify_evidence(evidence_id: int, examiner: str = "examiner", db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found")

    vault_h, work_h, status = verify_evidence_integrity(ev.vault_path, ev.working_path, ev.sha256_import)
    now = datetime.now(timezone.utc)
    ev.integrity_status = status
    ev.verified_at = now
    db.flush()

    record_audit_event(
        db,
        action="INTEGRITY_VERIFIED",
        user=examiner,
        case_id=ev.case_id,
        evidence_id=ev.id,
        details={
            "evidence_code": ev.evidence_code,
            "expected_sha256": ev.sha256_import,
            "vault_sha256": vault_h,
            "working_sha256": work_h,
            "status": status,
        },
        commit=True,
    )

    msg = (
        "Original vault file and working copy match the import SHA-256 byte-for-byte."
        if status == "VERIFIED"
        else f"WARNING: Integrity verification status is {status}. Investigate immediately!"
    )
    return EvidenceVerifyResult(
        evidence_id=ev.id,
        evidence_code=ev.evidence_code,
        expected_sha256=ev.sha256_import,
        vault_sha256=vault_h,
        working_sha256=work_h,
        integrity_status=status,
        verified_at=now,
        original_unchanged=(vault_h == ev.sha256_import),
        message=msg,
    )
