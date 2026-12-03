import hashlib
import mimetypes
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

from app.config import APP_NAME, APP_VERSION, VAULT_DIR, WORKING_DIR
from app.security import ensure_within_directory


def calculate_sha256(file_path: Path) -> str:
    """Stream-calculate SHA-256 hash without loading entire evidence file into RAM."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def calculate_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def preserve_evidence_in_vault(
    case_code: str,
    evidence_code: str,
    sanitized_filename: str,
    raw_bytes: bytes,
    source: str,
    examiner: str,
    file_type: str,
    parser_compatibility: list[str],
) -> Dict[str, Any]:
    """
    8-step forensic acquisition:
    1. Save original bytes to read-only vault path.
    2. Compute SHA-256 on original.
    3. Mark vault file strictly read-only (0o444).
    4. Copy to working directory for safe parsing.
    5. Verify working copy SHA-256 matches original SHA-256.
    6. Generate derived Evidence DNA metadata (explicitly non-authoritative).
    """
    case_vault_dir = ensure_within_directory(VAULT_DIR, VAULT_DIR / case_code)
    case_work_dir = ensure_within_directory(WORKING_DIR, WORKING_DIR / case_code)
    case_vault_dir.mkdir(parents=True, exist_ok=True)
    case_work_dir.mkdir(parents=True, exist_ok=True)

    vault_filename = f"{evidence_code}_ORIG_{sanitized_filename}"
    work_filename = f"{evidence_code}_WORK_{sanitized_filename}"

    vault_path = ensure_within_directory(case_vault_dir, case_vault_dir / vault_filename)
    work_path = ensure_within_directory(case_work_dir, case_work_dir / work_filename)

    # If file somehow exists with 0o444, we never overwrite originals
    if vault_path.exists():
        raise FileExistsError(f"Vault file already exists and cannot be overwritten: {vault_path.name}")

    with open(vault_path, "wb") as f:
        f.write(raw_bytes)

    sha256_import = calculate_sha256(vault_path)

    # Enforce read-only permissions on original evidence file
    os.chmod(vault_path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)  # 0o444

    # Create verified working copy
    shutil.copyfile(vault_path, work_path)
    sha256_working = calculate_sha256(work_path)

    integrity_status = "VERIFIED" if sha256_import == sha256_working else "MISMATCH"
    acquired_at = datetime.now(timezone.utc).isoformat()
    mime_type, _ = mimetypes.guess_type(sanitized_filename)

    dna_seed = f"{evidence_code}|{sha256_import}|{len(raw_bytes)}|{source}|{acquired_at}".encode("utf-8")
    dna_fingerprint = hashlib.sha256(dna_seed).hexdigest()[:24].upper()

    evidence_dna = {
        "dna_id": f"DNA-{dna_fingerprint}",
        "evidence_id": evidence_code,
        "sha256": sha256_import,
        "file_size_bytes": len(raw_bytes),
        "file_type": file_type,
        "mime_type": mime_type or "application/octet-stream",
        "source": source,
        "examiner": examiner,
        "acquired_at": acquired_at,
        "acquisition_tool": f"{APP_NAME} v{APP_VERSION}",
        "read_only_enforced": True,
        "parser_compatibility": parser_compatibility,
        "provenance_note": (
            "Evidence DNA is a derived provenance summary linking SHA-256, metadata, and acquisition context. "
            "A SHA-256 hash proves byte-level identity at time measured; it does not prove external authenticity "
            "or maliciousness."
        ),
    }

    return {
        "vault_path": str(vault_path),
        "working_path": str(work_path),
        "sha256_import": sha256_import,
        "sha256_working": sha256_working,
        "integrity_status": integrity_status,
        "mime_type": mime_type or "application/octet-stream",
        "evidence_dna": evidence_dna,
    }


def verify_evidence_integrity(vault_path_str: str, working_path_str: str, expected_sha256: str) -> Tuple[str, str, str]:
    """
    Re-compute SHA-256 on both the original read-only vault file and the working copy.
    Returns (vault_sha256, working_sha256, status).
    """
    vault_path = Path(vault_path_str)
    working_path = Path(working_path_str)

    if not vault_path.exists():
        return "", "", "MISSING_ORIGINAL"

    vault_hash = calculate_sha256(vault_path)
    working_hash = calculate_sha256(working_path) if working_path.exists() else ""

    if vault_hash != expected_sha256:
        return vault_hash, working_hash, "MISMATCH"
    if working_hash and working_hash != expected_sha256:
        return vault_hash, working_hash, "WORKING_COPY_MISMATCH"
    return vault_hash, working_hash, "VERIFIED"
