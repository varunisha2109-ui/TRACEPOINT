import os
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import Tuple

from fastapi import HTTPException

from app.config import (
    MAX_ARCHIVE_COMPRESSION_RATIO,
    MAX_ARCHIVE_FILES,
    MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    MAX_UPLOAD_BYTES,
    REJECTED_EXECUTABLE_EXTENSIONS,
    SUPPORTED_EXTENSIONS,
)


class SecurityValidationError(ValueError):
    """Raised when untrusted evidence input fails security or validation rules."""


def sanitize_filename(raw_filename: str) -> str:
    """
    Sanitize an uploaded filename to prevent path traversal, null bytes,
    and shell-unsafe characters.
    """
    if not raw_filename or "\x00" in raw_filename:
        raise SecurityValidationError("Filename is empty or contains null bytes.")

    # Reject explicit traversal patterns early
    normalized_raw = raw_filename.replace("\\", "/")
    if ".." in PurePosixPath(normalized_raw).parts:
        raise SecurityValidationError("Path traversal sequence detected in filename.")

    basename = os.path.basename(normalized_raw).strip()
    if not basename or basename in {".", ".."}:
        raise SecurityValidationError("Invalid filename after path normalization.")

    # Preserve extension while sanitizing stem
    stem, ext = os.path.splitext(basename)
    safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", stem).strip("._") or "evidence"
    safe_ext = re.sub(r"[^A-Za-z0-9.]", "", ext.lower())
    return f"{safe_stem[:120]}{safe_ext}"


def validate_file_type_and_size(filename: str, size_bytes: int, max_bytes: int = MAX_UPLOAD_BYTES) -> Tuple[str, str]:
    """
    Validate file extension against documented supported formats and enforce upload size bounds.
    Returns (sanitized_filename, extension).
    """
    safe_name = sanitize_filename(filename)
    _, ext = os.path.splitext(safe_name)
    ext = ext.lower()

    if size_bytes <= 0:
        raise SecurityValidationError("Uploaded evidence file is empty (0 bytes).")
    if size_bytes > max_bytes:
        raise SecurityValidationError(
            f"File size ({size_bytes:,} bytes) exceeds configured limit of {max_bytes:,} bytes."
        )

    if ext in REJECTED_EXECUTABLE_EXTENSIONS:
        raise SecurityValidationError(
            f"Unsupported or high-risk executable/script format '{ext}'. TRACEPOINT never executes binaries or scripts; "
            f"supported formats are: {', '.join(sorted(SUPPORTED_EXTENSIONS.keys()))}."
        )

    if ext not in SUPPORTED_EXTENSIONS:
        raise SecurityValidationError(
            f"Unsupported file format '{ext or '(none)'}'. Supported formats: {', '.join(sorted(SUPPORTED_EXTENSIONS.keys()))}."
        )

    return safe_name, ext


def ensure_within_directory(base_dir: Path, target_path: Path) -> Path:
    """Resolve target_path and guarantee it resides strictly inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise SecurityValidationError("Path traversal attempt detected outside authorized directory.") from exc
    return resolved_target


def safe_extract_zip(zip_path: Path, extract_dir: Path) -> list[Path]:
    """
    Safely extract a ZIP package while blocking zip-slip path traversal,
    symlinks, nested zip bombs, excessive file counts, and excessive uncompressed size.
    Only extracts supported inner formats; skips executables safely with record.
    """
    extract_dir.mkdir(parents=True, exist_ok=True)
    extracted_files: list[Path] = []

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_FILES:
                raise SecurityValidationError(
                    f"ZIP archive contains {len(infos)} entries, exceeding safe limit of {MAX_ARCHIVE_FILES}."
                )

            total_uncompressed = 0
            for info in infos:
                if info.is_dir():
                    continue
                # Reject symlinks (Unix mode 0o120000 in external_attr >> 16)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise SecurityValidationError(f"ZIP entry '{info.filename}' is a symbolic link, which is blocked.")

                # Check zip-slip
                member_parts = PurePosixPath(info.filename.replace("\\", "/")).parts
                if not member_parts or member_parts[0].startswith("/") or ".." in member_parts:
                    raise SecurityValidationError(f"Zip-slip traversal path blocked: '{info.filename}'.")

                total_uncompressed += info.file_size
                if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise SecurityValidationError(
                        f"ZIP uncompressed size exceeds safe limit of {MAX_ARCHIVE_UNCOMPRESSED_BYTES:,} bytes."
                    )

                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ARCHIVE_COMPRESSION_RATIO:
                    raise SecurityValidationError(
                        f"ZIP entry '{info.filename}' exceeds compression ratio safety threshold (potential zip bomb)."
                    )

                safe_member_name = sanitize_filename(os.path.basename(info.filename))
                _, ext = os.path.splitext(safe_member_name)
                if ext.lower() not in SUPPORTED_EXTENSIONS or ext.lower() == ".zip":
                    continue

                dest_path = ensure_within_directory(extract_dir, extract_dir / safe_member_name)
                with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        dst.write(chunk)
                extracted_files.append(dest_path)
    except zipfile.BadZipFile as exc:
        raise SecurityValidationError("Corrupt or invalid ZIP archive.") from exc

    return extracted_files


def http_security_error(exc: SecurityValidationError) -> HTTPException:
    msg = str(exc)
    status = 415 if "Unsupported" in msg else 400
    return HTTPException(status_code=status, detail=msg)
