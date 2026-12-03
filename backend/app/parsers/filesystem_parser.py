import csv
import json
from pathlib import Path
from typing import Any, Dict, List

from app.parsers.base import (
    BaseParser,
    CorruptEvidenceError,
    ParsedArtifact,
    parse_timestamp_preserve_tz,
)


class FilesystemMetadataParser(BaseParser):
    parser_id = "PARSER-FS-01"
    name = "Filesystem & File Metadata Parser"
    version = "1.0.0"
    supported_extensions = [".csv", ".json"]
    description = "Extracts file names, paths, extensions, sizes, timestamps, and cryptographic hashes from CSV/JSON filesystem exports."

    FILE_KEYS = {"filename", "file_name", "name", "path", "file_path", "filepath", "full_path"}

    def can_parse(self, file_path: Path, extension: str) -> bool:
        ext = extension.lower()
        if ext == ".csv":
            try:
                with open(file_path, "r", encoding="utf-8", errors="strict") as f:
                    header = f.readline().lower()
                return any(k in header for k in ("file_path", "filepath", "filename", "file_name", "sha256", "size"))
            except Exception:
                return False
        if ext == ".json":
            try:
                with open(file_path, "r", encoding="utf-8", errors="strict") as f:
                    raw = f.read(8192).lower()
                return '"file_path"' in raw or '"filepath"' in raw or '"files"' in raw
            except Exception:
                return False
        return False

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        ext = working_path.suffix.lower()
        records: List[tuple[str, Dict[str, Any]]] = []

        try:
            text = working_path.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CorruptEvidenceError(f"Malformed UTF-8 encoding in filesystem export: {exc}") from exc

        if not text.strip():
            raise CorruptEvidenceError("Filesystem export file is empty.")

        if ext == ".csv":
            try:
                reader = csv.DictReader(text.splitlines())
                if not reader.fieldnames:
                    raise CorruptEvidenceError("CSV file has no header row.")
                for idx, row in enumerate(reader, start=2):
                    if not any(v and str(v).strip() for v in row.values()):
                        continue
                    records.append((f"row:{idx}", {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}))
            except csv.Error as exc:
                raise CorruptEvidenceError(f"Malformed CSV structure: {exc}") from exc
        elif ext == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise CorruptEvidenceError(f"Malformed JSON in filesystem export: {exc}") from exc
            items = data.get("files", data) if isinstance(data, dict) else data
            if not isinstance(items, list):
                raise CorruptEvidenceError("Filesystem JSON must be a list of file records or an object containing 'files'.")
            for idx, item in enumerate(items):
                if isinstance(item, dict):
                    records.append((f"record:{idx}", item))

        artifacts: List[ParsedArtifact] = []
        for offset, rec in records:
            lowered = {str(k).lower(): v for k, v in rec.items()}
            file_path_val = str(
                lowered.get("file_path")
                or lowered.get("filepath")
                or lowered.get("full_path")
                or lowered.get("path")
                or lowered.get("filename")
                or lowered.get("file_name")
                or lowered.get("name")
                or ""
            ).strip()
            if not file_path_val:
                continue

            ts_raw = (
                lowered.get("modified_time")
                or lowered.get("mtime")
                or lowered.get("created_time")
                or lowered.get("timestamp")
                or lowered.get("event_time")
            )
            ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(ts_raw)
            sha256_val = str(lowered.get("sha256") or lowered.get("hash") or "").strip().lower()
            size_val = lowered.get("size") or lowered.get("file_size") or lowered.get("bytes")
            ext_val = lowered.get("extension") or (Path(file_path_val).suffix.lower() if "." in file_path_val else "")

            meta = {
                "file_path": file_path_val,
                "file_name": Path(file_path_val.replace("\\", "/")).name,
                "extension": ext_val,
                "file_size": size_val,
                "sha256": sha256_val or None,
                "owner": lowered.get("owner") or lowered.get("user"),
                "permissions": lowered.get("permissions") or lowered.get("mode"),
                "raw_record": rec,
            }

            artifacts.append(
                ParsedArtifact(
                    artifact_type="file_metadata",
                    category="Filesystem",
                    value=file_path_val,
                    normalized_value=file_path_val.lower(),
                    metadata_json=meta,
                    source_path=source_label,
                    record_offset=offset,
                    event_time=ev_time,
                    timezone_info=tz_info,
                    event_time_sort=sort_key,
                    parser_id=self.parser_id,
                    parser_version=self.version,
                )
            )

        if not artifacts:
            raise CorruptEvidenceError("No valid filesystem metadata records found in input file.")
        return artifacts
