import json
import re
from pathlib import Path
from typing import Any, Dict, List

from app.parsers.base import (
    BaseParser,
    CorruptEvidenceError,
    ParsedArtifact,
    parse_timestamp_preserve_tz,
)


class RegistryExportParser(BaseParser):
    parser_id = "PARSER-REG-01"
    name = "Windows Registry Persistence & Export Parser"
    version = "1.0.0"
    supported_extensions = [".reg", ".json"]
    description = "Parses Windows .reg exports and JSON registry dumps, highlighting persistence keys (Run, RunOnce, Services, Winlogon)."

    KEY_RE = re.compile(r"^\[(?P<key>HKEY_[^\]]+)\]$", re.I)
    VAL_RE = re.compile(r'^"(?P<name>[^"]+)"=(?P<val>.+)$')

    PERSISTENCE_MARKERS = (
        "\\currentversion\\run",
        "\\currentversion\\runonce",
        "\\currentcontrolset\\services",
        "\\winlogon",
        "\\currentversion\\policies\\explorer\\run",
        "\\scheduledtasks",
    )

    def can_parse(self, file_path: Path, extension: str) -> bool:
        ext = extension.lower()
        if ext == ".reg":
            return True
        if ext == ".json":
            try:
                raw = file_path.read_text(encoding="utf-8", errors="ignore")[:8192].lower()
                return '"registry_key"' in raw or '"hkey_' in raw or '"hive"' in raw
            except Exception:
                return False
        return False

    def _is_persistence_key(self, key_path: str) -> bool:
        low = key_path.lower().replace("/", "\\")
        return any(m in low for m in self.PERSISTENCE_MARKERS)

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        ext = working_path.suffix.lower()
        # Handle UTF-16LE .reg exports as well as UTF-8
        raw_bytes = working_path.read_bytes()
        if not raw_bytes.strip():
            raise CorruptEvidenceError("Registry export file is empty.")

        text = None
        for enc in ("utf-8-sig", "utf-16", "utf-8"):
            try:
                text = raw_bytes.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            raise CorruptEvidenceError("Registry file could not be decoded as UTF-8 or UTF-16.")

        artifacts: List[ParsedArtifact] = []

        if ext == ".reg":
            lines = text.splitlines()
            current_key = ""
            has_reg_header = any("windows registry editor" in ln.lower() or ln.strip().startswith("[HKEY_") for ln in lines[:15])
            if not has_reg_header:
                raise CorruptEvidenceError("Invalid .reg file: missing Windows Registry Editor header or HKEY section.")

            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(";"):
                    continue
                km = self.KEY_RE.match(stripped)
                if km:
                    current_key = km.group("key")
                    continue
                vm = self.VAL_RE.match(stripped)
                if vm and current_key:
                    val_name = vm.group("name")
                    val_data = vm.group("val").strip().strip('"').replace("\\\\", "\\")
                    is_persist = self._is_persistence_key(current_key)
                    art_type = "persistence" if is_persist else "registry_entry"
                    cat = "Persistence" if is_persist else "Registry"
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type=art_type,
                            category=cat,
                            value=f"{current_key}\\{val_name} -> {val_data}"[:300],
                            normalized_value=val_data.lower()[:300],
                            metadata_json={
                                "registry_key": current_key,
                                "value_name": val_name,
                                "value_data": val_data,
                                "is_persistence": is_persist,
                                "file_path": val_data,
                            },
                            source_path=source_label,
                            record_offset=f"line:{idx}",
                            event_time=None,
                            timezone_info="UNSPECIFIED",
                            event_time_sort=None,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )

        elif ext == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise CorruptEvidenceError(f"Malformed registry JSON export: {exc}") from exc
            entries = data.get("entries", data) if isinstance(data, dict) else data
            if not isinstance(entries, list):
                raise CorruptEvidenceError("Registry JSON must be a list of registry entry objects.")
            for idx, item in enumerate(entries):
                if not isinstance(item, dict):
                    continue
                low = {str(k).lower(): v for k, v in item.items()}
                key_path = str(low.get("registry_key") or low.get("key") or "")
                val_name = str(low.get("value_name") or low.get("name") or "")
                val_data = str(low.get("value_data") or low.get("data") or low.get("value") or "")
                if not key_path:
                    continue
                ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(low.get("last_write_time") or low.get("timestamp"))
                is_persist = self._is_persistence_key(key_path)
                artifacts.append(
                    ParsedArtifact(
                        artifact_type="persistence" if is_persist else "registry_entry",
                        category="Persistence" if is_persist else "Registry",
                        value=f"{key_path}\\{val_name} -> {val_data}"[:300],
                        normalized_value=val_data.lower()[:300],
                        metadata_json={
                            "registry_key": key_path,
                            "value_name": val_name,
                            "value_data": val_data,
                            "is_persistence": is_persist,
                            "file_path": val_data,
                        },
                        source_path=source_label,
                        record_offset=f"record:{idx}",
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

        if not artifacts:
            raise CorruptEvidenceError("No registry values extracted from export.")
        return artifacts
