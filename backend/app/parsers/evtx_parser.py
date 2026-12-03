import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List

from app.parsers.base import (
    BaseParser,
    CorruptEvidenceError,
    ParsedArtifact,
    parse_timestamp_preserve_tz,
)


class EvtxExportParser(BaseParser):
    parser_id = "PARSER-EVTX-01"
    name = "Windows Event Log (EVTX JSON/XML) Parser"
    version = "1.0.0"
    supported_extensions = [".json", ".xml"]
    description = "Parses exported Windows Event Logs (EVTX converted to JSON or XML) extracting EventID, processes, logons, and service installs."

    def can_parse(self, file_path: Path, extension: str) -> bool:
        ext = extension.lower()
        if ext == ".xml":
            return True
        if ext == ".json":
            try:
                raw = file_path.read_text(encoding="utf-8", errors="ignore")[:8192].lower()
                return '"eventid"' in raw or '"event_id"' in raw or '"evtx"' in raw
            except Exception:
                return False
        return False

    def _category_for_event_id(self, event_id: str) -> tuple[str, str]:
        if event_id in {"4624", "4625", "4648", "4768", "4769"}:
            return "auth_event", "Authentication"
        if event_id in {"4688", "1"}:
            return "process", "Process"
        if event_id in {"7045", "4697"}:
            return "service", "Persistence"
        if event_id in {"4698", "4702"}:
            return "persistence", "Persistence"
        return "evtx_event", "Windows EVTX"

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        ext = working_path.suffix.lower()
        try:
            content = working_path.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CorruptEvidenceError(f"EVTX export contains invalid UTF-8 bytes: {exc}") from exc

        if not content.strip():
            raise CorruptEvidenceError("EVTX export file is empty.")

        artifacts: List[ParsedArtifact] = []

        if ext == ".json":
            try:
                data = json.loads(content)
            except json.JSONDecodeError as exc:
                raise CorruptEvidenceError(f"Malformed EVTX JSON export: {exc}") from exc
            events = data.get("events", data) if isinstance(data, dict) else data
            if not isinstance(events, list):
                raise CorruptEvidenceError("EVTX JSON must be a list of event objects.")

            for idx, ev in enumerate(events):
                if not isinstance(ev, dict):
                    continue
                low = {str(k).lower(): v for k, v in ev.items()}
                event_id = str(low.get("eventid") or low.get("event_id") or "")
                art_type, category = self._category_for_event_id(event_id)
                ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(
                    low.get("timecreated") or low.get("timestamp") or low.get("event_time")
                )
                val = str(
                    low.get("process_name")
                    or low.get("newprocessname")
                    or low.get("servicename")
                    or low.get("message")
                    or f"EventID {event_id}"
                )
                artifacts.append(
                    ParsedArtifact(
                        artifact_type=art_type,
                        category=category,
                        value=val[:250],
                        normalized_value=val[:250].lower(),
                        metadata_json={
                            "event_id": event_id,
                            "channel": low.get("channel"),
                            "computer": low.get("computer"),
                            "provider": low.get("provider"),
                            "username": low.get("targetusername") or low.get("username") or low.get("subjectusername"),
                            "source_ip": low.get("ipaddress") or low.get("source_ip"),
                            "process_name": low.get("newprocessname") or low.get("process_name"),
                            "command_line": low.get("commandline") or low.get("command_line"),
                            "service_name": low.get("servicename"),
                            "image_path": low.get("imagepath"),
                            "outcome": "failed" if event_id == "4625" else ("success" if event_id == "4624" else "observed"),
                            "raw_record": ev,
                        },
                        source_path=source_label,
                        record_offset=f"evtx_record:{low.get('eventrecordid', idx)}",
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

        elif ext == ".xml":
            try:
                root = ET.fromstring(content)
            except ET.ParseError as exc:
                raise CorruptEvidenceError(f"Malformed EVTX XML export: {exc}") from exc

            events = root.findall(".//{*}Event")
            if not events and root.tag.endswith("Event"):
                events = [root]
            for idx, ev_el in enumerate(events):
                eid_el = ev_el.find(".//{*}EventID")
                event_id = (eid_el.text or "").strip() if eid_el is not None else ""
                tc_el = ev_el.find(".//{*}TimeCreated")
                ts_raw = tc_el.attrib.get("SystemTime") if tc_el is not None else None
                ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(ts_raw)
                rec_el = ev_el.find(".//{*}EventRecordID")
                rec_id = (rec_el.text or str(idx)).strip() if rec_el is not None else str(idx)

                data_map: Dict[str, str] = {}
                for d_el in ev_el.findall(".//{*}Data"):
                    name = d_el.attrib.get("Name")
                    if name and d_el.text:
                        data_map[name] = d_el.text.strip()

                art_type, category = self._category_for_event_id(event_id)
                val = data_map.get("NewProcessName") or data_map.get("ServiceName") or data_map.get("TargetUserName") or f"EventID {event_id}"
                artifacts.append(
                    ParsedArtifact(
                        artifact_type=art_type,
                        category=category,
                        value=val[:250],
                        normalized_value=val[:250].lower(),
                        metadata_json={
                            "event_id": event_id,
                            "username": data_map.get("TargetUserName") or data_map.get("SubjectUserName"),
                            "source_ip": data_map.get("IpAddress"),
                            "process_name": data_map.get("NewProcessName"),
                            "command_line": data_map.get("CommandLine"),
                            "service_name": data_map.get("ServiceName"),
                            "image_path": data_map.get("ImagePath"),
                            "event_data": data_map,
                        },
                        source_path=source_label,
                        record_offset=f"evtx_xml_record:{rec_id}",
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

        if not artifacts:
            raise CorruptEvidenceError("No valid EVTX events found in export.")
        return artifacts
