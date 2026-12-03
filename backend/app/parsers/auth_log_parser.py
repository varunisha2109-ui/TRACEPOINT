import csv
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from app.parsers.base import (
    BaseParser,
    CorruptEvidenceError,
    IP_RE,
    ParsedArtifact,
    URL_RE,
    parse_timestamp_preserve_tz,
)


class AuthSystemLogParser(BaseParser):
    parser_id = "PARSER-AUTH-01"
    name = "Authentication, Process & System Log Parser"
    version = "1.0.0"
    supported_extensions = [".log", ".txt", ".csv", ".json"]
    description = "Parses plaintext, CSV, and JSON authentication, process, service, and system activity logs with line-level provenance."

    TS_LINE_RE = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.+)$"
    )
    SYSLOG_LINE_RE = re.compile(
        r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.+)$"
    )
    USER_RE = re.compile(r"(?:user(?:name)?=|for(?:\s+invalid\s+user)?\s+|account[=:]\s*)([A-Za-z0-9_.$-]+)", re.I)
    PROC_RE = re.compile(r"(?:process=|proc=|cmd=|exe=|image=)([^\s,;]+)", re.I)
    SVC_RE = re.compile(r"(?:service=|svc=)([A-Za-z0-9_.-]+)", re.I)

    def can_parse(self, file_path: Path, extension: str) -> bool:
        ext = extension.lower()
        if ext in {".log", ".txt"}:
            return True
        if ext == ".csv":
            try:
                header = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()[0].lower()
                return any(k in header for k in ("auth", "login", "message", "process", "event_type", "user"))
            except Exception:
                return False
        if ext == ".json":
            try:
                snippet = file_path.read_text(encoding="utf-8", errors="ignore")[:8192].lower()
                return any(k in snippet for k in ('"message"', '"auth', '"login"', '"process_name"', '"events"')) and '"eventid"' not in snippet
            except Exception:
                return False
        return False

    def _classify_line(self, text: str) -> tuple[str, str]:
        low = text.lower()
        if any(w in low for w in ("failed password", "authentication failure", "failed login", "invalid user", "logon failure", "auth_fail")):
            return "auth_event", "Authentication"
        if any(w in low for w in ("accepted password", "accepted publickey", "session opened", "login success", "logon success", "auth_success")):
            return "auth_event", "Authentication"
        if any(w in low for w in ("service installed", "systemd", "service start", "sc create", "new service", "service=")):
            return "service", "Service"
        if any(w in low for w in ("schtasks /create", "crontab", "/etc/cron", "runonce", "currentversion\\run", "persistence")):
            return "persistence", "Persistence"
        if any(w in low for w in ("process", "execve", "cmd=", "powershell", "bash -c", "proc=", "spawned")):
            return "process", "Process"
        return "system_log", "System"

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        ext = working_path.suffix.lower()
        try:
            content = working_path.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CorruptEvidenceError(f"Log file contains non-UTF-8 or binary corruption: {exc}") from exc

        if not content.strip():
            raise CorruptEvidenceError("Log evidence file is empty.")

        artifacts: List[ParsedArtifact] = []

        if ext in {".log", ".txt"}:
            lines = content.splitlines()
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                ts_raw = None
                body = stripped
                m_iso = self.TS_LINE_RE.match(stripped)
                if m_iso:
                    ts_raw = m_iso.group("ts")
                    body = m_iso.group("rest")
                else:
                    m_sys = self.SYSLOG_LINE_RE.match(stripped)
                    if m_sys:
                        ts_raw = m_sys.group("ts")
                        body = m_sys.group("rest")

                ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(ts_raw)
                art_type, category = self._classify_line(body)

                ips = IP_RE.findall(body)
                urls = URL_RE.findall(body)
                user_m = self.USER_RE.search(body)
                proc_m = self.PROC_RE.search(body)
                svc_m = self.SVC_RE.search(body)
                low = body.lower()

                outcome = "failed" if any(k in low for k in ("failed", "failure", "invalid", "denied")) else (
                    "success" if any(k in low for k in ("accepted", "success", "opened")) else "observed"
                )

                meta: Dict[str, Any] = {
                    "raw_line": stripped,
                    "outcome": outcome,
                    "source_ip": ips[0] if ips else None,
                    "all_ips": ips,
                    "urls": urls,
                    "username": user_m.group(1) if user_m else None,
                    "process_name": proc_m.group(1) if proc_m else None,
                    "service_name": svc_m.group(1) if svc_m else None,
                }

                # Create primary log/event artifact
                val = proc_m.group(1) if (art_type == "process" and proc_m) else stripped[:240]
                artifacts.append(
                    ParsedArtifact(
                        artifact_type=art_type,
                        category=category,
                        value=val,
                        normalized_value=val.lower(),
                        metadata_json=meta,
                        source_path=source_label,
                        record_offset=f"line:{idx}",
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

        elif ext == ".csv":
            try:
                reader = csv.DictReader(content.splitlines())
                if not reader.fieldnames:
                    raise CorruptEvidenceError("CSV log has no header.")
                for idx, row in enumerate(reader, start=2):
                    lowered = {str(k).lower(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
                    msg = str(lowered.get("message") or lowered.get("event") or lowered.get("process_name") or lowered.get("command") or "")
                    if not msg:
                        msg = json.dumps(lowered)
                    ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(lowered.get("timestamp") or lowered.get("time"))
                    art_type, category = self._classify_line(msg)
                    artifacts.append(
                        ParsedArtifact(
                            artifact_type=art_type,
                            category=category,
                            value=msg[:240],
                            normalized_value=msg[:240].lower(),
                            metadata_json={"raw_record": lowered, "source_ip": lowered.get("source_ip") or lowered.get("ip"), "username": lowered.get("user") or lowered.get("username"), "process_name": lowered.get("process_name") or lowered.get("process"), "outcome": lowered.get("status") or lowered.get("outcome")},
                            source_path=source_label,
                            record_offset=f"row:{idx}",
                            event_time=ev_time,
                            timezone_info=tz_info,
                            event_time_sort=sort_key,
                            parser_id=self.parser_id,
                            parser_version=self.version,
                        )
                    )
            except csv.Error as exc:
                raise CorruptEvidenceError(f"Malformed CSV log: {exc}") from exc

        elif ext == ".json":
            try:
                data = json.loads(content)
            except json.JSONDecodeError as exc:
                raise CorruptEvidenceError(f"Malformed JSON log: {exc}") from exc
            items = data.get("events", data.get("logs", data)) if isinstance(data, dict) else data
            if not isinstance(items, list):
                raise CorruptEvidenceError("JSON log must be a list of event objects.")
            for idx, item in enumerate(items):
                if not isinstance(item, dict):
                    continue
                lowered = {str(k).lower(): v for k, v in item.items()}
                msg = str(lowered.get("message") or lowered.get("command_line") or lowered.get("process_name") or json.dumps(lowered))
                ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(lowered.get("timestamp") or lowered.get("event_time"))
                art_type, category = self._classify_line(msg + " " + str(lowered.get("event_type", "")))
                artifacts.append(
                    ParsedArtifact(
                        artifact_type=art_type,
                        category=category,
                        value=str(lowered.get("process_name") or msg)[:240],
                        normalized_value=str(lowered.get("process_name") or msg)[:240].lower(),
                        metadata_json={"raw_record": lowered, "source_ip": lowered.get("source_ip"), "username": lowered.get("username") or lowered.get("user"), "process_name": lowered.get("process_name"), "command_line": lowered.get("command_line"), "file_path": lowered.get("file_path") or lowered.get("executable_path"), "outcome": lowered.get("outcome") or lowered.get("status")},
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
            raise CorruptEvidenceError("No parseable log entries found in evidence file.")
        return artifacts
