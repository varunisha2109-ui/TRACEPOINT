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


class NetworkActivityParser(BaseParser):
    parser_id = "PARSER-NET-01"
    name = "Network Connection & DNS Activity Parser"
    version = "1.0.0"
    supported_extensions = [".json", ".csv"]
    description = "Parses network connection logs, DNS queries, URLs, IPv4/IPv6 addresses, and destination ports."

    def can_parse(self, file_path: Path, extension: str) -> bool:
        ext = extension.lower()
        if ext == ".json":
            try:
                raw = file_path.read_text(encoding="utf-8", errors="ignore")[:8192].lower()
                return any(k in raw for k in ('"dst_ip"', '"dest_ip"', '"remote_ip"', '"dns_query"', '"connections"', '"domain"'))
            except Exception:
                return False
        if ext == ".csv":
            try:
                header = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()[0].lower()
                return any(k in header for k in ("dst_ip", "dest_ip", "remote_ip", "dns_query", "dst_port"))
            except Exception:
                return False
        return False

    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        ext = working_path.suffix.lower()
        try:
            text = working_path.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CorruptEvidenceError(f"Network activity file encoding is corrupt: {exc}") from exc

        if not text.strip():
            raise CorruptEvidenceError("Network activity file is empty.")

        records: List[tuple[str, Dict[str, Any]]] = []
        if ext == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise CorruptEvidenceError(f"Malformed JSON in network activity file: {exc}") from exc
            items = data.get("connections", data.get("records", data.get("network_events", data))) if isinstance(data, dict) else data
            if not isinstance(items, list):
                raise CorruptEvidenceError("Network JSON must be a list of connection/DNS records.")
            for idx, item in enumerate(items):
                if isinstance(item, dict):
                    records.append((f"record:{idx}", item))
        elif ext == ".csv":
            try:
                reader = csv.DictReader(text.splitlines())
                if not reader.fieldnames:
                    raise CorruptEvidenceError("Network CSV missing header row.")
                for idx, row in enumerate(reader, start=2):
                    records.append((f"row:{idx}", {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}))
            except csv.Error as exc:
                raise CorruptEvidenceError(f"Malformed CSV in network activity file: {exc}") from exc

        artifacts: List[ParsedArtifact] = []
        for offset, rec in records:
            low = {str(k).lower(): v for k, v in rec.items()}
            ts_raw = low.get("timestamp") or low.get("event_time") or low.get("time")
            ev_time, tz_info, sort_key = parse_timestamp_preserve_tz(ts_raw)

            src_ip = low.get("src_ip") or low.get("source_ip")
            dst_ip = low.get("dst_ip") or low.get("dest_ip") or low.get("remote_ip")
            dst_port = low.get("dst_port") or low.get("dest_port") or low.get("port")
            domain = low.get("domain") or low.get("dns_query") or low.get("query")
            url = low.get("url")
            proc = low.get("process_name") or low.get("process")
            proto = low.get("protocol") or "TCP"

            if dst_ip:
                label = f"{src_ip or 'host'} -> {dst_ip}:{dst_port or '*'}"
                artifacts.append(
                    ParsedArtifact(
                        artifact_type="network_connection",
                        category="Network",
                        value=str(dst_ip),
                        normalized_value=str(dst_ip).strip().lower(),
                        metadata_json={
                            "connection": label,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_port": dst_port,
                            "protocol": proto,
                            "domain": domain,
                            "url": url,
                            "process_name": proc,
                            "bytes_sent": low.get("bytes_sent"),
                            "bytes_recv": low.get("bytes_recv"),
                            "username": low.get("username") or low.get("user"),
                        },
                        source_path=source_label,
                        record_offset=offset,
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

            if domain:
                artifacts.append(
                    ParsedArtifact(
                        artifact_type="dns_record",
                        category="DNS",
                        value=str(domain),
                        normalized_value=str(domain).strip().lower(),
                        metadata_json={
                            "domain": domain,
                            "resolved_ip": dst_ip,
                            "src_ip": src_ip,
                            "process_name": proc,
                            "query_type": low.get("query_type", "A"),
                        },
                        source_path=source_label,
                        record_offset=f"{offset}:dns",
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

            if url:
                artifacts.append(
                    ParsedArtifact(
                        artifact_type="url",
                        category="Network",
                        value=str(url),
                        normalized_value=str(url).strip().lower(),
                        metadata_json={"url": url, "dst_ip": dst_ip, "domain": domain, "process_name": proc},
                        source_path=source_label,
                        record_offset=f"{offset}:url",
                        event_time=ev_time,
                        timezone_info=tz_info,
                        event_time_sort=sort_key,
                        parser_id=self.parser_id,
                        parser_version=self.version,
                    )
                )

        if not artifacts:
            raise CorruptEvidenceError("No network connection or DNS artifacts extracted.")
        return artifacts
