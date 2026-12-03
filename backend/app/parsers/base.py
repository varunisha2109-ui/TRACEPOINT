from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from dateutil import parser as dateutil_parser


class CorruptEvidenceError(ValueError):
    """Raised when evidence cannot be parsed due to corruption or malformed structure."""


def parse_timestamp_preserve_tz(ts_str: Optional[str]) -> Tuple[Optional[str], str, Optional[float]]:
    """
    Parse a timestamp string while preserving explicit timezone context.
    Never silently assumes UTC when timezone is missing.
    Returns (original_or_iso_str, timezone_info, sort_epoch_float).
    """
    if not ts_str or not str(ts_str).strip():
        return None, "UNSPECIFIED", None

    raw = str(ts_str).strip()
    try:
        dt = dateutil_parser.parse(raw)
        if dt.tzinfo is not None:
            offset = dt.utcoffset()
            if offset is not None and offset.total_seconds() == 0:
                tz_label = "UTC"
            else:
                tz_label = dt.strftime("%z")
                if len(tz_label) == 5:
                    tz_label = f"{tz_label[:3]}:{tz_label[3:]}"
                tz_label = tz_label or str(dt.tzinfo)
            return raw, tz_label, dt.timestamp()
        else:
            # No timezone in source: preserve raw string and flag UNSPECIFIED;
            # compute naive sort key using UTC-like epoch only for relative ordering.
            naive_epoch = dt.replace(tzinfo=timezone.utc).timestamp()
            return raw, "UNSPECIFIED", naive_epoch
    except Exception:
        return raw, "UNSPECIFIED", None


def make_dedup_hash(artifact_type: str, normalized_value: str, source_path: str, record_offset: str, event_time: Optional[str]) -> str:
    seed = f"{artifact_type}|{normalized_value}|{source_path}|{record_offset}|{event_time or ''}"
    return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()


IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|local|internal|corp)\b", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


@dataclass
class ParsedArtifact:
    artifact_type: str
    category: str
    value: str
    normalized_value: str
    source_path: str
    record_offset: str
    parser_id: str
    parser_version: str
    metadata_json: Dict[str, Any] = field(default_factory=dict)
    event_time: Optional[str] = None
    timezone_info: str = "UNSPECIFIED"
    event_time_sort: Optional[float] = None
    dedup_hash: str = ""

    def __post_init__(self):
        if not self.dedup_hash:
            self.dedup_hash = make_dedup_hash(
                self.artifact_type,
                self.normalized_value,
                self.source_path,
                self.record_offset,
                self.event_time,
            )


class BaseParser(ABC):
    parser_id: str = "BASE"
    name: str = "Base Parser"
    version: str = "1.0.0"
    supported_extensions: List[str] = []
    description: str = ""

    @abstractmethod
    def can_parse(self, file_path: Path, extension: str) -> bool:
        pass

    @abstractmethod
    def parse(self, working_path: Path, source_label: str) -> List[ParsedArtifact]:
        pass

    def info(self) -> Dict[str, Any]:
        return {
            "parser_id": self.parser_id,
            "name": self.name,
            "version": self.version,
            "supported_extensions": self.supported_extensions,
            "description": self.description,
        }
