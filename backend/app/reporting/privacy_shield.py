import re
from typing import Any, Dict, List, Tuple


SENSITIVE_PATTERNS: Dict[str, Tuple[re.Pattern, str]] = {
    "email": (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    "ipv4": (re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "[REDACTED-IP]"),
    "token_secret": (re.compile(r"(?i)(?:token|apikey|api_key|secret|password|passwd)[=:\s]+[^\s,;\"']+"), "[REDACTED-SECRET]"),
    "username_field": (re.compile(r"(?i)(?:user(?:name)?=|account[=:]\s*)([A-Za-z0-9_.$-]+)"), "user=[REDACTED-USER]"),
}


def detect_sensitive_fields(text_blocks: List[str]) -> Dict[str, List[str]]:
    """
    Scan report text blocks for potentially sensitive fields without modifying original evidence.
    """
    findings: Dict[str, set] = {k: set() for k in SENSITIVE_PATTERNS}
    for block in text_blocks:
        if not block:
            continue
        for key, (pattern, _) in SENSITIVE_PATTERNS.items():
            for match in pattern.findall(block):
                val = match if isinstance(match, str) else str(match)
                if val:
                    findings[key].add(val)
    return {k: sorted(v)[:25] for k, v in findings.items() if v}


def apply_redactions(text: str, active_fields: List[str]) -> str:
    """Apply selected redaction rules to report output text only (original DB/evidence untouched)."""
    if not text or not active_fields:
        return text
    result = text
    for field_name in active_fields:
        spec = SENSITIVE_PATTERNS.get(field_name)
        if spec:
            pattern, replacement = spec
            result = pattern.sub(replacement, result)
    return result


def redact_dict(obj: Any, active_fields: List[str]) -> Any:
    if not active_fields:
        return obj
    if isinstance(obj, str):
        return apply_redactions(obj, active_fields)
    if isinstance(obj, list):
        return [redact_dict(item, active_fields) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_dict(v, active_fields) for k, v in obj.items()}
    return obj
