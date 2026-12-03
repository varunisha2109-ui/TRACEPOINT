from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models import Artifact, DetectionRule


RARE_PATH_MARKERS = (
    "\\temp\\",
    "\\appdata\\local\\temp",
    "\\users\\public\\",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "\\programdata\\",
    "\\recycle.bin\\",
)

SUSPICIOUS_PROC_MARKERS = (
    "powershell -enc",
    "powershell.exe -enc",
    "encodedcommand",
    "certutil -urlcache",
    "mshta",
    "regsvr32 /s",
    "rundll32",
    "wscript",
    "nc.exe",
    "ncat",
    "mimikatz",
    "whoami /priv",
    "vssadmin delete shadows",
    "sc create",
    "schtasks /create",
)


def is_rare_or_unexpected_location(artifact: Artifact) -> Optional[str]:
    meta = artifact.metadata_json or {}
    candidates = [
        artifact.value or "",
        str(meta.get("file_path") or ""),
        str(meta.get("image_path") or ""),
        str(meta.get("command_line") or ""),
        str(meta.get("process_name") or ""),
    ]
    joined = " ".join(candidates).lower()
    for marker in RARE_PATH_MARKERS:
        if marker in joined:
            return f"Artifact path/context references uncommon execution or staging location '{marker}'."
    return None


def is_persistence_artifact(artifact: Artifact) -> Optional[str]:
    meta = artifact.metadata_json or {}
    if artifact.artifact_type == "persistence" or artifact.category == "Persistence":
        return f"Artifact classified in persistence category ({artifact.source_path} {artifact.record_offset})."
    if meta.get("is_persistence"):
        return f"Registry persistence key detected: {meta.get('registry_key', 'Run/Service key')}."
    if artifact.artifact_type == "service" or str(meta.get("event_id", "")) in {"7045", "4697", "4698"}:
        return f"Service creation or scheduled task event detected (EventID {meta.get('event_id', 'service')})."
    low = (artifact.value or "").lower() + " " + str(meta.get("command_line") or "").lower()
    if any(k in low for k in ("currentversion\\run", "runonce", "schtasks /create", "sc create", "crontab", "/etc/cron")):
        return "Artifact references autostart, service registration, or scheduled task persistence."
    return None


def evaluate_rule_on_artifact(rule: DetectionRule, artifact: Artifact, frequency_counts: Dict[str, int]) -> Tuple[bool, str]:
    """
    Safely evaluate declarative rule definition (deterministic / Sigma-style / YARA-style string match)
    against an Artifact without executing any untrusted code.
    """
    defn = rule.rule_definition or {}
    rule_type = defn.get("match_type", "keywords")
    meta = artifact.metadata_json or {}
    searchable = (
        f"{artifact.value} {artifact.category} {artifact.artifact_type} "
        f"{meta.get('raw_line', '')} {meta.get('command_line', '')} "
        f"{meta.get('file_path', '')} {meta.get('registry_key', '')} {meta.get('process_name', '')}"
    ).lower()

    if rule_type == "failed_auth_burst":
        threshold = int(defn.get("threshold", 5))
        if artifact.artifact_type == "auth_event" and meta.get("outcome") == "failed":
            ip = str(meta.get("source_ip") or "unknown")
            user = str(meta.get("username") or "unknown")
            key_ip = f"fail_ip:{ip}"
            key_user = f"fail_user:{user}"
            count = max(frequency_counts.get(key_ip, 0), frequency_counts.get(key_user, 0))
            if count >= threshold:
                return True, f"Deterministic Rule {rule.rule_code}: {count} failed authentication attempts observed (threshold >= {threshold}, source_ip={ip}, user={user})."
        return False, ""

    if rule_type == "persistence_key":
        reason = is_persistence_artifact(artifact)
        if reason:
            return True, f"Deterministic Rule {rule.rule_code}: {reason}"
        return False, ""

    if rule_type == "rare_location_exec":
        loc_reason = is_rare_or_unexpected_location(artifact)
        if loc_reason and artifact.artifact_type in {"process", "file_metadata", "persistence", "evtx_event", "raw_string"}:
            return True, f"Deterministic Rule {rule.rule_code}: {loc_reason}"
        return False, ""

    if rule_type == "network_burst":
        threshold = int(defn.get("threshold", 5))
        if artifact.artifact_type in {"network_connection", "dns_record"}:
            dst = str(meta.get("dst_ip") or meta.get("domain") or artifact.normalized_value)
            cnt = frequency_counts.get(f"net:{dst}", 0)
            if cnt >= threshold:
                return True, f"Deterministic Rule {rule.rule_code}: Unusual burst of {cnt} network/DNS events targeting '{dst}' (threshold >= {threshold})."
        return False, ""

    if rule_type in {"keywords", "sigma_style", "yara_style"}:
        # Optional category filter
        target_cats = [c.lower() for c in defn.get("categories", [])]
        if target_cats and artifact.category.lower() not in target_cats and artifact.artifact_type.lower() not in target_cats:
            return False, ""
        patterns = [str(p).lower() for p in defn.get("patterns", []) if p]
        require_all = bool(defn.get("require_all", False))
        if not patterns:
            return False, ""
        hits = [p for p in patterns if p in searchable]
        matched = (len(hits) == len(patterns)) if require_all else (len(hits) > 0)
        if matched:
            return True, f"Rule {rule.rule_code} ({rule.rule_format}) matched pattern(s): {', '.join(hits)}."
        return False, ""

    return False, ""


def build_frequency_counters(artifacts: List[Artifact]) -> Dict[str, int]:
    counts: Counter = Counter()
    for art in artifacts:
        meta = art.metadata_json or {}
        if art.artifact_type == "auth_event" and meta.get("outcome") == "failed":
            ip = str(meta.get("source_ip") or "unknown")
            user = str(meta.get("username") or "unknown")
            counts[f"fail_ip:{ip}"] += 1
            counts[f"fail_user:{user}"] += 1
        elif art.artifact_type in {"network_connection", "dns_record"}:
            dst = str(meta.get("dst_ip") or meta.get("domain") or art.normalized_value)
            counts[f"net:{dst}"] += 1
    return dict(counts)
