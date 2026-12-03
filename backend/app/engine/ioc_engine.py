import re
from typing import Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models import Artifact, IocIndicator


IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


def normalize_ioc_value(indicator_type: str, value: str) -> str:
    val = value.strip()
    if indicator_type in {"hash", "domain", "ipv4", "ipv6", "url", "process_name", "file_path"}:
        val = val.lower()
    if indicator_type == "file_path":
        val = val.replace("/", "\\")
    return val


def extract_observables_from_artifact(artifact: Artifact) -> List[Tuple[str, str]]:
    """
    Extract normalized observable candidates (type, value) from an Artifact and its metadata.
    """
    candidates: List[Tuple[str, str]] = []
    meta = artifact.metadata_json or {}

    if meta.get("sha256"):
        candidates.append(("hash", str(meta["sha256"]).lower()))
    if meta.get("dst_ip"):
        candidates.append(("ipv4", str(meta["dst_ip"]).lower()))
    if meta.get("src_ip"):
        candidates.append(("ipv4", str(meta["src_ip"]).lower()))
    for ip in meta.get("all_ips") or []:
        candidates.append(("ipv4", str(ip).lower()))
    if meta.get("domain"):
        candidates.append(("domain", str(meta["domain"]).lower()))
    if meta.get("url"):
        candidates.append(("url", str(meta["url"]).lower()))
    for u in meta.get("urls") or []:
        candidates.append(("url", str(u).lower()))
    if meta.get("file_path"):
        candidates.append(("file_path", normalize_ioc_value("file_path", str(meta["file_path"]))))
    if meta.get("image_path"):
        candidates.append(("file_path", normalize_ioc_value("file_path", str(meta["image_path"]))))
    if meta.get("process_name"):
        proc = str(meta["process_name"]).strip().lower()
        candidates.append(("process_name", proc))
        # Also basename if full path
        if "\\" in proc or "/" in proc:
            base = proc.replace("\\", "/").split("/")[-1]
            candidates.append(("process_name", base))

    # Also scan primary value
    val = (artifact.value or "").strip()
    if val:
        for ip in IPV4_RE.findall(val):
            candidates.append(("ipv4", ip.lower()))
        for h in SHA256_RE.findall(val):
            candidates.append(("hash", h.lower()))
        if artifact.artifact_type == "dns_record":
            candidates.append(("domain", val.lower()))
        elif artifact.artifact_type == "url":
            candidates.append(("url", val.lower()))
        elif artifact.artifact_type in {"file_metadata", "persistence"}:
            candidates.append(("file_path", normalize_ioc_value("file_path", val)))
        elif artifact.artifact_type == "process":
            proc = val.lower()
            candidates.append(("process_name", proc))
            if "\\" in proc or "/" in proc:
                candidates.append(("process_name", proc.replace("\\", "/").split("/")[-1]))

    # Deduplicate preserving order
    seen = set()
    unique: List[Tuple[str, str]] = []
    for item in candidates:
        if item[1] and item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def match_artifact_against_iocs(
    db: Session,
    artifact: Artifact,
    ioc_index: Optional[Dict[Tuple[str, str], IocIndicator]] = None,
) -> Optional[Tuple[IocIndicator, str]]:
    """
    Perform exact normalized IOC matching against active local IOC indicators.
    Returns (IocIndicator, reason_string) or None.
    """
    if ioc_index is None:
        active_iocs = db.query(IocIndicator).filter(IocIndicator.active.is_(True)).all()
        ioc_index = {(ioc.indicator_type, ioc.normalized_value): ioc for ioc in active_iocs}

    observables = extract_observables_from_artifact(artifact)
    for obs_type, obs_val in observables:
        matched = ioc_index.get((obs_type, obs_val))
        if matched:
            synthetic_tag = " [Synthetic Demo IOC]" if matched.is_synthetic else ""
            reason = (
                f"Exact {obs_type} match against {matched.ioc_code} ('{matched.value}') "
                f"from source '{matched.source}'{synthetic_tag}: {matched.description}"
            )
            return matched, reason

    # Also check substring match on file_path/url when artifact value contains exact IOC path or process
    for (ioc_type, ioc_norm), ioc_obj in ioc_index.items():
        if ioc_type in {"domain", "url"} and ioc_norm in (artifact.normalized_value or ""):
            synthetic_tag = " [Synthetic Demo IOC]" if ioc_obj.is_synthetic else ""
            reason = (
                f"Exact {ioc_type} indicator '{ioc_obj.value}' ({ioc_obj.ioc_code}) observed in artifact value "
                f"from '{ioc_obj.source}'{synthetic_tag}."
            )
            return ioc_obj, reason

    return None
