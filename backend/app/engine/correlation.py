from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple
from sqlalchemy.orm import Session

from app.models import Artifact, ArtifactRelationship, Evidence, Finding


def _add_edge(
    db: Session,
    existing_keys: Set[Tuple[str, str, str]],
    case_id: int,
    src_id: str,
    src_type: str,
    src_label: str,
    tgt_id: str,
    tgt_type: str,
    tgt_label: str,
    edge_type: str,
    explanation: str,
    evidence_id: int | None = None,
    finding_id: int | None = None,
):
    key = (src_id, tgt_id, edge_type)
    if key in existing_keys or src_id == tgt_id:
        return
    existing_keys.add(key)
    db.add(
        ArtifactRelationship(
            case_id=case_id,
            source_node_id=src_id,
            source_node_type=src_type,
            source_label=src_label[:250],
            target_node_id=tgt_id,
            target_node_type=tgt_type,
            target_label=tgt_label[:250],
            edge_type=edge_type,
            evidence_id=evidence_id,
            finding_id=finding_id,
            explanation=explanation,
        )
    )


def build_corroboration_index(artifacts: List[Artifact]) -> Dict[str, Set[int]]:
    """
    Map observable tokens (IP, domain, username, process, sha256) to the set of
    distinct evidence_ids or categories where they appear.
    If an observable appears in >= 2 distinct evidence sources OR >= 2 distinct artifact categories,
    independent corroborating evidence supports the same hypothesis (+15).
    """
    token_sources: Dict[str, Set[str]] = defaultdict(set)
    for art in artifacts:
        meta = art.metadata_json or {}
        src_marker = f"ev:{art.evidence_id}|cat:{art.category}"
        for k in ("source_ip", "dst_ip", "domain", "username", "process_name", "sha256"):
            val = meta.get(k)
            if val:
                token_sources[f"{k}:{str(val).lower()}"].add(src_marker)
        if art.artifact_type in {"network_connection", "dns_record"} and art.normalized_value:
            token_sources[f"val:{art.normalized_value}"].add(src_marker)

    # Return tokens that have >= 2 independent source/category contexts
    return {tok: srcs for tok, srcs in token_sources.items() if len(srcs) >= 2}


def artifact_has_corroboration(artifact: Artifact, corroboration_index: Dict[str, Set[str]]) -> str | None:
    meta = artifact.metadata_json or {}
    checks = []
    for k in ("source_ip", "dst_ip", "domain", "username", "process_name", "sha256"):
        val = meta.get(k)
        if val:
            checks.append((f"{k}:{str(val).lower()}", f"{k}={val}"))
    if artifact.artifact_type in {"network_connection", "dns_record"} and artifact.normalized_value:
        checks.append((f"val:{artifact.normalized_value}", artifact.value))

    for tok, display in checks:
        srcs = corroboration_index.get(tok)
        if srcs and len(srcs) >= 2:
            return f"Observable '{display}' is corroborated across {len(srcs)} independent evidence/category contexts."
    return None


def rebuild_case_relationships(db: Session, case_id: int) -> int:
    """
    Construct graph nodes & edges strictly from persisted Evidence, Artifacts, and Findings.
    Never creates speculative links unsupported by stored records.
    """
    evidences = {e.id: e for e in db.query(Evidence).filter(Evidence.case_id == case_id).all()}
    artifacts = db.query(Artifact).filter(Artifact.case_id == case_id).all()
    findings = db.query(Finding).filter(Finding.case_id == case_id).all()

    existing = {
        (r.source_node_id, r.target_node_id, r.edge_type)
        for r in db.query(ArtifactRelationship).filter(ArtifactRelationship.case_id == case_id).all()
    }
    before_count = len(existing)

    # Track shared observables for corroboration edges
    observable_to_findings: Dict[str, List[Finding]] = defaultdict(list)

    for art in artifacts:
        ev = evidences.get(art.evidence_id)
        if not ev:
            continue
        ev_node = f"evidence:{ev.evidence_code}"
        meta = art.metadata_json or {}

        ip = meta.get("dst_ip") or meta.get("source_ip")
        domain = meta.get("domain")
        url = meta.get("url")
        user = meta.get("username")
        proc = meta.get("process_name")
        file_path = meta.get("file_path") or (art.value if art.artifact_type in {"file_metadata", "persistence"} else None)
        sha256 = meta.get("sha256")

        if ip:
            ip_node = f"ip:{ip}"
            _add_edge(
                db, existing, case_id,
                ip_node, "ip", str(ip),
                ev_node, "evidence", ev.filename,
                "Observed in",
                f"IP address {ip} was observed in {ev.filename} ({art.record_offset}).",
                evidence_id=ev.id,
            )
        if domain:
            dom_node = f"domain:{domain}"
            _add_edge(
                db, existing, case_id,
                dom_node, "domain", str(domain),
                ev_node, "evidence", ev.filename,
                "Observed in",
                f"Domain {domain} was observed in {ev.filename} ({art.record_offset}).",
                evidence_id=ev.id,
            )
            if ip:
                _add_edge(
                    db, existing, case_id,
                    dom_node, "domain", str(domain),
                    f"ip:{ip}", "ip", str(ip),
                    "Connected to",
                    f"DNS/network record in {ev.filename} ({art.record_offset}) links domain {domain} with IP {ip}.",
                    evidence_id=ev.id,
                )
        if url:
            url_node = f"url:{str(url)[:100]}"
            _add_edge(
                db, existing, case_id,
                url_node, "url", str(url)[:100],
                ev_node, "evidence", ev.filename,
                "Observed in",
                f"URL {url} was extracted from {ev.filename} ({art.record_offset}).",
                evidence_id=ev.id,
            )
            if domain:
                _add_edge(
                    db, existing, case_id,
                    url_node, "url", str(url)[:100],
                    f"domain:{domain}", "domain", str(domain),
                    "Associated with",
                    f"URL {url} references domain {domain} in {ev.filename}.",
                    evidence_id=ev.id,
                )
        if proc:
            proc_node = f"process:{proc}"
            _add_edge(
                db, existing, case_id,
                proc_node, "process", str(proc),
                ev_node, "evidence", ev.filename,
                "Observed in",
                f"Process {proc} appeared in {ev.filename} ({art.record_offset}).",
                evidence_id=ev.id,
            )
            if ip:
                _add_edge(
                    db, existing, case_id,
                    proc_node, "process", str(proc),
                    f"ip:{ip}", "ip", str(ip),
                    "Connected to",
                    f"Record in {ev.filename} ({art.record_offset}) associates process {proc} with IP {ip}.",
                    evidence_id=ev.id,
                )
        if user:
            user_node = f"account:{user}"
            _add_edge(
                db, existing, case_id,
                user_node, "account", str(user),
                ev_node, "evidence", ev.filename,
                "Observed in",
                f"Account '{user}' appeared in {ev.filename} ({art.record_offset}).",
                evidence_id=ev.id,
            )
            if ip:
                _add_edge(
                    db, existing, case_id,
                    user_node, "account", str(user),
                    f"ip:{ip}", "ip", str(ip),
                    "Associated with",
                    f"Authentication/activity record in {ev.filename} ({art.record_offset}) links account '{user}' with IP {ip}.",
                    evidence_id=ev.id,
                )
        if file_path:
            fp_node = f"file:{str(file_path)[:100]}"
            _add_edge(
                db, existing, case_id,
                fp_node, "file", str(file_path)[:100],
                ev_node, "evidence", ev.filename,
                "Observed in",
                f"File/path '{file_path}' recorded in {ev.filename} ({art.record_offset}).",
                evidence_id=ev.id,
            )
            if sha256:
                h_node = f"hash:{sha256[:16]}"
                _add_edge(
                    db, existing, case_id,
                    fp_node, "file", str(file_path)[:100],
                    h_node, "hash", f"{sha256[:16]}...",
                    "Associated with",
                    f"Filesystem metadata links '{file_path}' to SHA-256 {sha256}.",
                    evidence_id=ev.id,
                )

    art_by_id = {a.id: a for a in artifacts}
    for fnd in findings:
        f_node = f"finding:{fnd.finding_code}"
        ev = evidences.get(fnd.evidence_id)
        art = art_by_id.get(fnd.artifact_id)
        if ev:
            _add_edge(
                db, existing, case_id,
                f_node, "finding", f"{fnd.finding_code} ({fnd.severity})",
                f"evidence:{ev.evidence_code}", "evidence", ev.filename,
                "Observed in",
                f"Finding {fnd.finding_code} originates from {fnd.source_reference}.",
                evidence_id=ev.id,
                finding_id=fnd.id,
            )
        if fnd.ioc_match_value:
            _add_edge(
                db, existing, case_id,
                f_node, "finding", f"{fnd.finding_code} ({fnd.severity})",
                f"ioc:{fnd.ioc_match_value[:80]}", "ioc", fnd.ioc_match_value[:80],
                "Matched IOC",
                fnd.ioc_match_reason or f"Matched IOC {fnd.ioc_match_value}.",
                evidence_id=fnd.evidence_id,
                finding_id=fnd.id,
            )
        if art:
            meta = art.metadata_json or {}
            for k in ("source_ip", "dst_ip", "domain", "username", "process_name"):
                v = meta.get(k)
                if v:
                    observable_to_findings[f"{k}:{str(v).lower()}"].append(fnd)

    for tok, flist in observable_to_findings.items():
        if len(flist) >= 2:
            base_f = flist[0]
            for other_f in flist[1:]:
                _add_edge(
                    db, existing, case_id,
                    f"finding:{base_f.finding_code}", "finding", f"{base_f.finding_code} ({base_f.severity})",
                    f"finding:{other_f.finding_code}", "finding", f"{other_f.finding_code} ({other_f.severity})",
                    "Corroborated by",
                    f"Both findings share observed indicator '{tok}' across stored records.",
                    finding_id=base_f.id,
                )

    db.flush()
    return len(existing) - before_count


def build_attack_storyline(db: Session, case_id: int) -> Dict[str, Any]:
    """
    Transform correlated observations into a chronological investigative storyline,
    strictly labelling OBSERVED EVENT, RULE-BASED ALERT, CORRELATED OBSERVATION, and ANALYST HYPOTHESIS.
    Never invents missing events or claims causal proof from proximity alone.
    """
    artifacts = (
        db.query(Artifact)
        .filter(Artifact.case_id == case_id)
        .order_by(Artifact.event_time_sort.asc().nullslast(), Artifact.id.asc())
        .all()
    )
    findings = db.query(Finding).filter(Finding.case_id == case_id).all()
    finding_by_artifact = {}
    for f in findings:
        finding_by_artifact.setdefault(f.artifact_id, []).append(f)

    evidences = {e.id: e for e in db.query(Evidence).filter(Evidence.case_id == case_id).all()}

    story_nodes: List[Dict[str, Any]] = []
    for art in artifacts:
        linked_findings = finding_by_artifact.get(art.id, [])
        ev = evidences.get(art.evidence_id)
        ev_name = ev.filename if ev else f"Evidence #{art.evidence_id}"

        if linked_findings:
            top_f = max(linked_findings, key=lambda x: x.score)
            has_corr = any(
                af.get("factor") == "corroborating_evidence"
                for af in (top_f.score_breakdown or {}).get("applied_factors", [])
            )
            epistemic_label = "CORRELATED OBSERVATION" if has_corr else "RULE-BASED ALERT"
            story_nodes.append(
                {
                    "id": f"story-{art.id}",
                    "epistemic_label": epistemic_label,
                    "event_time": art.event_time or "Timestamp not present in record",
                    "timezone_info": art.timezone_info,
                    "category": art.category,
                    "summary": top_f.title,
                    "detail": top_f.description,
                    "artifact_code": art.artifact_code,
                    "finding_code": top_f.finding_code,
                    "score": top_f.score,
                    "severity": top_f.severity,
                    "evidence_source": ev_name,
                    "source_reference": f"{art.source_path} ({art.record_offset})",
                    "uncertainty_note": (
                        "Proximity in timeline does not establish causation without investigator verification."
                        if epistemic_label == "CORRELATED OBSERVATION"
                        else "Rule/IOC match requires contextual verification by an investigator."
                    ),
                }
            )
        else:
            story_nodes.append(
                {
                    "id": f"story-{art.id}",
                    "epistemic_label": "OBSERVED EVENT",
                    "event_time": art.event_time or "Timestamp not present in record",
                    "timezone_info": art.timezone_info,
                    "category": art.category,
                    "summary": f"{art.category}: {art.value[:120]}",
                    "detail": f"Raw extracted artifact from {ev_name}.",
                    "artifact_code": art.artifact_code,
                    "finding_code": None,
                    "score": None,
                    "severity": None,
                    "evidence_source": ev_name,
                    "source_reference": f"{art.source_path} ({art.record_offset})",
                    "uncertainty_note": "Observed record only; no alert rule triggered.",
                }
            )

    # Summarize suspicious clusters without asserting proven compromise
    high_findings = [f for f in findings if f.severity == "HIGH"]
    hypotheses = []
    if high_findings:
        hypotheses.append(
            {
                "epistemic_label": "ANALYST HYPOTHESIS",
                "title": "Potential coordinated activity across high-priority findings (Unverified Hypothesis)",
                "description": (
                    f"{len(high_findings)} HIGH-priority finding(s) share observable indicators or persistence/IOC signals. "
                    "Investigators should verify whether these represent authorized administration or unauthorized activity."
                ),
                "supporting_finding_codes": [f.finding_code for f in high_findings[:10]],
                "uncertainty_note": "Adversarial intent is NOT proven automatically; requires human validation.",
            }
        )

    return {
        "case_id": case_id,
        "total_events": len(story_nodes),
        "storyline": story_nodes[:200],
        "hypotheses": hypotheses,
        "methodology_note": (
            "Storyline distinguishes OBSERVED EVENT (raw record), RULE-BASED ALERT (deterministic/IOC trigger), "
            "CORRELATED OBSERVATION (shared indicator across sources), and ANALYST HYPOTHESIS (requires verification). "
            "Missing events are never fabricated."
        ),
    }
