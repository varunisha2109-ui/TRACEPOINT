import re
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models import (
    Artifact,
    ArtifactRelationship,
    Case,
    Evidence,
    Finding,
    ModelExecutionRecord,
)


def answer_copilot_question(
    db: Session,
    case_id: int,
    question: str,
    compare_evidence_a_id: Optional[int] = None,
    compare_evidence_b_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    TRACEPOINT INTELLIGENCE COPILOT — Retrieval-based evidence-grounded QA.
    Queries persisted Case, Evidence, Artifact, Finding, Relationship, and ML records.
    Never hallucinates evidence, never modifies data, and clearly marks all output ADVISORY.
    """
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        return {
            "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
            "answer": "Case not found in database. Unable to retrieve grounded evidence.",
            "citations": [],
            "insufficient_evidence": True,
        }

    evidences = db.query(Evidence).filter(Evidence.case_id == case_id).all()
    ev_map = {e.id: e for e in evidences}
    artifacts = db.query(Artifact).filter(Artifact.case_id == case_id).order_by(Artifact.event_time_sort.asc().nullslast()).all()
    findings = db.query(Finding).filter(Finding.case_id == case_id).order_by(Finding.score.desc()).all()
    relationships = db.query(ArtifactRelationship).filter(ArtifactRelationship.case_id == case_id).all()
    ml_records = db.query(ModelExecutionRecord).filter(ModelExecutionRecord.case_id == case_id).order_by(ModelExecutionRecord.id.desc()).all()

    q_low = question.lower().strip()
    citations: List[Dict[str, Any]] = []

    if not evidences and not artifacts and not findings:
        return {
            "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
            "answer": (
                f"Insufficient evidence for case {case.case_code} ('{case.title}'): no evidence files, "
                "extracted artifacts, or findings are currently persisted. Import authorized evidence and run analysis first."
            ),
            "citations": [],
            "insufficient_evidence": True,
        }

    def cite_finding(f: Finding):
        ev = ev_map.get(f.evidence_id)
        citations.append(
            {
                "type": "Finding",
                "finding_code": f.finding_code,
                "evidence_code": ev.evidence_code if ev else None,
                "source_location": f.source_reference,
                "timestamp": f.event_time or "Unspecified",
                "score": f.score,
                "severity": f.severity,
            }
        )

    def cite_artifact(a: Artifact):
        ev = ev_map.get(a.evidence_id)
        citations.append(
            {
                "type": "Artifact",
                "artifact_code": a.artifact_code,
                "evidence_code": ev.evidence_code if ev else None,
                "source_location": f"{a.source_path} ({a.record_offset})",
                "timestamp": a.event_time or "Unspecified",
                "value": a.value[:120],
            }
        )

    # 1. Compare two evidence sources
    if ("compare" in q_low or (compare_evidence_a_id and compare_evidence_b_id)) and len(evidences) >= 2:
        ev_a = ev_map.get(compare_evidence_a_id) if compare_evidence_a_id else evidences[0]
        ev_b = ev_map.get(compare_evidence_b_id) if compare_evidence_b_id else evidences[1]
        if ev_a and ev_b:
            arts_a = [a for a in artifacts if a.evidence_id == ev_a.id]
            arts_b = [a for a in artifacts if a.evidence_id == ev_b.id]
            vals_a = {a.normalized_value for a in arts_a if a.normalized_value}
            vals_b = {a.normalized_value for a in arts_b if a.normalized_value}
            shared = sorted(vals_a & vals_b)[:10]
            for a in arts_a[:3] + arts_b[:3]:
                cite_artifact(a)
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": (
                    f"Comparison between {ev_a.evidence_code} ({ev_a.filename}, {len(arts_a)} artifacts) and "
                    f"{ev_b.evidence_code} ({ev_b.filename}, {len(arts_b)} artifacts):\n"
                    f"- Shared normalized indicators/values: {len(vals_a & vals_b)}"
                    + (f" (examples: {', '.join(shared[:5])})" if shared else " (none observed)")
                    + f"\n- Unique to {ev_a.filename}: {len(vals_a - vals_b)}\n"
                    f"- Unique to {ev_b.filename}: {len(vals_b - vals_a)}"
                ),
                "citations": citations,
                "insufficient_evidence": False,
            }

    # 2. Specific finding or artifact code lookup
    code_match = re.search(r"\b(FND-[A-Z0-9]+|ART-[A-Z0-9]+|EVD-[A-Z0-9]+)\b", question.upper())
    if code_match:
        code = code_match.group(1)
        if code.startswith("FND-"):
            f = next((x for x in findings if x.finding_code == code), None)
            if not f:
                return {
                    "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                    "answer": f"Insufficient evidence: Finding {code} does not exist in case {case.case_code}.",
                    "citations": [],
                    "insufficient_evidence": True,
                }
            cite_finding(f)
            factors = (f.score_breakdown or {}).get("applied_factors", [])
            factor_lines = "\n".join(f"  - +{af['points']} {af['label']}: {af['reason']}" for af in factors)
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": (
                    f"Finding {f.finding_code} ('{f.title}') scored {f.score}/100 ({f.severity}, status: {f.review_status}).\n"
                    f"Source: {f.source_reference} | Timestamp: {f.event_time or 'Unspecified'}\n"
                    f"Why it was flagged:\n{factor_lines or '  - Triggered by deterministic rule match.'}\n"
                    f"Note: This explanation summarizes stored detection factors; human validation is required."
                ),
                "citations": citations,
                "insufficient_evidence": False,
            }
        if code.startswith("ART-"):
            a = next((x for x in artifacts if x.artifact_code == code), None)
            if not a:
                return {
                    "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                    "answer": f"Insufficient evidence: Artifact {code} was not found in case {case.case_code}.",
                    "citations": [],
                    "insufficient_evidence": True,
                }
            cite_artifact(a)
            linked = [f for f in findings if f.artifact_id == a.id]
            for f in linked:
                cite_finding(f)
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": (
                    f"Artifact {a.artifact_code} ({a.category} / {a.artifact_type}) = '{a.value}'\n"
                    f"Source: {a.source_path} ({a.record_offset}) | Time: {a.event_time or 'Unspecified'} (TZ: {a.timezone_info})\n"
                    + (
                        f"Linked findings ({len(linked)}): " + ", ".join(f"{x.finding_code} ({x.score}/100 {x.severity})" for x in linked)
                        if linked
                        else "No findings flagged on this artifact; it remains an observed forensic record."
                    )
                ),
                "citations": citations,
                "insufficient_evidence": False,
            }

    # 3. Findings needing review
    if "need" in q_low and "review" in q_low or "pending" in q_low:
        pending = [f for f in findings if f.review_status == "Needs Review"]
        if not pending:
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": f"All {len(findings)} finding(s) in case {case.case_code} have already been reviewed.",
                "citations": [],
                "insufficient_evidence": False,
            }
        for f in pending[:8]:
            cite_finding(f)
        lines = "\n".join(f"- {f.finding_code} [{f.severity} {f.score}/100]: {f.title} ({f.source_reference})" for f in pending[:8])
        return {
            "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
            "answer": f"{len(pending)} finding(s) currently have status 'Needs Review' in {case.case_code}:\n{lines}",
            "citations": citations,
            "insufficient_evidence": False,
        }

    # 4. Related IP addresses
    if "ip" in q_low or "address" in q_low:
        ip_arts = [a for a in artifacts if (a.metadata_json or {}).get("dst_ip") or (a.metadata_json or {}).get("source_ip") or a.artifact_type == "network_connection"]
        if not ip_arts:
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": f"Insufficient evidence: No IP address observables are recorded in case {case.case_code}.",
                "citations": [],
                "insufficient_evidence": True,
            }
        ip_summary: Dict[str, int] = {}
        for a in ip_arts:
            meta = a.metadata_json or {}
            for k in ("dst_ip", "source_ip"):
                if meta.get(k):
                    ip_summary[str(meta[k])] = ip_summary.get(str(meta[k]), 0) + 1
        for a in ip_arts[:8]:
            cite_artifact(a)
        lines = "\n".join(f"- {ip}: {cnt} observed record(s)" for ip, cnt in sorted(ip_summary.items(), key=lambda x: -x[1])[:12])
        return {
            "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
            "answer": f"Observed IP addresses in {case.case_code} ({len(ip_summary)} unique):\n{lines}",
            "citations": citations,
            "insufficient_evidence": False,
        }

    # 5. Events around a timestamp
    ts_match = re.search(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2})", question)
    if ts_match or "around" in q_low or "timeline" in q_low:
        timed = [a for a in artifacts if a.event_time]
        if not timed:
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": f"Insufficient evidence: No timestamped artifacts exist in case {case.case_code}.",
                "citations": [],
                "insufficient_evidence": True,
            }
        if ts_match:
            prefix = ts_match.group(1)[:15]
            near = [a for a in timed if prefix[:13] in (a.event_time or "")]
            selected = near[:10] if near else timed[:10]
        else:
            selected = timed[:10]
        for a in selected:
            cite_artifact(a)
        lines = "\n".join(
            f"- [{a.event_time} ({a.timezone_info})] {a.category}: {a.value[:100]} ({a.source_path} {a.record_offset})"
            for a in selected
        )
        return {
            "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
            "answer": f"Timeline events recorded in {case.case_code} (showing {len(selected)} of {len(timed)} timestamped records):\n{lines}",
            "citations": citations,
            "insufficient_evidence": False,
        }

    # 6. Why flagged / suspicious activity
    if "why" in q_low or "flagged" in q_low or "suspicious" in q_low or "explain" in q_low:
        if not findings:
            return {
                "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
                "answer": f"No findings have been flagged in {case.case_code}. {len(artifacts)} artifact(s) were inspected without matching IOCs or alert rules.",
                "citations": [],
                "insufficient_evidence": False,
            }
        top = findings[:5]
        for f in top:
            cite_finding(f)
        lines = []
        for f in top:
            factors = ", ".join(af["label"] for af in (f.score_breakdown or {}).get("applied_factors", []))
            lines.append(f"- {f.finding_code} ({f.score}/100 {f.severity}): {f.title} | Factors: {factors or 'Rule match'} | Source: {f.source_reference}")
        return {
            "advisory_label": "ADVISORY — AI Explanation (Human Verification Required)",
            "answer": f"Top flagged findings in {case.case_code} and their deterministic score justifications:\n" + "\n".join(lines),
            "citations": citations,
            "insufficient_evidence": False,
        }

    # 7. Default: Case summary / preliminary investigation briefing
    high = [f for f in findings if f.severity == "HIGH"]
    med = [f for f in findings if f.severity == "MEDIUM"]
    low_f = [f for f in findings if f.severity == "LOW"]
    for f in findings[:6]:
        cite_finding(f)
    if not findings:
        for a in artifacts[:5]:
            cite_artifact(a)

    ml_note = ""
    if ml_records:
        latest_ml = ml_records[0]
        ml_note = f"\n- ML Anomaly Layer ({latest_ml.model_name}): evaluated {latest_ml.samples_evaluated} artifacts, flagged {latest_ml.anomalies_flagged} statistical outlier(s)."

    return {
        "advisory_label": "ADVISORY — AI Preliminary Briefing (Human Verification Required)",
        "answer": (
            f"Preliminary Investigation Briefing for {case.case_code} — '{case.title}' (Status: {case.status}, Examiner: {case.examiner}):\n"
            f"- Evidence Sources: {len(evidences)} ({sum(1 for e in evidences if e.integrity_status == 'VERIFIED')} SHA-256 verified)\n"
            f"- Extracted Artifacts: {len(artifacts)} across {len({a.category for a in artifacts})} categories\n"
            f"- Prioritized Findings: {len(findings)} total (HIGH: {len(high)}, MEDIUM: {len(med)}, LOW: {len(low_f)})\n"
            f"- Correlated Relationships: {len(relationships)} graph edge(s){ml_note}\n"
            + (
                "\nHighest-priority items requiring investigator verification:\n"
                + "\n".join(f"  * {f.finding_code} [{f.score}/100 {f.severity}]: {f.title} ({f.source_reference})" for f in findings[:4])
                if findings
                else "\nNo IOC or deterministic rule alerts triggered on current evidence."
            )
        ),
        "citations": citations,
        "insufficient_evidence": False,
    }
