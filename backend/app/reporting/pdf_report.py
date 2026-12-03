from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.config import APP_NAME, APP_VERSION


def _esc(text: Any) -> str:
    s = str(text or "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def generate_forensic_pdf(output_path: Path, report_data: Dict[str, Any]) -> Path:
    """
    Generate a multi-section, court-ready forensic triage PDF using ReportLab.
    Clearly separates Observed Facts, Deterministic Rule Detections, AI/ML Advisory,
    and Human Examiner Notes.
    """
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"{APP_NAME} Forensic Report - {report_data['case']['case_code']}",
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#101C2C")
    blue = colors.HexColor("#1E6F9F")
    border = colors.HexColor("#CBD5E1")
    light_bg = colors.HexColor("#F1F5F9")

    h1 = ParagraphStyle("TP_H1", parent=styles["Heading1"], textColor=navy, fontSize=16, spaceAfter=8, spaceBefore=10)
    h2 = ParagraphStyle("TP_H2", parent=styles["Heading2"], textColor=blue, fontSize=12, spaceAfter=6, spaceBefore=8)
    body = ParagraphStyle("TP_Body", parent=styles["BodyText"], fontSize=9, leading=13)
    mono = ParagraphStyle("TP_Mono", parent=styles["Code"], fontSize=8, leading=11)
    notice = ParagraphStyle(
        "TP_Notice",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        backColor=light_bg,
        borderPadding=6,
        textColor=navy,
    )

    story: List[Any] = []
    case = report_data["case"]
    meta = report_data["report_metadata"]

    # --- COVER PAGE ---
    story.append(Spacer(1, 0.8 * inch))
    story.append(Paragraph(f"{APP_NAME} — DIGITAL FORENSICS &amp; CYBER TRIAGE REPORT", h1))
    story.append(Paragraph("Preserve Evidence. Investigate Intelligently. Prioritize Explainably. Report Reproducibly.", body))
    story.append(Spacer(1, 0.3 * inch))

    if meta.get("redacted"):
        story.append(
            Paragraph(
                f"<b>PRIVACY SHIELD ACTIVE:</b> This report copy has redacted sensitive fields ({', '.join(meta.get('redaction_fields', []))}). Original evidence and database records remain unmodified.",
                notice,
            )
        )
        story.append(Spacer(1, 0.2 * inch))

    cover_rows = [
        ["Report ID", meta["report_code"]],
        ["Case ID", case["case_code"]],
        ["Investigation Title", case["title"]],
        ["Lead Examiner", meta["examiner"]],
        ["Case Status", case["status"]],
        ["Generated At (UTC)", meta["generated_at"]],
        ["Tool & Version", f"{APP_NAME} v{APP_VERSION}"],
        ["Demo Dataset Flag", "YES (Synthetic Demonstration Data)" if case.get("is_demo") else "NO (Imported Evidence)"],
    ]
    t_cover = Table(cover_rows, colWidths=[2.0 * inch, 5.2 * inch])
    t_cover.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), light_bg),
                ("TEXTCOLOR", (0, 0), (0, -1), navy),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t_cover)
    story.append(Spacer(1, 0.3 * inch))
    story.append(
        Paragraph(
            "<b>Evidentiary &amp; Hash Verification Statement:</b> A SHA-256 cryptographic hash proves byte-level identity at the time measured; "
            "it does not by itself prove external authenticity or establish that a finding is malicious. This platform acts as an "
            "investigative triage assistant; all conclusions remain subject to human examiner verification.",
            notice,
        )
    )
    story.append(PageBreak())

    # --- SECTION 1: CASE OVERVIEW & EXECUTIVE SUMMARY ---
    story.append(Paragraph("1. Case Overview &amp; Executive Summary", h1))
    story.append(Paragraph(f"<b>Description:</b> {_esc(case.get('description') or 'No description recorded.')}", body))
    story.append(Paragraph(f"<b>Assigned Team:</b> {_esc(', '.join(case.get('team') or [case.get('examiner')]))}", body))
    story.append(Paragraph(f"<b>Case Notes:</b> {_esc(case.get('notes') or 'None')}", body))
    story.append(Spacer(1, 0.1 * inch))

    summary = report_data["summary"]
    sum_rows = [
        ["Evidence Sources", str(summary["evidence_count"]), "Extracted Artifacts", str(summary["artifact_count"])],
        ["Total Findings", str(summary["finding_count"]), "HIGH Priority (70-100)", str(summary["high_count"])],
        ["MEDIUM Priority (40-69)", str(summary["medium_count"]), "LOW Priority (0-39)", str(summary["low_count"])],
        ["Confirmed Findings", str(summary["confirmed_count"]), "Needs Review", str(summary["needs_review_count"])],
    ]
    t_sum = Table(sum_rows, colWidths=[1.8 * inch, 1.8 * inch, 1.8 * inch, 1.8 * inch])
    t_sum.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), light_bg),
                ("BACKGROUND", (2, 0), (2, -1), light_bg),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t_sum)

    # --- SECTION 2: EVIDENCE INVENTORY & INTEGRITY ---
    story.append(Paragraph("2. Evidence Inventory &amp; Cryptographic Integrity", h1))
    ev_rows = [["Evidence ID", "Filename", "Size (B)", "Type", "SHA-256 (Import / Post-Analysis)", "Integrity"]]
    for ev in report_data["evidences"]:
        sha_info = f"Import: {ev['sha256_import'][:24]}...\nPost: {(ev.get('sha256_post_analysis') or ev['sha256_import'])[:24]}..."
        ev_rows.append(
            [
                ev["evidence_code"],
                Paragraph(_esc(ev["filename"]), body),
                str(ev["file_size"]),
                ev["file_type"],
                Paragraph(_esc(sha_info), mono),
                ev["integrity_status"],
            ]
        )
    if len(ev_rows) == 1:
        ev_rows.append(["-", "No evidence imported", "-", "-", "-", "-"])
    t_ev = Table(ev_rows, colWidths=[0.9 * inch, 1.6 * inch, 0.7 * inch, 0.6 * inch, 2.5 * inch, 0.9 * inch])
    t_ev.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t_ev)

    # --- SECTION 3: ANALYSIS SCOPE, PARSER & RULE VERSIONS ---
    story.append(Paragraph("3. Analysis Scope, Parser Versions &amp; Rule Versions", h1))
    parsers = report_data.get("parser_versions", [])
    story.append(Paragraph(f"<b>Executed Parsers:</b> {_esc(', '.join(parsers) if parsers else 'Standard Registry')}", body))
    rules = report_data.get("rule_versions", [])
    story.append(Paragraph(f"<b>Active Rules Applied:</b> {_esc(', '.join(rules) if rules else 'IOC + Official Scoring Baseline')}", body))

    # --- SECTION 4: PRIORITIZED FINDINGS & EXPLAINABLE SCORES ---
    story.append(Paragraph("4. Prioritized Findings &amp; Explainable Score Breakdown", h1))
    story.append(
        Paragraph(
            "<i>Note: Findings below represent deterministic rule/IOC detections and official 5-factor scores (max 100). "
            "They are triage indicators requiring human investigator validation, not autonomous verdicts.</i>",
            body,
        )
    )
    story.append(Spacer(1, 0.08 * inch))

    for fnd in report_data["findings"][:40]:
        story.append(Paragraph(f"<b>{fnd['finding_code']} [{fnd['severity']} — Score {fnd['score']}/100 | Status: {fnd['review_status']}]</b>: {_esc(fnd['title'])}", h2))
        story.append(Paragraph(f"<b>Observed Source:</b> {_esc(fnd['source_reference'])} | <b>Timestamp:</b> {_esc(fnd.get('event_time') or 'Unspecified')}", body))
        story.append(Paragraph(f"<b>Explanation:</b> {_esc(fnd['description'])}", body))
        factors = (fnd.get("score_breakdown") or {}).get("applied_factors", [])
        if factors:
            f_txt = "; ".join(f"+{af['points']} {af['label']} ({af['reason']})" for af in factors)
            story.append(Paragraph(f"<b>Score Factors:</b> {_esc(f_txt)}", body))

    if not report_data["findings"]:
        story.append(Paragraph("No findings were generated for this investigation.", body))

    # --- SECTION 5: ARTIFACT & TIMELINE SNAPSHOTS ---
    story.append(Paragraph("5. Timeline Snapshot (Chronological Observed Events)", h1))
    tl_rows = [["Timestamp", "TZ", "Category", "Value", "Source"]]
    for item in report_data["timeline_snapshot"][:25]:
        tl_rows.append(
            [
                Paragraph(_esc(item.get("event_time") or "Unspecified"), mono),
                item.get("timezone_info") or "UNSPECIFIED",
                item.get("category") or "-",
                Paragraph(_esc((item.get("value") or "")[:90]), body),
                Paragraph(_esc(item.get("source_reference") or "-"), body),
            ]
        )
    if len(tl_rows) == 1:
        tl_rows.append(["-", "-", "-", "No timeline events recorded", "-"])
    t_tl = Table(tl_rows, colWidths=[1.4 * inch, 0.7 * inch, 1.0 * inch, 2.3 * inch, 1.8 * inch])
    t_tl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t_tl)

    # --- SECTION 6: ML ANOMALY ADVISORY ---
    if report_data.get("ml_records"):
        story.append(Paragraph("6. AI/ML Statistical Anomaly Advisory", h1))
        for ml in report_data["ml_records"][:2]:
            story.append(Paragraph(f"<b>Model:</b> {_esc(ml['model_name'])} (v{_esc(ml['model_version'])}) | <b>Samples:</b> {ml['samples_evaluated']} | <b>Outliers:</b> {ml['anomalies_flagged']}", body))
            story.append(Paragraph(f"<b>Limitations:</b> {_esc(ml['limitations'])}", body))

    # --- SECTION 7: EXAMINER NOTES & AUDIT HISTORY ---
    story.append(Paragraph("7. Examiner Notes &amp; Chain of Custody Audit Trail", h1))
    for note in report_data.get("notes", [])[:15]:
        story.append(Paragraph(f"<b>[{note['created_at']}] { _esc(note['author']) } ({note['note_type']}):</b> {_esc(note['content'])}", body))
    if not report_data.get("notes"):
        story.append(Paragraph("No examiner notes recorded.", body))

    story.append(Spacer(1, 0.1 * inch))
    aud_rows = [["Event ID", "Timestamp (UTC)", "User", "Action", "Details"]]
    for aud in report_data.get("audit_events", [])[:25]:
        aud_rows.append(
            [
                aud["event_code"],
                aud["timestamp"],
                _esc(aud["user"]),
                aud["action"],
                Paragraph(_esc(str(aud["details"])[:100]), mono),
            ]
        )
    if len(aud_rows) == 1:
        aud_rows.append(["-", "-", "-", "No audit events", "-"])
    t_aud = Table(aud_rows, colWidths=[1.1 * inch, 1.5 * inch, 0.9 * inch, 1.4 * inch, 2.3 * inch])
    t_aud.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t_aud)

    # --- SECTION 8: LIMITATIONS ---
    story.append(Paragraph("8. Scope Limitations &amp; Methodological Notes", h1))
    for lim in report_data["limitations"]:
        story.append(Paragraph(f"&bull; {_esc(lim)}", body))

    doc.build(story)
    return output_path
