"""
report_generator.py
Generates a professional PDF analysis report using ReportLab.
Falls back to a plain-text report if ReportLab is unavailable.
"""

import io
import os
import datetime
from typing import Dict, Any, Optional

# ─────────────────────────────────────────────────────────────────────────────
SEVERITY_COLORS = {
    "CRITICAL": (0.80, 0.10, 0.10),
    "HIGH":     (0.90, 0.35, 0.10),
    "MEDIUM":   (0.95, 0.65, 0.00),
    "LOW":      (0.10, 0.55, 0.80),
    "SAFE":     (0.10, 0.70, 0.30),
}


def _severity_hex(level: str) -> str:
    mapping = {
        "CRITICAL": "#CC1A1A",
        "HIGH":     "#E55A1A",
        "MEDIUM":   "#F2A600",
        "LOW":      "#1A8CCC",
        "SAFE":     "#1AB34A",
    }
    return mapping.get(level, "#555555")


def generate_pdf_report(
    analysis: Dict[str, Any],
    ml_label: Optional[str] = None,
    ml_confidence: Optional[float] = None,
) -> bytes:
    """
    Returns PDF bytes.  Falls back to UTF-8 text if ReportLab is absent.
    """
    try:
        return _reportlab_report(analysis, ml_label, ml_confidence)
    except ImportError:
        return _text_report(analysis, ml_label, ml_confidence).encode("utf-8")


# ── ReportLab path ────────────────────────────────────────────────────────────
def _reportlab_report(analysis: Dict[str, Any], ml_label, ml_confidence) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, KeepTogether
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT

    buf    = io.BytesIO()
    doc    = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm,  bottomMargin=2*cm,
    )
    styles = getSampleStyleSheet()
    story  = []

    # ── Custom styles ──────────────────────────────────────────────────────
    h1 = ParagraphStyle("H1", parent=styles["Heading1"],
                        fontSize=20, spaceAfter=6, textColor=colors.HexColor("#1a1a2e"))
    h2 = ParagraphStyle("H2", parent=styles["Heading2"],
                        fontSize=13, spaceAfter=4, textColor=colors.HexColor("#16213e"),
                        borderPad=4)
    normal = ParagraphStyle("Normal2", parent=styles["Normal"],
                            fontSize=9, leading=13)
    small  = ParagraphStyle("Small", parent=styles["Normal"],
                            fontSize=8, leading=11, textColor=colors.HexColor("#555555"))
    center = ParagraphStyle("Center", parent=styles["Normal"],
                            fontSize=9, alignment=TA_CENTER)
    warn   = ParagraphStyle("Warn", parent=styles["Normal"],
                            fontSize=9, leading=13,
                            textColor=colors.HexColor("#cc3300"),
                            backColor=colors.HexColor("#fff5f5"),
                            borderPad=4)

    def hr():
        return HRFlowable(width="100%", thickness=0.5,
                          color=colors.HexColor("#cccccc"), spaceAfter=6)

    def section(title: str):
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph(title, h2))
        story.append(hr())

    # ── Header ─────────────────────────────────────────────────────────────
    story.append(Spacer(1, 0.2*cm))
    story.append(Paragraph("Android APK Malware Analysis Report", h1))
    story.append(Paragraph(
        f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d  %H:%M:%S UTC')}  |  "
        f"Educational & Research Use Only",
        small
    ))
    story.append(Spacer(1, 0.4*cm))

    # ── Risk badge ─────────────────────────────────────────────────────────
    rl    = analysis.get("risk_level", "UNKNOWN")
    rs    = analysis.get("risk_score", 0)
    badge_color = colors.HexColor(_severity_hex(rl))
    badge_data  = [[
        Paragraph(f"Risk Level: {rl}   |   Score: {rs}/100", center)
    ]]
    badge_table = Table(badge_data, colWidths=["100%"])
    badge_table.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, -1), badge_color),
        ("TEXTCOLOR",   (0, 0), (-1, -1), colors.white),
        ("FONTSIZE",    (0, 0), (-1, -1), 13),
        ("FONTNAME",    (0, 0), (-1, -1), "Helvetica-Bold"),
        ("ALIGN",       (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING",  (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 10),
        ("ROUNDEDCORNERS", [4]),
    ]))
    story.append(badge_table)
    story.append(Spacer(1, 0.4*cm))

    # ── APK Metadata ────────────────────────────────────────────────────────
    section("1.  APK Metadata")
    meta = [
        ["Field",           "Value"],
        ["Package Name",    analysis.get("package_name",  "N/A")],
        ["Version",         f"{analysis.get('version_name','N/A')} ({analysis.get('version_code','N/A')})"],
        ["Min SDK",         str(analysis.get("min_sdk",    "N/A"))],
        ["Target SDK",      str(analysis.get("target_sdk", "N/A"))],
        ["File Size",       f"{analysis.get('file_size_kb', 0):.1f} KB"],
        ["MD5",             analysis.get("md5",    "N/A")],
        ["SHA-256",         analysis.get("sha256", "N/A")],
        ["Analysis Engine", "Androguard" if analysis.get("androguard_used") else "Fallback (zip-based)"],
    ]
    t = Table(meta, colWidths=[4*cm, 13*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0),  colors.HexColor("#16213e")),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.HexColor("#f7f7f7"), colors.white]),
        ("GRID",         (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("TOPPADDING",   (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
    ]))
    story.append(t)

    # ── Component counts ────────────────────────────────────────────────────
    section("2.  Application Components")
    comps = [
        ["Component", "Count"],
        ["Permissions",  str(len(analysis.get("permissions", [])))],
        ["Activities",   str(len(analysis.get("activities",  [])))],
        ["Services",     str(len(analysis.get("services",    [])))],
        ["Receivers",    str(len(analysis.get("receivers",   [])))],
        ["Providers",    str(len(analysis.get("providers",   [])))],
    ]
    ct = Table(comps, colWidths=[8*cm, 9*cm])
    ct.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, 0),  colors.HexColor("#16213e")),
        ("TEXTCOLOR",     (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.HexColor("#f7f7f7"), colors.white]),
        ("GRID",          (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
    ]))
    story.append(ct)

    # ── Dangerous Permissions ───────────────────────────────────────────────
    section("3.  Dangerous Permissions")
    dp = analysis.get("dangerous_permissions", [])
    if dp:
        rows = [["Permission", "Severity", "Description"]]
        for p in dp:
            rows.append([
                Paragraph(p["permission"].replace("android.permission.", ""), normal),
                p["severity"],
                Paragraph(p["description"], small),
            ])
        pt = Table(rows, colWidths=[5*cm, 2.5*cm, 9.5*cm])
        sev_styles = []
        for i, p in enumerate(dp, start=1):
            c = colors.HexColor(_severity_hex(p["severity"]))
            sev_styles.append(("TEXTCOLOR", (1, i), (1, i), c))
            sev_styles.append(("FONTNAME",  (1, i), (1, i), "Helvetica-Bold"))
        pt.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0),  colors.HexColor("#16213e")),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  colors.white),
            ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.HexColor("#fff9f9"), colors.white]),
            ("GRID",          (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",    (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
            *sev_styles,
        ]))
        story.append(pt)
    else:
        story.append(Paragraph("✓ No dangerous permissions detected.", normal))

    # ── Suspicious APIs ─────────────────────────────────────────────────────
    section("4.  Suspicious API Calls")
    sa = analysis.get("suspicious_apis", [])
    if sa:
        rows = [["API Pattern", "Severity", "Occurrences", "Description"]]
        for a in sa:
            rows.append([
                Paragraph(f"<font face='Courier'>{a['pattern'][:50]}</font>", small),
                a["severity"],
                str(a["occurrences"]),
                Paragraph(a["description"], small),
            ])
        at = Table(rows, colWidths=[5*cm, 2.2*cm, 2*cm, 7.8*cm])
        at.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0),  colors.HexColor("#16213e")),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  colors.white),
            ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.HexColor("#f9f9ff"), colors.white]),
            ("GRID",          (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",    (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ]))
        story.append(at)
    else:
        story.append(Paragraph("✓ No suspicious API patterns detected.", normal))

    # ── Security Warnings ───────────────────────────────────────────────────
    section("5.  Security Warnings")
    warnings = analysis.get("warnings", [])
    if warnings:
        for w in warnings:
            story.append(Paragraph(w, warn))
            story.append(Spacer(1, 0.15*cm))
    else:
        story.append(Paragraph("✓ No critical security warnings.", normal))

    # ── Network Indicators ──────────────────────────────────────────────────
    section("6.  Hardcoded Network Indicators")
    urls = analysis.get("urls", [])
    ips  = analysis.get("ip_addresses", [])
    story.append(Paragraph(f"Hardcoded URLs: {len(urls)}   |   Public IP Addresses: {len(ips)}", normal))
    if ips:
        story.append(Spacer(1, 0.2*cm))
        story.append(Paragraph("<b>Public IP Addresses:</b>", normal))
        for ip in ips[:20]:
            story.append(Paragraph(f"  • {ip}", small))
    if urls:
        story.append(Spacer(1, 0.2*cm))
        story.append(Paragraph("<b>Sample URLs (first 10):</b>", normal))
        for url in urls[:10]:
            story.append(Paragraph(f"  • {url[:90]}", small))

    # ── ML Prediction ───────────────────────────────────────────────────────
    if ml_label is not None:
        section("7.  Machine Learning Prediction")
        conf_pct = f"{ml_confidence*100:.1f}%" if ml_confidence else "N/A"
        ml_color = colors.HexColor("#CC1A1A") if ml_label == "Malware" else colors.HexColor("#1AB34A")
        ml_data  = [[Paragraph(
            f"Prediction: {ml_label}   |   Confidence: {conf_pct}", center
        )]]
        ml_table = Table(ml_data, colWidths=["100%"])
        ml_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, -1), ml_color),
            ("TEXTCOLOR",    (0, 0), (-1, -1), colors.white),
            ("FONTNAME",     (0, 0), (-1, -1), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 12),
            ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING",   (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
        ]))
        story.append(ml_table)

    # ── Disclaimer ──────────────────────────────────────────────────────────
    story.append(Spacer(1, 0.6*cm))
    story.append(hr())
    story.append(Paragraph(
        "DISCLAIMER: This report is generated for educational and research purposes only. "
        "Results should not be used as the sole basis for legal or security decisions. "
        "Always corroborate findings with additional analysis tools.",
        small
    ))

    doc.build(story)
    return buf.getvalue()


# ── Plain-text fallback ───────────────────────────────────────────────────────
def _text_report(analysis: Dict[str, Any], ml_label, ml_confidence) -> str:
    lines = [
        "=" * 70,
        "  ANDROID APK MALWARE ANALYSIS REPORT",
        f"  Generated: {datetime.datetime.now().isoformat()}",
        "  Educational & Research Use Only",
        "=" * 70,
        "",
        f"Package Name  : {analysis.get('package_name','N/A')}",
        f"Version       : {analysis.get('version_name','N/A')} ({analysis.get('version_code','N/A')})",
        f"Min SDK       : {analysis.get('min_sdk','N/A')}",
        f"Target SDK    : {analysis.get('target_sdk','N/A')}",
        f"File Size     : {analysis.get('file_size_kb',0):.1f} KB",
        f"MD5           : {analysis.get('md5','N/A')}",
        f"SHA-256       : {analysis.get('sha256','N/A')}",
        "",
        f"RISK SCORE: {analysis.get('risk_score',0)}/100  ({analysis.get('risk_level','UNKNOWN')})",
        "",
    ]
    if ml_label:
        conf_pct = f"{ml_confidence*100:.1f}%" if ml_confidence else "N/A"
        lines += [f"ML PREDICTION : {ml_label}  (Confidence: {conf_pct})", ""]

    lines += ["--- DANGEROUS PERMISSIONS ---"]
    for p in analysis.get("dangerous_permissions", []):
        lines.append(f"  [{p['severity']}] {p['permission']} — {p['description']}")

    lines += ["", "--- SUSPICIOUS APIs ---"]
    for a in analysis.get("suspicious_apis", []):
        lines.append(f"  [{a['severity']}] {a['pattern']} ({a['occurrences']}x) — {a['description']}")

    lines += ["", "--- SECURITY WARNINGS ---"]
    for w in analysis.get("warnings", []):
        lines.append(f"  {w}")

    lines += [
        "",
        "=" * 70,
        "DISCLAIMER: Educational use only. Not for legal/production decisions.",
        "=" * 70,
    ]
    return "\n".join(lines)
