
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, KeepTogether
)
from reportlab.lib.enums import TA_CENTER
from xml.sax.saxutils import escape

from security_summary import generate_security_summary


def generate_pdf(report, target, scan_date="Not available"):
    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ScannerTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#1e293b"),
        alignment=TA_CENTER
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#2563eb"),
        spaceBefore=12,
        spaceAfter=8
    )

    cell_style = ParagraphStyle(
        "Cell",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        wordWrap="CJK"
    )

    story = []

    findings = report.get("findings", [])
    pages = report.get("pages", [])
    endpoints = report.get("endpoints", [])
    forms = report.get("forms", [])

    summary = report.get("summary")

    if not isinstance(summary, dict):
        summary = generate_security_summary(
            findings, pages, endpoints, forms
        )

    score = sum(
        item.get("score", 0)
        for item in findings
        if isinstance(item.get("score", 0), (int, float))
    )

    def make_table(data, widths):
        table = Table(
            data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f1f5f9")])
        ]))

        return table

    story.append(Paragraph(
        "SHADOW WEB SECURITY SCANNER",
        title_style
    ))

    story.append(Paragraph(
        "Security Assessment Report",
        styles["Heading2"]
    ))

    story.append(Spacer(1, 15))

    metadata = [
        ("Target", target),
        ("Scan date", scan_date),
        ("Pages scanned", len(pages)),
        ("Endpoints discovered", len(endpoints)),
        ("Forms discovered", len(forms)),
        ("Grouped findings", len(findings)),
        ("Risk score", score)
    ]

    for label, value in metadata:
        story.append(Paragraph(
            f"<b>{escape(str(label))}:</b> "
            f"{escape(str(value))}",
            styles["Normal"]
        ))

    story.append(Spacer(1, 15))

    # Severity summary
    story.append(Paragraph(
        "1. Severity Summary",
        heading_style
    ))

    severity_counts = summary.get(
        "severity_counts", {}
    )

    severity_data = [["Severity", "Findings"]]

    for severity in (
        "Critical", "High", "Medium", "Low", "Info"
    ):
        severity_data.append([
            severity,
            str(severity_counts.get(severity, 0))
        ])

    story.append(make_table(
        severity_data,
        [80 * mm, 40 * mm]
    ))

    # Category summary
    story.append(Paragraph(
        "2. Vulnerability Categories",
        heading_style
    ))

    category_counts = summary.get(
        "category_counts", {}
    )

    category_data = [["Category", "Findings"]]

    for category, count in category_counts.items():
        category_data.append([
            Paragraph(escape(str(category)), cell_style),
            str(count)
        ])

    if len(category_data) == 1:
        category_data.append(["No categories", "0"])

    story.append(make_table(
        category_data,
        [80 * mm, 40 * mm]
    ))

    # Confidence summary
    story.append(Paragraph(
        "3. Detection Confidence",
        heading_style
    ))

    confidence_counts = summary.get(
        "confidence_counts", {}
    )

    confidence_data = [
        ["Confidence", "Findings"],
        ["High", str(confidence_counts.get("High", 0))],
        ["Medium", str(confidence_counts.get("Medium", 0))],
        ["Low", str(confidence_counts.get("Low", 0))]
    ]

    story.append(make_table(
        confidence_data,
        [80 * mm, 40 * mm]
    ))

    # Detailed findings
    story.append(Paragraph(
        "4. Detailed Findings",
        heading_style
    ))

    if not findings:
        story.append(Paragraph(
            "No findings were recorded during this scan.",
            styles["Normal"]
        ))

    for index, item in enumerate(findings, start=1):
        details = [
            ("Severity", item.get("severity", "Info")),
            ("Category", item.get("category", "General")),
            ("Confidence", item.get("confidence", "Low")),
            ("Affected pages", item.get("count", 0)),
            ("Score", item.get("score", 0)),
            ("Evidence", item.get("evidence", "")),
            ("Remediation", item.get("remediation", "Not available"))
        ]

        block = [
            Paragraph(
                f"<b>Finding {index}: "
                f"{escape(str(item.get('issue', 'Unknown')))}</b>",
                styles["Normal"]
            ),
            Spacer(1, 5)
        ]

        for label, value in details:
            block.append(Paragraph(
                f"<b>{escape(str(label))}:</b> "
                f"{escape(str(value))}",
                cell_style
            ))

        affected_urls = item.get("affected_urls", [])

        if affected_urls:
            block.append(Paragraph(
                "<b>Affected URLs:</b>",
                cell_style
            ))

            for url in affected_urls:
                block.append(Paragraph(
                    escape(str(url)),
                    cell_style
                ))

        block.append(Spacer(1, 10))
        story.append(KeepTogether(block))

    # Coverage summary
    story.append(Paragraph(
        "5. Scan Coverage",
        heading_style
    ))

    coverage_data = [
        ["Metric", "Count"],
        ["Pages scanned", str(len(pages))],
        ["Endpoints discovered", str(len(endpoints))],
        ["Forms discovered", str(len(forms))]
    ]

    story.append(make_table(
        coverage_data,
        [80 * mm, 40 * mm]
    ))

    # Disclaimer
    story.append(Paragraph(
        "Disclaimer",
        heading_style
    ))

    story.append(Paragraph(
        "This report contains observations collected by an automated "
        "scanner. Findings may require manual verification. A finding "
        "does not establish that a vulnerability is exploitable, and "
        "the absence of findings does not establish that an application "
        "is secure. The risk score is a simplified internal score and "
        "is not CVSS.",
        styles["Normal"]
    ))

    doc.build(story)
    buffer.seek(0)

    return buffer
