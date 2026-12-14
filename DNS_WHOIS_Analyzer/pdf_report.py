from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


def format_value(value):
    """Convert collected information into readable text."""

    if value is None:
        return "Not available"

    if isinstance(value, dict):
        return "; ".join(
            f"{key}: {format_value(item)}"
            for key, item in value.items()
        )

    if isinstance(value, (list, tuple, set)):
        return "; ".join(format_value(item) for item in value)

    return str(value)


def generate_pdf_report(report, output_path):
    """Generate a professional DNS and WHOIS PDF report."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=19,
        leading=24,
        textColor=colors.HexColor("#17365D"),
        spaceAfter=12
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#17365D"),
        spaceBefore=14,
        spaceAfter=8
    )

    normal_style = ParagraphStyle(
        "ReportText",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        wordWrap="CJK"
    )

    story = []

    story.append(Paragraph(
        "DNS & WHOIS SECURITY ANALYSIS REPORT",
        title_style
    ))

    story.append(Paragraph(
        f"<b>Domain:</b> {escape(str(report.get('domain', 'Unknown')))}",
        styles["Normal"]
    ))

    story.append(Paragraph(
        f"<b>Analysis Date:</b> "
        f"{escape(str(report.get('analysis_date', 'Unknown')))}",
        styles["Normal"]
    ))

    story.append(Spacer(1, 18))

    def add_section(title, data):
        story.append(Paragraph(escape(title), heading_style))

        rows = [["Field", "Collected Information"]]

        for key, value in data.items():
            field = Paragraph(escape(str(key)), normal_style)
            information = Paragraph(
                escape(format_value(value)),
                normal_style
            )
            rows.append([field, information])

        table = Table(
            rows,
            colWidths=[1.7 * inch, 4.6 * inch],
            repeatRows=1
        )

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#17365D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#EEF3F8")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(table)
        story.append(Spacer(1, 10))

    # DNS information
    add_section(
        "1. DNS INFORMATION",
        report.get("dns_information", {})
    )

    # WHOIS information
    add_section(
        "2. WHOIS INFORMATION",
        report.get("whois_information", {})
    )

    # Security analysis
    add_section(
        "3. EMAIL SECURITY ANALYSIS",
        report.get("security_analysis", {})
    )

    story.append(Spacer(1, 20))

    story.append(Paragraph(
        "<b>Disclaimer:</b> This report contains information "
        "collected from publicly accessible DNS and WHOIS sources. "
        "Security observations are informational and do not "
        "constitute a complete security audit.",
        normal_style
    ))

    document.build(story)

    return output_path