from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from nextgenalert import __author__, __product_name__, __version__
from nextgenalert.compliance.mappings import COMPLIANCE_DISCLAIMER
from nextgenalert.config.manager import set_real_user_ownership
from nextgenalert.core.engine import ScanResult
from nextgenalert.core.models import Finding
from nextgenalert.scoring.engine import ScoreResult


@dataclass(frozen=True)
class PDFReportResult:
    path: Path | None
    error: str | None

    @property
    def successful(self) -> bool:
        return self.path is not None and self.error is None


def _safe(value: Any) -> str:
    text = str(value or "")
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _security_grade(score: int) -> str:
    if score >= 97:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _severity_color(severity: str) -> colors.Color:
    return {
        "critical": colors.HexColor("#8B0000"),
        "high": colors.HexColor("#C62828"),
        "medium": colors.HexColor("#D97706"),
        "low": colors.HexColor("#2563A8"),
        "info": colors.HexColor("#526075"),
    }.get(severity.lower(), colors.HexColor("#526075"))


def _status_color(status: str) -> colors.Color:
    return {
        "pass": colors.HexColor("#218739"),
        "fail": colors.HexColor("#C62828"),
        "review": colors.HexColor("#D97706"),
        "unknown": colors.HexColor("#526075"),
        "not_applicable": colors.HexColor("#777777"),
    }.get(status.lower(), colors.HexColor("#526075"))


def _build_styles() -> dict[str, ParagraphStyle]:
    styles = getSampleStyleSheet()

    return {
        "title": ParagraphStyle(
            "NGATitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=29,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#172033"),
            spaceAfter=12,
        ),
        "subtitle": ParagraphStyle(
            "NGASubtitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=16,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#526075"),
            spaceAfter=8,
        ),
        "heading1": ParagraphStyle(
            "NGAHeading1",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=16,
            leading=20,
            textColor=colors.HexColor("#172033"),
            spaceBefore=12,
            spaceAfter=10,
        ),
        "heading2": ParagraphStyle(
            "NGAHeading2",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=15,
            textColor=colors.HexColor("#253046"),
            spaceBefore=8,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "NGABody",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8.7,
            leading=12.2,
            textColor=colors.HexColor("#26334B"),
            spaceAfter=6,
        ),
        "small": ParagraphStyle(
            "NGASmall",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=7.2,
            leading=10,
            textColor=colors.HexColor("#667287"),
            spaceAfter=4,
        ),
        "finding_title": ParagraphStyle(
            "NGAFindingTitle",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#172033"),
            spaceAfter=5,
        ),
        "command": ParagraphStyle(
            "NGACommand",
            parent=styles["Code"],
            fontName="Courier",
            fontSize=6.8,
            leading=9,
            leftIndent=8,
            rightIndent=8,
            textColor=colors.HexColor("#26334B"),
        ),
    }


def _page_header_footer(
    canvas: Any,
    document: SimpleDocTemplate,
) -> None:
    canvas.saveState()

    width, height = LETTER

    canvas.setStrokeColor(colors.HexColor("#DCE3EC"))
    canvas.setLineWidth(0.5)
    canvas.line(
        document.leftMargin,
        height - 0.52 * inch,
        width - document.rightMargin,
        height - 0.52 * inch,
    )

    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#667287"))
    canvas.drawString(
        document.leftMargin,
        height - 0.40 * inch,
        __product_name__,
    )

    canvas.drawRightString(
        width - document.rightMargin,
        height - 0.40 * inch,
        f"Version {__version__}",
    )

    canvas.line(
        document.leftMargin,
        0.52 * inch,
        width - document.rightMargin,
        0.52 * inch,
    )

    canvas.drawString(
        document.leftMargin,
        0.35 * inch,
        "Point-in-time configuration assessment",
    )

    canvas.drawRightString(
        width - document.rightMargin,
        0.35 * inch,
        f"Page {canvas.getPageNumber()}",
    )

    canvas.restoreState()


def _metric_table(
    result: ScanResult,
    score: ScoreResult,
    styles: dict[str, ParagraphStyle],
) -> Table:
    status = score.status_counts

    data = [
        [
            Paragraph("<b>Security Score</b>", styles["small"]),
            Paragraph("<b>Grade</b>", styles["small"]),
            Paragraph("<b>Risk Level</b>", styles["small"]),
        ],
        [
            Paragraph(
                f"<b>{score.score}/100</b>",
                styles["heading1"],
            ),
            Paragraph(
                f"<b>{_security_grade(score.score)}</b>",
                styles["heading1"],
            ),
            Paragraph(
                f"<b>{_safe(score.risk_level)}</b>",
                styles["heading1"],
            ),
        ],
        [
            Paragraph(
                f"{len(result.findings)} checks",
                styles["small"],
            ),
            Paragraph(
                f"{status.get('pass', 0)} passed",
                styles["small"],
            ),
            Paragraph(
                f"{status.get('fail', 0)} failed, "
                f"{status.get('review', 0)} review",
                styles["small"],
            ),
        ],
    ]

    table = Table(
        data,
        colWidths=[2.15 * inch] * 3,
    )

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#DCE3EC")),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E3E8EF")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )

    return table


def _priority_findings(
    findings: list[Finding],
) -> list[Finding]:
    severity_order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4,
    }

    status_order = {
        "fail": 0,
        "unknown": 1,
        "review": 2,
        "pass": 3,
        "not_applicable": 4,
    }

    return sorted(
        (
            finding
            for finding in findings
            if finding.status in {"fail", "review", "unknown"}
        ),
        key=lambda finding: (
            status_order.get(finding.status, 99),
            severity_order.get(finding.severity, 99),
            finding.check_id,
        ),
    )


def _render_priority_table(
    findings: list[Finding],
    styles: dict[str, ParagraphStyle],
) -> Table:
    rows: list[list[Any]] = [
        [
            Paragraph("<b>ID</b>", styles["small"]),
            Paragraph("<b>Severity</b>", styles["small"]),
            Paragraph("<b>Status</b>", styles["small"]),
            Paragraph("<b>Finding</b>", styles["small"]),
        ]
    ]

    for finding in _priority_findings(findings)[:10]:
        rows.append(
            [
                Paragraph(_safe(finding.check_id), styles["small"]),
                Paragraph(_safe(finding.severity.upper()), styles["small"]),
                Paragraph(_safe(finding.status.upper()), styles["small"]),
                Paragraph(
                    f"<b>{_safe(finding.title)}</b><br/>"
                    f"{_safe(finding.summary)}",
                    styles["small"],
                ),
            ]
        )

    table = Table(
        rows,
        colWidths=[
            0.65 * inch,
            0.75 * inch,
            0.7 * inch,
            4.35 * inch,
        ],
        repeatRows=1,
    )

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#253046")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#DCE3EC")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#E3E8EF")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                    colors.white,
                    colors.HexColor("#F8FAFC"),
                ]),
            ]
        )
    )

    return table


def _history_story(
    comparison: dict[str, Any] | None,
    styles: dict[str, ParagraphStyle],
) -> list[Any]:
    if not comparison or not comparison.get("available"):
        return [
            Paragraph(
                "No earlier valid report was available. "
                "This scan establishes the comparison baseline.",
                styles["body"],
            )
        ]

    change = comparison.get("score_change")

    if isinstance(change, int) and change > 0:
        change_text = f"+{change}"
    elif change is None:
        change_text = "N/A"
    else:
        change_text = str(change)

    data = [
        [
            Paragraph("<b>Previous score</b>", styles["small"]),
            Paragraph("<b>Current score</b>", styles["small"]),
            Paragraph("<b>Change</b>", styles["small"]),
            Paragraph("<b>Findings</b>", styles["small"]),
        ],
        [
            Paragraph(
                str(comparison.get("previous_score", "N/A")),
                styles["heading2"],
            ),
            Paragraph(
                str(comparison.get("current_score", "N/A")),
                styles["heading2"],
            ),
            Paragraph(change_text, styles["heading2"]),
            Paragraph(
                f"{comparison.get('fixed_count', 0)} fixed, "
                f"{comparison.get('new_count', 0)} new",
                styles["body"],
            ),
        ],
    ]

    table = Table(
        data,
        colWidths=[
            1.45 * inch,
            1.45 * inch,
            1.15 * inch,
            2.4 * inch,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF1F6")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#DCE3EC")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#DCE3EC")),
                ("ALIGN", (0, 0), (2, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )

    return [table]


def _finding_story(
    finding: Finding,
    styles: dict[str, ParagraphStyle],
) -> list[Any]:
    status_color = _status_color(finding.status)
    severity_color = _severity_color(finding.severity)

    heading = Table(
        [
            [
                Paragraph(
                    f"<b>{_safe(finding.check_id)}</b><br/>"
                    f"{_safe(finding.title)}",
                    styles["finding_title"],
                ),
                Paragraph(
                    f"<font color='{severity_color.hexval()}'>"
                    f"<b>{_safe(finding.severity.upper())}</b></font><br/>"
                    f"<font color='{status_color.hexval()}'>"
                    f"<b>{_safe(finding.status.upper())}</b></font>",
                    styles["small"],
                ),
            ]
        ],
        colWidths=[5.55 * inch, 0.9 * inch],
    )

    heading.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor("#DCE3EC")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (1, 0), (1, 0), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )

    story: list[Any] = [
        heading,
        Spacer(1, 7),
        Paragraph(
            f"<b>Summary:</b> {_safe(finding.summary)}",
            styles["body"],
        ),
        Paragraph(
            f"<b>Why this matters:</b> "
            f"{_safe(finding.why_it_matters or 'No additional context provided.')}",
            styles["body"],
        ),
        Paragraph(
            f"<b>Recommendation:</b> "
            f"{_safe(finding.recommendation or 'No remediation is required.')}",
            styles["body"],
        ),
    ]

    if finding.compliance:
        controls = "<br/>".join(
            f"- {_safe(control)}"
            for control in finding.compliance
        )

        story.append(
            Paragraph(
                f"<b>Mapped standards:</b><br/>{controls}",
                styles["small"],
            )
        )

    if finding.remediation_commands:
        commands = "<br/>".join(
            _safe(command).replace("\n", "<br/>")
            for command in finding.remediation_commands
        )

        story.extend(
            [
                Paragraph(
                    "<b>Suggested commands:</b>",
                    styles["small"],
                ),
                Paragraph(commands, styles["command"]),
            ]
        )

    if finding.references:
        references = "<br/>".join(
            f"- {_safe(reference)}"
            for reference in finding.references
        )

        story.append(
            Paragraph(
                f"<b>References:</b><br/>{references}",
                styles["small"],
            )
        )

    story.append(Spacer(1, 13))

    return story


def write_pdf_report(
    result: ScanResult,
    score: ScoreResult,
    report_directory: Path,
    comparison: dict[str, Any] | None = None,
) -> PDFReportResult:
    pdf_path = report_directory / "report.pdf"

    try:
        styles = _build_styles()

        document = SimpleDocTemplate(
            str(pdf_path),
            pagesize=LETTER,
            rightMargin=0.55 * inch,
            leftMargin=0.55 * inch,
            topMargin=0.72 * inch,
            bottomMargin=0.68 * inch,
            title=__product_name__,
            author=__author__,
            subject="Linux Security Audit Report",
        )

        story: list[Any] = [
            Spacer(1, 0.35 * inch),
            Paragraph(__product_name__, styles["title"]),
            Paragraph(
                "Professional Linux Security Assessment",
                styles["subtitle"],
            ),
            Paragraph(
                f"Version {_safe(__version__)} | "
                f"Developer: {_safe(__author__)}",
                styles["subtitle"],
            ),
            Spacer(1, 0.2 * inch),
            _metric_table(result, score, styles),
            Spacer(1, 0.25 * inch),
            Paragraph("System Information", styles["heading1"]),
            Paragraph(
                f"<b>Distribution:</b> {_safe(result.distribution.name)}<br/>"
                f"<b>Version:</b> {_safe(result.distribution.version_id)}<br/>"
                f"<b>Family:</b> {_safe(result.distribution.family)}<br/>"
                f"<b>Generated:</b> {_safe(result.generated_at)}<br/>"
                f"<b>Root mode:</b> "
                f"{'Yes' if result.running_as_root else 'No'}",
                styles["body"],
            ),
            Paragraph("Executive Summary", styles["heading1"]),
            Paragraph(
                f"NextGenAlert evaluated <b>{len(result.findings)}</b> "
                f"security controls. The resulting score is "
                f"<b>{score.score}/100</b>, grade "
                f"<b>{_security_grade(score.score)}</b>, with an overall "
                f"<b>{_safe(score.risk_level)}</b> risk rating.",
                styles["body"],
            ),
            Paragraph("Change Since Previous Scan", styles["heading1"]),
            *_history_story(comparison, styles),
            Spacer(1, 0.12 * inch),
            Paragraph("Top Remediation Priorities", styles["heading1"]),
            _render_priority_table(result.findings, styles),
            Spacer(1, 0.12 * inch),
            Paragraph("Framework Reference Alignment", styles["heading1"]),
            Paragraph(
                _safe(COMPLIANCE_DISCLAIMER),
                styles["body"],
            ),
            PageBreak(),
            Paragraph("Detailed Findings", styles["heading1"]),
        ]

        for finding in result.findings:
            finding_content = _finding_story(
                finding,
                styles,
            )

            if len(finding_content) <= 5:
                story.append(
                    KeepTogether(finding_content)
                )
            else:
                story.extend(finding_content)

        story.extend(
            [
                Spacer(1, 0.15 * inch),
                Paragraph("Important Notice", styles["heading1"]),
                Paragraph(
                    "This report is a point-in-time configuration review. "
                    "It is not a penetration test, certification, attestation, "
                    "or complete compliance assessment.",
                    styles["body"],
                ),
                Paragraph(
                    _safe(COMPLIANCE_DISCLAIMER),
                    styles["small"],
                ),
            ]
        )

        document.build(
            story,
            onFirstPage=_page_header_footer,
            onLaterPages=_page_header_footer,
        )

    except Exception as exc:
        try:
            if pdf_path.exists():
                pdf_path.unlink()
        except OSError:
            pass

        return PDFReportResult(
            path=None,
            error=(
                f"Native ReportLab PDF generation failed: "
                f"{exc.__class__.__name__}: {exc}"
            ),
        )

    if not pdf_path.exists():
        return PDFReportResult(
            path=None,
            error="ReportLab completed without creating report.pdf.",
        )

    if pdf_path.stat().st_size == 0:
        try:
            pdf_path.unlink()
        except OSError:
            pass

        return PDFReportResult(
            path=None,
            error="Generated ReportLab PDF was empty.",
        )

    set_real_user_ownership(pdf_path)

    return PDFReportResult(
        path=pdf_path,
        error=None,
    )
