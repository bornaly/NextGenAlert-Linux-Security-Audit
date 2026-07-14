from __future__ import annotations

from dataclasses import replace

import html
import platform
import socket
from pathlib import Path
from string import Template
from typing import Any

from nextgenalert import __author__, __product_name__, __version__
from nextgenalert.config.manager import set_real_user_ownership
from nextgenalert.compliance.mappings import COMPLIANCE_DISCLAIMER
from nextgenalert.core.engine import ScanResult
from nextgenalert.core.models import Finding
from nextgenalert.scoring.engine import ScoreResult, calculate_score


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_PATH = PACKAGE_ROOT / "templates" / "report.html"
CSS_PATH = PACKAGE_ROOT / "assets" / "report.css"


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _status_badge(status: str) -> str:
    labels = {
        "pass": "PASS",
        "fail": "FAIL",
        "review": "REVIEW",
        "unknown": "UNKNOWN",
        "not_applicable": "N/A",
    }

    label = labels.get(status, status.upper())

    return (
        f'<span class="badge badge-{_escape(status)}">'
        f"{_escape(label)}</span>"
    )


def _render_evidence(evidence: list[dict[str, Any]]) -> str:
    if not evidence:
        return "<p>No structured evidence was recorded.</p>"

    tables: list[str] = []

    for item in evidence:
        rows = "".join(
            (
                "<tr>"
                f"<th>{_escape(key)}</th>"
                f"<td>{_escape(value)}</td>"
                "</tr>"
            )
            for key, value in item.items()
        )

        tables.append(
            '<table class="evidence-table">'
            f"<tbody>{rows}</tbody>"
            "</table>"
        )

    return "".join(tables)


def _render_commands(commands: list[str]) -> str:
    if not commands:
        return ""

    command_text = "\n".join(_escape(command) for command in commands)

    return (
        "<h4>Suggested commands</h4>"
        f"<pre><code>{command_text}</code></pre>"
    )


def _render_references(references: list[str]) -> str:
    if not references:
        return ""

    items = "".join(
        f"<li>{_escape(reference)}</li>"
        for reference in references
    )

    return f"<h4>References</h4><ul>{items}</ul>"




def _compliance_framework_name(
    control: str,
) -> str:
    if control.startswith("CIS Controls"):
        return "CIS Controls v8.1"

    if control.startswith("NIST CSF"):
        return "NIST CSF 2.0"

    return "Other"


def _render_compliance(
    compliance: list[str],
) -> str:
    if not compliance:
        return ""

    badges = "".join(
        (
            '<span class="compliance-badge '
            f'compliance-{_escape(_compliance_framework_name(control).lower().replace(" ", "-").replace(".", ""))}">'
            f'{_escape(control)}'
            "</span>"
        )
        for control in compliance
    )

    return (
        '<div class="finding-compliance">'
        "<h4>Mapped Standards</h4>"
        f'<div class="compliance-badges">{badges}</div>'
        '<p class="compliance-note">'
        "Reference alignment only. This mapping does not establish "
        "compliance or certification."
        "</p>"
        "</div>"
    )


def _render_compliance_summary(
    findings: list[Finding],
) -> str:
    mapped_findings = [
        finding
        for finding in findings
        if finding.compliance
    ]

    frameworks: set[str] = set()
    mapping_count = 0

    for finding in mapped_findings:
        mapping_count += len(finding.compliance)

        for control in finding.compliance:
            frameworks.add(
                _compliance_framework_name(control)
            )

    framework_order = [
        "CIS Controls v8.1",
        "NIST CSF 2.0",
        "Other",
    ]

    ordered_frameworks = [
        framework
        for framework in framework_order
        if framework in frameworks
    ]

    framework_badges = "".join(
        (
            '<span class="framework-badge">'
            f'{_escape(framework)}'
            "</span>"
        )
        for framework in ordered_frameworks
    )

    if not mapped_findings:
        return (
            '<div class="compliance-summary-empty">'
            "No compliance reference mappings are available."
            "</div>"
        )

    return (
        '<div class="compliance-summary-card">'
        '<div class="compliance-summary-metrics">'
        '<div><strong>'
        f'{len(mapped_findings)}'
        '</strong><span>Mapped findings</span></div>'
        '<div><strong>'
        f'{mapping_count}'
        '</strong><span>Control references</span></div>'
        '<div><strong>'
        f'{len(ordered_frameworks)}'
        '</strong><span>Frameworks</span></div>'
        "</div>"
        '<div class="framework-badges">'
        f'{framework_badges}'
        "</div>"
        '<p class="compliance-summary-note">'
        f'{_escape(COMPLIANCE_DISCLAIMER)}'
        "</p>"
        "</div>"
    )




def _render_history_items(
    items: list[dict],
    empty_message: str,
) -> str:
    if not items:
        return (
            '<li class="history-empty">'
            f'{_escape(empty_message)}'
            "</li>"
        )

    rendered: list[str] = []

    for item in items[:6]:
        rendered.append(
            (
                '<li class="history-item">'
                f'<span class="history-check-id">'
                f'{_escape(item.get("check_id", "UNKNOWN"))}'
                "</span>"
                "<div>"
                f'<strong>{_escape(item.get("title", "Unknown finding"))}'
                "</strong>"
                f'<small>{_escape(item.get("status", "unknown").upper())}'
                "</small>"
                "</div>"
                "</li>"
            )
        )

    if len(items) > 6:
        rendered.append(
            (
                '<li class="history-more">'
                f'Plus {len(items) - 6} additional item(s).'
                "</li>"
            )
        )

    return "".join(rendered)


def _render_history_comparison(
    comparison: dict | None,
) -> str:
    if not comparison or not comparison.get(
        "available"
    ):
        return (
            '<div class="history-unavailable">'
            "<strong>Baseline scan established</strong>"
            "<p>No earlier valid report was available. "
            "The next scan can be compared with this result.</p>"
            "</div>"
        )

    score_change = comparison.get(
        "score_change"
    )

    if isinstance(score_change, int):
        score_change_text = (
            f"+{score_change}"
            if score_change > 0
            else str(score_change)
        )
    else:
        score_change_text = "N/A"

    risk_text = (
        f'{comparison.get("previous_risk_level", "Unknown")} '
        f'→ {comparison.get("current_risk_level", "Unknown")}'
    )

    return (
        '<div class="history-comparison">'
        '<div class="history-score-grid">'
        '<div><span>Previous Score</span><strong>'
        f'{_escape(comparison.get("previous_score", "N/A"))}'
        '</strong></div>'
        '<div><span>Current Score</span><strong>'
        f'{_escape(comparison.get("current_score", "N/A"))}'
        '</strong></div>'
        '<div><span>Score Change</span><strong>'
        f'{_escape(score_change_text)}'
        '</strong></div>'
        '<div><span>Risk Change</span><strong class="history-risk">'
        f'{_escape(risk_text)}'
        '</strong></div>'
        "</div>"
        '<div class="history-groups">'
        '<section class="history-group history-fixed">'
        '<h3>Fixed</h3>'
        f'<span class="history-count">{comparison.get("fixed_count", 0)}</span>'
        '<ul>'
        f'{_render_history_items(comparison.get("fixed_findings", []), "No findings were fixed.")}'
        "</ul>"
        "</section>"
        '<section class="history-group history-new">'
        '<h3>New Issues</h3>'
        f'<span class="history-count">{comparison.get("new_count", 0)}</span>'
        '<ul>'
        f'{_render_history_items(comparison.get("new_findings", []), "No new issues were detected.")}'
        "</ul>"
        "</section>"
        '<section class="history-group history-unchanged">'
        '<h3>Unchanged</h3>'
        f'<span class="history-count">{comparison.get("unchanged_count", 0)}</span>'
        '<ul>'
        f'{_render_history_items(comparison.get("unchanged_findings", []), "No unchanged findings.")}'
        "</ul>"
        "</section>"
        "</div>"
        '<p class="history-source">'
        "Compared with: "
        f'{_escape(comparison.get("previous_report", "Unknown report"))}'
        "</p>"
        "</div>"
    )


def _render_finding(finding: Finding) -> str:
    why_it_matters = (
        finding.why_it_matters
        or "No additional risk context was provided."
    )

    recommendation = (
        finding.recommendation
        or "No remediation action is currently required."
    )

    return f"""
<article class="finding finding-{_escape(finding.status)}">

    <div class="finding-header">
        <div>
            <div class="check-id">{_escape(finding.check_id)}</div>
            <h3>{_escape(finding.title)}</h3>
        </div>

        <div class="finding-tags">
            <span class="severity">
                {_escape(finding.severity.upper())}
            </span>
            {_status_badge(finding.status)}
        </div>
    </div>

    <p class="finding-summary">
        {_escape(finding.summary)}
    </p>

    <div class="detail-grid">
        <div class="detail-box">
            <h4>Why this matters</h4>
            <p>{_escape(why_it_matters)}</p>
        </div>

        <div class="detail-box">
            <h4>Recommendation</h4>
            <p>{_escape(recommendation)}</p>
        </div>
    </div>

    {_render_compliance(finding.compliance)}

    <details>
        <summary>Evidence and technical details</summary>
        {_render_evidence(finding.evidence)}
        {_render_commands(finding.remediation_commands)}
        {_render_references(finding.references)}
    </details>

</article>
"""


def _action_priority(finding: Finding) -> tuple[int, int, str]:
    status_order = {
        "fail": 0,
        "unknown": 1,
        "review": 2,
        "pass": 3,
        "not_applicable": 4,
    }

    severity_order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4,
    }

    return (
        status_order.get(finding.status, 9),
        severity_order.get(finding.severity, 9),
        finding.check_id,
    )




def _priority_bucket(finding: Finding) -> str | None:
    status = str(finding.status).lower()
    severity = str(finding.severity).lower()

    if status == "fail" and severity in {"critical", "high"}:
        return "fix_now"

    if status == "fail":
        return "fix_soon"

    if status == "review" and severity in {
        "critical",
        "high",
        "medium",
    }:
        return "fix_soon"

    if status in {"review", "unknown"}:
        return "monitor"

    return None




def _projected_scores(
    findings: list[Finding],
) -> tuple[int, int]:
    fix_now_ids: set[str] = set()
    fix_soon_ids: set[str] = set()

    for finding in findings:
        bucket = _priority_bucket(finding)

        if bucket == "fix_now":
            fix_now_ids.add(finding.check_id)
        elif bucket == "fix_soon":
            fix_soon_ids.add(finding.check_id)

    after_fix_now = [
        replace(finding, status="pass")
        if finding.check_id in fix_now_ids
        else finding
        for finding in findings
    ]

    after_fix_soon = [
        replace(finding, status="pass")
        if (
            finding.check_id in fix_now_ids
            or finding.check_id in fix_soon_ids
        )
        else finding
        for finding in findings
    ]

    raw_fix_now_score = calculate_score(
        after_fix_now
    ).score

    raw_fix_soon_score = calculate_score(
        after_fix_soon
    ).score

    # Avoid presenting a hypothetical perfect score. A projection cannot
    # account for every operational, environmental, or future security risk.
    projected_fix_now = (
        98
        if raw_fix_now_score == 100
        else raw_fix_now_score
    )

    projected_fix_soon = (
        98
        if raw_fix_soon_score == 100
        else raw_fix_soon_score
    )

    return projected_fix_now, projected_fix_soon




def _render_executive_action_brief(
    findings: list[Finding],
) -> str:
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

    ordered = sorted(
        findings,
        key=lambda finding: (
            severity_order.get(
                str(finding.severity).lower(),
                99,
            ),
            status_order.get(
                str(finding.status).lower(),
                99,
            ),
            str(finding.check_id),
        ),
    )

    top_risks = [
        finding
        for finding in ordered
        if _priority_bucket(finding) == "fix_now"
    ][:4]

    quick_wins = [
        finding
        for finding in ordered
        if (
            _priority_bucket(finding) == "fix_soon"
            and str(finding.status).lower() == "fail"
        )
    ][:4]

    validation_items = [
        finding
        for finding in ordered
        if _priority_bucket(finding) == "monitor"
    ][:4]

    def render_items(
        items: list[Finding],
        empty_text: str,
    ) -> str:
        if not items:
            return (
                '<li class="brief-empty">'
                f'{_escape(empty_text)}'
                "</li>"
            )

        rendered: list[str] = []

        for finding in items:
            rendered.append(
                (
                    '<li class="brief-item">'
                    '<div class="brief-item-heading">'
                    f'<span class="brief-check-id">'
                    f'{_escape(finding.check_id)}</span>'
                    f'<span class="brief-status '
                    f'brief-status-{_escape(str(finding.status).lower())}">'
                    f'{_escape(str(finding.status).upper())}</span>'
                    "</div>"
                    f'<strong>{_escape(finding.title)}</strong>'
                    f'<p>{_escape(finding.summary)}</p>'
                    "</li>"
                )
            )

        return "".join(rendered)

    sections = (
        (
            "top-risks",
            "Top Risks",
            "Highest-priority failed controls requiring immediate attention.",
            top_risks,
            "No immediate high-risk failures were detected.",
        ),
        (
            "quick-wins",
            "Quick Wins",
            "Important failed controls that can be planned after urgent risks.",
            quick_wins,
            "No additional failed controls were identified.",
        ),
        (
            "validation",
            "Validate and Monitor",
            "Review these findings against the system role and approved design.",
            validation_items,
            "No validation items were identified.",
        ),
    )

    cards: list[str] = []

    for css_name, title, description, items, empty_text in sections:
        cards.append(
            (
                f'<section class="brief-card brief-{css_name}">'
                f"<h3>{_escape(title)}</h3>"
                f'<p class="brief-description">'
                f'{_escape(description)}</p>'
                f'<ul class="brief-list">'
                f'{render_items(items, empty_text)}'
                "</ul>"
                "</section>"
            )
        )

    return "".join(cards)


def _render_priority_groups(
    findings: list[Finding],
) -> str:
    groups: dict[str, list[Finding]] = {
        "fix_now": [],
        "fix_soon": [],
        "monitor": [],
    }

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

    for finding in findings:
        bucket = _priority_bucket(finding)

        if bucket is not None:
            groups[bucket].append(finding)

    for items in groups.values():
        items.sort(
            key=lambda finding: (
                severity_order.get(
                    str(finding.severity).lower(),
                    99,
                ),
                status_order.get(
                    str(finding.status).lower(),
                    99,
                ),
                str(finding.check_id),
            )
        )

    definitions = (
        (
            "fix_now",
            "Fix Now",
            "Address failed critical and high-risk controls first.",
        ),
        (
            "fix_soon",
            "Fix Soon",
            "Plan remediation for remaining failures and important reviews.",
        ),
        (
            "monitor",
            "Monitor",
            "Validate review and unknown findings against the host role.",
        ),
    )

    cards: list[str] = []

    for key, title, description in definitions:
        items = groups[key]
        item_html: list[str] = []

        for finding in items[:8]:
            item_html.append(
                (
                    '<li class="priority-item">'
                    '<div class="priority-item-header">'
                    f'<span class="priority-check-id">'
                    f'{_escape(finding.check_id)}</span>'
                    f'<span class="priority-severity '
                    f'priority-severity-{_escape(str(finding.severity).lower())}">'
                    f'{_escape(str(finding.severity).upper())}</span>'
                    "</div>"
                    f'<strong>{_escape(finding.title)}</strong>'
                    f'<p>{_escape(finding.summary)}</p>'
                    "</li>"
                )
            )

        if len(items) > 8:
            item_html.append(
                (
                    '<li class="priority-more">'
                    f'Plus {len(items) - 8} additional item(s) '
                    "in the detailed findings section."
                    "</li>"
                )
            )

        if not item_html:
            item_html.append(
                '<li class="priority-empty">No items in this category.</li>'
            )

        cards.append(
            (
                f'<section class="priority-card priority-{key}">'
                '<div class="priority-card-heading">'
                f"<h3>{_escape(title)}</h3>"
                f'<span class="priority-count">{len(items)}</span>'
                "</div>"
                f'<p class="priority-description">{_escape(description)}</p>'
                f'<ul class="priority-list">{"".join(item_html)}</ul>'
                "</section>"
            )
        )

    return "".join(cards)


def _render_top_actions(findings: list[Finding]) -> str:
    actionable = [
        finding
        for finding in findings
        if finding.status in {"fail", "unknown", "review"}
    ]

    actionable.sort(key=_action_priority)
    actionable = actionable[:5]

    if not actionable:
        return (
            '<div class="action">'
            '<div class="action-number">✓</div>'
            '<div class="action-content">'
            "<strong>No priority actions detected</strong>"
            "<span>Continue monitoring and repeat the assessment regularly.</span>"
            "</div>"
            "</div>"
        )

    rendered: list[str] = []

    for index, finding in enumerate(actionable, start=1):
        rendered.append(
            '<div class="action">'
            f'<div class="action-number">{index}</div>'
            '<div class="action-content">'
            f"<strong>{_escape(finding.title)}</strong>"
            f"<span>{_escape(finding.severity.upper())} | "
            f"{_escape(finding.recommendation)}</span>"
            "</div>"
            "</div>"
        )

    return "".join(rendered)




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


def _score_color(score: int) -> str:
    if score >= 90:
        return "#16a34a"

    if score >= 75:
        return "#f59e0b"

    if score >= 50:
        return "#ea580c"

    return "#dc2626"




def _render_security_verdict(
    findings: list[Finding],
    score: ScoreResult,
) -> str:
    failed = [
        finding
        for finding in findings
        if finding.status == "fail"
    ]

    high_failures = [
        finding
        for finding in failed
        if finding.severity in {"critical", "high"}
    ]

    review_findings = [
        finding
        for finding in findings
        if finding.status in {"review", "unknown"}
    ]

    if score.score >= 90 and not high_failures:
        verdict_title = "Strong security posture"
        verdict_class = "strong"
        verdict_text = (
            "The system meets the current NextGenAlert baseline with no "
            "failed critical or high-severity controls. Continue normal "
            "change management, patching, and monitoring."
        )
        suitable = [
            "Development and testing",
            "Internal business workloads",
            "Production use after application-specific validation",
        ]
        cautions = [
            "Confirm network and application-specific requirements",
            "Validate backup, recovery, and monitoring controls",
            "Review remaining manual and informational findings",
        ]

    elif score.score >= 75 and not high_failures:
        verdict_title = "Generally acceptable with remediation"
        verdict_class = "moderate"
        verdict_text = (
            "The system has a generally acceptable baseline, but remaining "
            "failed or review findings should be addressed before handling "
            "sensitive or externally exposed workloads."
        )
        suitable = [
            "Development and testing",
            "Internal workloads with compensating controls",
            "Staged deployment after documented review",
        ]
        cautions = [
            "Internet-facing production without additional validation",
            "Sensitive workloads before failed controls are corrected",
            "Regulated use without a full compliance assessment",
        ]

    elif score.score >= 50:
        verdict_title = "Remediation required before production"
        verdict_class = "high"
        verdict_text = (
            "The system has meaningful hardening gaps. It may be appropriate "
            "for laboratory, development, or controlled internal use, but "
            "failed controls should be remediated before production exposure."
        )
        suitable = [
            "Home lab or security lab",
            "Development and functional testing",
            "Controlled internal evaluation",
        ]
        cautions = [
            "Internet-facing production",
            "Sensitive or confidential workloads",
            "Regulated environments without further assessment",
        ]

    else:
        verdict_title = "Immediate security remediation required"
        verdict_class = "critical"
        verdict_text = (
            "The current baseline contains substantial security weaknesses. "
            "Do not rely on this system for production or sensitive workloads "
            "until the highest-priority failed controls are corrected and "
            "validated through a new scan."
        )
        suitable = [
            "Isolated laboratory use",
            "Remediation testing",
            "Non-sensitive troubleshooting",
        ]
        cautions = [
            "Production deployment",
            "Internet-facing services",
            "Sensitive, confidential, or regulated workloads",
        ]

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

    priority_findings = sorted(
        [
            finding
            for finding in findings
            if finding.status in {"fail", "review", "unknown"}
        ],
        key=lambda finding: (
            status_order.get(finding.status, 99),
            severity_order.get(finding.severity, 99),
            finding.check_id,
        ),
    )[:5]

    suitable_html = "".join(
        (
            '<li><span class="verdict-symbol verdict-yes">✓</span>'
            f'{_escape(item)}</li>'
        )
        for item in suitable
    )

    caution_html = "".join(
        (
            '<li><span class="verdict-symbol verdict-no">!</span>'
            f'{_escape(item)}</li>'
        )
        for item in cautions
    )

    priority_html = "".join(
        (
            '<li>'
            f'<span class="verdict-check-id">{_escape(finding.check_id)}</span>'
            '<div>'
            f'<strong>{_escape(finding.title)}</strong>'
            f'<small>{_escape(finding.status.upper())} · '
            f'{_escape(finding.severity.upper())}</small>'
            "</div>"
            "</li>"
        )
        for finding in priority_findings
    )

    if not priority_html:
        priority_html = (
            '<li class="verdict-empty">'
            "No immediate remediation priorities were identified."
            "</li>"
        )

    return (
        f'<div class="security-verdict verdict-{verdict_class}">'
        '<div class="verdict-header">'
        '<div>'
        '<span class="verdict-eyebrow">Current deployment guidance</span>'
        f'<h3>{_escape(verdict_title)}</h3>'
        "</div>"
        f'<span class="verdict-score">{score.score}/100</span>'
        "</div>"
        f'<p class="verdict-summary">{_escape(verdict_text)}</p>'
        '<div class="verdict-grid">'
        '<section>'
        "<h4>Appropriate current uses</h4>"
        f'<ul class="verdict-list">{suitable_html}</ul>'
        "</section>"
        '<section>'
        "<h4>Use caution before</h4>"
        f'<ul class="verdict-list">{caution_html}</ul>'
        "</section>"
        '<section class="verdict-priorities">'
        "<h4>Top priorities</h4>"
        f'<ul>{priority_html}</ul>'
        "</section>"
        "</div>"
        '<p class="verdict-disclaimer">'
        "This is configuration-based deployment guidance, not a guarantee "
        "of security, penetration-test result, or compliance determination."
        "</p>"
        "</div>"
    )


def build_html(
    result: ScanResult,
    score: ScoreResult,
    comparison: dict | None = None,
) -> str:
    template = Template(
        TEMPLATE_PATH.read_text(
            encoding="utf-8",
        )
    )

    report_css = CSS_PATH.read_text(
        encoding="utf-8",
    )

    status = score.status_counts
    severity = score.severity_counts

    projected_fix_now, projected_fix_soon = _projected_scores(
        result.findings
    )

    findings_html = "".join(
        _render_finding(finding)
        for finding in result.findings
    )

    values = {
        "PRODUCT_NAME": _escape(__product_name__),
        "VERSION": _escape(__version__),
        "DEVELOPER": _escape(__author__),
        "REPORT_CSS": report_css,
        "SECURITY_SCORE": str(score.score),
        "SECURITY_GRADE": _security_grade(score.score),
        "PROJECTED_FIX_NOW_SCORE": str(projected_fix_now),
        "PROJECTED_FIX_SOON_SCORE": str(projected_fix_soon),
        "PROJECTED_FIX_NOW_GAIN": str(
            max(0, projected_fix_now - score.score)
        ),
        "PROJECTED_FIX_SOON_GAIN": str(
            max(0, projected_fix_soon - projected_fix_now)
        ),
        "SCORE_COLOR": _score_color(score.score),
        "RISK_LEVEL": _escape(score.risk_level),
        "PASS_COUNT": str(status["pass"]),
        "FAIL_COUNT": str(status["fail"]),
        "REVIEW_COUNT": str(status["review"]),
        "UNKNOWN_COUNT": str(status["unknown"]),
        "TOTAL_FINDINGS": str(len(result.findings)),
        "CRITICAL_COUNT": str(severity["critical"]),
        "HIGH_COUNT": str(severity["high"]),
        "MEDIUM_COUNT": str(severity["medium"]),
        "LOW_COUNT": str(severity["low"]),
        "DISTRIBUTION_NAME": _escape(result.distribution.name),
        "HOSTNAME": _escape(socket.gethostname()),
        "KERNEL": _escape(platform.release()),
        "ROOT_MODE": "Yes" if result.running_as_root else "No",
        "GENERATED_AT": _escape(result.generated_at),
        "EXECUTIVE_ACTION_BRIEF_HTML": (
            _render_executive_action_brief(result.findings)
        ),
        "PRIORITY_GROUPS_HTML": _render_priority_groups(
            result.findings
        ),
        "TOP_ACTIONS_HTML": _render_top_actions(result.findings),
        "COMPLIANCE_SUMMARY_HTML": _render_compliance_summary(
            result.findings
        ),
        "SECURITY_VERDICT_HTML": _render_security_verdict(
            result.findings,
            score,
        ),
        "COMPLIANCE_DISCLAIMER": _escape(
            COMPLIANCE_DISCLAIMER
        ),
        "HISTORY_COMPARISON_HTML": (
            _render_history_comparison(comparison)
        ),
        "FINDINGS_HTML": findings_html,
    }

    return template.safe_substitute(values)


def write_html_report(
    result: ScanResult,
    report_directory: Path,
    comparison: dict | None = None,
) -> Path:
    score = calculate_score(result.findings)
    report_path = report_directory / "report.html"

    report_path.write_text(
        build_html(
            result,
            score,
            comparison=comparison,
        ),
        encoding="utf-8",
    )

    set_real_user_ownership(report_path)

    return report_path
