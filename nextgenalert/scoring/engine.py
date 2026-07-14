from __future__ import annotations

from dataclasses import dataclass

from nextgenalert.core.models import Finding


SEVERITY_WEIGHTS = {
    "critical": 10.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 2.0,
    "info": 0.0,
}

STATUS_CREDIT = {
    "pass": 1.00,
    "review": 0.75,
    "unknown": 0.50,
    "fail": 0.00,
    "not_applicable": None,
}

# Backward-compatible alias used by the current JSON report module.
# These values are severity weights, not fixed point deductions.
DEDUCTIONS = SEVERITY_WEIGHTS


@dataclass(frozen=True)
class ScoreResult:
    score: int
    risk_level: str
    deductions: int
    failed_findings: int
    severity_counts: dict[str, int]
    status_counts: dict[str, int]


def _risk_level(score: int) -> str:
    if score >= 90:
        return "Low"

    if score >= 75:
        return "Moderate"

    if score >= 50:
        return "High"

    return "Critical"


def calculate_score(findings: list[Finding]) -> ScoreResult:
    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    status_counts = {
        "pass": 0,
        "fail": 0,
        "review": 0,
        "unknown": 0,
        "not_applicable": 0,
    }

    earned_weight = 0.0
    possible_weight = 0.0
    failed_findings = 0

    for finding in findings:
        severity = str(finding.severity).lower()
        status = str(finding.status).lower()

        if severity not in severity_counts:
            severity = "info"

        if status not in status_counts:
            status = "unknown"

        severity_counts[severity] += 1
        status_counts[status] += 1

        if status == "fail":
            failed_findings += 1

        weight = SEVERITY_WEIGHTS.get(severity, 0.0)
        credit = STATUS_CREDIT.get(status)

        # Informational checks do not influence the score.
        if weight <= 0:
            continue

        # Not-applicable checks are excluded from both numerator
        # and denominator.
        if credit is None:
            continue

        possible_weight += weight
        earned_weight += weight * credit

    if possible_weight <= 0:
        score = 100
    else:
        score = round(
            (earned_weight / possible_weight) * 100
        )

    score = max(0, min(100, score))
    deductions = 100 - score

    return ScoreResult(
        score=score,
        risk_level=_risk_level(score),
        deductions=deductions,
        failed_findings=failed_findings,
        severity_counts=severity_counts,
        status_counts=status_counts,
    )
