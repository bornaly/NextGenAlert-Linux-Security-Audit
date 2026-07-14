from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from nextgenalert import __author__, __product_name__, __version__
from nextgenalert.compliance.mappings import COMPLIANCE_DISCLAIMER
from nextgenalert.config.manager import (
    load_config,
    set_real_user_ownership,
)
from nextgenalert.core.engine import ScanResult
from nextgenalert.scoring.engine import DEDUCTIONS, calculate_score


def create_report_directory() -> Path:
    config = load_config()
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    config.report_directory.mkdir(parents=True, exist_ok=True)
    set_real_user_ownership(config.report_directory)

    report_directory = config.report_directory / timestamp
    report_directory.mkdir(parents=True, exist_ok=True)
    set_real_user_ownership(report_directory)

    return report_directory


def build_payload(
    result: ScanResult,
    comparison: dict | None = None,
) -> dict:
    score = calculate_score(result.findings)

    return {
        "product": __product_name__,
        "version": __version__,
        "developer": __author__,
        "generated_at": result.generated_at,
        "running_as_root": result.running_as_root,
        "distribution": asdict(result.distribution),
        "security_score": score.score,
        "risk_level": score.risk_level,
        "score_method": {
            "method": "normalized_weighted_percentage",
            "severity_weights": DEDUCTIONS,
            "status_credit": {
                "pass": 1.0,
                "review": 0.75,
                "unknown": 0.5,
                "fail": 0.0,
                "not_applicable": "excluded",
            },
            "informational_findings_affect_score": False,
            "points_lost": score.deductions,
        },
        "history_comparison": (
            comparison
            if comparison is not None
            else {
                "available": False,
                "message": "Historical comparison was not requested.",
            }
        ),
        "summary": {
            "total_findings": len(result.findings),
            "failed_findings": score.failed_findings,
            "total_deductions": score.deductions,
            "status_counts": score.status_counts,
            "severity_counts": score.severity_counts,
        },
        "findings": [
            finding.to_dict()
            for finding in result.findings
        ],
        "compliance_disclaimer": COMPLIANCE_DISCLAIMER,
        "disclaimer": (
            "This report is a point-in-time configuration review. "
            "It is not a penetration test or compliance certification."
        ),
    }


def write_json_report(
    result: ScanResult,
    report_directory: Path | None = None,
    comparison: dict | None = None,
) -> Path:
    if report_directory is None:
        report_directory = create_report_directory()

    report_path = report_directory / "report.json"

    with report_path.open("w", encoding="utf-8") as handle:
        json.dump(
            build_payload(
                result,
                comparison=comparison,
            ),
            handle,
            indent=2,
        )

    set_real_user_ownership(report_path)

    return report_path
