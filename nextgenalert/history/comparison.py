from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from nextgenalert.core.engine import ScanResult
from nextgenalert.scoring.engine import ScoreResult


PROBLEM_STATUSES = {
    "fail",
    "review",
    "unknown",
}


def find_previous_report(
    report_root: Path,
) -> Path | None:
    if not report_root.exists():
        return None

    candidates: list[Path] = []

    try:
        candidates = [
            path
            for path in report_root.rglob("report.json")
            if path.is_file()
        ]
    except OSError:
        return None

    if not candidates:
        return None

    try:
        return max(
            candidates,
            key=lambda path: path.stat().st_mtime,
        )
    except OSError:
        return None


def _load_report(
    path: Path,
) -> dict[str, Any] | None:
    try:
        with path.open(
            "r",
            encoding="utf-8",
        ) as handle:
            payload = json.load(handle)
    except (
        OSError,
        json.JSONDecodeError,
        TypeError,
    ):
        return None

    if not isinstance(payload, dict):
        return None

    return payload


def _finding_summary(
    finding: dict[str, Any],
) -> dict[str, str]:
    return {
        "check_id": str(
            finding.get("check_id", "UNKNOWN")
        ),
        "title": str(
            finding.get("title", "Unknown finding")
        ),
        "status": str(
            finding.get("status", "unknown")
        ),
        "severity": str(
            finding.get("severity", "info")
        ),
        "summary": str(
            finding.get("summary", "")
        ),
    }


def compare_with_previous(
    previous_path: Path | None,
    result: ScanResult,
    current_score: ScoreResult,
) -> dict[str, Any]:
    unavailable = {
        "available": False,
        "previous_report": None,
        "previous_generated_at": None,
        "previous_score": None,
        "current_score": current_score.score,
        "score_change": None,
        "previous_risk_level": None,
        "current_risk_level": current_score.risk_level,
        "risk_changed": False,
        "fixed_count": 0,
        "new_count": 0,
        "unchanged_count": 0,
        "status_changed_count": 0,
        "fixed_findings": [],
        "new_findings": [],
        "unchanged_findings": [],
        "status_changed_findings": [],
        "message": (
            "No valid previous report was available for comparison."
        ),
    }

    if previous_path is None:
        return unavailable

    previous = _load_report(previous_path)

    if previous is None:
        return unavailable

    previous_findings_raw = previous.get(
        "findings",
        [],
    )

    if not isinstance(previous_findings_raw, list):
        return unavailable

    previous_findings = {
        str(item.get("check_id")): item
        for item in previous_findings_raw
        if isinstance(item, dict)
        and item.get("check_id")
    }

    current_findings = {
        finding.check_id: finding.to_dict()
        for finding in result.findings
    }

    fixed: list[dict[str, str]] = []
    new: list[dict[str, str]] = []
    unchanged: list[dict[str, str]] = []
    changed: list[dict[str, str]] = []

    all_check_ids = sorted(
        set(previous_findings)
        | set(current_findings)
    )

    for check_id in all_check_ids:
        old = previous_findings.get(check_id)
        current = current_findings.get(check_id)

        if old is None and current is not None:
            current_status = str(
                current.get("status", "unknown")
            )

            if current_status in PROBLEM_STATUSES:
                new.append(
                    _finding_summary(current)
                )

            continue

        if current is None or old is None:
            continue

        old_status = str(
            old.get("status", "unknown")
        ).lower()

        current_status = str(
            current.get("status", "unknown")
        ).lower()

        if (
            old_status in PROBLEM_STATUSES
            and current_status
            not in PROBLEM_STATUSES
        ):
            item = _finding_summary(current)
            item["previous_status"] = old_status
            fixed.append(item)
            continue

        if (
            old_status not in PROBLEM_STATUSES
            and current_status
            in PROBLEM_STATUSES
        ):
            item = _finding_summary(current)
            item["previous_status"] = old_status
            new.append(item)
            continue

        if old_status == current_status:
            unchanged.append(
                _finding_summary(current)
            )
            continue

        item = _finding_summary(current)
        item["previous_status"] = old_status
        changed.append(item)

    previous_score_value = previous.get(
        "security_score"
    )

    try:
        previous_score = int(
            previous_score_value
        )
    except (TypeError, ValueError):
        previous_score = None

    previous_risk = previous.get(
        "risk_level"
    )

    score_change = (
        current_score.score - previous_score
        if previous_score is not None
        else None
    )

    return {
        "available": True,
        "previous_report": str(previous_path),
        "previous_generated_at": previous.get(
            "generated_at"
        ),
        "previous_score": previous_score,
        "current_score": current_score.score,
        "score_change": score_change,
        "previous_risk_level": previous_risk,
        "current_risk_level": current_score.risk_level,
        "risk_changed": (
            previous_risk is not None
            and previous_risk
            != current_score.risk_level
        ),
        "fixed_count": len(fixed),
        "new_count": len(new),
        "unchanged_count": len(unchanged),
        "status_changed_count": len(changed),
        "fixed_findings": fixed,
        "new_findings": new,
        "unchanged_findings": unchanged,
        "status_changed_findings": changed,
        "message": (
            "Historical comparison completed successfully."
        ),
    }
