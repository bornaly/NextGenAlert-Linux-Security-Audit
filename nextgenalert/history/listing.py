from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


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


def _format_generated_at(
    value: object,
) -> str:
    if not value:
        return "Unknown"

    text = str(value)

    try:
        parsed = datetime.fromisoformat(
            text.replace("Z", "+00:00")
        )

        return parsed.strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return text


def list_scan_history(
    report_root: Path,
    limit: int = 15,
) -> int:
    if not report_root.exists():
        print("No report directory was found.")
        print(f"Expected location: {report_root}")
        return 0

    try:
        report_paths = sorted(
            (
                path
                for path in report_root.rglob("report.json")
                if path.is_file()
            ),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )
    except OSError as exc:
        print(f"Unable to read report history: {exc}")
        return 1

    records: list[tuple[Path, dict[str, Any]]] = []

    for report_path in report_paths:
        payload = _load_report(report_path)

        if payload is None:
            continue

        records.append(
            (
                report_path,
                payload,
            )
        )

        if len(records) >= limit:
            break

    if not records:
        print("No valid historical reports were found.")
        return 0

    print("NextGenAlert Scan History")
    print("=" * 78)

    for index, (report_path, payload) in enumerate(
        records,
        start=1,
    ):
        summary = payload.get(
            "summary",
            {},
        )

        failed_findings = summary.get(
            "failed_findings",
            "unknown",
        )

        distribution = payload.get(
            "distribution",
            {},
        )

        if isinstance(distribution, dict):
            distribution_name = distribution.get(
                "name",
                "Unknown Linux",
            )
        else:
            distribution_name = str(distribution)

        html_path = report_path.with_name(
            "report.html"
        )

        print(
            f"{index:>2}. "
            f'{_format_generated_at(payload.get("generated_at"))}'
        )
        print(
            f'    Score: {payload.get("security_score", "N/A")}/100'
            f' | Risk: {payload.get("risk_level", "Unknown")}'
            f" | Failed: {failed_findings}"
        )
        print(
            f"    System: {distribution_name}"
        )
        print(
            f"    JSON: {report_path}"
        )

        if html_path.exists():
            print(
                f"    HTML: {html_path}"
            )

        print()

    print(
        f"Displayed {len(records)} most recent valid report(s)."
    )

    return 0
