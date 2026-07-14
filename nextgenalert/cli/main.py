from __future__ import annotations

import argparse

from nextgenalert import __author__, __product_name__, __version__
from nextgenalert.config.manager import display_config, load_config
from nextgenalert.core.doctor import run_doctor
from nextgenalert.core.engine import run_scan
from nextgenalert.history.listing import list_scan_history
from nextgenalert.history.comparison import (
    compare_with_previous,
    find_previous_report,
)
from nextgenalert.reports.html_report import write_html_report
from nextgenalert.reports.pdf_report import write_pdf_report
from nextgenalert.reports.json_report import (
    create_report_directory,
    write_json_report,
)
from nextgenalert.scoring.engine import calculate_score


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nextgenalert",
        description="NextGenAlert Linux Security Audit",
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("scan", help="Run a Linux security audit")
    subparsers.add_parser("report", help="Open the latest report")
    subparsers.add_parser("history", help="List previous reports")
    subparsers.add_parser("doctor", help="Check system compatibility")
    subparsers.add_parser("config", help="Display configuration")
    subparsers.add_parser("version", help="Display version information")

    return parser


def show_version() -> None:
    print(f"{__product_name__} {__version__}")
    print(f"Developer: {__author__}")


def run_scan_command() -> int:
    print("NextGenAlert Linux Security Audit")
    print("=" * 55)
    print("Starting security scan...")

    config = load_config()
    previous_report = find_previous_report(
        config.report_directory
    )

    result = run_scan()
    score = calculate_score(result.findings)

    comparison = compare_with_previous(
        previous_report,
        result,
        score,
    )

    report_directory = create_report_directory()

    json_path = write_json_report(
        result,
        report_directory=report_directory,
        comparison=comparison,
    )

    html_path = write_html_report(
        result,
        report_directory=report_directory,
        comparison=comparison,
    )

    pdf_result = write_pdf_report(
        result=result,
        score=score,
        report_directory=report_directory,
        comparison=comparison,
    )

    print()
    print(f"Distribution   : {result.distribution.name}")
    print(f"Root mode      : {'Yes' if result.running_as_root else 'No'}")
    print(f"Checks run     : {len(result.findings)}")
    print(f"Security score : {score.score}/100")
    print(f"Risk level     : {score.risk_level}")
    print(f"Failed checks  : {score.failed_findings}")

    if comparison.get("available"):
        score_change = comparison.get("score_change")

        if isinstance(score_change, int):
            score_change_text = (
                f"+{score_change}"
                if score_change > 0
                else str(score_change)
            )
        else:
            score_change_text = "N/A"

        print(f"Score change   : {score_change_text}")
        print(
            "History         : "
            f'{comparison.get("fixed_count", 0)} fixed, '
            f'{comparison.get("new_count", 0)} new, '
            f'{comparison.get("unchanged_count", 0)} unchanged'
        )
    else:
        print("History         : Baseline scan established")

    print(f"HTML report    : {html_path}")
    print(f"JSON report    : {json_path}")

    if pdf_result.successful:
        print(f"PDF report     : {pdf_result.path}")
    else:
        print("PDF report     : Not generated")
        print(f"PDF warning    : {pdf_result.error}")
    print()
    print("Scan completed successfully.")

    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "version":
        show_version()
        return 0

    if args.command == "doctor":
        return run_doctor()

    if args.command == "config":
        display_config()
        return 0

    if args.command == "scan":
        return run_scan_command()

    if args.command == "history":
        config = load_config()

        return list_scan_history(
            config.report_directory
        )

    if args.command is None:
        parser.print_help()
        return 0

    print(f"The '{args.command}' command is not implemented yet.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
