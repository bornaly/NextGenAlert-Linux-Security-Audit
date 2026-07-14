from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone

from nextgenalert.compliance.mappings import apply_compliance_mapping
from nextgenalert.core.distribution import DistributionInfo, detect_distribution
from nextgenalert.core.loader import discover_checks
from nextgenalert.core.models import Finding


@dataclass
class ScanResult:
    generated_at: str
    distribution: DistributionInfo
    running_as_root: bool
    findings: list[Finding]


def run_scan() -> ScanResult:
    distro = detect_distribution()
    checks = discover_checks()
    findings: list[Finding] = []

    for check in checks:
        try:
            finding = check.run(distro)
        except Exception as exc:
            finding = Finding(
                check_id=getattr(check, "check_id", "UNKNOWN"),
                title=getattr(check, "title", check.__class__.__name__),
                category=getattr(check, "category", "Unknown"),
                status="unknown",
                severity="info",
                summary=f"Check failed unexpectedly: {exc}",
                evidence=[],
                why_it_matters=(
                    "Unexpected check failures may prevent complete security coverage."
                ),
                recommendation=(
                    "Review the error and verify required commands and permissions."
                ),
                references=[],
                requires_root=getattr(check, "requires_root", False),
                distribution_family="all",
            )

        finding = apply_compliance_mapping(finding)
        findings.append(finding)

    return ScanResult(
        generated_at=datetime.now(timezone.utc).isoformat(),
        distribution=distro,
        running_as_root=os.geteuid() == 0,
        findings=findings,
    )
