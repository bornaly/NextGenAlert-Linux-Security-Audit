from __future__ import annotations

import shutil
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class RootFilesystemUsageCheck(SecurityCheck):
    check_id = "SYS-001"
    title = "Root filesystem usage"
    category = "System Health"
    default_severity = "high"
    requires_root = False

    ROOT_PATH = Path("/")

    WARNING_PERCENT = 80
    HIGH_PERCENT = 90
    CRITICAL_PERCENT = 95

    def run(self, distro: DistributionInfo) -> Finding:
        try:
            usage = shutil.disk_usage(self.ROOT_PATH)
        except OSError as exc:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary="Root filesystem usage could not be determined.",
                evidence=[
                    {
                        "path": str(self.ROOT_PATH),
                        "error": str(exc),
                    }
                ],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review filesystem availability and inspect root "
                    "filesystem usage manually."
                ),
                remediation_commands=[
                    "df -h /",
                    "sudo du -xhd1 / | sort -h",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        total_bytes = usage.total
        used_bytes = usage.used
        free_bytes = usage.free

        used_percent = (
            round((used_bytes / total_bytes) * 100, 1)
            if total_bytes > 0
            else 0.0
        )

        free_gib = free_bytes / (1024 ** 3)
        used_gib = used_bytes / (1024 ** 3)
        total_gib = total_bytes / (1024 ** 3)

        evidence = [
            {
                "path": str(self.ROOT_PATH),
                "total_gib": f"{total_gib:.2f}",
                "used_gib": f"{used_gib:.2f}",
                "free_gib": f"{free_gib:.2f}",
                "used_percent": f"{used_percent:.1f}",
                "warning_threshold_percent": str(self.WARNING_PERCENT),
                "high_threshold_percent": str(self.HIGH_PERCENT),
                "critical_threshold_percent": str(
                    self.CRITICAL_PERCENT
                ),
            }
        ]

        if used_percent >= self.CRITICAL_PERCENT:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="critical",
                summary=(
                    f"The root filesystem is {used_percent:.1f}% full, "
                    f"with approximately {free_gib:.2f} GiB free."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Free space immediately. Identify large files, logs, "
                    "package caches, deleted-but-open files, and unexpected "
                    "filesystem growth before services fail."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if used_percent >= self.HIGH_PERCENT:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=(
                    f"The root filesystem is {used_percent:.1f}% full, "
                    f"with approximately {free_gib:.2f} GiB free."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Investigate filesystem growth and reclaim space before "
                    "usage reaches a critical level."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if used_percent >= self.WARNING_PERCENT:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    f"The root filesystem is {used_percent:.1f}% full, "
                    f"with approximately {free_gib:.2f} GiB free."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review filesystem growth, retention settings, package "
                    "caches, and application data before available space "
                    "becomes constrained."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="high",
            summary=(
                f"The root filesystem is {used_percent:.1f}% used, "
                f"with approximately {free_gib:.2f} GiB free."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "filesystem growth and retention."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            "df -h /",
            "sudo du -xhd1 / | sort -h",
            "sudo journalctl --disk-usage",
            "sudo lsof +L1",
            "sudo find /var/log -type f -size +100M -ls",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "A full root filesystem can prevent logs from being written, "
            "interrupt package updates, stop databases and applications, "
            "cause authentication failures, and make the system unstable."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "df(1)",
            "du(1)",
            "lsof(8)",
            "journalctl(1)",
        ]
