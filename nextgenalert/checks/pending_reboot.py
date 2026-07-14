from __future__ import annotations

from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class PendingRebootCheck(SecurityCheck):
    check_id = "SYS-002"
    title = "Pending system reboot"
    category = "System Health"
    default_severity = "medium"
    requires_root = False

    REBOOT_REQUIRED = Path("/var/run/reboot-required")
    REBOOT_PACKAGES = Path("/var/run/reboot-required.pkgs")

    def run(self, distro: DistributionInfo) -> Finding:
        if distro.family == "debian":
            return self._check_debian(distro)

        if distro.family == "rhel":
            return self._check_rhel(distro)

        return self._unknown_platform(distro)

    def _check_debian(
        self,
        distro: DistributionInfo,
    ) -> Finding:
        reboot_required = self.REBOOT_REQUIRED.exists()
        packages = self._read_reboot_packages()

        evidence: list[dict[str, str]] = [
            {
                "method": "reboot-required marker",
                "marker_file": str(self.REBOOT_REQUIRED),
                "marker_exists": str(reboot_required).lower(),
                "package_file": str(self.REBOOT_PACKAGES),
                "package_file_exists": str(
                    self.REBOOT_PACKAGES.exists()
                ).lower(),
                "triggering_package_count": str(len(packages)),
                "triggering_packages": (
                    ", ".join(packages)
                    if packages
                    else "none_or_unavailable"
                ),
            }
        ]

        if reboot_required:
            package_text = (
                f" Triggering package(s): {', '.join(packages[:15])}."
                if packages
                else ""
            )

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "The system reports that a reboot is required to "
                    f"complete installed updates.{package_text}"
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Schedule a controlled reboot after confirming service "
                    "dependencies, maintenance approval, and rollback readiness."
                ),
                remediation_commands=[
                    "cat /var/run/reboot-required",
                    "cat /var/run/reboot-required.pkgs 2>/dev/null",
                    "sudo systemctl reboot",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="medium",
            summary="No pending reboot requirement was detected.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate reboot is required. Continue checking after "
                "kernel, firmware, libc, and security updates."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _check_rhel(
        self,
        distro: DistributionInfo,
    ) -> Finding:
        if not command_exists("needs-restarting"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary=(
                    "Pending reboot status could not be determined because "
                    "needs-restarting is unavailable."
                ),
                evidence=[
                    {
                        "method": "needs-restarting -r",
                        "command_available": "false",
                    }
                ],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Install the appropriate DNF utilities package or verify "
                    "the reboot requirement manually."
                ),
                remediation_commands=[
                    "sudo dnf install dnf-utils",
                    "sudo needs-restarting -r",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            ["needs-restarting", "-r"],
            timeout=30,
        )

        output = result.combined_output.strip()

        evidence = [
            {
                "method": "needs-restarting -r",
                "return_code": str(result.return_code),
                "output": output or "No output returned.",
            }
        ]

        if result.return_code == 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="medium",
                summary="No pending reboot requirement was detected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No immediate reboot is required. Continue checking after "
                    "kernel and critical system-library updates."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if result.return_code == 1:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "The system reports that a reboot is required to "
                    "complete installed updates."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Schedule a controlled reboot after confirming service "
                    "dependencies, maintenance approval, and rollback readiness."
                ),
                remediation_commands=[
                    "sudo needs-restarting -r",
                    "sudo systemctl reboot",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="medium",
            summary="Pending reboot status could not be determined.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review the recorded command output and verify the reboot "
                "requirement manually."
            ),
            remediation_commands=[
                "sudo needs-restarting -r",
            ],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _read_reboot_packages(self) -> list[str]:
        if not self.REBOOT_PACKAGES.exists():
            return []

        try:
            return [
                line.strip()
                for line in self.REBOOT_PACKAGES.read_text(
                    encoding="utf-8",
                    errors="replace",
                ).splitlines()
                if line.strip()
            ]
        except OSError:
            return []

    def _unknown_platform(
        self,
        distro: DistributionInfo,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="medium",
            summary=(
                "Pending reboot detection is not implemented for this "
                "Linux distribution."
            ),
            evidence=[],
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review the distribution documentation and verify whether "
                "recent updates require a system reboot."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Some kernel, firmware, libc, and security updates do not become "
            "fully effective until the system is rebooted. Delayed reboots can "
            "leave the running system exposed to vulnerabilities that appear "
            "patched in the package database."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "/var/run/reboot-required",
            "needs-restarting(1)",
            "Vendor update and reboot guidance",
        ]
