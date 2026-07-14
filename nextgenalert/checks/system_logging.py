from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class SystemLoggingCheck(SecurityCheck):
    check_id = "LOG-001"
    title = "System logging service"
    category = "Logging and Monitoring"
    default_severity = "high"
    requires_root = False

    LOGGING_SERVICES = (
        "systemd-journald",
        "rsyslog",
        "syslog-ng",
    )

    def run(self, distro: DistributionInfo) -> Finding:
        if not command_exists("systemctl"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary="systemctl was not detected, so logging services could not be evaluated.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the active logging framework using the init system "
                    "available on this Linux distribution."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        evidence: list[dict[str, str]] = []
        active_services: list[str] = []
        inactive_services: list[str] = []

        for service in self.LOGGING_SERVICES:
            result = run_command(
                ["systemctl", "is-active", service],
                timeout=15,
            )

            state = result.combined_output.strip().lower() or "unknown"

            evidence.append(
                {
                    "service": service,
                    "state": state,
                    "return_code": str(result.return_code),
                }
            )

            if result.return_code == 0 and state == "active":
                active_services.append(service)
            else:
                inactive_services.append(service)

        if active_services:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="high",
                summary=(
                    "Active system logging service(s) detected: "
                    f"{', '.join(active_services)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No immediate remediation is required. Continue reviewing "
                    "log retention, forwarding, access controls, and available disk space."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="fail",
            severity="high",
            summary=(
                "No active supported system logging service was detected. "
                f"Checked: {', '.join(self.LOGGING_SERVICES)}."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Enable journald, rsyslog, syslog-ng, or another approved "
                "logging service and verify that security-relevant events are retained."
            ),
            remediation_commands=self._remediation_commands(distro),
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _remediation_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install rsyslog",
                "sudo systemctl enable --now rsyslog",
                "sudo systemctl status systemd-journald rsyslog",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install rsyslog",
                "sudo systemctl enable --now rsyslog",
                "sudo systemctl status systemd-journald rsyslog",
            ]

        return [
            "systemctl status systemd-journald rsyslog syslog-ng",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "System logs record authentication events, service failures, "
            "security-control activity, configuration changes, and other evidence "
            "needed for monitoring and incident investigation."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "systemd-journald.service(8)",
            "rsyslogd(8)",
            "syslog-ng documentation",
            "CIS Linux Benchmark: System logging",
        ]
