from __future__ import annotations

from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class LogRotationCheck(SecurityCheck):
    check_id = "LOG-003"
    title = "Log rotation configuration"
    category = "Logging and Monitoring"
    default_severity = "medium"
    requires_root = True

    LOGROTATE_CONFIG = Path("/etc/logrotate.conf")
    LOGROTATE_DIRECTORY = Path("/etc/logrotate.d")

    def run(self, distro: DistributionInfo) -> Finding:
        logrotate_available = command_exists("logrotate")

        evidence: list[dict[str, str]] = [
            {
                "logrotate_available": str(logrotate_available).lower(),
                "main_config": str(self.LOGROTATE_CONFIG),
                "main_config_exists": str(
                    self.LOGROTATE_CONFIG.exists()
                ).lower(),
                "include_directory": str(self.LOGROTATE_DIRECTORY),
                "include_directory_exists": str(
                    self.LOGROTATE_DIRECTORY.is_dir()
                ).lower(),
            }
        ]

        if not logrotate_available:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary="The logrotate utility was not detected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Install and configure logrotate or confirm another "
                    "approved log-retention mechanism is in place."
                ),
                remediation_commands=self._install_commands(distro),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if not self.LOGROTATE_CONFIG.exists():
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary="/etc/logrotate.conf was not found.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the logrotate installation and restore or create "
                    "an approved configuration."
                ),
                remediation_commands=self._install_commands(distro),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            [
                "logrotate",
                "--debug",
                str(self.LOGROTATE_CONFIG),
            ],
            timeout=45,
        )

        output = result.combined_output

        configuration_files = self._count_configuration_files()

        evidence.append(
            {
                "command": "logrotate --debug /etc/logrotate.conf",
                "return_code": str(result.return_code),
                "configuration_files_detected": str(
                    configuration_files
                ),
                "output_summary": self._summarize_output(output),
            }
        )

        if result.return_code != 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=(
                    "The logrotate configuration contains an error or could "
                    "not be parsed successfully."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the recorded logrotate output and correct invalid "
                    "or unreadable configuration files."
                ),
                remediation_commands=[
                    "sudo logrotate --debug /etc/logrotate.conf",
                    "sudo logrotate --force /etc/logrotate.conf",
                    "sudo journalctl -u logrotate.service --since today",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        scheduler = self._check_scheduler()
        evidence.append(scheduler)

        if scheduler["scheduler_status"] == "not_detected":
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "The logrotate configuration parsed successfully, but an "
                    "active systemd timer or cron schedule was not confirmed."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm that logrotate runs regularly through a systemd "
                    "timer, cron job, or another approved scheduler."
                ),
                remediation_commands=[
                    "systemctl status logrotate.timer",
                    "systemctl list-timers logrotate.timer",
                    "ls -l /etc/cron.daily/logrotate",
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
            summary=(
                f"The logrotate configuration parsed successfully with "
                f"{configuration_files} configuration file(s), and a "
                "rotation schedule was detected."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing "
                "rotation frequency, retention, permissions, and disk usage."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _count_configuration_files(self) -> int:
        count = 1 if self.LOGROTATE_CONFIG.exists() else 0

        if not self.LOGROTATE_DIRECTORY.is_dir():
            return count

        try:
            count += sum(
                1
                for path in self.LOGROTATE_DIRECTORY.iterdir()
                if path.is_file()
            )
        except OSError:
            pass

        return count

    @staticmethod
    def _summarize_output(output: str) -> str:
        lines = [
            line.strip()
            for line in output.splitlines()
            if line.strip()
        ]

        if not lines:
            return "No output returned."

        return " | ".join(lines[:12])[:2000]

    @staticmethod
    def _check_scheduler() -> dict[str, str]:
        if command_exists("systemctl"):
            timer_result = run_command(
                ["systemctl", "is-enabled", "logrotate.timer"],
                timeout=15,
            )

            timer_state = (
                timer_result.combined_output.strip().lower()
                or "unknown"
            )

            if (
                timer_result.return_code == 0
                and timer_state in {"enabled", "static"}
            ):
                return {
                    "scheduler": "systemd",
                    "scheduler_status": "detected",
                    "unit": "logrotate.timer",
                    "state": timer_state,
                }

        cron_path = Path("/etc/cron.daily/logrotate")

        if cron_path.exists():
            return {
                "scheduler": "cron",
                "scheduler_status": "detected",
                "path": str(cron_path),
            }

        return {
            "scheduler": "unknown",
            "scheduler_status": "not_detected",
        }

    @staticmethod
    def _install_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install logrotate",
                "sudo logrotate --debug /etc/logrotate.conf",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install logrotate",
                "sudo logrotate --debug /etc/logrotate.conf",
            ]

        return [
            "Review distribution documentation for logrotate installation.",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Log rotation limits uncontrolled file growth, preserves historical "
            "records, supports retention requirements, and reduces the risk of "
            "logs consuming all available filesystem space."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "logrotate(8)",
            "/etc/logrotate.conf",
            "/etc/logrotate.d/",
            "CIS Linux Benchmark: System logging",
        ]
