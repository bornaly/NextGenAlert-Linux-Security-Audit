from __future__ import annotations

from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class JournaldRetentionCheck(SecurityCheck):
    check_id = "LOG-002"
    title = "Journald persistence and retention"
    category = "Logging and Monitoring"
    default_severity = "medium"
    requires_root = False

    JOURNALD_CONF = Path("/etc/systemd/journald.conf")
    PERSISTENT_DIRECTORY = Path("/var/log/journal")

    def run(self, distro: DistributionInfo) -> Finding:
        if not command_exists("systemctl"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary="systemd-journald could not be evaluated because systemctl is unavailable.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review logging persistence and retention using the active "
                    "logging framework on this host."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        active_result = run_command(
            ["systemctl", "is-active", "systemd-journald"],
            timeout=15,
        )

        active_state = (
            active_result.combined_output.strip().lower()
            or "unknown"
        )

        settings = self._parse_journald_config()

        storage_setting = settings.get("Storage", "auto")
        system_max_use = settings.get("SystemMaxUse", "default")
        system_keep_free = settings.get("SystemKeepFree", "default")
        max_retention_sec = settings.get("MaxRetentionSec", "default")
        compress = settings.get("Compress", "default")
        seal = settings.get("Seal", "default")

        persistent_directory_exists = self.PERSISTENT_DIRECTORY.is_dir()

        evidence: list[dict[str, str]] = [
            {
                "service": "systemd-journald",
                "active_state": active_state,
                "return_code": str(active_result.return_code),
            },
            {
                "config_file": str(self.JOURNALD_CONF),
                "Storage": storage_setting,
                "SystemMaxUse": system_max_use,
                "SystemKeepFree": system_keep_free,
                "MaxRetentionSec": max_retention_sec,
                "Compress": compress,
                "Seal": seal,
                "persistent_directory": str(self.PERSISTENT_DIRECTORY),
                "persistent_directory_exists": str(
                    persistent_directory_exists
                ).lower(),
            },
        ]

        if active_result.return_code != 0 or active_state != "active":
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary="systemd-journald is not active.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Enable systemd-journald or confirm another approved logging "
                    "service provides equivalent event collection and retention."
                ),
                remediation_commands=[
                    "sudo systemctl enable --now systemd-journald",
                    "sudo systemctl status systemd-journald",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        persistent = (
            storage_setting.lower() == "persistent"
            or (
                storage_setting.lower() == "auto"
                and persistent_directory_exists
            )
        )

        reviews: list[str] = []

        if not persistent:
            reviews.append(
                "Journal storage does not appear to be persistent across reboots."
            )

        if system_max_use == "default":
            reviews.append(
                "SystemMaxUse is not explicitly configured."
            )

        if max_retention_sec == "default":
            reviews.append(
                "MaxRetentionSec is not explicitly configured."
            )

        if reviews:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "systemd-journald is active. "
                    + " ".join(reviews)
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Configure persistent journal storage and define retention "
                    "or size limits appropriate to available disk space and "
                    "organizational logging requirements."
                ),
                remediation_commands=[
                    (
                        "sudo mkdir -p /var/log/journal && "
                        "sudo systemd-tmpfiles --create --prefix /var/log/journal"
                    ),
                    (
                        "sudo cp -a /etc/systemd/journald.conf "
                        "/etc/systemd/journald.conf.nextgenalert-backup"
                    ),
                    (
                        "sudo sed -i "
                        "'s/^#\\?Storage=.*/Storage=persistent/' "
                        "/etc/systemd/journald.conf"
                    ),
                    "sudo systemctl restart systemd-journald",
                    "journalctl --disk-usage",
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
                "systemd-journald is active with persistent storage and "
                "explicit retention controls."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "journal size, retention, and available disk space."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _parse_journald_config(self) -> dict[str, str]:
        settings: dict[str, str] = {}

        if not self.JOURNALD_CONF.exists():
            return settings

        try:
            lines = self.JOURNALD_CONF.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError:
            return settings

        supported_keys = {
            "Storage",
            "SystemMaxUse",
            "SystemKeepFree",
            "MaxRetentionSec",
            "Compress",
            "Seal",
        }

        for raw_line in lines:
            line = raw_line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()

            if key in supported_keys:
                settings[key] = value

        return settings

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Persistent and controlled log retention preserves evidence across "
            "reboots while preventing uncontrolled journal growth from "
            "consuming available disk space."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "journald.conf(5)",
            "systemd-journald.service(8)",
            "journalctl(1)",
            "CIS Linux Benchmark: System logging",
        ]
