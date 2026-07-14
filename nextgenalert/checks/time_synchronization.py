from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class TimeSynchronizationCheck(SecurityCheck):
    check_id = "SYS-003"
    title = "System time synchronization"
    category = "System Health"
    default_severity = "high"
    requires_root = False

    TIME_SERVICES = (
        "chrony",
        "chronyd",
        "systemd-timesyncd",
        "ntp",
        "ntpd",
    )

    def run(self, distro: DistributionInfo) -> Finding:
        evidence: list[dict[str, str]] = []
        active_services = self._active_time_services()

        evidence.append(
            {
                "active_time_services": (
                    ", ".join(active_services)
                    if active_services
                    else "none_detected"
                ),
            }
        )

        timedatectl_result = self._check_timedatectl()

        if timedatectl_result is not None:
            evidence.append(timedatectl_result)

            synchronized = timedatectl_result.get(
                "ntp_synchronized",
                "unknown",
            ).lower()

            if synchronized == "yes":
                return Finding(
                    check_id=self.check_id,
                    title=self.title,
                    category=self.category,
                    status="pass",
                    severity="high",
                    summary=self._pass_summary(active_services),
                    evidence=evidence,
                    why_it_matters=self._why_it_matters(),
                    recommendation=(
                        "No immediate remediation is required. Continue "
                        "monitoring time-source health and synchronization."
                    ),
                    remediation_commands=[],
                    references=self._references(),
                    requires_root=self.requires_root,
                    distribution_family=distro.family,
                )

            if synchronized == "no":
                chrony_result = self._check_chrony()

                if chrony_result is not None:
                    evidence.append(chrony_result)

                    if chrony_result.get("synchronized") == "yes":
                        return Finding(
                            check_id=self.check_id,
                            title=self.title,
                            category=self.category,
                            status="pass",
                            severity="high",
                            summary=self._pass_summary(active_services),
                            evidence=evidence,
                            why_it_matters=self._why_it_matters(),
                            recommendation=(
                                "No immediate remediation is required. "
                                "Continue monitoring chrony source health."
                            ),
                            remediation_commands=[],
                            references=self._references(),
                            requires_root=self.requires_root,
                            distribution_family=distro.family,
                        )

                return self._fail_finding(
                    distro=distro,
                    evidence=evidence,
                    active_services=active_services,
                )

        chrony_result = self._check_chrony()

        if chrony_result is not None:
            evidence.append(chrony_result)

            if chrony_result.get("synchronized") == "yes":
                return Finding(
                    check_id=self.check_id,
                    title=self.title,
                    category=self.category,
                    status="pass",
                    severity="high",
                    summary=self._pass_summary(active_services),
                    evidence=evidence,
                    why_it_matters=self._why_it_matters(),
                    recommendation=(
                        "No immediate remediation is required. Continue "
                        "monitoring chrony source health."
                    ),
                    remediation_commands=[],
                    references=self._references(),
                    requires_root=self.requires_root,
                    distribution_family=distro.family,
                )

            return self._fail_finding(
                distro=distro,
                evidence=evidence,
                active_services=active_services,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="high",
            summary=(
                "System time synchronization could not be confirmed with "
                "timedatectl or chronyc."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm that an approved NTP client is installed, active, "
                "and synchronized with trusted time sources."
            ),
            remediation_commands=self._remediation_commands(distro),
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _check_timedatectl(self) -> dict[str, str] | None:
        if not command_exists("timedatectl"):
            return None

        result = run_command(
            [
                "timedatectl",
                "show",
                "--property=NTPSynchronized",
                "--property=NTP",
                "--property=Timezone",
            ],
            timeout=20,
        )

        if result.return_code != 0:
            return {
                "method": "timedatectl",
                "return_code": str(result.return_code),
                "error": (
                    result.combined_output
                    or "No output returned."
                ),
                "ntp_synchronized": "unknown",
                "ntp_enabled": "unknown",
                "timezone": "unknown",
            }

        values: dict[str, str] = {}

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()

            if not line or "=" not in line:
                continue

            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()

        return {
            "method": "timedatectl",
            "return_code": str(result.return_code),
            "ntp_synchronized": values.get(
                "NTPSynchronized",
                "unknown",
            ),
            "ntp_enabled": values.get(
                "NTP",
                "unknown",
            ),
            "timezone": values.get(
                "Timezone",
                "unknown",
            ),
        }

    def _check_chrony(self) -> dict[str, str] | None:
        if not command_exists("chronyc"):
            return None

        result = run_command(
            ["chronyc", "tracking"],
            timeout=20,
        )

        output = result.combined_output

        if result.return_code != 0:
            return {
                "method": "chronyc tracking",
                "return_code": str(result.return_code),
                "synchronized": "unknown",
                "error": output or "No output returned.",
            }

        values = self._parse_key_value_output(output)

        leap_status = values.get(
            "Leap status",
            "unknown",
        )

        reference_id = values.get(
            "Reference ID",
            "unknown",
        )

        stratum = values.get(
            "Stratum",
            "unknown",
        )

        synchronized = (
            "yes"
            if leap_status.lower() == "normal"
            else "no"
        )

        return {
            "method": "chronyc tracking",
            "return_code": str(result.return_code),
            "synchronized": synchronized,
            "leap_status": leap_status,
            "reference_id": reference_id,
            "stratum": stratum,
            "system_time_offset": values.get(
                "System time",
                "unknown",
            ),
            "last_offset": values.get(
                "Last offset",
                "unknown",
            ),
        }

    def _active_time_services(self) -> list[str]:
        if not command_exists("systemctl"):
            return []

        active_services: list[str] = []
        normalized_services: set[str] = set()

        service_aliases = {
            "chronyd": "chrony",
            "ntpd": "ntp",
        }

        for service in self.TIME_SERVICES:
            result = run_command(
                ["systemctl", "is-active", service],
                timeout=10,
            )

            state = result.combined_output.strip().lower()

            if result.return_code != 0 or state != "active":
                continue

            normalized = service_aliases.get(service, service)

            if normalized in normalized_services:
                continue

            normalized_services.add(normalized)
            active_services.append(normalized)

        return active_services

    def _fail_finding(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
        active_services: list[str],
    ) -> Finding:
        service_text = (
            f" Active time service(s): {', '.join(active_services)}."
            if active_services
            else " No active supported time service was detected."
        )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="fail",
            severity="high",
            summary=(
                "The system clock is not currently synchronized with a "
                f"trusted time source.{service_text}"
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Enable and troubleshoot the approved NTP client. Confirm "
                "network access to trusted time sources and validate clock "
                "synchronization."
            ),
            remediation_commands=self._remediation_commands(distro),
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_key_value_output(
        output: str,
    ) -> dict[str, str]:
        values: dict[str, str] = {}

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line or ":" not in line:
                continue

            key, value = line.split(":", 1)
            values[key.strip()] = value.strip()

        return values

    @staticmethod
    def _pass_summary(
        active_services: list[str],
    ) -> str:
        if active_services:
            return (
                "System time is synchronized. Active time service(s): "
                f"{', '.join(active_services)}."
            )

        return "System time is synchronized with a trusted time source."

    @staticmethod
    def _remediation_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install chrony",
                "sudo systemctl enable --now chrony",
                "chronyc tracking",
                "chronyc sources -v",
                "timedatectl status",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install chrony",
                "sudo systemctl enable --now chronyd",
                "chronyc tracking",
                "chronyc sources -v",
                "timedatectl status",
            ]

        return [
            "timedatectl status",
            "chronyc tracking",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Accurate system time is required for reliable logs, authentication, "
            "Kerberos, certificates, scheduled jobs, distributed systems, SIEM "
            "correlation, and incident-timeline reconstruction."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "timedatectl(1)",
            "chronyc(1)",
            "chronyd(8)",
            "CIS Linux Benchmark: Time synchronization",
        ]
