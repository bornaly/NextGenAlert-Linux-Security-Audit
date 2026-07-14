from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class EnabledServicesCheck(SecurityCheck):
    check_id = "SRV-003"
    title = "Services enabled at boot"
    category = "Service Management"
    default_severity = "info"
    requires_root = False

    MAX_EVIDENCE_ITEMS = 150

    REVIEW_SERVICE_KEYWORDS = {
        "telnet",
        "rsh",
        "rexec",
        "rlogin",
        "tftp",
        "ftp",
        "vsftpd",
        "xinetd",
        "avahi",
        "cups",
        "rpcbind",
        "nfs-server",
        "smbd",
        "nmbd",
    }

    def run(self, distro: DistributionInfo) -> Finding:
        if not command_exists("systemctl"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary="systemd was not detected on this host.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review boot-enabled services using the init system "
                    "available on this Linux distribution."
                ),
                remediation_commands=[],
                references=["systemctl(1)"],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            [
                "systemctl",
                "list-unit-files",
                "--type=service",
                "--state=enabled",
                "--no-legend",
                "--no-pager",
            ],
            timeout=30,
        )

        evidence: list[dict[str, str]] = [
            {
                "command": (
                    "systemctl list-unit-files --type=service "
                    "--state=enabled --no-legend --no-pager"
                ),
                "return_code": str(result.return_code),
            }
        ]

        if result.return_code != 0:
            evidence.append(
                {
                    "error": (
                        result.combined_output
                        or "No output returned."
                    )
                }
            )

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="info",
                summary="Enabled service inventory could not be collected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the recorded systemctl error and inspect enabled "
                    "services manually."
                ),
                remediation_commands=[
                    "systemctl list-unit-files --type=service --state=enabled",
                ],
                references=["systemctl(1)"],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        services = self._parse_services(result.stdout)

        review_services = [
            service
            for service in services
            if self._requires_review(service["unit"])
        ]

        limited_services = services[: self.MAX_EVIDENCE_ITEMS]

        evidence.append(
            {
                "enabled_service_count": str(len(services)),
                "review_service_count": str(len(review_services)),
                "review_services": (
                    ", ".join(
                        service["unit"]
                        for service in review_services
                    )
                    if review_services
                    else "none"
                ),
                "evidence_items_included": str(len(limited_services)),
                "evidence_limit": str(self.MAX_EVIDENCE_ITEMS),
            }
        )

        evidence.extend(limited_services)

        if not services:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="info",
                summary="No systemd services were detected as enabled at boot.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm this is expected and verify critical services "
                    "are configured to start automatically."
                ),
                remediation_commands=[
                    "systemctl list-unit-files --type=service --state=enabled",
                ],
                references=["systemctl(1)"],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if review_services:
            names = ", ".join(
                service["unit"]
                for service in review_services[:15]
            )

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    f"Detected {len(services)} service(s) enabled at boot. "
                    f"{len(review_services)} service(s) should be confirmed "
                    f"against the host role: {names}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm each enabled service is required. Disable services "
                    "that do not support the intended role of this host."
                ),
                remediation_commands=[
                    "systemctl list-unit-files --type=service --state=enabled",
                    "systemctl status <service>",
                    "sudo systemctl disable --now <service>",
                ],
                references=[
                    "systemctl(1)",
                    "CIS Linux Benchmark: Service management",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="review",
            severity="info",
            summary=(
                f"Detected {len(services)} systemd service(s) enabled at boot."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm every enabled service supports the intended host role "
                "and disable unnecessary services."
            ),
            remediation_commands=[
                "systemctl list-unit-files --type=service --state=enabled",
                "sudo systemctl disable --now <service>",
            ],
            references=[
                "systemctl(1)",
                "CIS Linux Benchmark: Service management",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_services(output: str) -> list[dict[str, str]]:
        services: list[dict[str, str]] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            parts = line.split()

            if len(parts) < 2:
                continue

            services.append(
                {
                    "unit": parts[0],
                    "state": parts[1],
                    "preset": (
                        parts[2]
                        if len(parts) > 2
                        else "not available"
                    ),
                }
            )

        return services

    @classmethod
    def _requires_review(cls, unit: str) -> bool:
        normalized = unit.lower()

        return any(
            keyword in normalized
            for keyword in cls.REVIEW_SERVICE_KEYWORDS
        )

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Services enabled at boot persist across restarts and may expose "
            "network listeners, privileged code, administrative interfaces, "
            "or unnecessary functionality. Reducing enabled services lowers "
            "attack surface and maintenance overhead."
        )
