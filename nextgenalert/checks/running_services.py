from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class RunningServicesCheck(SecurityCheck):
    check_id = "SRV-002"
    title = "Running systemd services"
    category = "Service Management"
    default_severity = "info"
    requires_root = False

    MAX_EVIDENCE_ITEMS = 100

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
                    "Review active services using the init system available "
                    "on this Linux distribution."
                ),
                remediation_commands=[],
                references=["systemctl(1)"],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            [
                "systemctl",
                "list-units",
                "--type=service",
                "--state=running",
                "--no-legend",
                "--no-pager",
                "--plain",
            ],
            timeout=30,
        )

        evidence: list[dict[str, str]] = [
            {
                "command": (
                    "systemctl list-units --type=service "
                    "--state=running --no-legend --no-pager --plain"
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
                summary="Running service inventory could not be collected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the recorded systemctl error and inspect running "
                    "services manually."
                ),
                remediation_commands=[
                    "systemctl list-units --type=service --state=running",
                    "sudo systemctl list-units --type=service --state=running",
                ],
                references=["systemctl(1)"],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        services = self._parse_services(result.stdout)
        limited_services = services[: self.MAX_EVIDENCE_ITEMS]

        evidence.append(
            {
                "running_service_count": str(len(services)),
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
                summary="No running systemd services were detected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm this is expected for the host role and verify "
                    "critical services are available."
                ),
                remediation_commands=[
                    "systemctl list-units --type=service --state=running",
                ],
                references=["systemctl(1)"],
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
                f"Detected {len(services)} running systemd service(s)."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm each running service is required for the host role, "
                "patched, securely configured, and appropriately restricted."
            ),
            remediation_commands=[
                "systemctl list-units --type=service --state=running",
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

    @staticmethod
    def _parse_services(output: str) -> list[dict[str, str]]:
        services: list[dict[str, str]] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            parts = line.split(None, 4)

            if len(parts) < 4:
                continue

            services.append(
                {
                    "unit": parts[0],
                    "load_state": parts[1],
                    "active_state": parts[2],
                    "sub_state": parts[3],
                    "description": (
                        parts[4]
                        if len(parts) > 4
                        else "not available"
                    ),
                }
            )

        return services

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Every running service consumes resources and may expose code, "
            "network listeners, credentials, or administrative interfaces. "
            "Unnecessary services increase attack surface and maintenance risk."
        )
