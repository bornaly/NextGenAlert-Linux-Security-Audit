from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class FailedServicesCheck(SecurityCheck):
    check_id = "SRV-001"
    title = "Failed systemd services"
    category = "Service Management"
    default_severity = "medium"
    requires_root = False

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
                    "Review service health using the init system available "
                    "on this Linux distribution."
                ),
                remediation_commands=[],
                references=[
                    "systemctl(1)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            [
                "systemctl",
                "--failed",
                "--type=service",
                "--no-legend",
                "--no-pager",
                "--plain",
            ],
            timeout=30,
        )

        output = result.combined_output

        evidence: list[dict[str, str]] = [
            {
                "command": (
                    "systemctl --failed --type=service "
                    "--no-legend --no-pager --plain"
                ),
                "return_code": str(result.return_code),
            }
        ]

        if result.return_code != 0:
            evidence.append(
                {
                    "error": output or "No output returned.",
                }
            )

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary="Failed service status could not be determined.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the recorded systemctl error and inspect failed "
                    "services manually."
                ),
                remediation_commands=[
                    "systemctl --failed",
                    "sudo systemctl --failed",
                ],
                references=[
                    "systemctl(1)",
                    "journalctl(1)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        failed_services = self._parse_failed_services(result.stdout)

        evidence.append(
            {
                "failed_service_count": str(len(failed_services)),
                "failed_services": (
                    ", ".join(
                        service["unit"]
                        for service in failed_services
                    )
                    if failed_services
                    else "none"
                ),
            }
        )

        evidence.extend(failed_services)

        if failed_services:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=(
                    f"Detected {len(failed_services)} failed systemd "
                    f"service(s): "
                    f"{', '.join(service['unit'] for service in failed_services)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Investigate each failed service, confirm whether it is "
                    "required, review its logs, and repair, disable, or remove "
                    "it as appropriate."
                ),
                remediation_commands=[
                    "systemctl --failed",
                    "systemctl status <service>",
                    "journalctl -u <service> --since today",
                    "sudo systemctl restart <service>",
                    "sudo systemctl disable <service>",
                ],
                references=[
                    "systemctl(1)",
                    "journalctl(1)",
                    "CIS Linux Benchmark: Service management",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="medium",
            summary="No failed systemd services were detected.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "service failures and repeated restart events."
            ),
            remediation_commands=[],
            references=[
                "systemctl(1)",
                "journalctl(1)",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_failed_services(output: str) -> list[dict[str, str]]:
        services: list[dict[str, str]] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            parts = line.split(None, 4)

            if len(parts) < 4:
                continue

            unit = parts[0]
            load_state = parts[1]
            active_state = parts[2]
            sub_state = parts[3]
            description = parts[4] if len(parts) > 4 else ""

            services.append(
                {
                    "unit": unit,
                    "load_state": load_state,
                    "active_state": active_state,
                    "sub_state": sub_state,
                    "description": description or "not available",
                }
            )

        return services

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Failed services may indicate broken security controls, unavailable "
            "applications, startup errors, misconfiguration, missing "
            "dependencies, or repeated service crashes."
        )
