from __future__ import annotations

import re

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class ListeningServicesCheck(SecurityCheck):
    check_id = "NET-002"
    title = "Listening network services"
    category = "Network Security"
    default_severity = "info"
    requires_root = False

    def run(self, distro: DistributionInfo) -> Finding:
        if not command_exists("ss"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="info",
                summary="The ss utility was not detected.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Install the distribution package that provides ss, "
                    "normally iproute2 or iproute."
                ),
                remediation_commands=self._install_commands(distro),
                references=[
                    "Linux ss command documentation",
                    "iproute2 documentation",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            ["ss", "-H", "-lntup"],
            timeout=30,
        )

        if result.return_code != 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="info",
                summary="Listening network services could not be collected.",
                evidence=[
                    {
                        "command": "ss -H -lntup",
                        "return_code": str(result.return_code),
                        "error": (
                            result.combined_output
                            or "No command output was returned."
                        ),
                    }
                ],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the recorded error and run the audit with sudo "
                    "if process information is unavailable."
                ),
                remediation_commands=[
                    "sudo ss -lntup",
                    "sudo nextgenalert scan",
                ],
                references=[
                    "Linux ss command documentation",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        listeners = self._parse_ss_output(result.stdout)

        exposed = [
            listener
            for listener in listeners
            if listener["exposure"] == "all_interfaces"
        ]

        loopback = [
            listener
            for listener in listeners
            if listener["exposure"] == "loopback"
        ]

        process_missing = sum(
            listener["process"] == "unavailable"
            for listener in listeners
        )

        evidence: list[dict[str, str]] = [
            {
                "command": "ss -H -lntup",
                "return_code": str(result.return_code),
                "total_listeners": str(len(listeners)),
                "all_interface_listeners": str(len(exposed)),
                "loopback_only_listeners": str(len(loopback)),
                "listeners_without_process_details": str(process_missing),
            }
        ]

        evidence.extend(listeners)

        if not listeners:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="info",
                summary="No listening TCP or UDP services were detected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No immediate remediation is required. Continue monitoring "
                    "for unexpected services."
                ),
                remediation_commands=[],
                references=[
                    "Linux ss command documentation",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if exposed:
            summary = (
                f"Detected {len(listeners)} listening socket(s), including "
                f"{len(exposed)} bound to all interfaces."
            )
        else:
            summary = (
                f"Detected {len(listeners)} listening socket(s). "
                "None were identified as bound to all interfaces."
            )

        if process_missing:
            summary += (
                f" Process details were unavailable for {process_missing} "
                "listener(s); run with sudo for fuller evidence."
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="review",
            severity="info",
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm every listening service is required, patched, "
                "appropriately authenticated, and restricted by host or "
                "network firewall rules."
            ),
            remediation_commands=[
                "sudo ss -lntup",
                "sudo systemctl --type=service --state=running",
            ],
            references=[
                "Linux ss command documentation",
                "CIS Linux Benchmark: Network service review",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @classmethod
    def _parse_ss_output(cls, output: str) -> list[dict[str, str]]:
        listeners: list[dict[str, str]] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            parts = line.split()

            if len(parts) < 5:
                continue

            protocol = parts[0].lower()
            state = parts[1]
            local_address = parts[4]

            process_text = " ".join(parts[6:]) if len(parts) > 6 else ""
            process = cls._extract_process(process_text)

            host, port = cls._split_address(local_address)

            listeners.append(
                {
                    "protocol": protocol,
                    "state": state,
                    "local_address": local_address,
                    "address": host,
                    "port": port,
                    "exposure": cls._classify_exposure(host),
                    "process": process,
                }
            )

        return listeners

    @staticmethod
    def _split_address(value: str) -> tuple[str, str]:
        value = value.strip()

        ipv6_match = re.match(r"^\[(.*)\]:(\*|\d+)$", value)

        if ipv6_match:
            return ipv6_match.group(1), ipv6_match.group(2)

        if ":" not in value:
            return value, "unknown"

        host, port = value.rsplit(":", 1)

        return host, port

    @staticmethod
    def _classify_exposure(host: str) -> str:
        normalized = host.lower().strip()

        if normalized in {"0.0.0.0", "*", "::", "[::]"}:
            return "all_interfaces"

        if (
            normalized.startswith("127.")
            or normalized in {"::1", "localhost"}
        ):
            return "loopback"

        return "specific_interface"

    @staticmethod
    def _extract_process(value: str) -> str:
        if not value:
            return "unavailable"

        process_match = re.search(
            r'users:\(\("([^"]+)"',
            value,
        )

        if process_match:
            return process_match.group(1)

        pid_match = re.search(r"pid=(\d+)", value)

        if pid_match:
            return f"pid={pid_match.group(1)}"

        return value[:200]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Every listening service increases the system's reachable attack "
            "surface. Unexpected or broadly exposed services may allow "
            "unauthorized access or exploitation of vulnerable software."
        )

    @staticmethod
    def _install_commands(distro: DistributionInfo) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install iproute2",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install iproute",
            ]

        return []
