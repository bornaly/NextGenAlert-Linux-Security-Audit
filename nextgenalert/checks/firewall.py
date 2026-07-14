from __future__ import annotations

import os

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class FirewallCheck(SecurityCheck):
    check_id = "NET-001"
    title = "Host firewall"
    category = "Network Security"
    default_severity = "high"
    requires_root = True

    def run(self, distro: DistributionInfo) -> Finding:
        if distro.family == "debian":
            return self._run_debian_family(distro)

        if distro.family == "rhel":
            return self._run_rhel_family(distro)

        return self._run_generic(distro)

    def _run_debian_family(self, distro: DistributionInfo) -> Finding:
        evidence: list[dict[str, str]] = []

        if command_exists("ufw"):
            result = run_command(["ufw", "status"])

            evidence.append(
                {
                    "firewall_tool": "ufw",
                    "command": "ufw status",
                    "return_code": str(result.return_code),
                    "output": result.combined_output or "No output returned.",
                }
            )

            output = result.combined_output.lower()

            if "status: active" in output:
                return self._pass_finding(
                    distro=distro,
                    summary="UFW is active.",
                    evidence=evidence,
                    tool="UFW",
                )

            if "status: inactive" in output:
                return self._fail_finding(
                    distro=distro,
                    summary="UFW is installed but inactive.",
                    evidence=evidence,
                    commands=[
                        "sudo ufw default deny incoming",
                        "sudo ufw default allow outgoing",
                        "sudo ufw allow OpenSSH",
                        "sudo ufw enable",
                    ],
                )

            if self._permission_denied(output):
                return self._unknown_root_finding(
                    distro=distro,
                    evidence=evidence,
                    command="sudo ufw status verbose",
                )

        return self._check_nftables(
            distro=distro,
            existing_evidence=evidence,
            preferred_tool="UFW",
        )

    def _run_rhel_family(self, distro: DistributionInfo) -> Finding:
        evidence: list[dict[str, str]] = []

        if command_exists("firewall-cmd"):
            result = run_command(["firewall-cmd", "--state"])

            evidence.append(
                {
                    "firewall_tool": "firewalld",
                    "command": "firewall-cmd --state",
                    "return_code": str(result.return_code),
                    "output": result.combined_output or "No output returned.",
                }
            )

            output = result.combined_output.lower()

            if result.return_code == 0 and "running" in output:
                return self._pass_finding(
                    distro=distro,
                    summary="firewalld is active.",
                    evidence=evidence,
                    tool="firewalld",
                )

            if "not running" in output:
                return self._fail_finding(
                    distro=distro,
                    summary="firewalld is installed but inactive.",
                    evidence=evidence,
                    commands=[
                        "sudo systemctl enable --now firewalld",
                        "sudo firewall-cmd --list-all",
                    ],
                )

            if self._permission_denied(output):
                return self._unknown_root_finding(
                    distro=distro,
                    evidence=evidence,
                    command="sudo firewall-cmd --state",
                )

        return self._check_nftables(
            distro=distro,
            existing_evidence=evidence,
            preferred_tool="firewalld",
        )

    def _run_generic(self, distro: DistributionInfo) -> Finding:
        return self._check_nftables(
            distro=distro,
            existing_evidence=[],
            preferred_tool="nftables",
        )

    def _check_nftables(
        self,
        distro: DistributionInfo,
        existing_evidence: list[dict[str, str]],
        preferred_tool: str,
    ) -> Finding:
        evidence = list(existing_evidence)

        if not command_exists("nft"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary=(
                    f"No supported firewall status tool was detected. "
                    f"Expected {preferred_tool} or nftables."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm whether an alternative host firewall is configured "
                    "and restrict inbound access to required services only."
                ),
                remediation_commands=[],
                references=[
                    "CIS Linux Benchmark: Host-based firewall configuration",
                    "Linux nftables documentation",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(["nft", "list", "ruleset"])

        evidence.append(
            {
                "firewall_tool": "nftables",
                "command": "nft list ruleset",
                "return_code": str(result.return_code),
                "output": result.combined_output or "No output returned.",
            }
        )

        output = result.combined_output
        output_lower = output.lower()

        if result.return_code == 0 and output.strip():
            return self._pass_finding(
                distro=distro,
                summary="An nftables ruleset is present.",
                evidence=evidence,
                tool="nftables",
            )

        if result.return_code == 0 and not output.strip():
            return self._fail_finding(
                distro=distro,
                summary="nftables is available but no active ruleset was detected.",
                evidence=evidence,
                commands=self._remediation_commands(distro),
            )

        if self._permission_denied(output_lower):
            return self._unknown_root_finding(
                distro=distro,
                evidence=evidence,
                command="sudo nft list ruleset",
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="high",
            summary="The firewall state could not be determined.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review the recorded command output and verify the active "
                "host firewall manually."
            ),
            remediation_commands=[],
            references=[
                "CIS Linux Benchmark: Host-based firewall configuration",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _pass_finding(
        self,
        distro: DistributionInfo,
        summary: str,
        evidence: list[dict[str, str]],
        tool: str,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="high",
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                f"Review the active {tool} rules regularly and confirm only "
                "required services are exposed."
            ),
            remediation_commands=[],
            references=[
                "CIS Linux Benchmark: Host-based firewall configuration",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _fail_finding(
        self,
        distro: DistributionInfo,
        summary: str,
        evidence: list[dict[str, str]],
        commands: list[str],
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="fail",
            severity="high",
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Enable a host-based firewall and permit only explicitly "
                "required inbound services. Confirm remote access before "
                "applying restrictive firewall rules."
            ),
            remediation_commands=commands,
            references=[
                "CIS Linux Benchmark: Host-based firewall configuration",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _unknown_root_finding(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
        command: str,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="high",
            summary=(
                "The firewall state could not be verified without elevated "
                "privileges."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Run the audit with sudo to inspect the active firewall state."
            ),
            remediation_commands=[
                command,
                "sudo nextgenalert scan",
            ],
            references=[
                "CIS Linux Benchmark: Host-based firewall configuration",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _permission_denied(output: str) -> bool:
        permission_messages = (
            "permission denied",
            "operation not permitted",
            "you need to be root",
            "must be root",
            "not permitted",
        )

        return any(message in output for message in permission_messages)

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "A host-based firewall reduces unintended network exposure and "
            "provides an additional control if perimeter filtering is bypassed "
            "or misconfigured."
        )

    @staticmethod
    def _remediation_commands(distro: DistributionInfo) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt install ufw",
                "sudo ufw default deny incoming",
                "sudo ufw default allow outgoing",
                "sudo ufw allow OpenSSH",
                "sudo ufw enable",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install firewalld",
                "sudo systemctl enable --now firewalld",
                "sudo firewall-cmd --list-all",
            ]

        return [
            "sudo nft list ruleset",
        ]
