from __future__ import annotations

import re

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class MandatoryAccessControlCheck(SecurityCheck):
    check_id = "SEC-001"
    title = "Mandatory access control"
    category = "Security Controls"
    default_severity = "high"
    requires_root = False

    def run(self, distro: DistributionInfo) -> Finding:
        if distro.family == "debian":
            return self._check_apparmor(distro)

        if distro.family == "rhel":
            return self._check_selinux(distro)

        return self._check_generic(distro)

    def _check_apparmor(
        self,
        distro: DistributionInfo,
    ) -> Finding:
        if not command_exists("aa-status"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary="AppArmor status could not be checked because aa-status is unavailable.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Install the AppArmor utilities or confirm whether another "
                    "mandatory access-control framework protects this host."
                ),
                remediation_commands=[
                    "sudo apt update",
                    "sudo apt install apparmor apparmor-utils",
                    "sudo systemctl enable --now apparmor",
                ],
                references=[
                    "AppArmor documentation",
                    "CIS Linux Benchmark: Mandatory access control",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        result = run_command(
            ["aa-status"],
            timeout=30,
        )

        output = result.combined_output

        evidence: list[dict[str, str]] = [
            {
                "framework": "AppArmor",
                "command": "aa-status",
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
                severity="high",
                summary="AppArmor enforcement status could not be determined.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the recorded aa-status error and verify that "
                    "AppArmor is installed, enabled, and functioning."
                ),
                remediation_commands=[
                    "sudo aa-status",
                    "sudo systemctl status apparmor",
                ],
                references=[
                    "AppArmor documentation",
                    "aa-status(8)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        metrics = self._parse_apparmor_status(output)
        evidence.append(metrics)

        loaded = self._safe_int(metrics["profiles_loaded"])
        enforcing = self._safe_int(metrics["profiles_enforcing"])
        complain = self._safe_int(metrics["profiles_complain"])
        processes_unconfined = self._safe_int(
            metrics["processes_unconfined"]
        )

        if loaded == 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary="AppArmor is available, but no security profiles are loaded.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Enable AppArmor and load appropriate profiles for "
                    "security-sensitive and network-facing services."
                ),
                remediation_commands=[
                    "sudo systemctl enable --now apparmor",
                    "sudo apparmor_parser -r /etc/apparmor.d/*",
                    "sudo aa-status",
                ],
                references=[
                    "AppArmor documentation",
                    "CIS Linux Benchmark: Mandatory access control",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if enforcing == 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=(
                    f"AppArmor has {loaded} loaded profile(s), but none are "
                    "operating in enforce mode."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review loaded profiles and move appropriate profiles "
                    "from complain mode to enforce mode."
                ),
                remediation_commands=[
                    "sudo aa-status",
                    "sudo aa-enforce /etc/apparmor.d/<profile>",
                ],
                references=[
                    "AppArmor documentation",
                    "aa-enforce(8)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        review_messages: list[str] = []

        if complain > 0:
            review_messages.append(
                f"{complain} profile(s) are operating in complain mode."
            )

        if processes_unconfined > 0:
            review_messages.append(
                f"{processes_unconfined} process(es) have profiles defined "
                "but are running unconfined."
            )

        if review_messages:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    f"AppArmor is active with {loaded} loaded profile(s) and "
                    f"{enforcing} enforcing profile(s). "
                    + " ".join(review_messages)
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review complain-mode and unconfined processes. Move "
                    "validated profiles into enforce mode where appropriate."
                ),
                remediation_commands=[
                    "sudo aa-status",
                    "sudo aa-enforce /etc/apparmor.d/<profile>",
                ],
                references=[
                    "AppArmor documentation",
                    "aa-status(8)",
                    "aa-enforce(8)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="high",
            summary=(
                f"AppArmor is active with {loaded} loaded profile(s) and "
                f"{enforcing} profile(s) operating in enforce mode."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing "
                "profile coverage after application and service changes."
            ),
            remediation_commands=[],
            references=[
                "AppArmor documentation",
                "aa-status(8)",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _check_selinux(
        self,
        distro: DistributionInfo,
    ) -> Finding:
        if not command_exists("getenforce"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary="SELinux status could not be checked because getenforce is unavailable.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Install the SELinux utilities or confirm whether another "
                    "mandatory access-control framework protects this host."
                ),
                remediation_commands=[
                    "sudo dnf install policycoreutils",
                    "getenforce",
                ],
                references=[
                    "SELinux documentation",
                    "CIS Linux Benchmark: Mandatory access control",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        enforce_result = run_command(["getenforce"], timeout=15)
        sestatus_result = run_command(["sestatus"], timeout=20)

        mode = enforce_result.combined_output.strip()
        status_output = sestatus_result.combined_output

        evidence = [
            {
                "framework": "SELinux",
                "getenforce_return_code": str(enforce_result.return_code),
                "getenforce": mode or "unknown",
                "sestatus_return_code": str(sestatus_result.return_code),
                "sestatus": status_output or "unavailable",
            }
        ]

        if enforce_result.return_code != 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary="SELinux enforcement status could not be determined.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review SELinux configuration and verify the active mode."
                ),
                remediation_commands=[
                    "getenforce",
                    "sestatus",
                ],
                references=[
                    "SELinux documentation",
                    "getenforce(8)",
                    "sestatus(8)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        normalized_mode = mode.lower()

        if normalized_mode == "enforcing":
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="high",
                summary="SELinux is enabled and operating in enforcing mode.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No immediate remediation is required. Continue monitoring "
                    "policy violations and unauthorized configuration changes."
                ),
                remediation_commands=[],
                references=[
                    "SELinux documentation",
                    "CIS Linux Benchmark: Mandatory access control",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if normalized_mode == "permissive":
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary="SELinux is enabled but operating in permissive mode.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Resolve policy violations and enable enforcing mode after "
                    "testing application compatibility."
                ),
                remediation_commands=[
                    "sudo setenforce 1",
                    "sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
                    "sestatus",
                ],
                references=[
                    "SELinux documentation",
                    "setenforce(8)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="fail",
            severity="high",
            summary=f"SELinux is not enforcing. Current state: {mode or 'unknown'}.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Enable and configure SELinux enforcing mode after validating "
                "application compatibility."
            ),
            remediation_commands=[
                "sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
                "sudo reboot",
                "sestatus",
            ],
            references=[
                "SELinux documentation",
                "CIS Linux Benchmark: Mandatory access control",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _check_generic(
        self,
        distro: DistributionInfo,
    ) -> Finding:
        if command_exists("aa-status"):
            return self._check_apparmor(distro)

        if command_exists("getenforce"):
            return self._check_selinux(distro)

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="not_applicable",
            severity="info",
            summary="No supported mandatory access-control framework was detected.",
            evidence=[],
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm whether the distribution supports AppArmor, SELinux, "
                "or another mandatory access-control framework."
            ),
            remediation_commands=[],
            references=[],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_apparmor_status(output: str) -> dict[str, str]:
        patterns = {
            "profiles_loaded": r"(\d+)\s+profiles are loaded",
            "profiles_enforcing": r"(\d+)\s+profiles are in enforce mode",
            "profiles_complain": r"(\d+)\s+profiles are in complain mode",
            "processes_unconfined": (
                r"(\d+)\s+processes have profiles defined, "
                r"but are not confined"
            ),
        }

        metrics: dict[str, str] = {}

        for key, pattern in patterns.items():
            match = re.search(
                pattern,
                output,
                flags=re.IGNORECASE,
            )

            metrics[key] = match.group(1) if match else "0"

        return metrics

    @staticmethod
    def _safe_int(value: str) -> int:
        try:
            return int(value)
        except ValueError:
            return 0

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Mandatory access control restricts what processes can access even "
            "after traditional user and group permissions allow access. It can "
            "limit the impact of vulnerable or compromised applications."
        )
