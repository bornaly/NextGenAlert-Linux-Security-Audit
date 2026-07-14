from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class BruteForceProtectionCheck(SecurityCheck):
    check_id = "SEC-002"
    title = "Brute-force protection"
    category = "Security Controls"
    default_severity = "medium"
    requires_root = False

    def run(self, distro: DistributionInfo) -> Finding:
        fail2ban_installed = command_exists("fail2ban-client")
        sshguard_installed = command_exists("sshguard")

        evidence: list[dict[str, str]] = [
            {
                "fail2ban_client_available": str(fail2ban_installed).lower(),
                "sshguard_available": str(sshguard_installed).lower(),
            }
        ]

        if fail2ban_installed:
            return self._check_fail2ban(distro, evidence)

        if sshguard_installed:
            return self._check_sshguard(distro, evidence)

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="review",
            severity="medium",
            summary=(
                "Fail2Ban and SSHGuard were not detected. This may be acceptable "
                "if remote authentication is restricted by VPN, firewall rules, "
                "cloud security groups, PAM lockout, or another equivalent control."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm and document an equivalent control for exposed "
                "authentication services. Install Fail2Ban or SSHGuard when "
                "appropriate for the host role."
            ),
            remediation_commands=self._install_commands(distro),
            references=[
                "Fail2Ban documentation",
                "SSHGuard documentation",
                "CIS Linux Benchmark: Login and authentication controls",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _check_fail2ban(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
    ) -> Finding:
        result = run_command(
            ["fail2ban-client", "status"],
            timeout=20,
        )

        output = result.combined_output

        evidence.append(
            {
                "framework": "Fail2Ban",
                "command": "fail2ban-client status",
                "return_code": str(result.return_code),
                "output": output or "No output returned.",
            }
        )

        if result.return_code != 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "Fail2Ban is installed, but its active status could not "
                    "be confirmed."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Verify that the Fail2Ban service is running and that "
                    "appropriate jails are enabled."
                ),
                remediation_commands=[
                    "sudo systemctl status fail2ban",
                    "sudo fail2ban-client status",
                    "sudo fail2ban-client status sshd",
                ],
                references=[
                    "Fail2Ban documentation",
                    "systemctl(1)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        jail_count = self._extract_jail_count(output)

        if jail_count == 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "Fail2Ban is active, but no enabled jails were detected."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Enable and validate jails for exposed authentication "
                    "services such as SSH."
                ),
                remediation_commands=[
                    "sudo fail2ban-client status",
                    "sudo systemctl restart fail2ban",
                ],
                references=[
                    "Fail2Ban documentation",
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
            summary=(
                f"Fail2Ban is active with {jail_count} enabled jail(s)."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review jail coverage and thresholds regularly, especially "
                "after authentication-service changes."
            ),
            remediation_commands=[],
            references=[
                "Fail2Ban documentation",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _check_sshguard(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
    ) -> Finding:
        result = run_command(
            ["systemctl", "is-active", "sshguard"],
            timeout=15,
        )

        output = result.combined_output.strip().lower()

        evidence.append(
            {
                "framework": "SSHGuard",
                "command": "systemctl is-active sshguard",
                "return_code": str(result.return_code),
                "output": output or "No output returned.",
            }
        )

        if result.return_code == 0 and output == "active":
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="medium",
                summary="SSHGuard is installed and active.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review SSHGuard logs and firewall integration regularly."
                ),
                remediation_commands=[],
                references=[
                    "SSHGuard documentation",
                    "systemctl(1)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="review",
            severity="medium",
            summary=(
                "SSHGuard is installed, but it is not currently active."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Enable and validate SSHGuard or document an equivalent "
                "authentication-protection control."
            ),
            remediation_commands=[
                "sudo systemctl enable --now sshguard",
                "sudo systemctl status sshguard",
            ],
            references=[
                "SSHGuard documentation",
                "systemctl(1)",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _extract_jail_count(output: str) -> int:
        for raw_line in output.splitlines():
            line = raw_line.strip()

            if "Number of jail:" not in line:
                continue

            try:
                return int(line.split(":", 1)[1].strip())
            except (IndexError, ValueError):
                return 0

        return 0

    @staticmethod
    def _install_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install fail2ban",
                "sudo systemctl enable --now fail2ban",
                "sudo fail2ban-client status",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install fail2ban",
                "sudo systemctl enable --now fail2ban",
                "sudo fail2ban-client status",
            ]

        return [
            "Review distribution documentation for Fail2Ban or SSHGuard installation.",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Brute-force protection can temporarily block repeated failed "
            "authentication attempts and reduce password-guessing exposure. "
            "It should complement strong authentication and network restrictions."
        )
