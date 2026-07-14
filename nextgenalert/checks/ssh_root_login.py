from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class SSHRootLoginCheck(SecurityCheck):
    check_id = "SSH-002"
    title = "SSH root login policy"
    category = "Remote Access"
    default_severity = "high"
    requires_root = True

    def run(self, distro: DistributionInfo) -> Finding:
        if not command_exists("sshd"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary="The OpenSSH server daemon was not detected.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No SSH root-login remediation is required unless "
                    "the OpenSSH server is later enabled."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        command = [
            "sshd",
            "-T",
            "-C",
            "user=root,host=localhost,addr=127.0.0.1",
        ]

        result = run_command(command, timeout=20)

        if result.return_code != 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary=(
                    "The effective SSH root-login policy could not be determined."
                ),
                evidence=[
                    {
                        "command": " ".join(command),
                        "return_code": str(result.return_code),
                        "error": (
                            result.combined_output
                            or "No output returned."
                        ),
                    }
                ],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Run the audit with sudo and validate the effective "
                    "PermitRootLogin setting."
                ),
                remediation_commands=[
                    (
                        "sudo sshd -T -C "
                        "user=root,host=localhost,addr=127.0.0.1 "
                        "| grep '^permitrootlogin'"
                    ),
                    "sudo sshd -t",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        permit_root_login = self._extract_setting(
            result.stdout,
            "permitrootlogin",
        )

        evidence = [
            {
                "command": " ".join(command),
                "return_code": str(result.return_code),
                "permitrootlogin": permit_root_login,
            }
        ]

        if permit_root_login == "yes":
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary="Direct SSH root login is enabled.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Disable direct root login after confirming a tested "
                    "sudo-capable administrative account has working SSH access."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if permit_root_login in {
            "no",
            "prohibit-password",
            "without-password",
            "forced-commands-only",
        }:
            status = (
                "pass"
                if permit_root_login == "no"
                else "review"
            )

            severity = (
                "high"
                if status == "pass"
                else "medium"
            )

            summary = (
                "Direct SSH root login is disabled."
                if permit_root_login == "no"
                else (
                    "SSH root login is restricted but not fully disabled. "
                    f"Current setting: {permit_root_login}."
                )
            )

            recommendation = (
                "No immediate remediation is required."
                if permit_root_login == "no"
                else (
                    "Review whether root key-based or forced-command access "
                    "is explicitly required. Prefer PermitRootLogin no when possible."
                )
            )

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status=status,
                severity=severity,
                summary=summary,
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=recommendation,
                remediation_commands=(
                    []
                    if status == "pass"
                    else self._remediation_commands()
                ),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="high",
            summary=(
                "The PermitRootLogin setting returned an unexpected value: "
                f"{permit_root_login}."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review the effective SSH configuration and set an explicit "
                "supported PermitRootLogin policy."
            ),
            remediation_commands=self._remediation_commands(),
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _extract_setting(
        output: str,
        key: str,
    ) -> str:
        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line or " " not in line:
                continue

            current_key, value = line.split(None, 1)

            if current_key.lower() == key.lower():
                return value.strip().lower()

        return "unknown"

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            (
                "sudo cp -a /etc/ssh/sshd_config "
                "/etc/ssh/sshd_config.nextgenalert-backup"
            ),
            (
                "sudo tee /etc/ssh/sshd_config.d/"
                "99-nextgenalert-root-login.conf > /dev/null <<'EOF'\n"
                "PermitRootLogin no\n"
                "EOF"
            ),
            "sudo sshd -t",
            "sudo systemctl reload ssh || sudo systemctl reload sshd",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Direct SSH root login removes individual accountability and gives "
            "an attacker immediate full control if the root credential or key "
            "is compromised."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "OpenSSH sshd_config documentation",
            "CIS Linux Benchmark: SSH root login",
            "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d/",
        ]
