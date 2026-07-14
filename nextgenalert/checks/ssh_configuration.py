from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class SSHConfigurationCheck(SecurityCheck):
    check_id = "SSH-001"
    title = "SSH effective configuration"
    category = "Remote Access"
    default_severity = "high"
    requires_root = True

    IMPORTANT_SETTINGS = (
        "permitrootlogin",
        "passwordauthentication",
        "pubkeyauthentication",
        "maxauthtries",
        "x11forwarding",
        "permitemptypasswords",
        "kbdinteractiveauthentication",
        "allowtcpforwarding",
        "allowagentforwarding",
    )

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
                why_it_matters=(
                    "SSH hardening applies only when the OpenSSH server is "
                    "installed and available on the host."
                ),
                recommendation=(
                    "No SSH remediation is required unless remote SSH access "
                    "is later enabled."
                ),
                references=["OpenSSH sshd_config documentation"],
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
        output = result.combined_output
        output_lower = output.lower()

        if result.return_code != 0:
            evidence = [
                {
                    "command": " ".join(command),
                    "return_code": str(result.return_code),
                    "error": output or "No output returned.",
                }
            ]

            if self._permission_problem(output_lower):
                return self._unknown_finding(
                    distro=distro,
                    evidence=evidence,
                    summary=(
                        "The effective SSH configuration could not be read "
                        "without elevated privileges."
                    ),
                    recommendation=(
                        "Run the audit with sudo to inspect the effective SSH "
                        "server configuration."
                    ),
                )

            return self._unknown_finding(
                distro=distro,
                evidence=evidence,
                summary="The effective SSH configuration could not be determined.",
                recommendation=(
                    "Review the recorded sshd error, validate the SSH "
                    "configuration, and correct syntax or host-key problems."
                ),
            )

        settings = self._parse_settings(output)

        evaluated_settings = {
            key: settings.get(key, "unknown")
            for key in self.IMPORTANT_SETTINGS
        }

        evidence = [
            {
                "command": " ".join(command),
                "return_code": str(result.return_code),
            },
            evaluated_settings,
        ]

        failures: list[str] = []
        reviews: list[str] = []

        password_authentication = evaluated_settings[
            "passwordauthentication"
        ].lower()

        if password_authentication == "yes":
            failures.append("SSH password authentication is enabled.")
        elif password_authentication != "no":
            reviews.append(
                "PasswordAuthentication could not be confirmed as disabled."
            )

        pubkey_authentication = evaluated_settings[
            "pubkeyauthentication"
        ].lower()

        if pubkey_authentication == "no":
            failures.append("SSH public-key authentication is disabled.")
        elif pubkey_authentication != "yes":
            reviews.append(
                "PubkeyAuthentication could not be confirmed as enabled."
            )

        empty_passwords = evaluated_settings[
            "permitemptypasswords"
        ].lower()

        if empty_passwords == "yes":
            failures.append("SSH permits accounts with empty passwords.")
        elif empty_passwords != "no":
            reviews.append(
                "PermitEmptyPasswords could not be confirmed as disabled."
            )

        max_auth_tries = self._safe_int(
            evaluated_settings["maxauthtries"]
        )

        if max_auth_tries is None:
            reviews.append("MaxAuthTries could not be evaluated.")
        elif max_auth_tries > 4:
            reviews.append(
                f"MaxAuthTries is {max_auth_tries}; 4 or fewer is preferred."
            )

        if failures:
            summary_parts = failures + reviews

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=" ".join(summary_parts),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Harden the effective SSH configuration. Confirm that a "
                    "tested sudo-capable account has working SSH key access "
                    "before disabling password authentication or root access."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if reviews:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=" ".join(reviews),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the identified SSH settings and tighten them where "
                    "operationally appropriate."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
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
                "The evaluated SSH settings follow the current NextGenAlert "
                "baseline."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing SSH "
                "settings after upgrades and access-policy changes."
            ),
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _unknown_finding(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
        summary: str,
        recommendation: str,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="high",
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=recommendation,
            remediation_commands=[
                (
                    "sudo sshd -T -C "
                    "user=root,host=localhost,addr=127.0.0.1"
                ),
                "sudo sshd -t",
                "sudo nextgenalert scan",
            ],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_settings(output: str) -> dict[str, str]:
        settings: dict[str, str] = {}

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line or " " not in line:
                continue

            key, value = line.split(None, 1)
            settings[key.lower()] = value.strip()

        return settings

    @staticmethod
    def _safe_int(value: str) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _permission_problem(output: str) -> bool:
        messages = (
            "permission denied",
            "operation not permitted",
            "must be root",
            "could not load host key",
            "no hostkeys available",
        )

        return any(message in output for message in messages)

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "SSH is a common administrative entry point. Weak authentication "
            "and excessive authentication attempts can increase the likelihood "
            "of credential attacks and unauthorized remote access. Root-login "
            "and forwarding policies are evaluated separately by SSH-002 "
            "and SSH-003."
        )

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            (
                "sudo cp -a /etc/ssh/sshd_config "
                "/etc/ssh/sshd_config.nextgenalert-backup"
            ),
            (
                "sudo sshd -T -C "
                "user=root,host=localhost,addr=127.0.0.1 "
                "| grep -E "
                "'^(permitrootlogin|passwordauthentication|"
                "pubkeyauthentication|maxauthtries|"
                "permitemptypasswords|x11forwarding)'"
            ),
            "sudo sshd -t",
            "sudo systemctl reload ssh || sudo systemctl reload sshd",
        ]

    @staticmethod
    def _references() -> list[str]:
        return [
            "OpenSSH sshd_config documentation",
            "CIS Linux Benchmark: SSH Server Configuration",
            "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d/",
        ]
