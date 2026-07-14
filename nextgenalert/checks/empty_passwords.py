from __future__ import annotations

import os
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class EmptyPasswordsCheck(SecurityCheck):
    check_id = "IAM-002"
    title = "Accounts with empty passwords"
    category = "Identity and Access Management"
    default_severity = "critical"
    requires_root = True

    SHADOW_PATH = Path("/etc/shadow")

    def run(self, distro: DistributionInfo) -> Finding:
        if os.geteuid() != 0:
            return self._unknown_finding(
                distro=distro,
                summary=(
                    "The password database could not be inspected without "
                    "elevated privileges."
                ),
                evidence=[
                    {
                        "file": str(self.SHADOW_PATH),
                        "status": "permission_required",
                    }
                ],
            )

        if not self.SHADOW_PATH.exists():
            return self._unknown_finding(
                distro=distro,
                summary="/etc/shadow was not found.",
                evidence=[
                    {
                        "file": str(self.SHADOW_PATH),
                        "status": "not_found",
                    }
                ],
            )

        try:
            shadow_lines = self.SHADOW_PATH.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError as exc:
            return self._unknown_finding(
                distro=distro,
                summary="The password database could not be read.",
                evidence=[
                    {
                        "file": str(self.SHADOW_PATH),
                        "error": str(exc),
                    }
                ],
            )

        empty_password_accounts: list[str] = []
        locked_accounts = 0
        inspected_accounts = 0

        for raw_line in shadow_lines:
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            fields = line.split(":")

            if len(fields) < 2:
                continue

            username = fields[0].strip()
            password_field = fields[1]

            inspected_accounts += 1

            if password_field.startswith(("!", "*")):
                locked_accounts += 1
                continue

            if password_field == "":
                empty_password_accounts.append(username)

        evidence = [
            {
                "file": str(self.SHADOW_PATH),
                "accounts_inspected": str(inspected_accounts),
                "locked_accounts": str(locked_accounts),
                "empty_password_accounts": (
                    ", ".join(empty_password_accounts)
                    if empty_password_accounts
                    else "none"
                ),
            }
        ]

        if empty_password_accounts:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="critical",
                summary=(
                    f"Detected {len(empty_password_accounts)} account(s) with "
                    f"empty password fields: "
                    f"{', '.join(empty_password_accounts)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Immediately lock or assign strong credentials to every "
                    "affected account. Confirm whether each account is required."
                ),
                remediation_commands=[
                    "sudo passwd -S <username>",
                    "sudo passwd -l <username>",
                    "sudo passwd <username>",
                ],
                references=[
                    "CIS Linux Benchmark: Ensure no accounts have empty passwords",
                    "/etc/shadow",
                    "passwd(1)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="critical",
            summary="No accounts with empty password fields were detected.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "account creation and password-state changes."
            ),
            remediation_commands=[],
            references=[
                "CIS Linux Benchmark: Ensure no accounts have empty passwords",
                "/etc/shadow",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _unknown_finding(
        self,
        distro: DistributionInfo,
        summary: str,
        evidence: list[dict[str, str]],
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="critical",
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Run the audit with sudo and inspect the password database."
            ),
            remediation_commands=[
                "sudo awk -F: '($2 == \"\") {print $1}' /etc/shadow",
                "sudo nextgenalert scan",
            ],
            references=[
                "CIS Linux Benchmark: Ensure no accounts have empty passwords",
                "/etc/shadow",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "An account with an empty password may allow authentication "
            "without a secret, depending on PAM and service configuration. "
            "This can provide unauthorized local or remote access."
        )
