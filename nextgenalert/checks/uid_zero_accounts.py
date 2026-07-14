from __future__ import annotations

import pwd

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class UIDZeroAccountsCheck(SecurityCheck):
    check_id = "IAM-003"
    title = "Accounts with UID 0"
    category = "Identity and Access Management"
    default_severity = "critical"
    requires_root = False

    def run(self, distro: DistributionInfo) -> Finding:
        uid_zero_accounts: list[dict[str, str]] = []

        for account in pwd.getpwall():
            if account.pw_uid != 0:
                continue

            uid_zero_accounts.append(
                {
                    "username": account.pw_name,
                    "uid": str(account.pw_uid),
                    "gid": str(account.pw_gid),
                    "home": account.pw_dir,
                    "shell": account.pw_shell,
                }
            )

        usernames = [
            account["username"]
            for account in uid_zero_accounts
        ]

        unexpected_accounts = [
            username
            for username in usernames
            if username != "root"
        ]

        evidence = [
            {
                "uid_zero_account_count": str(len(uid_zero_accounts)),
                "uid_zero_usernames": ", ".join(usernames) or "none",
                "unexpected_uid_zero_accounts": (
                    ", ".join(unexpected_accounts)
                    if unexpected_accounts
                    else "none"
                ),
            }
        ]

        evidence.extend(uid_zero_accounts)

        if unexpected_accounts:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="critical",
                summary=(
                    f"Detected {len(unexpected_accounts)} non-root account(s) "
                    f"with UID 0: {', '.join(unexpected_accounts)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Investigate every unexpected UID 0 account immediately. "
                    "Remove the account or assign a unique non-zero UID after "
                    "confirming application and ownership dependencies."
                ),
                remediation_commands=[
                    "getent passwd | awk -F: '($3 == 0) {print $1 \":\" $3 \":\" $7}'",
                    "sudo usermod -u <new_uid> <username>",
                    "sudo find / -xdev -user <old_uid> -ls",
                ],
                references=[
                    "CIS Linux Benchmark: Ensure root is the only UID 0 account",
                    "/etc/passwd",
                    "passwd(5)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if usernames == ["root"]:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="critical",
                summary="The root account is the only account with UID 0.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No immediate remediation is required. Continue monitoring "
                    "for unauthorized account and UID changes."
                ),
                remediation_commands=[],
                references=[
                    "CIS Linux Benchmark: Ensure root is the only UID 0 account",
                    "/etc/passwd",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="critical",
            summary="No UID 0 account was detected, including root.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review the local account database. A standard Linux system "
                "normally requires a root account with UID 0."
            ),
            remediation_commands=[
                "getent passwd | awk -F: '($3 == 0) {print $1 \":\" $3 \":\" $7}'",
                "getent passwd root",
            ],
            references=[
                "/etc/passwd",
                "passwd(5)",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Any account with UID 0 has root-equivalent privileges regardless "
            "of its username. Unexpected UID 0 accounts can provide complete "
            "system control and may conceal unauthorized administrative access."
        )
