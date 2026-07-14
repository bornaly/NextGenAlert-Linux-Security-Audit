from __future__ import annotations

import grp
import pwd

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class PrivilegedUsersCheck(SecurityCheck):
    check_id = "IAM-001"
    title = "Privileged administrative users"
    category = "Identity and Access Management"
    default_severity = "info"
    requires_root = False

    ADMIN_GROUPS = ("sudo", "wheel")

    def run(self, distro: DistributionInfo) -> Finding:
        privileged_users: set[str] = set()
        evidence: list[dict[str, str]] = []

        for group_name in self.ADMIN_GROUPS:
            group_result = self._inspect_group(group_name)

            if group_result is None:
                evidence.append(
                    {
                        "group": group_name,
                        "status": "not_present",
                        "members": "none",
                    }
                )
                continue

            group_id, members = group_result
            primary_members = self._primary_group_members(group_id)

            all_members = sorted(set(members) | set(primary_members))
            privileged_users.update(all_members)

            evidence.append(
                {
                    "group": group_name,
                    "status": "present",
                    "group_id": str(group_id),
                    "supplementary_members": ", ".join(sorted(members)) or "none",
                    "primary_members": ", ".join(sorted(primary_members)) or "none",
                    "all_members": ", ".join(all_members) or "none",
                }
            )

        root_account = self._root_account_details()
        evidence.append(root_account)

        privileged_users.discard("root")
        sorted_users = sorted(privileged_users)

        if sorted_users:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="info",
                summary=(
                    f"Detected {len(sorted_users)} non-root privileged "
                    f"administrative user(s): {', '.join(sorted_users)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm every privileged account has an active business "
                    "need, individual ownership, strong authentication, and "
                    "appropriate sudo restrictions. Remove stale or shared "
                    "administrative access."
                ),
                remediation_commands=[
                    "getent group sudo",
                    "getent group wheel",
                    "sudo -l -U <username>",
                ],
                references=[
                    "CIS Linux Benchmark: Ensure access to the su command is restricted",
                    "CIS Linux Benchmark: Configure sudo",
                    "/etc/group",
                    "/etc/sudoers",
                    "/etc/sudoers.d/",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="info",
            summary=(
                "No non-root users were detected in the sudo or wheel "
                "administrative groups."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing "
                "privileged group membership regularly."
            ),
            remediation_commands=[],
            references=[
                "CIS Linux Benchmark: Configure sudo",
                "/etc/group",
                "/etc/sudoers",
                "/etc/sudoers.d/",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _inspect_group(
        group_name: str,
    ) -> tuple[int, list[str]] | None:
        try:
            group_entry = grp.getgrnam(group_name)
        except KeyError:
            return None

        return group_entry.gr_gid, list(group_entry.gr_mem)

    @staticmethod
    def _primary_group_members(group_id: int) -> list[str]:
        members: list[str] = []

        for account in pwd.getpwall():
            if account.pw_gid == group_id:
                members.append(account.pw_name)

        return members

    @staticmethod
    def _root_account_details() -> dict[str, str]:
        try:
            root_account = pwd.getpwnam("root")

            return {
                "account": "root",
                "uid": str(root_account.pw_uid),
                "gid": str(root_account.pw_gid),
                "shell": root_account.pw_shell,
                "home": root_account.pw_dir,
                "status": "present",
            }

        except KeyError:
            return {
                "account": "root",
                "status": "not_present",
            }

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Privileged accounts can modify security controls, install "
            "software, access sensitive data, and take full control of the "
            "system. Unnecessary, shared, or stale administrative access "
            "increases the impact of credential compromise and insider misuse."
        )
