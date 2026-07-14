from __future__ import annotations

import grp
import pwd
import stat
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class HomeDirectoryPermissionsCheck(SecurityCheck):
    check_id = "FS-004"
    title = "User home directory permissions"
    category = "Filesystem Security"
    default_severity = "high"
    requires_root = True

    LOGIN_DEFS_PATH = Path("/etc/login.defs")
    DEFAULT_UID_MIN = 1000

    NON_INTERACTIVE_SHELLS = {
        "/bin/false",
        "/usr/bin/false",
        "/sbin/nologin",
        "/usr/sbin/nologin",
        "/bin/nologin",
    }

    def run(self, distro: DistributionInfo) -> Finding:
        uid_min = self._uid_min()
        users = self._interactive_users(uid_min)

        evidence: list[dict[str, str]] = [
            {
                "uid_min": str(uid_min),
                "interactive_users_detected": str(len(users)),
                "baseline": (
                    "Home must exist, be owned by the account, "
                    "not be world writable, and not be group writable."
                ),
            }
        ]

        failures: list[str] = []
        reviews: list[str] = []

        for account in users:
            home_path = Path(account.pw_dir)

            if not home_path.exists():
                failures.append(
                    f"{account.pw_name}: home directory does not exist."
                )

                evidence.append(
                    {
                        "username": account.pw_name,
                        "uid": str(account.pw_uid),
                        "home": str(home_path),
                        "status": "missing",
                    }
                )
                continue

            try:
                home_stat = home_path.stat()
            except OSError as exc:
                failures.append(
                    f"{account.pw_name}: home directory could not be inspected."
                )

                evidence.append(
                    {
                        "username": account.pw_name,
                        "uid": str(account.pw_uid),
                        "home": str(home_path),
                        "status": "inspection_failed",
                        "error": str(exc),
                    }
                )
                continue

            mode = stat.S_IMODE(home_stat.st_mode)
            permissions = stat.filemode(home_stat.st_mode)

            owner_name = self._uid_name(home_stat.st_uid)
            group_name = self._gid_name(home_stat.st_gid)

            issues: list[str] = []

            if home_stat.st_uid != account.pw_uid:
                issues.append(
                    f"owner is {owner_name}, expected {account.pw_name}"
                )
                failures.append(
                    f"{account.pw_name}: home directory ownership is incorrect."
                )

            if mode & stat.S_IWOTH:
                issues.append("world writable")
                failures.append(
                    f"{account.pw_name}: home directory is world writable."
                )

            if mode & stat.S_IWGRP:
                issues.append("group writable")
                failures.append(
                    f"{account.pw_name}: home directory is group writable."
                )

            if mode & stat.S_IROTH or mode & stat.S_IXOTH:
                issues.append("accessible by other users")
                reviews.append(
                    f"{account.pw_name}: home directory is accessible by other users."
                )

            evidence.append(
                {
                    "username": account.pw_name,
                    "uid": str(account.pw_uid),
                    "primary_gid": str(account.pw_gid),
                    "shell": account.pw_shell,
                    "home": str(home_path),
                    "owner": owner_name,
                    "owner_uid": str(home_stat.st_uid),
                    "group": group_name,
                    "group_gid": str(home_stat.st_gid),
                    "permissions": permissions,
                    "mode": oct(mode),
                    "issues": ", ".join(issues) or "none",
                }
            )

        if not users:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary=(
                    "No regular interactive user accounts were detected "
                    f"with UID {uid_min} or greater."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No user-home remediation is required for the current "
                    "account population."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if failures:
            summary_parts = self._unique_messages(failures)

            if reviews:
                summary_parts.extend(self._unique_messages(reviews))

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
                    "Correct home-directory ownership and remove unnecessary "
                    "group or world access. Verify application and shared-group "
                    "requirements before changing permissions."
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
                summary=" ".join(self._unique_messages(reviews)),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review whether other local users require access to these "
                    "home directories. Restrict permissions where that access "
                    "is not explicitly required."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        directory_text = (
            "The inspected home directory meets"
            if len(users) == 1
            else f"All {len(users)} inspected home directories meet"
        )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="high",
            summary=(
                f"{directory_text} the current NextGenAlert ownership "
                "and write-permission baseline."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "home-directory ownership and permissions."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _interactive_users(
        self,
        uid_min: int,
    ) -> list[pwd.struct_passwd]:
        users: list[pwd.struct_passwd] = []

        for account in pwd.getpwall():
            if account.pw_uid < uid_min:
                continue

            if account.pw_name == "nobody":
                continue

            if account.pw_shell in self.NON_INTERACTIVE_SHELLS:
                continue

            if not account.pw_dir or account.pw_dir == "/nonexistent":
                continue

            users.append(account)

        return sorted(users, key=lambda account: account.pw_uid)

    def _uid_min(self) -> int:
        if not self.LOGIN_DEFS_PATH.exists():
            return self.DEFAULT_UID_MIN

        try:
            lines = self.LOGIN_DEFS_PATH.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError:
            return self.DEFAULT_UID_MIN

        for raw_line in lines:
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            parts = line.split()

            if len(parts) >= 2 and parts[0] == "UID_MIN":
                try:
                    return int(parts[1])
                except ValueError:
                    return self.DEFAULT_UID_MIN

        return self.DEFAULT_UID_MIN

    @staticmethod
    def _uid_name(uid: int) -> str:
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return f"uid:{uid}"

    @staticmethod
    def _gid_name(gid: int) -> str:
        try:
            return grp.getgrgid(gid).gr_name
        except KeyError:
            return f"gid:{gid}"

    @staticmethod
    def _unique_messages(messages: list[str]) -> list[str]:
        return list(dict.fromkeys(messages))

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Home directories frequently contain SSH keys, credentials, "
            "shell history, configuration files, and sensitive user data. "
            "Incorrect ownership or overly permissive access can expose or "
            "allow modification of this information by other local users."
        )

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            "getent passwd <username>",
            "sudo stat -c '%U:%G %a %n' /home/<username>",
            "sudo chown <username>:<primary_group> /home/<username>",
            "sudo chmod 0750 /home/<username>",
        ]

    @staticmethod
    def _references() -> list[str]:
        return [
            "CIS Linux Benchmark: User home directory permissions",
            "/etc/passwd",
            "/etc/login.defs",
            "chmod(1)",
            "chown(1)",
            "stat(1)",
        ]
