from __future__ import annotations

import pwd
import stat
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class SSHAuthorizedKeysCheck(SecurityCheck):
    check_id = "SSH-005"
    title = "SSH authorized key permissions"
    category = "Remote Access"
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

    AUTHORIZED_KEY_FILES = (
        "authorized_keys",
        "authorized_keys2",
    )

    def run(self, distro: DistributionInfo) -> Finding:
        uid_min = self._uid_min()
        users = self._interactive_users(uid_min)

        evidence: list[dict[str, str]] = [
            {
                "uid_min": str(uid_min),
                "interactive_users_detected": str(len(users)),
                "authorized_key_files_checked": ", ".join(
                    self.AUTHORIZED_KEY_FILES
                ),
            }
        ]

        failures: list[str] = []
        reviews: list[str] = []
        authorized_key_files_found = 0

        for account in users:
            home_path = Path(account.pw_dir)
            ssh_directory = home_path / ".ssh"

            if not ssh_directory.exists():
                evidence.append(
                    {
                        "username": account.pw_name,
                        "path": str(ssh_directory),
                        "item_type": "ssh_directory",
                        "status": "not_present",
                    }
                )
                continue

            directory_result = self._inspect_path(
                path=ssh_directory,
                expected_uid=account.pw_uid,
                item_type="ssh_directory",
            )

            evidence.append(directory_result)

            if directory_result["status"] != "success":
                failures.append(
                    f"{account.pw_name}: .ssh directory could not be inspected."
                )
                continue

            if directory_result["file_type"] != "directory":
                failures.append(
                    f"{account.pw_name}: .ssh is not a regular directory."
                )
                continue

            directory_mode = int(directory_result["mode"], 8)

            if directory_result["owner_uid"] != str(account.pw_uid):
                failures.append(
                    f"{account.pw_name}: .ssh ownership is incorrect."
                )

            if directory_mode & 0o022:
                failures.append(
                    f"{account.pw_name}: .ssh is writable by group or other users."
                )

            if directory_mode & 0o007:
                reviews.append(
                    f"{account.pw_name}: .ssh is accessible by other users."
                )

            for filename in self.AUTHORIZED_KEY_FILES:
                key_path = ssh_directory / filename

                if not key_path.exists():
                    evidence.append(
                        {
                            "username": account.pw_name,
                            "path": str(key_path),
                            "item_type": "authorized_keys",
                            "status": "not_present",
                        }
                    )
                    continue

                authorized_key_files_found += 1

                key_result = self._inspect_path(
                    path=key_path,
                    expected_uid=account.pw_uid,
                    item_type="authorized_keys",
                )

                evidence.append(key_result)

                if key_result["status"] != "success":
                    failures.append(
                        f"{account.pw_name}: {filename} could not be inspected."
                    )
                    continue

                if key_result["file_type"] != "regular_file":
                    failures.append(
                        f"{account.pw_name}: {filename} is not a regular file."
                    )

                if key_result["owner_uid"] != str(account.pw_uid):
                    failures.append(
                        f"{account.pw_name}: {filename} ownership is incorrect."
                    )

                key_mode = int(key_result["mode"], 8)

                if key_mode & 0o022:
                    failures.append(
                        f"{account.pw_name}: {filename} is writable by group "
                        "or other users."
                    )

                if key_mode & 0o004:
                    reviews.append(
                        f"{account.pw_name}: {filename} is readable by other users."
                    )

        evidence[0]["authorized_key_files_found"] = str(
            authorized_key_files_found
        )

        if failures:
            messages = list(dict.fromkeys(failures + reviews))

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=" ".join(messages),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Correct ownership and permissions on affected .ssh "
                    "directories and authorized key files. Verify account "
                    "access before changing or removing keys."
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
                summary=" ".join(list(dict.fromkeys(reviews))),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review whether other local users require read or traversal "
                    "access to SSH key material. Restrict permissions where "
                    "that access is unnecessary."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if authorized_key_files_found == 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary=(
                    "No authorized_keys files were detected for regular "
                    "interactive users."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No authorized-key permission remediation is required. "
                    "Continue monitoring if key-based authentication is enabled."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        key_file_text = (
            "authorized key file"
            if authorized_key_files_found == 1
            else "authorized key files"
        )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="high",
            summary=(
                f"Detected {authorized_key_files_found} {key_file_text} "
                "with secure ownership and write permissions."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing "
                "authorized keys, ownership, and account access regularly."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _inspect_path(
        path: Path,
        expected_uid: int,
        item_type: str,
    ) -> dict[str, str]:
        try:
            item_stat = path.lstat()
        except OSError as exc:
            return {
                "path": str(path),
                "item_type": item_type,
                "status": "inspection_failed",
                "error": str(exc),
                "expected_owner_uid": str(expected_uid),
                "owner_uid": "unknown",
                "owner_gid": "unknown",
                "mode": "0",
                "permissions": "unknown",
                "file_type": "unknown",
            }

        if stat.S_ISREG(item_stat.st_mode):
            file_type = "regular_file"
        elif stat.S_ISDIR(item_stat.st_mode):
            file_type = "directory"
        elif stat.S_ISLNK(item_stat.st_mode):
            file_type = "symbolic_link"
        else:
            file_type = "other"

        return {
            "path": str(path),
            "item_type": item_type,
            "status": "success",
            "expected_owner_uid": str(expected_uid),
            "owner_uid": str(item_stat.st_uid),
            "owner_gid": str(item_stat.st_gid),
            "mode": oct(stat.S_IMODE(item_stat.st_mode)),
            "permissions": stat.filemode(item_stat.st_mode),
            "file_type": file_type,
        }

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
    def _remediation_commands() -> list[str]:
        return [
            "sudo chown -R <username>:<primary_group> /home/<username>/.ssh",
            "sudo chmod 700 /home/<username>/.ssh",
            "sudo chmod 600 /home/<username>/.ssh/authorized_keys",
            (
                "sudo find /home/<username>/.ssh "
                "-maxdepth 1 -type f -name 'authorized_keys*' -ls"
            ),
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "SSH authorized key files control key-based access to user "
            "accounts. Incorrect ownership or writable permissions may allow "
            "another local user or compromised process to add an unauthorized "
            "SSH key and gain persistent remote access."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "OpenSSH authorized_keys documentation",
            "CIS Linux Benchmark: SSH user key permissions",
            "sshd(8)",
            "authorized_keys(5)",
        ]
