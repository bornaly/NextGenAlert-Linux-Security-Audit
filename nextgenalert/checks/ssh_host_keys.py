from __future__ import annotations

import os
import stat
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class SSHHostKeysCheck(SecurityCheck):
    check_id = "SSH-004"
    title = "SSH host key permissions"
    category = "Remote Access"
    default_severity = "high"
    requires_root = True

    SSH_DIRECTORY = Path("/etc/ssh")

    def run(self, distro: DistributionInfo) -> Finding:
        if not self.SSH_DIRECTORY.exists():
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary="/etc/ssh was not detected.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No SSH host-key remediation is required unless the "
                    "OpenSSH server is installed."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        private_keys = sorted(
            path
            for path in self.SSH_DIRECTORY.glob("ssh_host_*_key")
            if path.is_file()
        )

        public_keys = sorted(
            path
            for path in self.SSH_DIRECTORY.glob("ssh_host_*_key.pub")
            if path.is_file()
        )

        evidence: list[dict[str, str]] = [
            {
                "ssh_directory": str(self.SSH_DIRECTORY),
                "private_key_count": str(len(private_keys)),
                "public_key_count": str(len(public_keys)),
            }
        ]

        failures: list[str] = []
        reviews: list[str] = []

        for key_path in private_keys:
            result = self._inspect_key(
                key_path,
                private=True,
            )

            evidence.append(result)

            if result["owner_uid"] != "0":
                failures.append(
                    f"{key_path.name} is not owned by root."
                )

            mode = int(result["mode"], 8)

            if mode & 0o077:
                failures.append(
                    f"{key_path.name} is accessible by group or other users."
                )

            if result["file_type"] != "regular_file":
                failures.append(
                    f"{key_path.name} is not a regular file."
                )

        for key_path in public_keys:
            result = self._inspect_key(
                key_path,
                private=False,
            )

            evidence.append(result)

            if result["owner_uid"] != "0":
                reviews.append(
                    f"{key_path.name} is not owned by root."
                )

            mode = int(result["mode"], 8)

            if mode & 0o022:
                failures.append(
                    f"{key_path.name} is writable by group or other users."
                )

        if not private_keys:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary="No SSH private host keys were detected.",
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm whether the OpenSSH server is installed and "
                    "generate host keys if SSH service is required."
                ),
                remediation_commands=[
                    "sudo ssh-keygen -A",
                    "sudo ls -la /etc/ssh/ssh_host_*",
                    "sudo systemctl restart ssh || sudo systemctl restart sshd",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if failures:
            summary_parts = list(dict.fromkeys(failures + reviews))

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
                    "Correct SSH host-key ownership and permissions. Private "
                    "host keys should normally be owned by root and accessible "
                    "only by root."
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
                    "Review public host-key ownership and align it with the "
                    "approved OpenSSH package baseline."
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
                f"Detected {len(private_keys)} private SSH host key(s) with "
                "secure ownership and permissions."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "host-key ownership, permissions, and unexpected replacements."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _inspect_key(
        path: Path,
        private: bool,
    ) -> dict[str, str]:
        try:
            file_stat = path.lstat()
        except OSError as exc:
            return {
                "path": str(path),
                "key_type": "private" if private else "public",
                "inspection_status": "failed",
                "error": str(exc),
                "owner_uid": "unknown",
                "owner_gid": "unknown",
                "mode": "0",
                "permissions": "unknown",
                "file_type": "unknown",
            }

        if stat.S_ISREG(file_stat.st_mode):
            file_type = "regular_file"
        elif stat.S_ISLNK(file_stat.st_mode):
            file_type = "symbolic_link"
        else:
            file_type = "other"

        return {
            "path": str(path),
            "key_type": "private" if private else "public",
            "inspection_status": "success",
            "owner_uid": str(file_stat.st_uid),
            "owner_gid": str(file_stat.st_gid),
            "mode": oct(stat.S_IMODE(file_stat.st_mode)),
            "permissions": stat.filemode(file_stat.st_mode),
            "size_bytes": str(file_stat.st_size),
            "file_type": file_type,
        }

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            "sudo chown root:root /etc/ssh/ssh_host_*",
            "sudo chmod 600 /etc/ssh/ssh_host_*_key",
            "sudo chmod 644 /etc/ssh/ssh_host_*_key.pub",
            "sudo sshd -t",
            "sudo ls -la /etc/ssh/ssh_host_*",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "SSH private host keys identify the server to clients. If an "
            "unprivileged user can read or modify them, an attacker may "
            "impersonate the server, intercept connections, or undermine "
            "host-key trust."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "OpenSSH host key documentation",
            "CIS Linux Benchmark: SSH host key permissions",
            "/etc/ssh/",
            "ssh-keygen(1)",
            "sshd(8)",
        ]
