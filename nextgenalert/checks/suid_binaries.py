from __future__ import annotations

import os
import stat
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class SUIDBinariesCheck(SecurityCheck):
    check_id = "FS-002"
    title = "SUID executables"
    category = "Filesystem Security"
    default_severity = "medium"
    requires_root = True

    SCAN_PATHS = (
        Path("/bin"),
        Path("/sbin"),
        Path("/usr/bin"),
        Path("/usr/sbin"),
        Path("/usr/local/bin"),
        Path("/usr/local/sbin"),
    )

    MAX_EVIDENCE_ITEMS = 100

    COMMON_SUID_PATHS = {
        "/usr/bin/passwd",
        "/usr/bin/su",
        "/usr/bin/chsh",
        "/usr/bin/chfn",
        "/usr/bin/gpasswd",
        "/usr/bin/newgrp",
        "/usr/bin/mount",
        "/usr/bin/umount",
        "/usr/bin/pkexec",
        "/usr/bin/fusermount3",
        "/usr/bin/ntfs-3g",
    }

    def run(self, distro: DistributionInfo) -> Finding:
        suid_files: list[dict[str, str]] = []
        seen_files: set[tuple[int, int]] = set()

        scanned_files = 0
        duplicate_files_skipped = 0
        permission_errors = 0
        missing_paths = 0

        for scan_path in self.SCAN_PATHS:
            if not scan_path.exists():
                missing_paths += 1
                continue

            for root, directories, files in os.walk(
                scan_path,
                topdown=True,
                followlinks=False,
            ):
                directories[:] = [
                    directory
                    for directory in directories
                    if directory not in {".git", "__pycache__"}
                ]

                for filename in files:
                    file_path = Path(root) / filename

                    try:
                        file_stat = file_path.stat()
                    except (PermissionError, FileNotFoundError, OSError):
                        permission_errors += 1
                        continue

                    if not stat.S_ISREG(file_stat.st_mode):
                        continue

                    identity = (
                        file_stat.st_dev,
                        file_stat.st_ino,
                    )

                    if identity in seen_files:
                        duplicate_files_skipped += 1
                        continue

                    seen_files.add(identity)
                    scanned_files += 1

                    if not file_stat.st_mode & stat.S_ISUID:
                        continue

                    try:
                        resolved_path = str(
                            file_path.resolve(strict=True)
                        )
                    except (FileNotFoundError, OSError):
                        resolved_path = str(file_path)

                    package_owner = self._package_owner(
                        resolved_path,
                        distro,
                    )

                    classification = self._classify(
                        resolved_path=resolved_path,
                        package_owner=package_owner,
                    )

                    if len(suid_files) < self.MAX_EVIDENCE_ITEMS:
                        suid_files.append(
                            {
                                "display_name": file_path.name,
                                "path": str(file_path),
                                "resolved_path": resolved_path,
                                "package_owner": package_owner,
                                "permissions": stat.filemode(
                                    file_stat.st_mode
                                ),
                                "mode": oct(
                                    stat.S_IMODE(file_stat.st_mode)
                                ),
                                "uid": str(file_stat.st_uid),
                                "gid": str(file_stat.st_gid),
                                "device": str(file_stat.st_dev),
                                "inode": str(file_stat.st_ino),
                                "classification": classification,
                            }
                        )

        high_review = [
            item
            for item in suid_files
            if item["classification"] == "unowned_high_review"
        ]

        package_review = [
            item
            for item in suid_files
            if item["classification"] == "package_owned_review"
        ]

        evidence: list[dict[str, str]] = [
            {
                "paths_scanned": ", ".join(
                    str(path)
                    for path in self.SCAN_PATHS
                ),
                "unique_regular_files_scanned": str(scanned_files),
                "duplicate_files_skipped": str(
                    duplicate_files_skipped
                ),
                "unique_suid_files_found": str(len(suid_files)),
                "known_expected_files": str(
                    sum(
                        item["classification"] == "commonly_expected"
                        for item in suid_files
                    )
                ),
                "package_owned_review_files": str(
                    len(package_review)
                ),
                "unowned_high_review_files": str(
                    len(high_review)
                ),
                "missing_scan_paths": str(missing_paths),
                "unreadable_or_changed_files": str(
                    permission_errors
                ),
                "evidence_limit": str(
                    self.MAX_EVIDENCE_ITEMS
                ),
            }
        ]

        evidence.extend(suid_files)

        if not suid_files:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="pass",
                severity="medium",
                summary=(
                    "No SUID executables were detected within "
                    "the scoped system paths."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No immediate remediation is required. Continue "
                    "monitoring for newly introduced SUID files."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        review_items = package_review + high_review

        if review_items:
            names = ", ".join(
                item["display_name"]
                for item in review_items[:10]
            )

            summary = (
                f"Detected {len(suid_files)} unique SUID executable(s), "
                f"including {len(review_items)} requiring additional "
                f"review: {names}."
            )
        else:
            summary = (
                f"Detected {len(suid_files)} unique SUID executable(s). "
                "All matched the current expected baseline."
            )

        severity = "high" if high_review else "medium"

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="review",
            severity=severity,
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Confirm every SUID binary is required, supplied by a "
                "trusted package, correctly owned, and not writable by "
                "unprivileged users. Prioritize files without a package "
                "owner. Remove the SUID bit only after testing impact."
            ),
            remediation_commands=[
                (
                    "sudo find /bin /sbin /usr/bin /usr/sbin "
                    "/usr/local/bin /usr/local/sbin "
                    "-xdev -type f -perm -4000 -ls"
                ),
                "dpkg-query -S <path> || rpm -qf <path>",
                "sudo chmod u-s <path>",
            ],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _package_owner(
        self,
        path: str,
        distro: DistributionInfo,
    ) -> str:
        if distro.family == "debian" and command_exists("dpkg-query"):
            result = run_command(
                ["dpkg-query", "-S", path],
                timeout=10,
            )

            if result.return_code == 0 and result.stdout.strip():
                return result.stdout.split(":", 1)[0].strip()

        if distro.family == "rhel" and command_exists("rpm"):
            result = run_command(
                ["rpm", "-qf", path],
                timeout=10,
            )

            if result.return_code == 0 and result.stdout.strip():
                return result.stdout.strip()

        return "unowned_or_unknown"

    def _classify(
        self,
        resolved_path: str,
        package_owner: str,
    ) -> str:
        if resolved_path in self.COMMON_SUID_PATHS:
            return "commonly_expected"

        if package_owner != "unowned_or_unknown":
            return "package_owned_review"

        return "unowned_high_review"

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "SUID executables run with the file owner's privileges, "
            "often root. A vulnerable, unexpected, unowned, or improperly "
            "writable SUID binary may allow local privilege escalation."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "CIS Linux Benchmark: Review SUID executables",
            "dpkg-query(1)",
            "rpm(8)",
            "find(1)",
            "chmod(1)",
            "stat(2)",
        ]
