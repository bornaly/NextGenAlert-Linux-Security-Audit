from __future__ import annotations

import os
import stat
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class WorldWritableFilesCheck(SecurityCheck):
    check_id = "FS-001"
    title = "World-writable system files"
    category = "Filesystem Security"
    default_severity = "high"
    requires_root = True

    SCAN_PATHS = (
        Path("/etc"),
        Path("/usr/bin"),
        Path("/usr/sbin"),
        Path("/usr/local/bin"),
        Path("/usr/local/sbin"),
        Path("/bin"),
        Path("/sbin"),
        Path("/var/lib"),
        Path("/var/www"),
    )

    MAX_EVIDENCE_ITEMS = 50

    def run(self, distro: DistributionInfo) -> Finding:
        findings: list[dict[str, str]] = []
        scanned_files = 0
        skipped_paths = 0
        permission_errors = 0

        for scan_path in self.SCAN_PATHS:
            if not scan_path.exists():
                skipped_paths += 1
                continue

            for root, directories, files in os.walk(
                scan_path,
                topdown=True,
                followlinks=False,
            ):
                directories[:] = [
                    directory
                    for directory in directories
                    if not self._should_skip_directory(
                        Path(root) / directory
                    )
                ]

                for filename in files:
                    file_path = Path(root) / filename

                    try:
                        file_stat = file_path.lstat()
                    except (PermissionError, FileNotFoundError, OSError):
                        permission_errors += 1
                        continue

                    if stat.S_ISLNK(file_stat.st_mode):
                        continue

                    if not stat.S_ISREG(file_stat.st_mode):
                        continue

                    scanned_files += 1

                    if file_stat.st_mode & stat.S_IWOTH:
                        if len(findings) < self.MAX_EVIDENCE_ITEMS:
                            findings.append(
                                {
                                    "path": str(file_path),
                                    "permissions": stat.filemode(
                                        file_stat.st_mode
                                    ),
                                    "mode": oct(
                                        stat.S_IMODE(file_stat.st_mode)
                                    ),
                                    "uid": str(file_stat.st_uid),
                                    "gid": str(file_stat.st_gid),
                                    "size_bytes": str(file_stat.st_size),
                                }
                            )

        evidence: list[dict[str, str]] = [
            {
                "paths_scanned": ", ".join(
                    str(path)
                    for path in self.SCAN_PATHS
                ),
                "regular_files_scanned": str(scanned_files),
                "world_writable_files_found": str(len(findings)),
                "evidence_limit": str(self.MAX_EVIDENCE_ITEMS),
                "missing_scan_paths": str(skipped_paths),
                "unreadable_or_changed_files": str(permission_errors),
            }
        ]

        evidence.extend(findings)

        if findings:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=(
                    f"Detected {len(findings)} world-writable file(s) "
                    "within the scoped system paths."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review every affected file and remove world-write "
                    "permissions unless the access is explicitly required "
                    "and documented. Verify application behavior before "
                    "changing permissions."
                ),
                remediation_commands=[
                    (
                        "sudo find /etc /usr/bin /usr/sbin "
                        "/usr/local/bin /usr/local/sbin "
                        "/var/lib /var/www "
                        "-xdev -type f -perm -0002 -ls"
                    ),
                    "sudo chmod o-w <path>",
                    "sudo chown <owner>:<group> <path>",
                ],
                references=[
                    "CIS Linux Benchmark: World-writable files",
                    "chmod(1)",
                    "find(1)",
                ],
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if scanned_files == 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="high",
                summary=(
                    "No regular files were inspected within the configured "
                    "system paths."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review filesystem access and run the audit with sudo."
                ),
                remediation_commands=[
                    "sudo nextgenalert scan",
                ],
                references=[
                    "CIS Linux Benchmark: World-writable files",
                ],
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
                "No world-writable regular files were detected within "
                "the scoped system paths."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "permissions on system and application files."
            ),
            remediation_commands=[],
            references=[
                "CIS Linux Benchmark: World-writable files",
                "chmod(1)",
                "find(1)",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _should_skip_directory(path: Path) -> bool:
        skipped_names = {
            ".cache",
            ".git",
            "__pycache__",
            "lost+found",
            "tmp",
            "cache",
        }

        return path.name.lower() in skipped_names

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "World-writable system files can be modified by any local user. "
            "An attacker may alter scripts, configuration files, application "
            "content, or executable paths to gain persistence, elevate "
            "privileges, or disrupt services."
        )
