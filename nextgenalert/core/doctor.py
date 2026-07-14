from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass

from nextgenalert.core.distribution import detect_distribution


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    status: str
    details: str


REQUIRED_COMMANDS = {
    "python3": "Python runtime",
    "uname": "Kernel information",
    "df": "Filesystem usage",
    "ss": "Listening services",
    "find": "Filesystem security checks",
}

OPTIONAL_COMMANDS = {
    "sshd": "Effective SSH configuration",
    "ufw": "Ubuntu firewall inspection",
    "firewall-cmd": "RHEL-family firewall inspection",
    "nft": "nftables inspection",
    "aa-status": "AppArmor inspection",
    "getenforce": "SELinux inspection",
    "systemctl": "Service inspection",
    "apt": "Debian-family package updates",
    "dnf": "RHEL-family package updates",
    "yum": "Legacy RHEL-family package updates",
}


def _check_commands(commands: dict[str, str], required: bool) -> list[DoctorCheck]:
    results: list[DoctorCheck] = []

    for command, purpose in commands.items():
        path = shutil.which(command)

        if path:
            results.append(
                DoctorCheck(
                    name=command,
                    status="PASS",
                    details=f"{purpose}: {path}",
                )
            )
        else:
            status = "FAIL" if required else "INFO"
            results.append(
                DoctorCheck(
                    name=command,
                    status=status,
                    details=f"{purpose}: not installed or not in PATH",
                )
            )

    return results


def run_doctor() -> int:
    distro = detect_distribution()

    print("NextGenAlert System Doctor")
    print("=" * 55)
    print(f"Python          : {sys.version.split()[0]}")
    print(f"Distribution    : {distro.name}")
    print(f"Distribution ID : {distro.distro_id}")
    print(f"Version         : {distro.version_id}")
    print(f"Family          : {distro.family}")
    print(f"Supported       : {'Yes' if distro.supported else 'No'}")
    print(f"Running as root : {'Yes' if os.geteuid() == 0 else 'No'}")
    print()

    results = [
        *_check_commands(REQUIRED_COMMANDS, required=True),
        *_check_commands(OPTIONAL_COMMANDS, required=False),
    ]

    for result in results:
        marker = {
            "PASS": "[PASS]",
            "FAIL": "[FAIL]",
            "INFO": "[INFO]",
        }.get(result.status, "[INFO]")

        print(f"{marker:<7} {result.name:<14} {result.details}")

    required_failures = [
        result
        for result in results
        if result.status == "FAIL"
    ]

    print()
    print("=" * 55)

    if not distro.supported:
        print("Result: unsupported Linux distribution")
        return 2

    if required_failures:
        print(f"Result: {len(required_failures)} required dependency issue(s)")
        return 1

    print("Result: system is ready for NextGenAlert")
    return 0
