from __future__ import annotations

import platform
import socket

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class SystemIdentityCheck(SecurityCheck):
    check_id = "SYS-000"
    title = "System identity"
    category = "System"
    default_severity = "info"
    requires_root = False

    def run(self, distro: DistributionInfo) -> Finding:
        hostname = socket.gethostname()
        kernel = platform.release()

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="review",
            severity="info",
            summary=f"Detected host {hostname} running {distro.name}.",
            evidence=[
                {
                    "hostname": hostname,
                    "distribution": distro.name,
                    "distribution_id": distro.distro_id,
                    "version": distro.version_id,
                    "kernel": kernel,
                    "family": distro.family,
                }
            ],
            why_it_matters=(
                "Accurate system identification ensures security checks and "
                "remediation guidance match the operating system."
            ),
            recommendation="Confirm the detected operating system and hostname are correct.",
            references=["/etc/os-release", "uname"],
            requires_root=self.requires_root,
            distribution_family="all",
        )
