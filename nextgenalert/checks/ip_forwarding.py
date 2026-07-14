from __future__ import annotations

from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class IPForwardingCheck(SecurityCheck):
    check_id = "NET-003"
    title = "IP forwarding"
    category = "Network Security"
    default_severity = "medium"
    requires_root = False

    IPV4_FORWARDING = Path("/proc/sys/net/ipv4/ip_forward")
    IPV6_FORWARDING = Path("/proc/sys/net/ipv6/conf/all/forwarding")

    def run(self, distro: DistributionInfo) -> Finding:
        ipv4_value = self._read_value(self.IPV4_FORWARDING)
        ipv6_value = self._read_value(self.IPV6_FORWARDING)

        evidence = [
            {
                "ipv4_path": str(self.IPV4_FORWARDING),
                "ipv4_forwarding": ipv4_value,
                "ipv6_path": str(self.IPV6_FORWARDING),
                "ipv6_forwarding": ipv6_value,
            }
        ]

        enabled_protocols: list[str] = []
        unknown_protocols: list[str] = []

        if ipv4_value == "1":
            enabled_protocols.append("IPv4")
        elif ipv4_value not in {"0", "not_available"}:
            unknown_protocols.append("IPv4")

        if ipv6_value == "1":
            enabled_protocols.append("IPv6")
        elif ipv6_value not in {"0", "not_available"}:
            unknown_protocols.append("IPv6")

        if enabled_protocols:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "IP forwarding is enabled for "
                    f"{', '.join(enabled_protocols)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm this host is intended to route traffic, operate "
                    "as a VPN gateway, firewall, container node, or network "
                    "appliance. Disable forwarding when it is not required."
                ),
                remediation_commands=[
                    "sysctl net.ipv4.ip_forward",
                    "sysctl net.ipv6.conf.all.forwarding",
                    "sudo sysctl -w net.ipv4.ip_forward=0",
                    "sudo sysctl -w net.ipv6.conf.all.forwarding=0",
                    (
                        "grep -R "
                        "'net\\.ipv[46].*forward' "
                        "/etc/sysctl.conf /etc/sysctl.d 2>/dev/null"
                    ),
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if unknown_protocols:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary=(
                    "IP forwarding status could not be fully determined for "
                    f"{', '.join(unknown_protocols)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the kernel forwarding settings and persistent "
                    "sysctl configuration manually."
                ),
                remediation_commands=[
                    "sysctl net.ipv4.ip_forward",
                    "sysctl net.ipv6.conf.all.forwarding",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="medium",
            summary="IPv4 and IPv6 forwarding are disabled.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "kernel forwarding settings after network or container changes."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _read_value(path: Path) -> str:
        if not path.exists():
            return "not_available"

        try:
            return path.read_text(
                encoding="utf-8",
                errors="replace",
            ).strip()
        except OSError:
            return "read_error"

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "IP forwarding allows the host to route traffic between network "
            "interfaces. When enabled unintentionally, it can bypass expected "
            "network boundaries, expose internal networks, or support lateral "
            "movement."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "sysctl(8)",
            "/proc/sys/net/ipv4/ip_forward",
            "/proc/sys/net/ipv6/conf/all/forwarding",
            "CIS Linux Benchmark: Network parameters",
        ]
