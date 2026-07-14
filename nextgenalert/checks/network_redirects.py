from __future__ import annotations

from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class NetworkRedirectsCheck(SecurityCheck):
    check_id = "NET-004"
    title = "Network redirects and source routing"
    category = "Network Security"
    default_severity = "high"
    requires_root = False

    SETTINGS = {
        "ipv4_accept_redirects_all": (
            Path("/proc/sys/net/ipv4/conf/all/accept_redirects"),
            "0",
        ),
        "ipv4_accept_redirects_default": (
            Path("/proc/sys/net/ipv4/conf/default/accept_redirects"),
            "0",
        ),
        "ipv4_secure_redirects_all": (
            Path("/proc/sys/net/ipv4/conf/all/secure_redirects"),
            "0",
        ),
        "ipv4_secure_redirects_default": (
            Path("/proc/sys/net/ipv4/conf/default/secure_redirects"),
            "0",
        ),
        "ipv4_send_redirects_all": (
            Path("/proc/sys/net/ipv4/conf/all/send_redirects"),
            "0",
        ),
        "ipv4_send_redirects_default": (
            Path("/proc/sys/net/ipv4/conf/default/send_redirects"),
            "0",
        ),
        "ipv4_accept_source_route_all": (
            Path("/proc/sys/net/ipv4/conf/all/accept_source_route"),
            "0",
        ),
        "ipv4_accept_source_route_default": (
            Path("/proc/sys/net/ipv4/conf/default/accept_source_route"),
            "0",
        ),
        "ipv6_accept_redirects_all": (
            Path("/proc/sys/net/ipv6/conf/all/accept_redirects"),
            "0",
        ),
        "ipv6_accept_redirects_default": (
            Path("/proc/sys/net/ipv6/conf/default/accept_redirects"),
            "0",
        ),
        "ipv6_accept_source_route_all": (
            Path("/proc/sys/net/ipv6/conf/all/accept_source_route"),
            "0",
        ),
        "ipv6_accept_source_route_default": (
            Path("/proc/sys/net/ipv6/conf/default/accept_source_route"),
            "0",
        ),
    }

    def run(self, distro: DistributionInfo) -> Finding:
        evidence: list[dict[str, str]] = []
        insecure: list[str] = []
        unavailable: list[str] = []

        for name, (path, secure_value) in self.SETTINGS.items():
            current_value = self._read_value(path)

            evidence.append(
                {
                    "setting": name,
                    "path": str(path),
                    "current_value": current_value,
                    "expected_value": secure_value,
                }
            )

            if current_value in {"not_available", "read_error"}:
                unavailable.append(name)
                continue

            if current_value != secure_value:
                insecure.append(name)

        if insecure:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=(
                    f"Detected {len(insecure)} insecure network redirect or "
                    f"source-routing setting(s): {', '.join(insecure)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Disable acceptance and transmission of unnecessary ICMP "
                    "redirects and disable source routing. Confirm routing or "
                    "network-appliance requirements before applying changes."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if unavailable:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "The configured network-hardening baseline passed for all "
                    "available settings, but some settings were unavailable: "
                    f"{', '.join(unavailable)}."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm whether the unavailable settings are expected for "
                    "the active kernel and IPv6 configuration."
                ),
                remediation_commands=[
                    "sysctl -a 2>/dev/null | grep -E 'accept_redirects|send_redirects|accept_source_route'",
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
            severity="high",
            summary=(
                "ICMP redirect acceptance, redirect transmission, and source "
                "routing are disabled for the evaluated IPv4 and IPv6 settings."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue monitoring "
                "persistent sysctl settings after network configuration changes."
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
    def _remediation_commands() -> list[str]:
        return [
            (
                "sudo tee /etc/sysctl.d/99-nextgenalert-network.conf "
                "> /dev/null <<'SYSCTL'\n"
                "net.ipv4.conf.all.accept_redirects = 0\n"
                "net.ipv4.conf.default.accept_redirects = 0\n"
                "net.ipv4.conf.all.secure_redirects = 0\n"
                "net.ipv4.conf.default.secure_redirects = 0\n"
                "net.ipv4.conf.all.send_redirects = 0\n"
                "net.ipv4.conf.default.send_redirects = 0\n"
                "net.ipv4.conf.all.accept_source_route = 0\n"
                "net.ipv4.conf.default.accept_source_route = 0\n"
                "net.ipv6.conf.all.accept_redirects = 0\n"
                "net.ipv6.conf.default.accept_redirects = 0\n"
                "net.ipv6.conf.all.accept_source_route = 0\n"
                "net.ipv6.conf.default.accept_source_route = 0\n"
                "SYSCTL"
            ),
            "sudo sysctl --system",
            (
                "sysctl -a 2>/dev/null | "
                "grep -E 'accept_redirects|send_redirects|accept_source_route'"
            ),
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "ICMP redirects and source routing can allow network traffic to "
            "follow attacker-influenced paths, bypass expected gateways, or "
            "support man-in-the-middle and routing-manipulation attacks."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "sysctl(8)",
            "CIS Linux Benchmark: Network parameters",
            "Linux IP sysctl documentation",
        ]
