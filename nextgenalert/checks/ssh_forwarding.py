from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class SSHForwardingCheck(SecurityCheck):
    check_id = "SSH-003"
    title = "SSH forwarding policy"
    category = "Remote Access"
    default_severity = "medium"
    requires_root = True

    SETTINGS = (
        "allowtcpforwarding",
        "allowagentforwarding",
        "x11forwarding",
        "gatewayports",
        "permittunnel",
    )

    def run(self, distro: DistributionInfo) -> Finding:
        if not command_exists("sshd"):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="not_applicable",
                severity="info",
                summary="The OpenSSH server daemon was not detected.",
                evidence=[],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "No SSH forwarding review is required unless OpenSSH "
                    "server access is later enabled."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        command = [
            "sshd",
            "-T",
            "-C",
            "user=root,host=localhost,addr=127.0.0.1",
        ]

        result = run_command(command, timeout=20)

        if result.return_code != 0:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary="The effective SSH forwarding policy could not be determined.",
                evidence=[
                    {
                        "command": " ".join(command),
                        "return_code": str(result.return_code),
                        "error": result.combined_output or "No output returned.",
                    }
                ],
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Run the audit with sudo and validate the effective SSH "
                    "forwarding settings."
                ),
                remediation_commands=[
                    (
                        "sudo sshd -T -C "
                        "user=root,host=localhost,addr=127.0.0.1 "
                        "| grep -E "
                        "'^(allowtcpforwarding|allowagentforwarding|"
                        "x11forwarding|gatewayports|permittunnel)'"
                    ),
                    "sudo sshd -t",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        settings = self._parse_settings(result.stdout)

        evaluated = {
            key: settings.get(key, "unknown")
            for key in self.SETTINGS
        }

        evidence = [
            {
                "command": " ".join(command),
                "return_code": str(result.return_code),
            },
            evaluated,
        ]

        reviews: list[str] = []

        if evaluated["allowtcpforwarding"].lower() == "yes":
            reviews.append("TCP forwarding is enabled.")

        if evaluated["allowagentforwarding"].lower() == "yes":
            reviews.append("SSH agent forwarding is enabled.")

        if evaluated["x11forwarding"].lower() == "yes":
            reviews.append("X11 forwarding is enabled.")

        if evaluated["gatewayports"].lower() not in {"no", "unknown"}:
            reviews.append(
                f"GatewayPorts is set to {evaluated['gatewayports']}."
            )

        if evaluated["permittunnel"].lower() not in {"no", "unknown"}:
            reviews.append(
                f"PermitTunnel is set to {evaluated['permittunnel']}."
            )

        if reviews:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=" ".join(reviews),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Disable forwarding features that are not explicitly "
                    "required. Confirm operational dependencies before "
                    "applying restrictions."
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
            severity="medium",
            summary=(
                "SSH TCP, agent, X11, gateway-port, and tunnel forwarding "
                "features are disabled."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing "
                "forwarding requirements after remote-access changes."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_settings(output: str) -> dict[str, str]:
        settings: dict[str, str] = {}

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line or " " not in line:
                continue

            key, value = line.split(None, 1)
            settings[key.lower()] = value.strip()

        return settings

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            (
                "sudo tee /etc/ssh/sshd_config.d/"
                "99-nextgenalert-forwarding.conf > /dev/null <<'EOF'\n"
                "AllowTcpForwarding no\n"
                "AllowAgentForwarding no\n"
                "X11Forwarding no\n"
                "GatewayPorts no\n"
                "PermitTunnel no\n"
                "EOF"
            ),
            "sudo sshd -t",
            "sudo systemctl reload ssh || sudo systemctl reload sshd",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "SSH forwarding features can create tunnels, proxy traffic, expose "
            "internal services, or reuse authentication agents. When enabled "
            "without a clear business need, they can support lateral movement "
            "and bypass network restrictions."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "OpenSSH sshd_config documentation",
            "CIS Linux Benchmark: SSH forwarding controls",
            "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d/",
        ]
