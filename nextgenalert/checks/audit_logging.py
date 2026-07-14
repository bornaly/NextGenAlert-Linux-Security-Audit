from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class AuditLoggingCheck(SecurityCheck):
    check_id = "SEC-003"
    title = "Linux audit logging"
    category = "Security Controls"
    default_severity = "high"
    requires_root = True

    def run(self, distro: DistributionInfo) -> Finding:
        auditctl_available = command_exists("auditctl")
        systemctl_available = command_exists("systemctl")

        evidence: list[dict[str, str]] = [
            {
                "auditctl_available": str(auditctl_available).lower(),
                "systemctl_available": str(systemctl_available).lower(),
            }
        ]

        if not auditctl_available:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "The Linux audit framework utilities were not detected. "
                    "System logging may still be available through journald "
                    "or rsyslog."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Confirm whether detailed security audit logging is "
                    "required for this host. Install and configure auditd "
                    "when accountability, investigation, or compliance "
                    "requirements apply."
                ),
                remediation_commands=self._install_commands(distro),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        active_result = run_command(
            ["systemctl", "is-active", "auditd"],
            timeout=15,
        )

        enabled_result = run_command(
            ["systemctl", "is-enabled", "auditd"],
            timeout=15,
        )

        active_state = (
            active_result.combined_output.strip().lower()
            or "unknown"
        )

        enabled_state = (
            enabled_result.combined_output.strip().lower()
            or "unknown"
        )

        evidence.append(
            {
                "service": "auditd",
                "active_state": active_state,
                "active_return_code": str(active_result.return_code),
                "enabled_state": enabled_state,
                "enabled_return_code": str(enabled_result.return_code),
            }
        )

        status_result = run_command(
            ["auditctl", "-s"],
            timeout=20,
        )

        rules_result = run_command(
            ["auditctl", "-l"],
            timeout=30,
        )

        audit_status = self._parse_audit_status(
            status_result.stdout
        )

        rules = self._parse_rules(
            rules_result.stdout
        )

        evidence.append(
            {
                "command": "auditctl -s",
                "return_code": str(status_result.return_code),
                "enabled": audit_status.get("enabled", "unknown"),
                "failure_mode": audit_status.get("failure", "unknown"),
                "pid": audit_status.get("pid", "unknown"),
                "lost_events": audit_status.get("lost", "unknown"),
                "backlog": audit_status.get("backlog", "unknown"),
            }
        )

        evidence.append(
            {
                "command": "auditctl -l",
                "return_code": str(rules_result.return_code),
                "loaded_rule_count": str(len(rules)),
                "sample_rules": (
                    " | ".join(rules[:10])
                    if rules
                    else "none"
                ),
            }
        )

        if (
            active_result.return_code != 0
            or active_state != "active"
        ):
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=(
                    "The auditd package appears to be installed, but the "
                    "audit service is not active."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Investigate why auditd is inactive, review service logs, "
                    "and enable the service when audit logging is required."
                ),
                remediation_commands=[
                    "sudo systemctl status auditd",
                    "sudo journalctl -u auditd --since today",
                    "sudo systemctl enable auditd",
                    "sudo systemctl start auditd",
                ],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        review_messages: list[str] = []

        if enabled_state not in {
            "enabled",
            "static",
        }:
            review_messages.append(
                f"auditd boot state is {enabled_state}."
            )

        kernel_enabled = audit_status.get(
            "enabled",
            "unknown",
        )

        if kernel_enabled == "0":
            review_messages.append(
                "Kernel audit processing reports disabled."
            )
        elif kernel_enabled not in {"1", "2"}:
            review_messages.append(
                "Kernel audit status could not be confirmed."
            )

        if status_result.return_code != 0:
            review_messages.append(
                "Audit subsystem status could not be fully queried."
            )

        if rules_result.return_code != 0:
            review_messages.append(
                "Loaded audit rules could not be queried."
            )
        elif not rules:
            review_messages.append(
                "No active audit rules were detected."
            )

        lost_events = self._safe_int(
            audit_status.get("lost")
        )

        if lost_events is not None and lost_events > 0:
            review_messages.append(
                f"The audit subsystem reports {lost_events} lost event(s)."
            )

        if review_messages:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "auditd is active. "
                    + " ".join(review_messages)
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review audit service startup, loaded rules, lost events, "
                    "and retention settings. Add rules appropriate to the "
                    "host role and organizational requirements."
                ),
                remediation_commands=[
                    "sudo systemctl status auditd",
                    "sudo auditctl -s",
                    "sudo auditctl -l",
                    "sudo augenrules --check",
                    "sudo augenrules --load",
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
                f"auditd is active with {len(rules)} loaded audit rule(s), "
                "and no lost audit events were reported."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue reviewing "
                "audit coverage, retention, and event loss."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _parse_audit_status(
        output: str,
    ) -> dict[str, str]:
        values: dict[str, str] = {}

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line or " " not in line:
                continue

            key, value = line.split(None, 1)
            values[key.lower()] = value.strip()

        return values

    @staticmethod
    def _parse_rules(
        output: str,
    ) -> list[str]:
        rules: list[str] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            if line.lower() == "no rules":
                continue

            rules.append(line)

        return rules

    @staticmethod
    def _safe_int(
        value: str | None,
    ) -> int | None:
        if value is None:
            return None

        try:
            return int(value)
        except ValueError:
            return None

    @staticmethod
    def _install_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install auditd audispd-plugins",
                "sudo systemctl enable auditd",
                "sudo systemctl start auditd",
                "sudo auditctl -s",
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install audit",
                "sudo systemctl enable auditd",
                "sudo systemctl start auditd",
                "sudo auditctl -s",
            ]

        return [
            "Review distribution documentation for auditd installation.",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Linux audit logging records security-relevant system activity "
            "such as privileged commands, account changes, access attempts, "
            "and policy modifications. These records support investigation, "
            "accountability, monitoring, and compliance."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "Linux Audit documentation",
            "auditctl(8)",
            "auditd(8)",
            "augenrules(8)",
            "CIS Linux Benchmark: Audit logging",
        ]
