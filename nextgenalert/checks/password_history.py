from __future__ import annotations

import re
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class PasswordHistoryCheck(SecurityCheck):
    check_id = "PWD-002"
    title = "Password reuse prevention"
    category = "Password Security"
    default_severity = "medium"
    requires_root = False

    BASELINE_REMEMBER = 5

    PAM_FILES = (
        Path("/etc/pam.d/common-password"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/password-auth"),
    )

    PWHISTORY_CONF = Path("/etc/security/pwhistory.conf")

    def run(self, distro: DistributionInfo) -> Finding:
        pam_files_found = [
            path
            for path in self.PAM_FILES
            if path.exists()
        ]

        active_lines = self._read_active_pam_lines(
            pam_files_found
        )

        pwhistory_lines = [
            line
            for line in active_lines
            if "pam_pwhistory.so" in line
        ]

        pam_unix_lines = [
            line
            for line in active_lines
            if "pam_unix.so" in line
        ]

        config_settings = self._read_pwhistory_config()

        config_remember = self._safe_int(
            config_settings.get("remember")
        )

        module_remember_values = [
            value
            for line in pwhistory_lines
            if (
                value := self._extract_option_int(
                    line,
                    "remember",
                )
            ) is not None
        ]

        legacy_remember_values = [
            value
            for line in pam_unix_lines
            if (
                value := self._extract_option_int(
                    line,
                    "remember",
                )
            ) is not None
        ]

        effective_candidates = (
            module_remember_values
            + legacy_remember_values
        )

        if config_remember is not None:
            effective_candidates.append(config_remember)

        effective_remember = (
            max(effective_candidates)
            if effective_candidates
            else None
        )

        pwhistory_loaded = bool(pwhistory_lines)
        legacy_history_configured = bool(
            legacy_remember_values
        )

        evidence: list[dict[str, str]] = [
            {
                "pam_files_checked": ", ".join(
                    str(path)
                    for path in self.PAM_FILES
                ),
                "pam_files_found": ", ".join(
                    str(path)
                    for path in pam_files_found
                ) or "none",
                "pam_pwhistory_loaded": str(
                    pwhistory_loaded
                ).lower(),
                "legacy_pam_unix_remember": str(
                    legacy_history_configured
                ).lower(),
                "pwhistory_pam_lines": (
                    " | ".join(pwhistory_lines)
                    if pwhistory_lines
                    else "none"
                ),
                "legacy_history_lines": (
                    " | ".join(
                        line
                        for line in pam_unix_lines
                        if "remember=" in line
                    )
                    if legacy_history_configured
                    else "none"
                ),
            },
            {
                "config_file": str(self.PWHISTORY_CONF),
                "config_file_exists": str(
                    self.PWHISTORY_CONF.exists()
                ).lower(),
                "config_remember": self._display(
                    config_remember
                ),
                "pam_module_remember_values": (
                    ", ".join(
                        str(value)
                        for value in module_remember_values
                    )
                    or "none"
                ),
                "legacy_remember_values": (
                    ", ".join(
                        str(value)
                        for value in legacy_remember_values
                    )
                    or "none"
                ),
                "effective_remember": self._display(
                    effective_remember
                ),
                "baseline_remember": str(
                    self.BASELINE_REMEMBER
                ),
            },
        ]

        if not pam_files_found:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary=(
                    "No supported PAM password configuration file "
                    "was detected."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the active authentication framework and "
                    "configure password reuse prevention."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if not pwhistory_loaded and not legacy_history_configured:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=(
                    "PAM password history enforcement was not detected."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Enable pam_pwhistory and prevent reuse of at least "
                    f"the previous {self.BASELINE_REMEMBER} passwords. "
                    "Test authentication changes before deployment."
                ),
                remediation_commands=self._remediation_commands(
                    distro
                ),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if effective_remember is None:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="review",
                severity="medium",
                summary=(
                    "PAM password history appears to be enabled, but "
                    "the number of remembered passwords could not be "
                    "determined."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Set an explicit remember value of at least "
                    f"{self.BASELINE_REMEMBER}."
                ),
                remediation_commands=self._remediation_commands(
                    distro
                ),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if effective_remember < self.BASELINE_REMEMBER:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=(
                    f"Password history remembers {effective_remember} "
                    f"password(s); {self.BASELINE_REMEMBER} or greater "
                    "is required by the current NextGenAlert baseline."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Increase the password history value and test PAM "
                    "authentication before applying the change broadly."
                ),
                remediation_commands=self._remediation_commands(
                    distro
                ),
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
                f"Password reuse prevention is configured to remember "
                f"{effective_remember} previous password(s)."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue testing "
                "password-history behavior after PAM updates."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _read_active_pam_lines(
        paths: list[Path],
    ) -> list[str]:
        lines: list[str] = []

        for path in paths:
            try:
                content = path.read_text(
                    encoding="utf-8",
                    errors="replace",
                )
            except OSError:
                continue

            for raw_line in content.splitlines():
                line = raw_line.strip()

                if not line or line.startswith("#"):
                    continue

                lines.append(
                    re.sub(r"\s+", " ", line)
                )

        return lines

    def _read_pwhistory_config(
        self,
    ) -> dict[str, str]:
        settings: dict[str, str] = {}

        if not self.PWHISTORY_CONF.exists():
            return settings

        try:
            lines = self.PWHISTORY_CONF.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError:
            return settings

        for raw_line in lines:
            line = raw_line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            settings[key.strip().lower()] = value.strip()

        return settings

    @staticmethod
    def _extract_option_int(
        line: str,
        option: str,
    ) -> int | None:
        match = re.search(
            rf"(?:^|\s){re.escape(option)}\s*=\s*(\d+)(?:\s|$)",
            line,
            flags=re.IGNORECASE,
        )

        if not match:
            return None

        try:
            return int(match.group(1))
        except ValueError:
            return None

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
    def _display(
        value: int | None,
    ) -> str:
        return (
            str(value)
            if value is not None
            else "not_configured"
        )

    @staticmethod
    def _remediation_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install libpam-modules",
                (
                    "sudo cp -a /etc/pam.d/common-password "
                    "/etc/pam.d/common-password.nextgenalert-backup"
                ),
                (
                    "grep -nE "
                    "'pam_pwhistory|pam_unix.*remember=' "
                    "/etc/pam.d/common-password"
                ),
                (
                    "sudo tee /etc/security/pwhistory.conf "
                    "> /dev/null <<'EOF'\n"
                    "remember = 5\n"
                    "enforce_for_root\n"
                    "EOF"
                ),
                (
                    "sudo pam-auth-update"
                ),
            ]

        if distro.family == "rhel":
            return [
                (
                    "sudo cp -a /etc/pam.d/system-auth "
                    "/etc/pam.d/system-auth.nextgenalert-backup"
                ),
                (
                    "sudo cp -a /etc/pam.d/password-auth "
                    "/etc/pam.d/password-auth.nextgenalert-backup"
                ),
                (
                    "grep -nE "
                    "'pam_pwhistory|pam_unix.*remember=' "
                    "/etc/pam.d/system-auth "
                    "/etc/pam.d/password-auth"
                ),
                (
                    "sudo tee /etc/security/pwhistory.conf "
                    "> /dev/null <<'EOF'\n"
                    "remember = 5\n"
                    "enforce_for_root\n"
                    "EOF"
                ),
            ]

        return [
            "Review PAM password history configuration for this distribution.",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Without password history enforcement, users may repeatedly "
            "reuse old or previously compromised passwords, weakening "
            "password-change requirements."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "pam_pwhistory(8)",
            "pwhistory.conf(5)",
            "/etc/security/pwhistory.conf",
            "CIS Linux Benchmark: Password reuse prevention",
        ]
