from __future__ import annotations

import re
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class AccountLockoutCheck(SecurityCheck):
    check_id = "PWD-003"
    title = "Failed-login account lockout"
    category = "Password Security"
    default_severity = "medium"
    requires_root = False

    FAILLOCK_CONF = Path("/etc/security/faillock.conf")

    PAM_FILES = (
        Path("/etc/pam.d/common-auth"),
        Path("/etc/pam.d/common-account"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/password-auth"),
    )

    BASELINE_MAX_DENY = 5
    BASELINE_MIN_UNLOCK_TIME = 900

    def run(self, distro: DistributionInfo) -> Finding:
        pam_files_found = [
            path
            for path in self.PAM_FILES
            if path.exists()
        ]

        pam_lines = self._read_active_pam_lines(
            pam_files_found
        )

        faillock_lines = [
            line
            for line in pam_lines
            if "pam_faillock.so" in line
        ]

        settings = self._read_faillock_config()

        deny_values = self._option_values(
            faillock_lines,
            "deny",
        )

        unlock_values = self._option_values(
            faillock_lines,
            "unlock_time",
        )

        config_deny = self._safe_int(
            settings.get("deny")
        )

        config_unlock_time = self._safe_int(
            settings.get("unlock_time")
        )

        effective_deny = self._effective_value(
            config_deny,
            deny_values,
        )

        effective_unlock_time = self._effective_value(
            config_unlock_time,
            unlock_values,
        )

        even_deny_root = (
            "even_deny_root" in settings
            or any(
                self._has_option(line, "even_deny_root")
                for line in faillock_lines
            )
        )

        root_unlock_time = self._safe_int(
            settings.get("root_unlock_time")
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
                "pam_faillock_loaded": str(
                    bool(faillock_lines)
                ).lower(),
                "pam_faillock_lines": (
                    " | ".join(faillock_lines)
                    if faillock_lines
                    else "none"
                ),
            },
            {
                "config_file": str(self.FAILLOCK_CONF),
                "config_file_exists": str(
                    self.FAILLOCK_CONF.exists()
                ).lower(),
                "config_deny": self._display(config_deny),
                "pam_deny_values": self._display_list(
                    deny_values
                ),
                "effective_deny": self._display(
                    effective_deny
                ),
                "config_unlock_time": self._display(
                    config_unlock_time
                ),
                "pam_unlock_time_values": self._display_list(
                    unlock_values
                ),
                "effective_unlock_time": self._display(
                    effective_unlock_time
                ),
                "even_deny_root": str(
                    even_deny_root
                ).lower(),
                "root_unlock_time": self._display(
                    root_unlock_time
                ),
                "baseline_max_deny": str(
                    self.BASELINE_MAX_DENY
                ),
                "baseline_min_unlock_time": str(
                    self.BASELINE_MIN_UNLOCK_TIME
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
                    "No supported PAM authentication configuration "
                    "file was detected."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review the active authentication framework and "
                    "configure failed-login protection."
                ),
                remediation_commands=[],
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if not faillock_lines:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=(
                    "PAM failed-login lockout enforcement through "
                    "pam_faillock was not detected."
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Configure pam_faillock or document an equivalent "
                    "centralized authentication lockout control. Test PAM "
                    "changes carefully to prevent administrative lockout."
                ),
                remediation_commands=self._remediation_commands(
                    distro
                ),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        failures: list[str] = []
        reviews: list[str] = []

        if effective_deny is None:
            failures.append(
                "The failed-attempt threshold is not explicitly configured."
            )
        elif (
            effective_deny < 1
            or effective_deny > self.BASELINE_MAX_DENY
        ):
            failures.append(
                f"The failed-attempt threshold is {effective_deny}; "
                f"a value from 1 through {self.BASELINE_MAX_DENY} "
                "is required."
            )

        if effective_unlock_time is None:
            failures.append(
                "The account unlock time is not explicitly configured."
            )
        elif (
            effective_unlock_time != 0
            and effective_unlock_time
            < self.BASELINE_MIN_UNLOCK_TIME
        ):
            failures.append(
                f"The unlock time is {effective_unlock_time} seconds; "
                f"{self.BASELINE_MIN_UNLOCK_TIME} seconds or greater "
                "is required."
            )

        if effective_unlock_time == 0:
            reviews.append(
                "Locked accounts require manual administrative unlocking."
            )

        if not even_deny_root:
            reviews.append(
                "The root account is not included in failed-login lockout."
            )
        elif root_unlock_time is None:
            reviews.append(
                "Root lockout is enabled without an explicit root unlock time."
            )

        if failures:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=" ".join(
                    list(dict.fromkeys(failures + reviews))
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Configure an appropriate failed-attempt threshold and "
                    "unlock period. Maintain console or recovery access while "
                    "testing to avoid locking out administrators."
                ),
                remediation_commands=self._remediation_commands(
                    distro
                ),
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
                summary=" ".join(
                    list(dict.fromkeys(reviews))
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Review root-account handling and unlock behavior against "
                    "the organization's recovery and availability requirements."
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
                "PAM failed-login lockout is configured with a threshold "
                f"of {effective_deny} attempt(s) and an unlock time of "
                f"{effective_unlock_time} seconds."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue validating "
                "lockout behavior after PAM and authentication changes."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _read_faillock_config(
        self,
    ) -> dict[str, str]:
        settings: dict[str, str] = {}

        if not self.FAILLOCK_CONF.exists():
            return settings

        try:
            lines = self.FAILLOCK_CONF.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError:
            return settings

        for raw_line in lines:
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            if "=" in line:
                key, value = line.split("=", 1)
                settings[key.strip().lower()] = value.strip()
            else:
                settings[line.lower()] = "true"

        return settings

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

    @classmethod
    def _option_values(
        cls,
        lines: list[str],
        option: str,
    ) -> list[int]:
        values: list[int] = []

        for line in lines:
            value = cls._extract_option_int(
                line,
                option,
            )

            if value is not None:
                values.append(value)

        return values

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
    def _has_option(
        line: str,
        option: str,
    ) -> bool:
        return bool(
            re.search(
                rf"(?:^|\s){re.escape(option)}(?:\s|$)",
                line,
                flags=re.IGNORECASE,
            )
        )

    @staticmethod
    def _effective_value(
        config_value: int | None,
        pam_values: list[int],
    ) -> int | None:
        if pam_values:
            return pam_values[-1]

        return config_value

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
    def _display_list(
        values: list[int],
    ) -> str:
        return (
            ", ".join(str(value) for value in values)
            if values
            else "none"
        )

    @staticmethod
    def _remediation_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        common_commands = [
            (
                "sudo cp -a /etc/security/faillock.conf "
                "/etc/security/faillock.conf.nextgenalert-backup "
                "2>/dev/null || true"
            ),
            (
                "sudo tee /etc/security/faillock.conf "
                "> /dev/null <<'EOF'\n"
                "deny = 5\n"
                "unlock_time = 900\n"
                "even_deny_root\n"
                "root_unlock_time = 900\n"
                "EOF"
            ),
            (
                "grep -R -n 'pam_faillock' "
                "/etc/pam.d/common-auth "
                "/etc/pam.d/common-account "
                "/etc/pam.d/system-auth "
                "/etc/pam.d/password-auth 2>/dev/null"
            ),
            "sudo faillock --user <username>",
        ]

        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install libpam-modules",
                (
                    "sudo cp -a /etc/pam.d/common-auth "
                    "/etc/pam.d/common-auth.nextgenalert-backup"
                ),
                (
                    "sudo cp -a /etc/pam.d/common-account "
                    "/etc/pam.d/common-account.nextgenalert-backup"
                ),
                *common_commands,
                (
                    "Review the distribution PAM profile before adding "
                    "pam_faillock entries; keep an active recovery session."
                ),
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install pam",
                *common_commands,
                "sudo authselect current",
                (
                    "sudo authselect enable-feature "
                    "with-faillock"
                ),
                "sudo authselect apply-changes",
            ]

        return common_commands

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Without failed-login controls, attackers can make repeated "
            "password guesses against local or remote authentication services. "
            "Temporary lockout slows automated guessing and provides additional "
            "time for monitoring systems to detect abuse."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "pam_faillock(8)",
            "faillock.conf(5)",
            "faillock(8)",
            "/etc/security/faillock.conf",
            "CIS Linux Benchmark: Failed-login lockout",
        ]
