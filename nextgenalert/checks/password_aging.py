from __future__ import annotations

from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class PasswordAgingCheck(SecurityCheck):
    check_id = "IAM-004"
    title = "Default password aging policy"
    category = "Identity and Access Management"
    default_severity = "medium"
    requires_root = False

    LOGIN_DEFS_PATH = Path("/etc/login.defs")

    MAXIMUM_PASSWORD_AGE = 365
    MINIMUM_PASSWORD_AGE = 1
    MINIMUM_WARNING_DAYS = 7

    def run(self, distro: DistributionInfo) -> Finding:
        if not self.LOGIN_DEFS_PATH.exists():
            return self._unknown_finding(
                distro=distro,
                summary="/etc/login.defs was not found.",
                evidence=[
                    {
                        "file": str(self.LOGIN_DEFS_PATH),
                        "status": "not_found",
                    }
                ],
            )

        try:
            settings = self._parse_login_defs()
        except OSError as exc:
            return self._unknown_finding(
                distro=distro,
                summary="The default password-aging policy could not be read.",
                evidence=[
                    {
                        "file": str(self.LOGIN_DEFS_PATH),
                        "error": str(exc),
                    }
                ],
            )

        max_days = self._safe_int(settings.get("PASS_MAX_DAYS"))
        min_days = self._safe_int(settings.get("PASS_MIN_DAYS"))
        warn_days = self._safe_int(settings.get("PASS_WARN_AGE"))

        evidence = [
            {
                "file": str(self.LOGIN_DEFS_PATH),
                "PASS_MAX_DAYS": self._display_value(max_days),
                "PASS_MIN_DAYS": self._display_value(min_days),
                "PASS_WARN_AGE": self._display_value(warn_days),
                "baseline_max_days": str(self.MAXIMUM_PASSWORD_AGE),
                "baseline_min_days": str(self.MINIMUM_PASSWORD_AGE),
                "baseline_warning_days": str(self.MINIMUM_WARNING_DAYS),
            }
        ]

        failures: list[str] = []
        unknown_values: list[str] = []

        if max_days is None:
            unknown_values.append("PASS_MAX_DAYS is missing or invalid.")
        elif max_days > self.MAXIMUM_PASSWORD_AGE:
            failures.append(
                f"PASS_MAX_DAYS is {max_days}; expected "
                f"{self.MAXIMUM_PASSWORD_AGE} or fewer."
            )

        if min_days is None:
            unknown_values.append("PASS_MIN_DAYS is missing or invalid.")
        elif min_days < self.MINIMUM_PASSWORD_AGE:
            failures.append(
                f"PASS_MIN_DAYS is {min_days}; expected "
                f"{self.MINIMUM_PASSWORD_AGE} or greater."
            )

        if warn_days is None:
            unknown_values.append("PASS_WARN_AGE is missing or invalid.")
        elif warn_days < self.MINIMUM_WARNING_DAYS:
            failures.append(
                f"PASS_WARN_AGE is {warn_days}; expected "
                f"{self.MINIMUM_WARNING_DAYS} or greater."
            )

        if failures:
            summary_parts = failures + unknown_values

            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="medium",
                summary=" ".join(summary_parts),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Update the default password-aging values in "
                    "/etc/login.defs and review existing user accounts "
                    "individually with chage."
                ),
                remediation_commands=self._remediation_commands(),
                references=self._references(),
                requires_root=self.requires_root,
                distribution_family=distro.family,
            )

        if unknown_values:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="unknown",
                severity="medium",
                summary=" ".join(unknown_values),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Define the missing password-aging settings and validate "
                    "existing account policies with chage."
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
                "The default password-aging values meet the current "
                "NextGenAlert baseline."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate change is required. Confirm that existing local "
                "accounts also follow the intended aging policy."
            ),
            remediation_commands=[
                "sudo chage -l <username>",
            ],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _parse_login_defs(self) -> dict[str, str]:
        settings: dict[str, str] = {}

        for raw_line in self.LOGIN_DEFS_PATH.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines():
            line = raw_line.strip()

            if not line or line.startswith("#"):
                continue

            parts = line.split()

            if len(parts) < 2:
                continue

            key = parts[0]

            if key in {
                "PASS_MAX_DAYS",
                "PASS_MIN_DAYS",
                "PASS_WARN_AGE",
            }:
                settings[key] = parts[1]

        return settings

    def _unknown_finding(
        self,
        distro: DistributionInfo,
        summary: str,
        evidence: list[dict[str, str]],
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="medium",
            summary=summary,
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review the local password-aging defaults and validate "
                "account-specific policies with chage."
            ),
            remediation_commands=self._remediation_commands(),
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _safe_int(value: str | None) -> int | None:
        if value is None:
            return None

        try:
            return int(value)
        except ValueError:
            return None

    @staticmethod
    def _display_value(value: int | None) -> str:
        return str(value) if value is not None else "missing_or_invalid"

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Password-aging controls help limit prolonged use of compromised "
            "credentials and provide users with advance notice before a "
            "password expires. Weak defaults may allow passwords to remain "
            "unchanged indefinitely."
        )

    @staticmethod
    def _remediation_commands() -> list[str]:
        return [
            (
                "sudo cp -a /etc/login.defs "
                "/etc/login.defs.nextgenalert-backup"
            ),
            (
                "grep -E "
                "'^[[:space:]]*PASS_(MAX_DAYS|MIN_DAYS|WARN_AGE)' "
                "/etc/login.defs"
            ),
            "sudo chage -M 365 -m 1 -W 7 <username>",
        ]

    @staticmethod
    def _references() -> list[str]:
        return [
            "CIS Linux Benchmark: Password aging controls",
            "/etc/login.defs",
            "login.defs(5)",
            "chage(1)",
        ]
