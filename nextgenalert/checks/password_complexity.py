from __future__ import annotations

import re
from pathlib import Path

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class PasswordComplexityCheck(SecurityCheck):
    check_id = "PWD-001"
    title = "Password complexity policy"
    category = "Password Security"
    default_severity = "high"
    requires_root = False

    PWQUALITY_CONF = Path("/etc/security/pwquality.conf")
    PWQUALITY_DIRECTORY = Path("/etc/security/pwquality.conf.d")

    PAM_FILES = (
        Path("/etc/pam.d/common-password"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/password-auth"),
    )

    BASELINE_MIN_LENGTH = 14

    def run(self, distro: DistributionInfo) -> Finding:
        pam_files_found = [
            path
            for path in self.PAM_FILES
            if path.exists()
        ]

        pam_lines = self._read_pam_lines(pam_files_found)

        pwquality_loaded = any(
            "pam_pwquality.so" in line
            for line in pam_lines
        )

        cracklib_loaded = any(
            "pam_cracklib.so" in line
            for line in pam_lines
        )

        settings = self._read_pwquality_settings()

        minlen = self._safe_int(
            settings.get("minlen")
        )

        minclass = self._safe_int(
            settings.get("minclass")
        )

        maxrepeat = self._safe_int(
            settings.get("maxrepeat")
        )

        maxclassrepeat = self._safe_int(
            settings.get("maxclassrepeat")
        )

        difok = self._safe_int(
            settings.get("difok")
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
                "pam_pwquality_loaded": str(
                    pwquality_loaded
                ).lower(),
                "pam_cracklib_loaded": str(
                    cracklib_loaded
                ).lower(),
            },
            {
                "config_file": str(self.PWQUALITY_CONF),
                "config_file_exists": str(
                    self.PWQUALITY_CONF.exists()
                ).lower(),
                "drop_in_directory": str(
                    self.PWQUALITY_DIRECTORY
                ),
                "drop_in_directory_exists": str(
                    self.PWQUALITY_DIRECTORY.is_dir()
                ).lower(),
                "configuration_files_read": ", ".join(
                    str(config_path)
                    for config_path in self._pwquality_config_files()
                ) or "none",
                "minlen": self._display(minlen),
                "minclass": self._display(minclass),
                "maxrepeat": self._display(maxrepeat),
                "maxclassrepeat": self._display(maxclassrepeat),
                "difok": self._display(difok),
                "baseline_min_length": str(
                    self.BASELINE_MIN_LENGTH
                ),
            },
        ]

        failures: list[str] = []
        reviews: list[str] = []

        if not pam_files_found:
            failures.append(
                "No supported PAM password policy file was detected."
            )

        if not pwquality_loaded and not cracklib_loaded:
            failures.append(
                "PAM does not appear to load pam_pwquality or pam_cracklib."
            )

        if minlen is None:
            reviews.append(
                "Minimum password length is not explicitly configured."
            )
        elif minlen < self.BASELINE_MIN_LENGTH:
            failures.append(
                f"Minimum password length is {minlen}; "
                f"{self.BASELINE_MIN_LENGTH} or greater is preferred."
            )

        if minclass is None:
            reviews.append(
                "Minimum character-class requirement is not explicitly configured."
            )
        elif minclass < 3:
            reviews.append(
                f"Minimum character classes is {minclass}; 3 or greater is preferred."
            )

        if maxrepeat is None:
            reviews.append(
                "Repeated-character limits are not explicitly configured."
            )
        elif maxrepeat == 0 or maxrepeat > 3:
            reviews.append(
                f"Maximum repeated characters is {maxrepeat}; 3 or fewer is preferred."
            )

        if maxclassrepeat is None:
            reviews.append(
                "Repeated character-class limits are not explicitly configured."
            )

        if difok is None:
            reviews.append(
                "Password difference requirement is not explicitly configured."
            )
        elif difok < 4:
            reviews.append(
                f"Password difference requirement is {difok}; 4 or greater is preferred."
            )

        if failures:
            return Finding(
                check_id=self.check_id,
                title=self.title,
                category=self.category,
                status="fail",
                severity="high",
                summary=" ".join(
                    list(dict.fromkeys(failures + reviews))
                ),
                evidence=evidence,
                why_it_matters=self._why_it_matters(),
                recommendation=(
                    "Enable PAM password-quality enforcement and define "
                    "appropriate complexity settings. Test changes carefully "
                    "to avoid disrupting authentication."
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
                    "Define explicit password-quality settings appropriate "
                    "to the organization and validate PAM behavior before "
                    "deployment."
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
            severity="high",
            summary=(
                "PAM password-quality enforcement is enabled and the "
                "evaluated settings meet the current NextGenAlert baseline."
            ),
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue testing "
                "password policy behavior after PAM or package updates."
            ),
            remediation_commands=[],
            references=self._references(),
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _read_pwquality_settings(
        self,
    ) -> dict[str, str]:
        settings: dict[str, str] = {}

        config_files: list[Path] = []

        if self.PWQUALITY_CONF.exists():
            config_files.append(self.PWQUALITY_CONF)

        if self.PWQUALITY_DIRECTORY.is_dir():
            try:
                config_files.extend(
                    sorted(
                        path
                        for path in self.PWQUALITY_DIRECTORY.iterdir()
                        if path.is_file()
                        and path.suffix == ".conf"
                    )
                )
            except OSError:
                pass

        for config_path in config_files:
            try:
                lines = config_path.read_text(
                    encoding="utf-8",
                    errors="replace",
                ).splitlines()
            except OSError:
                continue

            for raw_line in lines:
                line = raw_line.strip()

                if not line or line.startswith("#") or "=" not in line:
                    continue

                key, value = line.split("=", 1)

                key = key.strip().lower()
                value = value.strip()

                settings[key] = value

        return settings

    def _pwquality_config_files(
        self,
    ) -> list[Path]:
        config_files: list[Path] = []

        if self.PWQUALITY_CONF.exists():
            config_files.append(self.PWQUALITY_CONF)

        if self.PWQUALITY_DIRECTORY.is_dir():
            try:
                config_files.extend(
                    sorted(
                        path
                        for path in self.PWQUALITY_DIRECTORY.iterdir()
                        if path.is_file()
                        and path.suffix == ".conf"
                    )
                )
            except OSError:
                pass

        return config_files

    @staticmethod
    def _read_pam_lines(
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
            else "not_explicitly_configured"
        )

    @staticmethod
    def _remediation_commands(
        distro: DistributionInfo,
    ) -> list[str]:
        if distro.family == "debian":
            return [
                "sudo apt update",
                "sudo apt install libpam-pwquality",
                (
                    "grep -n 'pam_pwquality' "
                    "/etc/pam.d/common-password"
                ),
                (
                    "sudo mkdir -p /etc/security/pwquality.conf.d"
                ),
                (
                    "if [ -f /etc/security/pwquality.conf ]; then "
                    "sudo cp -a /etc/security/pwquality.conf "
                    "/etc/security/pwquality.conf.nextgenalert-backup; fi"
                ),
                (
                    "sudo tee /etc/security/pwquality.conf.d/"
                    "99-nextgenalert.conf > /dev/null <<'EOF'\n"
                    "minlen = 14\n"
                    "minclass = 3\n"
                    "maxrepeat = 3\n"
                    "maxclassrepeat = 4\n"
                    "difok = 4\n"
                    "EOF"
                ),
            ]

        if distro.family == "rhel":
            return [
                "sudo dnf install libpwquality",
                (
                    "grep -R 'pam_pwquality' "
                    "/etc/pam.d/system-auth "
                    "/etc/pam.d/password-auth"
                ),
                (
                    "sudo mkdir -p /etc/security/pwquality.conf.d"
                ),
                (
                    "sudo tee /etc/security/pwquality.conf.d/"
                    "99-nextgenalert.conf > /dev/null <<'EOF'\n"
                    "minlen = 14\n"
                    "minclass = 3\n"
                    "maxrepeat = 3\n"
                    "maxclassrepeat = 4\n"
                    "difok = 4\n"
                    "EOF"
                ),
            ]

        return [
            "Review PAM and libpwquality configuration for this distribution.",
        ]

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Weak or predictable passwords are easier to guess, reuse, "
            "or crack. PAM password-quality controls help enforce minimum "
            "length and reduce common weak-password patterns."
        )

    @staticmethod
    def _references() -> list[str]:
        return [
            "pam_pwquality(8)",
            "pwquality.conf(5)",
            "/etc/security/pwquality.conf",
            "CIS Linux Benchmark: Password creation requirements",
        ]
