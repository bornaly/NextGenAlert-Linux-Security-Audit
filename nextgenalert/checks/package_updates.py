from __future__ import annotations

from nextgenalert.checks.base import SecurityCheck
from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding
from nextgenalert.utils.commands import command_exists, run_command


class PackageUpdatesCheck(SecurityCheck):
    check_id = "PKG-001"
    title = "Available package updates"
    category = "Patch Management"
    default_severity = "medium"
    requires_root = False

    def run(self, distro: DistributionInfo) -> Finding:
        if distro.family == "debian":
            return self._run_apt(distro)

        if distro.family == "rhel":
            return self._run_rhel_family(distro)

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="medium",
            summary=(
                "Package update detection is not implemented for this "
                "Linux distribution."
            ),
            evidence=[],
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review available updates using the distribution's native "
                "package manager."
            ),
            remediation_commands=[],
            references=[],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _run_apt(self, distro: DistributionInfo) -> Finding:
        if not command_exists("apt"):
            return self._missing_package_manager(
                distro=distro,
                package_manager="apt",
            )

        result = run_command(
            ["apt", "list", "--upgradable"],
            timeout=45,
        )

        output = result.combined_output

        evidence = [
            {
                "command": "apt list --upgradable",
                "return_code": str(result.return_code),
            }
        ]

        if result.return_code != 0:
            evidence.append(
                {
                    "error": output or "No output returned.",
                }
            )

            return self._unknown_finding(
                distro=distro,
                evidence=evidence,
                summary="Available APT updates could not be determined.",
                commands=[
                    "sudo apt update",
                    "apt list --upgradable",
                ],
            )

        updates = self._parse_apt_updates(result.stdout)

        evidence.append(
            {
                "package_manager": "apt",
                "available_updates": str(len(updates)),
                "sample_packages": ", ".join(updates[:10]) or "none",
            }
        )

        if updates:
            return self._fail_finding(
                distro=distro,
                evidence=evidence,
                update_count=len(updates),
                commands=[
                    "sudo apt update",
                    "apt list --upgradable",
                    "sudo apt upgrade",
                ],
            )

        return self._pass_finding(
            distro=distro,
            evidence=evidence,
            package_manager="APT",
        )

    def _run_rhel_family(self, distro: DistributionInfo) -> Finding:
        package_manager = None

        if command_exists("dnf"):
            package_manager = "dnf"
        elif command_exists("yum"):
            package_manager = "yum"

        if package_manager is None:
            return self._missing_package_manager(
                distro=distro,
                package_manager="dnf or yum",
            )

        result = run_command(
            [package_manager, "-q", "check-update"],
            timeout=60,
        )

        output = result.combined_output

        evidence = [
            {
                "command": f"{package_manager} -q check-update",
                "return_code": str(result.return_code),
            }
        ]

        if result.return_code == 0:
            evidence.append(
                {
                    "package_manager": package_manager,
                    "available_updates": "0",
                }
            )

            return self._pass_finding(
                distro=distro,
                evidence=evidence,
                package_manager=package_manager.upper(),
            )

        if result.return_code == 100:
            updates = self._parse_rhel_updates(result.stdout)

            evidence.append(
                {
                    "package_manager": package_manager,
                    "available_updates": str(len(updates)),
                    "sample_packages": ", ".join(updates[:10]) or "detected",
                }
            )

            return self._fail_finding(
                distro=distro,
                evidence=evidence,
                update_count=len(updates),
                commands=[
                    f"sudo {package_manager} check-update",
                    f"sudo {package_manager} upgrade",
                ],
            )

        evidence.append(
            {
                "error": output or "No output returned.",
            }
        )

        return self._unknown_finding(
            distro=distro,
            evidence=evidence,
            summary=(
                f"Available {package_manager.upper()} updates could not "
                "be determined."
            ),
            commands=[
                f"sudo {package_manager} check-update",
            ],
        )

    @staticmethod
    def _parse_apt_updates(output: str) -> list[str]:
        packages: list[str] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            if line.lower().startswith("listing"):
                continue

            if "/" not in line:
                continue

            package_name = line.split("/", 1)[0].strip()

            if package_name:
                packages.append(package_name)

        return packages

    @staticmethod
    def _parse_rhel_updates(output: str) -> list[str]:
        packages: list[str] = []

        for raw_line in output.splitlines():
            line = raw_line.strip()

            if not line:
                continue

            parts = line.split()

            if len(parts) < 2:
                continue

            package_name = parts[0]

            if "." in package_name:
                packages.append(package_name)

        return packages

    def _pass_finding(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
        package_manager: str,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="pass",
            severity="medium",
            summary=f"No available package updates were detected with {package_manager}.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "No immediate remediation is required. Continue applying "
                "tested security updates through the normal patch process."
            ),
            remediation_commands=[],
            references=[
                "Vendor package management documentation",
                "CIS Linux Benchmark: Software update management",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _fail_finding(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
        update_count: int,
        commands: list[str],
    ) -> Finding:
        count_text = (
            str(update_count)
            if update_count > 0
            else "one or more"
        )

        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="fail",
            severity="medium",
            summary=f"{count_text} package update(s) are available.",
            evidence=evidence,
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Review and apply tested security updates through the "
                "organization's normal patch and change-management process."
            ),
            remediation_commands=commands,
            references=[
                "Vendor package management documentation",
                "CIS Linux Benchmark: Software update management",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _unknown_finding(
        self,
        distro: DistributionInfo,
        evidence: list[dict[str, str]],
        summary: str,
        commands: list[str],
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
                "Refresh package metadata and review available updates manually."
            ),
            remediation_commands=commands,
            references=[
                "Vendor package management documentation",
            ],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    def _missing_package_manager(
        self,
        distro: DistributionInfo,
        package_manager: str,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status="unknown",
            severity="medium",
            summary=(
                f"The expected package manager ({package_manager}) "
                "was not detected."
            ),
            evidence=[],
            why_it_matters=self._why_it_matters(),
            recommendation=(
                "Verify the package-management tools installed on this host."
            ),
            remediation_commands=[],
            references=[],
            requires_root=self.requires_root,
            distribution_family=distro.family,
        )

    @staticmethod
    def _why_it_matters() -> str:
        return (
            "Missing security updates can leave known vulnerabilities "
            "unresolved and increase the likelihood of exploitation."
        )
