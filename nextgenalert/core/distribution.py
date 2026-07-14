from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict


SUPPORTED_DISTRIBUTIONS = {
    "ubuntu",
    "debian",
    "rhel",
    "centos",
    "rocky",
    "almalinux",
    "ol",
    "fedora",
    "amzn",
}


@dataclass(frozen=True)
class DistributionInfo:
    distro_id: str
    name: str
    version_id: str
    version_codename: str
    id_like: tuple[str, ...]
    supported: bool
    family: str


def _parse_os_release(path: Path = Path("/etc/os-release")) -> Dict[str, str]:
    data: Dict[str, str] = {}

    if not path.exists():
        return data

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        data[key] = value.strip().strip('"').strip("'")

    return data


def _detect_family(distro_id: str, id_like: tuple[str, ...]) -> str:
    values = {distro_id, *id_like}

    if values.intersection({"ubuntu", "debian"}):
        return "debian"

    if values.intersection(
        {
            "rhel",
            "centos",
            "rocky",
            "almalinux",
            "ol",
            "fedora",
            "amzn",
        }
    ):
        return "rhel"

    return "unknown"


def detect_distribution() -> DistributionInfo:
    os_release = _parse_os_release()

    distro_id = os_release.get("ID", "unknown").lower()
    name = os_release.get("PRETTY_NAME", os_release.get("NAME", "Unknown Linux"))
    version_id = os_release.get("VERSION_ID", "unknown")
    version_codename = os_release.get(
        "VERSION_CODENAME",
        os_release.get("UBUNTU_CODENAME", ""),
    )

    id_like = tuple(
        item.lower()
        for item in os_release.get("ID_LIKE", "").split()
        if item.strip()
    )

    family = _detect_family(distro_id, id_like)

    return DistributionInfo(
        distro_id=distro_id,
        name=name,
        version_id=version_id,
        version_codename=version_codename,
        id_like=id_like,
        supported=distro_id in SUPPORTED_DISTRIBUTIONS or family in {"debian", "rhel"},
        family=family,
    )
