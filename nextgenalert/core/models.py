from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal


FindingStatus = Literal["pass", "fail", "review", "unknown", "not_applicable"]
Severity = Literal["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    check_id: str
    title: str
    category: str
    status: FindingStatus
    severity: Severity
    summary: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    why_it_matters: str = ""
    recommendation: str = ""
    remediation_commands: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    compliance: list[str] = field(default_factory=list)
    requires_root: bool = False
    distribution_family: str = "all"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
