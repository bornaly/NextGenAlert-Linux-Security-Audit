from __future__ import annotations

from abc import ABC, abstractmethod

from nextgenalert.core.distribution import DistributionInfo
from nextgenalert.core.models import Finding


class SecurityCheck(ABC):
    check_id: str
    title: str
    category: str
    default_severity: str
    requires_root: bool = False

    @abstractmethod
    def run(self, distro: DistributionInfo) -> Finding:
        """Run the security check and return one standardized finding."""
        raise NotImplementedError
