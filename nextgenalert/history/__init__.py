"""Historical scan comparison support."""

from nextgenalert.history.comparison import (
    compare_with_previous,
    find_previous_report,
)

__all__ = [
    "compare_with_previous",
    "find_previous_report",
]

from nextgenalert.history.listing import list_scan_history
