from __future__ import annotations

import importlib
import inspect
import pkgutil

import nextgenalert.checks
from nextgenalert.checks.base import SecurityCheck


def discover_checks() -> list[SecurityCheck]:
    discovered: list[SecurityCheck] = []

    package_path = nextgenalert.checks.__path__
    package_name = nextgenalert.checks.__name__

    for module_info in pkgutil.iter_modules(package_path):
        module_name = module_info.name

        if module_name in {"base", "__init__"}:
            continue

        module = importlib.import_module(f"{package_name}.{module_name}")

        for _, obj in inspect.getmembers(module, inspect.isclass):
            if obj is SecurityCheck:
                continue

            if issubclass(obj, SecurityCheck) and obj.__module__ == module.__name__:
                discovered.append(obj())

    return sorted(discovered, key=lambda check: check.check_id)
