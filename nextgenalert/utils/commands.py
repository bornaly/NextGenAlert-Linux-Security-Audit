from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class CommandResult:
    command: list[str]
    return_code: int
    stdout: str
    stderr: str
    available: bool
    timed_out: bool = False

    @property
    def combined_output(self) -> str:
        parts = [
            value.strip()
            for value in (self.stdout, self.stderr)
            if value and value.strip()
        ]
        return "\n".join(parts)


def command_exists(command: str) -> bool:
    return shutil.which(command) is not None


def run_command(
    command: list[str],
    timeout: int = 15,
) -> CommandResult:
    if not command:
        return CommandResult(
            command=[],
            return_code=127,
            stdout="",
            stderr="No command was supplied.",
            available=False,
        )

    executable = command[0]

    if not command_exists(executable):
        return CommandResult(
            command=command,
            return_code=127,
            stdout="",
            stderr=f"{executable} is not installed or not available in PATH.",
            available=False,
        )

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        return CommandResult(
            command=command,
            return_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            available=True,
        )

    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""

        return CommandResult(
            command=command,
            return_code=124,
            stdout=stdout,
            stderr=stderr or "Command timed out.",
            available=True,
            timed_out=True,
        )

    except OSError as exc:
        return CommandResult(
            command=command,
            return_code=126,
            stdout="",
            stderr=str(exc),
            available=True,
        )
