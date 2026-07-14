from __future__ import annotations

import configparser
import os
import pwd
from dataclasses import dataclass
from pathlib import Path


APP_NAME = "nextgenalert"


def real_user_name() -> str:
    return os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name


def real_user_home() -> Path:
    return Path(pwd.getpwnam(real_user_name()).pw_dir)


def real_user_ids() -> tuple[int, int]:
    account = pwd.getpwnam(real_user_name())
    return account.pw_uid, account.pw_gid


def set_real_user_ownership(path: Path) -> None:
    if os.geteuid() != 0:
        return

    uid, gid = real_user_ids()

    try:
        os.chown(path, uid, gid)
    except OSError:
        pass


def default_report_directory() -> Path:
    home = real_user_home()
    development_path = home / "develop_program"

    if development_path.exists():
        return development_path / "NextGenAlert" / "Reports"

    return home / "NextGenAlert" / "Reports"


def config_file_path() -> Path:
    return real_user_home() / ".config" / APP_NAME / "config.ini"


@dataclass
class AppConfig:
    report_directory: Path
    theme: str
    open_report_after_scan: bool


def create_default_config() -> AppConfig:
    return AppConfig(
        report_directory=default_report_directory(),
        theme="light",
        open_report_after_scan=False,
    )


def save_config(config: AppConfig) -> Path:
    path = config_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    parser = configparser.ConfigParser()
    parser["general"] = {
        "report_directory": str(config.report_directory),
        "theme": config.theme,
        "open_report_after_scan": str(config.open_report_after_scan).lower(),
    }

    with path.open("w", encoding="utf-8") as handle:
        parser.write(handle)

    set_real_user_ownership(path.parent)
    set_real_user_ownership(path)

    return path


def load_config() -> AppConfig:
    path = config_file_path()

    if not path.exists():
        config = create_default_config()
        save_config(config)
        return config

    parser = configparser.ConfigParser()
    parser.read(path, encoding="utf-8")

    default = create_default_config()
    section = parser["general"] if parser.has_section("general") else {}

    report_directory = Path(
        section.get("report_directory", str(default.report_directory))
    ).expanduser()

    theme = section.get("theme", default.theme)

    open_report_after_scan = str(
        section.get(
            "open_report_after_scan",
            str(default.open_report_after_scan),
        )
    ).lower() in {"1", "true", "yes", "on"}

    return AppConfig(
        report_directory=report_directory,
        theme=theme,
        open_report_after_scan=open_report_after_scan,
    )


def display_config() -> None:
    config = load_config()

    print("NextGenAlert Configuration")
    print("=" * 55)
    print(f"Config file            : {config_file_path()}")
    print(f"Report directory       : {config.report_directory}")
    print(f"Theme                  : {config.theme}")
    print(f"Open report after scan : {config.open_report_after_scan}")
