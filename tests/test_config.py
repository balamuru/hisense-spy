"""Tests for FR-01: Unified .env configuration and precedence."""

from __future__ import annotations

from pathlib import Path

from hisense_spy.config import load_settings, parse_dotenv, resolve_adb_binary


def test_env_file_loading(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        """
        # Comment line
        TV_HOST=10.0.0.50
        TV_ADB_PORT=5556 # inline comment
        POLL_FAST_SEC=30
        ENABLE_RDNS=false
        export TV_NAME="Living Room TV"
        """,
        encoding="utf-8",
    )
    parsed = parse_dotenv(env_file)
    assert parsed["TV_HOST"] == "10.0.0.50"
    assert parsed["TV_ADB_PORT"] == "5556"
    assert parsed["TV_NAME"] == "Living Room TV"

    settings = load_settings(env_file=env_file, environ={})
    assert settings.tv_host == "10.0.0.50"
    assert settings.tv_adb_port == 5556
    assert settings.poll_fast_sec == 30.0
    assert settings.enable_rdns is False
    assert settings.tv_name == "Living Room TV"


def test_precedence_cli_over_env_over_dotenv_over_defaults(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "TV_HOST=10.0.0.10\nPOLL_FAST_SEC=25\nWEB_PORT=8081\n",
        encoding="utf-8",
    )
    os_env = {
        "TV_HOST": "10.0.0.20",
        "POLL_FAST_SEC": "12",
    }
    cli_overrides = {
        "tv_host": "10.0.0.30",
        "poll_fast_sec": None,  # None must not overwrite env
    }
    settings = load_settings(env_file=env_file, environ=os_env, overrides=cli_overrides)
    assert settings.tv_host == "10.0.0.30"      # CLI wins
    assert settings.poll_fast_sec == 12.0       # OS env wins over .env
    assert settings.web_port == 8081            # .env wins over default
    assert settings.prometheus_port == 9108     # default fallback


def test_adb_binary_auto_resolution(tmp_path: Path) -> None:
    fake_adb = tmp_path / ".tools" / "platform-tools" / "adb"
    fake_adb.parent.mkdir(parents=True)
    fake_adb.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_adb.chmod(0o755)

    assert resolve_adb_binary("auto", project_root=tmp_path, env={}) == str(fake_adb)
    assert (
        resolve_adb_binary("auto", project_root=tmp_path, env={"HISENSE_SPY_ADB": "/custom/adb"})
        == "/custom/adb"
    )
    assert resolve_adb_binary("/explicit/adb", project_root=tmp_path, env={}) == "/explicit/adb"
