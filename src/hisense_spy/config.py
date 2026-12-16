"""Configuration loader with precedence: CLI overrides > OS env > .env > defaults."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping


def parse_dotenv(path: Path) -> dict[str, str]:
    """Parse a standard .env file using stdlib only (no external deps)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        else:
            # Strip inline comments preceded by whitespace
            if " #" in val:
                val = val.split(" #", 1)[0].strip()
        if key:
            values[key] = val
    return values


def _as_bool(raw: str | bool, default: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    low = str(raw).strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return default


def _as_int(raw: str | int, default: int) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _as_float(raw: str | float, default: float) -> float:
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def resolve_adb_binary(
    configured: str = "auto",
    *,
    project_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve the adb executable path across local dev (.tools) and Docker/Pi (PATH)."""
    env_map = env if env is not None else os.environ
    if configured and configured.lower() != "auto":
        return configured

    explicit_env = env_map.get("HISENSE_SPY_ADB")
    if explicit_env:
        return explicit_env

    roots: list[Path] = []
    if project_root is not None:
        roots.append(project_root)
    roots.append(Path.cwd())
    # Also check package repo root (src/hisense_spy/config.py -> repo root)
    roots.append(Path(__file__).resolve().parents[2])

    for root in roots:
        candidate = root / ".tools" / "platform-tools" / "adb"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    system_adb = shutil.which("adb")
    if system_adb:
        return system_adb

    return "adb"


@dataclass(frozen=True)
class Settings:
    """Runtime settings for hisense-spy core, sinks, and optional adapters."""

    tv_host: str = "auto"
    tv_uuid: str = ""
    tv_mac: str = ""
    tv_adb_port: int = 5555
    tv_cast_port: int = 8008
    tv_name: str = ""
    device_state_path: str = "./data/device_state.json"

    adb_binary: str = "auto"
    adb_timeout_sec: float = 10.0
    adb_keys_dir: str = ""

    poll_fast_sec: float = 60.0
    poll_standby_sec: float = 180.0
    poll_slow_sec: float = 1800.0
    reconnect_backoff_min_sec: float = 5.0
    reconnect_backoff_max_sec: float = 60.0

    enable_rdns: bool = True
    rdns_timeout_sec: float = 1.0
    scrub_pii: bool = True

    enable_sqlite: bool = True
    sqlite_path: str = "./data/telemetry.db"
    retention_days: int = 30
    rollup_retention_days: int = 90

    enable_jsonl: bool = False
    jsonl_path: str = "./data/events.jsonl"

    enable_prometheus: bool = True
    prometheus_host: str = "0.0.0.0"
    prometheus_port: int = 9108

    enable_web: bool = True
    web_host: str = "0.0.0.0"
    web_port: int = 8555
    enable_tv_actions: bool = False
    tv_actions_pin: str = ""

    enable_dns_proxy: bool = False
    dns_host: str = "0.0.0.0"
    dns_port: int = 5353
    dns_upstream: str = "1.1.1.1:53"

    @property
    def adb_serial(self) -> str:
        return f"{self.tv_host}:{self.tv_adb_port}"

    def resolved_adb_binary(self, project_root: Path | None = None) -> str:
        return resolve_adb_binary(self.adb_binary, project_root=project_root)


def load_settings(
    *,
    env_file: Path | str | None = ".env",
    environ: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> Settings:
    """Load Settings with precedence: overrides > OS env > .env > defaults."""
    dotenv_vals: dict[str, str] = {}
    if env_file is not None:
        dotenv_vals = parse_dotenv(Path(env_file))

    os_env = environ if environ is not None else os.environ

    def get_raw(key: str, default: Any) -> Any:
        if key in os_env and os_env[key] != "":
            return os_env[key]
        if key in dotenv_vals and dotenv_vals[key] != "":
            return dotenv_vals[key]
        return default

    defaults = Settings()
    base = Settings(
        tv_host=str(get_raw("TV_HOST", defaults.tv_host)),
        tv_uuid=str(get_raw("TV_UUID", defaults.tv_uuid)),
        tv_mac=str(get_raw("TV_MAC", defaults.tv_mac)),
        tv_adb_port=_as_int(get_raw("TV_ADB_PORT", defaults.tv_adb_port), defaults.tv_adb_port),
        tv_cast_port=_as_int(get_raw("TV_CAST_PORT", defaults.tv_cast_port), defaults.tv_cast_port),
        tv_name=str(get_raw("TV_NAME", defaults.tv_name)),
        device_state_path=str(get_raw("DEVICE_STATE_PATH", defaults.device_state_path)),
        adb_binary=str(get_raw("ADB_BINARY", defaults.adb_binary)),
        adb_timeout_sec=_as_float(
            get_raw("ADB_TIMEOUT_SEC", defaults.adb_timeout_sec), defaults.adb_timeout_sec
        ),
        adb_keys_dir=str(get_raw("ADB_KEYS_DIR", defaults.adb_keys_dir)),
        poll_fast_sec=_as_float(
            get_raw("POLL_FAST_SEC", defaults.poll_fast_sec), defaults.poll_fast_sec
        ),
        poll_standby_sec=_as_float(
            get_raw("POLL_STANDBY_SEC", defaults.poll_standby_sec), defaults.poll_standby_sec
        ),
        poll_slow_sec=_as_float(
            get_raw("POLL_SLOW_SEC", defaults.poll_slow_sec), defaults.poll_slow_sec
        ),
        reconnect_backoff_min_sec=_as_float(
            get_raw("RECONNECT_BACKOFF_MIN_SEC", defaults.reconnect_backoff_min_sec),
            defaults.reconnect_backoff_min_sec,
        ),
        reconnect_backoff_max_sec=_as_float(
            get_raw("RECONNECT_BACKOFF_MAX_SEC", defaults.reconnect_backoff_max_sec),
            defaults.reconnect_backoff_max_sec,
        ),
        enable_rdns=_as_bool(get_raw("ENABLE_RDNS", defaults.enable_rdns), defaults.enable_rdns),
        rdns_timeout_sec=_as_float(
            get_raw("RDNS_TIMEOUT_SEC", defaults.rdns_timeout_sec), defaults.rdns_timeout_sec
        ),
        scrub_pii=_as_bool(get_raw("SCRUB_PII", defaults.scrub_pii), defaults.scrub_pii),
        enable_sqlite=_as_bool(
            get_raw("ENABLE_SQLITE", defaults.enable_sqlite), defaults.enable_sqlite
        ),
        sqlite_path=str(get_raw("SQLITE_PATH", defaults.sqlite_path)),
        retention_days=_as_int(
            get_raw("RETENTION_DAYS", defaults.retention_days), defaults.retention_days
        ),
        rollup_retention_days=_as_int(
            get_raw("ROLLUP_RETENTION_DAYS", defaults.rollup_retention_days),
            defaults.rollup_retention_days,
        ),
        enable_jsonl=_as_bool(
            get_raw("ENABLE_JSONL", defaults.enable_jsonl), defaults.enable_jsonl
        ),
        jsonl_path=str(get_raw("JSONL_PATH", defaults.jsonl_path)),
        enable_prometheus=_as_bool(
            get_raw("ENABLE_PROMETHEUS", defaults.enable_prometheus), defaults.enable_prometheus
        ),
        prometheus_host=str(get_raw("PROMETHEUS_HOST", defaults.prometheus_host)),
        prometheus_port=_as_int(
            get_raw("PROMETHEUS_PORT", defaults.prometheus_port), defaults.prometheus_port
        ),
        enable_web=_as_bool(get_raw("ENABLE_WEB", defaults.enable_web), defaults.enable_web),
        web_host=str(get_raw("WEB_HOST", defaults.web_host)),
        web_port=_as_int(get_raw("WEB_PORT", defaults.web_port), defaults.web_port),
        enable_tv_actions=_as_bool(
            get_raw("ENABLE_TV_ACTIONS", defaults.enable_tv_actions),
            defaults.enable_tv_actions,
        ),
        tv_actions_pin=str(get_raw("TV_ACTIONS_PIN", defaults.tv_actions_pin)),
        enable_dns_proxy=_as_bool(
            get_raw("ENABLE_DNS_PROXY", defaults.enable_dns_proxy), defaults.enable_dns_proxy
        ),
        dns_host=str(get_raw("DNS_HOST", defaults.dns_host)),
        dns_port=_as_int(get_raw("DNS_PORT", defaults.dns_port), defaults.dns_port),
        dns_upstream=str(get_raw("DNS_UPSTREAM", defaults.dns_upstream)),
    )

    if not overrides:
        return base

    clean_overrides = {k: v for k, v in overrides.items() if v is not None}
    if not clean_overrides:
        return base
    return replace(base, **clean_overrides)
