"""Offline fixture-backed Transport for deterministic unit and replay tests."""

from __future__ import annotations

from pathlib import Path
from typing import Mapping

from hisense_spy.transport.base import TransportError, validate_readonly_command


class ReplayTransport:
    """Serves pre-recorded shell outputs without touching any live device."""

    def __init__(
        self,
        responses: Mapping[str, str | list[str]] | None = None,
        *,
        serial: str = "192.168.1.120:5555",
        connected: bool = True,
    ) -> None:
        self._serial = serial
        self._connected = connected
        self._responses: dict[str, str | list[str]] = dict(responses or {})
        self._call_counts: dict[str, int] = {}
        self.history: list[str] = []

    @classmethod
    def from_fixture_dir(cls, fixture_dir: Path, *, serial: str = "192.168.1.120:5555") -> ReplayTransport:
        """Load standard fixture files from a directory into a ReplayTransport."""
        mapping = {
            "getprop ro.product.manufacturer": "getprop_manufacturer.txt",
            "getprop ro.product.model": "getprop_model.txt",
            "getprop ro.product.device": "getprop_device.txt",
            "getprop ro.product.board": "getprop_board.txt",
            "getprop ro.build.version.release": "getprop_release.txt",
            "getprop ro.build.version.sdk": "getprop_sdk.txt",
            "getprop ro.build.display.id": "getprop_build_id.txt",
            "pm list packages -U": "packages.txt",
            "dumpsys netstats detail --checkin": "netstats_detail_checkin.txt",
            "cat /proc/net/tcp": "proc_net_tcp.txt",
            "cat /proc/net/tcp6": "proc_net_tcp6.txt",
            "cat /proc/net/udp": "proc_net_udp.txt",
            "cat /proc/net/udp6": "proc_net_udp6.txt",
            "dumpsys power": "power.txt",
            "dumpsys activity top": "activity_top.txt",
            "dumpsys activity services": "activity_services.txt",
            "dumpsys media_session": "media_session.txt",
            "dumpsys jobscheduler": "jobscheduler.txt",
            "dumpsys connectivity": "connectivity.txt",
            "settings list global": "settings_global.txt",
            "settings list secure": "settings_secure.txt",
            "settings list system": "settings_system.txt",
            "cmd appops query-op --user 0 GET_USAGE_STATS allow": "appops_usage_stats.txt",
        }
        responses: dict[str, str] = {}
        for cmd, filename in mapping.items():
            fp = fixture_dir / filename
            if fp.is_file():
                responses[cmd] = fp.read_text(encoding="utf-8")
        return cls(responses, serial=serial, connected=True)

    @property
    def serial(self) -> str:
        return self._serial

    def set_host(self, new_host: str) -> None:
        port = self._serial.rsplit(":", 1)[-1] if ":" in self._serial else "5555"
        self._serial = f"{new_host}:{port}"

    def set_connected(self, state: bool) -> None:
        self._connected = state

    def connect(self) -> bool:
        return self._connected

    def is_connected(self) -> bool:
        return self._connected

    def shell(self, command: str, timeout: float | None = None) -> str:
        safe_cmd = validate_readonly_command(command)
        self.history.append(safe_cmd)
        if not self._connected:
            raise TransportError(f"ReplayTransport disconnected for {self._serial}")
        if safe_cmd not in self._responses:
            return ""
        val = self._responses[safe_cmd]
        if isinstance(val, list):
            idx = self._call_counts.get(safe_cmd, 0)
            self._call_counts[safe_cmd] = idx + 1
            return val[min(idx, len(val) - 1)]
        return val
