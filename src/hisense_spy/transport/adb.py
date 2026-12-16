"""Live LAN ADB transport with read-only allowlist, reconnect, and persistent key support."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from hisense_spy.transport.base import TransportError, validate_readonly_command


class AdbTransport:
    """Strictly read-only ADB shell transport over LAN TCP."""

    def __init__(
        self,
        host: str = "192.168.1.100",
        port: int = 5555,
        adb_binary: str = "adb",
        timeout_sec: float = 10.0,
        keys_dir: str = "",
    ) -> None:
        self.host = host
        self.port = port
        self.adb_binary = adb_binary
        self.timeout_sec = timeout_sec
        self.keys_dir = keys_dir
        self._connected = False

    @property
    def serial(self) -> str:
        return f"{self.host}:{self.port}"

    def set_host(self, new_host: str) -> None:
        """Update target TV IP (used by TV_HOST=auto self-healing re-discovery)."""
        if new_host and new_host != self.host:
            self.host = new_host
            self._connected = False

    def _build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.keys_dir:
            keys_path = Path(self.keys_dir).expanduser().resolve()
            (keys_path / ".android").mkdir(parents=True, exist_ok=True)
            # Debian/upstream adb stores and reads keys at $HOME/.android/adbkey
            env["HOME"] = str(keys_path)
            env["ANDROID_USER_HOME"] = str(keys_path)
            if (keys_path / "adbkey").is_file():
                env["ADB_VENDOR_KEYS"] = str(keys_path / "adbkey")
        return env

    def _run_adb(self, args: list[str], timeout: float | None = None) -> subprocess.CompletedProcess[str]:
        cmd = [self.adb_binary, *args]
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout_sec,
                env=self._build_env(),
                check=False,
            )
        except FileNotFoundError as exc:
            raise TransportError(f"ADB binary not found: {self.adb_binary}") from exc
        except subprocess.TimeoutExpired as exc:
            self._connected = False
            raise TransportError(f"ADB command timed out after {timeout or self.timeout_sec}s: {args}") from exc

    def connect(self) -> bool:
        """Connect to the TV over ADB TCP and confirm authorized device state."""
        if not self.host or self.host.lower() == "auto":
            self._connected = False
            return False
        res = self._run_adb(["connect", self.serial])
        out = (res.stdout + "\n" + res.stderr).lower()
        if "failed to authenticate" in out or "unauthorized" in out:
            self._connected = False
            raise TransportError(
                f"ADB unauthorized for {self.serial} — approve 'Allow USB debugging' on TV screen."
            )
        if res.returncode != 0 or "unable to connect" in out or "cannot connect" in out:
            self._connected = False
            return False
        self._connected = self.is_connected()
        return self._connected

    def disconnect(self) -> None:
        self._run_adb(["disconnect", self.serial])
        self._connected = False

    def is_connected(self) -> bool:
        """Check `adb devices` to confirm target is in authorized `device` state."""
        res = self._run_adb(["devices"])
        for line in res.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] == self.serial:
                self._connected = parts[1] == "device"
                return self._connected
        self._connected = False
        return False

    def shell(self, command: str, timeout: float | None = None) -> str:
        """Execute a validated read-only shell command on the TV."""
        safe_cmd = validate_readonly_command(command)
        res = self._run_adb(["-s", self.serial, "shell", safe_cmd], timeout=timeout)
        stderr_low = res.stderr.lower()
        if (
            res.returncode != 0
            or "device offline" in stderr_low
            or "device '" + self.serial + "' not found" in stderr_low
            or "device unauthorized" in stderr_low
            or "closed" in stderr_low
        ):
            self._connected = False
            msg = (res.stderr or res.stdout).strip() or f"exit code {res.returncode}"
            raise TransportError(f"ADB shell failed ({safe_cmd}): {msg}")
        self._connected = True
        return res.stdout
