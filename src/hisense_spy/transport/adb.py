"""Live LAN ADB transport with read-only allowlist, deadlock-proof timeouts, and reconnect recovery."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
from pathlib import Path

from hisense_spy.transport.base import TransportError, validate_readonly_command

logger = logging.getLogger(__name__)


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
        self._server_started = False
        self._consecutive_timeouts = 0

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

    @staticmethod
    def _terminate_proc_group(proc: subprocess.Popen[str]) -> None:
        """Kill the entire process group so forked descendants cannot hold pipes open."""
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass

    def _run_detached_control(self, args: list[str], *, timeout: float = 5.0) -> None:
        """Run an adb daemon lifecycle command (start-server / kill-server / disconnect) with DEVNULL.

        Using DEVNULL prevents a newly forked `adb fork-server server` daemon from inheriting
        Python capture pipes (which otherwise causes subprocess.communicate() to hang forever).
        """
        cmd = [self.adb_binary, *args]
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=self._build_env(),
                start_new_session=True,
                close_fds=True,
            )
        except FileNotFoundError:
            return
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._terminate_proc_group(proc)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    def _ensure_server_started(self) -> None:
        if self._server_started:
            return
        self._run_detached_control(["start-server"], timeout=max(5.0, self.timeout_sec))
        self._server_started = True

    def _recover_after_timeout(self) -> None:
        """Clear wedged TCP transport state (and recycle adb daemon after 3 consecutive timeouts)."""
        self._connected = False
        self._consecutive_timeouts += 1
        if self._consecutive_timeouts >= 3:
            logger.warning(
                "Recycling adb server after %d consecutive timeouts on %s",
                self._consecutive_timeouts,
                self.serial,
            )
            self._run_detached_control(["kill-server"], timeout=5.0)
            self._server_started = False
            self._consecutive_timeouts = 0
        else:
            self._run_detached_control(["disconnect", self.serial], timeout=3.0)

    def _run_adb(
        self,
        args: list[str],
        timeout: float | None = None,
        *,
        ensure_server: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if ensure_server:
            self._ensure_server_started()
        cmd = [self.adb_binary, *args]
        effective_timeout = timeout or self.timeout_sec
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=self._build_env(),
                start_new_session=True,
                close_fds=True,
            )
        except FileNotFoundError as exc:
            raise TransportError(f"ADB binary not found: {self.adb_binary}") from exc

        try:
            stdout, stderr = proc.communicate(timeout=effective_timeout)
        except subprocess.TimeoutExpired as exc:
            self._terminate_proc_group(proc)
            # Bounded drain only: never hang if a grandchild somehow escaped process group
            try:
                proc.communicate(timeout=1.5)
            except subprocess.TimeoutExpired:
                pass
            finally:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
            self._recover_after_timeout()
            raise TransportError(
                f"ADB command timed out after {effective_timeout}s: {args}"
            ) from exc

        self._consecutive_timeouts = 0
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=proc.returncode if proc.returncode is not None else 1,
            stdout=stdout or "",
            stderr=stderr or "",
        )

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
        self._run_detached_control(["disconnect", self.serial], timeout=3.0)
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
