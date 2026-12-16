"""Opt-in, strictly allowlisted ADB action executor for Debloat & Tune Apply/Undo.

Intentionally separate from `AdbTransport.shell()`, which remains 100% read-only.
This executor NEVER accepts arbitrary shell commands: every command step is
validated against a narrow regex allowlist with zero shell metacharacters.
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Callable, Protocol

from hisense_spy.transport.adb import AdbTransport
from hisense_spy.transport.base import TransportError

logger = logging.getLogger(__name__)

_FORBIDDEN_ACTION_CHARS = re.compile(r"[;&|`$><\n\r]")

# Narrow allowlist for reversible debloat, privacy setting, and AppOps actions only
_ALLOWED_ACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^pm disable-user --user 0 [A-Za-z0-9._]+$"),
    re.compile(r"^pm enable [A-Za-z0-9._]+$"),
    re.compile(r"^pm uninstall --user 0 [A-Za-z0-9._]+$"),
    re.compile(r"^cmd package install-existing [A-Za-z0-9._]+$"),
    re.compile(
        r"^settings put (?:global|secure|system) "
        r"(?:acr_service_enable|location_mode|private_dns_mode|private_dns_specifier|"
        r"limit_ad_tracking|upload_apk_enable|multi_cb|captive_portal_mode|"
        r"window_animation_scale|transition_animation_scale|animator_duration_scale) "
        r"[A-Za-z0-9._-]+$"
    ),
    re.compile(r"^settings delete global private_dns_specifier$"),
    re.compile(r"^cmd appops set [A-Za-z0-9._]+ RUN_IN_BACKGROUND (?:ignore|allow)$"),
)


class ActionNotAllowedError(PermissionError):
    """Raised when a mutating command falls outside the explicit debloat allowlist."""


def validate_action_command(command: str) -> str:
    """Validate a single reversible TV tuning command against the strict allowlist."""
    cleaned = command.strip()
    if not cleaned:
        raise ActionNotAllowedError("Empty action command is not allowed.")
    if _FORBIDDEN_ACTION_CHARS.search(cleaned):
        raise ActionNotAllowedError(f"Shell metacharacters are forbidden: {cleaned!r}")
    for pat in _ALLOWED_ACTION_PATTERNS:
        if pat.match(cleaned):
            return cleaned
    raise ActionNotAllowedError(f"Command rejected by debloat action allowlist: {cleaned!r}")


class ActionExecutor(Protocol):
    """Protocol injected into the Web adapter when ENABLE_TV_ACTIONS=true."""

    def execute(self, commands: list[str]) -> list[str]: ...


class AdbActionExecutor:
    """Thread-safe opt-in executor that runs allowlisted ADB actions & refreshes audit state."""

    def __init__(
        self,
        transport: AdbTransport,
        *,
        on_after_action: Callable[[], object] | None = None,
    ) -> None:
        self._transport = transport
        self._on_after_action = on_after_action
        self._lock = threading.Lock()

    def execute(self, commands: list[str]) -> list[str]:
        if not commands:
            raise ActionNotAllowedError("No commands provided.")
        validated = [validate_action_command(c) for c in commands]
        outputs: list[str] = []

        with self._lock:
            if not self._transport.is_connected() and not self._transport.connect():
                raise TransportError(f"TV ADB not connected at {self._transport.serial}")
            for cmd in validated:
                logger.info("Executing opt-in TV action on %s: %s", self._transport.serial, cmd)
                res = self._transport._run_adb(["-s", self._transport.serial, "shell", cmd])
                out = (res.stdout or res.stderr).strip()
                if res.returncode != 0 or "failure" in out.lower() or "securityexception" in out.lower():
                    raise TransportError(
                        f"ADB action failed ({cmd}): {out or f'exit code {res.returncode}'}"
                    )
                outputs.append(out or "ok")

            if self._on_after_action is not None:
                try:
                    self._on_after_action()
                except Exception:
                    logger.exception("Post-action audit refresh failed")

        return outputs
