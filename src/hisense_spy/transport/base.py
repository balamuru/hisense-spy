"""Base Transport protocol and strict passive read-only command allowlist."""

from __future__ import annotations

import re
from typing import Protocol


class TransportError(RuntimeError):
    """Raised when the TV cannot be reached or an ADB shell command fails."""


class ReadOnlyViolationError(PermissionError):
    """Raised when a mutating or unapproved shell command is attempted."""


# Metacharacters that could allow shell command chaining or redirection
_FORBIDDEN_SHELL_CHARS = re.compile(r"[;&|`$><\n\r]")

# Strict prefix allowlist for passive read-only inspection on Android 12 TV
_ALLOWED_COMMAND_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^getprop(?:\s+[A-Za-z0-9._-]+)?$"),
    re.compile(r"^pm list packages(?:\s+-[a-zA-Z0-9]+)*$"),
    re.compile(
        r"^dumpsys\s+(?:netstats|power|activity|media_session|jobscheduler|connectivity|package|usagestats|meminfo)"
        r"(?:\s+[A-Za-z0-9._:-]+)*$"
    ),
    re.compile(r"^cat\s+(?:/proc/net/(?:tcp|tcp6|udp|udp6|dev)(?:\s+/proc/net/(?:tcp|tcp6|udp|udp6|dev))*)$"),
    re.compile(r"^cat\s+/proc/(?:stat|meminfo|loadavg|uptime)$"),
    re.compile(r"^df\s+-k\s+/data$"),
    re.compile(r"^ps\s+-A\s+-o\s+RSS,NAME$"),
    re.compile(r"^settings\s+(?:list\s+(?:global|secure|system)|get\s+(?:global|secure|system)\s+[A-Za-z0-9._-]+)$"),
    re.compile(
        r"^cmd\s+appops\s+(?:get\s+[A-Za-z0-9._-]+|query-op(?:\s+--user\s+\d+)?\s+[A-Z0-9_]+(?:\s+[a-z]+)?)$"
    ),
    re.compile(r"^id$"),
)


def validate_readonly_command(command: str) -> str:
    """Validate that an ADB shell command is strictly passive/read-only.

    Raises ReadOnlyViolationError if the command attempts chaining, redirection,
    or anything outside the read-only allowlist.
    """
    cleaned = command.strip()
    if not cleaned:
        raise ReadOnlyViolationError("Empty shell command is not allowed.")
    if _FORBIDDEN_SHELL_CHARS.search(cleaned):
        raise ReadOnlyViolationError(
            f"Shell metacharacters are forbidden in read-only mode: {cleaned!r}"
        )
    for pattern in _ALLOWED_COMMAND_PATTERNS:
        if pattern.match(cleaned):
            return cleaned
    raise ReadOnlyViolationError(
        f"Command rejected by passive read-only allowlist: {cleaned!r}"
    )


class Transport(Protocol):
    """Protocol implemented by live ADB and offline Replay transports."""

    @property
    def serial(self) -> str: ...

    def connect(self) -> bool: ...

    def is_connected(self) -> bool: ...

    def shell(self, command: str, timeout: float | None = None) -> str: ...
