"""Parser for `dumpsys media_session`."""

from __future__ import annotations

import re

from hisense_spy.models import MediaSession

_PKG_RE = re.compile(r"^\s*package=([A-Za-z0-9._]+)\s*$")
_STATE_RE = re.compile(r"PlaybackState\s*\{[^}]*state=(\d+)")

# Android PlaybackState constants
_PLAYBACK_STATES: dict[int, str] = {
    0: "none",
    1: "stopped",
    2: "paused",
    3: "playing",
    4: "fast_forwarding",
    5: "rewinding",
    6: "buffering",
    7: "error",
    8: "connecting",
}


def parse_media_sessions(raw: str) -> list[MediaSession]:
    """Parse active/registered media sessions from `dumpsys media_session`."""
    sessions: list[MediaSession] = []
    cur_pkg: str | None = None
    cur_state: int | None = None

    def flush() -> None:
        nonlocal cur_pkg, cur_state
        if cur_pkg is not None:
            label = _PLAYBACK_STATES.get(cur_state, "unknown") if cur_state is not None else "unknown"
            sessions.append(MediaSession(package=cur_pkg, state_code=cur_state, state_label=label))
        cur_pkg = None
        cur_state = None

    for line in raw.splitlines():
        m_pkg = _PKG_RE.match(line)
        if m_pkg:
            flush()
            cur_pkg = m_pkg.group(1)
            continue
        if cur_pkg is not None and cur_state is None:
            m_st = _STATE_RE.search(line)
            if m_st:
                cur_state = int(m_st.group(1))
    flush()
    return sessions
