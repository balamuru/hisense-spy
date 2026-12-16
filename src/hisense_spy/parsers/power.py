"""Parser for `dumpsys power`."""

from __future__ import annotations

import re

from hisense_spy.models import PowerState, Wakefulness

_WAKEFULNESS_RE = re.compile(r"mWakefulness=(\w+)")
_LAST_WAKE_RE = re.compile(r"mLastWakeTime=(\d+)")
_LAST_SLEEP_RE = re.compile(r"mLastSleepTime=(\d+)")

_VALID_WAKE: dict[str, Wakefulness] = {
    "Awake": "Awake",
    "Asleep": "Asleep",
    "Dozing": "Dozing",
    "Dreaming": "Dreaming",
}


def parse_power(raw: str) -> PowerState:
    """Parse `dumpsys power` for wakefulness state and wake/sleep timestamps."""
    wakefulness: Wakefulness = "Unknown"
    last_wake: int | None = None
    last_sleep: int | None = None

    m_wake = _WAKEFULNESS_RE.search(raw)
    if m_wake:
        wakefulness = _VALID_WAKE.get(m_wake.group(1), "Unknown")

    m_lw = _LAST_WAKE_RE.search(raw)
    if m_lw:
        last_wake = int(m_lw.group(1))

    m_ls = _LAST_SLEEP_RE.search(raw)
    if m_ls:
        last_sleep = int(m_ls.group(1))

    return PowerState(
        wakefulness=wakefulness,
        last_wake_ms=last_wake,
        last_sleep_ms=last_sleep,
    )
