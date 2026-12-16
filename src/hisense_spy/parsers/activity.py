"""Parsers for `dumpsys activity top` and `dumpsys activity services`."""

from __future__ import annotations

import re

from hisense_spy.models import ForegroundState, ServiceRecord

_ACTIVITY_RE = re.compile(
    r"^\s*ACTIVITY\s+([A-Za-z0-9._]+)/([A-Za-z0-9.$_]+)\s+[0-9a-fA-F]+\s+pid=(\d+|\(not running\))"
)
_SERVICE_RE = re.compile(
    r"ServiceRecord\{[0-9a-fA-F]+\s+u\d+\s+([A-Za-z0-9._]+)/([A-Za-z0-9.$_:]+)\}"
)


def parse_activity_top(raw: str) -> ForegroundState:
    """Parse `dumpsys activity top` to determine the top running foreground activity."""
    running: list[tuple[str, str, int]] = []
    for line in raw.splitlines():
        m = _ACTIVITY_RE.match(line)
        if not m:
            continue
        pkg, cls_name, pid_str = m.group(1), m.group(2), m.group(3)
        if pid_str.isdigit():
            running.append((pkg, cls_name, int(pid_str)))

    if not running:
        return ForegroundState()

    # In `dumpsys activity top`, the bottom-most running ACTIVITY entry is the top-of-stack activity
    top_pkg, top_cls, top_pid = running[-1]
    return ForegroundState(
        active_package=top_pkg,
        active_activity=f"{top_pkg}/{top_cls}",
        active_pid=top_pid,
        running_activities=tuple(f"{p}/{c}" for p, c, _ in running),
    )


def parse_activity_services(raw: str) -> list[ServiceRecord]:
    """Parse `dumpsys activity services` for active ServiceRecord entries."""
    seen: set[tuple[str, str]] = set()
    records: list[ServiceRecord] = []
    for m in _SERVICE_RE.finditer(raw):
        key = (m.group(1), m.group(2))
        if key not in seen:
            seen.add(key)
            records.append(ServiceRecord(package=key[0], service_class=key[1]))
    return records
