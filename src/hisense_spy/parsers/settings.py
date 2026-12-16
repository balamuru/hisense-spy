"""Parser for `settings list <global|secure|system>`."""

from __future__ import annotations

from hisense_spy.scrub import scrub_pii


def parse_settings(raw: str, *, scrub: bool = True) -> dict[str, str]:
    """Parse `key=value` lines from Android `settings list`."""
    result: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        result[key] = scrub_pii(val.strip(), enabled=scrub)
    return result
