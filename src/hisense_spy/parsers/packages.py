"""Parser for `pm list packages -U`."""

from __future__ import annotations

import re

from hisense_spy.models import PackageInfo

_PKG_RE = re.compile(r"^package:(\S+)\s+uid:(\d+)\s*$")


def parse_packages(raw: str) -> list[PackageInfo]:
    """Parse `pm list packages -U` output into PackageInfo objects."""
    results: list[PackageInfo] = []
    for line in raw.splitlines():
        m = _PKG_RE.match(line.strip())
        if not m:
            continue
        results.append(PackageInfo(name=m.group(1), uid=int(m.group(2))))
    return results
