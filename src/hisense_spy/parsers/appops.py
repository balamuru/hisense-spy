"""Parser for `cmd appops query-op`."""

from __future__ import annotations

import re

_PKG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")


def parse_appops_query(raw: str) -> list[str]:
    """Parse package names returned by `cmd appops query-op --user 0 <OP> allow`."""
    packages: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        token = line.strip()
        if _PKG_NAME_RE.match(token) and token not in seen:
            seen.add(token)
            packages.append(token)
    return packages
