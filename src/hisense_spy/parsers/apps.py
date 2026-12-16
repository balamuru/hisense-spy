"""Pure parsers for `dumpsys meminfo` (per-package RAM) and `dumpsys usagestats` (last used)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

# Matches lines like: "    217,948K: com.tubitv (pid 8774)" or "    101,996K: com.google.android.katniss:search (pid 1221)"
_MEM_LINE_RE = re.compile(r"^\s*([\d,]+)K:\s+([A-Za-z0-9._:$-]+)\s+\(pid\b")
# Matches `ps -A -o RSS,NAME` lines like: " 97612 com.google.android.katniss:search"
_PS_RSS_RE = re.compile(r"^\s*(\d+)\s+([A-Za-z0-9._:$-]+)\s*$")

# Matches lines like:
#   package=com.tubitv totalTimeUsed="01:23" lastTimeUsed="2026-12-16 09:36:14" ... appLaunchCount=4
_USAGE_PKG_RE = re.compile(r"\bpackage=([A-Za-z0-9._]+)\b")
_USAGE_LAST_RE = re.compile(r'\blastTimeUsed="([^"]+)"')
_USAGE_TOTAL_RE = re.compile(r'\btotalTimeUsed="([^"]+)"')
_USAGE_LAUNCH_RE = re.compile(r"\bappLaunchCount=(\d+)")


def _base_package(proc_name: str) -> str:
    """Strip Android process suffix (`com.pkg:service` -> `com.pkg`)."""
    return proc_name.split(":", 1)[0].strip()


def parse_meminfo_by_package(raw: str) -> dict[str, int]:
    """Parse `dumpsys meminfo` into {package_name: ram_kb}.

    Prefers `Total PSS by process:` (proportional set size — avoids double-counting
    shared libraries) and falls back to `Total RSS by process:` if PSS is absent.
    Aggregates multi-process apps (`pkg` + `pkg:coreservices`) under the base package.
    """
    pss_map: dict[str, int] = {}
    rss_map: dict[str, int] = {}
    section: str | None = None

    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("Total PSS by process:"):
            section = "pss"
            continue
        if stripped.startswith("Total RSS by process:"):
            section = "rss"
            continue
        if stripped.startswith("Total PSS by OOM") or stripped.startswith("Total RSS by OOM") or stripped.startswith("Total RAM:"):
            section = None
            continue
        if section is None:
            continue

        m = _MEM_LINE_RE.match(line)
        if not m:
            continue
        kb = int(m.group(1).replace(",", ""))
        pkg = _base_package(m.group(2))
        if not pkg or "." not in pkg:
            continue
        target = pss_map if section == "pss" else rss_map
        target[pkg] = target.get(pkg, 0) + kb

    return pss_map if pss_map else rss_map


def parse_ps_rss_by_package(raw: str) -> dict[str, int]:
    """Parse `ps -A -o RSS,NAME` into {package_name: rss_kb} (~185ms vs ~10s for dumpsys meminfo).

    Aggregates multi-process Android apps (`pkg` + `pkg:service`) under the base package.
    """
    result: dict[str, int] = {}
    for line in raw.splitlines():
        m = _PS_RSS_RE.match(line)
        if not m:
            continue
        kb = int(m.group(1))
        if kb <= 0:
            continue
        pkg = _base_package(m.group(2))
        if not pkg or "." not in pkg:
            continue
        result[pkg] = result.get(pkg, 0) + kb
    return result


def _parse_usage_ts(raw_ts: str) -> float:
    """Parse Android `dumpsys usagestats` timestamp (`YYYY-MM-DD HH:MM:SS`) into epoch seconds.

    Returns 0.0 for epoch-zero sentinel dates (1969-12-31 / 1970-01-01 = never used).
    """
    txt = raw_ts.strip()
    if not txt or txt.startswith("1969-") or txt.startswith("1970-01-01"):
        return 0.0
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            dt = datetime.strptime(txt, fmt)
            if dt.year <= 1970:
                return 0.0
            return dt.timestamp()
        except ValueError:
            continue
    return 0.0


def parse_usagestats_by_package(raw: str) -> dict[str, dict[str, Any]]:
    """Parse `dumpsys usagestats` into {package: {last_used_ts, last_used_str, launch_count, total_time_used}}.

    Scans all intervals (daily/weekly/monthly/yearly) and retains the most recent
    `lastTimeUsed` and highest `appLaunchCount` observed for each package.
    """
    result: dict[str, dict[str, Any]] = {}
    for line in raw.splitlines():
        if "package=" not in line or "lastTimeUsed=" not in line:
            continue
        pm = _USAGE_PKG_RE.search(line)
        if not pm:
            continue
        pkg = pm.group(1)
        lm = _USAGE_LAST_RE.search(line)
        last_str = lm.group(1).strip() if lm else ""
        last_ts = _parse_usage_ts(last_str)
        if last_ts <= 0.0:
            last_str = ""

        tm = _USAGE_TOTAL_RE.search(line)
        total_str = tm.group(1).strip() if tm else "00:00"

        cm = _USAGE_LAUNCH_RE.search(line)
        launches = int(cm.group(1)) if cm else 0

        existing = result.get(pkg)
        if existing is None:
            result[pkg] = {
                "last_used_ts": last_ts,
                "last_used_str": last_str,
                "launch_count": launches,
                "total_time_used": total_str,
            }
        else:
            if last_ts > float(existing["last_used_ts"]):
                existing["last_used_ts"] = last_ts
                existing["last_used_str"] = last_str
            if launches > int(existing["launch_count"]):
                existing["launch_count"] = launches
            if total_str and total_str != "00:00" and existing["total_time_used"] == "00:00":
                existing["total_time_used"] = total_str
    return result
