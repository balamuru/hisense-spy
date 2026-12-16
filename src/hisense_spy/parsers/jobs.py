"""Parser for `dumpsys jobscheduler` with built-in PII scrubbing."""

from __future__ import annotations

import re

from hisense_spy.models import ScheduledJob
from hisense_spy.scrub import scrub_pii

_JOB_HEADER_RE = re.compile(
    r"^\s*JOB\s+#(u\d+a\d+|\d+)/(-?\d+):\s+[0-9a-fA-F]+\s+([A-Za-z0-9._]+)/(.+?)\s*$"
)
_SOURCE_PKG_RE = re.compile(r"Source:\s+uid=(u\d+a\d+|\d+)\s+user=\d+\s+pkg=([A-Za-z0-9._]+)")


def _decode_android_uid(uid_token: str) -> int:
    if uid_token.isdigit():
        return int(uid_token)
    m = re.match(r"^u(\d+)a(\d+)$", uid_token)
    if m:
        return int(m.group(1)) * 100000 + 10000 + int(m.group(2))
    return -1


def parse_jobscheduler(raw: str, *, scrub: bool = True) -> list[ScheduledJob]:
    """Parse `dumpsys jobscheduler` jobs while scrubbing emails/account IDs."""
    jobs: list[ScheduledJob] = []
    cur: dict[str, object] | None = None

    def flush() -> None:
        nonlocal cur
        if cur is not None:
            jobs.append(
                ScheduledJob(
                    uid=int(cur["uid"]),  # type: ignore[arg-type]
                    job_id=str(cur["job_id"]),
                    package=str(cur["package"]),
                    service=scrub_pii(str(cur["service"]), enabled=scrub),
                )
            )
        cur = None

    for line in raw.splitlines():
        m = _JOB_HEADER_RE.match(line)
        if m:
            flush()
            cur = {
                "uid": _decode_android_uid(m.group(1)),
                "job_id": m.group(2),
                "package": m.group(3),
                "service": m.group(4),
            }
            continue
        if cur is not None:
            m_src = _SOURCE_PKG_RE.search(line)
            if m_src:
                src_uid = _decode_android_uid(m_src.group(1))
                if src_uid >= 0:
                    cur["uid"] = src_uid
                cur["package"] = m_src.group(2)
    flush()
    return jobs
