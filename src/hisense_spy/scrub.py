"""Deterministic PII scrubbing for telemetry dumps (emails, tokens, account IDs)."""

from __future__ import annotations

import hashlib
import re

# Matches standard emails and Google limited-account identifiers (e.g. XYZ@glimitedaccount.com)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])"
)
_WIFI_PSK_RE = re.compile(r"(?i)(preSharedKey|password|passphrase|token|secret)\s*[:=]\s*(\"[^\"]*\"|\S+)")
_AUTH_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}")


def _hash_token(value: str, prefix: str = "acct") -> str:
    digest = hashlib.sha256(value.lower().encode("utf-8")).hexdigest()[:8]
    return f"<{prefix}:{digest}>"


def scrub_pii(text: str, *, enabled: bool = True) -> str:
    """Replace emails, Wi-Fi secrets, and bearer tokens with deterministic hashes.

    Deterministic hashing preserves grouping across polls (e.g., knowing two jobs
    belong to the same redacted account) without leaking raw PII.
    """
    if not enabled or not text:
        return text

    out = _EMAIL_RE.sub(lambda m: _hash_token(m.group(0), prefix="email"), text)
    out = _WIFI_PSK_RE.sub(lambda m: f"{m.group(1)}=<redacted>", out)
    out = _AUTH_BEARER_RE.sub(r"\1<redacted>", out)
    return out


def contains_email(text: str) -> bool:
    """Return True if raw email-like strings remain in text (useful for safety assertions)."""
    return bool(_EMAIL_RE.search(text or ""))
