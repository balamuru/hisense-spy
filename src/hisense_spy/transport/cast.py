"""Unauthenticated read-only Cast/DIAL HTTP probe on port 8008."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class CastDialClient:
    """Lightweight fallback probe using the TV's local Cast/DIAL endpoint."""

    def __init__(self, host: str = "192.168.1.120", port: int = 8008, timeout_sec: float = 2.0) -> None:
        self.host = host
        self.port = port
        self.timeout_sec = timeout_sec

    def fetch_eureka_info(self) -> dict[str, Any] | None:
        url = f"http://{self.host}:{self.port}/setup/eureka_info?options=detail"
        try:
            with urllib.request.urlopen(url, timeout=self.timeout_sec) as resp:
                if resp.status != 200:
                    return None
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            return None

    def is_reachable(self) -> bool:
        return self.fetch_eureka_info() is not None
