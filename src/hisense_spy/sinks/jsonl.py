"""Newline-delimited JSON sink for streaming snapshots to files or pipelines."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from hisense_spy.models import PrivacyAuditReport, TelemetrySnapshot


class JsonlSink:
    """Appends structured JSON lines for each telemetry snapshot and audit."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _write_record(self, record: dict) -> None:
        line = json.dumps(record, separators=(",", ":"), sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        self._write_record({"event_type": "snapshot", "data": snapshot.to_dict()})

    def on_audit(self, report: PrivacyAuditReport) -> None:
        self._write_record({"event_type": "audit", "data": report.to_dict()})

    def close(self) -> None:
        return None
