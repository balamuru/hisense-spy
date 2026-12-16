"""TelemetrySink protocol and simple CallbackSink helper."""

from __future__ import annotations

from typing import Callable, Protocol

from hisense_spy.models import PrivacyAuditReport, TelemetrySnapshot


class TelemetrySink(Protocol):
    """Consumer interface fed by CollectorEngine."""

    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None: ...

    def on_audit(self, report: PrivacyAuditReport) -> None: ...

    def close(self) -> None: ...


class CallbackSink:
    """Lightweight adapter turning plain Python callables into a TelemetrySink."""

    def __init__(
        self,
        on_snapshot_cb: Callable[[TelemetrySnapshot], None] | None = None,
        on_audit_cb: Callable[[PrivacyAuditReport], None] | None = None,
    ) -> None:
        self._on_snapshot_cb = on_snapshot_cb
        self._on_audit_cb = on_audit_cb

    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        if self._on_snapshot_cb is not None:
            self._on_snapshot_cb(snapshot)

    def on_audit(self, report: PrivacyAuditReport) -> None:
        if self._on_audit_cb is not None:
            self._on_audit_cb(report)

    def close(self) -> None:
        return None
