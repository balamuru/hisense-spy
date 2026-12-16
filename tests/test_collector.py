"""Tests for FR-03 (disconnect/backoff/recovery) and FR-10 (sink fan-out & isolation)."""

from __future__ import annotations

from pathlib import Path

from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.models import PrivacyAuditReport, TelemetrySnapshot
from hisense_spy.sinks.base import CallbackSink
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"


class _BrokenSink:
    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        raise RuntimeError("simulated sink failure")

    def on_audit(self, report: PrivacyAuditReport) -> None:
        raise RuntimeError("simulated audit sink failure")

    def close(self) -> None:
        return None


def test_fanout_delivers_to_all_sinks_and_isolates_failing_sink() -> None:
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    settings = Settings(enable_rdns=False)
    received_snaps: list[TelemetrySnapshot] = []
    received_audits: list[PrivacyAuditReport] = []

    good_sink_1 = CallbackSink(received_snaps.append, received_audits.append)
    good_sink_2 = CallbackSink(received_snaps.append, received_audits.append)

    engine = CollectorEngine(
        transport,
        settings,
        sinks=[good_sink_1, _BrokenSink(), good_sink_2],
    )
    try:
        snap = engine.collect_once(include_slow=True, now=1000.0)
        assert snap.adb_connected is True
        assert len(received_snaps) == 2
        assert len(received_audits) == 2
    finally:
        engine.close()


def test_adb_disconnect_triggers_backoff_and_recovers_without_crash() -> None:
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    settings = Settings(
        enable_rdns=False,
        reconnect_backoff_min_sec=5.0,
        reconnect_backoff_max_sec=20.0,
    )
    seen: list[TelemetrySnapshot] = []
    engine = CollectorEngine(transport, settings, sinks=[CallbackSink(seen.append)])
    try:
        # 1. Healthy initial poll
        s1 = engine.collect_once(include_slow=False, now=100.0)
        assert s1.adb_connected is True

        # 2. Simulate TV disconnect
        transport.set_connected(False)
        s2 = engine.collect_once(include_slow=False, now=115.0)
        assert s2.adb_connected is False
        assert s2.error

        # 3. Poll during backoff window stays down without crashing
        s3 = engine.collect_once(include_slow=False, now=117.0)
        assert s3.adb_connected is False
        assert "backoff" in s3.error.lower()

        # 4. TV comes back after backoff window
        transport.set_connected(True)
        s4 = engine.collect_once(include_slow=False, now=150.0)
        assert s4.adb_connected is True
        assert len(seen) == 4
    finally:
        engine.close()


def test_adaptive_standby_poll_interval() -> None:
    from hisense_spy.models import PowerState

    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    settings = Settings(poll_fast_sec=60.0, poll_standby_sec=180.0, enable_rdns=False)
    engine = CollectorEngine(transport, settings)
    try:
        awake_snap = TelemetrySnapshot(
            timestamp=1.0, tv_host="192.168.1.100", adb_connected=True, power=PowerState("Awake")
        )
        asleep_snap = TelemetrySnapshot(
            timestamp=2.0, tv_host="192.168.1.100", adb_connected=True, power=PowerState("Asleep")
        )
        assert engine.next_poll_interval(awake_snap) == 60.0
        assert engine.next_poll_interval(asleep_snap) == 180.0
    finally:
        engine.close()


def test_run_forever_recovers_from_unexpected_exception() -> None:
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    settings = Settings(poll_fast_sec=0.01, poll_standby_sec=0.01, enable_rdns=False)
    seen: list[TelemetrySnapshot] = []
    engine = CollectorEngine(transport, settings, sinks=[CallbackSink(on_snapshot_cb=seen.append)])

    original_collect = engine.collect_once
    calls = {"n": 0}

    def flaky_collect():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated parser crash")
        return original_collect(include_slow=False, now=200.0)

    engine.collect_once = flaky_collect  # type: ignore[method-assign]
    try:
        engine.run_forever(max_ticks=2)
        assert len(seen) == 2
        assert seen[0].adb_connected is False
        assert "RuntimeError" in seen[0].error
        assert seen[1].adb_connected is True
        assert engine.last_tick_monotonic is not None
    finally:
        engine.close()
