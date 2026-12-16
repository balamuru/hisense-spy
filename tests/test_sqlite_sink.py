"""Tests for FR-11: SQLite WAL persistence, idempotent upserts, repository queries, retention."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.models import (
    DeviceInfo,
    NetstatsBucket,
    PowerState,
    PrivacyAuditReport,
    TelemetrySnapshot,
    TrafficDelta,
)
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository, collapse_standby_intervals
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"


def test_wal_mode_enabled_and_netstats_bucket_upsert_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "telemetry.db"
    sink = SqliteSink(db_path, retention_days=30)
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink])
    try:
        engine.collect_once(include_slow=True, now=1_800_000_000.0)
        engine.collect_once(include_slow=False, now=1_800_000_015.0)
    finally:
        engine.close()

    conn = sqlite3.connect(str(db_path))
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

        # Same buckets collected twice must be upserted, not duplicated
        uid_bucket_count = conn.execute(
            "SELECT COUNT(*) FROM netstats_buckets WHERE section = 'uid'"
        ).fetchone()[0]
        assert uid_bucket_count == 6

        # Phase 5 dns_events hook table exists
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "dns_events" in tables
    finally:
        conn.close()


def test_repository_queries_top_talkers_standby_leaks_and_retention(tmp_path: Path) -> None:
    db_path = tmp_path / "telemetry.db"
    sink = SqliteSink(db_path, retention_days=7)
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink])
    try:
        # Initial snapshot populates netstats buckets, sockets, and audit
        now = 1_800_000_000.0
        engine.collect_once(include_slow=True, now=now)

        # Inject an old snapshot (15 days ago) + a fresh standby leak snapshot
        old_snap = TelemetrySnapshot(
            timestamp=now - (15 * 86400),
            tv_host="192.168.1.120",
            adb_connected=True,
            power=PowerState("Asleep"),
            traffic_deltas=(
                TrafficDelta(
                    timestamp=now - (15 * 86400),
                    uid=10082,
                    primary_label="com.vt.tv.aiot",
                    category="hisense_vidaa",
                    set_type="fg",
                    wakefulness="Asleep",
                    rx_bytes_delta=100,
                    tx_bytes_delta=999,
                    is_standby_leak=True,
                ),
            ),
        )
        fresh_leak = TelemetrySnapshot(
            timestamp=now + 30.0,
            tv_host="192.168.1.120",
            adb_connected=True,
            power=PowerState("Asleep"),
            traffic_deltas=(
                TrafficDelta(
                    timestamp=now + 30.0,
                    uid=10047,
                    primary_label="com.mediatek.AirplayAPK (+1)",
                    category="mediatek",
                    set_type="fg",
                    wakefulness="Asleep",
                    rx_bytes_delta=500,
                    tx_bytes_delta=4096,
                    is_standby_leak=True,
                ),
            ),
        )
        sink.on_snapshot(old_snap)
        sink.on_snapshot(fresh_leak)

        deleted = sink.prune_old_data(now=now + 60.0, retention_days=7)
        assert deleted["traffic_deltas"] == 1
        assert deleted["power_samples"] == 1
    finally:
        engine.close()

    repo = TelemetryRepository(db_path)
    status = repo.get_latest_status()
    assert status is not None
    assert status["wakefulness"] == "Asleep"

    leaks = repo.get_standby_leaks(hours=24, now=now + 60.0)
    assert len(leaks) == 1
    assert leaks[0]["uid"] == 10047
    assert leaks[0]["standby_tx_bytes"] == 4096

    talkers = repo.get_top_talkers(hours=24, source="buckets", now=now + 60.0)
    assert talkers[0]["uid"] == 10089

    sockets = repo.get_active_sockets()
    assert any(s["scope"] == "dns_bypass" for s in sockets)

    audit = repo.get_latest_audit()
    assert audit is not None
    assert audit["tv_host"] == "192.168.1.120"

    devices = repo.get_devices()
    assert len(devices) == 1
    assert devices[0]["manufacturer"] == "Hisense"


def test_rollup_retention_prunes_old_buckets_and_preserves_latest_audit(tmp_path: Path) -> None:
    db_path = tmp_path / "rollup_retention.db"
    sink = SqliteSink(db_path, retention_days=30, rollup_retention_days=90)
    now = 1_800_000_000.0
    try:
        old_bucket = NetstatsBucket(
            section="xt",
            iface="wifi",
            uid=-1,
            set_type="all",
            tag="0",
            bucket_start_epoch=int(now - 120 * 86400),
            bucket_duration_s=3600,
            rx_bytes=1000,
            rx_packets=10,
            tx_bytes=500,
            tx_packets=5,
            ops=0,
        )
        recent_bucket = NetstatsBucket(
            section="xt",
            iface="wifi",
            uid=-1,
            set_type="all",
            tag="0",
            bucket_start_epoch=int(now - 10 * 86400),
            bucket_duration_s=3600,
            rx_bytes=2000,
            rx_packets=20,
            tx_bytes=800,
            tx_packets=8,
            ops=0,
        )
        # Record snapshot 60 days before `now` so auto-prune doesn't yet expire the 120d-old bucket
        sink.on_snapshot(
            TelemetrySnapshot(
                timestamp=now - 60 * 86400,
                tv_host="192.168.1.120",
                adb_connected=True,
                power=PowerState("Awake"),
                netstats_buckets=(old_bucket, recent_bucket),
            )
        )
        # Insert two old audits (150d ago and 120d ago) — pruning must keep the single latest audit
        for age_days in (150, 120):
            sink.on_audit(
                PrivacyAuditReport(
                    timestamp=now - age_days * 86400,
                    tv_host="192.168.1.120",
                    device=DeviceInfo(manufacturer="Hisense", model="TV", device="lushan"),
                )
            )
        deleted = sink.prune_old_data(now=now, retention_days=30, rollup_retention_days=90)
        assert deleted["netstats_buckets"] == 1
        assert deleted["privacy_audits"] == 1
    finally:
        sink.close()

    repo = TelemetryRepository(db_path)
    ts_rows = repo.get_traffic_timeseries(hours=720)
    assert len(ts_rows) == 1
    assert ts_rows[0]["bucket_start_epoch"] == int(now - 10 * 86400)
    latest_audit = repo.get_latest_audit()
    assert latest_audit is not None
    assert latest_audit["timestamp"] == now - 120 * 86400


def test_collapse_standby_intervals() -> None:
    samples = [
        {"ts": 100.0, "wakefulness": "Awake"},
        {"ts": 160.0, "wakefulness": "Asleep"},
        {"ts": 340.0, "wakefulness": "Asleep"},
        {"ts": 520.0, "wakefulness": "Awake"},
        {"ts": 580.0, "wakefulness": "Dozing"},
        {"ts": 760.0, "wakefulness": "Asleep"},
    ]
    assert collapse_standby_intervals(samples) == [[160.0, 520.0], [580.0, 760.0]]
    assert collapse_standby_intervals([]) == []
