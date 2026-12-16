"""Tests for Hisense TV hardware vitals (/proc + df), downsampling, Prometheus, and /api/vitals."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from hisense_spy.adapters.prometheus import PrometheusSink
from hisense_spy.adapters.web.app import create_app
from hisense_spy.models import PowerState, SystemVitals, TelemetrySnapshot
from hisense_spy.parsers.vitals import (
    VitalsTracker,
    parse_df_kb,
    parse_proc_loadavg,
    parse_proc_meminfo,
    parse_proc_net_dev,
    parse_proc_stat,
)
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository

_STAT_1 = """\
cpu  1000 100 500 8000 200 100 100 0 0 0
cpu0 250 25 125 2000 50 25 25 0 0 0
cpu1 250 25 125 2000 50 25 25 0 0 0
cpu2 250 25 125 2000 50 25 25 0 0 0
cpu3 250 25 125 2000 50 25 25 0 0 0
"""

_STAT_2 = """\
cpu  1200 100 600 8600 300 100 100 0 0 0
cpu0 300 25 150 2150 75 25 25 0 0 0
cpu1 300 25 150 2150 75 25 25 0 0 0
cpu2 300 25 150 2150 75 25 25 0 0 0
cpu3 300 25 150 2150 75 25 25 0 0 0
"""

_MEMINFO = """\
MemTotal:        1833488 kB
MemFree:           63368 kB
MemAvailable:     487068 kB
Buffers:            8272 kB
Cached:           630176 kB
SwapTotal:        524288 kB
SwapFree:         400000 kB
"""

_LOADAVG = "16.09 16.15 16.27 1/2385 10332\n"

_DF = """\
Filesystem       1K-blocks    Used Available Use% Mounted on
/dev/block/dm-24   5749020 3953128   1659456  71% /storage/emulated/0/Android/obb
"""

_NET_DEV_1 = """\
Inter-|   Receive | Transmit
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
 wlan0: 4294960000 1000 0 0 0 0 0 0 500000 500 0 0 0 0 0 0
"""

# Simulates 32-bit unsigned rollover on wlan0 RX (+17,296 bytes across 2^32 boundary)
_NET_DEV_2 = """\
Inter-|   Receive | Transmit
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
 wlan0: 10000 1010 0 0 0 0 0 0 560000 520 0 0 0 0 0 0
"""


def test_vitals_parsers_and_32bit_counter_rollover() -> None:
    stat = parse_proc_stat(_STAT_1)
    assert stat is not None
    assert stat[3] == 4
    assert parse_proc_loadavg(_LOADAVG) == (16.09, 16.15, 16.27)
    assert parse_proc_meminfo(_MEMINFO) == (1833488, 487068, 524288, 124288)
    assert parse_df_kb(_DF) == (5749020, 3953128, 1659456, 68.8)
    net = parse_proc_net_dev(_NET_DEV_1)
    assert net["wlan0"] == (4294960000, 500000)

    tracker = VitalsTracker()
    v1 = tracker.compute(
        timestamp=1000.0,
        stat_raw=_STAT_1,
        meminfo_raw=_MEMINFO,
        loadavg_raw=_LOADAVG,
        df_raw=_DF,
        net_dev_raw=_NET_DEV_1,
    )
    assert v1 is not None
    assert v1.cpu_percent is None  # First sample establishes baseline
    assert v1.cpu_cores == 4
    assert v1.mem_used_percent == 73.4
    assert v1.disk_used_percent == 68.8

    v2 = tracker.compute(
        timestamp=1060.0,
        stat_raw=_STAT_2,
        meminfo_raw=_MEMINFO,
        loadavg_raw=_LOADAVG,
        df_raw=_DF,
        net_dev_raw=_NET_DEV_2,
    )
    assert v2 is not None
    # Delta total = 1000, delta idle+iowait = 700 -> busy = 300 -> 30.0% CPU, 10.0% iowait
    assert v2.cpu_percent == 30.0
    assert v2.iowait_percent == 10.0
    # 32-bit wrap: (2^32 - 4294960000) + 10000 = 17296 bytes / 60s = 288.3 B/s
    assert 280.0 <= v2.net_rx_bps <= 295.0
    assert v2.net_tx_bps == 1000.0  # 60000 / 60s


def test_vitals_sqlite_downsampling_prometheus_and_web_api(tmp_path: Path) -> None:
    db_path = tmp_path / "vitals_test.db"
    sink = SqliteSink(db_path, retention_days=30)
    prom = PrometheusSink(start_server=False)
    base_ts = 1_800_000_000.0
    try:
        # Insert 250 samples to test server-side downsampling to max_points=50
        for i in range(250):
            snap = TelemetrySnapshot(
                timestamp=base_ts + i * 60.0,
                tv_host="192.168.1.120",
                adb_connected=True,
                power=PowerState("Awake" if i % 10 != 0 else "Asleep"),
                vitals=SystemVitals(
                    cpu_percent=20.0 + (i % 30),
                    iowait_percent=2.0,
                    cpu_cores=4,
                    load_1m=1.5,
                    load_5m=1.4,
                    load_15m=1.3,
                    mem_total_kb=1833488,
                    mem_available_kb=500000,
                    mem_used_kb=1333488,
                    mem_used_percent=72.7,
                    swap_total_kb=524288,
                    swap_used_kb=100000,
                    disk_total_kb=5749020,
                    disk_used_kb=3953128,
                    disk_avail_kb=1659456,
                    disk_used_percent=68.8,
                    net_iface="wlan0",
                    net_rx_bps=12500.0,
                    net_tx_bps=2400.0,
                ),
            )
            sink.on_snapshot(snap)
            if i == 249:
                prom.on_snapshot(snap)
    finally:
        sink.close()

    repo = TelemetryRepository(db_path)
    hist = repo.get_vitals_history(hours=24, max_points=50, now=base_ts + 250 * 60.0)
    assert hist["raw_count"] == 250
    assert len(hist["series"]) == 50
    assert hist["latest"]["mem_used_percent"] == 72.7

    metrics_text = prom.render_metrics()
    assert "hisense_tv_cpu_percent" in metrics_text
    assert "hisense_tv_memory_used_percent 72.7" in metrics_text
    assert "hisense_tv_disk_used_percent 68.8" in metrics_text
    assert "hisense_tv_net_rx_bytes_per_sec 12500.0" in metrics_text

    client = TestClient(create_app(sqlite_path=db_path))
    resp = client.get("/api/vitals?hours=24")
    assert resp.status_code == 200
    body = resp.json()
    assert body["latest"]["cpu_cores"] == 4
    assert len(body["series"]) <= 180
    assert "standby_intervals" in body
