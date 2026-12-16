"""Tests for zero-dependency Unicode Braille plotting, sparklines, and packet timeseries."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from hisense_spy.adapters.web.app import create_app
from hisense_spy.analysis.plots import braille_plot, braille_sparkline
from hisense_spy.analysis.report import build_digest, fmt_bytes, format_digest_text
from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"


def test_braille_plot_and_sparkline_output_valid_unicode_braille() -> None:
    spark = braille_sparkline([10, 50, 200, 400, 100, 20], width=8)
    assert len(spark) == 8
    assert all(0x2800 <= ord(ch) <= 0x28FF for ch in spark)

    plot = braille_plot(
        [1_000_000, 3_500_000, 2_000_000, 8_000_000, 1_500_000],
        width=20,
        height=4,
        title="TX Trend",
        fmt_value=fmt_bytes,
        x_start_label="00:00",
        x_end_label="04:00",
    )
    assert "TX Trend" in plot
    assert "00:00" in plot and "04:00" in plot
    assert any(0x2800 <= ord(ch) <= 0x28FF for ch in plot)
    assert braille_plot([], title="Empty").endswith("(no timeseries samples yet)")


def test_digest_and_web_api_include_packet_timeseries_and_braille_plot(tmp_path: Path) -> None:
    db_path = tmp_path / "plot_test.db"
    sink = SqliteSink(db_path)
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink])
    try:
        engine.collect_once(include_slow=True, now=1_800_000_000.0)
    finally:
        engine.close()

    repo = TelemetryRepository(db_path)
    digest = build_digest(repo, hours=24, now=1_800_000_060.0)
    assert len(digest["timeseries"]) == 2
    assert digest["timeseries"][0]["tx_packets"] == 258049
    assert digest["summary"]["total_tx_packets"] > 0

    rendered = format_digest_text(digest)
    assert "Hourly TX Volume Trend" in rendered
    assert any(0x2800 <= ord(ch) <= 0x28FF for ch in rendered)

    client = TestClient(create_app(sqlite_path=db_path))
    ov = client.get("/api/overview?hours=24").json()
    assert len(ov["timeseries"]) == 2
    assert "rx_packets" in ov["timeseries"][0]
    assert "standby_intervals" in ov
    assert "power_history" not in ov
    assert "insights" in ov
    assert isinstance(ov["insights"], list)

    talkers = client.get("/api/talkers?hours=24").json()
    assert all("tx_series" in item for item in talkers["items"])
