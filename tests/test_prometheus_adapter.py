"""Tests for FR-13: Prometheus exporter metrics, bounded cardinality, and Grafana dashboard."""

from __future__ import annotations

import json
import re
from pathlib import Path

from prometheus_client import CollectorRegistry

from hisense_spy.adapters.prometheus import PrometheusSink
from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.models import PowerState, TelemetrySnapshot, TrafficDelta
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"
GRAFANA_DASHBOARD = (
    Path(__file__).resolve().parents[1]
    / "deploy"
    / "grafana"
    / "provisioning"
    / "dashboards"
    / "hisense-tv-overview.json"
)


def test_metrics_exposition_contains_all_required_series() -> None:
    reg = CollectorRegistry()
    sink = PrometheusSink(registry=reg, start_server=False)
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink])
    try:
        engine.collect_once(include_slow=True, now=1000.0)
        # Emit a standby leak delta to exercise counter series
        sink.on_snapshot(
            TelemetrySnapshot(
                timestamp=1015.0,
                tv_host="192.168.1.120",
                adb_connected=True,
                power=PowerState("Asleep"),
                traffic_deltas=(
                    TrafficDelta(
                        timestamp=1015.0,
                        uid=10047,
                        primary_label="com.mediatek.AirplayAPK (+1)",
                        category="mediatek",
                        set_type="fg",
                        wakefulness="Asleep",
                        rx_bytes_delta=100,
                        tx_bytes_delta=2048,
                        is_standby_leak=True,
                    ),
                ),
            )
        )
        text = sink.render_metrics()
    finally:
        engine.close()

    required_metrics = [
        "hisense_tv_up",
        "hisense_tv_wakefulness",
        "hisense_tv_uid_rx_bytes_total",
        "hisense_tv_uid_tx_bytes_total",
        "hisense_tv_standby_tx_bytes_total",
        "hisense_tv_uid_window_tx_bytes",
        "hisense_tv_active_sockets",
        "hisense_tv_dns_bypass_sockets",
        "hisense_tv_privacy_flag",
        "hisense_tv_vendor_packages_total",
    ]
    for metric in required_metrics:
        assert metric in text, f"Missing expected Prometheus metric: {metric}"


def test_no_high_cardinality_ip_labels_in_metrics() -> None:
    reg = CollectorRegistry()
    sink = PrometheusSink(registry=reg, start_server=False)
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink])
    try:
        engine.collect_once(include_slow=True, now=1000.0)
        text = sink.render_metrics()
    finally:
        engine.close()

    # Neither remote IP addresses nor raw IPv4/IPv6 strings should appear inside metric labels
    assert "remote_ip=" not in text
    assert "8.8.8.8" not in text
    assert "34.232.84.52" not in text
    assert "2607:f8b0" not in text


def test_grafana_dashboard_json_valid_and_references_real_metrics() -> None:
    dashboard = json.loads(GRAFANA_DASHBOARD.read_text(encoding="utf-8"))
    assert dashboard["uid"] == "hisense-tv-privacy"
    assert len(dashboard["panels"]) >= 6

    reg = CollectorRegistry()
    sink = PrometheusSink(registry=reg, start_server=False)
    metric_names = set(re.findall(r"^# TYPE (\S+) ", sink.render_metrics(), flags=re.MULTILINE))
    # Counters export `_total` suffix in PromQL queries
    valid_promql_names = set(metric_names) | {f"{m}_total" for m in metric_names}

    for panel in dashboard["panels"]:
        assert panel["datasource"]["uid"] == "prometheus"
        for target in panel.get("targets", []):
            expr = target["expr"]
            refs = re.findall(r"hisense_tv_[a-z0-9_]+", expr)
            assert refs, f"Panel {panel['title']} has no hisense_tv_* metric reference"
            for ref in refs:
                assert ref in valid_promql_names, (
                    f"Dashboard references unknown metric {ref!r}; known: {sorted(valid_promql_names)}"
                )
