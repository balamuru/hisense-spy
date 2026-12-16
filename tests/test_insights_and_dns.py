"""Tests for Actionable Insights engine, IP owner classifier, passive DNS logger, and report CLI."""

from __future__ import annotations

import ipaddress
import json
import socket
import struct
import threading
from pathlib import Path

from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from hisense_spy.adapters.prometheus import PrometheusSink
from hisense_spy.adapters.web.app import create_app
from hisense_spy.analysis.endpoints import classify_ip_owner
from hisense_spy.analysis.insights import AlertInsight, evaluate_insights
from hisense_spy.cli import main
from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.dns_proxy import (
    PassiveDnsForwarder,
    classify_domain,
    parse_dns_question,
    parse_dns_response,
)
from hisense_spy.models import DnsEvent, PowerState, TelemetrySnapshot, TrafficDelta
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"


def _encode_dns_name(domain: str) -> bytes:
    parts = [p.encode("ascii") for p in domain.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _build_dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return header + question


def _build_dns_response(query: bytes, ips: list[str], rcode: int = 0) -> bytes:
    txid = struct.unpack("!H", query[:2])[0]
    flags = 0x8180 | (rcode & 0x0F)
    q_section = query[12:]
    answers = bytearray()
    for ip_s in ips:
        addr = ipaddress.ip_address(ip_s)
        rtype = 1 if addr.version == 4 else 28
        rdata = addr.packed
        # Compression pointer to offset 12 (start of question name)
        answers.extend(b"\xc0\x0c")
        answers.extend(struct.pack("!HHIH", rtype, 1, 60, len(rdata)))
        answers.extend(rdata)
    header = struct.pack("!HHHHHH", txid, flags, 1, len(ips), 0, 0)
    return header + q_section + bytes(answers)


def test_dns_wire_parsing_and_domain_classification() -> None:
    q_a = _build_dns_query("metrics.vidaahub.com", qtype=1)
    assert parse_dns_question(q_a) == ("metrics.vidaahub.com", "A")

    r_a = _build_dns_response(q_a, ["34.232.84.52"])
    assert parse_dns_response(r_a) == ("NOERROR", ["34.232.84.52"])

    q_aaaa = _build_dns_query("acr.samba.tv", qtype=28)
    assert parse_dns_question(q_aaaa) == ("acr.samba.tv", "AAAA")
    r_aaaa = _build_dns_response(q_aaaa, ["2600:1f18:631e:2f85::1"])
    assert parse_dns_response(r_aaaa) == ("NOERROR", ["2600:1f18:631e:2f85::1"])

    assert classify_domain("metrics.vidaahub.com") == "hisense_vidaa"
    assert classify_domain("acr.samba.tv") == "acr_tracker"
    assert classify_domain("doubleclick.net") == "acr_tracker"
    assert classify_domain("ichnaea.netflix.com") == "streaming"
    assert classify_domain("android.clients.google.com") == "google"
    assert classify_domain("d123.cloudfront.net") == "cdn_cloud"
    assert classify_domain("example.org") == "other"


def test_ip_owner_classifier() -> None:
    assert classify_ip_owner("8.8.8.8") == "Google Public DNS"
    assert classify_ip_owner("2600:1f18:631e:2f84::1cdd:1099") == "AWS (us-east)"
    assert classify_ip_owner("2600:9000:26ca:5c00::1") == "AWS CloudFront"
    assert classify_ip_owner("2001:4860:4841:400::") == "Google"
    assert classify_ip_owner("192.168.1.1") == "Local LAN"
    assert classify_ip_owner("127.0.0.1") == "TV Internal"
    assert classify_ip_owner("34.232.84.52", matched_domain="metrics.vidaahub.com") == "Hisense / VIDAA"


def test_passive_dns_forwarder_end_to_end_udp() -> None:
    # Start a local mock upstream DNS responder on an ephemeral UDP port
    up_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up_sock.bind(("127.0.0.1", 0))
    up_port = up_sock.getsockname()[1]
    up_sock.settimeout(2.0)

    def _serve_upstream() -> None:
        try:
            data, addr = up_sock.recvfrom(4096)
            resp = _build_dns_response(data, ["34.232.84.52"])
            up_sock.sendto(resp, addr)
        except OSError:
            pass
        finally:
            up_sock.close()

    up_thread = threading.Thread(target=_serve_upstream, daemon=True)
    up_thread.start()

    captured: list[DnsEvent] = []
    proxy = PassiveDnsForwarder(
        host="127.0.0.1",
        port=0,
        upstream=f"127.0.0.1:{up_port}",
        on_events=captured.extend,
    )
    listen_port = proxy.start()
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2.0)
        q = _build_dns_query("telemetry.vidaahub.com", qtype=1)
        client.sendto(q, ("127.0.0.1", listen_port))
        resp, _ = client.recvfrom(4096)
        client.close()
        rcode, ips = parse_dns_response(resp)
        assert rcode == "NOERROR"
        assert ips == ["34.232.84.52"]
    finally:
        proxy.stop()
        up_thread.join(timeout=2.0)

    assert len(captured) == 1
    assert captured[0].domain == "telemetry.vidaahub.com"
    assert captured[0].resolved_ip == "34.232.84.52"
    assert captured[0].domain_category == "hisense_vidaa"


def test_dns_correlation_insights_web_api_prometheus_and_report_cli(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "corr.db"
    sink = SqliteSink(db_path)
    reg = CollectorRegistry()
    prom = PrometheusSink(registry=reg, start_server=False)
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink, prom])
    now = 1_800_000_000.0
    try:
        engine.collect_once(include_slow=True, now=now)
        # Record a standby leak + passive DNS event matching fixture WAN IP 34.232.84.52 (uid 10082 = com.vt.tv.aiot)
        dns_evts = [
            DnsEvent(
                timestamp=now - 5.0,
                client_ip="192.168.1.120",
                domain="metrics.vidaahub.com",
                qtype="A",
                resolved_ip="34.232.84.52",
                status="NOERROR",
                domain_category="hisense_vidaa",
            ),
            DnsEvent(
                timestamp=now - 3.0,
                client_ip="192.168.1.120",
                domain="acr.samba.tv",
                qtype="A",
                resolved_ip="52.1.2.3",
                status="NOERROR",
                domain_category="acr_tracker",
            ),
        ]
        sink.record_dns_events(dns_evts)
        prom.record_dns_events(dns_evts)

        sink.on_snapshot(
            TelemetrySnapshot(
                timestamp=now + 15.0,
                tv_host="192.168.1.120",
                adb_connected=True,
                power=PowerState("Asleep"),
                traffic_deltas=(
                    TrafficDelta(
                        timestamp=now + 15.0,
                        uid=10047,
                        primary_label="com.mediatek.AirplayAPK (+1)",
                        category="mediatek",
                        set_type="fg",
                        wakefulness="Asleep",
                        rx_bytes_delta=1000,
                        tx_bytes_delta=400_000,
                        is_standby_leak=True,
                    ),
                ),
            )
        )
    finally:
        engine.close()

    repo = TelemetryRepository(db_path)

    # 1. SQLite socket IP-to-domain join & wan_only filtering
    wan_socks = repo.get_active_sockets(wan_only=True)
    assert all(s["scope"] in ("wan_https", "wan_other", "dns_bypass") for s in wan_socks)
    aiot_sock = [s for s in wan_socks if s["remote_ip"] == "34.232.84.52"][0]
    assert aiot_sock["matched_domain"] == "metrics.vidaahub.com"
    assert aiot_sock["domain_category"] == "hisense_vidaa"
    assert aiot_sock["ip_owner"] == "Hisense / VIDAA"

    # 2. Insights engine produces clear actionable alerts
    insights = repo.get_insights(hours=24, now=now + 30.0)
    ids = {i["id"] for i in insights}
    assert "vendor_wan_socket" in ids
    assert "standby_leak_10047" in ids
    assert "dns_vendor_or_acr_queries" in ids
    assert "privacy_acr_enabled" in ids
    assert "privacy_location_enabled" in ids
    assert "dns_bypass_active" in ids

    # 3. Prometheus exports bounded DNS + active_alerts metrics (zero raw domain labels!)
    prom.update_insights([AlertInsight(**i) for i in insights])
    prom_text = prom.render_metrics()
    assert "hisense_tv_dns_queries_total" in prom_text
    assert "hisense_tv_active_alerts" in prom_text
    assert "metrics.vidaahub.com" not in prom_text
    assert "acr.samba.tv" not in prom_text

    # 4. Web API serves /api/insights, /api/dns, /api/sockets?wan_only=true, /api/devices, /api/report
    client = TestClient(create_app(sqlite_path=db_path))
    assert client.get("/api/insights").status_code == 200
    assert client.get("/api/dns").status_code == 200
    assert client.get("/api/devices").status_code == 200
    r_rep_json = client.get("/api/report?hours=24&format=json")
    assert r_rep_json.status_code == 200
    assert len(r_rep_json.json()["insights"]) >= 5
    r_rep_md = client.get("/api/report?hours=24&format=markdown")
    assert r_rep_md.status_code == 200
    assert "# hisense-spy Privacy & Standby Digest" in r_rep_md.text
    r_wan = client.get("/api/sockets?wan_only=true").json()
    assert r_wan["wan_only"] is True
    assert all(s["scope"] != "loopback" for s in r_wan["items"])

    # 5. CLI `hisense-spy status --sqlite ... --json`
    rc = main(["status", "--sqlite", str(db_path), "--hours", "24", "--json"])
    assert rc == 0
    rep = json.loads(capsys.readouterr().out)
    assert len(rep["insights"]) >= 5
    assert any(s["matched_domain"] == "metrics.vidaahub.com" for s in rep["wan_sockets"])
