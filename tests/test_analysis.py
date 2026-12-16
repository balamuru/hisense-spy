"""Tests for FR-04..FR-08: Catalog, delta math, standby leaks, DNS bypass, and privacy audit."""

from __future__ import annotations

from pathlib import Path

from hisense_spy.analysis import (
    DeltaTracker,
    UidCatalog,
    build_privacy_audit,
    classify_endpoint,
    enrich_sockets,
)
from hisense_spy.models import DeviceInfo, NetstatsBucket
from hisense_spy.parsers import (
    parse_activity_services,
    parse_appops_query,
    parse_connectivity,
    parse_jobscheduler,
    parse_packages,
    parse_proc_net,
    parse_settings,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _make_catalog() -> UidCatalog:
    return UidCatalog(parse_packages((FIXTURES / "packages.txt").read_text(encoding="utf-8")))


def test_vendor_category_tagging_hisense_vidaa_mtk_google() -> None:
    cat = _make_catalog()
    assert cat.resolve(10082).category == "hisense_vidaa"
    assert cat.resolve(10109).category == "hisense_vidaa"
    assert cat.resolve(1000).category == "hisense_vidaa"  # shared UID 1000 includes com.vt.*
    assert cat.resolve(10047).category == "mediatek"
    assert "(+1)" in cat.resolve(10047).primary_label
    assert cat.resolve(10056).category == "google_tv"
    assert cat.resolve(10089).category == "streaming_app"
    assert cat.resolve(10065).category == "streaming_app"
    assert cat.resolve(0).category == "kernel_root"


def test_delta_math_normal_growth_and_rollover_and_reset_no_negatives() -> None:
    cat = _make_catalog()
    tracker = DeltaTracker()

    b1 = [
        NetstatsBucket("uid", "wifi", 10082, "fg", "0", 1797372000, 7200, 1000, 10, 500, 5),
        NetstatsBucket("uid", "wifi", 10047, "fg", "0", 1797372000, 7200, 2000, 20, 1000, 10),
    ]
    # Initial tick only seeds baseline (zero deltas)
    assert tracker.compute(b1, timestamp=100.0, wakefulness="Awake", catalog=cat) == []

    # Tick 2: Normal growth while Awake
    b2 = [
        NetstatsBucket("uid", "wifi", 10082, "fg", "0", 1797372000, 7200, 1600, 15, 900, 9),
        NetstatsBucket("uid", "wifi", 10047, "fg", "0", 1797372000, 7200, 2000, 20, 1000, 10),
    ]
    d2 = tracker.compute(b2, timestamp=115.0, wakefulness="Awake", catalog=cat)
    assert len(d2) == 1
    assert d2[0].uid == 10082
    assert d2[0].rx_bytes_delta == 600
    assert d2[0].tx_bytes_delta == 400
    assert d2[0].is_standby_leak is False

    # Tick 3: 2-hour bucket rollover + counter reset on 10047 while Asleep
    b3 = [
        NetstatsBucket("uid", "wifi", 10082, "fg", "0", 1797372000, 7200, 1600, 15, 900, 9),
        NetstatsBucket("uid", "wifi", 10082, "fg", "0", 1797379200, 7200, 250, 3, 1200, 12),
        # Counter drop on old bucket must clamp to 0 (no negative delta!)
        NetstatsBucket("uid", "wifi", 10047, "fg", "0", 1797372000, 7200, 500, 5, 200, 2),
    ]
    d3 = tracker.compute(b3, timestamp=130.0, wakefulness="Asleep", catalog=cat)
    assert len(d3) == 1
    assert d3[0].uid == 10082
    assert d3[0].rx_bytes_delta == 250
    assert d3[0].tx_bytes_delta == 1200
    assert d3[0].is_standby_leak is True


def test_standby_leak_flagged_only_when_asleep_and_tx_gt_zero() -> None:
    cat = _make_catalog()
    tracker = DeltaTracker()
    base = [NetstatsBucket("uid", "wifi", 10056, "fg", "0", 1797372000, 7200, 100, 1, 100, 1)]
    tracker.compute(base, timestamp=1.0, wakefulness="Asleep", catalog=cat)

    # RX-only while Asleep is NOT a TX standby leak
    rx_only = [NetstatsBucket("uid", "wifi", 10056, "fg", "0", 1797372000, 7200, 500, 5, 100, 1)]
    d = tracker.compute(rx_only, timestamp=2.0, wakefulness="Asleep", catalog=cat)
    assert len(d) == 1
    assert d[0].is_standby_leak is False

    # TX while Asleep IS a standby leak
    tx_growth = [NetstatsBucket("uid", "wifi", 10056, "fg", "0", 1797372000, 7200, 500, 5, 350, 4)]
    d2 = tracker.compute(tx_growth, timestamp=3.0, wakefulness="Asleep", catalog=cat)
    assert len(d2) == 1
    assert d2[0].is_standby_leak is True


def test_dns_bypass_detection_8_8_8_8_and_google_v6() -> None:
    assert classify_endpoint("8.8.8.8", 53, "ESTABLISHED") == "dns_bypass"
    assert classify_endpoint("2001:4860:4860::8888", 53, "ESTABLISHED") == "dns_bypass"
    assert classify_endpoint("1.1.1.1", 853, "ESTABLISHED") == "dns_bypass"
    assert classify_endpoint("192.168.1.1", 53, "ESTABLISHED") == "lan"
    assert classify_endpoint("127.0.0.1", 12345, "ESTABLISHED") == "loopback"
    assert classify_endpoint("34.232.84.52", 443, "ESTABLISHED") == "wan_https"
    assert classify_endpoint("0.0.0.0", 0, "LISTEN") == "listen"


def test_privacy_audit_detects_acr_flag_location_mode_dns_bypass_and_vendor_services() -> None:
    cat = _make_catalog()
    raw_socks = parse_proc_net((FIXTURES / "proc_net_udp.txt").read_text(encoding="utf-8"), "udp")
    socks = enrich_sockets(raw_socks, cat, rdns=None)

    report = build_privacy_audit(
        timestamp=1797394505.0,
        tv_host="192.168.1.120",
        device=DeviceInfo(manufacturer="Hisense", model="SmartTV 4K", device="lushan"),
        catalog=cat,
        global_settings=parse_settings((FIXTURES / "settings_global.txt").read_text(encoding="utf-8")),
        secure_settings=parse_settings((FIXTURES / "settings_secure.txt").read_text(encoding="utf-8")),
        system_settings=parse_settings((FIXTURES / "settings_system.txt").read_text(encoding="utf-8")),
        connectivity=parse_connectivity((FIXTURES / "connectivity.txt").read_text(encoding="utf-8")),
        sockets=socks,
        usage_stats_packages=parse_appops_query((FIXTURES / "appops_usage_stats.txt").read_text(encoding="utf-8")),
        services=parse_activity_services((FIXTURES / "activity_services.txt").read_text(encoding="utf-8")),
        jobs=parse_jobscheduler((FIXTURES / "jobscheduler.txt").read_text(encoding="utf-8")),
    )

    flag_map = {f.key: f for f in report.flags}
    assert flag_map["acr_service_enable"].risk == "high"
    assert flag_map["location_mode"].risk == "high"
    assert flag_map["public_dns_resolvers"].risk == "medium"
    assert flag_map["hardcoded_dns_bypass"].risk == "high"
    assert len(report.dns_bypass_sockets) == 1
    assert report.dns_bypass_sockets[0].primary_label == "com.netflix.ninja"
    assert any(p.name == "com.vt.tv.smartsense" for p in report.vendor_packages)
    assert any(s.package == "com.vt.tv.smartsense" for s in report.running_vendor_services)
