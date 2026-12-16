"""Tests for FR-04, FR-05, FR-06, FR-07: Pure telemetry parsers."""

from __future__ import annotations

from pathlib import Path

from hisense_spy.parsers import (
    parse_activity_services,
    parse_activity_top,
    parse_appops_query,
    parse_connectivity,
    parse_media_sessions,
    parse_netstats_checkin,
    parse_packages,
    parse_power,
    parse_proc_net,
    parse_settings,
)
from hisense_spy.parsers.proc_net import decode_hex_ip

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_packages_shared_uids_1000_and_10047() -> None:
    pkgs = parse_packages((FIXTURES / "packages.txt").read_text(encoding="utf-8"))
    assert len(pkgs) == 22
    uid1000 = [p.name for p in pkgs if p.uid == 1000]
    assert "com.vt.tv.smartsense" in uid1000
    assert "android" in uid1000
    uid10047 = [p.name for p in pkgs if p.uid == 10047]
    assert set(uid10047) == {"com.mediatek.AirplayAPK", "com.mediatek.airplaydaemon"}


def test_parse_netstats_detail_checkin_xt_uid_tag() -> None:
    buckets = parse_netstats_checkin(
        (FIXTURES / "netstats_detail_checkin.txt").read_text(encoding="utf-8")
    )
    sections = {b.section for b in buckets}
    assert sections == {"xt", "uid", "tag"}

    uid_10056 = [b for b in buckets if b.section == "uid" and b.uid == 10056]
    assert len(uid_10056) == 1
    assert uid_10056[0].rx_bytes == 61610000
    assert uid_10056[0].tx_bytes == 27430000
    assert uid_10056[0].bucket_duration_s == 7200


def test_proc_net_ipv4_little_endian() -> None:
    assert decode_hex_ip("7801A8C0") == "192.168.1.120"
    assert decode_hex_ip("08080808") == "8.8.8.8"
    assert decode_hex_ip("0100007F") == "127.0.0.1"

    tcp_flows = parse_proc_net((FIXTURES / "proc_net_tcp.txt").read_text(encoding="utf-8"), "tcp")
    assert len(tcp_flows) == 3
    assert tcp_flows[0].state == "LISTEN"
    assert tcp_flows[0].local_ip == "192.168.1.120"
    assert tcp_flows[0].local_port == 38400
    assert tcp_flows[0].uid == 10087
    assert tcp_flows[2].remote_ip == "34.232.84.52"
    assert tcp_flows[2].remote_port == 443
    assert tcp_flows[2].uid == 10082

    udp_flows = parse_proc_net((FIXTURES / "proc_net_udp.txt").read_text(encoding="utf-8"), "udp")
    dns_flow = [f for f in udp_flows if f.remote_ip == "8.8.8.8"]
    assert len(dns_flow) == 1
    assert dns_flow[0].remote_port == 53
    assert dns_flow[0].uid == 10089


def test_proc_net_ipv6_word_endian_and_v4_mapped() -> None:
    # IPv4-mapped 192.168.1.120
    assert decode_hex_ip("0000000000000000FFFF00007801A8C0") == "192.168.1.120"
    # Public Google IPv6: 2607:f8b0:4023:1015::bc
    assert decode_hex_ip("B0F807261510234000000000BC000000") == "2607:f8b0:4023:1015::bc"

    tcp6 = parse_proc_net((FIXTURES / "proc_net_tcp6.txt").read_text(encoding="utf-8"), "tcp6")
    assert len(tcp6) == 3
    adb_flow = [f for f in tcp6 if f.uid == 2000][0]
    assert adb_flow.local_ip == "192.168.1.120"
    assert adb_flow.local_port == 5555
    assert adb_flow.remote_ip == "192.168.1.147"

    gms_flow = [f for f in tcp6 if f.uid == 10058][0]
    assert gms_flow.remote_ip == "2607:f8b0:4023:1015::bc"
    assert gms_flow.remote_port == 5228


def test_parse_power_awake_asleep_dozing() -> None:
    p_awake = parse_power((FIXTURES / "power.txt").read_text(encoding="utf-8"))
    assert p_awake.wakefulness == "Awake"
    assert p_awake.numeric_value == 1.0
    assert p_awake.last_wake_ms == 3041254081

    p_asleep = parse_power("  mWakefulness=Asleep\n  mLastSleepTime=999\n")
    assert p_asleep.wakefulness == "Asleep"
    assert p_asleep.numeric_value == 0.0

    p_dozing = parse_power("  mWakefulness=Dozing\n")
    assert p_dozing.wakefulness == "Dozing"
    assert p_dozing.numeric_value == 0.5


def test_parse_activity_media_connectivity_settings_appops() -> None:
    fg = parse_activity_top((FIXTURES / "activity_top.txt").read_text(encoding="utf-8"))
    assert fg.active_package == "com.google.android.apps.tv.launcherx"
    assert fg.active_pid == 16092

    svcs = parse_activity_services((FIXTURES / "activity_services.txt").read_text(encoding="utf-8"))
    assert len(svcs) == 4
    assert any(s.package == "com.vt.tv.smartsense" for s in svcs)

    media = parse_media_sessions((FIXTURES / "media_session.txt").read_text(encoding="utf-8"))
    assert media[0].package == "com.netflix.ninja"
    assert media[0].state_label == "playing"

    conn = parse_connectivity((FIXTURES / "connectivity.txt").read_text(encoding="utf-8"))
    assert conn.interface == "wlan0"
    assert conn.rssi == -35
    assert "2001:4860:4860::8888" in conn.dns_addresses

    settings = parse_settings((FIXTURES / "settings_global.txt").read_text(encoding="utf-8"))
    assert settings["acr_service_enable"] == "1"

    usage_pkgs = parse_appops_query((FIXTURES / "appops_usage_stats.txt").read_text(encoding="utf-8"))
    assert usage_pkgs == ["com.google.android.gms"]
