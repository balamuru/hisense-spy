"""Tests for zero-dependency SSDP/Cast discovery, state persistence, and self-healing DHCP IP changes."""

from __future__ import annotations

from pathlib import Path

import pytest

from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.discovery import (
    DeviceStateStore,
    DiscoveredTv,
    DiscoveryError,
    parse_device_desc_xml,
    parse_ssdp_locations,
    resolve_tv_host,
    select_tv,
)
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_ssdp_and_device_desc_xml() -> None:
    packets = [
        (
            "192.168.1.120",
            "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.120:8008/ssdp/device-desc.xml\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n",
        ),
        (
            "192.168.1.1",
            "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49153/IGDdevicedesc.xml\r\n\r\n",
        ),
    ]
    locs = parse_ssdp_locations(packets)
    assert "http://192.168.1.120:8008/ssdp/device-desc.xml" in locs["192.168.1.120"]

    xml = """<?xml version="1.0"?>
    <root xmlns="urn:schemas-upnp-org:device-1-0">
      <device>
        <friendlyName>Living Room TV</friendlyName>
        <manufacturer>Hisense</manufacturer>
        <modelName>SmartTV 4K</modelName>
        <UDN>uuid:11111111-2222-3333-4444-555555555555</UDN>
      </device>
    </root>
    """
    meta = parse_device_desc_xml(xml)
    assert meta["friendly_name"] == "Living Room TV"
    assert meta["manufacturer"] == "Hisense"
    assert meta["model_name"] == "SmartTV 4K"
    assert meta["device_uuid"] == "11111111-2222-3333-4444-555555555555"


def test_select_tv_priority_uuid_then_name_then_hisense_adb() -> None:
    roku = DiscoveredTv(
        ip="192.168.1.132",
        friendly_name="Bedroom Roku",
        manufacturer="Roku",
        device_uuid="aaaa-1111",
        adb_open=False,
    )
    hisense = DiscoveredTv(
        ip="192.168.1.120",
        friendly_name="TV 65",
        manufacturer="Hisense",
        model_name="SmartTV 4K",
        device_uuid="bbbb-2222",
        adb_open=True,
    )
    # Default heuristic picks Hisense with ADB open
    assert select_tv([roku, hisense]) == hisense
    # Explicit UUID wins
    assert select_tv([roku, hisense], tv_uuid="uuid:aaaa-1111") == roku
    # Explicit friendly name wins
    assert select_tv([roku, hisense], tv_name="TV 65") == hisense
    # Non-matching filter returns None
    assert select_tv([roku, hisense], tv_name="Nonexistent") is None


def test_resolve_tv_host_explicit_vs_cached_vs_autodiscover(tmp_path: Path) -> None:
    store = DeviceStateStore(tmp_path / "device_state.json")

    # 1. Explicit static IP bypasses cache & discovery
    ip, tv = resolve_tv_host(Settings(tv_host="10.0.0.42"), state_store=store)
    assert ip == "10.0.0.42"
    assert tv is None

    # 2. TV_HOST=auto discovers and persists to ./data/device_state.json
    discovered = DiscoveredTv(
        ip="192.168.1.150",
        friendly_name="TV 65",
        manufacturer="Hisense",
        device_uuid="uuid-123",
        adb_open=True,
    )
    calls = {"n": 0}

    def fake_discover() -> list[DiscoveredTv]:
        calls["n"] += 1
        return [discovered]

    s_auto = Settings(tv_host="auto", device_state_path=str(store.path))
    ip2, tv2 = resolve_tv_host(s_auto, state_store=store, discover_fn=fake_discover)
    assert ip2 == "192.168.1.150"
    assert tv2 is not None and tv2.device_uuid == "uuid-123"
    assert calls["n"] == 1
    assert store.path.is_file()

    # 3. Second call uses persisted cache without invoking SSDP discovery
    ip3, _ = resolve_tv_host(s_auto, state_store=store, discover_fn=fake_discover)
    assert ip3 == "192.168.1.150"
    assert calls["n"] == 1

    # 4. Empty discovery raises DiscoveryError
    with pytest.raises(DiscoveryError):
        resolve_tv_host(
            s_auto, state_store=store, discover_fn=lambda: [], force_discover=True
        )


def test_collector_self_heals_on_dhcp_ip_change(tmp_path: Path) -> None:
    """When TV_HOST=auto and ADB fails on old IP, CollectorEngine re-discovers and switches IP."""
    store = DeviceStateStore(tmp_path / "device_state.json")
    store.save(DiscoveredTv(ip="192.168.1.120", friendly_name="TV 65", manufacturer="Hisense"))

    class _IpSensitiveReplay(ReplayTransport):
        def connect(self) -> bool:
            # Only succeed once host has been self-healed to the new DHCP IP!
            self._connected = self.serial.startswith("192.168.1.188:")
            return self._connected

    base_replay = ReplayTransport.from_fixture_dir(FIXTURES, serial="192.168.1.120:5555")
    transport = _IpSensitiveReplay(
        base_replay._responses, serial="192.168.1.120:5555", connected=False
    )

    def rediscover() -> list[DiscoveredTv]:
        return [
            DiscoveredTv(
                ip="192.168.1.188",
                friendly_name="TV 65",
                manufacturer="Hisense",
                device_uuid="healed-uuid",
                adb_open=True,
            )
        ]

    settings = Settings(
        tv_host="auto",
        tv_name="TV 65",
        enable_rdns=False,
        device_state_path=str(store.path),
    )
    engine = CollectorEngine(
        transport,
        settings,
        state_store=store,
        discover_fn=rediscover,
    )
    try:
        snap = engine.collect_once(include_slow=False, now=1000.0)
        assert snap.adb_connected is True
        assert snap.tv_host == "192.168.1.188"
        assert transport.serial == "192.168.1.188:5555"
        cached = store.load()
        assert cached is not None and cached.ip == "192.168.1.188"
    finally:
        engine.close()
