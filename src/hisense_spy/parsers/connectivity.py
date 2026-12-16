"""Parser for `dumpsys connectivity`."""

from __future__ import annotations

import re

from hisense_spy.models import ConnectivityInfo

_IFACE_RE = re.compile(r"InterfaceName:\s*([A-Za-z0-9._-]+)")
_LINK_ADDR_RE = re.compile(r"LinkAddresses:\s*\[([^\]]*)\]")
_DNS_ADDR_RE = re.compile(r"DnsAddresses:\s*\[([^\]]*)\]")
_SSID_RE = re.compile(r'SSID:\s*"([^"]*)"')
_RSSI_RE = re.compile(r"RSSI:\s*(-?\d+)")
_LINK_SPEED_RE = re.compile(r"Link speed:\s*(\d+)Mbps")


def _split_addr_list(blob: str) -> tuple[str, ...]:
    items: list[str] = []
    for part in blob.split(","):
        cleaned = part.strip().lstrip("/")
        if cleaned:
            items.append(cleaned)
    return tuple(items)


def parse_connectivity(raw: str) -> ConnectivityInfo:
    """Parse active Wi-Fi/network details and DNS resolvers from `dumpsys connectivity`."""
    iface = ""
    ssid = ""
    rssi: int | None = None
    link_speed: int | None = None
    link_addrs: tuple[str, ...] = ()
    dns_addrs: tuple[str, ...] = ()

    m = _IFACE_RE.search(raw)
    if m:
        iface = m.group(1)
    m = _SSID_RE.search(raw)
    if m:
        ssid = m.group(1)
    m = _RSSI_RE.search(raw)
    if m:
        rssi = int(m.group(1))
    m = _LINK_SPEED_RE.search(raw)
    if m:
        link_speed = int(m.group(1))
    m = _LINK_ADDR_RE.search(raw)
    if m:
        link_addrs = _split_addr_list(m.group(1))
    m = _DNS_ADDR_RE.search(raw)
    if m:
        dns_addrs = _split_addr_list(m.group(1))

    return ConnectivityInfo(
        interface=iface,
        ssid=ssid,
        rssi=rssi,
        link_speed_mbps=link_speed,
        link_addresses=link_addrs,
        dns_addresses=dns_addrs,
    )
