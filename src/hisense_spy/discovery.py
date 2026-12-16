"""Zero-dependency LAN auto-discovery (SSDP + Cast/DIAL :8008) and persisted TV state."""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import urlparse

from hisense_spy.config import Settings

SSDP_MULTICAST_ADDR = ("239.255.255.250", 1900)
_SSDP_QUERY = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n"
).encode("ascii")


class DiscoveryError(RuntimeError):
    """Raised when `TV_HOST=auto` cannot discover a matching TV on the local network."""


@dataclass(frozen=True)
class DiscoveredTv:
    ip: str
    friendly_name: str = ""
    manufacturer: str = ""
    model_name: str = ""
    device_uuid: str = ""
    cast_port: int = 8008
    adb_port: int = 5555
    adb_open: bool = False
    discovered_at: float = 0.0

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def parse_ssdp_locations(packets: Iterable[tuple[str, str]]) -> dict[str, set[str]]:
    """Parse (sender_ip, raw_http_text) SSDP datagrams into {ip: {location_urls}}."""
    by_ip: dict[str, set[str]] = {}
    for sender_ip, text in packets:
        loc = ""
        for line in text.splitlines():
            if line.lower().startswith("location:"):
                loc = line.split(":", 1)[1].strip()
                break
        if loc:
            parsed = urlparse(loc)
            ip = parsed.hostname or sender_ip
            by_ip.setdefault(ip, set()).add(loc)
        elif sender_ip:
            by_ip.setdefault(sender_ip, set())
    return by_ip


def parse_device_desc_xml(xml_text: str) -> dict[str, str]:
    """Extract friendlyName, manufacturer, modelName, and UDN from UPnP/DIAL XML."""
    out: dict[str, str] = {}
    if not xml_text.strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out

    wanted = {
        "friendlyname": "friendly_name",
        "manufacturer": "manufacturer",
        "modelname": "model_name",
        "udn": "device_uuid",
    }
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower()
        if tag in wanted and elem.text and wanted[tag] not in out:
            val = elem.text.strip()
            if tag == "udn" and val.lower().startswith("uuid:"):
                val = val[5:]
            out[wanted[tag]] = val
    return out


def _check_tcp_open(ip: str, port: int, timeout_sec: float = 0.6) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def _http_get_text(url: str, timeout_sec: float = 1.5) -> str:
    try:
        with urllib.request.urlopen(url, timeout=timeout_sec) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        pass
    return ""


def probe_host_as_tv(
    ip: str,
    *,
    cast_port: int = 8008,
    adb_port: int = 5555,
    desc_urls: Iterable[str] = (),
    now: float | None = None,
) -> DiscoveredTv | None:
    """Query a candidate host's DIAL/Cast metadata and ADB port availability."""
    ts = time.time() if now is None else now
    meta: dict[str, str] = {}

    urls = list(desc_urls)
    default_desc = f"http://{ip}:{cast_port}/ssdp/device-desc.xml"
    if default_desc not in urls:
        urls.insert(0, default_desc)

    for url in urls:
        xml_text = _http_get_text(url)
        parsed = parse_device_desc_xml(xml_text)
        if parsed:
            meta.update(parsed)
            break

    # Supplement with Cast eureka_info if friendly_name missing
    eureka_raw = _http_get_text(f"http://{ip}:{cast_port}/setup/eureka_info")
    if eureka_raw:
        try:
            info = json.loads(eureka_raw)
            if isinstance(info, dict) and info.get("name") and not meta.get("friendly_name"):
                meta["friendly_name"] = str(info["name"])
        except json.JSONDecodeError:
            pass

    adb_open = _check_tcp_open(ip, adb_port)
    if not meta and not adb_open:
        return None

    return DiscoveredTv(
        ip=ip,
        friendly_name=meta.get("friendly_name", ""),
        manufacturer=meta.get("manufacturer", ""),
        model_name=meta.get("model_name", ""),
        device_uuid=meta.get("device_uuid", ""),
        cast_port=cast_port,
        adb_port=adb_port,
        adb_open=adb_open,
        discovered_at=ts,
    )


def discover_tvs(
    *,
    timeout_sec: float = 2.5,
    cast_port: int = 8008,
    adb_port: int = 5555,
) -> list[DiscoveredTv]:
    """Discover Google TV / DIAL devices on the local LAN via SSDP multicast."""
    packets: list[tuple[str, str]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(timeout_sec)
        # Send both DIAL-specific and ssdp:all queries for broad compatibility
        sock.sendto(_SSDP_QUERY, SSDP_MULTICAST_ADDR)
        ssdp_all = _SSDP_QUERY.replace(
            b"ST: urn:dial-multiscreen-org:service:dial:1", b"ST: ssdp:all"
        )
        sock.sendto(ssdp_all, SSDP_MULTICAST_ADDR)

        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(4096)
                packets.append((addr[0], data.decode("utf-8", errors="ignore")))
            except socket.timeout:
                break
            except OSError:
                break
    finally:
        sock.close()

    by_ip = parse_ssdp_locations(packets)
    discovered: list[DiscoveredTv] = []
    now = time.time()
    for ip, locs in sorted(by_ip.items()):
        # Filter to Cast/DIAL or TV-like locations (skip router IGD on port 49152/49153)
        dial_locs = [u for u in locs if f":{cast_port}/" in u or "dial" in u.lower()]
        if not dial_locs:
            continue
        tv = probe_host_as_tv(
            ip,
            cast_port=cast_port,
            adb_port=adb_port,
            desc_urls=dial_locs,
            now=now,
        )
        if tv is not None:
            discovered.append(tv)

    # Sort best candidates first: Hisense + ADB open > ADB open > Hisense > others
    discovered.sort(
        key=lambda t: (
            "hisense" in t.manufacturer.lower(),
            t.adb_open,
            bool(t.friendly_name),
        ),
        reverse=True,
    )
    return discovered


def select_tv(
    candidates: Iterable[DiscoveredTv],
    *,
    tv_uuid: str = "",
    tv_name: str = "",
    manufacturer_hint: str = "hisense",
) -> DiscoveredTv | None:
    """Pick the best matching TV from discovered candidates."""
    items = list(candidates)
    if not items:
        return None

    if tv_uuid:
        want_uuid = tv_uuid.strip().lower().removeprefix("uuid:")
        for c in items:
            if c.device_uuid.strip().lower().removeprefix("uuid:") == want_uuid:
                return c
        return None

    if tv_name:
        want_name = tv_name.strip().lower()
        for c in items:
            if c.friendly_name.strip().lower() == want_name:
                return c
        # Partial name fallback
        for c in items:
            if want_name in c.friendly_name.strip().lower():
                return c
        return None

    hint = manufacturer_hint.strip().lower()
    if hint:
        for c in items:
            if hint in c.manufacturer.lower() and c.adb_open:
                return c
        for c in items:
            if hint in c.manufacturer.lower():
                return c

    for c in items:
        if c.adb_open:
            return c
    return items[0]


class DeviceStateStore:
    """Persists discovered TV IP/UUID state under `./data/` (separate from `.env`)."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def load(self) -> DiscoveredTv | None:
        if not self.path.is_file():
            return None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not raw.get("ip"):
                return None
            return DiscoveredTv(
                ip=str(raw["ip"]),
                friendly_name=str(raw.get("friendly_name", "")),
                manufacturer=str(raw.get("manufacturer", "")),
                model_name=str(raw.get("model_name", "")),
                device_uuid=str(raw.get("device_uuid", "")),
                cast_port=int(raw.get("cast_port", 8008)),
                adb_port=int(raw.get("adb_port", 5555)),
                adb_open=bool(raw.get("adb_open", False)),
                discovered_at=float(raw.get("discovered_at", 0.0)),
            )
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return None

    def save(self, tv: DiscoveredTv) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(tv.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.path)


def resolve_tv_host(
    settings: Settings,
    *,
    state_store: DeviceStateStore | None = None,
    discover_fn: Callable[[], list[DiscoveredTv]] | None = None,
    force_discover: bool = False,
) -> tuple[str, DiscoveredTv | None]:
    """Resolve the active TV IP from explicit setting, cached state, or SSDP discovery."""
    configured = settings.tv_host.strip()
    if configured and configured.lower() != "auto":
        return configured, None

    store = state_store or DeviceStateStore(settings.device_state_path)
    if not force_discover:
        cached = store.load()
        if cached is not None:
            # Respect explicit TV_UUID / TV_NAME filters if cache doesn't match
            uuid_ok = not settings.tv_uuid or (
                cached.device_uuid.lower() == settings.tv_uuid.lower().removeprefix("uuid:")
            )
            name_ok = not settings.tv_name or (
                settings.tv_name.lower() in cached.friendly_name.lower()
            )
            if uuid_ok and name_ok:
                return cached.ip, cached

    finder = discover_fn or (
        lambda: discover_tvs(
            cast_port=settings.tv_cast_port,
            adb_port=settings.tv_adb_port,
        )
    )
    candidates = finder()
    chosen = select_tv(
        candidates,
        tv_uuid=settings.tv_uuid,
        tv_name=settings.tv_name,
    )
    if chosen is None:
        raise DiscoveryError(
            "TV_HOST=auto could not discover a matching Google TV on the LAN. "
            "Ensure TV is powered/connected on the same subnet (and use host networking in Docker), "
            "or set TV_HOST=<ip> explicitly in .env."
        )
    store.save(chosen)
    return chosen.ip, chosen
