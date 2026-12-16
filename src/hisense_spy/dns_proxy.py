"""Zero-dependency passive UDP DNS forwarder & query/answer logger (RFC 1035).

Strictly pass-through: forwards every query unmodified to an upstream resolver,
relays the response straight back to the client (TV), and emits typed DnsEvent
records so hisense-spy correlates raw WAN socket IPs with exact domain names.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import struct
import threading
import time
from typing import Callable, Literal

from hisense_spy.models import DnsEvent

logger = logging.getLogger("hisense_spy.dns_proxy")

DomainCategory = Literal[
    "hisense_vidaa",
    "acr_tracker",
    "google",
    "streaming",
    "cdn_cloud",
    "other",
]

_QTYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_HISENSE_DOMAINS = (
    "vidaahub.com",
    "vidaa.com",
    "vidaatv.com",
    "hisense.com",
    "hisensecloud.com",
    "hismarttv.com",
    "jamdeo.com",
)

_ACR_TRACKER_DOMAINS = (
    "samba.tv",
    "alphonso.tv",
    "spotxchange.com",
    "spotx.tv",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "scorecardresearch.com",
    "imrworldwide.com",
    "nielsen.com",
    "branch.io",
    "appsflyer.com",
    "crashlytics.com",
    "sentry.io",
    "segment.io",
    "mixpanel.com",
    "demdex.net",
    "omtrdc.net",
    "adsrvr.org",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "inmobi.com",
)

_STREAMING_DOMAINS = (
    "netflix.com",
    "nflxvideo.net",
    "nflxext.com",
    "nflximg.net",
    "nflxso.net",
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "amazon.com",
    "aiv-cdn.net",
    "pv-cdn.net",
    "disneyplus.com",
    "bamgrid.com",
    "dssott.com",
    "tubitv.com",
    "pluto.tv",
    "hulu.com",
    "hulustream.com",
    "xumo.com",
    "roku.com",
    "spotify.com",
)

_GOOGLE_DOMAINS = (
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "1e100.net",
    "android.com",
    "gvt1.com",
    "gvt2.com",
    "ggpht.com",
)

_CDN_CLOUD_DOMAINS = (
    "amazonaws.com",
    "cloudfront.net",
    "akamaiedge.net",
    "akamaitechnologies.com",
    "akamaihd.net",
    "fastly.net",
    "cloudflare.com",
    "edgekey.net",
)


def _matches_any(domain: str, suffixes: tuple[str, ...]) -> bool:
    d = domain.rstrip(".").lower()
    return any(d == suf or d.endswith("." + suf) for suf in suffixes)


def classify_domain(domain: str) -> DomainCategory:
    """Classify a queried domain into a bounded privacy/vendor category."""
    if not domain:
        return "other"
    if _matches_any(domain, _HISENSE_DOMAINS):
        return "hisense_vidaa"
    if _matches_any(domain, _ACR_TRACKER_DOMAINS):
        return "acr_tracker"
    if _matches_any(domain, _STREAMING_DOMAINS):
        return "streaming"
    if _matches_any(domain, _GOOGLE_DOMAINS):
        return "google"
    if _matches_any(domain, _CDN_CLOUD_DOMAINS):
        return "cdn_cloud"
    return "other"


def _read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with pointer-compression support."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    pos = offset
    seen: set[int] = set()
    length = len(packet)

    while pos < length:
        if pos in seen:
            break
        seen.add(pos)
        octet = packet[pos]
        if octet == 0:
            if not jumped:
                end_offset = pos + 1
            break
        # Compression pointer (top two bits set: 0xC0)
        if (octet & 0xC0) == 0xC0:
            if pos + 1 >= length:
                break
            ptr = ((octet & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_offset = pos + 2
                jumped = True
            pos = ptr
            continue
        label_len = octet
        pos += 1
        if pos + label_len > length:
            break
        labels.append(packet[pos : pos + label_len].decode("ascii", errors="replace"))
        pos += label_len
        if not jumped:
            end_offset = pos

    return ".".join(labels).lower(), end_offset


def parse_dns_question(packet: bytes) -> tuple[str, str]:
    """Extract (domain, qtype_name) from the first question of a DNS packet."""
    if len(packet) < 12:
        return "", ""
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        return "", ""
    name, pos = _read_dns_name(packet, 12)
    if pos + 4 > len(packet):
        return name, ""
    qtype = struct.unpack("!H", packet[pos : pos + 2])[0]
    return name, _QTYPE_NAMES.get(qtype, str(qtype))


def parse_dns_response(packet: bytes) -> tuple[str, list[str]]:
    """Extract (rcode_name, [resolved_ip, ...]) from a DNS response packet."""
    if len(packet) < 12:
        return "FORMERR", []
    flags, qdcount, ancount = struct.unpack("!HHH", packet[2:8])
    rcode = _RCODE_NAMES.get(flags & 0x0F, f"RCODE_{flags & 0x0F}")

    pos = 12
    for _ in range(qdcount):
        _, pos = _read_dns_name(packet, pos)
        pos += 4  # qtype + qclass
        if pos > len(packet):
            return rcode, []

    ips: list[str] = []
    for _ in range(ancount):
        if pos >= len(packet):
            break
        _, pos = _read_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(packet):
            break
        rdata = packet[pos : pos + rdlength]
        pos += rdlength
        if rtype == 1 and rdlength == 4:
            ips.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlength == 16:
            ips.append(str(ipaddress.IPv6Address(rdata)))
    return rcode, ips


def parse_upstream_addr(spec: str) -> tuple[str, int]:
    """Parse `host:port` (or bare `host`, defaulting to port 53) into (host, port)."""
    s = spec.strip()
    if s.startswith("[") and "]:" in s:
        host, port_s = s[1:].split("]:", 1)
        return host, int(port_s)
    if s.count(":") == 1:
        host, port_s = s.split(":", 1)
        return host, int(port_s)
    return s or "1.1.1.1", 53


class PassiveDnsForwarder:
    """Lightweight UDP DNS pass-through forwarder that logs resolved IPs and domains."""

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = 5353,
        upstream: str = "1.1.1.1:53",
        timeout_sec: float = 3.0,
        on_events: Callable[[list[DnsEvent]], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.upstream_host, self.upstream_port = parse_upstream_addr(upstream)
        self.timeout_sec = timeout_sec
        self._on_events = on_events
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.bound_port: int = port

    def _forward_udp(self, raw_query: bytes) -> bytes | None:
        af = socket.AF_INET6 if ":" in self.upstream_host else socket.AF_INET
        up = socket.socket(af, socket.SOCK_DGRAM)
        try:
            up.settimeout(self.timeout_sec)
            up.sendto(raw_query, (self.upstream_host, self.upstream_port))
            resp, _ = up.recvfrom(4096)
            return resp
        except OSError:
            return None
        finally:
            up.close()

    def handle_packet(self, raw_query: bytes, client_ip: str, *, now: float | None = None) -> tuple[bytes | None, list[DnsEvent]]:
        """Forward one DNS UDP datagram and produce typed DnsEvent records."""
        ts = time.time() if now is None else now
        domain, qtype = parse_dns_question(raw_query)
        raw_resp = self._forward_udp(raw_query)
        cat = classify_domain(domain)

        events: list[DnsEvent] = []
        if raw_resp is None:
            if domain:
                events.append(
                    DnsEvent(
                        timestamp=ts,
                        client_ip=client_ip,
                        domain=domain,
                        qtype=qtype or "UNKNOWN",
                        resolved_ip="",
                        status="TIMEOUT",
                        domain_category=cat,
                    )
                )
        else:
            rcode, ips = parse_dns_response(raw_resp)
            if domain:
                if ips:
                    for ip in ips:
                        events.append(
                            DnsEvent(
                                timestamp=ts,
                                client_ip=client_ip,
                                domain=domain,
                                qtype=qtype or "UNKNOWN",
                                resolved_ip=ip,
                                status=rcode,
                                domain_category=cat,
                            )
                        )
                else:
                    events.append(
                        DnsEvent(
                            timestamp=ts,
                            client_ip=client_ip,
                            domain=domain,
                            qtype=qtype or "UNKNOWN",
                            resolved_ip="",
                            status=rcode,
                            domain_category=cat,
                        )
                    )

        if events and self._on_events is not None:
            try:
                self._on_events(events)
            except Exception:
                logger.exception("DNS event callback failed")
        return raw_resp, events

    def start(self) -> int:
        """Bind UDP socket and begin serving in a background daemon thread."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True, name="hisense-dns")
        self._thread.start()
        logger.info(
            "Passive DNS logger listening on udp://%s:%d -> upstream %s:%d",
            self.host,
            self.bound_port,
            self.upstream_host,
            self.upstream_port,
        )
        return self.bound_port

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp, _ = self.handle_packet(data, addr[0])
            if resp is not None:
                try:
                    self._sock.sendto(resp, addr)
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
