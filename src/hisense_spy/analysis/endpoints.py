"""Endpoint scope classifier (LAN, WAN, DNS bypass) and cached local reverse DNS."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

from hisense_spy.analysis.catalog import UidCatalog
from hisense_spy.models import EndpointScope, SocketFlow

# Well-known cloud / CDN / DNS prefixes & hostname suffixes for human-readable IP labeling
_KNOWN_CIDR_OWNERS: tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str], ...] = (
    (ipaddress.ip_network("8.8.8.0/24"), "Google Public DNS"),
    (ipaddress.ip_network("8.8.4.0/24"), "Google Public DNS"),
    (ipaddress.ip_network("1.1.1.0/24"), "Cloudflare DNS"),
    (ipaddress.ip_network("9.9.9.0/24"), "Quad9 DNS"),
    (ipaddress.ip_network("142.250.0.0/15"), "Google"),
    (ipaddress.ip_network("172.217.0.0/16"), "Google"),
    (ipaddress.ip_network("216.58.192.0/19"), "Google"),
    (ipaddress.ip_network("34.0.0.0/9"), "Google Cloud"),
    (ipaddress.ip_network("35.184.0.0/13"), "Google Cloud"),
    (ipaddress.ip_network("104.16.0.0/13"), "Cloudflare"),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare"),
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly"),
    (ipaddress.ip_network("199.232.0.0/16"), "Fastly"),
    (ipaddress.ip_network("23.246.0.0/18"), "Netflix OCA"),
    (ipaddress.ip_network("45.57.0.0/17"), "Netflix OCA"),
    (ipaddress.ip_network("198.38.96.0/19"), "Netflix OCA"),
    (ipaddress.ip_network("198.45.48.0/20"), "Netflix OCA"),
    (ipaddress.ip_network("2001:4860:4860::/48"), "Google Public DNS"),
    (ipaddress.ip_network("2001:4860::/32"), "Google"),
    (ipaddress.ip_network("2607:f8b0::/32"), "Google"),
    (ipaddress.ip_network("2600:1f18::/32"), "AWS (us-east)"),
    (ipaddress.ip_network("2600:1f14::/32"), "AWS (us-west)"),
    (ipaddress.ip_network("2600:1f16::/32"), "AWS (us-east-2)"),
    (ipaddress.ip_network("2600:9000::/28"), "AWS CloudFront"),
    (ipaddress.ip_network("2606:4700::/32"), "Cloudflare"),
    (ipaddress.ip_network("2a04:4e42::/32"), "Fastly"),
    (ipaddress.ip_network("2600:1400::/24"), "Akamai"),
    (ipaddress.ip_network("2620:108:700f::/48"), "Netflix / AWS"),
    (ipaddress.ip_network("2a00:86c0::/32"), "Netflix OCA"),
)

_RDNS_OWNER_HINTS: tuple[tuple[str, str], ...] = (
    ("1e100.net", "Google"),
    ("googlevideo.com", "Google / YouTube"),
    ("dns.google", "Google Public DNS"),
    ("googleusercontent.com", "Google Cloud"),
    ("amazonaws.com", "AWS"),
    ("cloudfront.net", "AWS CloudFront"),
    ("a2z.com", "Amazon"),
    ("akamaitechnologies.com", "Akamai"),
    ("fastly.net", "Fastly"),
    ("cloudflare", "Cloudflare"),
    ("netflix.com", "Netflix"),
    ("nflxvideo.net", "Netflix"),
    ("apple.com", "Apple"),
    ("icloud.com", "Apple iCloud"),
    ("tubi.tv", "Tubi"),
    ("pluto.tv", "Pluto TV"),
    ("vidaa", "Hisense / VIDAA"),
    ("hisense", "Hisense"),
    ("samba.tv", "Samba TV (ACR)"),
    ("alphonso.tv", "Alphonso (ACR)"),
)


def classify_ip_owner(ip_str: str, rdns: str = "", matched_domain: str = "") -> str:
    """Return a short human-readable owner/provider label for an IP address."""
    combined = f"{matched_domain} {rdns}".lower()
    for hint, owner in _RDNS_OWNER_HINTS:
        if hint in combined:
            return owner

    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ""

    if addr.is_loopback:
        return "TV Internal"
    if addr.is_multicast:
        return "LAN Multicast"
    if addr.is_private or addr.is_link_local:
        return "Local LAN"

    for net, owner in _KNOWN_CIDR_OWNERS:
        if addr.version == net.version and addr in net:
            return owner
    return "External WAN"


def is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(addr.is_global)


def classify_endpoint(remote_ip: str, remote_port: int, state: str) -> EndpointScope:
    """Classify a socket destination into loopback/lan/multicast/dns_bypass/wan_https/wan_other."""
    if state in ("LISTEN", "UNCONN") or remote_port == 0:
        return "listen"

    try:
        addr = ipaddress.ip_address(remote_ip)
    except ValueError:
        return "wan_other"

    if addr.is_unspecified:
        return "listen"
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if addr.is_private or addr.is_link_local:
        return "lan"

    # Global/public IP address
    if remote_port in (53, 853):
        return "dns_bypass"
    if remote_port == 443:
        return "wan_https"
    return "wan_other"


class RdnsResolver:
    """Bounded, TTL-cached reverse DNS lookup helper for WAN IP addresses."""

    def __init__(self, *, enabled: bool = True, timeout_sec: float = 1.0, ttl_sec: float = 3600.0) -> None:
        self.enabled = enabled
        self.timeout_sec = timeout_sec
        self.ttl_sec = ttl_sec
        self._cache: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="rdns")

    def lookup(self, ip_str: str) -> str:
        if not self.enabled or not is_public_ip(ip_str):
            return ""
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(ip_str)
            if cached and (now - cached[1]) < self.ttl_sec:
                return cached[0]

        host = ""
        try:
            fut = self._executor.submit(socket.gethostbyaddr, ip_str)
            host = fut.result(timeout=self.timeout_sec)[0]
        except (FutureTimeout, OSError, socket.herror, socket.gaierror):
            host = ""

        with self._lock:
            self._cache[ip_str] = (host, now)
        return host

    def lookup_many(self, ips: set[str]) -> dict[str, str]:
        """Resolve a batch of unique public IPs in parallel within a single bounded timeout."""
        if not self.enabled or not ips:
            return {}
        now = time.monotonic()
        results: dict[str, str] = {}
        pending: list[str] = []
        with self._lock:
            for ip in ips:
                if not is_public_ip(ip):
                    continue
                cached = self._cache.get(ip)
                if cached and (now - cached[1]) < self.ttl_sec:
                    results[ip] = cached[0]
                else:
                    pending.append(ip)

        if not pending:
            return results

        futures = {self._executor.submit(socket.gethostbyaddr, ip): ip for ip in pending}
        deadline = time.monotonic() + self.timeout_sec
        for fut, ip in futures.items():
            remaining = max(0.01, deadline - time.monotonic())
            try:
                host = fut.result(timeout=remaining)[0]
            except (FutureTimeout, OSError, socket.herror, socket.gaierror):
                host = ""
            results[ip] = host
            with self._lock:
                self._cache[ip] = (host, now)
        return results

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)


def enrich_sockets(
    raw_sockets: list[SocketFlow],
    catalog: UidCatalog,
    rdns: RdnsResolver | None = None,
) -> list[SocketFlow]:
    """Attach UID package labels, categories, endpoint scope, and optional rDNS."""
    scopes = [classify_endpoint(s.remote_ip, s.remote_port, s.state) for s in raw_sockets]
    rdns_map: dict[str, str] = {}
    if rdns is not None and rdns.enabled:
        wan_ips = {
            s.remote_ip
            for s, sc in zip(raw_sockets, scopes)
            if sc in ("wan_https", "wan_other", "dns_bypass")
        }
        rdns_map = rdns.lookup_many(wan_ips)

    enriched: list[SocketFlow] = []
    for s, scope in zip(raw_sockets, scopes):
        identity = catalog.resolve(s.uid)
        hostname = rdns_map.get(s.remote_ip, "")
        enriched.append(
            SocketFlow(
                proto=s.proto,
                local_ip=s.local_ip,
                local_port=s.local_port,
                remote_ip=s.remote_ip,
                remote_port=s.remote_port,
                state=s.state,
                uid=s.uid,
                primary_label=identity.primary_label,
                category=identity.category,
                scope=scope,
                rdns=hostname,
                ip_owner=classify_ip_owner(s.remote_ip, hostname, s.matched_domain),
                matched_domain=s.matched_domain,
                domain_category=s.domain_category,
            )
        )
    return enriched
