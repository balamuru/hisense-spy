"""Typed domain models forming the stable contract between Core and all Sinks/Adapters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Wakefulness = Literal["Awake", "Asleep", "Dozing", "Dreaming", "Unknown"]

UidCategory = Literal[
    "hisense_vidaa",
    "mediatek",
    "google_tv",
    "android_system",
    "streaming_app",
    "third_party",
    "kernel_root",
    "unknown",
]

EndpointScope = Literal[
    "loopback",
    "lan",
    "multicast",
    "dns_bypass",
    "wan_https",
    "wan_other",
    "listen",
]


@dataclass(frozen=True)
class DeviceInfo:
    manufacturer: str = ""
    model: str = ""
    device: str = ""
    board: str = ""
    android_release: str = ""
    sdk_int: int = 0
    build_id: str = ""
    tv_host: str = ""
    adb_port: int = 5555


@dataclass(frozen=True)
class PackageInfo:
    name: str
    uid: int
    category: UidCategory = "unknown"


@dataclass(frozen=True)
class UidIdentity:
    uid: int
    packages: tuple[str, ...]
    primary_label: str
    category: UidCategory


@dataclass(frozen=True)
class PowerState:
    wakefulness: Wakefulness = "Unknown"
    last_wake_ms: int | None = None
    last_sleep_ms: int | None = None

    @property
    def numeric_value(self) -> float:
        if self.wakefulness == "Awake":
            return 1.0
        if self.wakefulness in ("Dozing", "Dreaming"):
            return 0.5
        if self.wakefulness == "Asleep":
            return 0.0
        return -1.0


@dataclass(frozen=True)
class ForegroundState:
    active_package: str = ""
    active_activity: str = ""
    active_pid: int | None = None
    running_activities: tuple[str, ...] = ()


@dataclass(frozen=True)
class MediaSession:
    package: str
    state_code: int | None = None
    state_label: str = "unknown"


@dataclass(frozen=True)
class NetstatsBucket:
    section: Literal["xt", "uid", "tag"]
    iface: str
    uid: int
    set_type: str
    tag: str
    bucket_start_epoch: int
    bucket_duration_s: int
    rx_bytes: int
    rx_packets: int
    tx_bytes: int
    tx_packets: int
    ops: int = 0


@dataclass(frozen=True)
class TrafficDelta:
    timestamp: float
    uid: int
    primary_label: str
    category: UidCategory
    set_type: str
    wakefulness: Wakefulness
    rx_bytes_delta: int
    tx_bytes_delta: int
    is_standby_leak: bool


@dataclass(frozen=True)
class SocketFlow:
    proto: Literal["tcp", "tcp6", "udp", "udp6"]
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    uid: int
    primary_label: str = ""
    category: UidCategory = "unknown"
    scope: EndpointScope = "wan_other"
    rdns: str = ""
    ip_owner: str = ""
    matched_domain: str = ""
    domain_category: str = ""


@dataclass(frozen=True)
class DnsEvent:
    timestamp: float
    client_ip: str
    domain: str
    qtype: str
    resolved_ip: str = ""
    status: str = "NOERROR"
    domain_category: str = "other"


@dataclass(frozen=True)
class ServiceRecord:
    package: str
    service_class: str
    category: UidCategory = "unknown"


@dataclass(frozen=True)
class ScheduledJob:
    uid: int
    job_id: str
    package: str
    service: str
    category: UidCategory = "unknown"


@dataclass(frozen=True)
class ConnectivityInfo:
    interface: str = ""
    ssid: str = ""
    rssi: int | None = None
    link_speed_mbps: int | None = None
    link_addresses: tuple[str, ...] = ()
    dns_addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrivacyFlag:
    namespace: str
    key: str
    value: str
    risk: Literal["high", "medium", "low", "info"]
    note: str


@dataclass(frozen=True)
class AppInventoryEntry:
    """Installed/running TV app with RAM footprint and last-used telemetry."""

    package: str
    uid: int
    category: UidCategory = "unknown"
    is_user_app: bool = False
    ram_kb: int = 0
    last_used_ts: float = 0.0
    last_used_str: str = ""
    launch_count: int = 0
    total_time_used: str = "00:00"
    disabled: bool = False


@dataclass(frozen=True)
class PrivacyAuditReport:
    timestamp: float
    tv_host: str
    device: DeviceInfo
    flags: tuple[PrivacyFlag, ...] = ()
    vendor_packages: tuple[PackageInfo, ...] = ()
    dns_addresses: tuple[str, ...] = ()
    dns_bypass_sockets: tuple[SocketFlow, ...] = ()
    usage_stats_packages: tuple[str, ...] = ()
    running_vendor_services: tuple[ServiceRecord, ...] = ()
    scheduled_jobs: tuple[ScheduledJob, ...] = ()
    total_packages: int = 0
    disabled_packages: tuple[str, ...] = ()
    uninstalled_packages: tuple[str, ...] = ()
    bg_restricted_packages: tuple[str, ...] = ()
    app_inventory: tuple[AppInventoryEntry, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SystemVitals:
    """Point-in-time Hisense TV hardware metrics (CPU, RAM, /data disk, net throughput)."""

    cpu_percent: float | None = None
    iowait_percent: float | None = None
    cpu_cores: int = 0
    load_1m: float = 0.0
    load_5m: float = 0.0
    load_15m: float = 0.0
    mem_total_kb: int = 0
    mem_available_kb: int = 0
    mem_used_kb: int = 0
    mem_used_percent: float = 0.0
    swap_total_kb: int = 0
    swap_used_kb: int = 0
    disk_total_kb: int = 0
    disk_used_kb: int = 0
    disk_avail_kb: int = 0
    disk_used_percent: float = 0.0
    net_iface: str = ""
    net_rx_bps: float = 0.0
    net_tx_bps: float = 0.0


@dataclass(frozen=True)
class TelemetrySnapshot:
    timestamp: float
    tv_host: str
    adb_connected: bool
    cast_reachable: bool | None = None
    error: str = ""
    poll_duration_ms: float = 0.0
    power: PowerState = field(default_factory=PowerState)
    foreground: ForegroundState = field(default_factory=ForegroundState)
    media_sessions: tuple[MediaSession, ...] = ()
    connectivity: ConnectivityInfo | None = None
    uid_catalog: tuple[UidIdentity, ...] = ()
    netstats_buckets: tuple[NetstatsBucket, ...] = ()
    traffic_deltas: tuple[TrafficDelta, ...] = ()
    sockets: tuple[SocketFlow, ...] = ()
    audit: PrivacyAuditReport | None = None
    vitals: SystemVitals | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
