"""hisense-spy: Decoupled passive telemetry library for Hisense Smart Google TV."""

from hisense_spy.analysis.endpoints import classify_ip_owner
from hisense_spy.analysis.insights import AlertInsight, evaluate_insights
from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings, load_settings
from hisense_spy.discovery import (
    DeviceStateStore,
    DiscoveredTv,
    DiscoveryError,
    discover_tvs,
    resolve_tv_host,
    select_tv,
)
from hisense_spy.dns_proxy import PassiveDnsForwarder, classify_domain
from hisense_spy.models import (
    DeviceInfo,
    DnsEvent,
    ForegroundState,
    MediaSession,
    NetstatsBucket,
    PackageInfo,
    PowerState,
    PrivacyAuditReport,
    PrivacyFlag,
    ScheduledJob,
    ServiceRecord,
    SocketFlow,
    TelemetrySnapshot,
    TrafficDelta,
    UidIdentity,
)
from hisense_spy.scrub import scrub_pii
from hisense_spy.sinks.base import CallbackSink, TelemetrySink
from hisense_spy.sinks.jsonl import JsonlSink
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository
from hisense_spy.transport.adb import AdbTransport
from hisense_spy.transport.base import (
    ReadOnlyViolationError,
    Transport,
    TransportError,
    validate_readonly_command,
)
from hisense_spy.transport.cast import CastDialClient
from hisense_spy.transport.replay import ReplayTransport

__all__ = [
    "AdbTransport",
    "AlertInsight",
    "CallbackSink",
    "CastDialClient",
    "CollectorEngine",
    "DeviceInfo",
    "DeviceStateStore",
    "DiscoveredTv",
    "DiscoveryError",
    "DnsEvent",
    "ForegroundState",
    "JsonlSink",
    "MediaSession",
    "NetstatsBucket",
    "PackageInfo",
    "PassiveDnsForwarder",
    "PowerState",
    "PrivacyAuditReport",
    "PrivacyFlag",
    "ReadOnlyViolationError",
    "ReplayTransport",
    "ScheduledJob",
    "ServiceRecord",
    "Settings",
    "SocketFlow",
    "SqliteSink",
    "TelemetryRepository",
    "TelemetrySink",
    "TelemetrySnapshot",
    "TrafficDelta",
    "Transport",
    "TransportError",
    "UidIdentity",
    "classify_domain",
    "classify_ip_owner",
    "discover_tvs",
    "evaluate_insights",
    "load_settings",
    "resolve_tv_host",
    "scrub_pii",
    "select_tv",
    "validate_readonly_command",
]
