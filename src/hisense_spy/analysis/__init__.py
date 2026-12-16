"""Domain analysis: UID catalog, byte deltas, standby leaks, endpoint classification, and privacy audit."""

from hisense_spy.analysis.audit import build_privacy_audit
from hisense_spy.analysis.catalog import (
    UidCatalog,
    classify_package,
    classify_uid,
)
from hisense_spy.analysis.deltas import DeltaTracker
from hisense_spy.analysis.endpoints import RdnsResolver, classify_endpoint, enrich_sockets

__all__ = [
    "DeltaTracker",
    "RdnsResolver",
    "UidCatalog",
    "build_privacy_audit",
    "classify_endpoint",
    "classify_package",
    "classify_uid",
    "enrich_sockets",
]
