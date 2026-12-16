"""Domain analysis: UID catalog, byte deltas, standby leaks, endpoint classification, and privacy audit."""

from hisense_spy.analysis.audit import build_privacy_audit
from hisense_spy.analysis.catalog import (
    UidCatalog,
    classify_package,
    classify_uid,
)
from hisense_spy.analysis.deltas import DeltaTracker
from hisense_spy.analysis.endpoints import (
    RdnsResolver,
    classify_endpoint,
    classify_ip_owner,
    enrich_sockets,
)
from hisense_spy.analysis.insights import AlertInsight, evaluate_insights
from hisense_spy.analysis.plots import braille_plot, braille_sparkline
from hisense_spy.analysis.report import (
    build_digest,
    fmt_bytes,
    format_digest_markdown,
    format_digest_text,
)

__all__ = [
    "AlertInsight",
    "DeltaTracker",
    "RdnsResolver",
    "UidCatalog",
    "braille_plot",
    "braille_sparkline",
    "build_digest",
    "build_privacy_audit",
    "classify_endpoint",
    "classify_ip_owner",
    "classify_package",
    "classify_uid",
    "enrich_sockets",
    "evaluate_insights",
    "fmt_bytes",
    "format_digest_markdown",
    "format_digest_text",
]
