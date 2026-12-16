"""Pluggable telemetry sinks."""

from hisense_spy.sinks.base import CallbackSink, TelemetrySink
from hisense_spy.sinks.jsonl import JsonlSink
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository

__all__ = [
    "CallbackSink",
    "JsonlSink",
    "SqliteSink",
    "TelemetryRepository",
    "TelemetrySink",
]
