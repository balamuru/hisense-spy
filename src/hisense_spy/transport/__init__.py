"""Read-only transport abstractions for talking to the Hisense TV."""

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
    "CastDialClient",
    "ReadOnlyViolationError",
    "ReplayTransport",
    "Transport",
    "TransportError",
    "validate_readonly_command",
]
