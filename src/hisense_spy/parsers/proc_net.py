"""Parser for Linux `/proc/net/{tcp,tcp6,udp,udp6}` with exact IPv4/IPv6 decoding and UIDs."""

from __future__ import annotations

import ipaddress
from typing import Literal

from hisense_spy.models import SocketFlow

_TCP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}


def decode_hex_ip(hex_ip: str) -> str:
    """Decode Linux /proc/net hex IPv4 (8 chars) or IPv6 (32 chars) into canonical IP string."""
    h = hex_ip.strip().upper()
    if len(h) == 8:
        raw_bytes = bytes.fromhex(h)[::-1]
        return str(ipaddress.IPv4Address(raw_bytes))
    if len(h) == 32:
        # Four 32-bit little-endian words on little-endian CPUs (ARM/x86_64)
        chunks = [bytes.fromhex(h[i : i + 8])[::-1] for i in range(0, 32, 8)]
        addr = ipaddress.IPv6Address(b"".join(chunks))
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    raise ValueError(f"Unsupported /proc/net hex IP length ({len(h)}): {hex_ip!r}")


def _decode_endpoint(token: str) -> tuple[str, int]:
    hex_ip, hex_port = token.split(":", 1)
    return decode_hex_ip(hex_ip), int(hex_port, 16)


def parse_proc_net(
    raw: str, proto: Literal["tcp", "tcp6", "udp", "udp6"]
) -> list[SocketFlow]:
    """Parse `/proc/net/{tcp,tcp6,udp,udp6}` table rows into SocketFlow records."""
    flows: list[SocketFlow] = []
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("sl "):
            continue
        parts = line.split()
        # Columns: sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
        if len(parts) < 8:
            continue
        try:
            local_ip, local_port = _decode_endpoint(parts[1])
            remote_ip, remote_port = _decode_endpoint(parts[2])
            state_hex = parts[3].upper()
            uid = int(parts[7])
        except (ValueError, IndexError):
            continue

        state = _TCP_STATES.get(state_hex, state_hex)
        if proto.startswith("udp") and state == "CLOSE":
            state = "UNCONN"

        flows.append(
            SocketFlow(
                proto=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=state,
                uid=uid,
            )
        )
    return flows
