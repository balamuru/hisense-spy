"""Parser for `dumpsys netstats detail --checkin`."""

from __future__ import annotations

from typing import Literal

from hisense_spy.models import NetstatsBucket


def parse_netstats_checkin(raw: str) -> list[NetstatsBucket]:
    """Parse `dumpsys netstats detail --checkin` CSV output into NetstatsBucket records.

    Format observed on Hisense Android 12 (API 31):
      v1,<start>,<end>
      xt | uid | tag
      c,<iface>,<uid>,<set>,<tag>
      d,<bucket_duration_seconds>
      b,<bucket_start_epoch>,<rx_bytes>,<rx_packets>,<tx_bytes>,<tx_packets>,<ops>
    """
    buckets: list[NetstatsBucket] = []
    section: Literal["xt", "uid", "tag"] | None = None
    cur_iface = ""
    cur_uid = -1
    cur_set = ""
    cur_tag = "0"
    cur_duration = 0

    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line in ("xt", "uid", "tag"):
            section = line  # type: ignore[assignment]
            cur_iface = ""
            cur_uid = -1
            cur_set = ""
            cur_tag = "0"
            cur_duration = 0
            continue
        if section is None:
            continue

        if line.startswith("c,"):
            parts = line.split(",")
            if len(parts) >= 5:
                cur_iface = parts[1]
                try:
                    cur_uid = int(parts[2])
                except ValueError:
                    cur_uid = -1
                cur_set = parts[3]
                cur_tag = parts[4]
        elif line.startswith("d,"):
            parts = line.split(",")
            if len(parts) >= 2:
                try:
                    cur_duration = int(parts[1])
                except ValueError:
                    cur_duration = 0
        elif line.startswith("b,") and cur_iface:
            parts = line.split(",")
            if len(parts) >= 6:
                try:
                    start_epoch = int(parts[1])
                    rx_bytes = int(parts[2])
                    rx_packets = int(parts[3])
                    tx_bytes = int(parts[4])
                    tx_packets = int(parts[5])
                    ops = int(parts[6]) if len(parts) >= 7 else 0
                except ValueError:
                    continue
                buckets.append(
                    NetstatsBucket(
                        section=section,
                        iface=cur_iface,
                        uid=cur_uid,
                        set_type=cur_set,
                        tag=cur_tag,
                        bucket_start_epoch=start_epoch,
                        bucket_duration_s=cur_duration,
                        rx_bytes=rx_bytes,
                        rx_packets=rx_packets,
                        tx_bytes=tx_bytes,
                        tx_packets=tx_packets,
                        ops=ops,
                    )
                )
    return buckets
