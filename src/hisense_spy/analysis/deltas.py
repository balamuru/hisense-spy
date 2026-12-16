"""Per-UID TX/RX delta calculator and standby leak detector."""

from __future__ import annotations

from hisense_spy.analysis.catalog import UidCatalog
from hisense_spy.models import NetstatsBucket, TrafficDelta, Wakefulness


class DeltaTracker:
    """Computes non-negative per-UID TX/RX deltas across netstats poll ticks.

    On the initial poll, historical buckets are recorded as baselines without
    emitting inflated deltas. Subsequent polls diff the latest bucket counters
    and handle 2-hour bucket rollovers and counter resets cleanly.
    """

    def __init__(self) -> None:
        # Key: (uid, set_type, bucket_start_epoch) -> (rx_bytes, tx_bytes)
        self._seen_buckets: dict[tuple[int, str, int], tuple[int, int]] = {}
        # Highest bucket_start_epoch observed per (uid, set_type) to detect rollovers
        self._latest_epoch: dict[tuple[int, str], int] = {}
        self._initialized = False

    def compute(
        self,
        buckets: list[NetstatsBucket],
        *,
        timestamp: float,
        wakefulness: Wakefulness,
        catalog: UidCatalog,
    ) -> list[TrafficDelta]:
        uid_buckets = [b for b in buckets if b.section == "uid"]

        if not self._initialized:
            for b in uid_buckets:
                key = (b.uid, b.set_type, b.bucket_start_epoch)
                self._seen_buckets[key] = (b.rx_bytes, b.tx_bytes)
                pair = (b.uid, b.set_type)
                if b.bucket_start_epoch > self._latest_epoch.get(pair, -1):
                    self._latest_epoch[pair] = b.bucket_start_epoch
            self._initialized = True
            return []

        deltas_by_pair: dict[tuple[int, str], list[int]] = {}
        for b in uid_buckets:
            key = (b.uid, b.set_type, b.bucket_start_epoch)
            pair = (b.uid, b.set_type)
            prev = self._seen_buckets.get(key)
            prev_latest_epoch = self._latest_epoch.get(pair, -1)

            rx_delta = 0
            tx_delta = 0
            if prev is not None:
                rx_delta = max(0, b.rx_bytes - prev[0])
                tx_delta = max(0, b.tx_bytes - prev[1])
            elif b.bucket_start_epoch > prev_latest_epoch:
                # Brand-new time bucket (rollover or brand-new active UID since init)
                rx_delta = max(0, b.rx_bytes)
                tx_delta = max(0, b.tx_bytes)

            self._seen_buckets[key] = (b.rx_bytes, b.tx_bytes)
            if b.bucket_start_epoch > prev_latest_epoch:
                self._latest_epoch[pair] = b.bucket_start_epoch

            if rx_delta > 0 or tx_delta > 0:
                acc = deltas_by_pair.setdefault(pair, [0, 0])
                acc[0] += rx_delta
                acc[1] += tx_delta

        # Keep memory bounded if daemon runs for weeks (retain recent 64 buckets per UID)
        if len(self._seen_buckets) > 4096:
            cutoff = max(self._latest_epoch.values(), default=0) - (86400 * 3)
            self._seen_buckets = {
                k: v for k, v in self._seen_buckets.items() if k[2] >= cutoff
            }

        results: list[TrafficDelta] = []
        is_standby = wakefulness != "Awake"
        for (uid, set_type), (rx_d, tx_d) in sorted(deltas_by_pair.items()):
            identity = catalog.resolve(uid)
            results.append(
                TrafficDelta(
                    timestamp=timestamp,
                    uid=uid,
                    primary_label=identity.primary_label,
                    category=identity.category,
                    set_type=set_type,
                    wakefulness=wakefulness,
                    rx_bytes_delta=rx_d,
                    tx_bytes_delta=tx_d,
                    is_standby_leak=bool(is_standby and tx_d > 0),
                )
            )
        return results
