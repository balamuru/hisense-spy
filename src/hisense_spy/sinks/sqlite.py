"""SQLite (WAL mode) persistence sink and shared read-only TelemetryRepository."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from hisense_spy.analysis.endpoints import classify_ip_owner
from hisense_spy.analysis.insights import evaluate_insights
from hisense_spy.models import DnsEvent, PrivacyAuditReport, TelemetrySnapshot

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    device_key TEXT PRIMARY KEY,
    tv_host TEXT NOT NULL,
    manufacturer TEXT NOT NULL,
    model TEXT NOT NULL,
    device TEXT NOT NULL,
    board TEXT NOT NULL,
    android_release TEXT NOT NULL,
    build_id TEXT NOT NULL,
    last_seen_ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS uid_catalog (
    uid INTEGER PRIMARY KEY,
    primary_label TEXT NOT NULL,
    category TEXT NOT NULL,
    packages_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS power_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    tv_host TEXT NOT NULL,
    adb_connected INTEGER NOT NULL,
    cast_reachable INTEGER,
    wakefulness TEXT NOT NULL,
    active_package TEXT NOT NULL,
    active_activity TEXT NOT NULL,
    poll_duration_ms REAL NOT NULL,
    error TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_power_samples_ts ON power_samples(ts);

CREATE TABLE IF NOT EXISTS netstats_buckets (
    section TEXT NOT NULL,
    iface TEXT NOT NULL,
    uid INTEGER NOT NULL,
    set_type TEXT NOT NULL,
    tag TEXT NOT NULL,
    bucket_start_epoch INTEGER NOT NULL,
    bucket_duration_s INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL,
    rx_packets INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    tx_packets INTEGER NOT NULL,
    ops INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (section, iface, uid, set_type, tag, bucket_start_epoch)
);
CREATE INDEX IF NOT EXISTS idx_netstats_uid_start ON netstats_buckets(uid, bucket_start_epoch);
CREATE INDEX IF NOT EXISTS idx_netstats_section_start ON netstats_buckets(section, bucket_start_epoch);

CREATE TABLE IF NOT EXISTS traffic_deltas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    uid INTEGER NOT NULL,
    primary_label TEXT NOT NULL,
    category TEXT NOT NULL,
    set_type TEXT NOT NULL,
    wakefulness TEXT NOT NULL,
    rx_bytes_delta INTEGER NOT NULL,
    tx_bytes_delta INTEGER NOT NULL,
    is_standby_leak INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_deltas_ts ON traffic_deltas(ts);
CREATE INDEX IF NOT EXISTS idx_traffic_deltas_leak ON traffic_deltas(is_standby_leak, ts);

CREATE TABLE IF NOT EXISTS socket_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    proto TEXT NOT NULL,
    local_ip TEXT NOT NULL,
    local_port INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    state TEXT NOT NULL,
    uid INTEGER NOT NULL,
    primary_label TEXT NOT NULL,
    category TEXT NOT NULL,
    scope TEXT NOT NULL,
    rdns TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sockets_ts ON socket_observations(ts);
CREATE INDEX IF NOT EXISTS idx_sockets_scope ON socket_observations(scope, ts);

CREATE TABLE IF NOT EXISTS privacy_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    tv_host TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audits_ts ON privacy_audits(ts);

-- Phase 5: Passive DNS forwarder / AdGuard Home domain correlation
CREATE TABLE IF NOT EXISTS dns_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    client_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    resolved_ip TEXT NOT NULL,
    status TEXT NOT NULL,
    domain_category TEXT NOT NULL DEFAULT 'other'
);
CREATE INDEX IF NOT EXISTS idx_dns_events_ip_ts ON dns_events(resolved_ip, ts);
CREATE INDEX IF NOT EXISTS idx_dns_events_ts ON dns_events(ts);

CREATE TABLE IF NOT EXISTS system_vitals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    wakefulness TEXT NOT NULL,
    cpu_percent REAL,
    iowait_percent REAL,
    cpu_cores INTEGER NOT NULL,
    load_1m REAL NOT NULL,
    load_5m REAL NOT NULL,
    load_15m REAL NOT NULL,
    mem_total_kb INTEGER NOT NULL,
    mem_available_kb INTEGER NOT NULL,
    mem_used_kb INTEGER NOT NULL,
    mem_used_percent REAL NOT NULL,
    swap_total_kb INTEGER NOT NULL,
    swap_used_kb INTEGER NOT NULL,
    disk_total_kb INTEGER NOT NULL,
    disk_used_kb INTEGER NOT NULL,
    disk_avail_kb INTEGER NOT NULL,
    disk_used_percent REAL NOT NULL,
    net_iface TEXT NOT NULL,
    net_rx_bps REAL NOT NULL,
    net_tx_bps REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_system_vitals_ts ON system_vitals(ts);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def collapse_standby_intervals(power_history: list[dict[str, Any]]) -> list[list[float]]:
    """Collapse raw power_samples rows into compact [start_ts, end_ts] TV-Asleep intervals."""
    intervals: list[list[float]] = []
    in_standby_start: float | None = None
    for sample in power_history:
        ts = float(sample.get("ts") or 0.0)
        wake = sample.get("wakefulness")
        asleep = bool(wake and wake != "Awake")
        if asleep and in_standby_start is None:
            in_standby_start = ts
        elif not asleep and in_standby_start is not None:
            intervals.append([in_standby_start, ts])
            in_standby_start = None
    if in_standby_start is not None and power_history:
        last_ts = float(power_history[-1].get("ts") or in_standby_start)
        intervals.append([in_standby_start, max(last_ts, in_standby_start)])
    return intervals


class SqliteSink:
    """Persists telemetry snapshots and audits into a WAL-mode SQLite database."""

    def __init__(
        self,
        path: Path | str,
        *,
        retention_days: int = 30,
        rollup_retention_days: int = 90,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self.rollup_retention_days = rollup_retention_days
        self._lock = threading.Lock()
        self._conn = _connect(self.path)
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            # Safe schema migration for DBs created before domain_category column existed
            cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(dns_events)").fetchall()
            }
            if "domain_category" not in cols:
                self._conn.execute(
                    "ALTER TABLE dns_events ADD COLUMN domain_category TEXT NOT NULL DEFAULT 'other'"
                )
            self._conn.commit()
        self._last_prune = 0.0

    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO power_samples (
                    ts, tv_host, adb_connected, cast_reachable, wakefulness,
                    active_package, active_activity, poll_duration_ms, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.timestamp,
                    snapshot.tv_host,
                    1 if snapshot.adb_connected else 0,
                    None if snapshot.cast_reachable is None else (1 if snapshot.cast_reachable else 0),
                    snapshot.power.wakefulness,
                    snapshot.foreground.active_package,
                    snapshot.foreground.active_activity,
                    snapshot.poll_duration_ms,
                    snapshot.error,
                ),
            )

            if snapshot.uid_catalog:
                cur.executemany(
                    """
                    INSERT INTO uid_catalog (uid, primary_label, category, packages_json, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(uid) DO UPDATE SET
                        primary_label = excluded.primary_label,
                        category = excluded.category,
                        packages_json = excluded.packages_json,
                        updated_at = excluded.updated_at
                    """,
                    [
                        (
                            u.uid,
                            u.primary_label,
                            u.category,
                            json.dumps(list(u.packages)),
                            snapshot.timestamp,
                        )
                        for u in snapshot.uid_catalog
                    ],
                )

            if snapshot.netstats_buckets:
                cur.executemany(
                    """
                    INSERT INTO netstats_buckets (
                        section, iface, uid, set_type, tag, bucket_start_epoch,
                        bucket_duration_s, rx_bytes, rx_packets, tx_bytes, tx_packets, ops, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(section, iface, uid, set_type, tag, bucket_start_epoch)
                    DO UPDATE SET
                        bucket_duration_s = excluded.bucket_duration_s,
                        rx_bytes = excluded.rx_bytes,
                        rx_packets = excluded.rx_packets,
                        tx_bytes = excluded.tx_bytes,
                        tx_packets = excluded.tx_packets,
                        ops = excluded.ops,
                        updated_at = excluded.updated_at
                    """,
                    [
                        (
                            b.section,
                            b.iface,
                            b.uid,
                            b.set_type,
                            b.tag,
                            b.bucket_start_epoch,
                            b.bucket_duration_s,
                            b.rx_bytes,
                            b.rx_packets,
                            b.tx_bytes,
                            b.tx_packets,
                            b.ops,
                            snapshot.timestamp,
                        )
                        for b in snapshot.netstats_buckets
                    ],
                )

            if snapshot.traffic_deltas:
                cur.executemany(
                    """
                    INSERT INTO traffic_deltas (
                        ts, uid, primary_label, category, set_type,
                        wakefulness, rx_bytes_delta, tx_bytes_delta, is_standby_leak
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            d.timestamp,
                            d.uid,
                            d.primary_label,
                            d.category,
                            d.set_type,
                            d.wakefulness,
                            d.rx_bytes_delta,
                            d.tx_bytes_delta,
                            1 if d.is_standby_leak else 0,
                        )
                        for d in snapshot.traffic_deltas
                    ],
                )

            if snapshot.sockets:
                cur.executemany(
                    """
                    INSERT INTO socket_observations (
                        ts, proto, local_ip, local_port, remote_ip, remote_port,
                        state, uid, primary_label, category, scope, rdns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            snapshot.timestamp,
                            s.proto,
                            s.local_ip,
                            s.local_port,
                            s.remote_ip,
                            s.remote_port,
                            s.state,
                            s.uid,
                            s.primary_label,
                            s.category,
                            s.scope,
                            s.rdns,
                        )
                        for s in snapshot.sockets
                    ],
                )

            if snapshot.vitals is not None:
                v = snapshot.vitals
                cur.execute(
                    """
                    INSERT INTO system_vitals (
                        ts, wakefulness, cpu_percent, iowait_percent, cpu_cores,
                        load_1m, load_5m, load_15m,
                        mem_total_kb, mem_available_kb, mem_used_kb, mem_used_percent,
                        swap_total_kb, swap_used_kb,
                        disk_total_kb, disk_used_kb, disk_avail_kb, disk_used_percent,
                        net_iface, net_rx_bps, net_tx_bps
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        snapshot.timestamp,
                        snapshot.power.wakefulness,
                        v.cpu_percent,
                        v.iowait_percent,
                        v.cpu_cores,
                        v.load_1m,
                        v.load_5m,
                        v.load_15m,
                        v.mem_total_kb,
                        v.mem_available_kb,
                        v.mem_used_kb,
                        v.mem_used_percent,
                        v.swap_total_kb,
                        v.swap_used_kb,
                        v.disk_total_kb,
                        v.disk_used_kb,
                        v.disk_avail_kb,
                        v.disk_used_percent,
                        v.net_iface,
                        v.net_rx_bps,
                        v.net_tx_bps,
                    ),
                )

            self._conn.commit()

        # Opportunistically prune once per hour
        if (self.retention_days > 0 or self.rollup_retention_days > 0) and (
            snapshot.timestamp - self._last_prune
        ) >= 3600:
            self.prune_old_data(now=snapshot.timestamp)

    def on_audit(self, report: PrivacyAuditReport) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO privacy_audits (ts, tv_host, report_json) VALUES (?, ?, ?)",
                (report.timestamp, report.tv_host, json.dumps(report.to_dict())),
            )
            dev = report.device
            dev_key = f"{dev.manufacturer}:{dev.device}:{dev.board}" if dev.device else report.tv_host
            self._conn.execute(
                """
                INSERT INTO devices (
                    device_key, tv_host, manufacturer, model, device, board,
                    android_release, build_id, last_seen_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_key) DO UPDATE SET
                    tv_host = excluded.tv_host,
                    manufacturer = excluded.manufacturer,
                    model = excluded.model,
                    device = excluded.device,
                    board = excluded.board,
                    android_release = excluded.android_release,
                    build_id = excluded.build_id,
                    last_seen_ts = excluded.last_seen_ts
                """,
                (
                    dev_key,
                    report.tv_host,
                    dev.manufacturer,
                    dev.model,
                    dev.device,
                    dev.board,
                    dev.android_release,
                    dev.build_id,
                    report.timestamp,
                ),
            )
            self._conn.commit()

    def record_dns_events(self, events: list[DnsEvent]) -> None:
        """Persist passive DNS lookup/resolution records for IP-to-domain correlation."""
        if not events:
            return
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO dns_events (
                    ts, client_ip, domain, qtype, resolved_ip, status, domain_category
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        e.timestamp,
                        e.client_ip,
                        e.domain,
                        e.qtype,
                        e.resolved_ip,
                        e.status,
                        e.domain_category,
                    )
                    for e in events
                ],
            )
            self._conn.commit()

    def prune_old_data(
        self,
        *,
        now: float | None = None,
        retention_days: int | None = None,
        rollup_retention_days: int | None = None,
    ) -> dict[str, int]:
        """Delete raw samples older than retention_days and rollups/audits older than rollup_retention_days.

        Preserves uid_catalog, devices, and at least the most recent privacy_audits row.
        """
        days = self.retention_days if retention_days is None else retention_days
        rollup_days = (
            self.rollup_retention_days if rollup_retention_days is None else rollup_retention_days
        )
        if days <= 0 and rollup_days <= 0:
            return {}
        ref = time.time() if now is None else now
        deleted: dict[str, int] = {}
        with self._lock:
            if days > 0:
                cutoff = ref - (days * 86400)
                for table in ("power_samples", "traffic_deltas", "socket_observations", "dns_events", "system_vitals"):
                    cur = self._conn.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))
                    deleted[table] = cur.rowcount
            if rollup_days > 0:
                rollup_cutoff = ref - (rollup_days * 86400)
                cur = self._conn.execute(
                    "DELETE FROM netstats_buckets WHERE bucket_start_epoch < ?",
                    (int(rollup_cutoff),),
                )
                deleted["netstats_buckets"] = cur.rowcount
                # Keep at least the single most recent privacy audit so the UI always has latest posture
                cur = self._conn.execute(
                    """
                    DELETE FROM privacy_audits
                    WHERE ts < ?
                      AND id NOT IN (SELECT id FROM privacy_audits ORDER BY ts DESC LIMIT 1)
                    """,
                    (rollup_cutoff,),
                )
                deleted["privacy_audits"] = cur.rowcount
            self._conn.commit()
            self._last_prune = ref
        return deleted

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class TelemetryRepository:
    """Read-only query interface over the SQLite telemetry database.

    Shared by CLI reports, the Basic Web Dashboard adapter, and future consumers (MCP, etc.).
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def _open(self) -> sqlite3.Connection:
        if not self.path.is_file():
            # Ensure schema exists even if opened before first write
            sink = SqliteSink(self.path)
            sink.close()
        return _connect(self.path)

    def get_latest_status(self) -> dict[str, Any] | None:
        conn = self._open()
        try:
            row = conn.execute(
                "SELECT * FROM power_samples ORDER BY ts DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def get_devices(self) -> list[dict[str, Any]]:
        conn = self._open()
        try:
            rows = conn.execute("SELECT * FROM devices ORDER BY last_seen_ts DESC").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_installed_packages(self) -> list[dict[str, Any]]:
        """Return installed package names expanded from uid_catalog."""
        conn = self._open()
        try:
            rows = conn.execute(
                "SELECT uid, primary_label, category, packages_json FROM uid_catalog ORDER BY uid ASC"
            ).fetchall()
            result: list[dict[str, Any]] = []
            for r in rows:
                try:
                    pkgs = json.loads(r["packages_json"] or "[]")
                except json.JSONDecodeError:
                    pkgs = []
                for pkg in pkgs:
                    result.append(
                        {
                            "package": str(pkg),
                            "uid": int(r["uid"]),
                            "category": str(r["category"]),
                            "primary_label": str(r["primary_label"]),
                        }
                    )
            return result
        finally:
            conn.close()

    def get_top_talkers(
        self,
        *,
        hours: float = 24.0,
        category: str | None = None,
        source: str = "auto",
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Return top UIDs by TX/RX bytes over the requested lookback window.

        Uses real-time `traffic_deltas` if available, or falls back to `netstats_buckets`
        so the dashboard immediately shows 24h history even on the very first poll!
        """
        ref = time.time() if now is None else now
        since = ref - (hours * 3600.0)
        conn = self._open()
        try:
            use_deltas = source == "deltas"
            if source == "auto":
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM traffic_deltas WHERE ts >= ?", (since,)
                ).fetchone()[0]
                use_deltas = cnt > 0

            if use_deltas:
                params: list[Any] = [since]
                cat_sql = ""
                if category:
                    cat_sql = "AND category = ?"
                    params.append(category)
                rows = conn.execute(
                    f"""
                    SELECT
                        uid,
                        primary_label,
                        category,
                        SUM(rx_bytes_delta) AS rx_bytes,
                        SUM(tx_bytes_delta) AS tx_bytes,
                        SUM(CASE WHEN is_standby_leak = 1 THEN tx_bytes_delta ELSE 0 END) AS standby_tx_bytes,
                        SUM(CASE WHEN is_standby_leak = 1 THEN 1 ELSE 0 END) AS standby_leak_events
                    FROM traffic_deltas
                    WHERE ts >= ? {cat_sql}
                    GROUP BY uid, primary_label, category
                    ORDER BY tx_bytes DESC, rx_bytes DESC
                    """,
                    params,
                ).fetchall()
                return [dict(r) for r in rows]

            # Fallback to Android's persisted 2-hour netstats buckets
            max_bucket_row = conn.execute(
                "SELECT MAX(bucket_start_epoch) AS m FROM netstats_buckets WHERE section = 'uid'"
            ).fetchone()
            max_epoch = max_bucket_row["m"] if max_bucket_row and max_bucket_row["m"] else 0
            bucket_since = max(0, max_epoch - int(hours * 3600))
            params = [bucket_since]
            cat_sql = ""
            if category:
                cat_sql = "AND COALESCE(c.category, 'unknown') = ?"
                params.append(category)
            rows = conn.execute(
                f"""
                SELECT
                    b.uid AS uid,
                    COALESCE(c.primary_label, 'uid_' || b.uid) AS primary_label,
                    COALESCE(c.category, 'unknown') AS category,
                    SUM(b.rx_bytes) AS rx_bytes,
                    SUM(b.tx_bytes) AS tx_bytes,
                    0 AS standby_tx_bytes,
                    0 AS standby_leak_events
                FROM netstats_buckets b
                LEFT JOIN uid_catalog c ON c.uid = b.uid
                WHERE b.section = 'uid' AND b.bucket_start_epoch >= ? {cat_sql}
                GROUP BY b.uid
                ORDER BY tx_bytes DESC, rx_bytes DESC
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_standby_leaks(
        self, *, hours: float = 24.0, now: float | None = None
    ) -> list[dict[str, Any]]:
        ref = time.time() if now is None else now
        since = ref - (hours * 3600.0)
        conn = self._open()
        try:
            rows = conn.execute(
                """
                SELECT
                    uid,
                    primary_label,
                    category,
                    SUM(tx_bytes_delta) AS standby_tx_bytes,
                    SUM(rx_bytes_delta) AS standby_rx_bytes,
                    COUNT(*) AS leak_events,
                    MAX(ts) AS last_seen_ts
                FROM traffic_deltas
                WHERE is_standby_leak = 1 AND ts >= ?
                GROUP BY uid, primary_label, category
                ORDER BY standby_tx_bytes DESC
                """,
                (since,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_active_sockets(
        self,
        *,
        include_listen: bool = False,
        wan_only: bool = False,
    ) -> list[dict[str, Any]]:
        conn = self._open()
        try:
            latest = conn.execute("SELECT MAX(ts) AS m FROM socket_observations").fetchone()
            if not latest or latest["m"] is None:
                return []
            latest_ts = float(latest["m"])
            if include_listen:
                rows = conn.execute(
                    "SELECT * FROM socket_observations WHERE ts = ? ORDER BY scope, uid, remote_port",
                    (latest_ts,),
                ).fetchall()
            elif wan_only:
                rows = conn.execute(
                    """
                    SELECT * FROM socket_observations
                    WHERE ts = ? AND scope IN ('dns_bypass', 'wan_https', 'wan_other')
                    ORDER BY
                        CASE scope
                            WHEN 'dns_bypass' THEN 0
                            WHEN 'wan_https' THEN 1
                            ELSE 2
                        END,
                        uid, remote_port
                    """,
                    (latest_ts,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM socket_observations
                    WHERE ts = ? AND scope != 'listen'
                    ORDER BY
                        CASE scope
                            WHEN 'dns_bypass' THEN 0
                            WHEN 'wan_https' THEN 1
                            WHEN 'wan_other' THEN 2
                            WHEN 'lan' THEN 3
                            ELSE 4
                        END,
                        uid, remote_port
                    """,
                    (latest_ts,),
                ).fetchall()

            # Build IP -> (most recent domain, domain_category) lookup from dns_events (last 24h)
            dns_map: dict[str, tuple[str, str]] = {}
            dns_rows = conn.execute(
                """
                SELECT resolved_ip, domain, domain_category
                FROM dns_events
                WHERE resolved_ip != '' AND ts >= ?
                ORDER BY ts ASC
                """,
                (latest_ts - 86400.0,),
            ).fetchall()
            for dr in dns_rows:
                dns_map[dr["resolved_ip"]] = (dr["domain"], dr["domain_category"])

            enriched: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                matched_domain, dom_cat = dns_map.get(item["remote_ip"], ("", ""))
                item["matched_domain"] = matched_domain
                item["domain_category"] = dom_cat
                item["ip_owner"] = classify_ip_owner(
                    item["remote_ip"], item.get("rdns", ""), matched_domain
                )
                enriched.append(item)
            return enriched
        finally:
            conn.close()

    def get_dns_summary(
        self,
        *,
        hours: float = 24.0,
        category: str | None = None,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        ref = time.time() if now is None else now
        since = ref - (hours * 3600.0)
        conn = self._open()
        try:
            params: list[Any] = [since]
            cat_sql = ""
            if category:
                cat_sql = "AND domain_category = ?"
                params.append(category)
            rows = conn.execute(
                f"""
                SELECT
                    domain,
                    domain_category,
                    COUNT(*) AS query_count,
                    COUNT(DISTINCT CASE WHEN resolved_ip != '' THEN resolved_ip END) AS unique_ips,
                    MAX(ts) AS last_seen_ts,
                    MAX(status) AS last_status
                FROM dns_events
                WHERE ts >= ? {cat_sql}
                GROUP BY domain, domain_category
                ORDER BY
                    CASE domain_category
                        WHEN 'acr_tracker' THEN 0
                        WHEN 'hisense_vidaa' THEN 1
                        ELSE 2
                    END,
                    query_count DESC
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_recent_dns_events(
        self, *, hours: float = 24.0, limit: int = 100, now: float | None = None
    ) -> list[dict[str, Any]]:
        ref = time.time() if now is None else now
        since = ref - (hours * 3600.0)
        conn = self._open()
        try:
            rows = conn.execute(
                """
                SELECT ts, client_ip, domain, qtype, resolved_ip, status, domain_category
                FROM dns_events
                WHERE ts >= ?
                ORDER BY ts DESC
                LIMIT ?
                """,
                (since, limit),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_insights(
        self, *, hours: float = 24.0, now: float | None = None
    ) -> list[dict[str, Any]]:
        insights = evaluate_insights(
            status=self.get_latest_status(),
            talkers=self.get_top_talkers(hours=hours, now=now),
            standby_leaks=self.get_standby_leaks(hours=hours, now=now),
            sockets=self.get_active_sockets(include_listen=False),
            audit=self.get_latest_audit(),
            dns_summary=self.get_dns_summary(hours=hours, now=now),
            power_history=self.get_power_history(hours=hours, now=now),
            hours=hours,
        )
        return [i.to_dict() for i in insights]

    def get_latest_audit(self) -> dict[str, Any] | None:
        conn = self._open()
        try:
            row = conn.execute(
                "SELECT ts, tv_host, report_json FROM privacy_audits ORDER BY ts DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            return json.loads(row["report_json"])
        finally:
            conn.close()

    def get_traffic_timeseries(
        self, *, hours: float = 24.0, now: float | None = None
    ) -> list[dict[str, Any]]:
        """Return hourly aggregate XT buckets (bytes + packet counts) for plotting."""
        conn = self._open()
        try:
            max_row = conn.execute(
                "SELECT MAX(bucket_start_epoch) AS m FROM netstats_buckets WHERE section = 'xt'"
            ).fetchone()
            max_epoch = max_row["m"] if max_row and max_row["m"] else 0
            since_epoch = max(0, max_epoch - int(hours * 3600))
            rows = conn.execute(
                """
                SELECT
                    bucket_start_epoch,
                    SUM(rx_bytes) AS rx_bytes,
                    SUM(tx_bytes) AS tx_bytes,
                    SUM(rx_packets) AS rx_packets,
                    SUM(tx_packets) AS tx_packets
                FROM netstats_buckets
                WHERE section = 'xt' AND bucket_start_epoch >= ?
                GROUP BY bucket_start_epoch
                ORDER BY bucket_start_epoch ASC
                """,
                (since_epoch,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_uid_tx_series(
        self, *, hours: float = 24.0
    ) -> dict[int, list[int]]:
        """Return ordered per-UID TX byte bucket lists for inline sparklines."""
        conn = self._open()
        try:
            max_row = conn.execute(
                "SELECT MAX(bucket_start_epoch) AS m FROM netstats_buckets WHERE section = 'uid'"
            ).fetchone()
            max_epoch = max_row["m"] if max_row and max_row["m"] else 0
            if not max_epoch:
                return {}
            since_epoch = max(0, max_epoch - int(hours * 3600))
            # Build uniform bucket axis so sparklines align across UIDs
            epochs = [
                r["bucket_start_epoch"]
                for r in conn.execute(
                    """
                    SELECT DISTINCT bucket_start_epoch
                    FROM netstats_buckets
                    WHERE section = 'uid' AND bucket_start_epoch >= ?
                    ORDER BY bucket_start_epoch ASC
                    """,
                    (since_epoch,),
                ).fetchall()
            ]
            if not epochs:
                return {}
            rows = conn.execute(
                """
                SELECT uid, bucket_start_epoch, SUM(tx_bytes) AS tx_bytes
                FROM netstats_buckets
                WHERE section = 'uid' AND bucket_start_epoch >= ?
                GROUP BY uid, bucket_start_epoch
                """,
                (since_epoch,),
            ).fetchall()
            by_uid_epoch: dict[int, dict[int, int]] = {}
            for r in rows:
                by_uid_epoch.setdefault(int(r["uid"]), {})[int(r["bucket_start_epoch"])] = int(
                    r["tx_bytes"] or 0
                )
            return {
                uid: [em.get(ep, 0) for ep in epochs]
                for uid, em in by_uid_epoch.items()
            }
        finally:
            conn.close()

    def get_power_history(self, *, hours: float = 24.0, now: float | None = None) -> list[dict[str, Any]]:
        ref = time.time() if now is None else now
        since = ref - (hours * 3600.0)
        conn = self._open()
        try:
            rows = conn.execute(
                """
                SELECT ts, adb_connected, wakefulness, active_package, poll_duration_ms
                FROM power_samples
                WHERE ts >= ?
                ORDER BY ts ASC
                """,
                (since,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_vitals_history(
        self,
        *,
        hours: float = 24.0,
        max_points: int = 180,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Return latest TV hardware vitals + downsampled time series (<= max_points)."""
        ref = time.time() if now is None else now
        since = ref - (hours * 3600.0)
        conn = self._open()
        try:
            latest_row = conn.execute(
                "SELECT * FROM system_vitals ORDER BY ts DESC LIMIT 1"
            ).fetchone()
            rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT
                        ts, wakefulness, cpu_percent, iowait_percent, cpu_cores,
                        load_1m, load_5m, load_15m,
                        mem_total_kb, mem_available_kb, mem_used_kb, mem_used_percent,
                        swap_total_kb, swap_used_kb,
                        disk_total_kb, disk_used_kb, disk_avail_kb, disk_used_percent,
                        net_iface, net_rx_bps, net_tx_bps
                    FROM system_vitals
                    WHERE ts >= ?
                    ORDER BY ts ASC
                    """,
                    (since,),
                ).fetchall()
            ]
        finally:
            conn.close()

        # Server-side bucket averaging when sample count exceeds max_points (e.g. 7d window)
        if len(rows) > max_points and max_points > 1:
            stride = len(rows) / max_points
            downsampled: list[dict[str, Any]] = []
            for idx in range(max_points):
                lo = int(idx * stride)
                hi = max(lo + 1, int((idx + 1) * stride))
                chunk = rows[lo:hi]
                if not chunk:
                    continue
                cpu_vals = [float(c["cpu_percent"]) for c in chunk if c["cpu_percent"] is not None]
                io_vals = [float(c["iowait_percent"]) for c in chunk if c["iowait_percent"] is not None]
                last = chunk[-1]
                downsampled.append(
                    {
                        "ts": round(sum(float(c["ts"]) for c in chunk) / len(chunk), 1),
                        "wakefulness": last["wakefulness"],
                        "cpu_percent": round(sum(cpu_vals) / len(cpu_vals), 1) if cpu_vals else None,
                        "iowait_percent": round(sum(io_vals) / len(io_vals), 1) if io_vals else None,
                        "cpu_cores": last["cpu_cores"],
                        "load_1m": round(sum(float(c["load_1m"]) for c in chunk) / len(chunk), 2),
                        "load_5m": last["load_5m"],
                        "load_15m": last["load_15m"],
                        "mem_total_kb": last["mem_total_kb"],
                        "mem_available_kb": int(
                            sum(int(c["mem_available_kb"]) for c in chunk) / len(chunk)
                        ),
                        "mem_used_kb": int(sum(int(c["mem_used_kb"]) for c in chunk) / len(chunk)),
                        "mem_used_percent": round(
                            sum(float(c["mem_used_percent"]) for c in chunk) / len(chunk), 1
                        ),
                        "swap_total_kb": last["swap_total_kb"],
                        "swap_used_kb": last["swap_used_kb"],
                        "disk_total_kb": last["disk_total_kb"],
                        "disk_used_kb": last["disk_used_kb"],
                        "disk_avail_kb": last["disk_avail_kb"],
                        "disk_used_percent": round(
                            sum(float(c["disk_used_percent"]) for c in chunk) / len(chunk), 1
                        ),
                        "net_iface": last["net_iface"],
                        "net_rx_bps": round(sum(float(c["net_rx_bps"]) for c in chunk) / len(chunk), 1),
                        "net_tx_bps": round(sum(float(c["net_tx_bps"]) for c in chunk) / len(chunk), 1),
                    }
                )
            series = downsampled
        else:
            series = rows

        return {
            "latest": dict(latest_row) if latest_row else None,
            "series": series,
            "raw_count": len(rows),
        }
