"""Prometheus TelemetrySink adapter exposing bounded-cardinality metrics on /metrics."""

from __future__ import annotations

import logging
from collections import Counter as PyCounter
from collections import defaultdict
from http.server import HTTPServer
from threading import Thread

from prometheus_client import CollectorRegistry, Counter, Gauge, generate_latest, start_http_server

from hisense_spy.analysis.insights import AlertInsight
from hisense_spy.models import DnsEvent, PrivacyAuditReport, TelemetrySnapshot

logger = logging.getLogger("hisense_spy.adapters.prometheus")


class PrometheusSink:
    """Consumes TelemetrySnapshot and PrivacyAuditReport objects and exposes Prometheus metrics.

    Labels are strictly bounded (uid, package_group, category, wakefulness, proto, scope) —
    raw remote IP addresses are intentionally never used as Prometheus labels to prevent
    cardinality explosion.
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = 9108,
        registry: CollectorRegistry | None = None,
        start_server: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.registry = registry if registry is not None else CollectorRegistry()
        self._server: HTTPServer | None = None
        self._thread: Thread | None = None

        self.tv_up = Gauge(
            "hisense_tv_up",
            "1 if ADB polling succeeded on the last tick, 0 otherwise",
            registry=self.registry,
        )
        self.cast_reachable = Gauge(
            "hisense_tv_cast_reachable",
            "1 if Cast/DIAL port 8008 is reachable, 0 otherwise",
            registry=self.registry,
        )
        self.wakefulness = Gauge(
            "hisense_tv_wakefulness",
            "TV power state: 1=Awake, 0.5=Dozing/Dreaming, 0=Asleep, -1=Unknown",
            registry=self.registry,
        )
        self.poll_duration = Gauge(
            "hisense_tv_poll_duration_seconds",
            "Duration of the most recent telemetry poll cycle in seconds",
            registry=self.registry,
        )
        self.uid_rx_bytes_total = Counter(
            "hisense_tv_uid_rx_bytes",
            "Cumulative received bytes per UID observed by collector deltas",
            ["uid", "package_group", "category", "wakefulness"],
            registry=self.registry,
        )
        self.uid_tx_bytes_total = Counter(
            "hisense_tv_uid_tx_bytes",
            "Cumulative transmitted bytes per UID observed by collector deltas",
            ["uid", "package_group", "category", "wakefulness"],
            registry=self.registry,
        )
        self.standby_tx_bytes_total = Counter(
            "hisense_tv_standby_tx_bytes",
            "Cumulative transmitted bytes while TV wakefulness is not Awake (standby leaks)",
            ["uid", "package_group", "category"],
            registry=self.registry,
        )
        self.uid_window_rx_bytes = Gauge(
            "hisense_tv_uid_window_rx_bytes",
            "Total RX bytes in Android netstats UID bucket window",
            ["uid", "package_group", "category"],
            registry=self.registry,
        )
        self.uid_window_tx_bytes = Gauge(
            "hisense_tv_uid_window_tx_bytes",
            "Total TX bytes in Android netstats UID bucket window",
            ["uid", "package_group", "category"],
            registry=self.registry,
        )
        self.active_sockets = Gauge(
            "hisense_tv_active_sockets",
            "Count of active non-listening sockets grouped by UID, protocol, and destination scope",
            ["uid", "package_group", "category", "proto", "scope"],
            registry=self.registry,
        )
        self.dns_bypass_sockets = Gauge(
            "hisense_tv_dns_bypass_sockets",
            "Count of active sockets contacting public DNS resolvers directly",
            ["uid", "package_group"],
            registry=self.registry,
        )
        self.privacy_flag = Gauge(
            "hisense_tv_privacy_flag",
            "Privacy audit flag risk score (high=3, medium=2, info=1, low=0)",
            ["namespace", "flag", "risk"],
            registry=self.registry,
        )
        self.vendor_packages_total = Gauge(
            "hisense_tv_vendor_packages_total",
            "Total installed Hisense/VIDAA/MediaTek packages",
            registry=self.registry,
        )
        self.running_vendor_services_total = Gauge(
            "hisense_tv_running_vendor_services_total",
            "Count of active vendor/Google TV services from dumpsys activity services",
            registry=self.registry,
        )
        self.scheduled_jobs_total = Gauge(
            "hisense_tv_scheduled_jobs_total",
            "Count of scheduled background jobs from dumpsys jobscheduler",
            registry=self.registry,
        )
        self.dns_queries_total = Counter(
            "hisense_tv_dns_queries",
            "Passive DNS queries observed from the TV grouped by bounded domain category and qtype",
            ["domain_category", "qtype"],
            registry=self.registry,
        )
        self.active_alerts = Gauge(
            "hisense_tv_active_alerts",
            "Active actionable privacy/standby alert insights (1=active)",
            ["alert_id", "severity", "category"],
            registry=self.registry,
        )
        self.cpu_percent = Gauge(
            "hisense_tv_cpu_percent",
            "Hisense TV aggregate CPU utilization percentage",
            registry=self.registry,
        )
        self.memory_used_percent = Gauge(
            "hisense_tv_memory_used_percent",
            "Hisense TV RAM utilization percentage",
            registry=self.registry,
        )
        self.memory_available_bytes = Gauge(
            "hisense_tv_memory_available_bytes",
            "Hisense TV MemAvailable bytes",
            registry=self.registry,
        )
        self.disk_used_percent = Gauge(
            "hisense_tv_disk_used_percent",
            "Hisense TV /data storage utilization percentage",
            registry=self.registry,
        )
        self.net_rx_bps = Gauge(
            "hisense_tv_net_rx_bytes_per_sec",
            "Hisense TV primary network interface receive throughput (bytes/sec)",
            registry=self.registry,
        )
        self.net_tx_bps = Gauge(
            "hisense_tv_net_tx_bytes_per_sec",
            "Hisense TV primary network interface transmit throughput (bytes/sec)",
            registry=self.registry,
        )

        # Keep last known UID -> (primary_label, category) for netstats window gauges
        self._uid_labels: dict[int, tuple[str, str]] = {}

        if start_server:
            server, thread = start_http_server(self.port, addr=self.host, registry=self.registry)
            self._server = server
            self._thread = thread
            logger.info("Prometheus exporter listening on http://%s:%d/metrics", self.host, self.port)

    def render_metrics(self) -> str:
        """Render the Prometheus text exposition payload."""
        return generate_latest(self.registry).decode("utf-8")

    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        self.tv_up.set(1.0 if snapshot.adb_connected else 0.0)
        if snapshot.cast_reachable is not None:
            self.cast_reachable.set(1.0 if snapshot.cast_reachable else 0.0)
        self.poll_duration.set(snapshot.poll_duration_ms / 1000.0)

        if not snapshot.adb_connected:
            return

        self.wakefulness.set(snapshot.power.numeric_value)

        if snapshot.vitals is not None:
            v = snapshot.vitals
            if v.cpu_percent is not None:
                self.cpu_percent.set(v.cpu_percent)
            if v.mem_total_kb > 0:
                self.memory_used_percent.set(v.mem_used_percent)
                self.memory_available_bytes.set(v.mem_available_kb * 1024)
            if v.disk_total_kb > 0:
                self.disk_used_percent.set(v.disk_used_percent)
            self.net_rx_bps.set(v.net_rx_bps)
            self.net_tx_bps.set(v.net_tx_bps)

        for ident in snapshot.uid_catalog:
            self._uid_labels[ident.uid] = (ident.primary_label, ident.category)

        # Update real-time delta counters
        for d in snapshot.traffic_deltas:
            self._uid_labels[d.uid] = (d.primary_label, d.category)
            uid_s = str(d.uid)
            if d.rx_bytes_delta > 0:
                self.uid_rx_bytes_total.labels(
                    uid=uid_s,
                    package_group=d.primary_label,
                    category=d.category,
                    wakefulness=d.wakefulness,
                ).inc(d.rx_bytes_delta)
            if d.tx_bytes_delta > 0:
                self.uid_tx_bytes_total.labels(
                    uid=uid_s,
                    package_group=d.primary_label,
                    category=d.category,
                    wakefulness=d.wakefulness,
                ).inc(d.tx_bytes_delta)
            if d.is_standby_leak and d.tx_bytes_delta > 0:
                self.standby_tx_bytes_total.labels(
                    uid=uid_s,
                    package_group=d.primary_label,
                    category=d.category,
                ).inc(d.tx_bytes_delta)

        # Update per-UID netstats window gauges
        window_totals: dict[int, list[int]] = defaultdict(lambda: [0, 0])
        for b in snapshot.netstats_buckets:
            if b.section == "uid":
                window_totals[b.uid][0] += b.rx_bytes
                window_totals[b.uid][1] += b.tx_bytes
        if window_totals:
            self.uid_window_rx_bytes.clear()
            self.uid_window_tx_bytes.clear()
            for uid, (rx_b, tx_b) in window_totals.items():
                pkg_grp, cat = self._uid_labels.get(uid, (f"uid_{uid}", "unknown"))
                self.uid_window_rx_bytes.labels(
                    uid=str(uid), package_group=pkg_grp, category=cat
                ).set(rx_b)
                self.uid_window_tx_bytes.labels(
                    uid=str(uid), package_group=pkg_grp, category=cat
                ).set(tx_b)

        # Update bounded-cardinality socket counts (never label with remote IP!)
        self.active_sockets.clear()
        self.dns_bypass_sockets.clear()
        sock_counts: PyCounter[tuple[str, str, str, str, str]] = PyCounter()
        dns_counts: PyCounter[tuple[str, str]] = PyCounter()
        for s in snapshot.sockets:
            if s.scope == "listen":
                continue
            self._uid_labels.setdefault(s.uid, (s.primary_label or f"uid_{s.uid}", s.category))
            pkg_grp = s.primary_label or f"uid_{s.uid}"
            sock_counts[(str(s.uid), pkg_grp, s.category, s.proto, s.scope)] += 1
            if s.scope == "dns_bypass":
                dns_counts[(str(s.uid), pkg_grp)] += 1

        for (uid_s, pkg_grp, cat, proto, scope), cnt in sock_counts.items():
            self.active_sockets.labels(
                uid=uid_s, package_group=pkg_grp, category=cat, proto=proto, scope=scope
            ).set(cnt)

        for (uid_s, pkg_grp), cnt in dns_counts.items():
            self.dns_bypass_sockets.labels(uid=uid_s, package_group=pkg_grp).set(cnt)

    def on_audit(self, report: PrivacyAuditReport) -> None:
        risk_scores = {"low": 0.0, "info": 1.0, "medium": 2.0, "high": 3.0}
        self.privacy_flag.clear()
        for f in report.flags:
            self.privacy_flag.labels(
                namespace=f.namespace, flag=f.key, risk=f.risk
            ).set(risk_scores.get(f.risk, 1.0))

        self.vendor_packages_total.set(len(report.vendor_packages))
        self.running_vendor_services_total.set(len(report.running_vendor_services))
        self.scheduled_jobs_total.set(len(report.scheduled_jobs))

    def record_dns_events(self, events: list[DnsEvent]) -> None:
        """Increment bounded-cardinality DNS query counters (never raw domains as labels)."""
        for e in events:
            self.dns_queries_total.labels(
                domain_category=e.domain_category or "other",
                qtype=e.qtype or "UNKNOWN",
            ).inc()

    def update_insights(self, insights: list[AlertInsight]) -> None:
        """Export active actionable insights for Grafana panels and Alertmanager rules."""
        self.active_alerts.clear()
        for ins in insights:
            self.active_alerts.labels(
                alert_id=ins.id,
                severity=ins.severity,
                category=ins.category,
            ).set(1.0)

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
