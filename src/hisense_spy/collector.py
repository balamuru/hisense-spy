"""Tiered passive telemetry CollectorEngine with isolated sink fan-out and reconnect backoff."""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Sequence

from hisense_spy.analysis.audit import build_privacy_audit
from hisense_spy.analysis.catalog import UidCatalog
from hisense_spy.analysis.deltas import DeltaTracker
from hisense_spy.analysis.endpoints import RdnsResolver, enrich_sockets
from hisense_spy.config import Settings
from hisense_spy.discovery import (
    DeviceStateStore,
    DiscoveredTv,
    DiscoveryError,
    resolve_tv_host,
)
from hisense_spy.models import (
    ConnectivityInfo,
    DeviceInfo,
    PrivacyAuditReport,
    SocketFlow,
    TelemetrySnapshot,
)
from hisense_spy.parsers import (
    VitalsTracker,
    parse_activity_services,
    parse_activity_top,
    parse_appops_query,
    parse_connectivity,
    parse_jobscheduler,
    parse_media_sessions,
    parse_meminfo_by_package,
    parse_netstats_checkin,
    parse_package_names,
    parse_packages,
    parse_power,
    parse_proc_net,
    parse_settings,
    parse_usagestats_by_package,
)
from hisense_spy.sinks.base import TelemetrySink
from hisense_spy.transport.base import Transport, TransportError
from hisense_spy.transport.cast import CastDialClient

logger = logging.getLogger("hisense_spy.collector")


class CollectorEngine:
    """Polls the TV read-only and fans snapshots/audits out to pluggable sinks."""

    def __init__(
        self,
        transport: Transport,
        settings: Settings,
        *,
        sinks: Sequence[TelemetrySink] = (),
        cast_client: CastDialClient | None = None,
        rdns: RdnsResolver | None = None,
        state_store: DeviceStateStore | None = None,
        discover_fn: Callable[[], list[DiscoveredTv]] | None = None,
    ) -> None:
        self.transport = transport
        self.settings = settings
        self._sinks: list[TelemetrySink] = list(sinks)
        self.cast_client = cast_client
        self.rdns = rdns or RdnsResolver(
            enabled=settings.enable_rdns, timeout_sec=settings.rdns_timeout_sec
        )
        self._state_store = state_store or DeviceStateStore(settings.device_state_path)
        self._discover_fn = discover_fn
        # Track the active resolved TV IP (differs from settings.tv_host when TV_HOST=auto)
        serial_host = transport.serial.rsplit(":", 1)[0] if ":" in transport.serial else settings.tv_host
        self._active_tv_host: str = serial_host if serial_host and serial_host != "auto" else settings.tv_host
        self.catalog = UidCatalog()
        self.delta_tracker = DeltaTracker()
        self.vitals_tracker = VitalsTracker()
        self._device_info: DeviceInfo | None = None
        self._last_slow_ts: float = 0.0
        self._last_connectivity: ConnectivityInfo | None = None
        self._backoff_sec: float = settings.reconnect_backoff_min_sec
        self._next_reconnect_ts: float = 0.0
        self._stop_event = threading.Event()
        self._latest_snapshot: TelemetrySnapshot | None = None
        self._latest_audit: PrivacyAuditReport | None = None
        self._last_tick_monotonic: float | None = None

    @property
    def last_tick_monotonic(self) -> float | None:
        return self._last_tick_monotonic

    @property
    def latest_snapshot(self) -> TelemetrySnapshot | None:
        return self._latest_snapshot

    @property
    def latest_audit(self) -> PrivacyAuditReport | None:
        return self._latest_audit

    def add_sink(self, sink: TelemetrySink) -> None:
        self._sinks.append(sink)

    def _dispatch_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        self._latest_snapshot = snapshot
        for sink in self._sinks:
            try:
                sink.on_snapshot(snapshot)
            except Exception:
                logger.exception("Sink %s failed during on_snapshot", type(sink).__name__)

    def _dispatch_audit(self, report: PrivacyAuditReport) -> None:
        self._latest_audit = report
        for sink in self._sinks:
            try:
                sink.on_audit(report)
            except Exception:
                logger.exception("Sink %s failed during on_audit", type(sink).__name__)

    def _try_rediscover_host(self) -> bool:
        """When TV_HOST=auto, probe LAN via SSDP/Cast to recover from DHCP IP changes."""
        if self.settings.tv_host.strip().lower() != "auto":
            return False
        try:
            new_ip, tv = resolve_tv_host(
                self.settings,
                state_store=self._state_store,
                discover_fn=self._discover_fn,
                force_discover=True,
            )
        except DiscoveryError as exc:
            logger.warning("Auto re-discovery did not find a TV: %s", exc)
            return False

        if new_ip and new_ip != self._active_tv_host:
            logger.info(
                "Self-healed TV IP change: %s -> %s (%s)",
                self._active_tv_host,
                new_ip,
                tv.friendly_name if tv else "discovered",
            )
            self._active_tv_host = new_ip
            if hasattr(self.transport, "set_host"):
                self.transport.set_host(new_ip)
            if self.cast_client is not None:
                self.cast_client.host = new_ip
            return True
        return False

    def probe_device(self) -> DeviceInfo:
        """Read static device properties over ADB."""
        if not self.transport.is_connected():
            if not self.transport.connect() and self._try_rediscover_host():
                self.transport.connect()
        manufacturer = self.transport.shell("getprop ro.product.manufacturer").strip()
        model = self.transport.shell("getprop ro.product.model").strip()
        device = self.transport.shell("getprop ro.product.device").strip()
        board = self.transport.shell("getprop ro.product.board").strip()
        release = self.transport.shell("getprop ro.build.version.release").strip()
        sdk_raw = self.transport.shell("getprop ro.build.version.sdk").strip()
        build_id = self.transport.shell("getprop ro.build.display.id").strip()
        info = DeviceInfo(
            manufacturer=manufacturer,
            model=model,
            device=device,
            board=board,
            android_release=release,
            sdk_int=int(sdk_raw) if sdk_raw.isdigit() else 0,
            build_id=build_id,
            tv_host=self._active_tv_host,
            adb_port=self.settings.tv_adb_port,
        )
        self._device_info = info
        return info

    def _collect_sockets(self) -> list[SocketFlow]:
        raw: list[SocketFlow] = []
        for proto in ("tcp", "tcp6", "udp", "udp6"):
            out = self.transport.shell(f"cat /proc/net/{proto}")
            raw.extend(parse_proc_net(out, proto))  # type: ignore[arg-type]
        return enrich_sockets(raw, self.catalog, rdns=self.rdns)

    def _collect_vitals(self, ts: float):
        """Read-only hardware vitals probe (/proc/stat, meminfo, loadavg, df, net/dev)."""
        def _safe_shell(cmd: str) -> str:
            try:
                return self.transport.shell(cmd)
            except TransportError:
                return ""

        return self.vitals_tracker.compute(
            timestamp=ts,
            stat_raw=_safe_shell("cat /proc/stat"),
            meminfo_raw=_safe_shell("cat /proc/meminfo"),
            loadavg_raw=_safe_shell("cat /proc/loadavg"),
            df_raw=_safe_shell("df -k /data"),
            net_dev_raw=_safe_shell("cat /proc/net/dev"),
        )

    def collect_audit(self, *, now: float | None = None, sockets: list[SocketFlow] | None = None) -> PrivacyAuditReport:
        """Run a full passive privacy audit (packages, settings, DNS, appops, services, jobs)."""
        ts = time.time() if now is None else now
        if self._device_info is None:
            self.probe_device()
        assert self._device_info is not None

        pkg_raw = self.transport.shell("pm list packages -U")
        installed_pkgs = parse_packages(pkg_raw)
        self.catalog.update(installed_pkgs)
        installed_names = {p.name for p in installed_pkgs}

        # Read-only package state, RAM & last-used probes for Debloat & Tune
        disabled_pkgs: list[str] = []
        uninstalled_pkgs: list[str] = []
        bg_restricted_pkgs: list[str] = []
        user_pkgs: list[str] = []
        meminfo_by_pkg: dict[str, int] = {}
        usagestats_by_pkg: dict[str, dict[str, object]] = {}
        try:
            disabled_pkgs = parse_package_names(self.transport.shell("pm list packages -d"))
        except TransportError:
            disabled_pkgs = []
        try:
            user_pkgs = parse_package_names(self.transport.shell("pm list packages -3"))
        except TransportError:
            user_pkgs = []
        try:
            all_uninstalled_inc = parse_package_names(self.transport.shell("pm list packages -u"))
            if all_uninstalled_inc:
                uninstalled_pkgs = sorted(set(all_uninstalled_inc) - installed_names)
        except TransportError:
            uninstalled_pkgs = []
        try:
            bg_restricted_pkgs = parse_appops_query(
                self.transport.shell("cmd appops query-op --user 0 RUN_IN_BACKGROUND ignore")
            )
        except TransportError:
            bg_restricted_pkgs = []
        try:
            meminfo_by_pkg = parse_meminfo_by_package(self.transport.shell("dumpsys meminfo"))
        except TransportError:
            meminfo_by_pkg = {}
        try:
            usagestats_by_pkg = parse_usagestats_by_package(
                self.transport.shell("dumpsys usagestats")
            )
        except TransportError:
            usagestats_by_pkg = {}

        global_s = parse_settings(
            self.transport.shell("settings list global"), scrub=self.settings.scrub_pii
        )
        secure_s = parse_settings(
            self.transport.shell("settings list secure"), scrub=self.settings.scrub_pii
        )
        system_s = parse_settings(
            self.transport.shell("settings list system"), scrub=self.settings.scrub_pii
        )
        connectivity = parse_connectivity(self.transport.shell("dumpsys connectivity"))
        self._last_connectivity = connectivity

        sock_list = sockets if sockets is not None else self._collect_sockets()
        usage_pkgs = parse_appops_query(
            self.transport.shell("cmd appops query-op --user 0 GET_USAGE_STATS allow")
        )
        services = parse_activity_services(self.transport.shell("dumpsys activity services"))
        jobs = parse_jobscheduler(
            self.transport.shell("dumpsys jobscheduler"), scrub=self.settings.scrub_pii
        )

        report = build_privacy_audit(
            timestamp=ts,
            tv_host=self._active_tv_host,
            device=self._device_info,
            catalog=self.catalog,
            global_settings=global_s,
            secure_settings=secure_s,
            system_settings=system_s,
            connectivity=connectivity,
            sockets=sock_list,
            usage_stats_packages=usage_pkgs,
            services=services,
            jobs=jobs,
            disabled_packages=disabled_pkgs,
            uninstalled_packages=uninstalled_pkgs,
            bg_restricted_packages=bg_restricted_pkgs,
            user_packages=user_pkgs,
            meminfo_by_pkg=meminfo_by_pkg,
            usagestats_by_pkg=usagestats_by_pkg,
        )
        self._last_slow_ts = ts
        return report

    def refresh_audit_now(self) -> PrivacyAuditReport:
        """Immediately re-run the read-only audit & dispatch to sinks (used after Apply/Undo)."""
        report = self.collect_audit()
        self._dispatch_audit(report)
        return report

    def collect_once(self, *, include_slow: bool | None = None, now: float | None = None) -> TelemetrySnapshot:
        """Execute one poll cycle, update state, and fan out to all sinks."""
        t0 = time.monotonic()
        ts = time.time() if now is None else now

        try:
            if not self.transport.is_connected():
                if ts < self._next_reconnect_ts:
                    raise TransportError("Waiting for reconnect backoff window.")
                ok = self.transport.connect()
                if not ok and self._try_rediscover_host():
                    ok = self.transport.connect()
                if not ok:
                    raise TransportError(f"Unable to connect to ADB at {self.transport.serial}")

            # Ensure package catalog is loaded before first fast tick
            if not self.catalog.all_packages():
                pkg_raw = self.transport.shell("pm list packages -U")
                self.catalog.update(parse_packages(pkg_raw))

            power = parse_power(self.transport.shell("dumpsys power"))
            foreground = parse_activity_top(self.transport.shell("dumpsys activity top"))
            media = tuple(parse_media_sessions(self.transport.shell("dumpsys media_session")))
            buckets = parse_netstats_checkin(self.transport.shell("dumpsys netstats detail --checkin"))
            deltas = self.delta_tracker.compute(
                buckets,
                timestamp=ts,
                wakefulness=power.wakefulness,
                catalog=self.catalog,
            )
            sockets = self._collect_sockets()
            vitals = self._collect_vitals(ts)

            should_run_slow = (
                include_slow
                if include_slow is not None
                else (self._last_slow_ts == 0.0 or (ts - self._last_slow_ts) >= self.settings.poll_slow_sec)
            )
            audit_report: PrivacyAuditReport | None = None
            if should_run_slow:
                audit_report = self.collect_audit(now=ts, sockets=sockets)
                # Refresh socket labels in case packages updated
                sockets = enrich_sockets(sockets, self.catalog, rdns=self.rdns)

            # Reset reconnect backoff on success
            self._backoff_sec = self.settings.reconnect_backoff_min_sec
            self._next_reconnect_ts = 0.0

            duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
            snapshot = TelemetrySnapshot(
                timestamp=ts,
                tv_host=self._active_tv_host,
                adb_connected=True,
                cast_reachable=True,
                poll_duration_ms=duration_ms,
                power=power,
                foreground=foreground,
                media_sessions=media,
                connectivity=self._last_connectivity,
                uid_catalog=self.catalog.all_identities() if should_run_slow else (),
                netstats_buckets=tuple(buckets),
                traffic_deltas=tuple(deltas),
                sockets=tuple(sockets),
                audit=audit_report,
                vitals=vitals,
            )
            self._dispatch_snapshot(snapshot)
            if audit_report is not None:
                self._dispatch_audit(audit_report)
            return snapshot

        except TransportError as exc:
            cast_ok = self.cast_client.is_reachable() if self.cast_client is not None else None
            # Exponential backoff on failure
            self._next_reconnect_ts = ts + self._backoff_sec
            self._backoff_sec = min(self._backoff_sec * 2.0, self.settings.reconnect_backoff_max_sec)
            duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
            logger.warning("TV poll failed (%s); next reconnect in %.1fs", exc, self._next_reconnect_ts - ts)
            snapshot = TelemetrySnapshot(
                timestamp=ts,
                tv_host=self._active_tv_host,
                adb_connected=False,
                cast_reachable=cast_ok,
                error=str(exc),
                poll_duration_ms=duration_ms,
            )
            self._dispatch_snapshot(snapshot)
            return snapshot
        finally:
            self._last_tick_monotonic = time.monotonic()

    def next_poll_interval(self, snapshot: TelemetrySnapshot | None = None) -> float:
        """Return poll interval: gentler cadence while TV is Asleep/Dozing."""
        snap = snapshot if snapshot is not None else self._latest_snapshot
        if snap is not None and snap.adb_connected and snap.power.wakefulness != "Awake":
            return max(self.settings.poll_fast_sec, self.settings.poll_standby_sec)
        return self.settings.poll_fast_sec

    def stop(self) -> None:
        self._stop_event.set()

    def run_forever(self, *, max_ticks: int | None = None) -> None:
        """Continuously poll with adaptive awake/standby intervals until stopped."""
        ticks = 0
        self._stop_event.clear()
        while not self._stop_event.is_set():
            snap: TelemetrySnapshot | None = None
            try:
                snap = self.collect_once()
            except Exception as exc:
                logger.exception("Unexpected error during collector poll cycle; recovering")
                self._last_tick_monotonic = time.monotonic()
                snap = TelemetrySnapshot(
                    timestamp=time.time(),
                    tv_host=self._active_tv_host,
                    adb_connected=False,
                    error=f"Unexpected collector error: {type(exc).__name__}: {exc}",
                )
                try:
                    self._dispatch_snapshot(snap)
                except Exception:
                    logger.exception("Failed dispatching error snapshot")
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                break
            self._stop_event.wait(timeout=self.next_poll_interval(snap))

    def close(self) -> None:
        self.stop()
        self.rdns.close()
        for sink in self._sinks:
            try:
                sink.close()
            except Exception:
                logger.exception("Error closing sink %s", type(sink).__name__)
