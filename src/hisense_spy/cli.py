"""CLI entrypoint for hisense-spy (`probe`, `audit`, `snapshot`, `daemon`)."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path
from typing import Sequence

from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings, load_settings
from hisense_spy.discovery import (
    DeviceStateStore,
    discover_tvs,
    resolve_tv_host,
    select_tv,
)
from hisense_spy.sinks.base import TelemetrySink
from hisense_spy.sinks.jsonl import JsonlSink
from hisense_spy.sinks.sqlite import SqliteSink
from hisense_spy.transport.adb import AdbTransport
from hisense_spy.transport.base import Transport
from hisense_spy.transport.cast import CastDialClient
from hisense_spy.transport.replay import ReplayTransport


def _fmt_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num} B"


def _build_transport(
    settings: Settings, replay_dir: str | None = None
) -> tuple[Transport, str]:
    if replay_dir:
        host = settings.tv_host if settings.tv_host.lower() != "auto" else "192.168.1.100"
        return ReplayTransport.from_fixture_dir(
            Path(replay_dir), serial=f"{host}:{settings.tv_adb_port}"
        ), host
    resolved_ip, _ = resolve_tv_host(settings)
    return (
        AdbTransport(
            host=resolved_ip,
            port=settings.tv_adb_port,
            adb_binary=settings.resolved_adb_binary(),
            timeout_sec=settings.adb_timeout_sec,
            keys_dir=settings.adb_keys_dir,
        ),
        resolved_ip,
    )


def _cmd_discover(args: argparse.Namespace, settings: Settings) -> int:
    candidates = discover_tvs(
        timeout_sec=args.timeout,
        cast_port=settings.tv_cast_port,
        adb_port=settings.tv_adb_port,
    )
    selected = select_tv(
        candidates,
        tv_uuid=settings.tv_uuid,
        tv_name=settings.tv_name,
    )
    saved_path: str | None = None
    if args.save and selected is not None:
        store = DeviceStateStore(settings.device_state_path)
        store.save(selected)
        saved_path = str(store.path)

    if args.json:
        print(
            json.dumps(
                {
                    "candidates": [c.to_dict() for c in candidates],
                    "selected": selected.to_dict() if selected else None,
                    "saved_to": saved_path,
                },
                indent=2,
            )
        )
        return 0 if candidates else 1

    if not candidates:
        print("No DIAL/Google TV devices discovered on the local network.")
        return 1

    print(f"Discovered {len(candidates)} TV/DIAL device(s):")
    for c in candidates:
        mark = "*" if selected and c.ip == selected.ip else " "
        adb_lbl = f"ADB:{c.adb_port}=OPEN" if c.adb_open else f"ADB:{c.adb_port}=closed"
        print(
            f" {mark} {c.ip:<15} | {c.friendly_name or 'Unknown':<20} | "
            f"{c.manufacturer} {c.model_name} | {adb_lbl} | uuid={c.device_uuid or 'n/a'}"
        )
    if saved_path:
        print(f"\nSaved selected TV state to {saved_path}")
    return 0


def _cmd_probe(args: argparse.Namespace, settings: Settings) -> int:
    transport, resolved_ip = _build_transport(settings, args.replay_dir)
    cast = None if args.replay_dir else CastDialClient(resolved_ip, settings.tv_cast_port)
    engine = CollectorEngine(transport, settings, cast_client=cast)
    try:
        info = engine.probe_device()
        cast_ok = cast.is_reachable() if cast else None
        payload = {
            "adb_serial": transport.serial,
            "adb_connected": True,
            "cast_reachable": cast_ok,
            "device": {
                "manufacturer": info.manufacturer,
                "model": info.model,
                "device": info.device,
                "board": info.board,
                "android_release": info.android_release,
                "sdk_int": info.sdk_int,
                "build_id": info.build_id,
            },
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"TV Connected: {info.manufacturer} {info.model} ({info.device}/{info.board})")
            print(f"OS / Build:   Android {info.android_release} (API {info.sdk_int}) | {info.build_id}")
            print(f"ADB Serial:   {transport.serial} | Cast :8008 reachable: {cast_ok}")
        return 0
    finally:
        engine.close()


def _cmd_audit(args: argparse.Namespace, settings: Settings) -> int:
    transport, _ = _build_transport(settings, args.replay_dir)
    engine = CollectorEngine(transport, settings)
    try:
        report = engine.collect_audit()
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
            return 0
        print(
            f"=== Passive Privacy Audit: {report.device.manufacturer} {report.device.model} "
            f"({report.tv_host}) ==="
        )
        print(f"Total packages: {report.total_packages} | Vendor (Hisense/VIDAA/MTK): {len(report.vendor_packages)}")
        print(f"DNS resolvers:  {', '.join(report.dns_addresses) or 'none'}")
        print(f"GET_USAGE_STATS allowed: {', '.join(report.usage_stats_packages) or 'none'}")
        print("\nPrivacy & Network Flags:")
        for f in report.flags:
            print(f"  [{f.risk.upper():6}] {f.namespace}.{f.key} = {f.value}  -- {f.note}")
        if report.dns_bypass_sockets:
            print("\nHardcoded DNS Bypass Sockets:")
            for s in report.dns_bypass_sockets:
                print(f"  uid={s.uid} ({s.primary_label}) -> {s.remote_ip}:{s.remote_port} ({s.proto})")
        print(f"\nRunning Vendor/Google Services: {len(report.running_vendor_services)} | Scheduled Jobs: {len(report.scheduled_jobs)}")
        return 0
    finally:
        engine.close()


def _cmd_snapshot(args: argparse.Namespace, settings: Settings) -> int:
    transport, resolved_ip = _build_transport(settings, args.replay_dir)
    cast = None if args.replay_dir else CastDialClient(resolved_ip, settings.tv_cast_port)
    engine = CollectorEngine(transport, settings, cast_client=cast)
    try:
        snap = engine.collect_once(include_slow=True)
        if args.json:
            print(json.dumps(snap.to_dict(), indent=2))
            return 0
        print(
            f"=== Snapshot ({snap.tv_host}) | ADB={snap.adb_connected} | "
            f"Power={snap.power.wakefulness} | Active={snap.foreground.active_package or 'none'} | "
            f"{snap.poll_duration_ms:.0f} ms ==="
        )
        # Aggregate 24h netstats UID totals from snapshot buckets
        totals: dict[int, list[int]] = {}
        for b in snap.netstats_buckets:
            if b.section == "uid":
                acc = totals.setdefault(b.uid, [0, 0])
                acc[0] += b.rx_bytes
                acc[1] += b.tx_bytes
        print("\nTop Talkers (netstats window, sorted by TX):")
        for uid, (rx, tx) in sorted(totals.items(), key=lambda kv: kv[1][1], reverse=True)[:12]:
            ident = engine.catalog.resolve(uid)
            print(
                f"  uid={uid:<6} [{ident.category:<14}] {ident.primary_label:<42} "
                f"TX={_fmt_bytes(tx):>10}  RX={_fmt_bytes(rx):>10}"
            )

        active_socks = [s for s in snap.sockets if s.scope != "listen"]
        print(f"\nActive Non-Listening Sockets ({len(active_socks)}):")
        for s in active_socks[:20]:
            rdns_str = f" ({s.rdns})" if s.rdns else ""
            print(
                f"  [{s.scope:<10}] {s.proto:<4} {s.state:<11} uid={s.uid:<6} "
                f"{s.primary_label:<32} -> {s.remote_ip}:{s.remote_port}{rdns_str}"
            )
        return 0
    finally:
        engine.close()


def _cmd_daemon(args: argparse.Namespace, settings: Settings) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    transport, resolved_ip = _build_transport(settings, args.replay_dir)
    cast = None if args.replay_dir else CastDialClient(resolved_ip, settings.tv_cast_port)

    sinks: list[TelemetrySink] = []
    if settings.enable_sqlite:
        sinks.append(SqliteSink(settings.sqlite_path, retention_days=settings.retention_days))
    if settings.enable_jsonl:
        sinks.append(JsonlSink(settings.jsonl_path))

    # Optional Prometheus adapter (Phase 2)
    prom_sink = None
    if settings.enable_prometheus and not args.no_prometheus:
        try:
            from hisense_spy.adapters.prometheus import PrometheusSink

            prom_sink = PrometheusSink(
                host=settings.prometheus_host,
                port=settings.prometheus_port,
                start_server=not args.max_ticks,
            )
            sinks.append(prom_sink)
        except ImportError:
            logging.getLogger("hisense_spy.cli").warning(
                "prometheus-client not installed; skipping Prometheus adapter (install with --extra prometheus)."
            )

    engine = CollectorEngine(transport, settings, sinks=sinks, cast_client=cast)

    # Optional Web Dashboard adapter (Phase 3)
    web_thread = None
    web_server = None
    if settings.enable_web and not args.no_web and not args.max_ticks:
        try:
            import uvicorn
            from hisense_spy.adapters.web.app import create_app

            app = create_app(sqlite_path=settings.sqlite_path, collector=engine)
            config = uvicorn.Config(
                app,
                host=settings.web_host,
                port=settings.web_port,
                log_level="warning",
            )
            web_server = uvicorn.Server(config)
            web_thread = threading.Thread(target=web_server.run, daemon=True, name="hisense-web")
            web_thread.start()
        except ImportError:
            logging.getLogger("hisense_spy.cli").warning(
                "fastapi/uvicorn not installed; skipping Web UI adapter (install with --extra web)."
            )

    def _handle_signal(_signum: int, _frame: object) -> None:
        engine.stop()
        if web_server is not None:
            web_server.should_exit = True

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _handle_signal)
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        engine.run_forever(max_ticks=args.max_ticks)
    finally:
        if web_server is not None:
            web_server.should_exit = True
        engine.close()
    return 0


def _cmd_web(args: argparse.Namespace, settings: Settings) -> int:
    import uvicorn
    from hisense_spy.adapters.web.app import create_app

    app = create_app(sqlite_path=settings.sqlite_path)
    uvicorn.run(app, host=settings.web_host, port=settings.web_port, log_level="info")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hisense-spy",
        description="Passive telemetry and privacy analyzer for Hisense Smart Google TV.",
    )
    parser.add_argument("--env-file", default=".env", help="Path to .env file (default: .env)")
    parser.add_argument("--tv-host", default=None, help="Override TV IP/hostname")
    parser.add_argument("--tv-adb-port", type=int, default=None, help="Override TV ADB port")
    parser.add_argument("--adb-binary", default=None, help="Override adb executable path")
    parser.add_argument("--no-rdns", action="store_true", help="Disable reverse DNS lookups")
    parser.add_argument("--replay-dir", default=None, help="Use offline fixture directory instead of live ADB")

    sub = parser.add_subparsers(dest="command", required=True)

    p_disc = sub.add_parser("discover", help="Discover Google TV / DIAL devices on the LAN via SSDP")
    p_disc.add_argument("--timeout", type=float, default=2.5, help="SSDP discovery window in seconds")
    p_disc.add_argument("--save", action="store_true", help="Save matched TV state to DEVICE_STATE_PATH")
    p_disc.add_argument("--json", action="store_true", help="Output JSON")

    p_probe = sub.add_parser("probe", help="Verify ADB connectivity and print TV device info")
    p_probe.add_argument("--json", action="store_true", help="Output JSON")

    p_audit = sub.add_parser("audit", help="Run a one-shot passive privacy & vendor package audit")
    p_audit.add_argument("--json", action="store_true", help="Output JSON")

    p_snap = sub.add_parser("snapshot", help="Capture and print a single live telemetry snapshot")
    p_snap.add_argument("--json", action="store_true", help="Output JSON")

    p_daemon = sub.add_parser("daemon", help="Run continuous passive collector with configured sinks")
    p_daemon.add_argument("--sqlite", dest="sqlite_path", default=None, help="SQLite DB path")
    p_daemon.add_argument("--jsonl", dest="jsonl_path", default=None, help="Enable JSONL sink at path")
    p_daemon.add_argument("--poll-fast", type=float, default=None, help="Fast poll interval (seconds)")
    p_daemon.add_argument("--poll-slow", type=float, default=None, help="Slow poll interval (seconds)")
    p_daemon.add_argument("--prometheus-port", type=int, default=None, help="Prometheus HTTP port")
    p_daemon.add_argument("--no-prometheus", action="store_true", help="Disable Prometheus exporter")
    p_daemon.add_argument("--web-port", type=int, default=None, help="Web dashboard HTTP port")
    p_daemon.add_argument("--no-web", action="store_true", help="Disable Web dashboard")
    p_daemon.add_argument("--max-ticks", type=int, default=None, help="Stop after N poll cycles")

    p_web = sub.add_parser("web", help="Run standalone read-only Web UI against an existing SQLite DB")
    p_web.add_argument("--sqlite", dest="sqlite_path", default=None, help="SQLite DB path")
    p_web.add_argument("--host", dest="web_host", default=None, help="Bind host")
    p_web.add_argument("--port", dest="web_port", type=int, default=None, help="Bind port")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    overrides: dict[str, object] = {
        "tv_host": args.tv_host,
        "tv_adb_port": args.tv_adb_port,
        "adb_binary": args.adb_binary,
    }
    if args.no_rdns:
        overrides["enable_rdns"] = False
    if args.command == "daemon":
        if args.sqlite_path is not None:
            overrides["sqlite_path"] = args.sqlite_path
            overrides["enable_sqlite"] = True
        if args.jsonl_path is not None:
            overrides["jsonl_path"] = args.jsonl_path
            overrides["enable_jsonl"] = True
        if args.poll_fast is not None:
            overrides["poll_fast_sec"] = args.poll_fast
        if args.poll_slow is not None:
            overrides["poll_slow_sec"] = args.poll_slow
        if args.prometheus_port is not None:
            overrides["prometheus_port"] = args.prometheus_port
            overrides["enable_prometheus"] = True
        if args.web_port is not None:
            overrides["web_port"] = args.web_port
            overrides["enable_web"] = True
    elif args.command == "web":
        if args.sqlite_path is not None:
            overrides["sqlite_path"] = args.sqlite_path
        if args.web_host is not None:
            overrides["web_host"] = args.web_host
        if args.web_port is not None:
            overrides["web_port"] = args.web_port

    settings = load_settings(env_file=args.env_file, overrides=overrides)

    if args.command == "discover":
        return _cmd_discover(args, settings)
    if args.command == "probe":
        return _cmd_probe(args, settings)
    if args.command == "audit":
        return _cmd_audit(args, settings)
    if args.command == "snapshot":
        return _cmd_snapshot(args, settings)
    if args.command == "daemon":
        return _cmd_daemon(args, settings)
    if args.command == "web":
        return _cmd_web(args, settings)
    return 1


if __name__ == "__main__":
    sys.exit(main())
