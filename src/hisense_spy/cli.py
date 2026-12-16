"""Consolidated 2-command CLI for hisense-spy (`run` and `status`)."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import tempfile
import threading
from pathlib import Path
from typing import Sequence

from hisense_spy.analysis.insights import AlertInsight
from hisense_spy.analysis.report import (
    build_digest,
    format_digest_markdown,
    format_digest_text,
)
from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings, load_settings
from hisense_spy.discovery import (
    DeviceStateStore,
    DiscoveryError,
    discover_tvs,
    resolve_tv_host,
    select_tv,
)
from hisense_spy.dns_proxy import PassiveDnsForwarder
from hisense_spy.sinks.base import CallbackSink, TelemetrySink
from hisense_spy.sinks.jsonl import JsonlSink
from hisense_spy.sinks.sqlite import SqliteSink, TelemetryRepository
from hisense_spy.transport.adb import AdbTransport
from hisense_spy.transport.base import Transport
from hisense_spy.transport.cast import CastDialClient
from hisense_spy.transport.replay import ReplayTransport


def _build_transport(
    settings: Settings,
    replay_dir: str | None = None,
    *,
    allow_unresolved: bool = False,
) -> tuple[Transport, str]:
    if replay_dir:
        host = settings.tv_host if settings.tv_host.lower() != "auto" else "192.168.1.100"
        return ReplayTransport.from_fixture_dir(
            Path(replay_dir), serial=f"{host}:{settings.tv_adb_port}"
        ), host
    try:
        resolved_ip, _ = resolve_tv_host(settings)
    except DiscoveryError as exc:
        if not allow_unresolved:
            raise
        logging.getLogger("hisense_spy.cli").warning(
            "%s Starting in waiting mode; will keep retrying discovery.", exc
        )
        resolved_ip = "auto"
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


def _cmd_run(args: argparse.Namespace, settings: Settings) -> int:
    """Run the unified service: collector + SQLite + insights + Web UI + Prometheus (+ optional DNS)."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.readonly:
        import uvicorn
        from hisense_spy.adapters.web.app import create_app

        app = create_app(sqlite_path=settings.sqlite_path)
        uvicorn.run(app, host=settings.web_host, port=settings.web_port, log_level="info")
        return 0

    transport, resolved_ip = _build_transport(
        settings, args.replay_dir, allow_unresolved=not args.max_ticks
    )
    cast = None if (args.replay_dir or resolved_ip == "auto") else CastDialClient(resolved_ip, settings.tv_cast_port)

    sinks: list[TelemetrySink] = []
    sqlite_sink: SqliteSink | None = None
    if settings.enable_sqlite:
        sqlite_sink = SqliteSink(
            settings.sqlite_path,
            retention_days=settings.retention_days,
            rollup_retention_days=settings.rollup_retention_days,
        )
        sinks.append(sqlite_sink)
    if settings.enable_jsonl:
        sinks.append(JsonlSink(settings.jsonl_path))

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

    if sqlite_sink is not None and prom_sink is not None:
        repo_for_alerts = TelemetryRepository(settings.sqlite_path)

        def _refresh_prom_insights(_snap: object) -> None:
            raw_items = repo_for_alerts.get_insights(hours=24.0)
            prom_sink.update_insights([AlertInsight(**item) for item in raw_items])

        sinks.append(CallbackSink(on_snapshot_cb=_refresh_prom_insights))

    dns_proxy: PassiveDnsForwarder | None = None
    if settings.enable_dns_proxy and not args.max_ticks:

        def _on_dns_events(events: list) -> None:
            if sqlite_sink is not None:
                sqlite_sink.record_dns_events(events)
            if prom_sink is not None:
                prom_sink.record_dns_events(events)

        dns_proxy = PassiveDnsForwarder(
            host=settings.dns_host,
            port=settings.dns_port,
            upstream=settings.dns_upstream,
            on_events=_on_dns_events,
        )
        dns_proxy.start()

    engine = CollectorEngine(transport, settings, sinks=sinks, cast_client=cast)

    action_executor = None
    if settings.enable_tv_actions and isinstance(transport, AdbTransport):
        from hisense_spy.transport.actions import AdbActionExecutor

        action_executor = AdbActionExecutor(
            transport,
            on_after_action=engine.refresh_audit_now,
        )
        logging.getLogger("hisense_spy.cli").info(
            "Opt-in TV debloat/tuning actions ENABLED (PIN required: %s)",
            bool(settings.tv_actions_pin.strip()),
        )

    web_server = None
    if settings.enable_web and not args.no_web and not args.max_ticks:
        try:
            import uvicorn
            from hisense_spy.adapters.web.app import create_app

            stale_after = max(600.0, settings.poll_standby_sec * 4.0)
            app = create_app(
                sqlite_path=settings.sqlite_path,
                collector=engine,
                action_executor=action_executor,
                actions_pin=settings.tv_actions_pin,
                stale_after_sec=stale_after,
            )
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
        if dns_proxy is not None:
            dns_proxy.stop()
        if web_server is not None:
            web_server.should_exit = True
        engine.close()
    return 0


def _cmd_status_discover(args: argparse.Namespace, settings: Settings) -> int:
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


def _cmd_status(args: argparse.Namespace, settings: Settings) -> int:
    """Unified one-shot check: reads SQLite digest if available, or probes TV live."""
    if args.discover:
        return _cmd_status_discover(args, settings)

    db_path = Path(settings.sqlite_path)
    use_existing_db = (
        not args.live
        and not args.replay_dir
        and db_path.is_file()
        and TelemetryRepository(db_path).get_latest_status() is not None
    )

    if use_existing_db:
        digest = build_digest(TelemetryRepository(db_path), hours=float(args.hours))
    else:
        # Run a fresh read-only live probe + audit into an ephemeral SQLite DB
        with tempfile.TemporaryDirectory() as td:
            tmp_db = Path(td) / "live_status.db"
            transport, resolved_ip = _build_transport(settings, args.replay_dir)
            cast = None if args.replay_dir else CastDialClient(resolved_ip, settings.tv_cast_port)
            sink = SqliteSink(tmp_db)
            engine = CollectorEngine(transport, settings, sinks=[sink], cast_client=cast)
            try:
                engine.collect_once(include_slow=True)
            finally:
                engine.close()
            digest = build_digest(TelemetryRepository(tmp_db), hours=float(args.hours))

    if args.json:
        print(json.dumps(digest, indent=2))
    elif args.markdown:
        print(format_digest_markdown(digest), end="")
    else:
        print(format_digest_text(digest))
    return 0


def _add_run_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--sqlite", dest="sqlite_path", default=None, help="SQLite DB path")
    p.add_argument("--jsonl", dest="jsonl_path", default=None, help="Enable JSONL sink at path")
    p.add_argument("--poll-fast", type=float, default=None, help="Awake poll interval in seconds (default: 60)")
    p.add_argument("--poll-standby", type=float, default=None, help="Standby/Asleep poll interval in seconds (default: 180)")
    p.add_argument("--poll-slow", type=float, default=None, help="Slow audit poll interval in seconds (default: 1800)")
    p.add_argument("--prometheus-port", type=int, default=None, help="Prometheus HTTP port")
    p.add_argument("--no-prometheus", action="store_true", help="Disable Prometheus exporter")
    p.add_argument("--web-port", type=int, default=None, help="Web dashboard HTTP port")
    p.add_argument("--no-web", action="store_true", help="Disable Web dashboard")
    p.add_argument("--dns-port", type=int, default=None, help="Enable passive UDP DNS logger on port (e.g. 53 or 5353)")
    p.add_argument("--dns-upstream", default=None, help="Upstream DNS server (default: 1.1.1.1:53)")
    p.add_argument("--readonly", action="store_true", help="Serve Web UI read-only against SQLite without polling ADB")
    p.add_argument("--enable-actions", action="store_true", help="Opt-in: allow Apply/Undo buttons in Debloat & Tune tab")
    p.add_argument("--max-ticks", type=int, default=None, help="Stop after N poll cycles")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hisense-spy",
        description="Passive telemetry, standby-leak detection, and privacy monitor for Hisense Smart Google TV.",
    )
    parser.add_argument("--env-file", default=".env", help="Optional .env override file (default: .env)")
    parser.add_argument("--tv-host", default=None, help="Override TV IP or 'auto'")
    parser.add_argument("--tv-adb-port", type=int, default=None, help="Override TV ADB port")
    parser.add_argument("--adb-binary", default=None, help="Override adb executable path")
    parser.add_argument("--no-rdns", action="store_true", help="Disable reverse DNS lookups")
    parser.add_argument("--replay-dir", default=None, help="Use offline fixture directory instead of live ADB")

    sub = parser.add_subparsers(dest="command")

    p_run = sub.add_parser(
        "run",
        help="Start unified service: auto-discovery, collector, SQLite, insights, Web UI & Prometheus (default)",
    )
    _add_run_args(p_run)

    p_status = sub.add_parser(
        "status",
        help="Print actionable status & overnight privacy digest (reads SQLite if available, or probes live)",
    )
    p_status.add_argument("--sqlite", dest="sqlite_path", default=None, help="SQLite DB path")
    p_status.add_argument("--hours", type=float, default=24.0, help="Lookback window in hours (default: 24)")
    p_status.add_argument("--live", action="store_true", help="Force a fresh live ADB probe instead of reading SQLite")
    p_status.add_argument("--discover", action="store_true", help="Discover TV/DIAL devices on the LAN via SSDP")
    p_status.add_argument("--timeout", type=float, default=2.5, help="SSDP discovery timeout in seconds")
    p_status.add_argument("--save", action="store_true", help="With --discover, save matched TV to DEVICE_STATE_PATH")
    p_status.add_argument("--json", action="store_true", help="Output JSON")
    p_status.add_argument("--markdown", action="store_true", help="Output Markdown report")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    # Default bare `hisense-spy` (with no subcommand and no -h/--help) to `run`
    if not raw_argv:
        raw_argv = ["run"]

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    cmd = args.command or "run"
    if args.command is None:
        # Re-parse with `run` injected so run-specific attributes exist
        args = parser.parse_args([*raw_argv, "run"])
        cmd = "run"

    overrides: dict[str, object] = {
        "tv_host": args.tv_host,
        "tv_adb_port": args.tv_adb_port,
        "adb_binary": args.adb_binary,
    }
    if args.no_rdns:
        overrides["enable_rdns"] = False
    if cmd == "run":
        if args.sqlite_path is not None:
            overrides["sqlite_path"] = args.sqlite_path
            overrides["enable_sqlite"] = True
        if args.jsonl_path is not None:
            overrides["jsonl_path"] = args.jsonl_path
            overrides["enable_jsonl"] = True
        if args.poll_fast is not None:
            overrides["poll_fast_sec"] = args.poll_fast
        if args.poll_standby is not None:
            overrides["poll_standby_sec"] = args.poll_standby
        if args.poll_slow is not None:
            overrides["poll_slow_sec"] = args.poll_slow
        if args.prometheus_port is not None:
            overrides["prometheus_port"] = args.prometheus_port
            overrides["enable_prometheus"] = True
        if args.web_port is not None:
            overrides["web_port"] = args.web_port
            overrides["enable_web"] = True
        if args.dns_port is not None:
            overrides["dns_port"] = args.dns_port
            overrides["enable_dns_proxy"] = True
        if args.dns_upstream is not None:
            overrides["dns_upstream"] = args.dns_upstream
        if args.enable_actions:
            overrides["enable_tv_actions"] = True
    elif cmd == "status":
        if args.sqlite_path is not None:
            overrides["sqlite_path"] = args.sqlite_path

    settings = load_settings(env_file=args.env_file, overrides=overrides)

    if cmd == "run":
        return _cmd_run(args, settings)
    if cmd == "status":
        return _cmd_status(args, settings)
    return 1


if __name__ == "__main__":
    sys.exit(main())
