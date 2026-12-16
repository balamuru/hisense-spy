"""FastAPI REST + SSE Web Dashboard adapter.

Strictly decoupled from ADB: reads persisted state exclusively from
`TelemetryRepository` (SQLite) and receives optional live push updates via
`LiveEventSink`. Never imports `hisense_spy.transport`.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import threading
import time
from pathlib import Path
from typing import Any, AsyncIterator, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from hisense_spy.analysis.debloat import evaluate_debloat_plan, resolve_debloat_action_commands
from hisense_spy.analysis.insights import evaluate_insights
from hisense_spy.analysis.report import build_digest, format_digest_markdown
from hisense_spy.models import PrivacyAuditReport, TelemetrySnapshot
from hisense_spy.sinks.sqlite import TelemetryRepository, collapse_standby_intervals

STATIC_DIR = Path(__file__).resolve().parent / "static"


class LiveEventSink:
    """Thread-safe TelemetrySink that broadcasts live snapshots to SSE web clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()
        self._latest_snapshot: dict[str, Any] | None = None

    @property
    def latest_event(self) -> dict[str, Any] | None:
        with self._lock:
            return self._latest_snapshot

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=16)
        with self._lock:
            self._subscribers.add((loop, q))
        return q

    def unsubscribe(self, loop: asyncio.AbstractEventLoop, q: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard((loop, q))

    def _broadcast(self, event: dict[str, Any], *, is_snapshot: bool = False) -> None:
        with self._lock:
            if is_snapshot:
                self._latest_snapshot = event
            subs = list(self._subscribers)
        for loop, q in subs:
            if loop.is_closed():
                continue
            loop.call_soon_threadsafe(_enqueue_drop_oldest, q, event)

    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        event = {
            "type": "snapshot",
            "ts": snapshot.timestamp,
            "adb_connected": snapshot.adb_connected,
            "cast_reachable": snapshot.cast_reachable,
            "wakefulness": snapshot.power.wakefulness,
            "active_package": snapshot.foreground.active_package,
            "poll_duration_ms": snapshot.poll_duration_ms,
            "active_sockets": sum(1 for s in snapshot.sockets if s.scope != "listen"),
            "dns_bypass_count": sum(1 for s in snapshot.sockets if s.scope == "dns_bypass"),
            "standby_leak_deltas": sum(1 for d in snapshot.traffic_deltas if d.is_standby_leak),
            "error": snapshot.error,
        }
        self._broadcast(event, is_snapshot=True)

    def on_audit(self, report: PrivacyAuditReport) -> None:
        self._broadcast(
            {
                "type": "audit",
                "ts": report.timestamp,
                "high_risk_flags": sum(1 for f in report.flags if f.risk == "high"),
                "vendor_packages": len(report.vendor_packages),
            }
        )

    def close(self) -> None:
        with self._lock:
            self._subscribers.clear()


def _enqueue_drop_oldest(q: asyncio.Queue[dict[str, Any]], item: dict[str, Any]) -> None:
    if q.full():
        try:
            q.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        q.put_nowait(item)
    except asyncio.QueueFull:
        pass


class _DebloatActionRequest(BaseModel):
    rec_id: str
    mode: Literal["apply", "undo"]
    hours: float = 24.0
    pin: str = ""


def create_app(
    *,
    sqlite_path: Path | str,
    collector: Any = None,
    live_sink: LiveEventSink | None = None,
    action_executor: Any = None,
    actions_pin: str = "",
    stale_after_sec: float = 720.0,
) -> FastAPI:
    """Create the FastAPI application backed by TelemetryRepository (SQLite)."""
    repo = TelemetryRepository(sqlite_path)
    bus = live_sink if live_sink is not None else LiveEventSink()
    if collector is not None and hasattr(collector, "add_sink"):
        collector.add_sink(bus)

    app = FastAPI(title="hisense-spy", version="0.1.0")
    app.state.repo = repo
    app.state.live_sink = bus
    app.state.action_executor = action_executor
    expected_pin = actions_pin.strip()
    started_mono = time.monotonic()

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    def api_health() -> Any:
        latest = repo.get_latest_status()
        poll_age_sec: float | None = None
        is_stalled = False
        if collector is not None and stale_after_sec > 0:
            last_mono = getattr(collector, "last_tick_monotonic", None)
            ref_mono = last_mono if last_mono is not None else started_mono
            poll_age_sec = round(max(0.0, time.monotonic() - float(ref_mono)), 1)
            is_stalled = poll_age_sec > stale_after_sec

        if latest is None:
            payload: dict[str, Any] = {
                "status": "stalled" if is_stalled else "initializing",
                "adb_connected": False,
                "wakefulness": "Unknown",
                "poll_age_sec": poll_age_sec,
            }
            if is_stalled:
                return JSONResponse(status_code=503, content=payload)
            return payload

        payload = {
            "status": "stalled" if is_stalled else ("ok" if latest["adb_connected"] else "degraded"),
            "adb_connected": bool(latest["adb_connected"]),
            "cast_reachable": None
            if latest["cast_reachable"] is None
            else bool(latest["cast_reachable"]),
            "wakefulness": latest["wakefulness"],
            "active_package": latest["active_package"],
            "last_poll_ts": latest["ts"],
            "poll_age_sec": poll_age_sec,
            "poll_duration_ms": latest["poll_duration_ms"],
            "error": latest["error"],
        }
        if is_stalled:
            return JSONResponse(status_code=503, content=payload)
        return payload

    @app.get("/api/overview")
    def api_overview(hours: float = Query(default=24.0, ge=1.0, le=720.0)) -> dict[str, Any]:
        status = repo.get_latest_status()
        talkers = repo.get_top_talkers(hours=hours)
        leaks = repo.get_standby_leaks(hours=hours)
        sockets = repo.get_active_sockets(include_listen=False)
        wan_sockets = [
            s for s in sockets if s.get("scope") in ("dns_bypass", "wan_https", "wan_other")
        ]
        timeseries = repo.get_traffic_timeseries(hours=hours)
        audit = repo.get_latest_audit()
        dns_summary = repo.get_dns_summary(hours=hours)
        power_hist = repo.get_power_history(hours=hours)
        insights = [
            i.to_dict()
            for i in evaluate_insights(
                status=status,
                talkers=talkers,
                standby_leaks=leaks,
                sockets=sockets,
                audit=audit,
                dns_summary=dns_summary,
                power_history=power_hist,
                hours=hours,
            )
        ]
        awake_n = sum(1 for p in power_hist if p.get("wakefulness") == "Awake")
        standby_n = sum(1 for p in power_hist if p.get("wakefulness") != "Awake")
        standby_intervals = collapse_standby_intervals(power_hist)

        by_cat: dict[str, dict[str, int]] = {}
        for row in talkers:
            cat = row["category"]
            bucket = by_cat.setdefault(cat, {"tx_bytes": 0, "rx_bytes": 0, "uids": 0})
            bucket["tx_bytes"] += int(row["tx_bytes"] or 0)
            bucket["rx_bytes"] += int(row["rx_bytes"] or 0)
            bucket["uids"] += 1

        return {
            "status": status,
            "hours": hours,
            "samples": {"total": len(power_hist), "awake": awake_n, "standby": standby_n},
            "summary": {
                "total_tx_bytes": sum(int(r["tx_bytes"] or 0) for r in talkers),
                "total_rx_bytes": sum(int(r["rx_bytes"] or 0) for r in talkers),
                "standby_leak_packages": len(leaks),
                "standby_leak_tx_bytes": sum(int(r["standby_tx_bytes"] or 0) for r in leaks),
                "active_sockets": len(sockets),
                "wan_sockets": len(wan_sockets),
                "dns_bypass_sockets": sum(1 for s in sockets if s["scope"] == "dns_bypass"),
                "high_risk_flags": sum(
                    1 for f in (audit or {}).get("flags", []) if f.get("risk") == "high"
                ),
                "high_alerts": sum(1 for i in insights if i.get("severity") == "high"),
                "total_alerts": len(insights),
                "dns_domains": len(dns_summary),
                "dns_queries": sum(int(d.get("query_count") or 0) for d in dns_summary),
            },
            "insights": insights,
            "categories": by_cat,
            "timeseries": timeseries,
            "standby_intervals": standby_intervals,
        }

    @app.get("/api/insights")
    def api_insights(hours: float = Query(default=24.0, ge=1.0, le=720.0)) -> dict[str, Any]:
        return {
            "hours": hours,
            "items": repo.get_insights(hours=hours),
        }

    @app.get("/api/dns")
    def api_dns(
        hours: float = Query(default=24.0, ge=1.0, le=720.0),
        category: str | None = Query(default=None),
    ) -> dict[str, Any]:
        return {
            "hours": hours,
            "category": category,
            "summary": repo.get_dns_summary(hours=hours, category=category),
            "recent": repo.get_recent_dns_events(hours=hours, limit=50),
        }

    @app.get("/api/talkers")
    def api_talkers(
        hours: float = Query(default=24.0, ge=1.0, le=720.0),
        category: str | None = Query(default=None),
    ) -> dict[str, Any]:
        uid_series = repo.get_uid_tx_series(hours=hours)
        items = []
        for row in repo.get_top_talkers(hours=hours, category=category):
            item = dict(row)
            item["tx_series"] = uid_series.get(int(row["uid"]), [])
            items.append(item)
        return {
            "hours": hours,
            "category": category,
            "items": items,
        }

    @app.get("/api/standby-leaks")
    def api_standby_leaks(hours: float = Query(default=24.0, ge=1.0, le=720.0)) -> dict[str, Any]:
        return {
            "hours": hours,
            "items": repo.get_standby_leaks(hours=hours),
        }

    @app.get("/api/sockets")
    def api_sockets(
        include_listen: bool = Query(default=False),
        wan_only: bool = Query(default=False),
    ) -> dict[str, Any]:
        return {
            "include_listen": include_listen,
            "wan_only": wan_only,
            "items": repo.get_active_sockets(
                include_listen=include_listen, wan_only=wan_only
            ),
        }

    @app.get("/api/audit")
    def api_audit() -> dict[str, Any]:
        return {"audit": repo.get_latest_audit()}

    @app.get("/api/vitals")
    def api_vitals(hours: float = Query(default=24.0, ge=1.0, le=720.0)) -> dict[str, Any]:
        vitals_data = repo.get_vitals_history(hours=hours, max_points=180)
        power_hist = repo.get_power_history(hours=hours)
        return {
            "hours": hours,
            "latest": vitals_data["latest"],
            "series": vitals_data["series"],
            "raw_count": vitals_data["raw_count"],
            "standby_intervals": collapse_standby_intervals(power_hist),
        }

    def _build_debloat(hours: float) -> dict[str, Any]:
        status = repo.get_latest_status()
        audit = repo.get_latest_audit()
        tv_host = (
            (status or {}).get("tv_host")
            or (audit or {}).get("tv_host")
            or ""
        )
        return evaluate_debloat_plan(
            installed_packages=repo.get_installed_packages(),
            talkers=repo.get_top_talkers(hours=hours),
            standby_leaks=repo.get_standby_leaks(hours=hours),
            audit=audit,
            tv_host=tv_host,
            actions_enabled=action_executor is not None,
            pin_required=bool(expected_pin),
        )

    @app.get("/api/debloat")
    def api_debloat(hours: float = Query(default=24.0, ge=1.0, le=720.0)) -> dict[str, Any]:
        return _build_debloat(hours)

    @app.post("/api/debloat/action")
    def api_debloat_action(payload: _DebloatActionRequest, request: Request) -> dict[str, Any]:
        if action_executor is None:
            raise HTTPException(
                status_code=403,
                detail="TV actions are disabled (read-only mode). Set ENABLE_TV_ACTIONS=true in .env to enable Apply/Undo buttons.",
            )
        if expected_pin:
            supplied = (payload.pin or request.headers.get("x-action-pin") or "").strip()
            if not supplied or not hmac.compare_digest(supplied, expected_pin):
                raise HTTPException(status_code=401, detail="Invalid or missing TV actions PIN.")

        audit = repo.get_latest_audit()
        try:
            commands = resolve_debloat_action_commands(
                payload.rec_id, payload.mode, audit=audit
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            outputs = action_executor.execute(commands)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        return {
            "ok": True,
            "rec_id": payload.rec_id,
            "mode": payload.mode,
            "commands": commands,
            "outputs": outputs,
            "plan": _build_debloat(payload.hours),
        }

    @app.get("/api/devices")
    def api_devices() -> dict[str, Any]:
        return {"items": repo.get_devices()}

    @app.get("/api/report")
    def api_report(
        hours: float = Query(default=24.0, ge=1.0, le=720.0),
        format: str = Query(default="json", pattern="^(json|markdown)$"),
    ) -> Any:
        digest = build_digest(repo, hours=hours)
        if format == "markdown":
            return PlainTextResponse(
                format_digest_markdown(digest),
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'inline; filename="hisense-spy-digest-{int(hours)}h.md"'
                },
            )
        return digest

    @app.get("/api/stream")
    async def api_stream(once: bool = Query(default=False)) -> StreamingResponse:
        loop = asyncio.get_running_loop()
        queue = bus.subscribe(loop)

        async def event_gen() -> AsyncIterator[str]:
            try:
                latest = bus.latest_event
                if latest is None:
                    st = repo.get_latest_status()
                    latest = {
                        "type": "snapshot",
                        "ts": st["ts"] if st else 0,
                        "adb_connected": bool(st["adb_connected"]) if st else False,
                        "wakefulness": st["wakefulness"] if st else "Unknown",
                        "active_package": st["active_package"] if st else "",
                    }
                yield f"event: snapshot\ndata: {json.dumps(latest)}\n\n"
                if once:
                    return
                while True:
                    try:
                        evt = await asyncio.wait_for(queue.get(), timeout=20.0)
                        yield f"event: {evt.get('type', 'snapshot')}\ndata: {json.dumps(evt)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                bus.unsubscribe(loop, queue)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    return app
