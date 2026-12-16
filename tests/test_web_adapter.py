"""Tests for FR-14: Basic Web Dashboard REST/SSE adapter, PII hygiene, and ADB decoupling."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from fastapi.testclient import TestClient

from hisense_spy.adapters.web.app import LiveEventSink, create_app
from hisense_spy.collector import CollectorEngine
from hisense_spy.config import Settings
from hisense_spy.scrub import contains_email
from hisense_spy.sinks.sqlite import SqliteSink
from hisense_spy.transport.replay import ReplayTransport

FIXTURES = Path(__file__).parent / "fixtures"
WEB_ADAPTER_DIR = Path(__file__).resolve().parents[1] / "src" / "hisense_spy" / "adapters" / "web"


def _seed_db(db_path: Path) -> LiveEventSink:
    sink = SqliteSink(db_path)
    bus = LiveEventSink()
    transport = ReplayTransport.from_fixture_dir(FIXTURES)
    engine = CollectorEngine(transport, Settings(enable_rdns=False), sinks=[sink, bus])
    try:
        engine.collect_once(include_slow=True, now=1_800_000_000.0)
    finally:
        engine.close()
    return bus


def test_all_rest_endpoints_return_200_and_zero_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "web_test.db"
    bus = _seed_db(db_path)
    app = create_app(sqlite_path=db_path, live_sink=bus)
    client = TestClient(app)

    # HTML index includes 5-tab accessible structure
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "hisense-spy" in r_idx.text
    assert 'role="tablist"' in r_idx.text
    assert r_idx.text.count('role="tab"') == 5
    assert r_idx.text.count('role="tabpanel"') == 5
    assert 'hidden="until-found"' in r_idx.text
    assert 'id="category-bars-tx"' in r_idx.text
    assert 'id="category-bars-rx"' in r_idx.text
    assert 'id="vital-cpu-chart"' in r_idx.text
    assert 'id="vital-mem-chart"' in r_idx.text
    assert 'id="vital-disk-chart"' in r_idx.text
    assert 'id="vital-net-chart"' in r_idx.text
    assert 'id="tbl-debloat"' in r_idx.text
    assert 'id="tbl-apps"' in r_idx.text
    assert 'command="--sort"' in r_idx.text
    assert 'role="status"' in r_idx.text

    # Guard against CSS Grid stretching hidden="until-found" panels over active tabs
    r_css = client.get("/static/styles.css")
    assert r_css.status_code == 200
    assert "align-items: start;" in r_css.text
    assert "pointer-events: none;" in r_css.text

    for path in (
        "/api/health",
        "/api/overview",
        "/api/talkers",
        "/api/talkers?category=hisense_vidaa",
        "/api/standby-leaks",
        "/api/sockets",
        "/api/audit",
        "/api/debloat",
        "/api/vitals",
    ):
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} failed: {resp.text}"
        body = resp.text
        assert not contains_email(body), f"Raw email leaked in {path}"
        parsed = json.loads(body)
        assert isinstance(parsed, dict)

    health = client.get("/api/health").json()
    assert health["adb_connected"] is True
    assert health["wakefulness"] == "Awake"

    sockets = client.get("/api/sockets").json()["items"]
    assert any(s["scope"] == "dns_bypass" for s in sockets)

    debloat = client.get("/api/debloat").json()
    assert debloat["actions_enabled"] is False
    assert "apps" in debloat
    assert debloat["summary"]["actionable"] > 0
    assert any(i["action"] == "disable" for i in debloat["items"])
    assert any(i["action"] == "enable" for i in debloat["items"])
    assert any(i["action"] == "uninstall" for i in debloat["items"])
    assert any(i["action"] == "setting" for i in debloat["items"])
    assert any(i["action"] == "keep" for i in debloat["items"])

    # Read-only default blocks POST /api/debloat/action with 403
    r_ro = client.post(
        "/api/debloat/action",
        json={"rec_id": "pkg:com.vt.tv.aiot", "mode": "apply"},
    )
    assert r_ro.status_code == 403


def test_debloat_action_endpoint_with_opt_in_executor_and_pin(tmp_path: Path) -> None:
    db_path = tmp_path / "action_test.db"
    bus = _seed_db(db_path)
    executed: list[list[str]] = []

    class _FakeExecutor:
        def execute(self, commands: list[str]) -> list[str]:
            executed.append(list(commands))
            return ["ok" for _ in commands]

    app = create_app(
        sqlite_path=db_path,
        live_sink=bus,
        action_executor=_FakeExecutor(),
        actions_pin="4242",
    )
    client = TestClient(app)

    assert client.get("/api/debloat").json()["actions_enabled"] is True
    assert client.get("/api/debloat").json()["pin_required"] is True

    # Missing/wrong PIN -> 401
    r_bad_pin = client.post(
        "/api/debloat/action",
        json={"rec_id": "pkg:com.vt.tv.aiot", "mode": "apply", "pin": "0000"},
    )
    assert r_bad_pin.status_code == 401
    assert executed == []

    # Protected package -> 400
    r_protected = client.post(
        "/api/debloat/action",
        json={"rec_id": "pkg:com.google.android.gms", "mode": "apply", "pin": "4242"},
    )
    assert r_protected.status_code == 400

    # Valid allowlisted action -> 200
    r_ok = client.post(
        "/api/debloat/action",
        json={"rec_id": "pkg:com.vt.tv.aiot", "mode": "apply", "pin": "4242"},
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["ok"] is True
    assert executed == [["pm disable-user --user 0 com.vt.tv.aiot"]]
    assert "plan" in body


def test_health_endpoint_returns_503_when_collector_stalls(tmp_path: Path) -> None:
    import time

    db_path = tmp_path / "stall_test.db"
    bus = _seed_db(db_path)

    class _FakeCollector:
        def __init__(self, last_tick: float) -> None:
            self.last_tick_monotonic = last_tick

        def add_sink(self, _sink) -> None:
            pass

    fresh = _FakeCollector(time.monotonic())
    app_ok = create_app(sqlite_path=db_path, collector=fresh, live_sink=bus, stale_after_sec=60.0)
    r_ok = TestClient(app_ok).get("/api/health")
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "ok"
    assert r_ok.json()["poll_age_sec"] is not None

    stalled = _FakeCollector(time.monotonic() - 120.0)
    app_stalled = create_app(sqlite_path=db_path, collector=stalled, live_sink=bus, stale_after_sec=60.0)
    r_stalled = TestClient(app_stalled).get("/api/health")
    assert r_stalled.status_code == 503
    assert r_stalled.json()["status"] == "stalled"


def test_sse_stream_emits_snapshot_event(tmp_path: Path) -> None:
    db_path = tmp_path / "sse_test.db"
    bus = _seed_db(db_path)
    app = create_app(sqlite_path=db_path, live_sink=bus)
    client = TestClient(app)

    resp = client.get("/api/stream?once=true")
    assert resp.status_code == 200
    assert "text/event-stream" in resp.headers["content-type"]
    assert "event: snapshot" in resp.text
    assert '"wakefulness": "Awake"' in resp.text


def test_web_adapter_has_no_transport_import() -> None:
    """Enforce architectural decoupling: Web adapter must never import hisense_spy.transport."""
    violations: list[str] = []
    for py_file in sorted(WEB_ADAPTER_DIR.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if "hisense_spy.transport" in alias.name:
                        violations.append(f"{py_file.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if "hisense_spy.transport" in node.module:
                    violations.append(f"{py_file.name}: from {node.module} import ...")
    assert violations == []
