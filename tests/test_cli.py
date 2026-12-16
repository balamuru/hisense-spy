"""Tests for FR-12: CLI subcommands (`probe`, `audit`, `snapshot`, `daemon`)."""

from __future__ import annotations

import json
from pathlib import Path

from hisense_spy.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_cli_probe_audit_snapshot_json_with_replay_transport(capsys) -> None:
    rc = main(["--replay-dir", str(FIXTURES), "--no-rdns", "probe", "--json"])
    assert rc == 0
    probe = json.loads(capsys.readouterr().out)
    assert probe["adb_connected"] is True
    assert probe["device"]["manufacturer"] == "Hisense"

    rc = main(["--replay-dir", str(FIXTURES), "--no-rdns", "audit", "--json"])
    assert rc == 0
    audit = json.loads(capsys.readouterr().out)
    assert audit["total_packages"] == 22
    assert any(f["key"] == "acr_service_enable" for f in audit["flags"])

    rc = main(["--replay-dir", str(FIXTURES), "--no-rdns", "snapshot", "--json"])
    assert rc == 0
    snap = json.loads(capsys.readouterr().out)
    assert snap["power"]["wakefulness"] == "Awake"
    assert len(snap["netstats_buckets"]) > 0


def test_cli_daemon_single_tick_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "daemon.db"
    jsonl_path = tmp_path / "events.jsonl"
    rc = main(
        [
            "--replay-dir",
            str(FIXTURES),
            "--no-rdns",
            "daemon",
            "--sqlite",
            str(db_path),
            "--jsonl",
            str(jsonl_path),
            "--no-prometheus",
            "--no-web",
            "--max-ticks",
            "1",
        ]
    )
    assert rc == 0
    assert db_path.is_file()
    lines = jsonl_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2  # 1 snapshot + 1 audit
