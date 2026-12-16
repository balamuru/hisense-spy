"""Tests for FR-12: Consolidated 2-command CLI (`run` and `status`)."""

from __future__ import annotations

import json
from pathlib import Path

from hisense_spy.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_cli_status_live_json_and_markdown_with_replay_transport(capsys) -> None:
    rc = main(["--replay-dir", str(FIXTURES), "--no-rdns", "status", "--json"])
    assert rc == 0
    digest = json.loads(capsys.readouterr().out)
    assert digest["status"]["adb_connected"] is True
    assert digest["status"]["wakefulness"] == "Awake"
    assert digest["device"]["manufacturer"] == "Hisense"
    assert len(digest["insights"]) >= 3

    rc = main(["--replay-dir", str(FIXTURES), "--no-rdns", "status", "--markdown"])
    assert rc == 0
    md = capsys.readouterr().out
    assert "# hisense-spy Privacy & Standby Digest" in md
    assert "## Actionable Alerts" in md


def test_cli_run_single_tick_then_status_from_sqlite(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "run.db"
    jsonl_path = tmp_path / "events.jsonl"
    rc = main(
        [
            "--replay-dir",
            str(FIXTURES),
            "--no-rdns",
            "run",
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

    # Now `status` reads straight from the SQLite DB without needing --replay-dir!
    rc2 = main(["status", "--sqlite", str(db_path), "--json"])
    assert rc2 == 0
    digest = json.loads(capsys.readouterr().out)
    assert digest["samples"]["total"] == 1
    assert digest["status"]["wakefulness"] == "Awake"
