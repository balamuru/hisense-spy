"""Tests for the read-only Debloat, Hardening & Performance Tuning Advisor."""

from __future__ import annotations

import pytest

from hisense_spy.analysis.debloat import evaluate_debloat_plan, resolve_debloat_action_commands
from hisense_spy.transport.actions import ActionNotAllowedError, validate_action_command


def test_debloat_plan_covers_all_action_types_with_undo_commands() -> None:
    installed = [
        {"package": "com.vt.tv.smartsense", "uid": 1000, "category": "hisense_vidaa"},
        {"package": "com.vt.tv.aiot", "uid": 10082, "category": "hisense_vidaa"},
        {"package": "com.hisense.odinbrowser", "uid": 10084, "category": "hisense_vidaa"},
        {"package": "com.mediatek.AirplayAPK", "uid": 10047, "category": "mediatek"},
        {"package": "com.google.android.gms", "uid": 10058, "category": "google_tv"},
        {"package": "com.google.android.apps.tv.launcherx", "uid": 10054, "category": "google_tv"},
    ]
    talkers = [
        {"uid": 10047, "tx_bytes": 10_000_000, "rx_bytes": 45_000_000, "standby_tx_bytes": 250_000},
        {"uid": 10054, "tx_bytes": 1_200_000, "rx_bytes": 47_000_000, "standby_tx_bytes": 0},
    ]
    standby_leaks = [
        {
            "uid": 10089,
            "primary_label": "com.netflix.ninja",
            "category": "streaming_app",
            "standby_tx_bytes": 500_000,
        }
    ]
    audit = {
        "flags": [
            {"namespace": "global", "key": "acr_service_enable", "value": "1", "risk": "high"},
            {"namespace": "secure", "key": "location_mode", "value": "0", "risk": "low"},
            {"namespace": "global", "key": "private_dns_mode", "value": "unset", "risk": "medium"},
            {"namespace": "global", "key": "upload_apk_enable", "value": "1", "risk": "medium"},
        ],
        "running_vendor_services": [{"package": "com.vt.tv.smartsense"}],
    }

    plan = evaluate_debloat_plan(
        installed_packages=installed,
        talkers=talkers,
        standby_leaks=standby_leaks,
        audit=audit,
        tv_host="192.168.1.120",
    )

    items = plan["items"]
    by_id = {i["id"]: i for i in items}
    actions = {i["action"] for i in items}
    assert {"disable", "enable", "uninstall", "setting", "keep"}.issubset(actions)

    # Safe vendor disable with undo command
    assert by_id["pkg:com.vt.tv.aiot"]["action"] == "disable"
    assert by_id["pkg:com.vt.tv.aiot"]["safety"] == "safe"
    assert "pm disable-user --user 0 com.vt.tv.aiot" in by_id["pkg:com.vt.tv.aiot"]["command"]
    assert "pm enable com.vt.tv.aiot" in by_id["pkg:com.vt.tv.aiot"]["undo_command"]

    # Uninstallable vendor browser with install-existing undo
    assert by_id["pkg:com.hisense.odinbrowser"]["action"] == "uninstall"
    assert "pm uninstall --user 0 com.hisense.odinbrowser" in by_id["pkg:com.hisense.odinbrowser"]["command"]
    assert "install-existing com.hisense.odinbrowser" in by_id["pkg:com.hisense.odinbrowser"]["undo_command"]

    # Already-hardened location_mode=0 must report status="applied"
    assert by_id["setting:location_mode"]["status"] == "applied"
    # Active ACR flag must report status="recommended"
    assert by_id["setting:acr_service_enable"]["status"] == "recommended"
    assert "settings put global acr_service_enable 0" in by_id["setting:acr_service_enable"]["command"]

    # Dynamic standby leak AppOps suggestion for chatty streaming app
    assert "appops:com.netflix.ninja" in by_id
    assert "RUN_IN_BACKGROUND ignore" in by_id["appops:com.netflix.ninja"]["command"]

    # Safety guard keeps core Google Play Services protected
    assert by_id["pkg:com.google.android.gms"]["action"] == "keep"
    assert by_id["pkg:com.google.android.gms"]["status"] == "protected"

    # Every item has a non-empty command and undo_command
    assert all(i["command"] and i["undo_command"] for i in items)
    assert plan["summary"]["actionable"] > 0
    assert plan["summary"]["applied"] >= 1
    assert plan["summary"]["protected"] >= 1


def test_live_led_states_reflect_disabled_uninstalled_appops_and_animations() -> None:
    audit = {
        "disabled_packages": ["com.vt.tv.aiot"],
        "uninstalled_packages": ["com.hisense.odinbrowser"],
        "bg_restricted_packages": ["com.netflix.ninja"],
        "flags": [
            {"namespace": "global", "key": "window_animation_scale", "value": "0.5", "risk": "info"},
            {"namespace": "global", "key": "transition_animation_scale", "value": "0.5", "risk": "info"},
            {"namespace": "global", "key": "animator_duration_scale", "value": "0.5", "risk": "info"},
        ],
    }
    plan = evaluate_debloat_plan(
        installed_packages=[{"package": "com.vt.tv.aiot", "uid": 10082, "category": "hisense_vidaa"}],
        talkers=[],
        standby_leaks=[],
        audit=audit,
        tv_host="192.168.1.120",
        actions_enabled=True,
    )
    by_id = {i["id"]: i for i in plan["items"]}
    assert by_id["pkg:com.vt.tv.aiot"]["led_state"] == "applied"
    assert by_id["pkg:com.hisense.odinbrowser"]["led_state"] == "applied"
    assert by_id["pkg:com.hisense.odinbrowser"]["status"] == "applied"
    assert by_id["appops:com.netflix.ninja"]["led_state"] == "applied"
    assert by_id["setting:animation_scales"]["led_state"] == "applied"
    assert by_id["enable:apps_only_or_projectivy"]["led_state"] == "manual"
    assert by_id["enable:apps_only_or_projectivy"]["actionable"] is False


def test_action_resolver_and_allowlist_security() -> None:
    assert resolve_debloat_action_commands("pkg:com.vt.tv.aiot", "apply") == [
        "pm disable-user --user 0 com.vt.tv.aiot"
    ]
    assert resolve_debloat_action_commands("pkg:com.vt.tv.aiot", "undo") == [
        "pm enable com.vt.tv.aiot"
    ]
    assert resolve_debloat_action_commands("pkg:com.hisense.odinbrowser", "undo") == [
        "cmd package install-existing com.hisense.odinbrowser"
    ]
    anim_cmds = resolve_debloat_action_commands("setting:animation_scales", "apply")
    assert len(anim_cmds) == 3
    for cmd in anim_cmds:
        assert validate_action_command(cmd) == cmd

    # Protected & manual-only & injection attempts must be rejected
    with pytest.raises(ValueError):
        resolve_debloat_action_commands("pkg:com.google.android.gms", "apply")
    with pytest.raises(ValueError):
        resolve_debloat_action_commands("enable:apps_only_or_projectivy", "apply")
    with pytest.raises(ValueError):
        resolve_debloat_action_commands("appops:com.foo;reboot", "apply")

    for bad_cmd in (
        "reboot",
        "rm -rf /data",
        "pm disable-user --user 0 com.foo; reboot",
        "settings put global adb_enabled 0",
        "pm uninstall com.google.android.gms",
    ):
        with pytest.raises(ActionNotAllowedError):
            validate_action_command(bad_cmd)


def test_meminfo_usagestats_parsers_and_userapp_uninstall_guard() -> None:
    from hisense_spy.parsers.apps import (
        parse_meminfo_by_package,
        parse_ps_rss_by_package,
        parse_usagestats_by_package,
    )

    ps_raw = """\
   RSS NAME
  2508 init
 97612 com.google.android.katniss:search
 71200 com.google.android.katniss:interactor
186244 com.google.android.gms
"""
    ps_mem = parse_ps_rss_by_package(ps_raw)
    assert ps_mem["com.google.android.katniss"] == 168812
    assert ps_mem["com.google.android.gms"] == 186244
    assert "init" not in ps_mem

    mem_raw = """\
Total RSS by process:
    217,948K: com.tubitv (pid 8774)
    142,600K: com.google.android.apps.tv.launcherx (pid 16092 / activities)
     83,152K: com.google.android.apps.tv.launcherx:coreservices (pid 30761)
Total PSS by process:
    150,000K: com.tubitv (pid 8774)
     90,000K: com.google.android.apps.tv.launcherx (pid 16092 / activities)
     40,000K: com.google.android.apps.tv.launcherx:coreservices (pid 30761)
Total PSS by OOM adjustment:
"""
    mem = parse_meminfo_by_package(mem_raw)
    assert mem["com.tubitv"] == 150000
    assert mem["com.google.android.apps.tv.launcherx"] == 130000  # 90k + 40k aggregated

    usage_raw = """\
      package=com.tubitv totalTimeUsed="00:00" lastTimeUsed="1969-12-31 18:00:00" appLaunchCount=0
      package=tv.willow totalTimeUsed="12:30" lastTimeUsed="2026-12-15 20:00:00" appLaunchCount=3
      package=tv.willow totalTimeUsed="14:00" lastTimeUsed="2026-12-16 09:36:14" appLaunchCount=5
"""
    usage = parse_usagestats_by_package(usage_raw)
    assert usage["com.tubitv"]["last_used_ts"] == 0.0
    assert usage["com.tubitv"]["last_used_str"] == ""
    assert usage["tv.willow"]["launch_count"] == 5
    assert usage["tv.willow"]["last_used_str"] == "2026-12-16 09:36:14"
    assert usage["tv.willow"]["last_used_ts"] > 0

    audit = {
        "app_inventory": [
            {
                "package": "com.tubitv",
                "uid": 10099,
                "category": "streaming_app",
                "is_user_app": True,
                "ram_kb": 150000,
                "last_used_ts": 0.0,
                "last_used_str": "",
                "launch_count": 0,
                "total_time_used": "00:00",
                "disabled": False,
            },
            {
                "package": "com.google.android.gms",
                "uid": 10058,
                "category": "google_tv",
                "is_user_app": False,
                "ram_kb": 169000,
                "last_used_ts": 0.0,
                "last_used_str": "",
                "launch_count": 0,
                "total_time_used": "00:00",
                "disabled": False,
            },
        ]
    }
    assert resolve_debloat_action_commands("userapp:com.tubitv", "apply", audit=audit) == [
        "pm uninstall --user 0 com.tubitv"
    ]
    # Non-user / system packages must be rejected by userapp: guard
    with pytest.raises(ValueError):
        resolve_debloat_action_commands("userapp:com.google.android.gms", "apply", audit=audit)
    with pytest.raises(ValueError):
        resolve_debloat_action_commands("userapp:com.not.a.userapp", "apply", audit=audit)

    plan = evaluate_debloat_plan(
        installed_packages=[],
        talkers=[],
        standby_leaks=[],
        audit=audit,
        tv_host="192.168.1.120",
        actions_enabled=True,
    )
    apps_by_pkg = {a["package"]: a for a in plan["apps"]}
    assert apps_by_pkg["com.tubitv"]["uninstallable"] is True
    assert apps_by_pkg["com.google.android.gms"]["uninstallable"] is False
    assert apps_by_pkg["com.google.android.gms"]["protected"] is True
