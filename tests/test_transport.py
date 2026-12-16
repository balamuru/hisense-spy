"""Tests for FR-02: Strict passive read-only transport guardrail."""

from __future__ import annotations

import pytest

from hisense_spy.transport.base import ReadOnlyViolationError, validate_readonly_command
from hisense_spy.transport.replay import ReplayTransport


@pytest.mark.parametrize(
    "cmd",
    [
        "getprop ro.product.model",
        "pm list packages -U",
        "dumpsys netstats detail --checkin",
        "dumpsys power",
        "dumpsys activity top",
        "dumpsys activity services",
        "dumpsys media_session",
        "dumpsys jobscheduler",
        "dumpsys connectivity",
        "cat /proc/net/tcp",
        "cat /proc/net/tcp6 /proc/net/udp6",
        "cat /proc/net/dev",
        "cat /proc/stat",
        "cat /proc/meminfo",
        "cat /proc/loadavg",
        "df -k /data",
        "ps -A -o RSS,NAME",
        "settings list global",
        "settings get secure location_mode",
        "cmd appops query-op --user 0 GET_USAGE_STATS allow",
        "cmd appops get com.vidaa.oemtabcontentprovider",
    ],
)
def test_allowlisted_readonly_commands_succeed(cmd: str) -> None:
    assert validate_readonly_command(cmd) == cmd


@pytest.mark.parametrize(
    "cmd",
    [
        "pm disable-user --user 0 com.vidaa.oemtabcontentprovider",
        "pm uninstall com.hisense.odinbrowser",
        "settings put global private_dns_mode hostname",
        "cmd appops set com.google.android.gms GET_USAGE_STATS ignore",
        "cmd netpolicy add restrict-background-blacklist 10082",
        "am force-stop com.netflix.ninja",
        "input keyevent 26",
        "reboot",
        "rm -rf /sdcard/test",
        "",
    ],
)
def test_mutating_commands_raise_readonly_violation(cmd: str) -> None:
    with pytest.raises(ReadOnlyViolationError):
        validate_readonly_command(cmd)

    transport = ReplayTransport()
    with pytest.raises(ReadOnlyViolationError):
        transport.shell(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "dumpsys power; reboot",
        "pm list packages -U && settings put global acr_service_enable 0",
        "cat /proc/net/tcp | head -n 5",
        "getprop $(reboot)",
        "dumpsys power > /sdcard/out.txt",
        "dumpsys power\nreboot",
    ],
)
def test_shell_metacharacter_injection_blocked(cmd: str) -> None:
    with pytest.raises(ReadOnlyViolationError):
        validate_readonly_command(cmd)


def test_adb_timeout_kills_process_group_and_never_hangs_on_forked_child(tmp_path) -> None:
    """Guard against adb fork-server holding stdout/stderr pipes open past timeout."""
    import os
    import stat
    import time
    from hisense_spy.transport.adb import AdbTransport
    from hisense_spy.transport.base import TransportError

    fake_adb = tmp_path / "fake_adb.sh"
    fake_adb.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"start-server\" ] || [ \"$1\" = \"disconnect\" ] || [ \"$1\" = \"kill-server\" ]; then\n"
        "  exit 0\n"
        "fi\n"
        "sleep 30 &\n"
        "sleep 30\n",
        encoding="utf-8",
    )
    os.chmod(fake_adb, stat.S_IRWXU)

    t = AdbTransport(host="192.168.1.120", adb_binary=str(fake_adb), timeout_sec=0.25)
    t0 = time.monotonic()
    with pytest.raises(TransportError, match="timed out"):
        t._run_adb(["devices"], timeout=0.25)
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0, f"AdbTransport hung for {elapsed:.2f}s waiting on child pipe!"
    assert t._consecutive_timeouts == 1
