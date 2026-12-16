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
