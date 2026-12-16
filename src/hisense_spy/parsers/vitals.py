"""Pure parsers and stateful delta tracker for TV hardware vitals (/proc + df)."""

from __future__ import annotations

import re

from hisense_spy.models import SystemVitals

_UINT32_MOD = 1 << 32
_MEMINFO_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+(\d+)\s*kB", re.IGNORECASE)
_CORE_RE = re.compile(r"^cpu(\d+)\s+")


def parse_proc_stat(raw: str) -> tuple[int, int, int, int] | None:
    """Parse `/proc/stat` into (total_jiffies, idle_jiffies, iowait_jiffies, cpu_cores)."""
    total = 0
    idle = 0
    iowait = 0
    found = False
    cores = 0
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("cpu "):
            parts = stripped.split()
            nums = [int(p) for p in parts[1:] if p.isdigit()]
            if len(nums) >= 4:
                total = sum(nums)
                idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
                iowait = nums[4] if len(nums) > 4 else 0
                found = True
        elif _CORE_RE.match(stripped):
            cores += 1
    if not found:
        return None
    return total, idle, iowait, cores


def parse_proc_loadavg(raw: str) -> tuple[float, float, float]:
    """Parse `/proc/loadavg` into (load_1m, load_5m, load_15m)."""
    parts = raw.strip().split()
    if len(parts) < 3:
        return (0.0, 0.0, 0.0)
    try:
        return (float(parts[0]), float(parts[1]), float(parts[2]))
    except ValueError:
        return (0.0, 0.0, 0.0)


def parse_proc_meminfo(raw: str) -> tuple[int, int, int, int]:
    """Parse `/proc/meminfo` into (mem_total_kb, mem_avail_kb, swap_total_kb, swap_used_kb)."""
    vals: dict[str, int] = {}
    for line in raw.splitlines():
        m = _MEMINFO_RE.match(line.strip())
        if m:
            vals[m.group(1)] = int(m.group(2))
    total = vals.get("MemTotal", 0)
    if "MemAvailable" in vals:
        avail = vals["MemAvailable"]
    else:
        avail = vals.get("MemFree", 0) + vals.get("Buffers", 0) + vals.get("Cached", 0)
    avail = min(avail, total) if total > 0 else avail
    swap_total = vals.get("SwapTotal", 0)
    swap_free = vals.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    return total, avail, swap_total, swap_used


def parse_df_kb(raw: str) -> tuple[int, int, int, float]:
    """Parse `df -k /data` into (total_kb, used_kb, avail_kb, used_percent)."""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if len(lines) < 2:
        return (0, 0, 0, 0.0)
    # Handle wrapped filesystem lines by joining data lines after header
    parts = " ".join(lines[1:]).split()
    if len(parts) < 5:
        return (0, 0, 0, 0.0)
    # Find first 3 consecutive integers (1K-blocks, Used, Available)
    for i in range(len(parts) - 2):
        if parts[i].isdigit() and parts[i + 1].isdigit() and parts[i + 2].isdigit():
            total_kb = int(parts[i])
            used_kb = int(parts[i + 1])
            avail_kb = int(parts[i + 2])
            pct = round((used_kb / total_kb) * 100.0, 1) if total_kb > 0 else 0.0
            return total_kb, used_kb, avail_kb, pct
    return (0, 0, 0, 0.0)


def parse_proc_net_dev(raw: str) -> dict[str, tuple[int, int]]:
    """Parse `/proc/net/dev` into {iface: (rx_bytes, tx_bytes)}."""
    result: dict[str, tuple[int, int]] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        iface_part, stats_part = line.split(":", 1)
        iface = iface_part.strip()
        nums = stats_part.split()
        if len(nums) >= 9 and nums[0].isdigit() and nums[8].isdigit():
            result[iface] = (int(nums[0]), int(nums[8]))
    return result


def _select_primary_iface(net_map: dict[str, tuple[int, int]]) -> tuple[str, int, int]:
    """Pick active TV uplink interface (prefer wlan0 / eth0 with non-zero traffic)."""
    for pref in ("wlan0", "eth0"):
        if pref in net_map and (net_map[pref][0] > 0 or net_map[pref][1] > 0):
            return pref, net_map[pref][0], net_map[pref][1]
    for pref in ("wlan0", "eth0"):
        if pref in net_map:
            return pref, net_map[pref][0], net_map[pref][1]
    for iface, (rx, tx) in net_map.items():
        if iface != "lo" and not iface.startswith("dummy") and (rx > 0 or tx > 0):
            return iface, rx, tx
    return ("", 0, 0)


def _counter_delta(prev: int, curr: int) -> int:
    """Compute non-negative counter delta handling 32-bit wrap-around on ARM32 kernels."""
    if curr >= prev:
        return curr - prev
    # Handle 32-bit unsigned rollover when previous counter was within 32-bit range
    if prev < _UINT32_MOD and curr < _UINT32_MOD:
        wrapped = (_UINT32_MOD - prev) + curr
        # Guard against reboot resets (which would look like a multi-GB jump in 60s)
        if wrapped < 2_000_000_000:
            return wrapped
    return 0


class VitalsTracker:
    """Stateful delta calculator converting cumulative `/proc/stat` & `/proc/net/dev` into rates."""

    def __init__(self) -> None:
        self._prev_ts: float | None = None
        self._prev_cpu: tuple[int, int, int] | None = None
        self._prev_net: tuple[str, int, int] | None = None

    def compute(
        self,
        *,
        timestamp: float,
        stat_raw: str,
        meminfo_raw: str,
        loadavg_raw: str,
        df_raw: str,
        net_dev_raw: str,
    ) -> SystemVitals | None:
        stat = parse_proc_stat(stat_raw)
        mem_total, mem_avail, swap_total, swap_used = parse_proc_meminfo(meminfo_raw)
        load_1m, load_5m, load_15m = parse_proc_loadavg(loadavg_raw)
        disk_total, disk_used, disk_avail, disk_pct = parse_df_kb(df_raw)
        net_map = parse_proc_net_dev(net_dev_raw)
        iface, rx_b, tx_b = _select_primary_iface(net_map)

        if stat is None and mem_total == 0 and disk_total == 0 and not iface:
            return None

        cpu_pct: float | None = None
        iowait_pct: float | None = None
        cpu_cores = stat[3] if stat is not None else 0

        if stat is not None:
            total_j, idle_j, iowait_j, _ = stat
            if self._prev_cpu is not None:
                dt = total_j - self._prev_cpu[0]
                di = idle_j - self._prev_cpu[1]
                dio = iowait_j - self._prev_cpu[2]
                if dt > 0:
                    busy = max(0, dt - max(0, di))
                    cpu_pct = round(min(100.0, (busy / dt) * 100.0), 1)
                    iowait_pct = round(min(100.0, (max(0, dio) / dt) * 100.0), 1)
            self._prev_cpu = (total_j, idle_j, iowait_j)

        rx_bps = 0.0
        tx_bps = 0.0
        if iface:
            if (
                self._prev_net is not None
                and self._prev_ts is not None
                and self._prev_net[0] == iface
            ):
                elapsed = timestamp - self._prev_ts
                if elapsed > 0:
                    rx_bps = round(_counter_delta(self._prev_net[1], rx_b) / elapsed, 1)
                    tx_bps = round(_counter_delta(self._prev_net[2], tx_b) / elapsed, 1)
            self._prev_net = (iface, rx_b, tx_b)

        self._prev_ts = timestamp

        mem_used = max(0, mem_total - mem_avail)
        mem_pct = round((mem_used / mem_total) * 100.0, 1) if mem_total > 0 else 0.0

        return SystemVitals(
            cpu_percent=cpu_pct,
            iowait_percent=iowait_pct,
            cpu_cores=cpu_cores,
            load_1m=load_1m,
            load_5m=load_5m,
            load_15m=load_15m,
            mem_total_kb=mem_total,
            mem_available_kb=mem_avail,
            mem_used_kb=mem_used,
            mem_used_percent=mem_pct,
            swap_total_kb=swap_total,
            swap_used_kb=swap_used,
            disk_total_kb=disk_total,
            disk_used_kb=disk_used,
            disk_avail_kb=disk_avail,
            disk_used_percent=disk_pct,
            net_iface=iface,
            net_rx_bps=rx_bps,
            net_tx_bps=tx_bps,
        )
