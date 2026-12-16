"""Unified Overnight Standby & Actionable Privacy Digest builder (shared by CLI and Web API)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from hisense_spy.analysis.insights import evaluate_insights
from hisense_spy.analysis.plots import braille_plot, braille_sparkline
from hisense_spy.sinks.sqlite import TelemetryRepository, collapse_standby_intervals


def fmt_bytes(num: int | float) -> str:
    val = float(num or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{int(num)} B"


def build_digest(
    repo: TelemetryRepository,
    *,
    hours: float = 24.0,
    now: float | None = None,
) -> dict[str, Any]:
    """Assemble the complete actionable privacy & standby digest from SQLite."""
    status = repo.get_latest_status()
    if status is not None:
        status = dict(status)
        status["adb_connected"] = bool(status.get("adb_connected"))
        if status.get("cast_reachable") is not None:
            status["cast_reachable"] = bool(status["cast_reachable"])
    power_hist = repo.get_power_history(hours=hours, now=now)
    leaks = repo.get_standby_leaks(hours=hours, now=now)
    talkers = repo.get_top_talkers(hours=hours, now=now)
    all_sockets = repo.get_active_sockets(include_listen=False)
    wan_sockets = [
        s for s in all_sockets if s.get("scope") in ("dns_bypass", "wan_https", "wan_other")
    ]
    dns_summary = repo.get_dns_summary(hours=hours, now=now)
    audit = repo.get_latest_audit()
    insights = [
        i.to_dict()
        for i in evaluate_insights(
            status=status,
            talkers=talkers,
            standby_leaks=leaks,
            sockets=all_sockets,
            audit=audit,
            dns_summary=dns_summary,
            power_history=power_hist,
            hours=hours,
        )
    ]
    devices = repo.get_devices()
    timeseries = repo.get_traffic_timeseries(hours=hours, now=now)
    uid_tx_series = repo.get_uid_tx_series(hours=hours)

    awake_n = sum(1 for p in power_hist if p.get("wakefulness") == "Awake")
    standby_n = sum(1 for p in power_hist if p.get("wakefulness") != "Awake")
    standby_intervals = collapse_standby_intervals(power_hist)

    top_with_series: list[dict[str, Any]] = []
    for row in talkers[:15]:
        item = dict(row)
        item["tx_series"] = uid_tx_series.get(int(row["uid"]), [])
        top_with_series.append(item)

    return {
        "hours": hours,
        "status": status,
        "device": (audit or {}).get("device") or (devices[0] if devices else None),
        "samples": {
            "total": len(power_hist),
            "awake": awake_n,
            "standby": standby_n,
        },
        "summary": {
            "high_alerts": sum(1 for i in insights if i.get("severity") == "high"),
            "total_alerts": len(insights),
            "standby_leak_packages": len(leaks),
            "standby_leak_tx_bytes": sum(int(r.get("standby_tx_bytes") or 0) for r in leaks),
            "total_tx_bytes": sum(int(r.get("tx_bytes") or 0) for r in talkers),
            "total_rx_bytes": sum(int(r.get("rx_bytes") or 0) for r in talkers),
            "total_tx_packets": sum(int(b.get("tx_packets") or 0) for b in timeseries),
            "total_rx_packets": sum(int(b.get("rx_packets") or 0) for b in timeseries),
            "wan_sockets": len(wan_sockets),
            "dns_domains": len(dns_summary),
            "dns_queries": sum(int(d.get("query_count") or 0) for d in dns_summary),
        },
        "insights": insights,
        "standby_leaks": leaks,
        "top_talkers": top_with_series,
        "wan_sockets": wan_sockets,
        "dns_summary": dns_summary[:25],
        "timeseries": timeseries,
        "standby_intervals": standby_intervals,
    }


def format_digest_text(digest: dict[str, Any]) -> str:
    """Format a digest dict as clean terminal text."""
    lines: list[str] = []
    hours = float(digest.get("hours") or 24.0)
    status = digest.get("status")
    samples = digest.get("samples", {})
    device = digest.get("device")

    lines.append(f"=== hisense-spy Status & Actionable Digest (last {hours:.0f}h) ===")
    if device:
        mfr = device.get("manufacturer", "")
        model = device.get("model", "")
        dev = device.get("device", "")
        rel = device.get("android_release", "")
        lines.append(f"Device:     {mfr} {model} ({dev}) | Android {rel}")
    if status:
        adb_s = "Connected" if status.get("adb_connected") else "Disconnected"
        lines.append(
            f"TV Status:  ADB={adb_s} | Power={status.get('wakefulness', 'Unknown')} | "
            f"Active={status.get('active_package') or 'none'}"
        )
        lines.append(
            f"Coverage:   {samples.get('total', 0)} polls "
            f"({samples.get('awake', 0)} Awake / {samples.get('standby', 0)} Standby)"
        )
    else:
        lines.append("TV Status:  No telemetry recorded yet. Run `hisense-spy run` to start collecting.")

    insights = digest.get("insights", [])
    lines.append(f"\nActionable Alerts ({len(insights)}):")
    if not insights:
        lines.append("  None — no privacy or standby alerts active.")
    for item in insights:
        lines.append(f"  [{str(item['severity']).upper():6}] {item['title']}")
        lines.append(f"           {item['summary']}")
        lines.append(f"           Evidence: {item['evidence']}")
        lines.append(f"           Action:   {item['recommendation']}")

    leaks = digest.get("standby_leaks", [])
    lines.append(f"\nStandby Upload Watchlist ({len(leaks)} package(s)):")
    if not leaks:
        lines.append("  None recorded in this window.")
    for r in leaks[:10]:
        lines.append(
            f"  [{r['category']:<14}] {r['primary_label']:<36} "
            f"Standby TX={fmt_bytes(int(r['standby_tx_bytes'])):>10} ({r['leak_events']} events)"
        )

    wan_sockets = digest.get("wan_sockets", [])
    lines.append(f"\nExternal WAN Sockets ({len(wan_sockets)} active):")
    if not wan_sockets:
        lines.append("  None active.")
    for s in wan_sockets[:12]:
        owner = s.get("matched_domain") or s.get("ip_owner") or s.get("rdns") or "—"
        lines.append(
            f"  [{s['scope']:<10}] {s['primary_label']:<34} -> {owner:<28} ({s['remote_ip']}:{s['remote_port']})"
        )

    talkers = digest.get("top_talkers", [])
    if talkers:
        lines.append(f"\nTop Talkers (top {min(len(talkers), 8)} by TX):")
        for t in talkers[:8]:
            spark = braille_sparkline(t.get("tx_series") or [], width=10)
            lines.append(
                f"  [{t['category']:<14}] {t['primary_label']:<34} "
                f"{spark}  TX={fmt_bytes(int(t['tx_bytes'])):>10}  RX={fmt_bytes(int(t['rx_bytes'])):>10}"
            )

    ts_rows = digest.get("timeseries", [])
    if len(ts_rows) >= 2:
        tx_vals = [float(b.get("tx_bytes") or 0) for b in ts_rows]
        tx_pkts = sum(int(b.get("tx_packets") or 0) for b in ts_rows)
        rx_pkts = sum(int(b.get("rx_packets") or 0) for b in ts_rows)
        t_start = datetime.fromtimestamp(ts_rows[0]["bucket_start_epoch"]).strftime("%H:%M")
        t_end = datetime.fromtimestamp(ts_rows[-1]["bucket_start_epoch"]).strftime("%H:%M")
        lines.append("")
        lines.append(
            braille_plot(
                tx_vals,
                width=48,
                height=5,
                title=f"Hourly TX Volume Trend ({len(ts_rows)} buckets | Packets: {tx_pkts:,} TX / {rx_pkts:,} RX):",
                fmt_value=fmt_bytes,
                x_start_label=t_start,
                x_end_label=t_end,
            )
        )

    dns_summary = digest.get("dns_summary", [])
    if dns_summary:
        lines.append(f"\nTop Queried Domains ({len(dns_summary)} unique):")
        for d in dns_summary[:10]:
            lines.append(
                f"  [{d['domain_category']:<14}] {d['domain']:<40} {d['query_count']}x ({d['unique_ips']} IPs)"
            )
    else:
        lines.append(
            "\nDNS Domain Correlation: inactive (run `hisense-spy run --dns-port 53` and point TV DNS to this host)."
        )
    return "\n".join(lines)


def format_digest_markdown(digest: dict[str, Any]) -> str:
    """Format a digest dict as shareable Markdown (used by CLI `--markdown` and Web Export)."""
    hours = float(digest.get("hours") or 24.0)
    status = digest.get("status") or {}
    samples = digest.get("samples") or {}
    summary = digest.get("summary") or {}

    md: list[str] = [
        f"# hisense-spy Privacy & Standby Digest (Last {hours:.0f}h)",
        "",
        "## Overview",
        f"- **ADB Connected:** `{bool(status.get('adb_connected'))}`",
        f"- **Power State:** `{status.get('wakefulness', 'Unknown')}`",
        f"- **Poll Coverage:** {samples.get('total', 0)} polls ({samples.get('awake', 0)} Awake / {samples.get('standby', 0)} Standby)",
        f"- **24h Traffic:** TX `{fmt_bytes(summary.get('total_tx_bytes', 0))}` / RX `{fmt_bytes(summary.get('total_rx_bytes', 0))}`",
        f"- **Standby TX Leaks:** `{fmt_bytes(summary.get('standby_leak_tx_bytes', 0))}` across {summary.get('standby_leak_packages', 0)} package(s)",
        f"- **External WAN Sockets:** {summary.get('wan_sockets', 0)} | **DNS Queries Logged:** {summary.get('dns_queries', 0)}",
        "",
        "## Actionable Alerts",
    ]
    insights = digest.get("insights", [])
    if not insights:
        md.append("_No active alerts._")
    else:
        for i in insights:
            md.append(f"- **[{str(i['severity']).upper()}] {i['title']}** — {i['summary']}")
            md.append(f"  - *Evidence:* `{i['evidence']}`")
            md.append(f"  - *Action:* {i['recommendation']}")

    md.extend(["", "## Standby Upload Watchlist"])
    leaks = digest.get("standby_leaks", [])
    if not leaks:
        md.append("_No standby uploads recorded in this window._")
    else:
        md.append("| Package | Category | Standby TX | Events |")
        md.append("| :--- | :--- | ---: | ---: |")
        for r in leaks:
            md.append(
                f"| `{r['primary_label']}` | `{r['category']}` | {fmt_bytes(r['standby_tx_bytes'])} | {r['leak_events']} |"
            )

    md.extend(["", "## External WAN Sockets"])
    socks = digest.get("wan_sockets", [])
    if not socks:
        md.append("_No external WAN sockets active._")
    else:
        md.append("| Package | Scope | Owner / Domain | Endpoint |")
        md.append("| :--- | :--- | :--- | :--- |")
        for s in socks[:25]:
            owner = s.get("matched_domain") or s.get("ip_owner") or s.get("rdns") or "—"
            md.append(
                f"| `{s['primary_label']}` | `{s['scope']}` | `{owner}` | `{s['remote_ip']}:{s['remote_port']}` |"
            )

    dns_items = digest.get("dns_summary", [])
    if dns_items:
        md.extend(["", "## Top Queried Domains", "| Domain | Category | Queries | IPs |", "| :--- | :--- | ---: | ---: |"])
        for d in dns_items[:20]:
            md.append(
                f"| `{d['domain']}` | `{d['domain_category']}` | {d['query_count']} | {d['unique_ips']} |"
            )

    return "\n".join(md) + "\n"
