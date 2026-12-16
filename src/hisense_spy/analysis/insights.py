"""Rule-based Actionable Insights & Alerts engine turning raw telemetry into plain-English findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Literal

AlertSeverity = Literal["high", "medium", "low", "info"]


@dataclass(frozen=True)
class AlertInsight:
    id: str
    severity: AlertSeverity
    category: str
    title: str
    summary: str
    evidence: str
    recommendation: str
    package_label: str = ""
    metric_value: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _fmt_bytes(num: int | float) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{int(num)} B"


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def evaluate_insights(
    *,
    status: dict[str, Any] | None,
    talkers: list[dict[str, Any]],
    standby_leaks: list[dict[str, Any]],
    sockets: list[dict[str, Any]],
    audit: dict[str, Any] | None,
    dns_summary: list[dict[str, Any]] | None = None,
    power_history: list[dict[str, Any]] | None = None,
    hours: float = 24.0,
) -> list[AlertInsight]:
    """Evaluate persisted telemetry into prioritized, human-readable actionable insights."""
    insights: list[AlertInsight] = []
    active_pkg = (status or {}).get("active_package", "")

    # 1. Vendor (Hisense/VIDAA/MediaTek) holding live WAN sockets
    vendor_wan = [
        s
        for s in sockets
        if s.get("category") in ("hisense_vidaa", "mediatek")
        and s.get("scope") in ("wan_https", "wan_other", "dns_bypass")
    ]
    if vendor_wan:
        pkgs = sorted({str(s.get("primary_label") or f"uid_{s.get('uid')}") for s in vendor_wan})
        dests = sorted(
            {
                str(
                    s.get("matched_domain")
                    or s.get("rdns")
                    or s.get("ip_owner")
                    or s.get("remote_ip")
                )
                for s in vendor_wan
            }
        )
        insights.append(
            AlertInsight(
                id="vendor_wan_socket",
                severity="high",
                category="vendor_wan",
                title="Vendor service has an active internet connection",
                summary=f"{len(vendor_wan)} active WAN socket(s) owned by Hisense/VIDAA/MediaTek packages.",
                evidence=f"Packages: {', '.join(pkgs)} -> {', '.join(dests[:4])}",
                recommendation="Monitor during standby; enable DNS logging to inspect exact endpoints before deciding whether to disable the package.",
                package_label=pkgs[0],
                metric_value=float(len(vendor_wan)),
            )
        )

    # 2. Standby TX leaks (uploading while TV is Asleep / Dozing)
    for leak in standby_leaks:
        tx_b = int(leak.get("standby_tx_bytes") or 0)
        if tx_b < 50_000:
            continue
        pkg = str(leak.get("primary_label") or f"uid_{leak.get('uid')}")
        cat = str(leak.get("category") or "unknown")
        sev: AlertSeverity = "high" if (tx_b >= 250_000 or cat in ("hisense_vidaa", "mediatek")) else "medium"
        insights.append(
            AlertInsight(
                id=f"standby_leak_{leak.get('uid')}",
                severity=sev,
                category="standby_leak",
                title=f"Standby upload detected: {pkg}",
                summary=f"Uploaded {_fmt_bytes(tx_b)} across {leak.get('leak_events', 1)} poll(s) while the TV was asleep.",
                evidence=f"Category: {cat} | Standby TX: {_fmt_bytes(tx_b)} | Standby RX: {_fmt_bytes(leak.get('standby_rx_bytes') or 0)}",
                recommendation="If you don't actively use this feature while the TV is off, it is a top candidate to restrict background data (appops/netpolicy) or disable.",
                package_label=pkg,
                metric_value=float(tx_b),
            )
        )

    # 3. High-volume background/vendor chatter over the 24h window (non-streaming packages)
    for row in talkers:
        cat = str(row.get("category") or "unknown")
        pkg = str(row.get("primary_label") or f"uid_{row.get('uid')}")
        tx_b = int(row.get("tx_bytes") or 0)
        rx_b = int(row.get("rx_bytes") or 0)
        if cat in ("streaming_app", "kernel_root", "android_system"):
            continue
        if pkg == active_pkg:
            continue
        if cat in ("hisense_vidaa", "mediatek") and tx_b >= 2_000_000:
            insights.append(
                AlertInsight(
                    id=f"vendor_chatter_{row.get('uid')}",
                    severity="medium",
                    category="idle_chatter",
                    title=f"High vendor background traffic: {pkg}",
                    summary=f"Transferred {_fmt_bytes(tx_b)} TX / {_fmt_bytes(rx_b)} RX over {hours:.0f}h despite not being a streaming app.",
                    evidence=f"UID {row.get('uid')} [{cat}] | 24h TX={_fmt_bytes(tx_b)}, RX={_fmt_bytes(rx_b)}",
                    recommendation="Check whether you actually use AirPlay / DLNA / VIDAA services on this TV; if not, monitor overnight standby uploads and consider freezing the package.",
                    package_label=pkg,
                    metric_value=float(tx_b),
                )
            )
        elif cat == "google_tv" and tx_b >= 10_000_000:
            insights.append(
                AlertInsight(
                    id=f"google_chatter_{row.get('uid')}",
                    severity="low",
                    category="idle_chatter",
                    title=f"Elevated Google TV service traffic: {pkg}",
                    summary=f"Transferred {_fmt_bytes(tx_b)} TX / {_fmt_bytes(rx_b)} RX over {hours:.0f}h.",
                    evidence=f"UID {row.get('uid')} [{cat}] — often includes LAN Cast heartbeats plus Google cloud sync.",
                    recommendation="Watch the Standby Leak Watchlist to separate active Cast usage from overnight background uploads.",
                    package_label=pkg,
                    metric_value=float(tx_b),
                )
            )

    # 4. ACR / Tracker / Vendor DNS queries (populated once DNS logger is active)
    if dns_summary:
        tracker_domains = [
            d for d in dns_summary if d.get("domain_category") in ("acr_tracker", "hisense_vidaa")
        ]
        if tracker_domains:
            total_q = sum(int(d.get("query_count") or 0) for d in tracker_domains)
            top_names = [f"{d['domain']} ({d['query_count']}x)" for d in tracker_domains[:4]]
            has_acr = any(d.get("domain_category") == "acr_tracker" for d in tracker_domains)
            insights.append(
                AlertInsight(
                    id="dns_vendor_or_acr_queries",
                    severity="high" if has_acr else "medium",
                    category="acr_domain",
                    title="ACR / Ad-tracker or Hisense telemetry domains queried",
                    summary=f"Observed {total_q} DNS lookup(s) to {len(tracker_domains)} telemetry/vendor domain(s) in the last {hours:.0f}h.",
                    evidence=", ".join(top_names),
                    recommendation="Review these domains in the DNS panel; you can later block unwanted ones via NextDNS, AdGuard Home, or Pi-hole.",
                    metric_value=float(total_q),
                )
            )

    # 5. Audit-derived privacy posture alerts
    if audit:
        flags = {f.get("key"): f for f in audit.get("flags", []) if isinstance(f, dict)}

        if flags.get("acr_service_enable", {}).get("risk") == "high":
            running_vt = [
                s.get("package")
                for s in audit.get("running_vendor_services", [])
                if str(s.get("package", "")).startswith(("com.vt.", "com.vidaa.", "net.vidaatv."))
            ]
            insights.append(
                AlertInsight(
                    id="privacy_acr_enabled",
                    severity="high",
                    category="privacy_flag",
                    title="Hisense ACR service flag is enabled (acr_service_enable=1)",
                    summary="Automatic Content Recognition flag is ON even though firmware reports acr_support=false.",
                    evidence=f"Running VT/VIDAA services: {', '.join(sorted(set(running_vt))[:4]) or 'detected'}",
                    recommendation="Keep observing passively first; if you later want to harden privacy, disable Viewing Information Services in TV Settings or freeze unused com.vt.* telemetry packages.",
                    metric_value=1.0,
                )
            )

        if flags.get("location_mode", {}).get("risk") == "high":
            loc_jobs = [
                j
                for j in audit.get("scheduled_jobs", [])
                if "location" in str(j.get("service", "")).lower()
            ]
            insights.append(
                AlertInsight(
                    id="privacy_location_enabled",
                    severity="high",
                    category="privacy_flag",
                    title="High-accuracy location tracking is ON for a stationary TV",
                    summary=f"Android location_mode={flags['location_mode'].get('value')} with {len(loc_jobs)} scheduled location-reporting job(s).",
                    evidence="TV Settings -> Privacy -> Location is enabled; Google Play Services schedules periodic location reporting.",
                    recommendation="Turn off Location in TV Settings -> Privacy -> Location (zero impact on Netflix/YouTube/HDMI).",
                    package_label="com.google.android.gms",
                    metric_value=float(len(loc_jobs) or 1),
                )
            )

        if flags.get("hardcoded_dns_bypass", {}).get("risk") == "high":
            val = str(flags["hardcoded_dns_bypass"].get("value", ""))
            insights.append(
                AlertInsight(
                    id="dns_bypass_active",
                    severity="medium",
                    category="dns_bypass",
                    title=f"Hardcoded DNS bypass detected ({val})",
                    summary="An app is querying public DNS directly (port 53/853), bypassing your local router/DNS logger.",
                    evidence=f"Bypassing package(s): {val} (e.g. 8.8.8.8:53)",
                    recommendation="Common for Netflix anti-VPN checks; to capture or filter these queries too, redirect outbound UDP/TCP 53 at your router.",
                    package_label=val,
                    metric_value=1.0,
                )
            )

        if flags.get("public_dns_resolvers"):
            insights.append(
                AlertInsight(
                    id="public_dns_configured",
                    severity="medium",
                    category="dns_bypass",
                    title="External public DNS configured alongside router DNS",
                    summary=f"TV has external resolver(s) ({flags['public_dns_resolvers'].get('value')}) in DnsAddresses.",
                    evidence="Some queries can bypass local IPv4 DNS logging over IPv6 Google DNS.",
                    recommendation="When enabling DNS logging, configure Private DNS (DoT) or disable IPv6 secondary DNS on your router.",
                    metric_value=1.0,
                )
            )

        if flags.get("private_dns_mode", {}).get("value") in ("unset", "off", ""):
            insights.append(
                AlertInsight(
                    id="private_dns_unset",
                    severity="low",
                    category="privacy_flag",
                    title="System-wide Private DNS (DNS-over-TLS) is not configured",
                    summary="TV DNS queries travel unencrypted over UDP/53 unless routed through a local filtering DNS.",
                    evidence="global.private_dns_mode = unset",
                    recommendation="Either point TV DNS to hisense-spy's local DNS logger to observe domains first, or configure Private DNS (NextDNS / Control D) later.",
                    metric_value=1.0,
                )
            )

    # 6. Informational standby coverage note if no Asleep samples recorded yet
    if power_history is not None:
        asleep_samples = sum(1 for p in power_history if p.get("wakefulness") != "Awake")
        if len(power_history) >= 2 and asleep_samples == 0:
            insights.append(
                AlertInsight(
                    id="no_standby_samples_yet",
                    severity="info",
                    category="standby_leak",
                    title="No standby (Asleep) samples collected yet",
                    summary="All recorded polls occurred while the TV was Awake.",
                    evidence=f"{len(power_history)} Awake sample(s) recorded.",
                    recommendation="Leave `hisense-spy run` running overnight while the TV is off to capture true standby leaks.",
                    metric_value=0.0,
                )
            )

    insights.sort(key=lambda i: (_SEVERITY_ORDER.get(i.severity, 9), -i.metric_value, i.id))
    return insights
