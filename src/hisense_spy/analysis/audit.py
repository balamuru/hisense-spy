"""One-shot passive Privacy Audit report builder."""

from __future__ import annotations

import ipaddress

from hisense_spy.analysis.catalog import UidCatalog, classify_package
from hisense_spy.analysis.endpoints import is_public_ip
from hisense_spy.models import (
    AppInventoryEntry,
    ConnectivityInfo,
    DeviceInfo,
    PrivacyAuditReport,
    PrivacyFlag,
    ScheduledJob,
    ServiceRecord,
    SocketFlow,
)


def _evaluate_flags(
    global_settings: dict[str, str],
    secure_settings: dict[str, str],
    system_settings: dict[str, str],
) -> list[PrivacyFlag]:
    flags: list[PrivacyFlag] = []

    def add_flag(
        ns: str,
        mapping: dict[str, str],
        key: str,
        *,
        risk_fn,
        note: str,
        default_missing: str | None = None,
    ) -> None:
        val = mapping.get(key)
        if val is None:
            if default_missing is None:
                return
            val = default_missing
        flags.append(PrivacyFlag(namespace=ns, key=key, value=val, risk=risk_fn(val), note=note))

    # ACR / Hisense flags (may appear in global or secure depending on firmware)
    for ns, src in (("global", global_settings), ("secure", secure_settings), ("system", system_settings)):
        if "acr_service_enable" in src:
            add_flag(
                ns,
                src,
                "acr_service_enable",
                risk_fn=lambda v: "high" if v in ("1", "true") else "low",
                note="Automatic Content Recognition (ACR) service flag.",
            )
        if "acr_support" in src:
            add_flag(
                ns,
                src,
                "acr_support",
                risk_fn=lambda v: "medium" if v in ("1", "true") else "info",
                note="Firmware ACR capability flag.",
            )

    add_flag(
        "secure",
        secure_settings,
        "location_mode",
        risk_fn=lambda v: "high" if v != "0" else "low",
        note="Android location mode (0=Off, 3=High Accuracy).",
    )
    add_flag(
        "global",
        global_settings,
        "private_dns_mode",
        risk_fn=lambda v: "low" if v == "hostname" else "medium",
        note="System-wide Private DNS (DNS-over-TLS); missing/off means unencrypted or DHCP DNS.",
        default_missing="unset",
    )
    add_flag(
        "global",
        global_settings,
        "private_dns_specifier",
        risk_fn=lambda v: "info",
        note="Configured Private DNS hostname (if any).",
    )
    add_flag(
        "global",
        global_settings,
        "captive_portal_mode",
        risk_fn=lambda v: "low" if v == "0" else "info",
        note="Captive portal connectivity checks to Google servers (0=disabled, 1=enabled).",
        default_missing="1 (default)",
    )
    add_flag(
        "global",
        global_settings,
        "upload_apk_enable",
        risk_fn=lambda v: "medium" if v == "1" else "low",
        note="Play Protect / APK telemetry upload setting.",
    )
    add_flag(
        "global",
        global_settings,
        "package_verifier_user_consent",
        risk_fn=lambda v: "info",
        note="Google package verification consent flag.",
    )
    add_flag(
        "secure",
        secure_settings,
        "limit_ad_tracking",
        risk_fn=lambda v: "low" if v == "1" else "medium",
        note="Limit Ad Tracking flag (1=restricted).",
    )
    add_flag(
        "global",
        global_settings,
        "multi_cb",
        risk_fn=lambda v: "low" if v == "0" else "medium",
        note="Google usage & diagnostics opt-in flag (0=off, 1=on).",
    )
    for anim_key in (
        "window_animation_scale",
        "transition_animation_scale",
        "animator_duration_scale",
    ):
        add_flag(
            "global",
            global_settings,
            anim_key,
            risk_fn=lambda v: "info",
            note="UI animation speed multiplier (1.0=default, 0.5=2x faster menus).",
        )

    return flags


def build_privacy_audit(
    *,
    timestamp: float,
    tv_host: str,
    device: DeviceInfo,
    catalog: UidCatalog,
    global_settings: dict[str, str],
    secure_settings: dict[str, str],
    system_settings: dict[str, str],
    connectivity: ConnectivityInfo | None,
    sockets: list[SocketFlow],
    usage_stats_packages: list[str],
    services: list[ServiceRecord],
    jobs: list[ScheduledJob],
    disabled_packages: list[str] | None = None,
    uninstalled_packages: list[str] | None = None,
    bg_restricted_packages: list[str] | None = None,
    user_packages: list[str] | None = None,
    meminfo_by_pkg: dict[str, int] | None = None,
    usagestats_by_pkg: dict[str, dict[str, object]] | None = None,
) -> PrivacyAuditReport:
    """Assemble a complete, PII-free passive PrivacyAuditReport."""
    flags = _evaluate_flags(global_settings, secure_settings, system_settings)

    dns_addrs = connectivity.dns_addresses if connectivity else ()
    local_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    if connectivity:
        for cidr in connectivity.link_addresses:
            try:
                local_nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue

    def _is_external_public_dns(ip_str: str) -> bool:
        if not is_public_ip(ip_str):
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        # Exclude the local router's ISP-delegated IPv6 address inside the LAN /64
        return not any(addr.version == net.version and addr in net for net in local_nets)

    public_dns = [d for d in dns_addrs if _is_external_public_dns(d)]
    if public_dns:
        flags.append(
            PrivacyFlag(
                namespace="connectivity",
                key="public_dns_resolvers",
                value=", ".join(public_dns),
                risk="medium",
                note="TV has external public DNS resolvers configured alongside router DNS (can bypass local DNS logging).",
            )
        )

    dns_bypass = [s for s in sockets if s.scope == "dns_bypass"]
    if dns_bypass:
        pkgs = sorted({s.primary_label or f"uid_{s.uid}" for s in dns_bypass})
        flags.append(
            PrivacyFlag(
                namespace="sockets",
                key="hardcoded_dns_bypass",
                value=", ".join(pkgs),
                risk="high",
                note="Observed live socket sending DNS directly to a public resolver (e.g. 8.8.8.8:53).",
            )
        )

    all_pkgs = catalog.all_packages()
    vendor_pkgs = tuple(
        p for p in all_pkgs if p.category in ("hisense_vidaa", "mediatek")
    )

    enriched_services: list[ServiceRecord] = []
    for svc in services:
        cat = classify_package(svc.package)
        if cat in ("hisense_vidaa", "mediatek", "google_tv"):
            enriched_services.append(
                ServiceRecord(package=svc.package, service_class=svc.service_class, category=cat)
            )

    enriched_jobs = tuple(
        ScheduledJob(
            uid=j.uid,
            job_id=j.job_id,
            package=j.package,
            service=j.service,
            category=classify_package(j.package),
        )
        for j in jobs
    )

    user_set = set(user_packages or ())
    disabled_set = set(disabled_packages or ())
    mem_map = meminfo_by_pkg or {}
    usage_map = usagestats_by_pkg or {}
    app_inv: list[AppInventoryEntry] = []
    seen_inv: set[str] = set()
    for p in all_pkgs:
        ram_kb = int(mem_map.get(p.name, 0))
        is_user = p.name in user_set
        if not is_user and ram_kb <= 0:
            continue
        seen_inv.add(p.name)
        u = usage_map.get(p.name) or {}
        app_inv.append(
            AppInventoryEntry(
                package=p.name,
                uid=p.uid,
                category=p.category,
                is_user_app=is_user,
                ram_kb=ram_kb,
                last_used_ts=float(u.get("last_used_ts") or 0.0),
                last_used_str=str(u.get("last_used_str") or ""),
                launch_count=int(u.get("launch_count") or 0),
                total_time_used=str(u.get("total_time_used") or "00:00"),
                disabled=p.name in disabled_set,
            )
        )
    # Include any user-installed package that wasn't in `all_pkgs`
    for pkg_name in sorted(user_set - seen_inv):
        u = usage_map.get(pkg_name) or {}
        app_inv.append(
            AppInventoryEntry(
                package=pkg_name,
                uid=-1,
                category=classify_package(pkg_name),
                is_user_app=True,
                ram_kb=int(mem_map.get(pkg_name, 0)),
                last_used_ts=float(u.get("last_used_ts") or 0.0),
                last_used_str=str(u.get("last_used_str") or ""),
                launch_count=int(u.get("launch_count") or 0),
                total_time_used=str(u.get("total_time_used") or "00:00"),
                disabled=pkg_name in disabled_set,
            )
        )
    app_inv.sort(key=lambda e: (-e.ram_kb, 0 if e.is_user_app else 1, e.package))

    return PrivacyAuditReport(
        timestamp=timestamp,
        tv_host=tv_host,
        device=device,
        flags=tuple(flags),
        vendor_packages=vendor_pkgs,
        dns_addresses=dns_addrs,
        dns_bypass_sockets=tuple(dns_bypass),
        usage_stats_packages=tuple(sorted(set(usage_stats_packages))),
        running_vendor_services=tuple(enriched_services),
        scheduled_jobs=enriched_jobs,
        total_packages=len(all_pkgs),
        disabled_packages=tuple(sorted(disabled_set)),
        uninstalled_packages=tuple(sorted(set(uninstalled_packages or ()))),
        bg_restricted_packages=tuple(sorted(set(bg_restricted_packages or ()))),
        app_inventory=tuple(app_inv),
    )
