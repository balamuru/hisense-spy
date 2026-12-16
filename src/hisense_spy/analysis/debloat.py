"""Debloat, Privacy Hardening & Performance Tuning Advisor + Server-Side Action Resolver.

Pure analysis module (zero third-party deps, zero subprocess/transport imports).
Evaluates persisted `uid_catalog`, live traffic/standby-leak telemetry, and
`PrivacyAuditReport` (including disabled/uninstalled packages, settings flags,
and AppOps restrictions) to compute live LED states and reversible ADB actions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

ActionType = Literal["disable", "enable", "uninstall", "setting", "keep"]
SafetyLevel = Literal["safe", "caution", "keep"]
ImpactArea = Literal["privacy", "performance", "both"]
ApplyStatus = Literal["recommended", "applied", "protected"]
LedState = Literal["applied", "recommended", "protected", "manual"]

_SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9._]+$")


@dataclass(frozen=True)
class DebloatRecommendation:
    """Single debloat, hardening, or tuning recommendation with live LED status."""

    rec_id: str
    target: str
    title: str
    action: ActionType
    safety: SafetyLevel
    impact: ImpactArea
    status: ApplyStatus
    reason: str
    evidence: str
    command: str
    undo_command: str
    detected: bool = True
    tx_bytes: int = 0
    rx_bytes: int = 0
    actionable: bool = True
    led_state: LedState = "recommended"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rec_id,
            "target": self.target,
            "title": self.title,
            "action": self.action,
            "safety": self.safety,
            "impact": self.impact,
            "status": self.status,
            "reason": self.reason,
            "evidence": self.evidence,
            "command": self.command,
            "undo_command": self.undo_command,
            "detected": self.detected,
            "tx_bytes": self.tx_bytes,
            "rx_bytes": self.rx_bytes,
            "actionable": self.actionable,
            "led_state": self.led_state,
        }


def _fmt_bytes(num: int | float) -> str:
    val = float(num or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{int(num)} B"


@dataclass(frozen=True)
class _PackageRule:
    package: str
    title: str
    action: ActionType
    safety: SafetyLevel
    impact: ImpactArea
    reason: str


# Curated Hisense Google TV (Android 12 / MTK9603) package rules
_PACKAGE_RULES: tuple[_PackageRule, ...] = (
    # --- Safe to Disable (Hisense / VIDAA / MediaTek / Google Bloat & Telemetry) ---
    _PackageRule(
        package="com.vt.tv.smartsense",
        title="Hisense SmartSense (ACR / Scene Analytics)",
        action="disable",
        safety="safe",
        impact="both",
        reason="Runs Hisense automatic content/scene recognition under shared UID 1000. Disabling cuts vendor tracking without affecting HDMI or streaming apps.",
    ),
    _PackageRule(
        package="com.vt.tv.smartsense.ui",
        title="Hisense SmartSense UI Overlay",
        action="disable",
        safety="safe",
        impact="both",
        reason="Companion UI for SmartSense content recognition prompts.",
    ),
    _PackageRule(
        package="com.vt.tv.aiot",
        title="Hisense AIoT Smart-Home Agent",
        action="disable",
        safety="safe",
        impact="both",
        reason="Background smart-home/IoT discovery and cloud polling daemon. Safe to disable unless you pair Hisense smart appliances to the TV.",
    ),
    _PackageRule(
        package="com.vt.tv.evservice",
        title="Hisense Event & Analytics Service",
        action="disable",
        safety="safe",
        impact="privacy",
        reason="Vendor telemetry/event reporting background service. Safe to freeze.",
    ),
    _PackageRule(
        package="com.vt.tv.dlna",
        title="Hisense UPnP / DLNA MediaRenderer",
        action="disable",
        safety="safe",
        impact="both",
        reason="Keeps LAN port 38400 open and generates steady background chatter. Safe to disable unless you stream local files via DLNA.",
    ),
    _PackageRule(
        package="com.vt.alexa",
        title="Hisense Built-in Alexa Integration",
        action="disable",
        safety="safe",
        impact="both",
        reason="Background Amazon Alexa voice integration. Safe to disable if you do not use Alexa on the TV.",
    ),
    _PackageRule(
        package="com.vt.tv.singlelisten",
        title="Hisense Always-On Voice Listener",
        action="disable",
        safety="safe",
        impact="both",
        reason="Keeps a background voice wake listener resident in RAM. Safe to disable if you don't use hands-free TV voice commands.",
    ),
    _PackageRule(
        package="com.vidaa.oemtabcontentprovider",
        title="VIDAA OEM Home-Screen Ad/Content Feed",
        action="disable",
        safety="safe",
        impact="both",
        reason="Injects vendor promotional rows and pulls remote catalog feeds onto the launcher.",
    ),
    _PackageRule(
        package="net.vidaatv.hisense.android.tv",
        title="VIDAA TV Promotional Hub",
        action="disable",
        safety="safe",
        impact="both",
        reason="Hisense/VIDAA promotional portal and recommendations service.",
    ),
    _PackageRule(
        package="com.mediatek.tv.agent",
        title="MediaTek Vendor Diagnostic Agent",
        action="disable",
        safety="safe",
        impact="privacy",
        reason="Chipset-level diagnostic/telemetry helper. Safe to disable on retail TVs.",
    ),
    _PackageRule(
        package="com.google.android.partnersetup",
        title="Google Partner Setup & Promo Helper",
        action="disable",
        safety="safe",
        impact="privacy",
        reason="Handles OEM partner provisioning and promotional app recommendations after initial setup.",
    ),
    _PackageRule(
        package="com.google.android.apps.tv.dreamx",
        title="Google TV Ambient Mode Screensaver",
        action="disable",
        safety="safe",
        impact="performance",
        reason="Downloads high-res background images and maintains active WAN sockets while idle. Safe to disable if you prefer screen-off / sleep.",
    ),
    # --- Safe to Uninstall for User 0 (Unused Pre-installed Apps / Browsers) ---
    _PackageRule(
        package="com.hisense.odinbrowser",
        title="Hisense Odin Web Browser",
        action="uninstall",
        safety="safe",
        impact="both",
        reason="Pre-installed vendor web browser with telemetry hooks. Safe to uninstall for user 0 if unused (fully reversible).",
    ),
    _PackageRule(
        package="com.tubitv",
        title="Tubi TV (Pre-installed Ad-Supported App)",
        action="uninstall",
        safety="safe",
        impact="both",
        reason="Ad-supported streaming app observed keeping background WAN sockets alive during standby. Uninstall if you don't watch Tubi.",
    ),
    _PackageRule(
        package="tv.pluto.android",
        title="Pluto TV (Pre-installed Ad-Supported App)",
        action="uninstall",
        safety="safe",
        impact="performance",
        reason="Pre-installed FAST streaming app; uninstall if unused to reclaim storage and stop background syncs.",
    ),
    _PackageRule(
        package="com.xumo.tv",
        title="Xumo Play (Pre-installed App)",
        action="uninstall",
        safety="safe",
        impact="performance",
        reason="Pre-installed free streaming app; uninstall if unused.",
    ),
    # --- Caution (Feature Trade-offs — Disable Only If Feature Unused) ---
    _PackageRule(
        package="com.vt.tv.smartservice",
        title="Hisense SmartService Daemon",
        action="disable",
        safety="caution",
        impact="both",
        reason="Hisense background cloud daemon under shared UID 1000. Usually safe to freeze, but verify TV quick-settings menu still opens cleanly afterward.",
    ),
    _PackageRule(
        package="com.vt.udpserver",
        title="Hisense LAN UDP Remote Server",
        action="disable",
        safety="caution",
        impact="privacy",
        reason="Listens for Hisense mobile remote app commands on LAN. Safe to disable if you only use the physical remote or Google TV Remote.",
    ),
    _PackageRule(
        package="com.mediatek.AirplayAPK",
        title="MediaTek Apple AirPlay Receiver",
        action="disable",
        safety="caution",
        impact="both",
        reason="Generates noticeable idle TX/RX chatter (~10+ MB TX/day). Disable ONLY if you do not AirPlay from iPhone/iPad/Mac.",
    ),
    _PackageRule(
        package="com.mediatek.airplaydaemon",
        title="MediaTek AirPlay Background Daemon",
        action="disable",
        safety="caution",
        impact="both",
        reason="Background daemon paired with AirplayAPK (shared UID). Disable together with AirplayAPK ONLY if you do not use Apple AirPlay.",
    ),
    _PackageRule(
        package="com.mediatek.partner.airplay_sys",
        title="MediaTek AirPlay System Helper",
        action="disable",
        safety="caution",
        impact="performance",
        reason="System bridge for AirPlay. Disable only if you are disabling AirPlay completely.",
    ),
    _PackageRule(
        package="com.google.android.katniss",
        title="Google Assistant Voice Search",
        action="disable",
        safety="caution",
        impact="both",
        reason="Stays resident in RAM and maintains WAN sockets while asleep. Disabling frees memory and stops voice telemetry, but disables the remote mic button.",
    ),
    # --- Keep Enabled (Safety Guard — Do Not Disable) ---
    _PackageRule(
        package="com.google.android.tv.remote.service",
        title="Android TV Remote Service v2",
        action="keep",
        safety="keep",
        impact="performance",
        reason="Required for Google TV / Home app virtual remote and keyboard input over LAN (port 6466/6467). Keep enabled.",
    ),
    _PackageRule(
        package="com.google.android.gms",
        title="Google Play Services",
        action="keep",
        safety="keep",
        impact="performance",
        reason="Core dependency for Play Store, YouTube, Netflix/Widevine DRM, and account login. Disabling breaks most streaming apps.",
    ),
    _PackageRule(
        package="com.google.android.apps.mediashell",
        title="Chromecast Built-in (Google Cast)",
        action="keep",
        safety="keep",
        impact="performance",
        reason="Provides Cast/DIAL casting (port 8008) used by phones and hisense-spy auto-discovery. Keep enabled if you use Cast or auto-discovery.",
    ),
    _PackageRule(
        package="com.vt.tv.ota",
        title="Hisense Firmware OTA Updater",
        action="keep",
        safety="keep",
        impact="performance",
        reason="Delivers firmware bugfixes and security patches. Keep enabled unless you deliberately want to freeze your current firmware build.",
    ),
)

_PACKAGE_RULES_BY_NAME: dict[str, _PackageRule] = {r.package: r for r in _PACKAGE_RULES}

_ACTION_ORDER: dict[ActionType, int] = {
    "setting": 0,
    "enable": 1,
    "disable": 2,
    "uninstall": 3,
    "keep": 4,
}
_SAFETY_ORDER: dict[SafetyLevel, int] = {"safe": 0, "caution": 1, "keep": 2}
_STATUS_ORDER: dict[ApplyStatus, int] = {"recommended": 0, "applied": 1, "protected": 2}


def _adb_prefix(tv_host: str | None) -> str:
    host = (tv_host or "").strip()
    if host and host != "auto":
        return f"adb -s {host}:5555 shell"
    return "adb -s <TV_IP>:5555 shell"


def resolve_debloat_action_commands(
    rec_id: str,
    mode: Literal["apply", "undo"],
    *,
    audit: dict[str, Any] | None = None,
) -> list[str]:
    """Map an allowlisted recommendation ID + mode to exact single ADB shell commands.

    Never accepts arbitrary user-supplied shell text. Raises ValueError for protected,
    manual-only, or unknown recommendation IDs.
    """
    if mode not in ("apply", "undo"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    flags_by_key = {str(f.get("key") or ""): f for f in (audit or {}).get("flags", [])}

    if rec_id.startswith("pkg:"):
        pkg = rec_id[len("pkg:") :]
        rule = _PACKAGE_RULES_BY_NAME.get(pkg)
        if rule is None:
            raise ValueError(f"Unknown package recommendation: {rec_id}")
        if rule.action == "keep":
            raise ValueError(f"Protected package cannot be modified: {pkg}")
        if rule.action == "disable":
            return (
                [f"pm disable-user --user 0 {pkg}"]
                if mode == "apply"
                else [f"pm enable {pkg}"]
            )
        if rule.action == "uninstall":
            return (
                [f"pm uninstall --user 0 {pkg}"]
                if mode == "apply"
                else [f"cmd package install-existing {pkg}"]
            )
        raise ValueError(f"Unsupported package action: {rule.action}")

    if rec_id.startswith("appops:"):
        pkg = rec_id[len("appops:") :]
        if not pkg or "." not in pkg or not _SAFE_PKG_RE.match(pkg):
            raise ValueError(f"Invalid package name for appops action: {pkg!r}")
        if pkg in _PACKAGE_RULES_BY_NAME and _PACKAGE_RULES_BY_NAME[pkg].action == "keep":
            raise ValueError(f"Protected package cannot be restricted: {pkg}")
        op_val = "ignore" if mode == "apply" else "allow"
        return [f"cmd appops set {pkg} RUN_IN_BACKGROUND {op_val}"]

    if rec_id.startswith("userapp:"):
        pkg = rec_id[len("userapp:") :]
        if not pkg or "." not in pkg or not _SAFE_PKG_RE.match(pkg):
            raise ValueError(f"Invalid package name for userapp action: {pkg!r}")
        if pkg in _PACKAGE_RULES_BY_NAME and _PACKAGE_RULES_BY_NAME[pkg].action == "keep":
            raise ValueError(f"Protected package cannot be uninstalled: {pkg}")
        user_apps = {
            str(e.get("package") or "")
            for e in (audit or {}).get("app_inventory", [])
            if e.get("is_user_app")
        }
        if mode == "apply" and pkg not in user_apps:
            raise ValueError(f"Package is not verified as a removable user-installed (-3) app: {pkg}")
        return (
            [f"pm uninstall --user 0 {pkg}"]
            if mode == "apply"
            else [f"cmd package install-existing {pkg}"]
        )

    if rec_id == "setting:acr_service_enable":
        acr_flag = flags_by_key.get("acr_service_enable")
        ns = str((acr_flag or {}).get("namespace") or "global")
        if ns not in ("global", "secure", "system"):
            ns = "global"
        return [f"settings put {ns} acr_service_enable {'0' if mode == 'apply' else '1'}"]

    if rec_id == "setting:location_mode":
        return [f"settings put secure location_mode {'0' if mode == 'apply' else '3'}"]

    if rec_id == "enable:private_dns":
        if mode == "apply":
            return [
                "settings put global private_dns_mode hostname",
                "settings put global private_dns_specifier dns.adguard-dns.com",
            ]
        return [
            "settings put global private_dns_mode off",
            "settings delete global private_dns_specifier",
        ]

    if rec_id == "enable:limit_ad_tracking":
        return [f"settings put secure limit_ad_tracking {'1' if mode == 'apply' else '0'}"]

    if rec_id == "setting:upload_apk_enable":
        return [f"settings put global upload_apk_enable {'0' if mode == 'apply' else '1'}"]

    if rec_id == "setting:multi_cb":
        return [f"settings put global multi_cb {'0' if mode == 'apply' else '1'}"]

    if rec_id == "setting:captive_portal_mode":
        return [f"settings put global captive_portal_mode {'0' if mode == 'apply' else '1'}"]

    if rec_id == "setting:animation_scales":
        scale = "0.5" if mode == "apply" else "1.0"
        return [
            f"settings put global window_animation_scale {scale}",
            f"settings put global transition_animation_scale {scale}",
            f"settings put global animator_duration_scale {scale}",
        ]

    raise ValueError(f"Recommendation is manual-only or unknown: {rec_id}")


def evaluate_debloat_plan(
    *,
    installed_packages: list[dict[str, Any]],
    talkers: list[dict[str, Any]],
    standby_leaks: list[dict[str, Any]],
    audit: dict[str, Any] | None,
    tv_host: str | None = None,
    actions_enabled: bool = False,
    pin_required: bool = False,
) -> dict[str, Any]:
    """Generate a tailored, reversible debloat & tuning plan with live LED status."""
    adb = _adb_prefix(tv_host)

    # Index installed packages -> {pkg_name: {uid, category}}
    pkg_map: dict[str, dict[str, Any]] = {}
    for row in installed_packages:
        name = str(row.get("package") or "").strip()
        if name:
            pkg_map[name] = row
    for vp in (audit or {}).get("vendor_packages", []):
        name = str(vp.get("name") or "").strip()
        if name and name not in pkg_map:
            pkg_map[name] = {
                "package": name,
                "uid": vp.get("uid", -1),
                "category": vp.get("category", "unknown"),
            }

    disabled_pkgs = {str(p) for p in (audit or {}).get("disabled_packages", [])}
    uninstalled_pkgs = {str(p) for p in (audit or {}).get("uninstalled_packages", [])}
    bg_restricted_pkgs = {str(p) for p in (audit or {}).get("bg_restricted_packages", [])}

    # Index traffic & standby leaks by UID
    traffic_by_uid: dict[int, dict[str, int]] = {}
    for t in talkers:
        uid = int(t.get("uid", -1))
        traffic_by_uid[uid] = {
            "tx_bytes": int(t.get("tx_bytes") or 0),
            "rx_bytes": int(t.get("rx_bytes") or 0),
            "standby_tx_bytes": int(t.get("standby_tx_bytes") or 0),
        }
    leaks_by_uid: dict[int, int] = {
        int(lk.get("uid", -1)): int(lk.get("standby_tx_bytes") or 0) for lk in standby_leaks
    }

    running_pkgs = {
        str(s.get("package") or "") for s in (audit or {}).get("running_vendor_services", [])
    }
    flags_by_key: dict[str, dict[str, Any]] = {}
    for f in (audit or {}).get("flags", []):
        flags_by_key[str(f.get("key") or "")] = f

    recs: list[DebloatRecommendation] = []
    covered_pkgs: set[str] = set()

    # 1. Package-level recommendations (installed OR disabled OR user-0 uninstalled)
    for rule in _PACKAGE_RULES:
        info = pkg_map.get(rule.package)
        is_disabled = rule.package in disabled_pkgs
        is_uninstalled = rule.package in uninstalled_pkgs
        if info is None and not is_disabled and not is_uninstalled:
            continue
        covered_pkgs.add(rule.package)
        uid = int((info or {}).get("uid", -1))
        stats = traffic_by_uid.get(uid, {})
        tx_b = int(stats.get("tx_bytes", 0))
        rx_b = int(stats.get("rx_bytes", 0))
        leak_b = max(int(stats.get("standby_tx_bytes", 0)), int(leaks_by_uid.get(uid, 0)))

        if is_uninstalled:
            ev_parts = ["Uninstalled for user 0 (restorable)"]
        elif is_disabled:
            ev_parts = [f"Disabled (uid {uid})" if uid >= 0 else "Disabled"]
        else:
            ev_parts = [f"Enabled (uid {uid})"]
            if uid == 1000:
                ev_parts.append("shared UID 1000")
            elif tx_b > 0 or rx_b > 0:
                ev_parts.append(f"{_fmt_bytes(tx_b)} TX / {_fmt_bytes(rx_b)} RX")
            if leak_b > 0 and uid != 1000:
                ev_parts.append(f"standby leak: {_fmt_bytes(leak_b)} TX")
            if rule.package in running_pkgs:
                ev_parts.append("running service")

        if rule.action == "disable":
            cmd = f"{adb} pm disable-user --user 0 {rule.package}"
            undo = f"{adb} pm enable {rule.package}"
            is_applied = is_disabled or is_uninstalled
            status: ApplyStatus = "applied" if is_applied else "recommended"
            led: LedState = "applied" if is_applied else "recommended"
            actionable = True
        elif rule.action == "uninstall":
            cmd = f"{adb} pm uninstall --user 0 {rule.package}"
            undo = f"{adb} cmd package install-existing {rule.package}"
            is_applied = is_uninstalled or is_disabled
            status = "applied" if is_applied else "recommended"
            led = "applied" if is_applied else "recommended"
            actionable = True
        else:  # keep
            cmd = f"# Keep enabled — inspect only: {adb} dumpsys package {rule.package} | head -n 20"
            undo = f"{adb} pm enable {rule.package}"
            status = "protected"
            led = "protected"
            actionable = False

        recs.append(
            DebloatRecommendation(
                rec_id=f"pkg:{rule.package}",
                target=rule.package,
                title=rule.title,
                action=rule.action,
                safety=rule.safety,
                impact=rule.impact,
                status=status,
                reason=rule.reason,
                evidence=" · ".join(ev_parts),
                command=cmd,
                undo_command=undo,
                detected=True,
                tx_bytes=tx_b if uid != 1000 else 0,
                rx_bytes=rx_b if uid != 1000 else 0,
                actionable=actionable,
                led_state=led,
            )
        )

    # 2. Dynamic background-restriction suggestions for chatty apps leaking in standby (or already restricted)
    for lk in standby_leaks:
        uid = int(lk.get("uid", -1))
        label = str(lk.get("primary_label") or "")
        cat = str(lk.get("category") or "")
        leak_b = int(lk.get("standby_tx_bytes") or 0)
        if uid <= 1000 or leak_b < 50_000:
            continue
        pkg_name = label.split(" ", 1)[0]
        if pkg_name in covered_pkgs or "." not in pkg_name or cat not in ("streaming_app", "third_party"):
            continue
        if not _SAFE_PKG_RE.match(pkg_name):
            continue
        covered_pkgs.add(pkg_name)
        is_restricted = pkg_name in bg_restricted_pkgs
        recs.append(
            DebloatRecommendation(
                rec_id=f"appops:{pkg_name}",
                target=pkg_name,
                title=f"Restrict Background Activity ({pkg_name})",
                action="setting",
                safety="safe",
                impact="both",
                status="applied" if is_restricted else "recommended",
                reason="App transmitted data while the TV was Asleep. Ignoring RUN_IN_BACKGROUND keeps foreground playback working while curbing standby wakeups.",
                evidence=(
                    f"RUN_IN_BACKGROUND=ignore active · prior standby TX: {_fmt_bytes(leak_b)}"
                    if is_restricted
                    else f"Observed {_fmt_bytes(leak_b)} TX while TV Asleep (uid {uid})"
                ),
                command=f"{adb} cmd appops set {pkg_name} RUN_IN_BACKGROUND ignore",
                undo_command=f"{adb} cmd appops set {pkg_name} RUN_IN_BACKGROUND allow",
                detected=True,
                tx_bytes=leak_b,
                actionable=True,
                led_state="applied" if is_restricted else "recommended",
            )
        )

    # Also keep already-restricted apps visible so user can Undo them cleanly
    for pkg_name in sorted(bg_restricted_pkgs):
        if pkg_name in covered_pkgs or "." not in pkg_name or not _SAFE_PKG_RE.match(pkg_name):
            continue
        if pkg_name in _PACKAGE_RULES_BY_NAME and _PACKAGE_RULES_BY_NAME[pkg_name].action == "keep":
            continue
        covered_pkgs.add(pkg_name)
        recs.append(
            DebloatRecommendation(
                rec_id=f"appops:{pkg_name}",
                target=pkg_name,
                title=f"Restrict Background Activity ({pkg_name})",
                action="setting",
                safety="safe",
                impact="both",
                status="applied",
                reason="Background execution is currently restricted via AppOps while foreground use remains allowed.",
                evidence="Current TV state: RUN_IN_BACKGROUND=ignore",
                command=f"{adb} cmd appops set {pkg_name} RUN_IN_BACKGROUND ignore",
                undo_command=f"{adb} cmd appops set {pkg_name} RUN_IN_BACKGROUND allow",
                detected=True,
                actionable=True,
                led_state="applied",
            )
        )

    # 3. Settings & Enable Recommendations (grounded in live audit flags + Android TV tuning)
    acr_flag = flags_by_key.get("acr_service_enable")
    if acr_flag is not None:
        ns = str(acr_flag.get("namespace") or "global")
        val = str(acr_flag.get("value") or "")
        applied = val in ("0", "false")
        recs.append(
            DebloatRecommendation(
                rec_id="setting:acr_service_enable",
                target=f"{ns}.acr_service_enable",
                title="Disable Automatic Content Recognition (ACR)",
                action="setting",
                safety="safe",
                impact="privacy",
                status="applied" if applied else "recommended",
                reason="Turns off firmware-level viewing-content fingerprinting across apps and HDMI inputs.",
                evidence=f"Current TV value: {ns}.acr_service_enable={val}",
                command=f"{adb} settings put {ns} acr_service_enable 0",
                undo_command=f"{adb} settings put {ns} acr_service_enable 1",
                detected=True,
                actionable=True,
                led_state="applied" if applied else "recommended",
            )
        )

    loc_flag = flags_by_key.get("location_mode")
    if loc_flag is not None:
        val = str(loc_flag.get("value") or "")
        applied = val == "0"
        recs.append(
            DebloatRecommendation(
                rec_id="setting:location_mode",
                target="secure.location_mode",
                title="Turn Off TV Location Services",
                action="setting",
                safety="safe",
                impact="both",
                status="applied" if applied else "recommended",
                reason="A stationary TV does not need GPS/Wi-Fi location scanning; disabling stops periodic GMS location reporting jobs.",
                evidence=f"Current TV value: secure.location_mode={val} (0=Off, 3=High Accuracy)",
                command=f"{adb} settings put secure location_mode 0",
                undo_command=f"{adb} settings put secure location_mode 3",
                detected=True,
                actionable=True,
                led_state="applied" if applied else "recommended",
            )
        )

    pdns_flag = flags_by_key.get("private_dns_mode")
    pdns_spec = flags_by_key.get("private_dns_specifier")
    pdns_val = str(pdns_flag.get("value") or "unset") if pdns_flag else "unset"
    pdns_host = str(pdns_spec.get("value") or "") if pdns_spec else ""
    pdns_applied = pdns_val == "hostname" and bool(pdns_host)
    recs.append(
        DebloatRecommendation(
            rec_id="enable:private_dns",
            target="global.private_dns_mode",
            title="Enable System-Wide Private DNS (Ad/Telemetry Blocking)",
            action="enable",
            safety="safe",
            impact="privacy",
            status="applied" if pdns_applied else "recommended",
            reason="Google TV hides Private DNS in settings. Enabling DNS-over-TLS with a filtering resolver (AdGuard DNS, NextDNS, or Control D) blocks tracker domains system-wide.",
            evidence=(
                f"Active: {pdns_host}"
                if pdns_applied
                else f"Current TV value: private_dns_mode={pdns_val} (unencrypted / DHCP DNS)"
            ),
            command=(
                f"{adb} settings put global private_dns_mode hostname && "
                f"{adb} settings put global private_dns_specifier dns.adguard-dns.com"
            ),
            undo_command=(
                f"{adb} settings put global private_dns_mode off && "
                f"{adb} settings delete global private_dns_specifier"
            ),
            detected=pdns_flag is not None,
            actionable=True,
            led_state="applied" if pdns_applied else "recommended",
        )
    )

    ad_flag = flags_by_key.get("limit_ad_tracking")
    ad_val = str(ad_flag.get("value") or "unset") if ad_flag else "unset"
    ad_applied = ad_val == "1"
    recs.append(
        DebloatRecommendation(
            rec_id="enable:limit_ad_tracking",
            target="secure.limit_ad_tracking",
            title="Enable Limit Ad Tracking",
            action="enable",
            safety="safe",
            impact="privacy",
            status="applied" if ad_applied else "recommended",
            reason="Signals apps and Google Play Services not to use your Advertising ID for cross-app profiling.",
            evidence=f"Current TV value: secure.limit_ad_tracking={ad_val}",
            command=f"{adb} settings put secure limit_ad_tracking 1",
            undo_command=f"{adb} settings put secure limit_ad_tracking 0",
            detected=ad_flag is not None,
            actionable=True,
            led_state="applied" if ad_applied else "recommended",
        )
    )

    apk_flag = flags_by_key.get("upload_apk_enable")
    if apk_flag is not None:
        val = str(apk_flag.get("value") or "")
        applied = val == "0"
        recs.append(
            DebloatRecommendation(
                rec_id="setting:upload_apk_enable",
                target="global.upload_apk_enable",
                title="Disable Automatic APK Telemetry Uploads",
                action="setting",
                safety="safe",
                impact="privacy",
                status="applied" if applied else "recommended",
                reason="Prevents Play Protect from uploading unknown app binaries and metadata in the background.",
                evidence=f"Current TV value: global.upload_apk_enable={val}",
                command=f"{adb} settings put global upload_apk_enable 0",
                undo_command=f"{adb} settings put global upload_apk_enable 1",
                detected=True,
                actionable=True,
                led_state="applied" if applied else "recommended",
            )
        )

    mcb_flag = flags_by_key.get("multi_cb")
    if mcb_flag is not None:
        val = str(mcb_flag.get("value") or "")
        applied = val == "0"
        recs.append(
            DebloatRecommendation(
                rec_id="setting:multi_cb",
                target="global.multi_cb",
                title="Disable Google Usage & Diagnostics Reporting",
                action="setting",
                safety="safe",
                impact="privacy",
                status="applied" if applied else "recommended",
                reason="Stops periodic diagnostic metrics and crash/usage uploads to Google.",
                evidence=f"Current TV value: global.multi_cb={val}",
                command=f"{adb} settings put global multi_cb 0",
                undo_command=f"{adb} settings put global multi_cb 1",
                detected=True,
                actionable=True,
                led_state="applied" if applied else "recommended",
            )
        )

    cp_flag = flags_by_key.get("captive_portal_mode")
    cp_val = str(cp_flag.get("value") or "1 (default)") if cp_flag else "1 (default)"
    cp_applied = cp_val == "0"
    recs.append(
        DebloatRecommendation(
            rec_id="setting:captive_portal_mode",
            target="global.captive_portal_mode",
            title="Disable Captive Portal Heartbeat Pings",
            action="setting",
            safety="safe",
            impact="privacy",
            status="applied" if cp_applied else "recommended",
            reason="Stops Android from continuously pinging connectivitycheck.gstatic.com on a home Wi-Fi network without a login portal.",
            evidence=f"Current TV value: global.captive_portal_mode={cp_val}",
            command=f"{adb} settings put global captive_portal_mode 0",
            undo_command=f"{adb} settings put global captive_portal_mode 1",
            detected=cp_flag is not None,
            actionable=True,
            led_state="applied" if cp_applied else "recommended",
        )
    )

    # 0.5x Animation Scales — check live global settings values!
    anim_keys = ("window_animation_scale", "transition_animation_scale", "animator_duration_scale")
    anim_vals = [str((flags_by_key.get(k) or {}).get("value") or "1.0") for k in anim_keys]
    anim_applied = all(v in ("0.5", "0.50", "0", "0.0") for v in anim_vals)
    recs.append(
        DebloatRecommendation(
            rec_id="setting:animation_scales",
            target="global.*_animation_scale",
            title="Speed Up TV UI Animations (0.5x)",
            action="setting",
            safety="safe",
            impact="performance",
            status="applied" if anim_applied else "recommended",
            reason="Cuts Google TV menu transition and window animation durations in half—noticeably snappier navigation on MTK9603 hardware.",
            evidence=f"Current scales (win/trans/anim): {' / '.join(anim_vals)}",
            command=(
                f"{adb} settings put global window_animation_scale 0.5 && "
                f"{adb} settings put global transition_animation_scale 0.5 && "
                f"{adb} settings put global animator_duration_scale 0.5"
            ),
            undo_command=(
                f"{adb} settings put global window_animation_scale 1.0 && "
                f"{adb} settings put global transition_animation_scale 1.0 && "
                f"{adb} settings put global animator_duration_scale 1.0"
            ),
            detected=any(k in flags_by_key for k in anim_keys),
            actionable=True,
            led_state="applied" if anim_applied else "recommended",
        )
    )

    launcher_info = pkg_map.get("com.google.android.apps.tv.launcherx")
    launcher_ev = "Google TV stock launcher detected (TV menu setting)"
    launcher_tx = 0
    launcher_rx = 0
    if launcher_info:
        l_uid = int(launcher_info.get("uid", -1))
        l_stats = traffic_by_uid.get(l_uid, {})
        launcher_tx = int(l_stats.get("tx_bytes", 0))
        launcher_rx = int(l_stats.get("rx_bytes", 0))
        if launcher_tx or launcher_rx:
            launcher_ev = (
                f"Stock launcher (uid {l_uid}) used {_fmt_bytes(launcher_tx)} TX / "
                f"{_fmt_bytes(launcher_rx)} RX fetching home-screen carousels"
            )
    recs.append(
        DebloatRecommendation(
            rec_id="enable:apps_only_or_projectivy",
            target="Google TV Home Launcher",
            title="Enable Apps-Only Mode (or Install Projectivy Launcher)",
            action="enable",
            safety="safe",
            impact="both",
            status="recommended",
            reason="Google TV's ad/recommendation carousels consume significant RAM and bandwidth. Turn on Apps-Only Mode in TV Settings → Accounts & Sign-in → your profile → Apps only mode, or install Projectivy Launcher from Play Store.",
            evidence=launcher_ev,
            command="# TV Menu: Settings -> Accounts & Sign-in -> [Profile] -> Apps only mode -> ON (or install Projectivy Launcher via Play Store)",
            undo_command="# TV Menu: Settings -> Accounts & Sign-in -> [Profile] -> Apps only mode -> OFF",
            detected=launcher_info is not None,
            tx_bytes=launcher_tx,
            rx_bytes=launcher_rx,
            actionable=False,
            led_state="manual",
        )
    )

    recs.sort(
        key=lambda r: (
            _STATUS_ORDER.get(r.status, 9),
            _SAFETY_ORDER.get(r.safety, 9),
            _ACTION_ORDER.get(r.action, 9),
            -(r.tx_bytes + r.rx_bytes),
            r.target,
        )
    )

    summary = {
        "total": len(recs),
        "actionable": sum(1 for r in recs if r.status == "recommended"),
        "safe": sum(1 for r in recs if r.status == "recommended" and r.safety == "safe"),
        "caution": sum(1 for r in recs if r.status == "recommended" and r.safety == "caution"),
        "applied": sum(1 for r in recs if r.status == "applied"),
        "protected": sum(1 for r in recs if r.status == "protected"),
    }

    disclaimer = (
        "Interactive TV actions enabled (ENABLE_TV_ACTIONS=true): Apply/Undo runs strictly allowlisted, reversible ADB commands and refreshes live LED status."
        if actions_enabled
        else "Read-only mode: set ENABLE_TV_ACTIONS=true in .env to unlock one-click Apply/Undo buttons (or copy commands to run manually)."
    )

    # Build installed/running App Inventory (RAM & Last Used) for the Apps panel
    app_rows: list[dict[str, Any]] = []
    for entry in (audit or {}).get("app_inventory", []):
        pkg = str(entry.get("package") or "").strip()
        if not pkg:
            continue
        is_user = bool(entry.get("is_user_app"))
        rule = _PACKAGE_RULES_BY_NAME.get(pkg)
        is_protected = rule is not None and rule.action == "keep"
        uninstallable = is_user and not is_protected
        app_rows.append(
            {
                "package": pkg,
                "uid": int(entry.get("uid", -1)),
                "category": str(entry.get("category") or "unknown"),
                "is_user_app": is_user,
                "ram_kb": int(entry.get("ram_kb") or 0),
                "last_used_ts": float(entry.get("last_used_ts") or 0.0),
                "last_used_str": str(entry.get("last_used_str") or ""),
                "launch_count": int(entry.get("launch_count") or 0),
                "total_time_used": str(entry.get("total_time_used") or "00:00"),
                "disabled": bool(entry.get("disabled")),
                "protected": is_protected,
                "uninstallable": uninstallable,
                "rec_id": f"userapp:{pkg}" if uninstallable else (f"pkg:{pkg}" if rule and rule.action in ("disable", "uninstall") else ""),
                "command": f"{adb} pm uninstall --user 0 {pkg}" if uninstallable else "",
            }
        )

    return {
        "tv_host": tv_host or "",
        "actions_enabled": actions_enabled,
        "pin_required": pin_required,
        "disclaimer": disclaimer,
        "summary": summary,
        "items": [r.to_dict() for r in recs],
        "apps": app_rows,
    }
