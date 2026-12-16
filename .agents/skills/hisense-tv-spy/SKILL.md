---
name: hisense-tv-spy
description: >-
  Connect to, audit, and passively monitor a Hisense Smart Google TV (Android 12,
  MTK9603) over local LAN ADB and Cast/DIAL APIs. Use whenever working in
  hisense-spy, running ADB probes against the TV, building or debugging telemetry
  collectors/dashboards, analyzing Hisense/VIDAA/ACR packages, or updating TV
  monitoring capabilities.
---

# Hisense Smart Google TV Passive Monitoring (`hisense-spy`)

## Target Device Profile

> **Config vs. Runtime State:** Deployment settings live in gitignored `.env` (`TV_HOST=auto` + optional `TV_NAME`/`TV_UUID` filter), while the resolved LAN IP & Cast UUID are discovered via SSDP/Cast and persisted in `./data/device_state.json` (gitignored). Never commit hardware MACs, ISP IPv6 prefixes, or personal account data into markdown or fixtures.

- **Hardware / Model:** Hisense `SmartTV 4K` (`product: lushan-NF`, `device: lushan`, `board: his9603`)
- **OS / Kernel:** Android 12 (API 31), Build `STT2.230929.001.10901`, Linux `5.4.302`
- **LAN Discovery / State:** `uv run hisense-spy status --discover --save` resolves the TV via SSDP (`239.255.255.250:1900`) + Cast `:8008` and persists state in `./data/device_state.json` (self-heals automatically on DHCP IP changes).
- **ADB Endpoint:** `$TV_HOST:$TV_ADB_PORT` (default port `5555`)
- **Other Discovered Ports:**
  - `6466` / `6467` — Android TV Remote v2 (TLS control / pairing)
  - `8008` / `8009` — Google Cast / DIAL (`http://$TV_HOST:8008/setup/eureka_info?options=detail`)
  - `38400` — UPnP / DLNA MediaRenderer (`com.vt.tv.dlna`)
  - `9080` — Netflix MDX (`com.netflix.ninja`)

## Safety & Hygiene Rules

1. **Read-only by default:** Never run mutating commands (`pm disable-user`, `settings put`, `cmd appops set`, `cmd netpolicy`, `am force-stop`, `input keyevent`, `adb install`, `reboot`) unless explicitly instructed by the user.
2. **No PII or LAN-identifying secrets in committed files:** Scrub email addresses, account IDs, Wi-Fi SSIDs, hardware MACs, ISP IPv6 prefixes, and viewing titles before saving to markdown or git. Keep device-specific values in `.env` (gitignored).

---

## Step 1: Connect & Verify ADB (or Use `hisense-spy` CLI)

Preferred project CLI (loads `.env` automatically, enforces read-only allowlist, PII scrubbing, and auto-detects `.tools/platform-tools/adb` or system `adb`):

```bash
uv run hisense-spy run                  # unified service: auto-discovery, SQLite, insights, Web UI (:8555), Prometheus (:9108) (+ optional --dns-port / --readonly)
uv run hisense-spy status               # actionable digest from SQLite (or live ADB probe if no DB / --live)
uv run hisense-spy status --discover --save   # SSDP + Cast :8008 LAN discovery -> ./data/device_state.json
```

Direct raw ADB (for ad-hoc read-only debugging — reads cached IP from `./data/device_state.json`):

```bash
TV_HOST=$(python3 -c 'import json; print(json.load(open("data/device_state.json"))["ip"])')
ADB=./.tools/platform-tools/adb
$ADB connect "$TV_HOST:5555"
$ADB devices -l
```

### Reconnection, Containers & Raspberry Pi Keys
- **If `unauthorized`:** Ask the user to approve the *"Allow USB debugging?"* dialog on the TV screen (*Always allow from this computer*).
- **If `connection refused` on `5555`:**
  1. Check if the TV changed IP via DHCP (discover via SSDP `239.255.255.250:1900` or scan the LAN `/24` for ports `8008`/`6466`/`5555` matching `TV_MAC` in `.env`).
  2. Check if TV USB/Wireless Debugging was toggled off in **Settings → System → Developer options**.
- **If `offline`:** Run `$ADB disconnect "$TV_HOST:$TV_ADB_PORT" && $ADB connect "$TV_HOST:$TV_ADB_PORT"`.
- **Docker / Raspberry Pi (`arm64`):** `Dockerfile` uses `python:3.12-slim` + Debian `adb` (multi-arch `vinaybalamuru/hisense-spy:latest`). `docker-compose.yml` sets `pull_policy: always` and `user: "${DOCKER_USER:-1000:1000}"` (set `DOCKER_USER=0:0` on Rootless Docker hosts like `rpi5a`, auto-detected by `./manage.sh`). Only `docker-compose.yml`, `manage.sh`, `.env`, and `data/` (+ `deploy/grafana/` for Grafana) are needed on a Pi; `docker-compose.local-build.yml` (`pull_policy: build`) is for local dev builds only. Keep `./data:/data` mounted (`HOME=/data`, `ADB_KEYS_DIR=/data` — Debian `adb` stores keys at `/data/.android/adbkey*`) and run `mkdir -p ./data/.android` before first boot. See `docs/ARCHITECTURE.md` for full system details.

---

## Step 2: Verified Telemetry Commands (Android 12 Non-Root)

Always prefer these verified commands when collecting data or writing parsers:

| Telemetry Stream | Verified Command (`$ADB -s "$TV_HOST:$TV_ADB_PORT" shell ...`) | Parsing Notes |
| :--- | :--- | :--- |
| **UID → Package Map** | `pm list packages -U` | Format: `package:<name> uid:<int>`. Shared UIDs exist (e.g., `1000` = Android system + many `com.vt.*` services; `10047` = MediaTek Airplay). |
| **Per-UID Bytes (CSV)** | `dumpsys netstats detail --checkin` | Sections: `xt`, `uid`, `tag`. Under `uid`: `c,<iface>,<uid>,<set>,<tag>`, `d,<bucket_sec>`, `b,<epoch>,<rxB>,<rxP>,<txB>,<txP>,<ops>`. |
| **Live Sockets + UID** | `cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6` | Hex little-endian IPv4 / 32-bit-word little-endian IPv6, hex port, hex state (`01`=ESTABLISHED, `0A`=LISTEN), decimal **UID** in column 8. |
| **Power / Standby** | `dumpsys power` | Extract `mWakefulness=` (`Awake`, `Asleep`, `Dozing`), `mLastWakeTime`, `mLastSleepTime`. |
| **Foreground App** | `dumpsys activity top` | Parse `ACTIVITY <pkg>/<cls> ... pid=<pid>` lines. |
| **Media Playback** | `dumpsys media_session` | Active sessions, `package=`, `state=PlaybackState`, `metadata:`. |
| **Scheduled Jobs** | `dumpsys jobscheduler` | Parse `JOB #<uid>/<id>` and `Source: uid=... pkg=...`. **Scrub emails before logging!** |
| **DNS & Wi-Fi State** | `dumpsys connectivity` | Look for `DnsAddresses:`, `LinkAddresses:`, `SSID`, `RSSI`. Exclude IPv6 DNS in the TV's own `/64` prefix when detecting external DNS. |
| **AppOps Usage Grants** | `cmd appops query-op --user 0 GET_USAGE_STATS allow` | Lists packages granted `GET_USAGE_STATS` read-only. |
| **Privacy / TV Flags** | `settings list global` / `settings list secure` / `settings list system` | Key flags: `acr_service_enable`, `acr_support`, `location_mode`, `private_dns_mode`, `private_dns_specifier`, `captive_portal_mode`, `upload_apk_enable`. |
| **TV Hardware Vitals** | `cat /proc/stat`, `cat /proc/meminfo`, `cat /proc/loadavg`, `cat /proc/net/dev`, `df -k /data` | 4-core ARM (`~1.75 GB` RAM, `~5.5 GB` `/data`). Note: `/proc/net/dev` byte counters are **32-bit** (wrap at `2^32`); handle rollover in delta math. |
| **App RAM & Last Used** | `ps -A -o RSS,NAME`, `dumpsys usagestats`, `pm list packages -3` | `ps -A -o RSS,NAME` (~185 ms) gives untruncated package names + RSS KB; `dumpsys usagestats` (~333 ms) gives `lastTimeUsed` + `appLaunchCount` (`1969-12-31` = never used); `-3` lists removable user apps. |

### Restricted / Pitfall Commands (Do NOT Rely On)
- `netstat -tupn` — fails with `/proc/*: Permission denied` under SELinux.
- `ss -tupn` — fails netlink (`Permission denied`) and omits PIDs/processes. Use `/proc/net/{tcp,tcp6,udp,udp6}` instead.
- `dumpsys netstats --checkin` (without `detail`) — omits the `uid` and `tag` sections.
- `cat /sys/class/thermal/thermal_zone*/temp` — fails with `Permission denied` under Android 12 SELinux.
- `dumpsys meminfo` (including `-c`/`-S`/`--short`) — takes **~10.1 seconds** on MTK9603 (exceeds 10s ADB timeout and triggers disconnect). Use `ps -A -o RSS,NAME` (~185 ms) instead.

---

## Step 3: Notable Vendor & Telemetry Packages

See [references/learnings.md](./references/learnings.md) for the evolving, empirically observed package breakdown. Key namespaces to tag in collectors:
- **Hisense / VIDAA / VT (`com.vt.*`, `com.vidaa.*`, `net.vidaatv.*`, `com.hisense.*`):**
  - High-interest monitoring targets: `com.vt.tv.smartsense`, `com.vt.tv.smartsense.ui`, `com.vt.tv.smartservice`, `com.vt.tv.aiot` (`10082`), `com.vt.tv.evservice` (`10088`), `com.vt.tv.dlna` (`10087`), `com.vt.udpserver` (`10080`), `com.vt.alexa`, `com.vt.tv.singlelisten`, `com.vidaa.oemtabcontentprovider` (`10109`), `net.vidaatv.hisense.android.tv` (`10110`), `com.hisense.odinbrowser` (`10084`).
  - **Shared UID 1000 caveat:** Many `com.vt.*` packages share `uid:1000` (`system`), so `netstats` / `/proc/net/*` attributes all of their traffic to UID `1000`. Correlate with `dumpsys jobscheduler`, `dumpsys activity services`, and `logcat` to disambiguate which `uid:1000` component is active.
- **MediaTek:** `com.mediatek.tv.agent` (`10073`), `com.mediatek.AirplayAPK` / `com.mediatek.airplaydaemon` (`10047`), `com.mediatek.partner.airplay_sys` (`10077`).
- **Google TV / Services:** `com.google.android.gms`, `com.google.android.apps.mediashell` (`10056`), `com.google.android.tv.remote.service` (`10052`), `com.google.android.partnersetup` (`10078`).

---

## Recursive Self-Improvement Loop (MANDATORY)

Every coding-agent session that uses this skill MUST keep it sharp and accurate for future sessions:

1. **Before finishing a task**, run a brief mental retro:
   - Did we discover a new working or broken ADB command, flag, or firmware quirk?
   - Did we observe concrete behavior (domains, endpoints, standby traffic, wakeups) for any TV package?
   - Did we solve a parser bug, ADB disconnect issue, or DNS correlation nuance?
   - Did the firmware build or project CLI/collector entrypoints change? *(Keep local IP/MAC updates in `.env`, not here.)*
2. **If YES to any of the above:**
   - Append a dated, PII-free entry to [references/learnings.md](./references/learnings.md).
   - Distill durable facts/commands directly into this `SKILL.md` (and delete obsolete notes so `SKILL.md` stays concise, ideally **< 250 lines**).
   - Update [README.md](../../../README.md) if user-facing setup, scripts, or architecture changed.
   - Briefly mention what was added to the skill in your final message to the user.
3. **If NO new empirical findings occurred** (e.g., pure UI styling tweak), do not add filler entries.
