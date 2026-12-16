# hisense-spy Empirical Learnings Log

> **Self-improvement memory for coding agents.** Append dated, PII-free findings discovered from live TV sessions, parser debugging, or network captures. Promote stable, high-signal facts into `../SKILL.md`.

---

## 2026-12-15 — Initial Discovery & Read-Only ADB Probe

### Device & Firmware Baseline
- Confirmed device: Hisense `SmartTV 4K`, `ro.product.device=lushan`, `ro.product.board=his9603`, Android 12 (API 31), build `STT2.230929.001.10901`, kernel `5.4.302`.
- Connected over LAN ADB (`$TV_HOST:$TV_ADB_PORT` configured in gitignored `.env`) using standalone Google `platform-tools` (`adb` 37.0.3) stored in `.tools/platform-tools/adb`.
- Unauthenticated LAN services also active: Cast/DIAL (`8008`/`8009`), Android TV Remote v2 (`6466`/`6467`), DLNA MediaRenderer (`38400`, `com.vt.tv.dlna`), Netflix MDX (`9080`).

### Verified Command Quirks (Android 12 SELinux)
- `netstat -tupn` fails with `/proc/*: Permission denied`.
- `ss -tupn` works for listing addresses/ports, but prints `Cannot open netlink socket: Permission denied` and cannot show owning PIDs/process names.
- `/proc/net/tcp`, `/proc/net/tcp6`, and `/proc/net/udp` **are readable without root** and include the exact decimal **UID** column, which maps cleanly to packages via `pm list packages -U`.
- `dumpsys netstats --checkin` only prints `xt` (aggregate Wi-Fi totals). Adding `detail` (`dumpsys netstats detail --checkin`) exposes `xt`, `uid`, and `tag` sections in clean CSV (`b,<epoch>,<rxB>,<rxP>,<txB>,<txP>,<ops>`).

### Early Privacy & Network Observations
- Aggregate hourly `netstats` shows steady **~2–5 MB RX and ~2–4 MB TX per hour** across consecutive hours even when idle — prime target to break down by UID in the dashboard.
- Notable settings observed:
  - `acr_service_enable=1` (while `acr_support=false`)
  - `location_mode=3`
  - `package_verifier_user_consent=1`, `upload_apk_enable=1`
- DNS observations:
  - System `DnsAddresses` from `dumpsys connectivity` includes IPv6 Google DNS (`2001:4860:4860::8888`) in addition to the local router (`192.168.1.1` and router IPv6).
  - Observed live UDP socket from UID `10089` (`com.netflix.ninja`) directly to `8.8.8.8:53` (hardcoded DNS bypass).
- Shared UID caveat:
  - Many Hisense/VT services (`com.vt.tv.smartsense`, `com.vt.tv.smartservice`, `com.vt.alexa`, `com.vt.tv.singlelisten`, `com.vt.tv.ota`, etc.) run under shared `uid:1000` (`system`), while others have dedicated UIDs (`com.vt.tv.aiot`=10082, `com.vt.tv.dlna`=10087, `com.vt.tv.evservice`=10088, `com.vt.udpserver`=10080, `com.vidaa.oemtabcontentprovider`=10109, `net.vidaatv.hisense.android.tv`=10110, `com.hisense.odinbrowser`=10084).
- PII warning:
  - `dumpsys jobscheduler` includes Google account email addresses in `com.google.android.location.reporting` and `com.google.android.gms.people` job names — any collector/exporter/log must scrub or hash account identifiers before storing or displaying shared reports.

---

## 2026-12-15 (Session 2) — Core Library, Live Standby Probe & Multi-Arch Containerization

### Verified Command Latency & AppOps
- `dumpsys netstats detail --checkin` outputs ~516 lines in **~80 ms** over Wi-Fi ADB (`xt` uses 1-hour buckets `d,3600`; `uid` uses 2-hour buckets `d,7200`).
- `cmd appops query-op --user 0 GET_USAGE_STATS allow` works strictly read-only without root (returned `com.google.android.gms`).
- `/proc/net/udp6` is readable without root and exposes UIDs using the same four 32-bit little-endian word format as `/proc/net/tcp6` (including IPv4-mapped `::ffff:x.x.x.x` addresses).

### Live Standby & Top-Talker Baseline (`mWakefulness=Asleep`)
- Baseline 24h per-UID TX/RX talkers from `netstats`:
  - `com.netflix.ninja` (`10089`): ~34–36 MB TX / ~1.36–1.46 GB RX (plus live UDP socket to `8.8.8.8:53` bypassing local DNS)
  - `com.google.android.apps.mediashell` (`10056`): ~26–27 MB TX / ~59–62 MB RX
  - `com.mediatek.AirplayAPK` + `com.mediatek.airplaydaemon` (`10047`): ~10.2–10.7 MB TX / ~44–46 MB RX
  - `uid=0` (`kernel_root`): ~5.2–5.5 MB TX
  - `com.vt.tv.dlna` (`10087`): ~3.0–3.2 MB TX / ~7.1–7.5 MB RX
  - `com.google.android.katniss` (`10057`): ~1.8 MB TX
  - `com.google.android.apps.tv.launcherx` (`10054`): ~1.3 MB TX / ~47 MB RX
- Even while `mWakefulness=Asleep`, active/CLOSE_WAIT WAN sockets were held by `com.netflix.ninja`, `com.google.android.gms`, `com.google.android.katniss`, `com.google.android.apps.mediashell`, `com.tubitv`, and `com.google.android.apps.tv.dreamx`.

### Parser & Architecture Takeaways
- **IPv6 local router DNS false-positive fix:** ISP-delegated IPv6 GUA router addresses in `DnsAddresses` have `is_global=True`, so compare DNS resolvers against the TV's own `LinkAddresses` `/64` prefix before flagging them as external third-party public DNS resolvers (such as `2001:4860:4860::8888`).
- **Parallel rDNS:** Resolving unique WAN IPs concurrently via `RdnsResolver.lookup_many()` cut full live poll latency (including slow audit) from ~5.0s to ~2.0s.
- **Raspberry Pi / Docker portability:** Google's `platform-tools-latest-linux.zip` is `x86_64`-only. In Docker, `python:3.12-slim` + Debian `apt-get install adb` provides native `adb` on both `linux/amd64` and `linux/arm64`. Mounting a persistent `ADB_KEYS_DIR` (`ANDROID_USER_HOME` + `ADB_VENDOR_KEYS`) preserves TV ADB authorization across container rebuilds.
- **SSE LiveEventSink nuance:** Track `_latest_snapshot` separately from `on_audit` broadcasts so initial SSE clients always receive the latest power/socket snapshot event rather than a trailing audit summary.
- **Auto-discovery & self-healing IP state:** `hisense_spy.discovery` uses stdlib SSDP multicast (`239.255.255.250:1900`) + Cast/DIAL `:8008/ssdp/device-desc.xml` + TCP `:5555` probe, persisting resolved IP/UUID into gitignored `./data/device_state.json` (and SQLite `devices` table). With `TV_HOST=auto`, `CollectorEngine` re-discovers automatically on ADB disconnect so DHCP IP changes self-heal without editing `.env`. Note: inside Docker on Linux/Pi, SSDP multicast requires `network_mode: host`.
- **Actionable Insights & Passive DNS Logger:** Added rule-based `analysis/insights.py` (vendor WAN alerts, standby TX leaks, idle chatter, ACR/location/DNS-bypass checks) and zero-dep RFC 1035 UDP pass-through forwarder (`dns_proxy.py`) populating SQLite `dns_events` and auto-joining WAN socket IPs to queried domains + cloud owners (`AWS`, `CloudFront`, `Google`, `Netflix`, `Hisense / VIDAA`). Prometheus exports bounded `hisense_tv_dns_queries_total{domain_category,qtype}` and `hisense_tv_active_alerts{alert_id,severity,category}` without high-cardinality raw domains.
- **Consolidated 2-Command CLI (`run` + `status`):** Replaced the 7 earlier subcommands with `hisense-spy run` (unified collector + SQLite + insights + Web UI + Prometheus + optional `--dns-port` / `--readonly`, also the default for bare `hisense-spy` and Docker `CMD ["run"]`) and `hisense-spy status` (unified digest from SQLite or live probe, plus `--discover`, `--json`, `--markdown`). Digest/export also exposed inside the Web UI via `GET /api/report?hours=24&format=json|markdown`.
- **Docker Hub & `manage.sh` Workflow:** `Dockerfile` must copy `LICENSE` alongside `pyproject.toml` and `README.md` because `pyproject.toml` declares `license = { file = "LICENSE" }`. `docker-compose.yml` pulls `vinaybalamuru/hisense-spy:${IMAGE_TAG:-latest}`, `docker-compose.local-build.yml` overrides with local build, `scripts/publish-image.sh` uses a `docker-container` buildx builder for `linux/amd64,linux/arm64` pushes, and `manage.sh` provides a streamlined 6-option menu + CLI shortcuts.
- **Empirical Debian `adb` Key Path & Fresh-Machine Mount Gotchas:** Verified inside the container that Debian `adb` (`34.0.5-debian`) creates/reads keys at `$HOME/.android/adbkey` (not directly in `$ADB_KEYS_DIR`). Setting `HOME=/data`, `ANDROID_USER_HOME=/data`, and `ADB_KEYS_DIR=/data` maps keys cleanly to `./data/.android/adbkey*` under the single `./data:/data` bind mount. Pre-creating `./data/.android` on the host before `docker compose up` prevents Docker from creating `./data` as `root:root` (which blocks non-root `USER hisense` UID 1000). `cli.py run` also tolerates unresolved `TV_HOST=auto` at boot instead of crash-looping in bridge mode.
- **Rootless Docker on Raspberry Pi (`rpi5a`, `aarch64`):** Under Rootless Docker, host UID `1000` maps to container `0:0`, so container `USER hisense` (`1000:1000`) gets `Permission denied` on `./data` (`sqlite3.OperationalError: unable to open database file`). Solved cleanly via `user: "${DOCKER_USER:-1000:1000}"` in `docker-compose.yml` + automatic rootless detection in `manage.sh` (`export DOCKER_USER="0:0"`).
- **Gentle Adaptive Polling & 4-Tab Web UI:** 15s polling generated ~68 MB/2h of `adb_shell` `dumpsys` traffic. Dialed defaults to `POLL_FAST_SEC=60` (awake), `POLL_STANDBY_SEC=180` (asleep/dozing), and `POLL_SLOW_SEC=1800` (30m full audit) — zero byte loss since Android `netstats` accumulates continuously. Split Web UI into 4 accessible tabs (`Alerts & Standby`, `Trends & Graphs`, `Sockets & DNS`, `Privacy Audit`) using `hidden="until-found"` + `beforematch` + roving keyboard navigation.
- **Compose `pull_policy: always` & Architecture Doc:** Added `pull_policy: always` to `docker-compose.yml` (while `docker-compose.local-build.yml` retains `pull_policy: build`) so `./manage.sh start` / `docker compose up -d` on `rpi5a` always pulls fresh `:latest` layers automatically. Documented full system architecture, SQLite schema, adaptive polling state machine, and extension points in `docs/ARCHITECTURE.md`.
- **CSS Grid + `hidden="until-found"` Overlay Trap:** Stacking `[role="tabpanel"]` elements in `grid-area: 1 / 1` with default `align-items: stretch` stretches hidden `hidden="until-found"` panels (`content-visibility: hidden`, not `display: none`) across the active panel, blocking clicks and text selection on earlier tabs. Always set `align-items: start` on `.tab-panels`, `z-index: 1` on active panels, and `pointer-events: none; user-select: none; z-index: 0` on `[role="tabpanel"][hidden]`.
- **2026-12-16 — Retention Rollups, Payload Collapse & Read-Only Debloat Advisor:**
  - Added `ROLLUP_RETENTION_DAYS=90` pruning for `netstats_buckets` and `privacy_audits` (preserving at least the latest audit row) alongside 30-day raw table pruning (`RETENTION_DAYS=30`) and `idx_netstats_section_start`.
  - Collapsed `power_history` server-side into compact `standby_intervals` (`[[start, end], ...]`) in `/api/overview` and `build_digest()`, and eliminated duplicate `evaluate_insights()` DB passes across `/api/overview`, `report.py`, and frontend SSE refreshes.
  - Added strictly read-only `hisense_spy.analysis.debloat` + `GET /api/debloat` + 5th **Debloat & Tune** tab with copyable/reversible `disable`, `enable`, `uninstall`, `setting`, and `keep` recommendations grounded in `uid_catalog`, traffic/standby telemetry, and live privacy flags (with non-HTTPS LAN clipboard fallback for `http://rpi5a:8555/`).
  - Added opt-in one-click Apply/Undo execution (`ENABLE_TV_ACTIONS=true` + optional `TV_ACTIONS_PIN`) via separate allowlisted `hisense_spy.transport.actions.AdbActionExecutor` injected into FastAPI (`POST /api/debloat/action` maps `rec_id` server-side — zero arbitrary shell execution, keeping `AdbTransport.shell()` 100% read-only and Web adapter free of `transport` imports). Extended read-only slow audit with `pm list packages -d`, `pm list packages -u` (user-0 uninstalled delta), `cmd appops query-op --user 0 RUN_IN_BACKGROUND ignore`, and animation scale flags to drive live Green/Amber/Blue/Slate LED indicators with immediate post-action audit refresh.
  - **Empirical TV Hardware Vitals (`/proc` & `df` on MTK9603 Android 12):** Verified non-root readability of `/proc/stat` (4 cores), `/proc/meminfo` (`MemTotal ~1.75 GB`), `/proc/loadavg`, `df -k /data` (`~5.5 GB` total), and `/proc/net/dev` (`wlan0`/`eth0`), while `/sys/class/thermal/thermal_zone0/temp` returns `Permission denied` under SELinux. Observed that MTK9603 `/proc/net/dev` byte counters are 32-bit unsigned (wrap at `2^32`); `VitalsTracker` handles rollover safely. Persisted in `system_vitals` (30-day retention, server-side downsampled to `<= 180` points in `/api/vitals`), exported as Prometheus gauges (`hisense_tv_cpu_percent`, `hisense_tv_memory_used_percent`, `hisense_tv_disk_used_percent`, `hisense_tv_net_{rx,tx}_bytes_per_sec`), and rendered as 4 btop-style panels in the **Trends & Graphs** tab.
  - **Overnight Standby Freeze Root Cause & Hardening:** Observed a 9h47m polling silence on `rpi5a` starting ~14 min after TV entered `Asleep` (Android Deep Doze / Wi-Fi standby), with zero error rows written. Root cause: `subprocess.run(..., capture_output=True, timeout=10)` hangs forever if `adb` forks `adb fork-server server` inheriting pipe FDs or blocks on post-timeout untimed `communicate()`; meanwhile `/api/health` kept returning 200. Fixed by: (1) pre-starting `adb start-server` detached with `DEVNULL`, (2) using `Popen(start_new_session=True)` + `os.killpg()` + bounded drain + auto `disconnect`/`kill-server` recycling on repeated timeouts, (3) catch-all recovery in `CollectorEngine.run_forever()`, and (4) returning HTTP `503` (`status: "stalled"`) from `/api/health` when `collector.last_tick_monotonic` exceeds `stale_after_sec` (`max(600s, 4 * poll_standby_sec)`).
  - **Per-App RAM, Last-Used & User-App Uninstaller (`ps -A -o RSS,NAME`, `dumpsys usagestats`, `pm list packages -3`):** Live benchmark on MTK9603 revealed `dumpsys meminfo` (even with `-c`/`-S`/`--short`) takes **~10.1s** (exceeding 10s ADB timeout and triggering `_recover_after_timeout` disconnect, causing `settings list global` to fail with `device not found` in an infinite slow-audit retry loop). Replaced with `ps -A -o RSS,NAME` (**185 ms**, 54× faster, full untruncated package names + RSS KB) alongside `dumpsys usagestats` (**333 ms**) and `pm list packages -3`, and added automatic reconnect inside `collect_audit()`'s `_optional_shell()` helper if any optional probe ever times out.

