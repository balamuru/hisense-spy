# hisense-spy

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Decoupled, strictly passive telemetry and privacy analyzer for **Hisense Smart Google TV** (Android TV / Google TV) over local LAN ADB.

Built around a **zero-dependency Python core library** with pluggable sinks and adapters for **CLI**, **SQLite**, **Prometheus + Grafana**, and a **lightweight local Web Dashboard**, packaged as a multi-arch Docker image (`vinaybalamuru/hisense-spy:latest`) for both `amd64` Linux and `arm64` **Raspberry Pi**.

`hisense-spy` follows an **observe first, decide later** philosophy: inspect what vendor services, ACR/telemetry daemons, MediaTek/Google background services, and streaming apps are doing—especially while the TV is in standby—before changing any TV setting or disabling any package.

---

## Key Features

- **Actionable Insights & Alerts Engine:** Turns raw sockets and counters into plain-English findings (vendor WAN alerts, standby TX uploads, high-chatter background services, ACR/location flags, DNS bypasses) available in the Web UI (with `1h`/`8h`/`24h`/`7d` digest window & Markdown/JSON export), CLI (`hisense-spy status`), and Prometheus (`hisense_tv_active_alerts`).
- **Passive DNS Domain Logger (Zero-Dep UDP Pass-Through):** Optional built-in RFC 1035 DNS forwarder (`--dns-port 53` / `ENABLE_DNS_PROXY=true`) that logs TV queries into SQLite (`dns_events`), classifies domains (`hisense_vidaa`, `acr_tracker`, `google`, `streaming`, `cdn_cloud`), and automatically joins WAN socket IPs with exact queried domains.
- **Self-Healing Auto-Discovery (`TV_HOST=auto`):** Probes the LAN via SSDP + Cast `:8008`, matches your TV by UUID/name/manufacturer, persists resolved state in `./data/device_state.json` (and SQLite `devices` table), and automatically re-discovers the TV if DHCP changes its IP.
- **Strictly Passive Read-Only Guardrail:** `AdbTransport` enforces an explicit read-only shell command allowlist and blocks mutating commands or shell chaining (`pm disable-user`, `settings put`, `input`, `reboot`, etc.).
- **Mandatory PII Scrubbing at Ingest:** Deterministic redaction of emails, Google limited-account IDs, bearer tokens, and Wi-Fi credentials from `dumpsys jobscheduler` and settings before data reaches SQLite, Prometheus, JSONL, or the Web UI.
- **Standby Leak Detection:** Correlates live per-UID TX/RX byte deltas with `dumpsys power` (`mWakefulness`) to highlight packages transmitting data while the TV is `Asleep` or `Dozing`.
- **Android 12 Non-Root Socket Attribution:** Decodes `/proc/net/{tcp,tcp6,udp,udp6}` (IPv4 & IPv6) directly to map active WAN sockets and hardcoded DNS bypasses (e.g., `8.8.8.8:53`) to exact Linux UIDs and Android packages.
- **Decoupled Core Library:** Zero Web or Prometheus dependencies in `src/hisense_spy/` — connect any combination of CLI, SQLite, Prometheus/Grafana, Web UI, JSONL, or custom Python sinks.
- **Raspberry Pi Ready:** Single multi-arch `Dockerfile` (`python:3.12-slim` + native Debian `adb`) with persistent `/data/.android` ADB RSA keys so TV authorization survives container rebuilds.

---

## Architecture

See **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for the full deep-dive architecture, data-flow diagrams, Android 12 SELinux mechanics, SQLite schema, adaptive polling state machine, and extension cookbook.

```text
Hisense Smart Google TV (LAN ADB :5555 + Cast :8008)
        │  Read-only allowlist (adaptive 60s awake / 180s standby / 1800s slow audit)
        ▼
  Core Library (src/hisense_spy — Python stdlib only)
    • Pure Parsers (netstats, /proc/net/*, power, packages, settings, jobs, appops)
    • Mandatory PII Scrubber (deterministic email/token redaction)
    • UID -> Package & Vendor Tagger (Hisense/VIDAA, MediaTek, Google, Streaming)
    • Per-UID Byte Delta Engine & Standby Leak Detector
    • Actionable Insights & Overnight Digest Builder
    • Optional Passive UDP DNS Forwarder (RFC 1035 IP -> Domain correlation)
    • CollectorEngine -> error-isolated TelemetrySink fan-out
        │
        ├──► SqliteSink + TelemetryRepository (WAL mode, rolling retention, dns_events)
        │       └──► Web Dashboard (FastAPI REST + SSE + Digest Export :8555)
        ├──► PrometheusSink (:9108 /metrics, bounded cardinality) ──► Prometheus + Grafana
        ├──► JsonlSink (newline-delimited JSON event stream)
        └──► CLI (`hisense-spy run` | `hisense-spy status`)
```

---

## Step 0: Enable ADB on Your Hisense Google TV (One-Time)

1. *(Recommended)* Assign your TV a DHCP reservation (static IP) in your router, or rely on `TV_HOST=auto` SSDP discovery.
2. On the TV remote, open **Settings → System → About → Android TV OS build** and press **OK** 7 times until Developer Options unlock.
3. Open **Settings → System → Developer options** and enable **USB debugging** (exposes LAN ADB on port `5555` on Hisense Google TVs).
4. On the very first connection from a new machine/container, approve **"Allow USB debugging?"** → **"Always allow from this computer"** → **OK** on the TV screen.

> **Tested Hardware Baseline:** Hisense `SmartTV 4K` (`lushan` / `his9603`, Android 12 / API 31, Linux `5.4.302`).

---

## Fresh Machine Setup — Option A: Docker / Raspberry Pi (Recommended)

Requires only **Docker + Docker Compose** (`adb` and Python are bundled inside the multi-arch `linux/amd64` + `linux/arm64` image `vinaybalamuru/hisense-spy:latest`).

### What Files You Need on a Deployment Host (e.g., Raspberry Pi)
You **do not** need the full source tree or `docker-compose.local-build.yml` on a Raspberry Pi (that override file is only for building from local source on a dev machine).

- **Minimal setup (Web UI + Prometheus `/metrics`):**
  - `docker-compose.yml`
  - `manage.sh`
  - `data/` (created below)
  - `.env` (optional — needed on Rootless Docker for `DOCKER_USER=0:0`, or bridge mode for `TV_HOST=<ip>`)
- **If also running Grafana (`./manage.sh grafana`):** also include `deploy/grafana/`.
- **Simplest approach:** just `git clone` the repo (you get everything cleanly and can `git pull` updates).

### 1. Get the Files
```bash
git clone https://github.com/<your-user>/hisense-spy.git
cd hisense-spy
```

### 2. Create the Persistent Data Directory (Before First Start!)
Create `./data/.android` **before** starting the container so it is owned by your host user rather than `root:root`:
```bash
mkdir -p ./data/.android
```
*(Optional — skip TV re-pairing: if you already authorized your TV from another machine, copy `~/.android/adbkey` and `~/.android/adbkey.pub` into `./data/.android/` and run `chmod 600 ./data/.android/adbkey`.)*

### 3. Create `.env` Only If Needed for Your Host
Check the two cases below:
- **Rootless Docker host (e.g., Raspberry Pi running rootless Docker):**
  - `./manage.sh` auto-detects Rootless Docker and sets `DOCKER_USER=0:0` automatically.
  - If you plan to run `docker compose up -d` **directly** (without `./manage.sh`), add `DOCKER_USER=0:0` to `.env`:
    ```bash
    echo "DOCKER_USER=0:0" >> .env
    ```
- **TV IP discovery inside Docker:**
  - Because Docker's default bridge network isolates LAN SSDP multicast (`239.255.255.250:1900`), on a brand-new machine pick **one**:
    - **Recommended (works on Linux, Pi, macOS, Windows, and with Grafana):** Put your TV's LAN IP in `.env`:
      ```bash
      echo "TV_HOST=192.168.1.120" >> .env
      ```
      *(Or copy an existing `./data/device_state.json` from another machine.)*
    - **Zero-IP SSDP auto-discovery (Linux / Raspberry Pi only):** Uncomment `network_mode: host` (and comment out `ports:`) in `docker-compose.yml` so `TV_HOST=auto` discovers the TV over LAN multicast and self-heals across DHCP renewals.

### 4. Start, Update, and Stop the Stack
`docker-compose.yml` sets **`pull_policy: always`**, so every start automatically pulls the newest `vinaybalamuru/hisense-spy:latest` image from Docker Hub before starting/recreating the container:

```bash
# Option 1: Interactive management console (auto-handles Rootless Docker & ADB key sync)
./manage.sh           # Interactive 6-option menu
./manage.sh start     # Pull latest & start (:8555 Web UI, :9108 /metrics)
./manage.sh grafana   # Pull latest & start + Prometheus (:9090) & Grafana (:3000)
./manage.sh stop      # Stop all containers
./manage.sh logs      # Tail logs
./manage.sh status    # Container status + TV actionable digest

# Option 2: Direct Docker Compose commands
docker compose up -d                      # Pull latest & start lean stack
docker compose --profile grafana up -d    # Pull latest & start + Prometheus & Grafana
docker compose --profile grafana down     # Stop stack
```

### 5. Local Development Build Override (Dev Machine Only)
To build and run uncommitted local changes instead of pulling Docker Hub, layer `docker-compose.local-build.yml` (which overrides with `pull_policy: build`):
```bash
./manage.sh build
# or directly:
docker compose -f docker-compose.yml -f docker-compose.local-build.yml up --build -d
```

### 6. Endpoints
- **Web Dashboard & Digest UI:** `http://<host-ip>:8555/` *(5 tabs: Alerts & Standby, Trends & Graphs, Sockets & DNS, Privacy Audit, Debloat & Tune; `1h / 8h / 24h / 7d` window selector; `.md`/`.json` export)*
- **Prometheus Metrics:** `http://<host-ip>:9108/metrics`
- **Grafana (`grafana` profile):** `http://<host-ip>:3000/` *(default `admin` / `hisense-spy`; opens directly to the pre-provisioned Hisense TV dashboard; set `GRAFANA_ADMIN_PASSWORD` and `GRAFANA_ROOT_URL=http://<host-ip>:3000` in `.env` if needed)*

---

## Data Mounts & Persistent Volumes

| Mount / Volume | Container Path | Mode | Purpose & Notes |
| :--- | :--- | :--- | :--- |
| `./data` (host bind mount) | `/data` | `rw` | Persists **everything** for `hisense-spy`: SQLite DB (`/data/telemetry.db` + WAL files), cached TV state (`/data/device_state.json`), and ADB RSA keys (`/data/.android/adbkey*`). Pre-create with `mkdir -p ./data/.android`. On **Rootless Docker** (e.g., Raspberry Pi rootless), `./manage.sh` auto-detects rootless mode and sets `DOCKER_USER=0:0` (which maps safely to your host user); if running `docker compose` manually on rootless Docker, add `DOCKER_USER=0:0` to `.env`. |
| `./deploy/grafana/prometheus.yml` | `/etc/prometheus/prometheus.yml` | `ro` | Prometheus scrape config (`hisense-spy:9108`). Only used with `--profile grafana`. |
| `./deploy/grafana/provisioning/*` | `/etc/grafana/provisioning/*` | `ro` | Auto-provisions the Prometheus datasource and **Hisense TV** Grafana dashboard. Only used with `--profile grafana`. |
| `prometheus_data` (named volume) | `/prometheus` | `rw` | 30-day Prometheus TSDB storage (auto-created by Docker with `--profile grafana`). |
| `grafana_data` (named volume) | `/var/lib/grafana` | `rw` | Grafana state & custom edits (auto-created by Docker with `--profile grafana`). |

---

## Fresh Machine Setup — Option B: Local Development (`uv` + `adb`)

Requires **Python 3.12+**, **`uv`**, and **`adb`**:
```bash
# Install system adb on a fresh machine:
#   Debian / Ubuntu / Raspberry Pi: sudo apt-get update && sudo apt-get install -y adb
#   macOS:                          brew install android-platform-tools

git clone https://github.com/<your-user>/hisense-spy.git
cd hisense-spy
uv sync --extra all --extra dev
```

No `.env` file is required when running directly on your LAN — `hisense-spy` defaults to `TV_HOST=auto` (SSDP/Cast discovery + cached state in `./data/device_state.json`) and reuses `~/.android/adbkey`.

```bash
# Start unified service (auto-discovery + collector + SQLite + insights + Web UI :8555 + Prometheus :9108)
uv run hisense-spy run          # or simply: uv run hisense-spy

# Optional: also enable passive UDP DNS domain logging (point TV DNS to this host)
uv run hisense-spy run --dns-port 5353 --dns-upstream 1.1.1.1:53

# Quick terminal status & actionable digest (reads SQLite if running, or probes live)
uv run hisense-spy status
uv run hisense-spy status --hours 8 --markdown   # overnight digest as Markdown
uv run hisense-spy status --discover --save      # list LAN TVs and refresh cache

# Standalone read-only Web UI against an existing SQLite DB (no ADB needed)
uv run hisense-spy run --readonly --sqlite ./data/telemetry.db
```

### Using the Core Library Directly (Zero Web/Grafana Dependencies)
```python
from hisense_spy import (
    AdbTransport,
    CollectorEngine,
    SqliteSink,
    load_settings,
    resolve_tv_host,
)

settings = load_settings()
tv_ip, _ = resolve_tv_host(settings)
transport = AdbTransport(
    tv_ip,
    settings.tv_adb_port,
    adb_binary=settings.resolved_adb_binary(),
    keys_dir=settings.adb_keys_dir,
)
engine = CollectorEngine(transport, settings, sinks=[SqliteSink(settings.sqlite_path)])
snapshot = engine.collect_once(include_slow=True)
print(snapshot.power.wakefulness, len(snapshot.sockets))
engine.close()
```

---

## Configuration Reference (Optional `.env`)

No `.env` file is required — all settings have defaults (see [.env.example](.env.example)). Precedence: **CLI flags → OS env → `.env` → defaults**.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TV_HOST` / `TV_ADB_PORT` | `auto` / `5555` | `auto` discovers via SSDP/Cast and caches IP in `DEVICE_STATE_PATH` (or set explicit TV IP for Docker bridge mode) |
| `TV_NAME` / `TV_UUID` | *(empty)* | Optional friendly-name or DIAL UUID filter when `TV_HOST=auto` on multi-TV LANs |
| `DEVICE_STATE_PATH` | `./data/device_state.json` | Persisted runtime TV state (last known IP, UUID, model) — `/data/device_state.json` in Docker |
| `ADB_BINARY` | `auto` | Checks `HISENSE_SPY_ADB`, `./.tools/platform-tools/adb`, then system `PATH` (`/usr/bin/adb` in Docker) |
| `ADB_KEYS_DIR` | *(empty locally; `/data` in Docker)* | Directory whose `.android/adbkey*` holds ADB RSA keys (empty uses `~/.android` locally) |
| `POLL_FAST_SEC` / `POLL_STANDBY_SEC` / `POLL_SLOW_SEC` | `60` / `180` / `1800` | Gentle adaptive polling intervals (seconds: awake / asleep / full audit) |
| `ENABLE_RDNS` / `SCRUB_PII` | `true` / `true` | Cached parallel reverse DNS on WAN IPs; mandatory PII scrubbing |
| `ENABLE_SQLITE` / `SQLITE_PATH` | `true` / `./data/telemetry.db` | WAL-mode SQLite persistence (`RETENTION_DAYS=30`, `ROLLUP_RETENTION_DAYS=90`) |
| `ENABLE_PROMETHEUS` / `PROMETHEUS_PORT` | `true` / `9108` | Prometheus `/metrics` exporter |
| `ENABLE_WEB` / `WEB_PORT` | `true` / `8555` | FastAPI + responsive HTML/JS dashboard & `/api/report` |
| `ENABLE_TV_ACTIONS` / `TV_ACTIONS_PIN` | `false` / *(empty)* | Opt-in Apply/Undo buttons in **Debloat & Tune** tab (strictly allowlisted reversible ADB actions; optional session PIN) |
| `ENABLE_DNS_PROXY` / `DNS_PORT` | `false` / `5353` | Optional passive UDP DNS forwarder (`DNS_UPSTREAM=1.1.1.1:53`; use port `53` on Pi/Docker) |
| `ENABLE_JSONL` / `JSONL_PATH` | `false` / `./data/events.jsonl` | Optional newline-delimited JSON event stream |
| `HISENSE_SPY_IMAGE` / `IMAGE_TAG` | `vinaybalamuru/hisense-spy` / `latest` | Docker Hub image pulled by `docker-compose.yml` |
| `DOCKER_USER` | `1000:1000` | Container UID:GID — set to `0:0` on Rootless Docker hosts (auto-detected by `./manage.sh`) |

---

## CI/CD & Publishing to Docker Hub

[.github/workflows/docker-build-push.yml](.github/workflows/docker-build-push.yml) runs `uv run pytest -v` and publishes a multi-arch (`linux/amd64`, `linux/arm64`) image to `vinaybalamuru/hisense-spy` on every push to `main` or `v*` tag (and runs tests + build without pushing on PRs).

Configure two GitHub Actions repository secrets:
```bash
gh secret set DOCKER_HUB_USERNAME --body "vinaybalamuru"
gh secret set DOCKER_HUB_TOKEN    # Docker Hub Read/Write access token
```

For manual local multi-arch publishing (`docker login` required):
```bash
./manage.sh push
# or: ./scripts/publish-image.sh --tag v0.1.0
```

---

## Project Layout

```text
hisense-spy/
├── pyproject.toml                  # Zero-dep core + optional [prometheus], [web], [all], [dev]
├── .env.example                    # Optional configuration override reference
├── Dockerfile                      # Multi-arch (linux/amd64 + linux/arm64) with Debian adb
├── docker-compose.yml              # Pulls vinaybalamuru/hisense-spy:latest (+ `--profile grafana`)
├── docker-compose.local-build.yml  # Local development build override
├── manage.sh                       # 6-option management console & CLI shortcuts
├── scripts/publish-image.sh        # Multi-arch buildx publisher to Docker Hub
├── .github/workflows/              # Automated test + multi-arch Docker Hub CI/CD
├── src/hisense_spy/
│   ├── config.py                   # CLI > OS env > .env > defaults loader
│   ├── models.py                   # Typed frozen dataclasses
│   ├── discovery.py                # Stdlib SSDP + Cast :8008 auto-discovery & state cache
│   ├── dns_proxy.py                # Stdlib RFC 1035 passive UDP DNS forwarder/logger
│   ├── scrub.py                    # Deterministic PII scrubber
│   ├── collector.py                # Tiered poller, backoff, self-healing reconnect, sink fan-out
│   ├── cli.py                      # Consolidated `hisense-spy run | status` CLI
│   ├── transport/                  # AdbTransport (read-only), CastDialClient, ReplayTransport
│   ├── parsers/                    # Pure str -> Model parsers
│   ├── analysis/                   # UID catalog, deltas, IP owner, audit, insights, digest report
│   ├── sinks/                      # TelemetrySink protocol, SqliteSink/Repository, JsonlSink
│   └── adapters/
│       ├── prometheus.py           # Optional Prometheus /metrics exporter
│       └── web/                    # Optional FastAPI REST/SSE + single-page dashboard
├── docs/ARCHITECTURE.md            # Detailed architecture, data flow, schema & extension guide
├── deploy/grafana/                 # Prometheus config + provisioned Grafana dashboard
├── tests/                          # 75 offline pytest assertions + scrubbed TV fixtures
├── AGENTS.md                       # Coding-agent safety & recursive self-improvement rules
└── .agents/skills/hisense-tv-spy/  # Living project skill & empirical learnings log
```

---

## Verified Passive Telemetry Sources (Android 12 / Non-Root)

| Telemetry Stream | Verified Command | Notes |
| :--- | :--- | :--- |
| **UID → Package Map** | `pm list packages -U` | Preserves shared UIDs (`1000`, `10047`, `10058`). |
| **Per-UID Bytes (CSV)** | `dumpsys netstats detail --checkin` | ~80 ms; `xt` (1h) + `uid` (2h) + `tag` buckets. *(Plain `--checkin` without `detail` omits `uid`.)* |
| **Live Sockets + UID** | `cat /proc/net/{tcp,tcp6,udp,udp6}` | Readable without root with exact decimal UIDs (unlike SELinux-restricted `ss -tupn` / `netstat -tupn`). |
| **Power / Standby** | `dumpsys power` | `mWakefulness` (`Awake` / `Asleep` / `Dozing`). |
| **Foreground / Services** | `dumpsys activity top` / `services` | Active foreground app and running vendor/Google services. |
| **Scheduled Jobs** | `dumpsys jobscheduler` | Parsed through mandatory PII scrubber. |
| **AppOps Usage Grants** | `cmd appops query-op --user 0 GET_USAGE_STATS allow` | Lists packages holding `GET_USAGE_STATS`. |
| **DNS & Wi-Fi** | `dumpsys connectivity` | Detects external public DNS resolvers alongside the local router. |
| **Privacy / TV Flags** | `settings list global/secure/system` | Inspects `acr_service_enable`, `location_mode`, `private_dns_mode`, `upload_apk_enable`, etc. |

---

## Testing

All 75 automated tests run completely offline using scrubbed fixtures in `tests/fixtures/`:
```bash
uv run pytest -v
```

---

## Agent Skill & Recursive Self-Improvement

- **Workspace Rules:** [AGENTS.md](AGENTS.md) — Passive-first safety invariant, PII hygiene, and mandatory self-improvement updates.
- **TV Skill:** [.agents/skills/hisense-tv-spy/SKILL.md](.agents/skills/hisense-tv-spy/SKILL.md) — Connection runbooks, verified commands, and vendor package catalog.
- **Empirical Learnings Log:** [.agents/skills/hisense-tv-spy/references/learnings.md](.agents/skills/hisense-tv-spy/references/learnings.md) — Dated log of live TV findings and parser takeaways.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
