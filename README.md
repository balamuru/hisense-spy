# hisense-spy

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Decoupled, strictly passive telemetry and privacy analyzer for **Hisense Smart Google TV** (Android TV / Google TV) over local LAN ADB.

Built around a **zero-dependency Python core library** with pluggable sinks and adapters for **CLI**, **SQLite**, **Prometheus + Grafana**, and a **lightweight local Web Dashboard**, packaged as a multi-arch container for both `amd64` Linux and `arm64` **Raspberry Pi**.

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
- **Raspberry Pi Ready:** Single multi-arch `Dockerfile` (`python:3.12-slim` + native Debian `adb`) with persistent ADB RSA key mounting so TV authorization survives container rebuilds.

---

## Architecture

```text
Hisense Smart Google TV (LAN ADB :5555 + Cast :8008)
        │  Read-only command allowlist (fast 15s / slow 300s)
        ▼
  Core Library (src/hisense_spy — Python stdlib only)
    • Pure Parsers (netstats, /proc/net/*, power, packages, settings, jobs, appops)
    • Mandatory PII Scrubber (deterministic email/token redaction)
    • UID -> Package & Vendor Tagger (Hisense/VIDAA, MediaTek, Google, Streaming)
    • Per-UID Byte Delta Engine & Standby Leak Detector
    • CollectorEngine -> error-isolated TelemetrySink fan-out
        │
        ├──► SqliteSink + TelemetryRepository (WAL mode, rolling retention, dns_events hook)
        │       └──► Basic Web Dashboard (FastAPI REST + SSE + responsive HTML/JS)
        ├──► PrometheusSink (:9108 /metrics, bounded cardinality) ──► Prometheus + Grafana
        ├──► JsonlSink (newline-delimited JSON event stream)
        └──► CLI (`hisense-spy run` | `hisense-spy status`)
```

---

## Project Layout

```text
hisense-spy/
├── pyproject.toml                  # Zero-dep core + optional [prometheus], [web], [all], [dev]
├── .env.example                    # Configuration template
├── Dockerfile                      # Multi-arch (linux/amd64 + linux/arm64) with Debian adb
├── docker-compose.yml              # Pulls vinaybalamuru/hisense-spy:latest (+ `--profile grafana`)
├── docker-compose.local-build.yml  # Local development build override
├── manage.sh                       # Interactive & CLI stack management console
├── scripts/publish-image.sh        # Multi-arch buildx publisher to Docker Hub
├── src/hisense_spy/
│   ├── config.py                   # CLI > OS env > .env > defaults loader
│   ├── models.py                   # Typed frozen dataclasses
│   ├── scrub.py                    # Deterministic PII scrubber
│   ├── collector.py                # Tiered poller, backoff, sink fan-out
│   ├── cli.py                      # `hisense-spy` CLI entrypoint
│   ├── transport/                  # AdbTransport (read-only), CastDialClient, ReplayTransport
│   ├── parsers/                    # Pure str -> Model parsers
│   ├── analysis/                   # UID catalog, delta/standby tracker, rDNS, privacy audit
│   ├── sinks/                      # TelemetrySink protocol, SqliteSink/Repository, JsonlSink
│   └── adapters/
│       ├── prometheus.py           # Optional Prometheus /metrics exporter
│       └── web/                    # Optional FastAPI REST/SSE + single-page dashboard
├── deploy/grafana/                 # Prometheus config + provisioned Grafana dashboard
├── tests/                          # 72 offline pytest assertions + scrubbed TV fixtures
├── AGENTS.md                       # Coding-agent safety & recursive self-improvement rules
└── .agents/skills/hisense-tv-spy/  # Living project skill & empirical learnings log
```

---

## Prerequisites: Enable ADB on Your Hisense Google TV

1. Assign your TV a static IP (DHCP reservation) in your router.
2. On the TV remote, open **Settings → System → About → Android TV OS build** and press **OK** 7 times until Developer Options unlock.
3. Open **Settings → System → Developer options** and enable **USB debugging** (exposes LAN ADB on port `5555` on Hisense Google TVs).
4. On first connection, select **"Always allow from this computer"** → **OK** on the TV screen.

> **Tested Hardware Baseline:** Hisense `SmartTV 4K` (`lushan` / `his9603`, Android 12 / API 31, Linux `5.4.302`).

---

## Quick Start (Local Development with `uv`)

No `.env` file is required — `hisense-spy` defaults to `TV_HOST=auto` (SSDP/Cast discovery + cached state in `./data/device_state.json`). Create `.env` from `.env.example` only if you want to override defaults (ports, intervals, Grafana password, or a static IP).

### 1. Install & Run
```bash
# Install core + Prometheus + Web + Dev test extras
uv sync --extra all --extra dev

# Start the unified service (auto-discovery + collector + SQLite + insights + Web UI + Prometheus)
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

- **Web Dashboard & Digest UI:** `http://127.0.0.1:8555/` *(includes `1h / 8h / 24h / 7d` window selector and one-click `.md` / `.json` export via `/api/report`)*
- **Prometheus Metrics:** `http://127.0.0.1:9108/metrics`

### 2. Use the Core Library Directly (Zero Web/Grafana Dependencies)
```python
from hisense_spy import AdbTransport, CollectorEngine, SqliteSink, load_settings

settings = load_settings()
transport = AdbTransport(
    settings.tv_host,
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

## Configuration Reference (`.env`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TV_HOST` / `TV_ADB_PORT` | `auto` / `5555` | `auto` discovers via SSDP/Cast and caches IP in `DEVICE_STATE_PATH` (or set an explicit static IP) |
| `TV_NAME` / `TV_UUID` | *(empty)* | Optional friendly-name or DIAL UUID filter when `TV_HOST=auto` on multi-TV LANs |
| `DEVICE_STATE_PATH` | `./data/device_state.json` | Persisted runtime TV state (last known IP, UUID, model) — separate from `.env` |
| `ADB_BINARY` | `auto` | Checks `HISENSE_SPY_ADB`, `./.tools/platform-tools/adb`, then system `PATH` |
| `ADB_KEYS_DIR` | `./data/adb-keys` | Persistent directory for ADB RSA keys (`ANDROID_USER_HOME` / `ADB_VENDOR_KEYS`) |
| `POLL_FAST_SEC` / `POLL_SLOW_SEC` | `15` / `300` | Tiered polling intervals (seconds) |
| `ENABLE_RDNS` / `SCRUB_PII` | `true` / `true` | Cached parallel reverse DNS on WAN IPs; mandatory PII scrubbing |
| `ENABLE_SQLITE` / `SQLITE_PATH` | `true` / `./data/telemetry.db` | WAL-mode SQLite persistence (`RETENTION_DAYS=30`) |
| `ENABLE_PROMETHEUS` / `PROMETHEUS_PORT` | `true` / `9108` | Prometheus `/metrics` exporter |
| `ENABLE_WEB` / `WEB_PORT` | `true` / `8555` | Basic FastAPI + HTML/JS dashboard |
| `ENABLE_DNS_PROXY` / `DNS_PORT` | `false` / `5353` | Optional passive UDP DNS forwarder (`DNS_UPSTREAM=1.1.1.1:53`; use port `53` on Pi/Docker) |
| `ENABLE_JSONL` / `JSONL_PATH` | `false` / `./data/events.jsonl` | Optional newline-delimited JSON event stream |

---

## Containerized & Raspberry Pi Deployment (`amd64` & `arm64`)

The `Dockerfile` uses `python:3.12-slim` + native Debian `adb`, so the same multi-arch image (`vinaybalamuru/hisense-spy:latest`) runs on both x86_64 PCs and ARM64 Raspberry Pis (Pi 3/4/5).

### Quick Management Console (`manage.sh`)
Run `./manage.sh` for the interactive console menu, or use direct subcommands:
```bash
./manage.sh                 # Interactive menu (start, build-local, grafana, logs, status, push, sync-keys)
./manage.sh build           # Build local changes & start in background
./manage.sh build-grafana   # Build local changes & start + Prometheus/Grafana
./manage.sh start           # Pull & start Docker Hub image (vinaybalamuru/hisense-spy:latest)
./manage.sh start-grafana   # Pull & start Docker Hub image + Prometheus/Grafana
./manage.sh stop            # Stop stack
./manage.sh logs            # Tail container logs
./manage.sh status          # Container status + TV actionable digest
./manage.sh sync-keys       # Copy ~/.android/adbkey* -> ./data/adb-keys/
./manage.sh push            # Build & push multi-arch (amd64 + arm64) to Docker Hub
```

### Automated CI/CD (GitHub Actions → Docker Hub)
[.github/workflows/docker-build-push.yml](.github/workflows/docker-build-push.yml) automatically runs the full offline `pytest` suite and builds & pushes a multi-arch (`linux/amd64`, `linux/arm64`) image to `vinaybalamuru/hisense-spy` on every push to `main` or `v*` tag (and tests/builds without pushing on PRs).

Configure two GitHub Actions repository secrets (matching your `candlestocks` convention):
```bash
gh secret set DOCKER_HUB_USERNAME --body "vinaybalamuru"
gh secret set DOCKER_HUB_TOKEN    # paste a Docker Hub Read/Write access token
```

### Publishing Multi-Arch Images Manually (`vinaybalamuru/hisense-spy`)
Make sure you are logged in (`docker login`), then run:
```bash
./scripts/publish-image.sh                # pushes :latest and :<pyproject version> (linux/amd64,linux/arm64)
./scripts/publish-image.sh --tag v0.1.0   # adds extra tag :v0.1.0
```

### Direct Docker Compose Commands (e.g., on Raspberry Pi)
1. **Sync ADB keys once** (avoids TV re-pairing on rebuilds/migrations):
   ```bash
   ./manage.sh sync-keys
   # or: mkdir -p ./data/adb-keys && cp ~/.android/adbkey ~/.android/adbkey.pub ./data/adb-keys/
   ```
2. **Pull & run lean collector + Web UI + `/metrics` (ideal for Raspberry Pi):**
   ```bash
   docker compose pull && docker compose up -d
   ```
   - **Web UI:** `http://<host-ip>:8555/`
   - **Prometheus `/metrics`:** `http://<host-ip>:9108/metrics`
3. **Pull & run full observability stack (+ Prometheus & Provisioned Grafana):**
   ```bash
   docker compose --profile grafana up -d
   ```
   - **Grafana:** `http://<host-ip>:3000/` (default `admin` / `hisense-spy`, override via `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD` in `.env`)
   - **Pre-provisioned Dashboard:** *Hisense TV → Hisense Smart Google TV — Passive Privacy & Standby Leaks*
4. **Build locally from source instead of pulling Docker Hub:**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.local-build.yml up --build -d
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

All 72 automated tests (parsers, PII scrubbing, read-only guardrails, discovery/self-healing, insights/alerts, passive DNS wire parsing & IP-to-domain joins, delta/standby math, core dependency isolation, SQLite repo, Prometheus cardinality, FastAPI REST/SSE, and Docker/CI/script validation) run completely offline using scrubbed fixtures in `tests/fixtures/`:

```bash
uv run pytest -v
```

---

## Roadmap (Future Extensions)

- **AdGuard Home / Pi-hole External Log Ingestion:** Optional poller adapter to import query logs from an existing AdGuard Home or Pi-hole instance directly into the `dns_events` table.
- **Additional Sinks / Integrations:** Optional MCP server adapter and Webhook/MQTT standby-leak alerting sink.

---

## Agent Skill & Recursive Self-Improvement

- **Workspace Rules:** [AGENTS.md](AGENTS.md) — Passive-first safety invariant, PII hygiene, and mandatory self-improvement updates.
- **TV Skill:** [.agents/skills/hisense-tv-spy/SKILL.md](.agents/skills/hisense-tv-spy/SKILL.md) — Connection runbooks, verified commands, and vendor package catalog.
- **Empirical Learnings Log:** [.agents/skills/hisense-tv-spy/references/learnings.md](.agents/skills/hisense-tv-spy/references/learnings.md) — Dated log of live TV findings and parser takeaways.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
