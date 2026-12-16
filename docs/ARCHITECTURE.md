# `hisense-spy` Architecture

This document describes the architecture, data flow, invariants, storage schema, adaptive polling model, container topology, and extension points of **`hisense-spy`**.

---

## 1. Architectural Goals & Design Invariants

`hisense-spy` is built around five non-negotiable invariants:

1. **Zero-Dependency Core Library (`src/hisense_spy/`):** All transports, parsers, PII scrubbing, analysis, delta tracking, discovery, passive DNS forwarding, SQLite storage, and the collector engine use **Python standard library only**. Web (`fastapi`/`uvicorn`) and Prometheus (`prometheus-client`) adapters are strictly optional extras that never leak into core modules (enforced by AST tests in `tests/test_core_isolation.py`).
2. **Strictly Passive Read-Only Guardrail:** `AdbTransport` validates every shell command against a regex allowlist (`getprop`, `pm list`, `dumpsys`, `cat /proc/net/*`, `settings list/get`, `cmd appops get/query-op`) and rejects shell metacharacters (`;`, `&&`, `|`, `$()`, `>`, etc.) or any mutating binary (`pm disable-user`, `settings put`, `input`, `am force-stop`, `reboot`) with `ReadOnlyViolationError`.
3. **Mandatory PII Scrubbing at Ingest:** Android dumps (especially `dumpsys jobscheduler`) expose personal email addresses and Google limited-account IDs. `scrub_pii()` replaces emails, Wi-Fi PSKs, and bearer tokens with deterministic 8-char SHA-256 placeholders (`<email:a1b2c3d4>`) inside the parser layer so raw PII never reaches SQLite, Prometheus, JSONL, or the Web UI.
4. **Config vs. Runtime State Separation:** Operator settings live in optional `.env` overrides (defaults work out of the box), whereas mutable LAN state (`last_known_ip`, Cast/DIAL UUID, model) is persisted under `./data/device_state.json` and SQLite `devices` so DHCP changes self-heal without editing `.env`.
5. **Bounded-Cardinality Observability:** Prometheus metrics expose only coarse, bounded labels (`uid`, `package_group`, `category`, `wakefulness`, `proto`, `scope`, `domain_category`, `qtype`, `alert_id`). High-cardinality forensic data (raw remote IPs, exact queried domains, full rDNS hostnames) lives exclusively in SQLite and is served by the Web UI and `hisense-spy status`.

---

## 2. System Topology & Data Flow

```mermaid
flowchart LR
    subgraph TV["Hisense Smart Google TV (Android 12 / MTK9603)"]
        ADBD["adbd (:5555)"]
        CASTD["Cast / DIAL (:8008)"]
        SSDPD["SSDP Multicast (:1900)"]
        TVDNS["TV DNS Resolver"]
    end

    subgraph Sources["1. Sources (Zero-Dep Stdlib)"]
        ADB["AdbTransport\n(read-only allowlist)"]
        CAST["CastDialClient"]
        DISC["discovery.py\n(SSDP + Cast XML\n+ device_state.json)"]
        DNSP["PassiveDnsForwarder\n(UDP pass-through\nRFC 1035 parser)"]
    end

    subgraph Core["2. Core Domain Engine (src/hisense_spy)"]
        PARSE["Pure Parsers\n(str -> frozen dataclass)"]
        SCRUB["scrub.py\n(PII redaction)"]
        ANALYZE["Analysis Layer\n• UidCatalog (vendor tagger)\n• DeltaTracker (standby leaks)\n• Endpoints (IP owner + rDNS)\n• PrivacyAudit + Insights\n• Braille Plots & Digest"]
        ENGINE["CollectorEngine\n(adaptive 60s/180s/1800s\n+ backoff + self-healing)"]
    end

    subgraph Sinks["3. Pluggable Sinks & Adapters"]
        SQLITE["SqliteSink (WAL)\n+ TelemetryRepository"]
        JSONL["JsonlSink"]
        PROM["PrometheusSink\n(:9108 /metrics)"]
        WEB["Web Adapter\n(FastAPI REST + SSE\n+ 4-Tab SPA :8555)"]
        CLI["CLI\n(hisense-spy run | status)"]
        GRAF["Prometheus + Grafana\n(--profile grafana)"]
    end

    ADBD --> ADB --> PARSE
    CASTD --> CAST --> ENGINE
    SSDPD --> DISC --> ENGINE
    TVDNS -. "optional UDP :53" .-> DNSP

    PARSE --> SCRUB --> ANALYZE --> ENGINE
    ENGINE --> SQLITE
    ENGINE --> JSONL
    ENGINE --> PROM --> GRAF
    DNSP -.-> SQLITE
    DNSP -.-> PROM

    SQLITE --> WEB
    SQLITE --> CLI
    ENGINE -. "LiveEventSink (SSE)" .-> WEB
```

---

## 3. Module Architecture

| Package / Module | Responsibility | Key Contracts |
| :--- | :--- | :--- |
| `hisense_spy.config` | Loads configuration with precedence `CLI > OS env > .env > defaults`. Auto-resolves `adb` binary (`HISENSE_SPY_ADB` → `./.tools/platform-tools/adb` → `PATH`). | `Settings`, `load_settings()` |
| `hisense_spy.models` | Frozen dataclasses forming the stable data contract across core, sinks, and adapters. | `TelemetrySnapshot`, `TrafficDelta`, `SocketFlow`, `DnsEvent`, `PrivacyAuditReport` |
| `hisense_spy.transport` | Read-only `AdbTransport`, unauthenticated `CastDialClient` (`:8008`), and offline `ReplayTransport` (fixture-backed for deterministic tests). | `Transport` protocol, `validate_readonly_command()` |
| `hisense_spy.discovery` | Pure-stdlib SSDP multicast (`239.255.255.250:1900`) + Cast `:8008/ssdp/device-desc.xml` + TCP `:5555` probe with atomic state persistence in `./data/device_state.json`. | `discover_tvs()`, `select_tv()`, `resolve_tv_host()`, `DeviceStateStore` |
| `hisense_spy.dns_proxy` | Pure-stdlib RFC 1035 UDP pass-through forwarder & domain classifier (`hisense_vidaa`, `acr_tracker`, `google`, `streaming`, `cdn_cloud`, `other`). Never blocks or alters queries. | `PassiveDnsForwarder`, `classify_domain()`, `parse_dns_question()`, `parse_dns_response()` |
| `hisense_spy.parsers` | Zero-I/O pure functions (`str -> Model`) verified against scrubbed Android 12 Hisense fixtures. | `parse_netstats_checkin`, `parse_proc_net`, `parse_power`, `parse_packages`, `parse_jobscheduler`, `parse_settings`, `parse_appops_query`, `parse_connectivity` |
| `hisense_spy.analysis` | UID-to-package & vendor classification (`catalog.py`), rollover/reset-safe byte deltas & standby leak flagging (`deltas.py`), IP scope + cloud owner + parallel cached rDNS (`endpoints.py`), privacy audit (`audit.py`), rule-based actionable alerts (`insights.py`), Unicode Braille plots (`plots.py`), and shared digest builder (`report.py`). | `UidCatalog`, `DeltaTracker`, `evaluate_insights()`, `build_digest()`, `braille_plot()` |
| `hisense_spy.collector` | Tiered adaptive polling loop, exponential reconnect backoff, DHCP self-healing re-discovery, and error-isolated fan-out to any list of `TelemetrySink` implementations. | `CollectorEngine` |
| `hisense_spy.sinks` | Built-in `SqliteSink` + `TelemetryRepository` (WAL mode, rolling retention, IP↔domain joins), `JsonlSink`, and `CallbackSink`. | `TelemetrySink` protocol, `TelemetryRepository` |
| `hisense_spy.adapters.prometheus` | Optional `TelemetrySink` serving `/metrics` on `:9108` with bounded labels + provisioned Grafana dashboard (`deploy/grafana/`). | `PrometheusSink` |
| `hisense_spy.adapters.web` | Optional FastAPI REST + SSE backend and zero-build-chain 5-tab responsive HTML/CSS/JS UI on `:8555` (including read-only `/api/debloat` advisor). **Never imports `hisense_spy.transport`** (enforced by AST test). | `create_app()`, `LiveEventSink` |
| `hisense_spy.cli` | Consolidated 2-command CLI: `hisense-spy run` (unified service, also default) and `hisense-spy status` (digest from SQLite or live probe, plus `--discover`, `--json`, `--markdown`). | `main()` |

---

## 4. Android 12 Non-Root Telemetry Mechanics

Standard Linux networking tools behave differently under Android 12 SELinux on Hisense MTK9603 firmware:

- **Live Sockets:** `netstat -tupn` fails (`Permission denied`) and `ss -tupn` cannot read netlink PIDs. Instead, `hisense_spy.parsers.proc_net` reads `/proc/net/{tcp,tcp6,udp,udp6}` directly — which are readable without root and include the exact decimal **Linux UID** column. IPv6 addresses are decoded from four 32-bit little-endian words, with IPv4-mapped `::ffff:x.x.x.x` unwrapped cleanly.
- **Per-UID Byte & Packet History:** `dumpsys netstats --checkin` omits per-UID counters; `dumpsys netstats detail --checkin` (~80 ms over Wi-Fi) emits `xt` (1-hour interface totals), `uid` (2-hour per-UID buckets), and `tag` CSV rows containing `rx_bytes`, `rx_packets`, `tx_bytes`, and `tx_packets`.
- **Shared UID Reality:** Multiple Hisense/VIDAA services (`com.vt.tv.smartsense`, `com.vt.tv.smartservice`, `com.vt.tv.ota`, etc.) share `uid:1000` (`system`), and MediaTek AirPlay components share `uid:10047`. `UidCatalog` preserves all package names per UID and correlates `dumpsys activity services` + `dumpsys jobscheduler` to surface which component is active.
- **IPv6 Local Router DNS Disambiguation:** ISP-delegated IPv6 router addresses in `DnsAddresses` have `is_global=True`. `build_privacy_audit()` compares DNS resolvers against the TV's own `LinkAddresses` `/64` prefix so only true third-party external resolvers (such as `2001:4860:4860::8888`) are flagged.

---

## 5. Adaptive Polling & Self-Healing Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Startup
    Startup --> ResolveTV: TV_HOST=auto or static IP
    ResolveTV --> WaitingMode: DiscoveryError (bridge mode / TV off)
    ResolveTV --> Connected: IP resolved
    WaitingMode --> ResolveTV: Backoff timer expires

    Connected --> AwakePoll: mWakefulness == Awake\n(interval = POLL_FAST_SEC, default 60s)
    Connected --> StandbyPoll: mWakefulness != Awake\n(interval = POLL_STANDBY_SEC, default 180s)

    AwakePoll --> SlowAudit: elapsed >= POLL_SLOW_SEC (1800s)
    StandbyPoll --> SlowAudit: elapsed >= POLL_SLOW_SEC (1800s)
    SlowAudit --> Connected

    AwakePoll --> ReconnectBackoff: TransportError (offline / timeout)
    StandbyPoll --> ReconnectBackoff: TransportError (offline / timeout)
    ReconnectBackoff --> Rediscover: TV_HOST=auto & connect fails
    Rediscover --> Connected: New DHCP IP saved to device_state.json
    ReconnectBackoff --> Connected: Reconnect succeeds
```

- **Why adaptive polling loses zero byte accuracy:** Android's kernel/BPF `netstats` accumulates bytes continuously on the TV between polls. Slowing from `60s` (awake) to `180s` (asleep) reduces TV ADB Wi-Fi traffic and Raspberry Pi SD-card writes dramatically while still catching every standby upload.
- **Startup resilience:** If `TV_HOST=auto` fails at container boot (e.g., TV unplugged or bridge network without `device_state.json`), `hisense-spy run` starts the Web UI (`:8555`) and Prometheus (`:9108`) cleanly in waiting mode (`adb_connected: false`) and retries discovery automatically.

---

## 6. SQLite Storage Schema (`./data/telemetry.db`)

SQLite runs in **WAL mode** (`PRAGMA journal_mode=WAL; synchronous=NORMAL; busy_timeout=5000`) for concurrent collector writes and Web UI/CLI reads:

| Table | Purpose | Write Pattern & Retention |
| :--- | :--- | :--- |
| `devices` | Discovered/probed TV hardware & firmware metadata (`device_key PRIMARY KEY`). | Upserted on every slow audit; retained indefinitely. |
| `uid_catalog` | Linux UID ↔ Android package list + vendor category (`hisense_vidaa`, `mediatek`, `google_tv`, `streaming_app`, etc.). | Upserted on slow audit; retained indefinitely. |
| `power_samples` | Time-series of ADB reachability, `mWakefulness`, active foreground app, poll latency. | Append-only; pruned after `RETENTION_DAYS` (default 30d). |
| `netstats_buckets` | Persisted `xt` (1h), `uid` (2h), and `tag` byte + packet counters. | Idempotent upsert on `(section, iface, uid, set_type, tag, bucket_start_epoch)`; pruned after `ROLLUP_RETENTION_DAYS` (default 90d). |
| `traffic_deltas` | Per-UID RX/TX deltas computed between polls, tagged with `wakefulness` and `is_standby_leak`. | Append-only; pruned after `RETENTION_DAYS`. |
| `socket_observations` | Enriched `/proc/net/*` snapshots (UID, scope, remote IP/port, rDNS). | Append-only; pruned after `RETENTION_DAYS`. |
| `privacy_audits` | Full scrubbed `PrivacyAuditReport` JSON snapshots. | Append-only on slow audit; pruned after `ROLLUP_RETENTION_DAYS` (always preserving the latest row). |
| `dns_events` | Passive UDP DNS queries and resolved IPs (`domain`, `domain_category`, `resolved_ip`, `status`). | Append-only; pruned after `RETENTION_DAYS`. Joined against `socket_observations.remote_ip` on read in `TelemetryRepository.get_active_sockets()`. |
| `system_vitals` | TV hardware telemetry (`cpu_percent`, `load_1m/5m/15m`, RAM, `/data` disk, `wlan0` RX/TX B/s). | Append-only; pruned after `RETENTION_DAYS`; server-side downsampled (`<= 180` pts) in `/api/vitals`. |

---

## 7. Container, Raspberry Pi & Rootless Docker Architecture

- **Multi-Arch Image (`vinaybalamuru/hisense-spy:latest`):** Built from `python:3.12-slim` + native Debian `adb` (`apt-get install adb`) for both **`linux/amd64`** and **`linux/arm64`** via GitHub Actions (`.github/workflows/docker-build-push.yml`) using QEMU + Buildx.
- **Single Persistent Mount (`./data:/data`):** Holds `telemetry.db`, `device_state.json`, and ADB RSA keys at `/data/.android/adbkey*` (`HOME=/data`, `ANDROID_USER_HOME=/data`, `ADB_KEYS_DIR=/data`).
- **Rootful vs. Rootless Docker UID Mapping:**
  - Standard (rootful) Docker runs as non-root `1000:1000` (`USER hisense`).
  - **Rootless Docker** (common on Raspberry Pi) remaps host UID `1000` to container `0:0`, while container `1000:1000` maps to an unprivileged subordinate UID that cannot write host-owned `./data`.
  - `docker-compose.yml` uses `user: "${DOCKER_USER:-1000:1000}"`, and `manage.sh` automatically detects Rootless Docker (`docker info` → `rootless`) and exports `DOCKER_USER=0:0`. For direct `docker compose` usage on Rootless Docker, set `DOCKER_USER=0:0` in `.env`.
- **Two Compose Files by Design:**
  - `docker-compose.yml` (production / Raspberry Pi): sets `pull_policy: always` on `vinaybalamuru/hisense-spy:${IMAGE_TAG:-latest}` + optional `--profile grafana` (Prometheus + auto-provisioned Grafana with `uid: prometheus` and default home dashboard).
  - `docker-compose.local-build.yml` (dev machine only): overrides `hisense-spy` with `pull_policy: build` and local `Dockerfile` context.

---

## 8. Extending `hisense-spy`

### Adding a Custom Sink (e.g., Webhook / ntfy / Home Assistant Alerting)
Implement the 3-method `TelemetrySink` protocol (`on_snapshot`, `on_audit`, `close`) — no core code changes required:

```python
from hisense_spy import CollectorEngine, TelemetrySnapshot, PrivacyAuditReport

class StandbyWebhookSink:
    def on_snapshot(self, snapshot: TelemetrySnapshot) -> None:
        leaks = [d for d in snapshot.traffic_deltas if d.is_standby_leak and d.tx_bytes_delta > 250_000]
        if leaks:
            ...  # POST alert to ntfy / Discord / Home Assistant

    def on_audit(self, report: PrivacyAuditReport) -> None:
        pass

    def close(self) -> None:
        pass
```

### Connecting External Observability or DNS Sources
- **External Prometheus / Grafana:** Scrape `http://<host-ip>:9108/metrics` from your existing Prometheus and import `deploy/grafana/provisioning/dashboards/hisense-tv-overview.json`.
- **External DNS Logger (AdGuard Home / Pi-hole):** Feed parsed `(ts, client_ip, domain, qtype, resolved_ip, status, classify_domain(domain))` `DnsEvent` records into `SqliteSink.record_dns_events()` and `PrometheusSink.record_dns_events()` — socket correlation and ACR domain alerts activate automatically.
