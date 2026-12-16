# Multi-arch image supporting both linux/amd64 (PC) and linux/arm64 (Raspberry Pi 3/4/5)
FROM python:3.12-slim

LABEL org.opencontainers.image.title="hisense-spy" \
      org.opencontainers.image.description="Passive telemetry, standby-leak detector, and privacy monitor for Hisense Smart Google TV" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ADB_BINARY=/usr/bin/adb \
    ADB_KEYS_DIR=/data/adb-keys \
    HOME=/data/adb-keys \
    ANDROID_USER_HOME=/data/adb-keys \
    ADB_VENDOR_KEYS=/data/adb-keys \
    DEVICE_STATE_PATH=/data/device_state.json \
    SQLITE_PATH=/data/telemetry.db \
    PROMETHEUS_HOST=0.0.0.0 \
    PROMETHEUS_PORT=9108 \
    WEB_HOST=0.0.0.0 \
    WEB_PORT=8080

# Install native architecture Debian adb (works on amd64 and arm64/Raspberry Pi)
RUN apt-get update \
    && apt-get install -y --no-install-recommends adb \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user and persistent data/key directories
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin hisense \
    && mkdir -p /app /data/adb-keys \
    && chown -R hisense:hisense /app /data

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir ".[all]"

USER hisense

EXPOSE 8080 9108

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python3 -c "import os, urllib.request; port = os.environ.get('WEB_PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=3)" || exit 1

ENTRYPOINT ["hisense-spy"]
CMD ["run"]
