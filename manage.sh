#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

COMPOSE=(-f docker-compose.yml)
COMPOSE_LOCAL=(-f docker-compose.yml -f docker-compose.local-build.yml)

# In Rootless Docker, host UID 1000 maps to container 0:0; auto-detect so ./data is writable
if [[ -z "${DOCKER_USER:-}" ]] && docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -qi 'rootless'; then
    export DOCKER_USER="0:0"
fi

ensure_adb_keys() {
    mkdir -p ./data/.android
    if [[ ! -f ./data/.android/adbkey && -f "${HOME}/.android/adbkey" ]]; then
        cp "${HOME}/.android/adbkey" ./data/.android/adbkey
        [[ -f "${HOME}/.android/adbkey.pub" ]] && cp "${HOME}/.android/adbkey.pub" ./data/.android/adbkey.pub
        chmod 600 ./data/.android/adbkey
    fi
}

start_stack() {
    ensure_adb_keys
    echo ""
    echo "Starting hisense-spy..."
    docker compose "${COMPOSE[@]}" up -d
    echo ""
    echo "Started! Web UI: http://localhost:${WEB_PORT:-8555} | Metrics: http://localhost:${PROMETHEUS_PORT:-9108}/metrics"
}

start_grafana() {
    ensure_adb_keys
    echo ""
    echo "Starting hisense-spy + Prometheus + Grafana..."
    docker compose "${COMPOSE[@]}" --profile grafana up -d
    echo ""
    echo "Started! Web UI: http://localhost:${WEB_PORT:-8555} | Grafana: http://localhost:${GRAFANA_PORT:-3000}"
}

build_local() {
    ensure_adb_keys
    echo ""
    echo "Building & starting local changes..."
    docker compose "${COMPOSE_LOCAL[@]}" up --build -d
    echo ""
    echo "Started! Web UI: http://localhost:${WEB_PORT:-8555} | Metrics: http://localhost:${PROMETHEUS_PORT:-9108}/metrics"
}

stop_stack() {
    echo ""
    echo "Stopping stack..."
    docker compose "${COMPOSE[@]}" --profile grafana down
    echo "Stopped."
}

view_logs() {
    echo ""
    echo "Streaming logs (Ctrl+C to exit)..."
    docker compose "${COMPOSE[@]}" --profile grafana logs -f --tail=100 || true
}

show_status() {
    echo ""
    docker compose "${COMPOSE[@]}" --profile grafana ps
    echo ""
    if command -v uv >/dev/null 2>&1; then
        uv run hisense-spy status || true
    elif docker ps --format '{{.Names}}' | grep -qx 'hisense-spy'; then
        docker exec hisense-spy hisense-spy status || true
    fi
}

pause_and_menu() {
    echo ""
    read -r -p "Press enter to continue..."
    show_menu
}

show_menu() {
    clear || true
    echo "========================================"
    echo "    hisense-spy Management Console"
    echo "========================================"
    echo ""
    echo "1. Start (Background)"
    echo "2. Start + Grafana (Background)"
    echo "3. Build & Start Local Changes"
    echo "4. Stop"
    echo "5. View Logs"
    echo "6. Status Digest"
    echo "7. Exit"
    echo ""
    read -r -p "Enter your choice (1-7): " choice

    case "$choice" in
        1) start_stack; pause_and_menu ;;
        2) start_grafana; pause_and_menu ;;
        3) build_local; pause_and_menu ;;
        4) stop_stack; pause_and_menu ;;
        5) view_logs; pause_and_menu ;;
        6) show_status; pause_and_menu ;;
        7) exit 0 ;;
        *)
            echo "Invalid choice."
            pause_and_menu
            ;;
    esac
}

case "${1:-}" in
    "") show_menu ;;
    start|up) start_stack ;;
    grafana) start_grafana ;;
    build|local) build_local ;;
    stop|down) stop_stack ;;
    logs) view_logs ;;
    status) show_status ;;
    push) shift; ./scripts/publish-image.sh "$@" ;;
    -h|--help) echo "Usage: ./manage.sh [start|grafana|build|stop|logs|status|push]" ;;
    *) echo "Unknown command: $1 (try './manage.sh --help')" >&2; exit 1 ;;
esac
