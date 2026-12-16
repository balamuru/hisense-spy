#!/usr/bin/env bash
set -euo pipefail

# Change to the script's directory
cd "$(dirname "$0")"

IMAGE_REPO="${HISENSE_SPY_IMAGE:-vinaybalamuru/hisense-spy}"
COMPOSE_BASE=(-f docker-compose.yml)
COMPOSE_LOCAL=(-f docker-compose.yml -f docker-compose.local-build.yml)

ensure_data_dir() {
    mkdir -p ./data/adb-keys
    if [[ ! -f ./data/adb-keys/adbkey && -f "${HOME}/.android/adbkey" ]]; then
        echo "Copying existing ADB keys from ~/.android/ into ./data/adb-keys/ (avoids TV re-pairing)..."
        cp "${HOME}/.android/adbkey" ./data/adb-keys/adbkey
        [[ -f "${HOME}/.android/adbkey.pub" ]] && cp "${HOME}/.android/adbkey.pub" ./data/adb-keys/adbkey.pub
        chmod 600 ./data/adb-keys/adbkey
    fi
}

sync_adb_keys() {
    echo ""
    mkdir -p ./data/adb-keys
    if [[ -f "${HOME}/.android/adbkey" ]]; then
        cp "${HOME}/.android/adbkey" ./data/adb-keys/adbkey
        [[ -f "${HOME}/.android/adbkey.pub" ]] && cp "${HOME}/.android/adbkey.pub" ./data/adb-keys/adbkey.pub
        chmod 600 ./data/adb-keys/adbkey
        echo "Synced ~/.android/adbkey* -> ./data/adb-keys/ (TV authorization preserved)."
    else
        echo "No ~/.android/adbkey found. The container will generate a persistent key in ./data/adb-keys/ on first start."
    fi
}

start_detached() {
    local with_grafana="${1:-0}"
    ensure_data_dir
    echo ""
    if [[ "$with_grafana" -eq 1 ]]; then
        echo "Starting hisense-spy + Prometheus + Grafana (Docker Hub image: ${IMAGE_REPO})..."
        docker compose "${COMPOSE_BASE[@]}" --profile grafana up -d
        echo ""
        echo "Stack started!"
        echo "  Web UI:     http://localhost:${WEB_PORT:-8555}"
        echo "  Metrics:    http://localhost:${PROMETHEUS_PORT:-9108}/metrics"
        echo "  Prometheus: http://localhost:${PROMETHEUS_UI_PORT:-9090}"
        echo "  Grafana:    http://localhost:${GRAFANA_PORT:-3000} (default: admin / hisense-spy)"
    else
        echo "Starting hisense-spy in background (Docker Hub image: ${IMAGE_REPO})..."
        docker compose "${COMPOSE_BASE[@]}" up -d
        echo ""
        echo "Stack started!"
        echo "  Web UI:  http://localhost:${WEB_PORT:-8555}"
        echo "  Metrics: http://localhost:${PROMETHEUS_PORT:-9108}/metrics"
    fi
}

start_interactive() {
    ensure_data_dir
    echo ""
    echo "Starting hisense-spy in interactive mode (Press Ctrl+C to stop)..."
    docker compose "${COMPOSE_LOCAL[@]}" up --build
}

start_local_build() {
    local with_grafana="${1:-0}"
    ensure_data_dir
    echo ""
    if [[ "$with_grafana" -eq 1 ]]; then
        echo "Building local changes & starting full stack (+ Grafana/Prometheus)..."
        docker compose "${COMPOSE_LOCAL[@]}" --profile grafana up --build -d
        echo ""
        echo "Local stack started!"
        echo "  Web UI:     http://localhost:${WEB_PORT:-8555}"
        echo "  Metrics:    http://localhost:${PROMETHEUS_PORT:-9108}/metrics"
        echo "  Grafana:    http://localhost:${GRAFANA_PORT:-3000}"
    else
        echo "Building local changes & starting hisense-spy in background..."
        docker compose "${COMPOSE_LOCAL[@]}" up --build -d
        echo ""
        echo "Local stack started!"
        echo "  Web UI:  http://localhost:${WEB_PORT:-8555}"
        echo "  Metrics: http://localhost:${PROMETHEUS_PORT:-9108}/metrics"
    fi
}

stop_stack() {
    echo ""
    echo "Stopping stack (including Grafana/Prometheus if running)..."
    docker compose "${COMPOSE_BASE[@]}" --profile grafana down
    echo ""
    echo "Stack stopped."
}

view_logs() {
    echo ""
    echo "Streaming logs (Press Ctrl+C to exit)..."
    docker compose "${COMPOSE_BASE[@]}" --profile grafana logs -f --tail=100 || true
}

show_status() {
    echo ""
    docker compose "${COMPOSE_BASE[@]}" --profile grafana ps
    echo ""
    if command -v uv >/dev/null 2>&1; then
        uv run hisense-spy status || true
    elif docker ps --format '{{.Names}}' | grep -qx 'hisense-spy'; then
        docker exec hisense-spy hisense-spy status || true
    fi
}

push_dockerhub() {
    local extra_tag="${1:-}"
    echo ""
    if [[ -n "$extra_tag" ]]; then
        ./scripts/publish-image.sh --tag "$extra_tag"
    else
        ./scripts/publish-image.sh
    fi
}

pause_and_menu() {
    echo ""
    read -r -p "Press enter to continue..."
    show_menu
}

show_menu() {
    clear || true
    echo "=============================================="
    echo "       hisense-spy Management Console"
    echo "  Image: ${IMAGE_REPO}:${IMAGE_TAG:-latest}"
    echo "=============================================="
    echo ""
    echo "1. Start Stack (Background — Docker Hub image)"
    echo "2. Start Stack + Grafana/Prometheus (Background)"
    echo "3. Build & Start Local Changes (Background)"
    echo "4. Build & Start Local Changes + Grafana (Background)"
    echo "5. Build & Start Local Changes (Interactive)"
    echo "6. Stop Stack"
    echo "7. View Logs"
    echo "8. Container & TV Status Digest"
    echo "9. Build & Push Multi-Arch Image to Docker Hub"
    echo "10. Sync Local ADB Keys (~/.android -> ./data/adb-keys)"
    echo "11. Exit"
    echo ""
    read -r -p "Enter your choice (1-11): " choice

    case "$choice" in
        1) start_detached 0; pause_and_menu ;;
        2) start_detached 1; pause_and_menu ;;
        3) start_local_build 0; pause_and_menu ;;
        4) start_local_build 1; pause_and_menu ;;
        5) start_interactive; pause_and_menu ;;
        6) stop_stack; pause_and_menu ;;
        7) view_logs; pause_and_menu ;;
        8) show_status; pause_and_menu ;;
        9)
            read -r -p "Optional extra tag (leave blank for latest + pyproject version): " tag_in
            push_dockerhub "$tag_in"
            pause_and_menu
            ;;
        10) sync_adb_keys; pause_and_menu ;;
        11) exit 0 ;;
        *)
            echo ""
            echo "Invalid choice. Please try again."
            pause_and_menu
            ;;
    esac
}

# Support both non-interactive CLI subcommands and the interactive menu
case "${1:-}" in
    "") show_menu ;;
    start|up) start_detached 0 ;;
    start-grafana|up-grafana) start_detached 1 ;;
    build|build-local|local) start_local_build 0 ;;
    build-grafana|local-grafana) start_local_build 1 ;;
    interactive) start_interactive ;;
    stop|down) stop_stack ;;
    logs) view_logs ;;
    status) show_status ;;
    sync-keys) sync_adb_keys ;;
    push|publish) shift; ./scripts/publish-image.sh "$@" ;;
    -h|--help)
        echo "Usage: ./manage.sh [start|start-grafana|build|build-grafana|interactive|stop|logs|status|sync-keys|push [--tag TAG]]"
        echo "Run with no arguments for the interactive management console."
        ;;
    *)
        echo "Unknown command: $1 (run './manage.sh --help' or './manage.sh' for interactive menu)" >&2
        exit 1
        ;;
esac
