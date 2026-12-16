#!/usr/bin/env bash
set -euo pipefail

# Build and push multi-arch (linux/amd64 + linux/arm64 for Raspberry Pi) image to Docker Hub.
# Usage:
#   ./scripts/publish-image.sh                         # pushes vinaybalamuru/hisense-spy:latest (+ version tag)
#   ./scripts/publish-image.sh --tag v0.1.0            # pushes :v0.1.0 and :latest
#   ./scripts/publish-image.sh --platforms linux/amd64 # single-arch override
#   ./scripts/publish-image.sh --dry-run               # print command without pushing

cd "$(dirname "$0")/.."

IMAGE_REPO="${HISENSE_SPY_IMAGE:-vinaybalamuru/hisense-spy}"
PLATFORMS="linux/amd64,linux/arm64"
BUILDER_NAME="hisense-spy-multiarch"
EXTRA_TAG=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag|-t)
            EXTRA_TAG="$2"
            shift 2
            ;;
        --platforms|-p)
            PLATFORMS="$2"
            shift 2
            ;;
        --image)
            IMAGE_REPO="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            sed -n '3,9p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# Extract package version from pyproject.toml for automatic version tagging
PKG_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])' 2>/dev/null || echo "")"

TAGS=("-t" "${IMAGE_REPO}:latest")
if [[ -n "$PKG_VERSION" ]]; then
    TAGS+=("-t" "${IMAGE_REPO}:${PKG_VERSION}")
fi
if [[ -n "$EXTRA_TAG" && "$EXTRA_TAG" != "latest" && "$EXTRA_TAG" != "$PKG_VERSION" ]]; then
    TAGS+=("-t" "${IMAGE_REPO}:${EXTRA_TAG}")
fi

echo "Image:     ${IMAGE_REPO}"
echo "Platforms: ${PLATFORMS}"
echo "Tags:      ${TAGS[*]}"

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] docker buildx build --builder ${BUILDER_NAME} --platform ${PLATFORMS} ${TAGS[*]} --push ."
    exit 0
fi

# Ensure a multi-arch docker-container buildx builder exists (the default `docker` driver cannot push multi-arch manifests)
if ! docker buildx inspect "${BUILDER_NAME}" >/dev/null 2>&1; then
    echo "Creating buildx multi-arch builder '${BUILDER_NAME}'..."
    docker buildx create --name "${BUILDER_NAME}" --driver docker-container --bootstrap
fi

echo ""
echo "Building and pushing to Docker Hub..."
docker buildx build \
    --builder "${BUILDER_NAME}" \
    --platform "${PLATFORMS}" \
    "${TAGS[@]}" \
    --push \
    .

echo ""
echo "Published ${IMAGE_REPO} (${PLATFORMS}) to Docker Hub!"
