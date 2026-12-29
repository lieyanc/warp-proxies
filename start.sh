#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO="lieyanc/warp-proxies"
BINARY="warp-proxies"
DATA_DIR="./data"
SETTINGS_FILE="${DATA_DIR}/settings.json"
LOG_FILE="./warp-proxies.log"

# ── Colors ──────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ── Detect OS & architecture ───────────────────────────
detect_os() {
    case "$(uname -s)" in
        Linux)  echo "linux" ;;
        Darwin) echo "darwin" ;;
        *) error "Unsupported OS: $(uname -s)" ;;
    esac
}

detect_arch() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64)  echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) error "Unsupported architecture: $arch" ;;
    esac
}

# ── Read JSON field (jq with grep fallback) ────────────
json_field() {
    local file="$1" key="$2"
    if command -v jq &>/dev/null; then
        jq -r "$key // empty" "$file" 2>/dev/null
    else
        local bare="${key##*.}"
        grep -o "\"${bare}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$file" 2>/dev/null \
            | head -1 | sed 's/.*:.*"\(.*\)"/\1/'
    fi
}

# ── Parse port from web_addr ───────────────────────────
parse_port() {
    local addr="$1"
    echo "$addr" | grep -oE '[0-9]+$'
}

# ── Determine update channel ──────────────────────────
get_channel() {
    if [[ -f "$SETTINGS_FILE" ]]; then
        local ch
        ch=$(json_field "$SETTINGS_FILE" ".update.channel" || true)
        if [[ -z "$ch" ]]; then
            ch=$(json_field "$SETTINGS_FILE" ".update_channel" || true)
        fi
        if [[ "$ch" == "stable" || "$ch" == "dev" ]]; then
            info "Update channel: ${ch} (from settings.json)" >&2
            echo "$ch"
            return
        fi
    fi

    echo "" >&2
    echo -e "${CYAN}No update channel configured.${NC}" >&2
    echo -e "Default update channel: ${GREEN}stable${NC} (tagged SemVer releases)" >&2
    echo -e "Alternative: ${YELLOW}dev${NC} (rolling pre-release builds from master)" >&2
    echo "" >&2
    if [[ -t 0 ]]; then
        read -rp "Use stable channel? [Y/n] " answer
        case "$answer" in
            [nN]|[nN][oO])
                info "Using dev channel" >&2
                echo "dev"
                ;;
            *)
                info "Using stable channel" >&2
                echo "stable"
                ;;
        esac
    else
        info "Non-interactive shell detected; defaulting to stable channel" >&2
        echo "stable"
    fi
}

# ── Build direct CDN base URL (no GitHub REST API) ────
get_release_base_url() {
    local channel="$1"
    if [[ "$channel" == "stable" ]]; then
        echo "https://github.com/${REPO}/releases/latest/download"
    else
        echo "https://github.com/${REPO}/releases/download/dev"
    fi
}

# ── Verify downloaded binary against SHA256SUMS ───────
verify_checksum() {
    local sums_file="$1" asset_name="$2" target_file="$3"
    local expected actual
    expected=$(awk -v target="$asset_name" '$2 == target { print tolower($1); exit }' "$sums_file")
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || error "Asset ${asset_name} not found in SHA256SUMS"

    if command -v sha256sum &>/dev/null; then
        actual=$(sha256sum "$target_file" | awk '{print tolower($1)}')
    elif command -v shasum &>/dev/null; then
        actual=$(shasum -a 256 "$target_file" | awk '{print tolower($1)}')
    else
        error "Neither sha256sum nor shasum is installed"
    fi

    [[ "$actual" == "$expected" ]] || error "SHA256 mismatch for ${asset_name}: expected ${expected}, got ${actual}"
    info "SHA256 verified: ${actual}"
}

# Stop only this installation. Other applications can share the port number.
stop_existing() {
    local port="$1" pid pids
    if command -v lsof &>/dev/null; then
        pids=$(lsof -nP -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)
    elif command -v ss &>/dev/null; then
        pids=$(ss -tlnp "sport = :$port" | grep -oP 'pid=\K[0-9]+' || true)
    elif command -v fuser &>/dev/null; then
        pids=$(fuser "$port/tcp" 2>/dev/null || true)
    else
        return
    fi
    for pid in $pids; do
        if [[ ! "./$BINARY" -ef "/proc/$pid/exe" ]] &&
           ! lsof -a -p "$pid" -d txt -Fn 2>/dev/null | grep -Fx "n$(pwd -P)/$BINARY" >/dev/null; then
            error "Port $port is used by another program (PID $pid). No process stopped."
        fi
        info "Stopping warp-proxies (PID $pid)..."
        kill "$pid"
        for _ in {1..50}; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.2
        done
        if kill -0 "$pid" 2>/dev/null; then
            error "Existing service is still stopping. Retry when shutdown completes."
        fi
    done
}

# ── Main ──────────────────────────────────────────────
main() {
    echo -e "${CYAN}╔══════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║     warp-proxies deploy script       ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════╝${NC}"
    echo ""

    local os_name arch channel web_addr web_port base_url asset_name
    os_name=$(detect_os)
    arch=$(detect_arch)
    info "Platform: ${os_name}/${arch}"

    case "${1:-}" in
        "") channel=$(get_channel) ;;
        stable|dev) channel="$1" ;;
        *) error "Usage: ./start.sh [stable|dev]" ;;
    esac

    if [[ -f "$SETTINGS_FILE" ]]; then
        web_addr=$(json_field "$SETTINGS_FILE" ".web_addr" || true)
    fi
    if [[ -n "${web_addr:-}" ]]; then
        info "Web address: ${web_addr} (from settings.json)"
    fi
    web_addr="${web_addr:-:9090}"
    web_port=$(parse_port "$web_addr")
    web_port="${web_port:-9090}"

    asset_name="${BINARY}-${os_name}-${arch}"
    base_url=$(get_release_base_url "$channel")

    sums_tmp=$(mktemp)
    trap 'rm -f "$sums_tmp" "${BINARY}.tmp"' EXIT

    info "Fetching SHA256SUMS from ${base_url}/SHA256SUMS"
    curl -fsSL -o "$sums_tmp" "${base_url}/SHA256SUMS" || \
        error "Cannot fetch SHA256SUMS for ${channel}. Use a release with checksums or build from source with make build. Existing service unchanged."

    info "Downloading ${base_url}/${asset_name}"
    curl -fSL -o "${BINARY}.tmp" "${base_url}/${asset_name}" || error "Download failed"
    verify_checksum "$sums_tmp" "$asset_name" "${BINARY}.tmp"
    chmod 0755 "${BINARY}.tmp"

    "./${BINARY}.tmp" -data "$DATA_DIR" -check-upgrade || \
        error "Preflight failed. Migrate accounts or settings in the current WebUI before retrying. Existing service unchanged."
    info "New version: $("./${BINARY}.tmp" -version)"

    stop_existing "$web_port"
    mv -f "${BINARY}.tmp" "$BINARY"
    mkdir -p "$DATA_DIR"

    info "Starting warp-proxies..."
    nohup "./$BINARY" -data "$DATA_DIR" -init-channel "$channel" >> "$LOG_FILE" 2>&1 &
    local pid=$!

    sleep 2
    if kill -0 "$pid" 2>/dev/null; then
        echo ""
        info "warp-proxies is running (PID: ${pid})"
        info "WebUI: http://$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'localhost'):${web_port}"
        info "Log:   ${LOG_FILE}"
        info "WebUI credentials: ${SETTINGS_FILE}"
        info "Tip:   Future updates can be performed directly inside the WebUI (in-app OTA)."
    else
        error "Process exited unexpectedly. Check ${LOG_FILE} for details."
    fi
}

main "$@"
