#!/bin/bash
set -e

# Load environment variables
source .env 2>/dev/null || true

# The image runs as scanner (UID 1000).  Keep the standard HOME stable even
# when a compose environment is missing it or supplies a host-specific value.
export HOME=/home/scanner
export XDG_CONFIG_HOME=/home/scanner/.config

repair_application_ownership() {
    # This list is intentionally explicit: only application-owned bind mounts
    # and tool configuration directories are repaired. No arbitrary host path
    # is recursively chowned.
    local paths=(
        /app/results /app/reports /app/logs /app/uploads /app/screenshots /app/data/history
        /app/wordlists /app/nuclei-data
        /home/scanner/.config/subfinder /home/scanner/.config/uncover
        /home/scanner/.config/nuclei /home/scanner/.config/ffuf
    )
    local path
    for path in "${paths[@]}"; do
        mkdir -p "$path"
        chown -R scanner:scanner "$path"
    done
    chmod 700 /app/data/history
}

# Docker starts this entrypoint as root only long enough to repair known
# application paths. The verifier and Flask process are always re-exec'd as
# scanner, preserving the non-root runtime boundary.
if [ "$(id -u)" -eq 0 ] && [ "${VAPT_DROPPED_PRIVILEGES:-}" != "1" ]; then
    repair_application_ownership
    export VAPT_DROPPED_PRIVILEGES=1
    exec gosu scanner "$0" "$@"
fi

initialize_tool_config() {
    local config_root="${HOME}/.config"
    local subfinder_root="${config_root}/subfinder"
    local nuclei_root="${config_root}/nuclei"
    local uncover_root="${config_root}/uncover"
    local ffuf_root="${config_root}/ffuf"
    mkdir -p "$subfinder_root" "$uncover_root" "$nuclei_root" "$ffuf_root/scraper" "$ffuf_root/history"

    # Only create absent files.  Mounted/user-provided API keys and settings
    # are never overwritten by startup verification.
    if [ ! -e "$subfinder_root/config.yaml" ]; then
        printf '{}\n' > "$subfinder_root/config.yaml"
    fi
    if [ ! -e "$subfinder_root/provider-config.yaml" ]; then
        printf '{}\n' > "$subfinder_root/provider-config.yaml"
    fi
    if [ ! -e "$uncover_root/provider-config.yaml" ]; then
        printf '{}\n' > "$uncover_root/provider-config.yaml"
    fi
    if [ ! -e "$nuclei_root/.nuclei-ignore" ]; then
        printf '# Operator-managed Nuclei ignore file.\n' > "$nuclei_root/.nuclei-ignore"
    fi
}

initialize_tool_config

# Formatting
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo "========================================"
echo " VAPT Scanner Docker Edition"
echo " Version : ${APP_VERSION:-1.0.0}"
echo " Mode    : Docker"
echo " User    : $(whoami)"
echo "========================================"
echo ""
echo "Checking tools..."

verify_tool() {
    local cmd="$1"
    local version_cmd="$2"
    local name="$3"
    
    if ! command -v "$cmd" &> /dev/null; then
        echo -e "[${RED}FAIL${NC}] $name not found in PATH."
        exit 1
    fi
    
    local version_output
    local -a version_args
    read -r -a version_args <<< "$version_cmd"
    if ! version_output=$("$cmd" "${version_args[@]}" 2>&1); then
        echo -e "[${RED}FAIL${NC}] $name failed execution test."
        echo "----- ${name} output -----"
        printf '%s\n' "$version_output"
        echo "--------------------------"
        exit 1
    fi
    
    # Extract version for display if possible, or just print success
    # Simple extraction logic based on tool
    if [[ "$name" == "subfinder" || "$name" == "httpx" || "$name" == "ffuf" ]]; then
        local version=$(echo "$version_output" | grep -ioE 'v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9]+)?' | head -n 1)
        if [ -n "$version" ]; then
            echo -e "[${GREEN}✔${NC}] $name $version"
        else
            echo -e "[${GREEN}✔${NC}] $name"
        fi
    else
         echo -e "[${GREEN}✔${NC}] $name"
    fi
}

verify_tool "subfinder" "-version" "subfinder"
verify_tool "httpx" "-version" "httpx"
verify_tool "ffuf" "-V" "ffuf"
verify_tool "assetfinder" "--help" "assetfinder"
verify_tool "git-dumper" "--help" "git-dumper"
verify_tool "nmap" "--version" "nmap"
verify_tool "jq" "--version" "jq"
verify_tool "curl" "--version" "curl"
verify_tool "nuclei" "-version" "nuclei"

if ! nuclei -version 2>&1 | grep -q "${NUCLEI_EXPECTED_VERSION:-v3.11.1}"; then
    echo -e "[${RED}FAIL${NC}] Nuclei version does not match ${NUCLEI_EXPECTED_VERSION:-v3.11.1}."
    exit 1
fi
echo -e "[${GREEN}✔${NC}] Nuclei version ${NUCLEI_EXPECTED_VERSION:-v3.11.1}"

if ! nmap --script-help default >/dev/null 2>&1; then
    echo -e "[${RED}FAIL${NC}] Nmap NSE script database is unavailable."
    exit 1
fi
echo -e "[${GREEN}✔${NC}] Nmap NSE script database"

if [ ! -d "${NUCLEI_OFFICIAL_TEMPLATES_DIR:-/app/nuclei-official}" ]; then
    echo -e "[${RED}FAIL${NC}] Nuclei official template directory is unavailable."
    exit 1
fi
echo -e "[${GREEN}✔${NC}] Nuclei official template directory"
if ! find "${NUCLEI_OFFICIAL_TEMPLATES_DIR:-/app/nuclei-official}" -type f \( -name '*.yaml' -o -name '*.yml' \) -print -quit | grep -q .; then
    echo -e "[${RED}FAIL${NC}] Nuclei template metadata/index content is unavailable."
    exit 1
fi
echo -e "[${GREEN}✔${NC}] Nuclei template metadata/index content"

echo ""
echo "Flask Ready. Starting application..."
echo "----------------------------------------"

# Execute the CMD passed to entrypoint (e.g. python3 app.py)
exec "$@"
