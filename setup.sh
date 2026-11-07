#!/usr/bin/env bash
# =============================================================================
# VAPT Scanner — First-Time Setup Script (Linux / macOS)
# =============================================================================
# This script:
#   1. Checks Docker and Docker Compose are installed
#   2. Creates .env from .env.example if it does not exist
#   3. Prompts to generate a SCANNER_API_TOKEN if not set
#   4. Builds the Docker image
#   5. Starts the scanner
#   6. Prints the access URL and health-check result
#
# Usage: bash setup.sh
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_ok()   { echo -e "${GREEN}[OK]${NC}    $1"; }
print_warn() { echo -e "${YELLOW}[WARN]${NC}  $1"; }
print_err()  { echo -e "${RED}[ERROR]${NC} $1"; }
print_info() { echo -e "        $1"; }

echo ""
echo "====================================================="
echo "  VAPT Scanner Docker Edition — Setup"
echo "====================================================="
echo ""

# ── 1. Check Docker ─────────────────────────────────────
echo "Checking requirements..."

if ! command -v docker &>/dev/null; then
    print_err "Docker is not installed or not in PATH."
    print_info "Install Docker Engine: https://docs.docker.com/engine/install/"
    exit 1
fi
print_ok "Docker found: $(docker --version)"

if ! docker compose version &>/dev/null 2>&1; then
    print_err "Docker Compose plugin not found."
    print_info "Install: https://docs.docker.com/compose/install/linux/"
    exit 1
fi
print_ok "Docker Compose found: $(docker compose version)"

if ! docker info &>/dev/null 2>&1; then
    print_err "Docker daemon is not running. Start Docker and try again."
    exit 1
fi
print_ok "Docker daemon is running."

echo ""

# ── 2. Create .env ──────────────────────────────────────
if [ ! -f ".env" ]; then
    print_warn ".env not found. Creating from .env.example..."
    cp .env.example .env
    print_ok ".env created."
else
    print_ok ".env already exists. Skipping copy."
fi

echo ""

# ── 3. Check SCANNER_API_TOKEN ──────────────────────────
SCANNER_API_TOKEN_VAL=$(grep -E '^SCANNER_API_TOKEN=' .env | cut -d'=' -f2- | tr -d '[:space:]' || true)

if [ -z "$SCANNER_API_TOKEN_VAL" ] || [ "$SCANNER_API_TOKEN_VAL" = "CHANGE_ME_TO_A_RANDOM_SECRET" ] || [ "$SCANNER_API_TOKEN_VAL" = "CHANGE_ME" ]; then
    print_warn "SCANNER_API_TOKEN is not set or still a placeholder."
    echo ""
    read -r -p "        Generate a secure random token automatically? [Y/n]: " GENERATE_TOKEN
    GENERATE_TOKEN="${GENERATE_TOKEN:-Y}"
    if [[ "$GENERATE_TOKEN" =~ ^[Yy]$ ]]; then
        if command -v python3 &>/dev/null; then
            NEW_TOKEN=$(python3 -c "import secrets; print(secrets.token_hex(32))")
        elif command -v openssl &>/dev/null; then
            NEW_TOKEN=$(openssl rand -hex 32)
        else
            print_err "Cannot generate token: python3 and openssl both not found."
            print_info "Set SCANNER_API_TOKEN manually in .env before continuing."
            exit 1
        fi
        # Replace the placeholder in .env
        sed -i "s|^SCANNER_API_TOKEN=.*|SCANNER_API_TOKEN=${NEW_TOKEN}|" .env
        print_ok "SCANNER_API_TOKEN set in .env."
        echo ""
        echo "        ┌─────────────────────────────────────────────────────────┐"
        echo "        │  Token generated and saved to .env                      │"
        echo "        │  You will be prompted to enter it when you open the UI  │"
        echo "        └─────────────────────────────────────────────────────────┘"
    else
        print_info "Edit .env and set SCANNER_API_TOKEN before running the scanner."
        exit 0
    fi
else
    print_ok "SCANNER_API_TOKEN is set."
fi

echo ""

# ── 4. Remind about optional credentials ────────────────
GITHUB_VAL=$(grep -E '^GITHUB_TOKEN=' .env | cut -d'=' -f2- | tr -d '[:space:]' || true)
PDCP_VAL=$(grep -E '^PDCP_API_KEY=' .env | cut -d'=' -f2- | tr -d '[:space:]' || true)

if [ "$GITHUB_VAL" = "CHANGE_ME" ] || [ -z "$GITHUB_VAL" ]; then
    print_warn "GITHUB_TOKEN not set — github-subdomains step will be skipped."
    print_info "Obtain at: https://github.com/settings/tokens (scope: public_repo)"
fi
if [ "$PDCP_VAL" = "CHANGE_ME" ] || [ -z "$PDCP_VAL" ]; then
    print_warn "PDCP_API_KEY not set — chaos enumeration step will be skipped."
    print_info "Obtain at: https://cloud.projectdiscovery.io/"
fi

echo ""

# ── 5. Build ─────────────────────────────────────────────
print_info "Building Docker image (first build may take 10-20 minutes)..."
echo ""
docker compose build

echo ""

# ── 6. Start ─────────────────────────────────────────────
docker compose up -d
print_ok "Container started."

echo ""

# ── 7. Health check ──────────────────────────────────────
print_info "Waiting for health check (up to 30s)..."
PORT=$(grep -E '^FLASK_PORT=' .env | cut -d'=' -f2- | tr -d '[:space:]' || echo "5000")
PORT="${PORT:-5000}"

for i in $(seq 1 15); do
    sleep 2
    HTTP_STATUS=$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:${PORT}/health" 2>/dev/null || true)
    if [ "$HTTP_STATUS" = "200" ]; then
        break
    fi
done

if [ "$HTTP_STATUS" = "200" ]; then
    print_ok "Health check passed."
else
    print_warn "Health check did not return 200 (got: ${HTTP_STATUS}). Container may still be starting."
    print_info "Check logs: docker compose logs -f"
fi

echo ""
echo "====================================================="
echo -e "${GREEN}  Setup complete!${NC}"
echo "====================================================="
echo ""
echo "  Web interface : http://localhost:${PORT}"
echo "  Health check  : http://localhost:${PORT}/health"
echo "  View logs     : docker compose logs -f"
echo "  Stop          : docker compose down"
echo "  Restart       : docker compose restart"
echo "  Data folder   : ./data/"
echo ""
echo "  When you open the UI, enter your SCANNER_API_TOKEN"
echo "  (the value set in your .env file) when prompted."
echo ""
