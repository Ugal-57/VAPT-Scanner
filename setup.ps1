# =============================================================================
# VAPT Scanner — First-Time Setup Script (Windows PowerShell)
# =============================================================================
# This script:
#   1. Checks Docker and Docker Compose are installed and running
#   2. Creates .env from .env.example if it does not exist
#   3. Prompts to generate a SCANNER_API_TOKEN if not set
#   4. Builds the Docker image
#   5. Starts the scanner
#   6. Prints the access URL and health-check result
#
# Usage: .\setup.ps1
# If you get an execution policy error, run:
#   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
# =============================================================================

$ErrorActionPreference = "Stop"

function Write-Ok   ($msg) { Write-Host "[OK]    $msg" -ForegroundColor Green }
function Write-Warn ($msg) { Write-Host "[WARN]  $msg" -ForegroundColor Yellow }
function Write-Err  ($msg) { Write-Host "[ERROR] $msg" -ForegroundColor Red }
function Write-Info ($msg) { Write-Host "        $msg" }

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "  VAPT Scanner Docker Edition -- Setup" -ForegroundColor Cyan
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host ""

# -- 1. Check Docker ----------------------------------------------------------
Write-Host "Checking requirements..."

try {
    $dockerVersion = docker --version 2>&1
    Write-Ok "Docker found: $dockerVersion"
} catch {
    Write-Err "Docker is not installed or not in PATH."
    Write-Info "Download Docker Desktop: https://www.docker.com/products/docker-desktop/"
    exit 1
}

try {
    $composeVersion = docker compose version 2>&1
    Write-Ok "Docker Compose found: $composeVersion"
} catch {
    Write-Err "Docker Compose plugin not found."
    Write-Info "Ensure Docker Desktop is up-to-date (it includes Compose)."
    exit 1
}

try {
    docker info 2>&1 | Out-Null
    Write-Ok "Docker daemon is running."
} catch {
    Write-Err "Docker daemon is not running."
    Write-Info "Start Docker Desktop from the Start Menu and wait for the whale icon."
    exit 1
}

Write-Host ""

# -- 2. Create .env -----------------------------------------------------------
if (-not (Test-Path ".env")) {
    Write-Warn ".env not found. Creating from .env.example..."
    Copy-Item ".env.example" ".env"
    Write-Ok ".env created."
} else {
    Write-Ok ".env already exists. Skipping copy."
}

Write-Host ""

# -- 3. Check SCANNER_API_TOKEN -----------------------------------------------
$envContent = Get-Content ".env" -Raw
$tokenMatch = [regex]::Match($envContent, '(?m)^SCANNER_API_TOKEN=(.+)$')
$tokenValue = if ($tokenMatch.Success) { $tokenMatch.Groups[1].Value.Trim() } else { "" }

$needsToken = ($tokenValue -eq "" -or $tokenValue -eq "CHANGE_ME" -or $tokenValue -eq "CHANGE_ME_TO_A_RANDOM_SECRET")

if ($needsToken) {
    Write-Warn "SCANNER_API_TOKEN is not set or still a placeholder."
    Write-Host ""
    $generate = Read-Host "        Generate a secure random token automatically? [Y/n]"
    if ($generate -eq "" -or $generate -match "^[Yy]") {
        # Generate a 32-byte hex token using .NET cryptography
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        $newToken = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
        $rng.Dispose()

        # Replace token in .env
        $envContent = $envContent -replace '(?m)^SCANNER_API_TOKEN=.*$', "SCANNER_API_TOKEN=$newToken"
        Set-Content ".env" $envContent -NoNewline

        Write-Ok "SCANNER_API_TOKEN set in .env."
        Write-Host ""
        Write-Host "        +----------------------------------------------------------+" -ForegroundColor Cyan
        Write-Host "        |  Token generated and saved to .env                       |" -ForegroundColor Cyan
        Write-Host "        |  You will be prompted to enter it when you open the UI   |" -ForegroundColor Cyan
        Write-Host "        +----------------------------------------------------------+" -ForegroundColor Cyan
    } else {
        Write-Info "Edit .env and set SCANNER_API_TOKEN before running the scanner."
        exit 0
    }
} else {
    Write-Ok "SCANNER_API_TOKEN is set."
}

Write-Host ""

# -- 4. Remind about optional credentials -------------------------------------
$githubMatch = [regex]::Match($envContent, '(?m)^GITHUB_TOKEN=(.+)$')
$githubValue = if ($githubMatch.Success) { $githubMatch.Groups[1].Value.Trim() } else { "" }
$pdcpMatch   = [regex]::Match($envContent, '(?m)^PDCP_API_KEY=(.+)$')
$pdcpValue   = if ($pdcpMatch.Success) { $pdcpMatch.Groups[1].Value.Trim() } else { "" }

if ($githubValue -eq "CHANGE_ME" -or $githubValue -eq "") {
    Write-Warn "GITHUB_TOKEN not set -- github-subdomains step will be skipped."
    Write-Info "Obtain at: https://github.com/settings/tokens (scope: public_repo)"
}
if ($pdcpValue -eq "CHANGE_ME" -or $pdcpValue -eq "") {
    Write-Warn "PDCP_API_KEY not set -- chaos enumeration step will be skipped."
    Write-Info "Obtain at: https://cloud.projectdiscovery.io/"
}

Write-Host ""

# -- 5. Build -----------------------------------------------------------------
Write-Info "Building Docker image (first build may take 10-20 minutes)..."
Write-Host ""
docker compose build

Write-Host ""

# -- 6. Start -----------------------------------------------------------------
docker compose up -d
Write-Ok "Container started."

Write-Host ""

# -- 7. Health check ----------------------------------------------------------
Write-Info "Waiting for health check (up to 30s)..."

$portMatch = [regex]::Match((Get-Content ".env" -Raw), '(?m)^FLASK_PORT=(\d+)')
$port = if ($portMatch.Success) { $portMatch.Groups[1].Value.Trim() } else { "5000" }

$httpStatus = $null
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 2
    try {
        $resp = Invoke-WebRequest -Uri "http://localhost:$port/health" -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
        $httpStatus = $resp.StatusCode
        if ($httpStatus -eq 200) { break }
    } catch { $httpStatus = "error" }
}

if ($httpStatus -eq 200) {
    Write-Ok "Health check passed."
} else {
    Write-Warn "Health check did not return 200 (got: $httpStatus). Container may still be starting."
    Write-Info "Check logs: docker compose logs -f"
}

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Green
Write-Host "  Setup complete!" -ForegroundColor Green
Write-Host "=====================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  Web interface : http://localhost:$port"
Write-Host "  Health check  : http://localhost:$port/health"
Write-Host "  View logs     : docker compose logs -f"
Write-Host "  Stop          : docker compose down"
Write-Host "  Restart       : docker compose restart"
Write-Host "  Data folder   : .\data\"
Write-Host ""
Write-Host "  When you open the UI, enter your SCANNER_API_TOKEN"
Write-Host "  (the value set in your .env file) when prompted."
Write-Host ""
