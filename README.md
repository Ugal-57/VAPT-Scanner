# VAPT Scanner — Docker Edition

> **For authorized security testing only.**
> Only scan systems for which you have explicit written permission.

---

## Overview

VAPT Scanner is a Dockerized web-based automation platform for passive and active reconnaissance during authorized vulnerability assessments and penetration tests.

All security tools are pre-compiled and bundled inside the Docker image. No local Go, Python environment, or manual tool installation is required beyond Docker itself. The scanner works identically on Windows, macOS, and Linux.

---

## Features

| Module | Description |
|--------|-------------|
| **IP Target Mode** | Reverse DNS (PTR) & TLS cert SAN discovery for CTF/HTB/THM targets; direct IP scanning |
| **Subdomain Enumeration** | Passive recon using Subfinder, Assetfinder, Amass, Chaos, github-subdomains, CertSpotter, Anubis |
| **Alive Host Discovery** | HTTP/HTTPS probe via httpx with hardware-scaled threading |
| **Directory Scanning** | FFUF-based fuzzing against a custom wordlist on alive hosts |
| **Common Directory Scanning** | Automated scan for high-value paths using built-in and optional SecLists profiles |
| **Sensitive File Detection** | Discovery of exposed files (config, backups, credentials) |
| **Git Exposure / Git-Dumper** | Detect and dump exposed `.git` repositories (requires explicit per-target authorization) |
| **Nmap / NSE Integration** | Authenticated IP-target TCP connect scanning, service detection, controlled NSE profiles, and XML-backed results |
| **Real-time Logs** | Live SSE-streamed terminal output in the browser |
| **Authenticated API** | All scanner endpoints require a Bearer token |
| **Result Downloads** | Download raw subdomain and scan findings as text files |

---

## Architecture

```
Browser (localhost:5000)
        |
        | Authorization: Bearer <SCANNER_API_TOKEN>
        |
   Flask API (app.py)
        |
        |── ThreadPoolExecutor (MAX_CONCURRENT_SCANS)
        |
        |── subdomain_finder.sh  → subfinder, assetfinder, amass, chaos, github-subdomains, httpx
        |── dir_search.sh        → ffuf
        |── common_dir_scan.sh   → ffuf (built-in wordlist)
        |── git-dumper           → dump exposed .git repositories
        |── nmap                 → TCP connect ports/services and controlled NSE assessment
        |
   Docker volumes (./data/)
        |── results/    raw tool output
        |── reports/    git dumps and extracted files
        |── logs/       application logs
        |── uploads/    user-supplied wordlists/files
        |── screenshots/
        |── wordlists/  custom wordlists
```

---

## Requirements

### Windows
- Windows 10 / 11 (64-bit)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) 4.x or later (with WSL2 backend recommended)
- Git for Windows (for cloning; not required if extracting a ZIP)
- PowerShell 5.1+ (built-in)

### Linux
- Any modern 64-bit distribution (Ubuntu 20.04+, Debian 11+, Fedora 36+, etc.)
- [Docker Engine](https://docs.docker.com/engine/install/) 24+
- [Docker Compose plugin](https://docs.docker.com/compose/install/linux/) v2.x
- curl (for health checks)

### macOS
- macOS 12+ with [Docker Desktop for Mac](https://www.docker.com/products/docker-desktop/)
- Apple Silicon (M1/M2) and Intel both supported

---

## Quick Start

```bash
# 1. Copy the example environment file
cp .env.example .env        # Linux / macOS
Copy-Item .env.example .env # Windows PowerShell

# 2. Edit .env and fill in your credentials (see Environment Configuration)
# At minimum: set SCANNER_API_TOKEN

# 3. Build and start the scanner
docker compose up -d --build

# 4. Check it is running
docker compose ps
curl http://localhost:5000/health   # should return {"status":"ok"}

# 5. Open the web interface
# http://localhost:5000
```

---

## Environment Configuration

All configuration is done via the `.env` file (never committed to Git).

### First-Time Setup

```bash
cp .env.example .env
# Then open .env in any text editor
```

### Generating a Secure Scanner Token

**Linux / macOS:**
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
# or
openssl rand -hex 32
```

**Windows PowerShell:**
```powershell
-join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Max 256) })
# or (requires Python)
python -c "import secrets; print(secrets.token_hex(32))"
```

Copy the output into `.env` as the value of `SCANNER_API_TOKEN`.

---

## API Keys and Authentication

### SCANNER_API_TOKEN

| Field | Value |
|-------|-------|
| **Credential** | SCANNER_API_TOKEN |
| **Purpose** | Protects every `/api/*` endpoint against unauthorized access |
| **Used by** | Flask backend (`app.py`) |
| **Required** | **Yes — mandatory** |
| **Environment variable** | `SCANNER_API_TOKEN` |
| **Where to obtain** | Generate locally (see above) — this is your own secret |
| **How it is loaded** | Read from `.env` at startup via `docker-compose.yml` `env_file` |
| **Frontend handling** | Stored in browser `sessionStorage` only; sent as `Authorization: Bearer <token>`; never in URLs |

---

### GITHUB_TOKEN

| Field | Value |
|-------|-------|
| **Credential** | GITHUB_TOKEN |
| **Purpose** | Enables GitHub-based subdomain enumeration via `github-subdomains` |
| **Used by** | `scripts/subdomain_finder.sh` → `github-subdomains` binary |
| **Required** | **No — optional.** The github-subdomains step is silently skipped if absent |
| **Environment variable** | `GITHUB_TOKEN` |
| **Where to obtain** | https://github.com/settings/tokens → Generate new token (classic) → scope: `public_repo` |
| **How it is loaded** | Passed to the tool as an environment variable (never via CLI argument — prevents process-table exposure) |

---

### PDCP_API_KEY

| Field | Value |
|-------|-------|
| **Credential** | PDCP_API_KEY |
| **Purpose** | Enables subdomain enumeration via ProjectDiscovery's Chaos dataset |
| **Used by** | `scripts/subdomain_finder.sh` → `chaos` binary |
| **Required** | **No — optional.** The chaos step is silently skipped if absent |
| **Environment variable** | `PDCP_API_KEY` |
| **Where to obtain** | https://cloud.projectdiscovery.io/ |
| **How it is loaded** | Read from environment by the `chaos` binary automatically |

---

## Windows Setup (Step by Step)

### A. Install Prerequisites

1. **Docker Desktop**: https://www.docker.com/products/docker-desktop/
   - Enable WSL2 integration during install
   - Start Docker Desktop and wait for the whale icon to appear in the system tray

2. **Git** (optional, for cloning): https://git-scm.com/download/win

### B. Verify Docker

Open PowerShell and run:
```powershell
docker --version
docker compose version
```
Both must return version numbers.

### C. Extract / Clone the Project

```powershell
# If using ZIP:
Expand-Archive VAPT-Scanner-Distribution.zip -DestinationPath C:\Tools\vapt-scanner
cd C:\Tools\vapt-scanner

# If using Git:
git clone <repo-url> C:\Tools\vapt-scanner
cd C:\Tools\vapt-scanner
```

### D. Create and Configure .env

```powershell
Copy-Item .env.example .env
notepad .env
```

Set at minimum:
```
SCANNER_API_TOKEN=<your-generated-token>
```

Optionally set `GITHUB_TOKEN` and `PDCP_API_KEY` for additional enumeration coverage.

### E. Build the Docker Image

```powershell
docker compose build
```
First build downloads Go tools (~1–2 GB) and may take 10–20 minutes. Subsequent builds are cached.

### F. Start the Scanner

```powershell
docker compose up -d
```

### G. Verify

```powershell
docker compose ps
# Should show: vapt-scanner ... Up ... (healthy)

curl http://localhost:5000/health
# Should return: {"status":"ok"}
```

### H. Open the Web Interface

Navigate to: **http://localhost:5000**

Enter your `SCANNER_API_TOKEN` when prompted.

### I. Stopping / Restarting

```powershell
# Stop (preserves volumes/data)
docker compose down

# Restart without rebuild
docker compose restart

# View live logs
docker compose logs -f
```

### J. Persistent Data

All scan results are stored on your host machine in the `./data/` folder:

| Path | Contents |
|------|----------|
| `data/results/` | Raw subdomain and scan output |
| `data/reports/` | Git dumps and extracted files |
| `data/logs/` | Application logs |
| `data/uploads/` | Reserved for future uploaded artifacts |
| `data/wordlists/` | Persistent wordlist storage reserved for future registry-managed profiles |

These directories persist across container restarts and rebuilds.

---

## Linux Setup (Step by Step)

### A. Install Docker Engine

Follow the official instructions for your distribution:
https://docs.docker.com/engine/install/

**Ubuntu / Debian quick install:**
```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker   # apply group without logout
```

### B. Install Docker Compose Plugin

```bash
sudo apt-get install docker-compose-plugin   # Ubuntu/Debian
# or follow: https://docs.docker.com/compose/install/linux/
```

### C. Verify

```bash
docker --version
docker compose version
```

### D. Extract / Clone the Project

```bash
# ZIP:
unzip VAPT-Scanner-Distribution.zip -d ~/vapt-scanner
cd ~/vapt-scanner

# Git:
git clone <repo-url> ~/vapt-scanner
cd ~/vapt-scanner
```

### E. Create and Configure .env

```bash
cp .env.example .env
nano .env     # or: vim .env
```

Set at minimum: `SCANNER_API_TOKEN=<your-generated-token>`

### F. Build and Start

```bash
docker compose up -d --build
```

### G. Verify

```bash
docker compose ps
curl http://localhost:5000/health
```

### H. Web Interface

Open: **http://localhost:5000** (or `http://<server-ip>:5000` if on a remote machine)

### I. Stop / Restart

```bash
docker compose down
docker compose restart
docker compose logs -f
```

---

## Using the Scanner

### 1. Subdomain Enumeration
1. Enter a target domain (e.g. `example.com`)
2. Click **Start Scan**
3. Watch live tool output in the terminal panel
4. Download `alive_subdomains.txt` or `all_subdomains.txt` when complete
5. Optionally pass alive hosts directly to the Directory Scanner

### 2. Directory Scanning (FFUF)
1. Provide a URL or an existing alive-host list
2. Click **Start Scan**

### 3. Common Directory Scanning
1. Enter a target URL or pass alive hosts from subdomain scan
2. Uses the built-in, registry-verified `scripts/common.txt` profile
3. Click **Start Scan**

### Wordlist Registry and local SecLists profiles

The Directory Scanner resolves only server-owned profile IDs from
`scripts/wordlist_profiles.json`; browser/API callers cannot submit filesystem
paths. The built-in `common` profile remains the default and is immutable at
`scripts/common.txt` (4,750 entries). Optional profiles are stored persistently
in `data/wordlists/`, mounted in Docker as `/app/wordlists`.

On Kali, import the approved local web-content lists without downloading or
cloning SecLists:

```bash
python3 scripts/import_seclists.py --dry-run
python3 scripts/import_seclists.py
sha256sum data/wordlists/*
```

The importer reads only `/usr/share/seclists/Discovery/Web-Content/`, validates
regular UTF-8 source files, copies only the approved files, and atomically
updates the registry. It does not alter `/usr/share/seclists/`, overwrite a
different existing destination, or remove operator-managed wordlists. Re-run it
after a local SecLists update to verify the installed copies; use `--source-dir`,
`--destination-dir`, and `--manifest` only for controlled administrative/test
workflows.

Imported profile IDs are `raft-small-directories`, `raft-small-files`,
`common-api-endpoints`, `raft-medium-directories`, `raft-medium-files`,
`raft-large-directories`, `raft-large-files`,
`raft-small-directories-lowercase`, and `raft-small-files-lowercase`.
The Common Directory Scan UI fetches installed profile metadata and permits
multiple selections; unavailable profiles cannot be selected. The API validates
each selected ID, rejects traversal and raw paths, rejects symlinks, checks the
registered SHA-256 and entry count, and creates a private, deduplicated,
job-specific merged file before launching FFUF.

#### Wordlist dashboard status

Each record returned by `GET /api/wordlists/profiles` counts as configured.
The version-one registry and API use these distinct fields:

| Field | Meaning |
|---|---|
| `enabled` | Boolean administrative permission. Disabling a profile leaves its file intact. |
| `installation` | Registry declaration: `built-in`, `installed` or `unavailable`. The last skips file inspection. |
| `availability` | `available` means file checks passed, `unavailable` means declared unavailable or inaccessible during inspection, and `invalid` means validation failed. |
| `installed` | Current API Boolean equivalent of `availability == "available"`, independent of permission. |

**Ready** counts enabled profiles with consistent status fields and validated
availability. A declared installation can have a missing or invalid file.
A disabled profile can have a valid file. Neither counts as ready.
Readiness describes one profile at listing time. Independent selection and
merge checks still apply. Version-one records without storage metadata retain
their built-in defaults.

Older API responses without `availability` use Boolean `enabled` and `installed`
for selection. These profiles are shown as unverified and excluded from the
ready count. Conflicting or malformed status fields disable selection.

**Refresh profiles** reloads configuration without changing tabs or results.
The dashboard preserves eligible selections by ID and reports cleared selections.
A failed refresh removes stale rows. Use **Retry loading profiles** to recover.
Every registry object must have unique JSON property names, including nested
objects. An ambiguous or malformed registry blocks the listing. The importer
rejects ambiguous JSON before copying files and preserves existing Boolean
enablement decisions. Correct the registry and refresh. Clients can use the
`X-Configuration-Error` category on wordlist errors alongside the JSON
`error` string.

`data/wordlists/` persists across container restarts and image rebuilds through
the existing `./data/wordlists:/app/wordlists` Docker Compose bind mount. No
SecLists content is added to the image.

SecLists is attributed to Daniel Miessler and Jason Haddix. The installed Kali
package identifies its upstream content as licensed under Creative Commons
Attribution-ShareAlike 3.0; retain that attribution and license notice when
redistributing imported lists.

### 4. Git-Dumper (Manual Authorization Required)
1. Run subdomain + directory scan first to discover `.git/HEAD` exposures
2. Click **Run Git-Dumper** on a finding
3. **You must check the authorization checkbox** confirming you are authorized to test this target before the dump starts
4. Git dump output is saved to `data/reports/`

### 5. IP Target Mode (CTF / Lab / Pentest Target)
Designed for engagements where only an IP address is provided (e.g., Hack The Box, TryHackMe, private labs, or external penetration tests):

1. **Navigate to the "IP Target" tab** in the top navigation bar.
2. **Enter the target IPv4 address** (e.g. `10.10.10.10`), select scheme (`http://` or `https://`), and specify an optional port.
3. **Discover Hostnames (Reconnaissance):**
   - Click **Discover Hostnames** to query Reverse DNS (PTR) and inspect TLS Certificate Subject Alternative Names (SAN on port 443).
   - **Safety Rules:** RFC special-use addresses (loopback `127.0.0.0/8`, unspecified `0.0.0.0`, multicast `224.0.0.0/4`, link-local `169.254.0.0/16`, reserved `240.0.0.0/4`) are blocked by default. Private lab ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and public routable IPs are fully supported.
   - **Unverified Candidate Policy:** Discovered hostnames are treated as unverified candidates and are **never scanned automatically**. Forward DNS resolution verifies if candidates resolve back to the target IP. Review candidates and click **"Run Subdomain Scan →"** to load a candidate into the Subdomain Finder for explicit manual execution.
4. **Direct IP Web Scanning:**
   - IP-based scanning is fully decoupled from hostname discovery.
   - Click **"Scan Sensitive Files"** to run the structural exposure scan directly against the target IP and port (`http://<ip>:<port>`).
   - Click **"Scan Common Directories"** to load the target IP into the Common Directory Scanner (`common.txt`).

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `Docker Desktop not running` | Start Docker Desktop from the Start Menu / Applications; wait for the whale icon |
| `Port 5000 already in use` | Change `FLASK_PORT=5001` in `.env`, then `docker compose down && docker compose up -d` |
| `SCANNER_API_TOKEN not set` | Edit `.env` and set a value; the container will exit immediately without it |
| `Container keeps restarting` | Run `docker compose logs -f` and look for the specific error |
| `Health check failing` | Wait 30 seconds after start; check `docker compose logs vapt-scanner` |
| `Tool not found (preflight)` | The Docker image is incomplete; run `docker compose build --no-cache` |
| `Permission denied on data/`| Run `mkdir -p data/{results,reports,logs,uploads,screenshots,wordlists}` on the host |
| `github-subdomains skipped` | Set `GITHUB_TOKEN` in `.env` |
| `chaos skipped` | Set `PDCP_API_KEY` in `.env` |
| `Web UI shows Unauthorized` | Enter the correct `SCANNER_API_TOKEN` value when prompted |

---



---

---

## Hostname-Aware Directory Scanning

### Overview & The Virtual Host Problem
In CTF labs (such as Hack The Box / TryHackMe) and internal pentests, targets often host web applications on internal or unrouted domains (e.g. `management.htb` on `10.129.244.176`).
The scanner's IP reconnaissance module uncovers these candidate hostnames via TLS Certificate Subject Alternative Names (SAN), Common Names (CN), and Reverse DNS (PTR).
However, because these domains are unresolvable via public DNS, scanning the IP directly (`https://10.129.244.176`) typically hits only the default virtual host or a generic server page rather than the targeted virtual host.

### How Hostname-Aware Scanning Solves This (IP Pinning)
Hostname-Aware Directory Scanning enables directory fuzzing against discovered virtual hosts **without** modifying `/etc/hosts` on either the host machine or inside the Docker container:
- **Network Destination**: Bound directly to the target IP (e.g. `10.129.244.176:<port>`).
- **HTTP Host Header**: Set to the discovered hostname (`management.htb`).
- **TLS SNI (Server Name Indication)**: Negotiates TLS using the discovered hostname (`management.htb`).
- **DNS Independent**: Bypasses public and local DNS lookups completely.

### Architecture: Job-Scoped Local HTTP CONNECT Proxy
For each scan job, the backend dynamically starts an ephemeral, job-scoped loopback proxy (`ip_pinning_proxy.py` bound exclusively to `127.0.0.1`):
1. The proxy binds to an OS-assigned loopback port with a strict single mapping (`hostname:port` -> `target_ip:port`).
2. FFUF is instructed to route traffic through this proxy via `-x http://127.0.0.1:<proxy_port>`.
3. For HTTPS, FFUF issues a standard `CONNECT hostname:port HTTP/1.1`. The proxy intercepts this and opens a raw TCP tunnel directly to `target_ip:port` without DNS resolution.
4. FFUF then negotiates TLS directly over the tunnel with `server_hostname=hostname`, ensuring the correct TLS SNI and HTTP Host header.
5. For plain HTTP, the proxy relays requests to the pinned target IP while preserving the client's `Host` header.
6. The proxy enforces destination isolation (rejects any request not matching the job's mapping with `403 Forbidden`) and automatically terminates upon job completion, failure, or cancellation.
7. Concurrent scan jobs remain completely isolated, each on their own loopback proxy instance.

### Verified vs. Unverified Hostname Handling
- **Verified Candidates**: Hostnames that resolve back to the target IP via forward DNS can be launched immediately.
- **Unverified Candidates**: Discovered hostnames that do not resolve in public DNS (or resolve to an external IP) require explicit operator confirmation via a modal dialog and the backend parameter `accept_unverified=true`.

### How to Operate
1. Go to the **IP Target** module and enter the target IP (e.g. `10.129.244.176`).
2. Click **Discover Hostnames**.
3. In the **Discovered Hostnames** table, review candidate hostnames and click **📁 Run Directory Scan** beside the desired candidate.
4. Select the protocol (HTTP or HTTPS) and port (defaulting to 443 for HTTPS, 80 for HTTP).
5. For unverified candidates, review and accept the explicit confirmation modal.
6. The scan starts once, and the UI automatically navigates to the **Directory Scanner** module with **Common Directory Scan** and **Single Target URL** active.
7. The hostname-based target URL (e.g. `https://management.htb`) and a pinned target information banner are displayed.
8. Real-time streaming appears in the Directory Scanner terminal, and structured findings (status 200, 301, 302, 403, response length, and redirect destinations) appear in the Common Directory Scan findings table.

### Result Counting & Reporting
- **Multi-Status Support**: Matches and records HTTP `200`, `301`, `302`, and `403` responses.
- **Accurate Aggregation**: Findings are parsed from both FFUF's live JSON output and its structured results file (`ffuf_results.json`), deduplicated, and counted authoritatively.
- **Rich Result Metadata**: Records URL/path, HTTP status code, content size (bytes), redirect location, content-type, word count, line count, and target hostname.

### Limitations
- Scans apply to individual hostname-to-IP candidate mappings discovered from reconnaissance.
- Only IPv4 targets within permitted test scopes are supported.

---

## Persistent Data
Data is stored in `./data/` on the host via Docker bind mounts:

```
./data/
├── results/      # Raw scan output (subdomain lists, FFUF findings)
├── reports/      # Git dumps and extracted sensitive files
├── logs/         # Container application logs
├── uploads/      # Reserved for future uploaded artifacts
├── screenshots/  # Reserved for future screenshot functionality
└── wordlists/    # Persistent storage reserved for future managed profiles
```

These directories are **not deleted** when you run `docker compose down`. They survive container rebuilds.

---

## Nmap and NSE Integration

The IP Target module includes an authenticated Nmap scanner. The Docker image installs the distribution Nmap package, including its NSE script database, and runs the scanner as the existing non-root `scanner` user. Nmap uses TCP connect mode (`-sT`); the container does not require `--privileged`, host networking, or extra Linux capabilities.

Available scan profiles are Quick Port Scan, Full TCP Port Scan, and Service Detection. NSE profiles are No NSE, Safe Discovery, Default NSE, Vulnerability Assessment, and Custom Script Selection. Standard profiles use fixed argument templates. Custom scripts must exist in the installed NSE database and scripts advertising `brute`, `exploit`, `dos`, `fuzzer`, or `intrusive` categories are rejected.

Vulnerability Assessment does not run the entire installed `vuln` category. Its curated allowlist is service-aware and currently includes `http-vuln-cve2017-5638`, `ssl-ccs-injection`, `ssl-dh-params`, `ssl-heartbleed`, `ssl-poodle`, and `smb-vuln-ms17-010`. The selected IDs are validated against the installed NSE database and filtered for forbidden categories before execution. If a previous Nmap result is available for the target, its discovered service/port hints narrow the list.

For Vulnerability Assessment, one application job performs service/version detection and lightweight fingerprinting first, then selects and executes only compatible curated checks in the same job. The dashboard records detected services, selected scripts, skipped scripts with reasons, scripts with returned output, scripts without returned output, timeout/failure state, informational observations, and potential vulnerability findings. An empty findings list is explicitly reported as “no findings reported by the selected scripts,” never as proof of security.

The vulnerability profile uses `NMAP_SCRIPT_TIMEOUT=60s` per script, `NMAP_HOST_TIMEOUT=300s` per host, and `NMAP_APP_TIMEOUT=900` seconds for the whole job by default. The application timeout is independent of Nmap's per-script and per-host limits. Process groups receive `SIGTERM` and then `SIGKILL` after `NMAP_TERM_GRACE_SECONDS=2` if necessary. User cancellation is reported as `CANCELLED`; application timeout is reported as `TIMED_OUT`.

Nmap XML (`nmap.xml`) is stored per job under the normal results directory and is the authoritative source for structured port, service, CPE, OS, and NSE data. Terminal output is streamed through the existing SSE job endpoint. NSE output is classified conservatively as informational, service-configuration, or potential-vulnerability observation; the scanner does not invent CVSS scores or label output as confirmed vulnerability evidence.

The Nmap API endpoints are:

- `GET /api/ip/nmap/profiles` — scan/NSE profiles and availability.
- `GET /api/ip/nmap/scripts` — installed NSE metadata and database checks.
- `POST /api/ip/nmap/recommend` — service-aware script recommendations.
- `POST /api/ip/nmap/scan` — start a validated Nmap job.
- `GET /api/ip/nmap/results/<job_id>` — retrieve structured job results.
- Existing `GET /api/jobs/<job_id>/stream`, `/status`, and `POST /stop` — live output, status, and cancellation.

The entrypoint verifies both `nmap --version` and `nmap --script-help default` before starting Flask. Docker is not rebuilt or deployed automatically by code changes; run `docker compose build` and `docker compose up -d` manually when ready.

## Security Notes

- **Only scan systems for which you have explicit written authorization.**
- Do not expose the scanner on a public network without additional access controls (firewall, VPN, reverse proxy with authentication).
- Keep `SCANNER_API_TOKEN` private. Rotate it if it is ever exposed.
- **Never commit `.env` to Git.** It is excluded via `.dockerignore` and should be in `.gitignore`.
- GitHub and PDCP tokens are passed through environment variables only — they never appear in process command-line arguments or logs.
- Each team member should use their own credentials, not shared ones.

---

## Development

To modify and rebuild the Docker edition:

```bash
# Make changes to app.py, scripts/, static/, templates/
# Then rebuild:
docker compose down
docker compose up -d --build

# To rebuild from scratch (no cache):
docker compose build --no-cache
docker compose up -d
```

The Go tools (subfinder, httpx, ffuf, etc.) are cached in Docker layers and are only recompiled when the `Dockerfile` builder stage changes.

---

## License / Ownership

<!-- TODO: Project owner to review and add appropriate license before public distribution. -->

This project was developed for authorized internal security testing purposes.
Redistribution and use require explicit permission from the project owner.

---

*VAPT Scanner Docker Edition — For authorized use only.*
# Nuclei Web Vulnerability Scanner (Docker edition)

The Docker image includes pinned Nuclei `v3.11.1` and the official
`nuclei-templates` `v10.5.1` collection. The Web Vulnerability Scanner uses one
authenticated application job and one SSE stream for target validation,
curated template selection, Basic, CVE, Web and approved Custom stages.

Use the dashboard's **START FULL AUTOMATED ASSESSMENT** button only for targets
you are authorized to assess. The UI requires an explicit authorization
confirmation, removes duplicates, enforces the configured target limit, and
does not expand scope from reconnaissance results automatically. Individual
profiles are also available.

Nuclei execution is bounded by `NUCLEI_RATE_LIMIT=5`,
`NUCLEI_CONCURRENCY=5`, `NUCLEI_BULK_SIZE=5`, `NUCLEI_REQUEST_TIMEOUT=8`,
`NUCLEI_RETRIES=1`, `NUCLEI_STAGE_TIMEOUT=300`, and
`NUCLEI_APP_TIMEOUT=900`. All values are server-side clamped. Raw JSONL,
selection manifests, stage metadata and consolidated findings are stored under
`results/nuclei_<job-id>/`. Request/response bodies are omitted by default.

Templates are selected from a curated metadata policy; the full repository is
never executed. Brute-force, fuzzing, intrusive, destructive, code,
JavaScript, headless, workflow and OAST/Interactsh templates are excluded by
default. Custom YAML files are stored in `data/nuclei/custom`, parsed with a
safe YAML loader, hashed with SHA-256, and require validation plus explicit
approval. Changing a file invalidates its approval. The authenticated
`POST /api/nuclei/templates/update` endpoint stages the fixed upstream
revision, validates it, and installs it while preserving custom templates; it
is never run automatically at startup or scan time.

The Basic and Web stages use explicit ID allowlists; CVE templates require
detected technology evidence. Official and operator templates are isolated by
category. Each stage writes a manifest containing candidate, selected,
validated, rejected, skipped, passed-to-Nuclei and runtime-error counts. The
official collection provenance (pinned ref and Git commit) is recorded in
`nuclei-official/PROVENANCE.json`; the scanner does not trust an unverified
version string.

Relevant endpoints are `/api/nuclei/status`, `/api/nuclei/profiles`,
`/api/nuclei/templates`, `/api/nuclei/templates/preview`,
`/api/nuclei/scan`, `/api/nuclei/results/<job_id>`,
`/api/nuclei/cancel/<job_id>`, and the authenticated custom-template upload,
validation, approval, enable/disable, delete and update endpoints.

### Reviewing saved directory reports

Open Sessions and select a common or hostname directory report. A stop
request can show Finalizing until the worker publishes its results. The
report shows its job ID, status and known timestamps. A dash means unknown.
Repeated observations keep their own rows, including identical observations.

Search, HTTP class and size filters operate on the loaded report. Select
Original order to clear sorting. Reset filters keeps the search and sort.
Use the scope selector before exporting JSON or CSV. All matching records
includes every matching page. CSV uses blank missing values and prefixes
formula-like text with an apostrophe. Structured exports omit URL queries,
fragments and private job fields. Review files before sharing. The original
authenticated text download is unchanged in scope and may contain sensitive data.

Session history depends on the running server. Mounted files can survive a
restart, but the session index does not. See the [saved report audit](docs/PHASE_3_FINAL_AUDIT.md)
for compatibility, test evidence, storage and recovery details.

### Administrative configuration and offline checks

The catalog reports effective `approval_status`. Authorization rechecks custom
files and approval records at selection, including after changes by another
process. Approval alone does not enable a disabled template. Administrative
actions and validation require a JSON object containing only a string `id`.
The action is specified by the route. Do not send approval flags in the body.

Public responses omit internal paths, arbitrary metadata, raw evidence and
validator diagnostics. Keep public names, descriptions and identifiers free
of secrets. See the [configuration audit](docs/PHASE_2B_FINAL_AUDIT.md) for
response changes, compatibility limits and outstanding work.

From the repository root run `pytest -q` with the local test dependencies,
Node.js, OpenSSL and loopback sockets available. The literal-IP diagnostic
uses local mocks. No external diagnostic target, Docker rebuild or runtime
test launcher is needed.

Manual Docker verification (not run automatically by this implementation):

```bash
cp .env.example .env
# set a strong SCANNER_API_TOKEN in .env
docker compose build
docker compose up -d
docker compose logs -f vapt-scanner
```

### Docker host-file DNS resolution

Compose starts a CoreDNS resolver and a small host-file synchronizer. The
synchronizer mounts only the host's `/etc/hosts` read-only, removes loopback,
link-local, multicast and malformed entries, and atomically refreshes the
resolver mapping. Unmatched names are forwarded through Docker's embedded DNS
to the normal upstream resolver. The scanner receives this resolver through
the stable `scanner_net` address `172.30.0.53`; the application process still
runs as the non-root `scanner` user.

For example, after adding an authorized entry to the Kali host's `/etc/hosts`:

```text
10.129.11.112 2million.htb
```

later scans can use `2million.htb` without rebuilding or recreating the
scanner. The mapping refresh interval is two seconds and DNS answers are
cached for two seconds. Check resolution and HTTP/SNI diagnostics with the
authenticated `POST /api/network/resolve` endpoint. DNS failures are reported
as failed diagnostics and are not converted into successful scans.

Matches are potential findings requiring operator validation. An empty result
does not establish that a target is vulnerability-free. Coverage depends on
target accessibility, detected evidence and the selected signed templates.
