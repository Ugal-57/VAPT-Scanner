# 🔐 VAPT Scanner — Recon Suite

A professional, high-performance web application for automating VAPT (Vulnerability Assessment & Penetration Testing) reconnaissance workflows. Built to wrap powerful shell-based scanning tools into a clean, real-time, interactive web interface.

---

## ✨ Features

### 1. Interactive State Domains Map
- **Visual Target Selection**: Features a fully interactive SVG map of India.
- **One-Click Auto-Fill**: Clicking on any state instantly loads its primary and secondary government domains (e.g., `gujarat.gov.in`, `gujaratinformation.net`) directly into the scanner input.

### 2. Subdomain Enumeration
- Runs multiple passive recon tools: **Subfinder**, **Assetfinder**, **Amass**, **Chaos**, **CertSpotter**, **Anubis**.
- Deduplicates and probes all found subdomains for live hosts using **httpx**.
- Streams real-time terminal output to the browser via SSE (Server-Sent Events).
- Displays alive vs. total stats and provides one-click download links for results.

### 3. Sensitive File Scanner
- Checks each alive subdomain for exposed sensitive files:
  - `/.env`, `/.git/HEAD`, `/.svn/entries`
  - `/composer.json`, `/package.json`
  - `/config.php`, `/wp-config.php`
- **Structural signature validation** to confidently eliminate false positives.
- Per-domain custom-404 fingerprinting to avoid false positives from wildcard domains.
- Takes the generated Alive Subdomains file directly from the Subdomain Enumeration phase.

### 4. Common Directory Scanner (Powered by FFUF)
- Enumerate **4750 common web paths** against targets using a custom wordlist (`common.txt`).
- **Blazing Fast**: Powered by the **FFUF (Fuzz Faster U Fool)** engine, executing thousands of concurrent asynchronous requests.
- **Auto-Calibration**: Uses FFUF's advanced auto-calibration (`-ac`) to dynamically filter out false positives.
- **Dual Mode**: Can be run against a single target URL, OR seamlessly ingest your entire Alive Subdomains list to scan all targets simultaneously.

### 5. Git-Dumper Integration
- Automated extraction of exposed `/.git` repositories found by the Sensitive Scanner.
- Seamlessly dumps repository contents to your local machine (`/home/kali/`) for source code review.

---

## 🏗️ Architecture

```
vapt-webapp/
├── app.py                  # Flask backend — job management, SSE streaming, API routes
├── start.sh                # One-command startup script
├── scripts/
│   ├── subdomain_finder.sh # Passive subdomain enumeration script
│   ├── dir_search.sh       # Sensitive file scanner script
│   ├── common_dir_scan.sh  # FFUF-powered common directory enumerator
│   └── common.txt          # 4750-entry wordlist
├── templates/
│   └── index.html          # Single-page application & Interactive Map
└── static/
    ├── css/style.css       # Dark hacker-terminal UI
    ├── js/app.js           # Frontend logic + SSE client
    └── js/state_domains.js # Dictionary mapping states to their target domains
```

---

## ⚙️ Requirements

### Python Dependencies
- Python 3.8+
- `flask`, `flask-cors`

### System Tools (Must be in your system `$PATH`)
- `subfinder`
- `assetfinder`
- `amass`
- `httpx` (ProjectDiscovery)
- `chaos` (ProjectDiscovery - requires `PDCP_API_KEY` env variable)
- `curl`
- `ffuf` (For the blazing fast Common Directory Scanner)
- `jq` (For JSON parsing in bash scripts)
- `git-dumper` (For source code extraction)

---

## 🚀 Fresh Installation & Setup

If you are setting this up on a fresh Kali Linux (or similar) machine, follow these exact steps:

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/vapt-scanner.git
cd vapt-scanner

# 2. Install required system tools and dependencies
sudo apt update
sudo apt install -y subfinder assetfinder amass jq ffuf curl python3-venv

# 3. Install httpx and chaos (if not in apt, install via Go)
# go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
# go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest

# 4. Install git-dumper
pip3 install git-dumper

# 5. Create a virtual environment for the web app
python3 -m venv venv
source venv/bin/activate

# 6. Install Python packages
pip install -r requirements.txt
# (Or manually: pip install flask flask-cors)

# 7. Make the internal scripts executable
chmod +x scripts/*.sh

# 8. Start the application!
./start.sh
```

Once running, open your browser and navigate to **http://127.0.0.1:5000**

---

## 🔑 Optional: Chaos API Key

The subdomain finder utilizes [Chaos by ProjectDiscovery](https://chaos.projectdiscovery.io/) to instantly pull from vast internet datasets. To enable this, set your free API key as an environment variable before starting the app:

```bash
export PDCP_API_KEY="your_api_key_here"
```

---

## 📸 Workflow Guide

1. **Select a Target**: Click on the interactive map to auto-fill a state's domains, or manually type a domain in the Subdomain Finder.
2. **Recon**: Click Start Scan. The backend will chain Subfinder, Assetfinder, Amass, and httpx. Results stream live in the UI terminal.
3. **Analyze**: Once complete, download the alive hosts, or click **Run Dir Scan →**.
4. **Scan for Exposures**: 
   - Use the **Sensitive File Scan** tab to check all alive hosts for exposed `.env` or `.git` files.
   - Use the **Common Directory Scan** tab to run thousands of concurrent path bruteforce requests using FFUF. Both tabs seamlessly inherit your alive subdomains list!
5. **Exploit**: If a `.git` exposure is found, hop over to the Git-Dumper tab to extract the entire repository.

---

## ⚠️ Legal Disclaimer

> This tool is intended for **authorized security testing and educational purposes only**.  
> Always obtain **explicit, written permission** before scanning any target infrastructure.  
> Unauthorized scanning, denial of service, or data exfiltration is illegal and punishable by law.

---

## 👨‍💻 Author

**Ugal Sharma** — VAPT Internship Project
