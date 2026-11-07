#!/bin/bash

# Check if a domain was provided
if [ -z "$1" ]; then
    echo "Usage: $0 <domain.com>"
    exit 1
fi

DOMAIN=$1
OUTPUT_DIR="recon_$DOMAIN"

# Create clean output directory
mkdir -p "$OUTPUT_DIR"
echo "[+] Starting passive enumeration for: $DOMAIN"
echo "[+] Results will be saved in: $OUTPUT_DIR/"

# -------------------------------------------------------------------
# Step 1: Passive Enumeration (Parallel Execution)
# -------------------------------------------------------------------

echo "[*] Launching all enumeration tools concurrently..."

# 1. Subfinder
if command -v subfinder &> /dev/null; then
    subfinder -d "$DOMAIN" -silent > "$OUTPUT_DIR/subfinder.txt" &
else
    echo "[!] Subfinder not found. Skipping."
fi

# 2. Assetfinder
if command -v assetfinder &> /dev/null; then
    assetfinder --subs-only "$DOMAIN" > "$OUTPUT_DIR/assetfinder.txt" &
else
    echo "[!] Assetfinder not found. Skipping."
fi

# 3. Amass (Passive mode — 120s timeout to prevent Docker hang)
if command -v amass &> /dev/null; then
    timeout 120 amass enum -passive -d "$DOMAIN" -silent </dev/null > "$OUTPUT_DIR/amass.txt" 2>/dev/null &
else
    echo "[!] Amass not found. Skipping."
fi

# 4. Chaos (Checks for the standardized PDCP key)
if command -v chaos &> /dev/null; then
    if [ -n "$PDCP_API_KEY" ]; then
        chaos -d "$DOMAIN" -silent > "$OUTPUT_DIR/chaos.txt" &
    else
        echo "[!] Chaos found, but PDCP_API_KEY variable is empty. Skipping."
    fi
else
    echo "[!] Chaos tool not found. Skipping."
fi

# 5. GitHub Search
if command -v github-subdomains &> /dev/null; then
    if [ -n "$GITHUB_TOKEN" ]; then
        github-subdomains -d "$DOMAIN" -o "$OUTPUT_DIR/github.txt" 2>/dev/null &
    else
        echo "[!] github-subdomains found, but GITHUB_TOKEN variable is empty. Skipping."
    fi
else
    echo "[!] github-subdomains tool not found. Skipping."
fi

# 6. Stable Certificate Transparency Backups (Replacing unstable crt.sh)
(
    curl -s "https://api.certspotter.com/v1/issuances?domain=$DOMAIN&include_subdomains=true&expand=dns_names" | jq -r '.[].dns_names[]' 2>/dev/null | grep -E "\.${DOMAIN}$" | sed 's/\*\.//g' > "$OUTPUT_DIR/certspotter.txt"
    curl -s "https://jldc.me/anubis/subdomains/$DOMAIN" | jq -r '.[]' 2>/dev/null | sed 's/\*\.//g' > "$OUTPUT_DIR/anubis.txt"
) &

# Wait for all background enumeration jobs to finish
wait
echo "[*] All enumeration tools completed."


# -------------------------------------------------------------------
# Steps 2 & 3: Merge Results and Remove Duplicates
# -------------------------------------------------------------------
echo "[*] Merging results and removing duplicates..."
cat "$OUTPUT_DIR"/*.txt 2>/dev/null | sed 's#^https\?://##' | sort -u > "$OUTPUT_DIR/all_subdomains_tmp.txt"
mv "$OUTPUT_DIR/all_subdomains_tmp.txt" "$OUTPUT_DIR/all_subdomains.txt"

TOTAL_FOUND=$(wc -l < "$OUTPUT_DIR/all_subdomains.txt")
echo "[+] Total unique subdomains found: $TOTAL_FOUND"


# -------------------------------------------------------------------
if command -v httpx &> /dev/null; then
    # Dynamically calculate threads based on CPU cores to adapt to any PC
    CORES=$(nproc 2>/dev/null || echo 4)
    # Apply thread multiplier from env, default 15
    MULTIPLIER=${THREAD_MULTIPLIER:-15}
    THREADS=$((CORES * MULTIPLIER))
    MAX=${MAX_THREADS:-250}
    
    if [ "$THREADS" -gt "$MAX" ]; then THREADS=$MAX; fi
    if [ "$THREADS" -lt 50 ]; then THREADS=50; fi
    echo "[*] Hardware Auto-Tuning: $CORES CPU cores detected. Scaling httpx to $THREADS concurrent threads..."
    
    cat "$OUTPUT_DIR/all_subdomains.txt" | httpx -t "$THREADS" -rl 300 -timeout "${HTTP_TIMEOUT:-3}" -retries 1 -silent -o "$OUTPUT_DIR/alive_subdomains.txt"
    
    if [ -s "$OUTPUT_DIR/alive_subdomains.txt" ]; then
        "$(dirname "$0")/dedup.py" < "$OUTPUT_DIR/alive_subdomains.txt" > "$OUTPUT_DIR/alive_subdomains_tmp.txt"
        mv "$OUTPUT_DIR/alive_subdomains_tmp.txt" "$OUTPUT_DIR/alive_subdomains.txt"
        ALIVE_COUNT=$(wc -l < "$OUTPUT_DIR/alive_subdomains.txt")
        echo "[+] Done! $ALIVE_COUNT alive domains found."
        echo "[+] Final results saved to: $OUTPUT_DIR/alive_subdomains.txt"
    else
        echo "[!] Live check execution completed but no active hosts responded."
    fi
else
    echo "[!] httpx binary not found in PATH. Using native fallback loop..."
    rm -f "$OUTPUT_DIR/alive_subdomains.txt"
    while read -r sub; do
        if curl -s -o /dev/null --connect-timeout "${CONNECT_TIMEOUT:-2}" -w "%{http_code}" "http://$sub" | grep -E "^(200|301|302|403|404)" > /dev/null; then
            echo "http://$sub" >> "$OUTPUT_DIR/alive_subdomains.txt"
        fi
    done < "$OUTPUT_DIR/all_subdomains.txt"
    
    if [ -f "$OUTPUT_DIR/alive_subdomains.txt" ]; then
        "$(dirname "$0")/dedup.py" < "$OUTPUT_DIR/alive_subdomains.txt" > "$OUTPUT_DIR/alive_subdomains_tmp.txt"
        mv "$OUTPUT_DIR/alive_subdomains_tmp.txt" "$OUTPUT_DIR/alive_subdomains.txt"
        ALIVE_COUNT=$(wc -l < "$OUTPUT_DIR/alive_subdomains.txt")
        echo "[+] Done! $ALIVE_COUNT alive domains found via fallback loop."
    else
        echo "[!] No alive domains found."
    fi
fi
