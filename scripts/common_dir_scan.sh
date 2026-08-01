#!/bin/bash
# common_dir_scan.sh — Common Directory Enumerator
# Usage: ./common_dir_scan.sh <alive_subdomains.txt> [wordlist.txt]
#
# Checks each alive host against a wordlist of common directories/paths.
# Reports: HTTP status code, content length, and URL for each hit.
# Re-written to use FFUF for blazing fast performance.

if [ -z "$1" ] || [ ! -f "$1" ]; then
    echo "Usage: $0 <alive_subdomains.txt> [wordlist.txt]"
    exit 1
fi

ALIVE_LIST="$1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORDLIST="${2:-$SCRIPT_DIR/common.txt}"

if [ ! -f "$WORDLIST" ]; then
    echo "[!] Wordlist not found: $WORDLIST"
    exit 1
fi

OUTPUT_FILE="common_dirs_found.txt"
> "$OUTPUT_FILE"

# Step 1: Pre-process the alive list to remove duplicates and trailing slashes
UNIQUE_TARGETS="ffuf_targets.txt"
cat "$ALIVE_LIST" | sed 's|/$||' | sort -u > "$UNIQUE_TARGETS"

TOTAL_WORDS=$(wc -l < "$WORDLIST")
TOTAL_TARGETS=$(wc -l < "$UNIQUE_TARGETS")

echo "[+] Starting Common Directory Enumerator (FFUF Engine)"
echo "[+] Target List  : $ALIVE_LIST ($TOTAL_TARGETS unique hosts)"
echo "[+] Wordlist     : $WORDLIST ($TOTAL_WORDS entries)"
echo "[+] Results File : $OUTPUT_FILE"
echo "------------------------------------------------"

# Step 2: Run FFUF in clusterbomb mode
# -t 50 : 50 concurrent threads
# -ac : Auto-calibration (filters wildcard responses automatically)
# -mc 200 : Match only 200 OK status codes
# -s : Silent (do not print standard ffuf output)
# -json : Output results as JSON
# We pipe the JSON output to jq to format it exactly like the old script

echo "[*] Launching FFUF... This will run asynchronously."

# Dynamically calculate threads based on CPU cores to adapt to any PC
CORES=$(nproc 2>/dev/null || echo 4)
THREADS=$((CORES * 15))
if [ "$THREADS" -gt 250 ]; then THREADS=250; fi
if [ "$THREADS" -lt 50 ]; then THREADS=50; fi
echo "[*] Hardware Auto-Tuning: $CORES CPU cores detected. Scaling FFUF to $THREADS threads."


# Echo all targets being scanned so the UI counter increments correctly
while read -r URL; do
    echo "[*] Scanning: $URL"
done < "$UNIQUE_TARGETS"

ffuf -w "$UNIQUE_TARGETS:URL" -w "$WORDLIST:FUZZ" -u "URL/FUZZ" \
    -t "$THREADS" -ac -mc 200 -s -json | \
jq -r --unbuffered '
    "[FOUND] [\(.status)] \(.url) (Size: \(.length))",
    (.status | tostring) + " " + .url
' | while read -r line; do
    if [[ "$line" == "[FOUND]"* ]]; then
        echo "$line"
    else
        # The alternate line is saved to the output file (HTTP_CODE URL)
        echo "$line" >> "$OUTPUT_FILE"
    fi
done

echo "------------------------------------------------"
TOTAL=$(wc -l < "$OUTPUT_FILE" 2>/dev/null || echo 0)
echo "[+] Scan complete. Total paths found: $TOTAL"
echo "[+] Results saved to: $OUTPUT_FILE"

# Clean up
rm -f "$UNIQUE_TARGETS"
