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
OUTPUT_JSON="${3:-ffuf_results.json}"
: > "$OUTPUT_FILE"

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
# -t : bounded concurrent threads
# -ac : Auto-calibration (filters wildcard responses automatically)
# -mc 200 : Match only 200 OK status codes
# -s : Silent (do not print standard ffuf output)
# -json : Output results as JSON
echo "[*] Launching FFUF... This will run asynchronously."

# Respect the effective cgroup quota rather than the host CPU count.
CORES=1
if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r QUOTA PERIOD < /sys/fs/cgroup/cpu.max
    if [ "$QUOTA" != "max" ] && [ "${QUOTA:-0}" -gt 0 ] 2>/dev/null && [ "${PERIOD:-0}" -gt 0 ] 2>/dev/null; then
        CORES=$(( (QUOTA + PERIOD - 1) / PERIOD ))
    fi
elif [ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ]; then
    QUOTA=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us)
    PERIOD=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)
    if [ "$QUOTA" -gt 0 ] 2>/dev/null && [ "$PERIOD" -gt 0 ] 2>/dev/null; then
        CORES=$(( (QUOTA + PERIOD - 1) / PERIOD ))
    fi
else
    CORES=$(nproc 2>/dev/null || echo 1)
fi
# A cpuset can be narrower than the quota; honor it as well.
for CPUSET_FILE in /sys/fs/cgroup/cpuset.cpus.effective /sys/fs/cgroup/cpuset/cpuset.cpus; do
    if [ -r "$CPUSET_FILE" ] && [ -s "$CPUSET_FILE" ]; then
        CPUSET=$(cat "$CPUSET_FILE")
        CPUSET_COUNT=0
        IFS=',' read -ra CPUSET_PARTS <<< "$CPUSET"
        for PART in "${CPUSET_PARTS[@]}"; do
            if [[ "$PART" == *-* ]]; then
                START=${PART%-*}; END=${PART#*-}
                CPUSET_COUNT=$((CPUSET_COUNT + END - START + 1))
            else
                CPUSET_COUNT=$((CPUSET_COUNT + 1))
            fi
        done
        [ "$CPUSET_COUNT" -gt 0 ] && [ "$CPUSET_COUNT" -lt "$CORES" ] && CORES=$CPUSET_COUNT
        break
    fi
done
MULTIPLIER=${FFUF_THREADS_PER_CPU:-${THREAD_MULTIPLIER:-10}}
MAX=${FFUF_THREADS_MAX:-${MAX_THREADS:-50}}
case "$MULTIPLIER" in (''|*[!0-9]*) MULTIPLIER=10;; esac
case "$MAX" in (''|*[!0-9]*) MAX=50;; esac
[ "$MULTIPLIER" -lt 1 ] && MULTIPLIER=1
[ "$MAX" -lt 1 ] && MAX=1
THREADS=$((CORES * MULTIPLIER))
[ "$THREADS" -gt "$MAX" ] && THREADS=$MAX
[ "$THREADS" -lt 1 ] && THREADS=1
echo "[*] Hardware Auto-Tuning: $CORES CPU cores detected. Scaling FFUF to $THREADS threads."


# Echo all targets being scanned so the UI counter increments correctly
while read -r URL; do
    echo "[*] Scanning: $URL"
done < "$UNIQUE_TARGETS"

ffuf -w "$UNIQUE_TARGETS:URL" -w "$WORDLIST:FUZZ" -u "URL/FUZZ" \
    -t "$THREADS" -ac -mc 200,301,302,403 -s -json -o "$OUTPUT_JSON" -of json -k
FFUF_STATUS=$?

if [ "$FFUF_STATUS" -ne 0 ]; then
    echo "[ERROR] FFUF exited with code $FFUF_STATUS; structured output may be partial."
    exit "$FFUF_STATUS"
fi

echo "------------------------------------------------"
if [ ! -s "$OUTPUT_JSON" ]; then
    echo "[ERROR] FFUF completed without a structured JSON result file."
    exit 2
fi
echo "[+] Scan complete. Structured results saved to: $OUTPUT_JSON"

# Clean up
rm -f "$UNIQUE_TARGETS"
