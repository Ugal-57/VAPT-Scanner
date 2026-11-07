#!/usr/bin/env python3
import asyncio
import aiohttp
import hashlib
import os
import re
import sys
import uuid

SENSITIVE_PATHS = [
    "/.env",
    "/.git/HEAD",
    "/.svn/entries",
    "/composer.json",
    "/package.json",
    "/config.php",
    "/wp-config.php",
]

def md5(content):
    if isinstance(content, str):
        content = content.encode('utf-8', errors='ignore')
    elif not isinstance(content, bytes):
        content = b""
    return hashlib.md5(content).hexdigest()

def validate_finding(path, content):
    if not content:
        return False
        
    if path == "/.env":
        if re.search(r'[A-Za-z_][A-Za-z0-9_]*=', content):
            if "<html" not in content and "<body" not in content and "<!DOCTYPE" not in content:
                return True
                
    elif path == "/.git/HEAD":
        if content.startswith("ref:") or re.search(r'^[0-9a-f]{40}', content):
            return True
            
    elif path == "/.svn/entries":
        if "dir" in content or "svn:" in content:
            return True
            
    elif path in ("/composer.json", "/package.json"):
        clean_content = re.sub(r'\s+', '', content)
        if clean_content.startswith("{"):
            if "<html" not in content and "<body" not in content and "<!DOCTYPE" not in content:
                keywords = ["name", "version", "dependencies", "devDependencies", "scripts", 
                            "require", "engines", "license", "main", "private", "description", "autoload"]
                if any(kw in content for kw in keywords):
                    return True
                    
    elif path in ("/config.php", "/wp-config.php"):
        keywords = ["<?php", "DB_NAME", "DB_USER", "DB_PASSWORD", "database_", "define("]
        if any(kw in content for kw in keywords):
            return True
            
    return False

async def fetch(session, url):
    try:
        # Disable SSL verification to match curl's typical recon behavior
        async with session.get(url, allow_redirects=True, ssl=False) as response:
            content = await response.read()
            text_content = content.decode('utf-8', errors='ignore')
            return response.status, text_content
    except Exception:
        return 0, ""

async def audit_domain(domain, session, semaphore, output_file):
    domain = domain.rstrip('/')
    print(f"[*] Auditing: {domain}", flush=True)
    
    # We use the semaphore only around the network calls to limit concurrent active connections
    async with semaphore:
        # 1. Custom 404 Fingerprint
        random_path = f"/detect_fp_{uuid.uuid4().hex[:8]}"
        fp_status, fp_content = await fetch(session, f"{domain}{random_path}")
        fp_hash = md5(fp_content) if fp_content else ""

        local_findings = 0
        for path in SENSITIVE_PATHS:
            status, content = await fetch(session, f"{domain}{path}")
            if status != 200 or not content:
                continue
                
            current_hash = md5(content)
            if current_hash == fp_hash:
                continue
                
            if validate_finding(path, content):
                size_bytes = len(content.encode('utf-8', errors='ignore'))
                msg = f"[\033[0;32mEXPOSED\033[0m] {domain}{path} (Verified True Positive, Size: {size_bytes})"
                print(msg, flush=True)
                with open(output_file, "a") as f:
                    f.write(f"{domain}{path}\n")
                local_findings += 1
                
        return local_findings

async def main():
    if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
        print(f"Usage: {sys.argv[0]} <alive_subdomains.txt>")
        sys.exit(1)

    alive_list = sys.argv[1]
    output_file = "exposed_secrets.txt"

    print("[+] Starting Advanced Structural File Analyzer...", flush=True)
    print(f"[+] Target List: {alive_list}", flush=True)
    print(f"[+] Valid findings will be saved to: {output_file}", flush=True)
    print("------------------------------------------------", flush=True)

    # Empty the output file
    open(output_file, 'w').close()

    with open(alive_list, 'r') as f:
        domains = sorted(list(set(line.strip() for line in f if line.strip())))

    # Dynamic concurrency based on CPU count and env vars
    cpu_count = os.cpu_count() or 4
    multiplier = int(os.environ.get("THREAD_MULTIPLIER", 10))
    max_threads = int(os.environ.get("MAX_THREADS", 150))
    concurrency = min(cpu_count * multiplier, max_threads)
    
    # Timeouts
    timeout = aiohttp.ClientTimeout(total=7, connect=4, sock_read=4)
    # limit=0 means no limit on the connector itself, we use semaphore to bound concurrency
    connector = aiohttp.TCPConnector(limit=0, ssl=False) 
    
    semaphore = asyncio.Semaphore(concurrency)
    
    total_findings = 0
    
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        tasks = []
        for domain in domains:
            if not domain.startswith('http'):
                domain = 'http://' + domain
            tasks.append(audit_domain(domain, session, semaphore, output_file))
            
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for res in results:
            if isinstance(res, int):
                total_findings += res

    # Ensure output count matches file lines
    try:
        with open(output_file, "r") as f:
            final_count = len(f.readlines())
    except FileNotFoundError:
        final_count = 0

    print("------------------------------------------------", flush=True)
    print(f"[+] Scan complete. Total verified exposures saved: {final_count}", flush=True)

if __name__ == "__main__":
    if sys.platform == 'win32':
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main())
