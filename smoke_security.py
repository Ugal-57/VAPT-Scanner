import os
import requests

TOKEN = os.environ.get("SCANNER_API_TOKEN", "secret-token-for-testing")
HEADERS = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
BASE = "http://localhost:5000/api"

def run_test(name, url, payload, expected_status, method="POST"):
    if method == "POST":
        r = requests.post(f"{BASE}{url}", json=payload, headers=HEADERS)
    else:
        r = requests.get(f"{BASE}{url}", params=payload, headers=HEADERS)
    
    if r.status_code == expected_status:
        print(f"[PASS] {name} ({r.status_code})")
    else:
        print(f"[FAIL] {name}: Expected {expected_status}, got {r.status_code}. Response: {r.text}")

print("--- DOMAIN VALIDATION TESTS ---")
run_test("Valid Domain 1", "/scan/subdomains", {"domain": "example.com"}, 200)
run_test("Valid Domain 2", "/scan/subdomains", {"domain": "sub.example.co.uk"}, 200)
run_test("Valid Domain 3", "/scan/subdomains", {"domain": "192.168.1.1"}, 200)
run_test("Invalid Domain (Space)", "/scan/subdomains", {"domain": "example com"}, 400)
run_test("Invalid Domain (Traversal)", "/scan/subdomains", {"domain": "../../../etc/passwd"}, 400)
run_test("Invalid Domain (URL)", "/scan/subdomains", {"domain": "http://example.com"}, 400)
run_test("Invalid Domain (Metachar)", "/scan/subdomains", {"domain": "example.com; id"}, 400)

print("\n--- GIT DUMPER VALIDATION TESTS ---")
run_test("Valid Git URL 1", "/gitdump/preview", {"git_head_url": "https://example.com/.git/HEAD"}, 200)
run_test("Valid Git URL 2", "/gitdump/preview", {"git_head_url": "http://10.0.0.1:8080/path/.git/HEAD"}, 200)
run_test("Invalid Git URL (No HEAD)", "/gitdump/preview", {"git_head_url": "https://example.com/.git/config"}, 400)
run_test("Invalid Git URL (Traversal)", "/gitdump/preview", {"git_head_url": "https://example.com/../../etc/passwd/.git/HEAD"}, 200) # URL parsed as valid hostname example.com

print("\n--- ALIVE FILE TRAVERSAL TESTS ---")
# File doesn't exist yet, but path is safe so it returns 400 for file not found
run_test("Valid Dir Scan (Safe Path, No File)", "/scan/directories", {"domain": "example.com", "alive_file": "results/recon_example.com/alive_subdomains.txt"}, 400) 
# Path traversal -> returns 400 immediately
run_test("Invalid Alive File (Traversal)", "/scan/directories", {"domain": "example.com", "alive_file": "../../../../../etc/passwd"}, 400)

print("\n--- DOWNLOAD TRAVERSAL TESTS ---")
run_test("Valid Download", "/download", {"path": "results/test.txt"}, 404, method="GET") # File doesn't exist -> 404
run_test("Invalid Download (Traversal)", "/download", {"path": "../../../../../etc/passwd"}, 403, method="GET")
run_test("Invalid Download (String Prefix Bypass)", "/download", {"path": "results_backup/test.txt"}, 403, method="GET")
