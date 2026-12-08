import os
import requests
import json

TOKEN = os.environ.get("SCANNER_API_TOKEN", "secret-token-for-testing")
HEADERS = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
BASE = "http://localhost:5000/api"

print("Testing GET /api/results/subdomains/example.com")
r = requests.get(f"{BASE}/results/subdomains/example.com", headers=HEADERS)
print(f"Status Code: {r.status_code}")
try:
    print("Response JSON:")
    print(json.dumps(r.json(), indent=2))
except Exception as e:
    print("Response is not JSON:", r.text)

print("\nTesting GET /api/results/subdomains/invalid..domain")
r2 = requests.get(f"{BASE}/results/subdomains/invalid..domain", headers=HEADERS)
print(f"Status Code: {r2.status_code}")
print("Response:", r2.text)

print("\nTesting GET /api/results/subdomains/..%2F..%2Fetc%2Fpasswd")
r3 = requests.get(f"{BASE}/results/subdomains/..%2F..%2Fetc%2Fpasswd", headers=HEADERS)
print(f"Status Code: {r3.status_code}")
print("Response:", r3.text)
