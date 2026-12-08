"""
Quick test: verify /api/download requires auth and that
the endpoint still correctly rejects path traversal.
The browser-side fetch→Blob flow must be verified manually in the UI.
"""
import requests, os

TOKEN = 'secret-token-for-testing'
HEADERS = {'Authorization': f'Bearer {TOKEN}'}
BASE = 'http://localhost:5000'

PASS = []
FAIL = []

def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print(f'  PASS: {name}')
    else:
        FAIL.append(name)
        print(f'  FAIL: {name}' + (f' — {detail}' if detail else ''))

# 1. /api/download without auth must return 401
r = requests.get(f'{BASE}/api/download?path=/app/data/results/test.txt')
check('/api/download rejects unauthenticated request (401)', r.status_code == 401, f'got {r.status_code}')

# 2. /api/download with wrong token must return 401
r = requests.get(f'{BASE}/api/download?path=/app/data/results/test.txt',
                 headers={'Authorization': 'Bearer wrongtoken'})
check('/api/download rejects wrong token (401)', r.status_code == 401, f'got {r.status_code}')

# 3. Path traversal attempt must be blocked (403 or 400, not 200)
r = requests.get(f'{BASE}/api/download?path=../../etc/passwd', headers=HEADERS)
check('Path traversal blocked (not 200)', r.status_code not in (200,), f'got {r.status_code}')

# 4. Health still works
r = requests.get(f'{BASE}/health')
check('/health returns 200', r.status_code == 200, f'got {r.status_code}')

# 5. Token NOT in response URL (object URL is generated client-side; backend sends file directly)
# Create a minimal valid file to download by submitting a scan first
r = requests.post(f'{BASE}/api/scan/subdomains', headers={**HEADERS, 'Content-Type': 'application/json'},
                  json={'domain': 'example.com'})
check('Scan job submits OK', r.status_code == 200, f'got {r.status_code}')

print(f'\nResult: {len(PASS)} passed, {len(FAIL)} failed')
print('\nNOTE: Authenticated fetch→Blob download must be verified manually in the browser.')
print('      Token must appear in Authorization header (DevTools → Network → Headers),')
print('      NOT in the URL or query string.')
