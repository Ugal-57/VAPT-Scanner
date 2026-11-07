import requests, time

TOKEN = 'secret-token-for-testing'
HEADERS = {'Authorization': f'Bearer {TOKEN}', 'Content-Type': 'application/json'}
BASE = 'http://localhost:5000/api'

r = requests.post(f'{BASE}/scan/subdomains', headers=HEADERS, json={'domain': 'example.com'})
job_id = r.json().get('job_id')
print(f'Job ID: {job_id}')

while True:
    r = requests.get(f'{BASE}/jobs/{job_id}/status', headers=HEADERS)
    status = r.json().get('status')
    if status in ('completed', 'failed', 'stopped'):
        break
    time.sleep(1)

r = requests.get(f'{BASE}/jobs/{job_id}/stream', headers=HEADERS)
print('Logs output:')
print(r.text[:500])
if 'github-subdomains' in r.text or 'GitHub' in r.text or 'github' in r.text:
    print('GitHub tool executed.')
    if 'Skipping' in r.text:
        print('Warning: Tool skipped.')
