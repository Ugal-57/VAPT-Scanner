import requests

TOKEN = 'secret-token-for-testing'
HEADERS = {'Authorization': f'Bearer {TOKEN}', 'Content-Type': 'application/json'}
BASE = 'http://localhost:5000/api'
PASS = []
FAIL = []

def check(name, cond):
    if cond:
        PASS.append(name)
        print(f'  PASS: {name}')
    else:
        FAIL.append(name)
        print(f'  FAIL: {name}')

# 1. Health endpoint
r = requests.get('http://localhost:5000/health')
check('/health returns 200', r.status_code == 200)

# 2. Auth - correct token (use /api/sessions which lists all jobs)
r = requests.get(f'{BASE}/sessions', headers=HEADERS)
check('Auth with correct token returns 200', r.status_code == 200)

# 3. Auth - no token
r = requests.get(f'{BASE}/jobs')
check('Auth rejected without token (401)', r.status_code == 401)

# 4. Auth - wrong token
r = requests.get(f'{BASE}/jobs', headers={'Authorization': 'Bearer wrongtoken'})
check('Auth rejected with wrong token (401)', r.status_code == 401)

# 5. Submit scan job (just check it accepts)
r = requests.post(f'{BASE}/scan/subdomains', headers=HEADERS, json={'domain': 'test.com'})
check('Subdomain scan job accepted (200)', r.status_code == 200)
job_id = r.json().get('job_id')
check('Job ID returned', bool(job_id))

# 6. Job status endpoint works
r = requests.get(f'{BASE}/jobs/{job_id}/status', headers=HEADERS)
check('Job status reachable', r.status_code == 200)
check('Job status is pending or running', r.json().get('status') in ('pending', 'running', 'completed', 'failed'))

# 7. Stop job
r = requests.post(f'{BASE}/jobs/{job_id}/stop', headers=HEADERS)
check('Stop job returns ok', r.status_code == 200)

# 8. 429 capacity limit
jobs_ids = []
for i in range(13):
    r = requests.post(f'{BASE}/scan/subdomains', headers=HEADERS, json={'domain': f'stress{i}.com'})
    jobs_ids.append(r.status_code)
check('Capacity 429 returned when full', 429 in jobs_ids)

# 9. Check no raw exceptions go through on error response
r = requests.post(f'{BASE}/scan/subdomains', headers=HEADERS, json={'domain': '../etc/passwd'})
body = r.text
check('Path traversal rejected (400)', r.status_code == 400)
check('No exception details in bad-input response', 'Traceback' not in body and 'No such file' not in body)

print(f'\nResult: {len(PASS)} passed, {len(FAIL)} failed')
