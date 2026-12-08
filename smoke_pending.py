import requests, time

TOKEN = 'secret-token-for-testing'
HEADERS = {'Authorization': f'Bearer {TOKEN}', 'Content-Type': 'application/json'}
BASE = 'http://localhost:5000/api'

jobs = []
for i in range(15):
    r = requests.post(f'{BASE}/scan/subdomains', headers=HEADERS, json={'domain': f'test{i}.com'})
    print(f'Job {i} status code: {r.status_code}')
    if r.status_code == 200:
        jobs.append(r.json().get('job_id'))
    elif r.status_code == 429:
        print(f'Job {i} response: {r.json()}')

print(f"Total accepted jobs: {len(jobs)}")
