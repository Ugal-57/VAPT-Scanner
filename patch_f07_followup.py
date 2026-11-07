import re
import os

# Update .env and .env.example
for filename in ['.env', '.env.example']:
    if os.path.exists(filename):
        with open(filename, 'r') as f:
            content = f.read()
        if 'MAX_PENDING_SCANS' not in content:
            content = content.replace('MAX_CONCURRENT_SCANS=2', 'MAX_CONCURRENT_SCANS=2\nMAX_PENDING_SCANS=10')
        content = content.replace('DOCKER_MEMORY=1G', 'DOCKER_MEMORY=2G')
        with open(filename, 'w') as f:
            f.write(content)

with open('app.py', 'r', encoding='utf-8') as f:
    code = f.read()

# 1. Add MAX_PENDING_SCANS
code = code.replace(
    'MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", 2))',
    'MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", 2))\nMAX_PENDING_SCANS = int(os.environ.get("MAX_PENDING_SCANS", 10))'
)

# 2. Update new_job
new_job_old = """def new_job(job_type, domain):
    job_id = str(uuid.uuid4())
    with jobs_lock:
        if len(jobs) >= MAX_JOB_RETENTION:"""
new_job_new = """def new_job(job_type, domain):
    job_id = str(uuid.uuid4())
    with jobs_lock:
        active_jobs = sum(1 for j in jobs.values() if j["status"] in ("pending", "running"))
        if active_jobs >= (MAX_CONCURRENT_SCANS + MAX_PENDING_SCANS):
            return None
            
        if len(jobs) >= MAX_JOB_RETENTION:"""
code = code.replace(new_job_old, new_job_new)

# 3. Update endpoints
for prefix in ['job_id = new_job("subdomain", domain)', 'job_id = new_job("dirscan", domain)', 'job_id = new_job("commondir", domain)']:
    code = code.replace(
        prefix,
        f'{prefix}\n    if not job_id:\n        return jsonify({{"error": "Scanner is busy. Please try again later."}}), 429'
    )

code = code.replace(
    'job_id = new_job("gitdump", label)',
    'job_id = new_job("gitdump", label)\n    if not job_id:\n        return jsonify({"error": "Scanner is busy. Please try again later."}), 429'
)

with open('app.py', 'w', encoding='utf-8') as f:
    f.write(code)

print("Patch script complete")
