import re

with open('app.py', 'r', encoding='utf-8') as f:
    code = f.read()

# 1. Imports
code = re.sub(
    r'(import threading\n)',
    r'\1import concurrent.futures\n',
    code, count=1
)

# 2. Config & Executor
config_code = """
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", 2))
MAX_JOB_RETENTION = int(os.environ.get("MAX_JOB_RETENTION", 50))
MAX_LOG_LINES = int(os.environ.get("MAX_LOG_LINES", 2000))
MAX_SCAN_DURATION = int(os.environ.get("MAX_SCAN_DURATION", 1800))

scan_executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONCURRENT_SCANS)

jobs = {}  # job_id -> { status, output_lines, result, created_at, type, domain }
"""
code = re.sub(r'jobs = \{\}  # job_id -> \{ status, output_lines, result, created_at, type, domain \}', config_code.strip(), code, count=1)


# 3. Stream helper function
stream_helper = """
def stream_process_output(job_id, process):
    def timeout_handler():
        append_line(job_id, f"[!] Scan exceeded maximum duration ({MAX_SCAN_DURATION}s). Terminating...")
        try:
            os.killpg(process.pid, signal.SIGTERM)
            time.sleep(1)
            os.killpg(process.pid, signal.SIGKILL)
        except Exception:
            pass

    timer = threading.Timer(MAX_SCAN_DURATION, timeout_handler)
    timer.start()
    
    with jobs_lock:
        jobs[job_id]["pid"] = process.pid

    try:
        for line in iter(process.stdout.readline, ""):
            line = line.rstrip("\\n")
            if line:
                append_line(job_id, line)
    finally:
        timer.cancel()
        process.stdout.close()
        process.wait()
"""
code = code.replace("def new_job(", stream_helper + "\ndef new_job(")

# 4. Replace manual reading in jobs
old_read_loop = """        with jobs_lock:
            jobs[job_id]["pid"] = process.pid

        for line in iter(process.stdout.readline, ""):
            line = line.rstrip("\\n")
            if line:
                append_line(job_id, line)

        process.stdout.close()
        process.wait()"""
code = code.replace(old_read_loop, "        stream_process_output(job_id, process)")

# 5. Job retention cleanup in new_job
new_job_old = """    with jobs_lock:
        jobs[job_id] = {"""
new_job_new = """    with jobs_lock:
        if len(jobs) >= MAX_JOB_RETENTION:
            removable = [jid for jid, j in jobs.items() if j["status"] in ("completed", "failed", "stopped")]
            removable.sort(key=lambda jid: jobs[jid]["created_at"])
            to_remove = len(jobs) - MAX_JOB_RETENTION + 1
            for jid in removable[:to_remove]:
                del jobs[jid]
                
        jobs[job_id] = {"""
code = code.replace(new_job_old, new_job_new)

# 6. Log capping in append_line
append_old = """    with jobs_lock:
        if job_id in jobs:
            jobs[job_id]["output_lines"].append(line)"""
append_new = """    with jobs_lock:
        if job_id in jobs:
            jobs[job_id]["output_lines"].append(line)
            if len(jobs[job_id]["output_lines"]) > MAX_LOG_LINES:
                jobs[job_id]["output_lines"] = jobs[job_id]["output_lines"][-MAX_LOG_LINES:]"""
code = code.replace(append_old, append_new)

# 7. Endpoint executor usage
code = re.sub(
    r't = threading\.Thread\(target=([\w_]+),\s*args=\((.*?)\),\s*daemon=True\)\s*t\.start\(\)',
    r'scan_executor.submit(\1, \2)',
    code
)

with open('app.py', 'w', encoding='utf-8') as f:
    f.write(code)

print("Patched app.py")
