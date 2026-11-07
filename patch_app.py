import re
import sys
import os

with open('app.py', 'r', encoding='utf-8') as f:
    code = f.read()

# 1. Imports and validation functions
imports = "from urllib.parse import urlparse\nfrom pathlib import Path"
code = code.replace("from urllib.parse import urlparse", imports)

val_funcs = """os.makedirs(RESULTS_DIR, exist_ok=True)

# --- Validation ---
def is_valid_domain(domain):
    if not domain or len(domain) > 253:
        return False
    return bool(re.match(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$", domain))

def is_valid_url(url):
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if parsed.scheme not in ["http", "https"]:
            return False
        if not parsed.hostname or not is_valid_domain(parsed.hostname):
            return False
        return True
    except Exception:
        return False

def is_safe_path(base_dir, target_path):
    try:
        base = Path(base_dir).resolve(strict=False)
        target = Path(target_path).resolve(strict=False)
        return target == base or base in target.parents
    except Exception:
        return False
"""
code = code.replace("os.makedirs(RESULTS_DIR, exist_ok=True)", val_funcs)

# 2. start_subdomain_scan
code = code.replace(
"""    # Basic sanitization
    if any(c in domain for c in [";", "&", "|", "$", "`", " "]):
        return jsonify({"error": "invalid domain"}), 400""",
"""    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid target domain."}), 400""")

# 3. start_dir_scan
code = code.replace(
"""    alive_file = (data or {}).get("alive_file", "").strip()

    if not alive_file:
        return jsonify({"error": "alive_file path is required"}), 400
    if not os.path.isfile(alive_file):
        return jsonify({"error": f"File not found: {alive_file}"}), 404""",
"""    alive_file = (data or {}).get("alive_file", "").strip()

    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid target domain."}), 400

    if not alive_file:
        return jsonify({"error": "alive_file path is required"}), 400
    if not is_safe_path(RESULTS_DIR, alive_file) or not os.path.isfile(alive_file):
        return jsonify({"error": "Invalid alive_file path."}), 400""")

# 4. start_common_dir_scan
code = code.replace(
"""    if not target_url and not alive_file:
        return jsonify({"error": "url or alive_file is required"}), 400
    if target_url and not target_url.startswith(("http://", "https://")):
        return jsonify({"error": "url must start with http:// or https://"}), 400
    if target_url and any(c in target_url for c in [";", "&", "|", "$", "`"]):
        return jsonify({"error": "invalid url"}), 400

    if not domain or domain == "unknown":
        # derive label from URL
        from urllib.parse import urlparse
        domain = urlparse(target_url).netloc or target_url""",
"""    if not target_url and not alive_file:
        return jsonify({"error": "url or alive_file is required"}), 400
    if target_url and not is_valid_url(target_url):
        return jsonify({"error": "Invalid URL."}), 400
    if alive_file and not is_safe_path(RESULTS_DIR, alive_file):
        return jsonify({"error": "Invalid alive_file path."}), 400

    if not domain or domain == "unknown":
        from urllib.parse import urlparse
        domain = urlparse(target_url).netloc or target_url
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid target domain."}), 400""")

# 5. gitdump (start and preview)
old_gitdump_val = """    if not git_head_url.startswith(("http://", "https://")):
        return jsonify({"error": "git_head_url must start with http:// or https://"}), 400
    if not git_head_url.endswith("/.git/HEAD"):
        return jsonify({"error": "git_head_url must be a discovered /.git/HEAD finding"}), 400
    if any(c in git_head_url for c in [";", "&", "|", "$", "`", "\\n"]):
        return jsonify({"error": "invalid url"}), 400

    base_url = git_head_url[: -len("/HEAD")]  # "<scheme>://<host>/.git"

    if not label:
        label = urlparse(git_head_url).netloc or "target" """

new_gitdump_val = """    if not is_valid_url(git_head_url) or not git_head_url.endswith("/.git/HEAD"):
        return jsonify({"error": "Invalid git_head_url."}), 400

    base_url = git_head_url[: -len("/HEAD")]

    if not label:
        label = urlparse(git_head_url).netloc or "target"
    if not is_valid_domain(label):
        return jsonify({"error": "Invalid label/domain."}), 400"""
code = code.replace(old_gitdump_val, new_gitdump_val)

old_gitdump_prev = """    if not git_head_url.startswith(("http://", "https://")):
        return jsonify({"error": "git_head_url must start with http:// or https://"}), 400
    if not git_head_url.endswith("/.git/HEAD"):
        return jsonify({"error": "git_head_url must be a discovered /.git/HEAD finding"}), 400
    if any(c in git_head_url for c in [";", "&", "|", "$", "`", "\\n"]):
        return jsonify({"error": "invalid url"}), 400

    if not label:
        label = urlparse(git_head_url).netloc or "target" """

new_gitdump_prev = """    if not is_valid_url(git_head_url) or not git_head_url.endswith("/.git/HEAD"):
        return jsonify({"error": "Invalid git_head_url."}), 400

    if not label:
        label = urlparse(git_head_url).netloc or "target"
    if not is_valid_domain(label):
        return jsonify({"error": "Invalid label/domain."}), 400"""
code = code.replace(old_gitdump_prev, new_gitdump_prev)

# 6. download
code = code.replace(
"""    # Security: ensure file is within RESULTS_DIR
    abs_path = os.path.realpath(filepath)
    if not abs_path.startswith(os.path.realpath(RESULTS_DIR)):
        return jsonify({"error": "access denied"}), 403""",
"""    # Security: ensure file is strictly within RESULTS_DIR
    if not is_safe_path(RESULTS_DIR, filepath):
        return jsonify({"error": "access denied"}), 403
    abs_path = os.path.realpath(filepath)""")

# 7. Defense in depth wrappers
code = code.replace(
"""    recon_path = os.path.join(RESULTS_DIR, recon_dir_name)""",
"""    recon_path = os.path.join(RESULTS_DIR, recon_dir_name)
    if not is_safe_path(RESULTS_DIR, recon_path):
        push_event(job_id, {"type": "output", "line": "[ERROR] Path traversal detected."})
        return""")

def replace_in_func(code, func_name, old_str, new_str):
    parts = code.split(func_name)
    if len(parts) == 2:
        parts[1] = parts[1].replace(old_str, new_str, 1)
        return parts[0] + func_name + parts[1]
    return code

code = replace_in_func(code, "def run_dirscan_script", 
    "    scan_dir = os.path.join(RESULTS_DIR, scan_id)",
    "    scan_dir = os.path.join(RESULTS_DIR, scan_id)\n    if not is_safe_path(RESULTS_DIR, scan_dir):\n        push_event(job_id, {\"type\": \"output\", \"line\": \"[ERROR] Path traversal detected.\"})\n        return")

code = replace_in_func(code, "def run_common_dirscan_script", 
    "    scan_dir = os.path.join(RESULTS_DIR, scan_id)",
    "    scan_dir = os.path.join(RESULTS_DIR, scan_id)\n    if not is_safe_path(RESULTS_DIR, scan_dir):\n        push_event(job_id, {\"type\": \"output\", \"line\": \"[ERROR] Path traversal detected.\"})\n        return")


code = code.replace(
"""    dump_path = os.path.join(GITDUMP_OUTPUT_DIR, dump_name)""",
"""    dump_path = os.path.join(GITDUMP_OUTPUT_DIR, dump_name)
    if not is_safe_path(GITDUMP_OUTPUT_DIR, dump_path):
        push_event(job_id, {"type": "output", "line": "[ERROR] Path traversal detected in dump_path."})
        return""")

# In git-dumper run_gitdump_job, unique_dump_path creates the dump_name string using f"{dump_name}_{ts}"
code = code.replace(
"""def unique_dump_path(base_dir, dump_name):
    \"\"\"Avoid clobbering an existing dump for the same target.\"\"\"
    candidate = os.path.join(base_dir, dump_name)
    if not os.path.exists(candidate):
        return candidate
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(base_dir, f"{dump_name}_{ts}")""",
"""def unique_dump_path(base_dir, dump_name):
    \"\"\"Avoid clobbering an existing dump for the same target.\"\"\"
    candidate = os.path.join(base_dir, dump_name)
    if not is_safe_path(base_dir, candidate):
        raise Exception("Path traversal detected")
    if not os.path.exists(candidate):
        return candidate
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    candidate_ts = os.path.join(base_dir, f"{dump_name}_{ts}")
    if not is_safe_path(base_dir, candidate_ts):
        raise Exception("Path traversal detected")
    return candidate_ts""")

with open('app.py', 'w', encoding='utf-8') as f:
    f.write(code)

print("Patch applied.")
