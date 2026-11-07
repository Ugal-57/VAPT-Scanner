"""
Build the VAPT-Scanner-Distribution directory and ZIP.
Copies only the required runtime files, excludes secrets/test files/org images.
"""
import os, shutil, sys, zipfile

SRC = r"d:\VAPT SCANNER"
DIST_DIR = r"d:\VAPT-Scanner-Distribution"
ZIP_PATH = r"d:\VAPT-Scanner-Distribution.zip"

# Files/dirs to explicitly EXCLUDE from dist
EXCLUDE_FILES = {
    ".env",                     # real secrets
    "patch_app.py",
    "patch_f07.py",
    "patch_f07_followup.py",
    "audit_env.py",
    "test_download_auth.py",
    "test_f09_regression.py",
    "test_github.py",
    "test_pending.py",
    "test_results_route.py",
    "test_security.py",
    "sinks.txt",
    "opencode.json",
    "update_env_example.py",
    "build_dist.py",
}

EXCLUDE_DIRS = {
    ".git",
    "__pycache__",
    "data",
    "results",
    "reports",
    "logs",
    "uploads",
    "screenshots",
    ".venv",
    "venv",
    "env",
    "node_modules",
}

EXCLUDE_IMAGES = {
    "emblem.png",       # national emblem — org-specific
    "i4c_logo.webp",    # I4C logo — org-specific
}

EXCLUDE_EXTENSIONS = {".pyc", ".pyo", ".pyd"}

# Clean + recreate dist dir
if os.path.exists(DIST_DIR):
    shutil.rmtree(DIST_DIR)
os.makedirs(DIST_DIR)

copied = []
skipped = []

def should_skip(rel_path, fname, is_dir):
    parts = rel_path.replace("\\", "/").split("/")
    # Exclude entire directories
    for p in parts:
        if p in EXCLUDE_DIRS:
            return True
    if is_dir:
        return fname in EXCLUDE_DIRS
    # Exclude specific files
    if fname in EXCLUDE_FILES:
        return True
    if fname in EXCLUDE_IMAGES:
        return True
    ext = os.path.splitext(fname)[1].lower()
    if ext in EXCLUDE_EXTENSIONS:
        return True
    return False

for root, dirs, files in os.walk(SRC):
    # Prune excluded directories in-place
    dirs[:] = [d for d in dirs if not should_skip(
        os.path.relpath(os.path.join(root, d), SRC), d, True)]

    rel_root = os.path.relpath(root, SRC)
    dest_root = os.path.join(DIST_DIR, rel_root) if rel_root != "." else DIST_DIR

    for fname in files:
        rel_file = os.path.relpath(os.path.join(root, fname), SRC)
        if should_skip(rel_file, fname, False):
            skipped.append(rel_file)
            continue
        os.makedirs(dest_root, exist_ok=True)
        shutil.copy2(os.path.join(root, fname), os.path.join(dest_root, fname))
        copied.append(rel_file)

print(f"Copied {len(copied)} files to {DIST_DIR}")
print(f"Skipped {len(skipped)} files")
print("\nSkipped files:")
for s in sorted(skipped):
    print(f"  {s}")

# Create ZIP
print(f"\nCreating {ZIP_PATH}...")
with zipfile.ZipFile(ZIP_PATH, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(DIST_DIR):
        dirs[:] = [d for d in dirs]
        for fname in files:
            fpath = os.path.join(root, fname)
            arcname = os.path.relpath(fpath, os.path.dirname(DIST_DIR))
            zf.write(fpath, arcname)

print(f"ZIP created: {ZIP_PATH}")
print(f"ZIP size: {os.path.getsize(ZIP_PATH) / 1024:.1f} KB")

# Verify ZIP
print("\nVerifying ZIP contents...")
dangerous = []
with zipfile.ZipFile(ZIP_PATH, "r") as zf:
    names = zf.namelist()
    for n in names:
        base = os.path.basename(n)
        if base == ".env" and not base.endswith(".example"):
            dangerous.append(n)
        if base in ("emblem.png", "i4c_logo.webp"):
            dangerous.append(n)
        if base.endswith(".pyc"):
            dangerous.append(n)

    print(f"  Total entries: {len(names)}")
    print(f"  .env.example present: {any('.env.example' in n for n in names)}")
    print(f"  README.md present: {any('README.md' in n for n in names)}")
    print(f"  setup.sh present: {any('setup.sh' in n for n in names)}")
    print(f"  setup.ps1 present: {any('setup.ps1' in n for n in names)}")
    print(f"  Dockerfile present: {any('Dockerfile' in n for n in names)}")
    print(f"  .env present (BAD): {any(os.path.basename(n) == '.env' and not n.endswith('.example') for n in names)}")
    print(f"  Org images excluded: {not any(os.path.basename(n) in ('emblem.png','i4c_logo.webp') for n in names)}")

if dangerous:
    print("\nWARNING: Potentially dangerous files found in ZIP:")
    for d in dangerous:
        print(f"  {d}")
    sys.exit(1)
else:
    print("\nSECRET SCAN: No .env, org images, or .pyc files in ZIP. CLEAN.")
