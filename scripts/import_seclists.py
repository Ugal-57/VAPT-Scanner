#!/usr/bin/env python3
"""Import the approved local SecLists web-content profiles safely and repeatably."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

if __name__ == "__main__" and not __package__:
    from config_json import unique_fields
else:
    from scripts.config_json import unique_fields


DEFAULT_SOURCE = Path("/usr/share/seclists/Discovery/Web-Content")
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DESTINATION = PROJECT_ROOT / "data" / "wordlists"
DEFAULT_MANIFEST = Path(__file__).with_name("wordlist_profiles.json")

PROFILES = (
    ("raft-small-directories", "raft-small-directories.txt", "RAFT small directories", "directories"),
    ("raft-small-files", "raft-small-files.txt", "RAFT small files", "files"),
    ("common-api-endpoints", "common-api-endpoints-mazen160.txt", "Common API endpoints", "api"),
    ("raft-medium-directories", "raft-medium-directories.txt", "RAFT medium directories", "directories"),
    ("raft-medium-files", "raft-medium-files.txt", "RAFT medium files", "files"),
    ("raft-large-directories", "raft-large-directories.txt", "RAFT large directories", "directories"),
    ("raft-large-files", "raft-large-files.txt", "RAFT large files", "files"),
    ("raft-small-directories-lowercase", "raft-small-directories-lowercase.txt", "RAFT small directories (lowercase)", "directories"),
    ("raft-small-files-lowercase", "raft-small-files-lowercase.txt", "RAFT small files (lowercase)", "files"),
)


def inspect_wordlist(path):
    """Return verified metadata without accepting symlinks, binary, or non-UTF-8 files."""
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError("resource unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("must be a regular, non-symlink file")
    digest = hashlib.sha256()
    entries = 0
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(65536):
                if b"\x00" in chunk:
                    raise ValueError("contains NUL bytes")
                digest.update(chunk)
        with path.open("r", encoding="utf-8", newline=None) as handle:
            for line in handle:
                if line.strip():
                    entries += 1
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("not readable UTF-8 text") from exc
    return {"sha256": digest.hexdigest(), "file_size": info.st_size, "entry_count": entries}


def load_manifest(path):
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError("cannot read registry; check access and JSON format") from exc
    if (not isinstance(manifest, dict) or type(manifest.get("version")) is not int
            or manifest["version"] != 1 or not isinstance(manifest.get("profiles"), list)):
        raise ValueError("registry has an unsupported format")
    return manifest


def atomic_write_json(path, content):
    fd, temporary = tempfile.mkstemp(prefix=".wordlist_profiles.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(content, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def copy_without_overwrite(source, destination):
    """Copy through a private temporary file, then link into a new destination only."""
    fd, temporary = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as target, source.open("rb") as origin:
            shutil.copyfileobj(origin, target)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary, 0o644)
        os.link(temporary, destination)  # fails rather than overwriting on a race
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def build_profile(profile_id, filename, display_name, category, source_dir, metadata, *, enabled=True):
    return {
        "id": profile_id,
        "display_name": display_name,
        "description": f"SecLists {filename} web-content wordlist.",
        "category": category,
        "path": filename,
        "source": "seclists",
        "source_filename": filename,
        "source_directory": str(source_dir),
        "sha256": metadata["sha256"],
        "file_size": metadata["file_size"],
        "entry_count": metadata["entry_count"],
        "storage": "optional",
        "installation": "installed",
        "enabled": enabled,
    }


def run(source_dir, destination_dir, manifest_path, dry_run=False):
    source_dir = source_dir.resolve()
    destination_dir = destination_dir.resolve()
    try:
        manifest = load_manifest(manifest_path)
    except ValueError as exc:
        print(f"FAILED  {exc}", file=sys.stderr)
        return 1
    # Only new profiles default to enabled. Validate policy before copying anything.
    managed_ids = {row[0] for row in PROFILES}
    policy = {}
    for profile in manifest["profiles"]:
        if not isinstance(profile, dict) or not isinstance(profile.get("id"), str):
            print("FAILED  invalid registry profile", file=sys.stderr)
            return 1
        profile_id = profile["id"]
        # Legacy unrelated rows may omit enabled. Never coerce a supplied flag.
        check_enabled = profile_id in managed_ids or "enabled" in profile
        if profile_id in policy or (check_enabled and not isinstance(profile.get("enabled"), bool)):
            print("FAILED  expected unique profiles with boolean enabled flags", file=sys.stderr)
            return 1
        policy[profile_id] = profile.get("enabled")
    planned = []
    failures = []

    for profile_id, filename, display_name, category in PROFILES:
        source = source_dir / filename
        try:
            metadata = inspect_wordlist(source)
        except ValueError as exc:
            failures.append(f"{filename}: {exc}")
            continue
        destination = destination_dir / filename
        if destination.exists() or destination.is_symlink():
            try:
                destination_metadata = inspect_wordlist(destination)
                if destination_metadata["sha256"] != metadata["sha256"]:
                    failures.append(f"{filename}: destination exists with different contents; not overwritten")
                    continue
                action = "skipped"
            except ValueError as exc:
                failures.append(f"{filename}: existing destination is unsafe ({exc})")
                continue
        else:
            action = "copied"
        planned.append((profile_id, filename, display_name, category, source, destination, metadata, action))

    if failures:
        for item in failures:
            print(f"FAILED  {item}", file=sys.stderr)
        return 1
    if dry_run:
        for profile_id, filename, _display, _category, _source, _destination, metadata, action in planned:
            print(f"{action.upper():7} {profile_id}: {filename} ({metadata['file_size']} bytes, {metadata['entry_count']} entries)")
        return 0

    copied = []
    try:
        destination_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        for profile_id, filename, display_name, category, source, destination, metadata, action in planned:
            if action == "copied":
                copy_without_overwrite(source, destination)
                copied.append(destination)
            # Reinspect after copy/skip so registry never records unchecked data.
            checked = inspect_wordlist(destination)
            if checked["sha256"] != metadata["sha256"]:
                raise ValueError(f"{filename}: copied file checksum verification failed")
            replacement = build_profile(profile_id, filename, display_name, category, source_dir, checked,
                                        enabled=policy.get(profile_id, True))
            manifest["profiles"] = [profile for profile in manifest["profiles"] if profile.get("id") != profile_id]
            manifest["profiles"].append(replacement)
        atomic_write_json(manifest_path, manifest)
    except (OSError, ValueError):
        for path in copied:
            try:
                path.unlink()
            except OSError:
                pass
        print("FAILED  import aborted. Check resource integrity and write access.", file=sys.stderr)
        return 1

    for profile_id, filename, _display, _category, _source, _destination, metadata, action in planned:
        print(f"{action.upper():7} {profile_id}: {filename} ({metadata['file_size']} bytes, {metadata['entry_count']} entries)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--destination-dir", type=Path, default=DEFAULT_DESTINATION)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    return run(args.source_dir, args.destination_dir, args.manifest, args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
