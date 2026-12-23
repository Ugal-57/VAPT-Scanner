#!/usr/bin/env python3
"""
VAPT Web Application Backend
Flask server wrapping subdomain_finder.sh and dir_search.sh
with real-time SSE streaming and job management.
"""

import ipaddress
from contextlib import contextmanager
from functools import lru_cache, wraps
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import concurrent.futures
import uuid
import json
import time
from datetime import datetime
from urllib.parse import urlparse
from pathlib import Path
import signal
import sys
import hmac
import logging
import hashlib
import math
import queue
import xml.etree.ElementTree as ET
from flask import Flask, request, jsonify, render_template, Response, send_file
from flask_cors import CORS
from werkzeug.exceptions import BadRequest, HTTPException, UnsupportedMediaType
from scripts.config_json import unique_fields
from ip_pinning_proxy import PinningProxyServer

try:
    import yaml
except ImportError:  # Docker installs PyYAML; keep the app importable for old local installs.
    yaml = None

from privacy_log import event_logger, log_event, protect_framework_logs

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = event_logger()

app = Flask(__name__)
protect_framework_logs(app, logger)

cors_origins_env = os.environ.get("CORS_ORIGINS", "")
cors_origins = [o.strip() for o in cors_origins_env.split(",")] if cors_origins_env else []
if cors_origins:
    CORS(app, resources={r"/api/*": {"origins": cors_origins}})
    
@app.before_request
def require_api_token():
    # Only protect /api/ routes
    if not request.path.startswith("/api/"):
        return
    
    # Allow OPTIONS for CORS preflight
    if request.method == "OPTIONS":
        return

    expected_token = os.environ.get("SCANNER_API_TOKEN")
    if not expected_token:
        log_event(logger, logging.ERROR, "configuration_error")
        return jsonify({"error": "Server is misconfigured (missing API token)"}), 500
        
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        log_event(logger, logging.WARNING, "authorization_rejected")
        return jsonify({"error": "Unauthorized"}), 401
        
    provided_token = auth_header[7:].strip()
    
    # Constant-time comparison
    if not hmac.compare_digest(provided_token.encode('utf-8'), expected_token.encode('utf-8')):
        log_event(logger, logging.WARNING, "authorization_rejected")
        return jsonify({"error": "Unauthorized"}), 401

from reporting import reporting
app.register_blueprint(reporting)
from asset_view import asset_view, save_snapshot
app.register_blueprint(asset_view)

# --- Graceful Shutdown ---
def sigterm_handler(signum, frame):
    log_event(logger, logging.INFO, "application_stop")
    # Add any cleanup logic here
    sys.exit(0)

signal.signal(signal.SIGTERM, sigterm_handler)

# --- Paths ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.join(BASE_DIR, "scripts")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)
app.config["ASSET_VIEW_DIR"] = os.path.join(RESULTS_DIR, "asset_view")

# Directory Scanner wordlists are registry-managed.  Profile paths are always
# relative to this root; browser/API callers never provide filesystem paths.
WORDLIST_ROOT = os.path.join(BASE_DIR, "scripts")
WORDLIST_MANIFEST = os.path.join(WORDLIST_ROOT, "wordlist_profiles.json")
# Optional profiles live on the existing persistent Docker mount.  The local
# checkout uses data/wordlists; the container mount point is /app/wordlists.
_container_wordlist_root = os.path.join(BASE_DIR, "wordlists")
OPTIONAL_WORDLIST_ROOT = os.environ.get(
    "WORDLIST_OPTIONAL_ROOT",
    _container_wordlist_root if os.path.isdir(_container_wordlist_root)
    else os.path.join(BASE_DIR, "data", "wordlists"),
)
DEFAULT_WORDLIST_PROFILE_IDS = ("common",)


def _bounded_int_env(name, default, minimum, maximum):
    try:
        return min(max(int(os.environ.get(name, default)), minimum), maximum)
    except (TypeError, ValueError):
        return default


WORDLIST_MAX_FILE_BYTES = _bounded_int_env("WORDLIST_MAX_FILE_BYTES", 5 * 1024 * 1024, 1, 100 * 1024 * 1024)
WORDLIST_MAX_COMBINED_BYTES = _bounded_int_env("WORDLIST_MAX_COMBINED_BYTES", 10 * 1024 * 1024, 1, 500 * 1024 * 1024)
WORDLIST_MAX_ENTRIES = _bounded_int_env("WORDLIST_MAX_ENTRIES", 100000, 1, 1000000)


class _WordlistError(str):
    """Preserve diagnostic strings for existing tuple consumers, with a stable public code."""

    def __new__(cls, message, code):
        error = super().__new__(cls, message)
        error.code = code
        return error


def _wordlist_error(message, code="invalid"):
    return None, _WordlistError(message, code)


_CONFIG_ERRORS = {
    "registry_missing": "Cannot load wordlist profiles. Ask an administrator to check the registry.",
    "registry_invalid": "Invalid wordlist configuration. Ask an administrator to check the registry format and metadata.",
    "registry_failure": "Cannot verify wordlists. Reload and contact an administrator if this continues.",
    "temporary": "Cannot read the wordlist configuration. Retry or ask an administrator to check access.",
    "missing": "Wordlist profile not found. Reload and select a listed profile.",
    "disabled": "Wordlist profile disabled. Select an enabled profile.",
    "unavailable": "Wordlist unavailable. Select another profile or ask an administrator to check installation.",
    "invalid": "Wordlist validation failed. Ask an administrator to verify the file and registry entry.",
    "selection": "Invalid wordlist selection. Select fewer profiles using registered IDs.",
    "preparation": "Cannot prepare wordlists. Retry or ask an administrator to check storage and access.",
}


def _configuration_error(code, status=400):
    # Keep the historical single-field JSON body for existing clients.
    return jsonify(error=_CONFIG_ERRORS[code]), status, {"X-Configuration-Error": code}


def _profile_error_code(error):
    return error.code if isinstance(error, _WordlistError) else "invalid"


def _load_wordlist_manifest():
    """Load and minimally validate the registry manifest without exposing paths."""
    try:
        with open(WORDLIST_MANIFEST, encoding="utf-8") as fh:
            manifest = json.load(fh, object_pairs_hook=unique_fields)
    except FileNotFoundError:
        return _wordlist_error(_CONFIG_ERRORS["registry_missing"], "registry_missing")
    except OSError:
        return _wordlist_error(_CONFIG_ERRORS["temporary"], "temporary")
    except (ValueError, RecursionError):
        return _wordlist_error(_CONFIG_ERRORS["registry_invalid"], "registry_invalid")
    if not isinstance(manifest, dict):
        return _wordlist_error("wordlist registry has an invalid profiles list", "registry_invalid")
    version = manifest.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        return _wordlist_error("wordlist registry has an invalid version", "registry_invalid")
    if version != 1:
        return _wordlist_error("wordlist registry has an unsupported version", "registry_invalid")
    if not isinstance(manifest.get("profiles"), list):
        return _wordlist_error("wordlist registry has an invalid profiles list", "registry_invalid")

    profiles = {}
    required = {"id", "display_name", "description", "category", "path", "source", "sha256", "entry_count", "enabled"}
    for profile in manifest["profiles"]:
        if not isinstance(profile, dict) or not required.issubset(profile):
            return _wordlist_error("wordlist registry contains an invalid profile", "registry_invalid")
        profile_id = profile["id"]
        if not isinstance(profile_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", profile_id):
            return _wordlist_error("wordlist registry contains an invalid profile id", "registry_invalid")
        if profile_id in profiles:
            return _wordlist_error("wordlist registry contains duplicate profile ids", "registry_invalid")
        string_metadata = ("display_name", "description", "category", "path", "source", "sha256")
        if (not all(isinstance(profile[field], str) and profile[field] for field in string_metadata)
                or not isinstance(profile["enabled"], bool)
                or isinstance(profile["entry_count"], bool)
                or not isinstance(profile["entry_count"], int)
                or profile["entry_count"] < 0):
            return _wordlist_error("wordlist registry contains invalid profile metadata", "registry_invalid")
        storage = profile.get("storage", "builtin")
        installation = profile.get("installation", "built-in" if storage == "builtin" else "installed")
        if storage not in ("builtin", "optional") or installation not in ("built-in", "installed", "unavailable"):
            return _wordlist_error("wordlist registry contains invalid installation metadata", "registry_invalid")
        if storage == "builtin" and installation != "built-in":
            return _wordlist_error("wordlist registry contains invalid installation metadata", "registry_invalid")
        if storage == "optional" and installation == "built-in":
            return _wordlist_error("wordlist registry contains invalid installation metadata", "registry_invalid")
        if "\x00" in profile["path"] or not re.fullmatch(r"[a-fA-F0-9]{64}", profile["sha256"]):
            return _wordlist_error("wordlist registry contains an invalid profile path or integrity hash", "registry_invalid")
        normalized = dict(profile)
        normalized["storage"] = storage
        normalized["installation"] = installation
        profiles[profile_id] = normalized
    return profiles, ""


def _inspect_registered_wordlist(profile):
    """Resolve one manifest profile to a regular text file under the managed root."""
    relative_path = profile.get("path")
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        return _wordlist_error("wordlist profile has an invalid path")
    try:
        root_path = WORDLIST_ROOT if profile.get("storage") == "builtin" else OPTIONAL_WORDLIST_ROOT
        root = Path(root_path).resolve(strict=True)
        relative = Path(relative_path)
        if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
            return _wordlist_error("wordlist profile path is not allowed")
        unresolved_candidate = root / relative
        if unresolved_candidate.is_symlink():
            return _wordlist_error("wordlist profile symlink escapes or is not allowed")
        candidate = unresolved_candidate.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError):
        return _wordlist_error("wordlist file is missing", "unavailable")
    except OSError:
        return _wordlist_error("wordlist file is unavailable", "temporary")
    if candidate == root or root not in candidate.parents:
        return _wordlist_error("wordlist profile escapes the managed root")
    if not candidate.is_file():
        return _wordlist_error("wordlist profile is not a regular file")
    if candidate.suffix.lower() != ".txt":
        return _wordlist_error("wordlist profile is not a text file")
    try:
        size = candidate.stat().st_size
        if size > WORDLIST_MAX_FILE_BYTES:
            return _wordlist_error("wordlist file exceeds the configured size limit")
    except OSError:
        return _wordlist_error("wordlist file is unavailable", "temporary")
    return {"profile": profile, "path": str(candidate), "size": size}, ""


def _validate_wordlist_content(item, *, propagate_io_errors=False):
    """Verify text, SHA-256 and declared non-empty entry count without loading it all."""
    profile = item["profile"]
    try:
        hasher = hashlib.sha256()
        with open(item["path"], "rb") as fh:
            while chunk := fh.read(65536):
                if b"\x00" in chunk:
                    return _wordlist_error("wordlist file is not text")
                hasher.update(chunk)
        entry_count = 0
        with open(item["path"], encoding="utf-8", newline=None) as fh:
            for line in fh:
                if line.strip():
                    entry_count += 1
        if not hmac.compare_digest(hasher.hexdigest(), profile["sha256"].lower()):
            return _wordlist_error("wordlist integrity check failed")
        if entry_count != profile["entry_count"]:
            return _wordlist_error("wordlist entry count does not match registry metadata")
    except (OSError, UnicodeDecodeError) as exc:
        if isinstance(exc, OSError):
            if propagate_io_errors:
                raise
            return _wordlist_error("wordlist file is unavailable", "temporary")
        return _wordlist_error("wordlist file is not valid UTF-8 text")
    return item, ""


def resolve_wordlist_profiles(profile_ids=None):
    """Resolve enabled allowlisted profile IDs; no raw path input is accepted."""
    if profile_ids is None or profile_ids == []:
        profile_ids = list(DEFAULT_WORDLIST_PROFILE_IDS)
    if not isinstance(profile_ids, list) or not all(isinstance(item, str) for item in profile_ids):
        return _wordlist_error("wordlist_profiles must be a list of profile IDs", "selection")
    if not profile_ids:
        profile_ids = list(DEFAULT_WORDLIST_PROFILE_IDS)
    if len(profile_ids) > 32:
        return _wordlist_error("too many wordlist profiles requested", "selection")

    profiles, error = _load_wordlist_manifest()
    if error:
        return None, error
    inspected = []
    seen_ids = set()
    for profile_id in profile_ids:
        if profile_id in seen_ids:
            continue
        seen_ids.add(profile_id)
        profile = profiles.get(profile_id)
        if not profile:
            return _wordlist_error(f"unknown wordlist profile: {profile_id}", "missing")
        if profile["installation"] != "installed" and profile["installation"] != "built-in":
            return _wordlist_error(f"wordlist profile is unavailable: {profile_id}", "unavailable")
        if not profile["enabled"]:
            return _wordlist_error(f"wordlist profile is disabled: {profile_id}", "disabled")
        item, error = _inspect_registered_wordlist(profile)
        if error:
            return None, error
        inspected.append(item)
    combined_size = sum(item["size"] for item in inspected)
    if combined_size > WORDLIST_MAX_COMBINED_BYTES:
        return _wordlist_error("selected wordlists exceed the configured combined size limit", "selection")
    resolved = []
    for item in inspected:
        item, error = _validate_wordlist_content(item)
        if error:
            return None, error
        resolved.append(item)
    return resolved, ""


@lru_cache(maxsize=128)
def _dashboard_content_valid(path, sha256, entry_count, file_identity):
    """Cache only a verdict. File identity invalidates it on edits or replacement."""
    item = {"path": path, "profile": {"sha256": sha256, "entry_count": entry_count}}
    # lru_cache stores returned verdicts only. Let transient I/O errors escape.
    _, error = _validate_wordlist_content(item, propagate_io_errors=True)
    return not error


def _wordlist_dashboard_status(profile):
    """Check one configured resource independently of scan-time validation."""
    if profile["installation"] == "unavailable":
        return "unavailable", "unavailable"
    try:
        item, error = _inspect_registered_wordlist(profile)
        if error:
            code = _profile_error_code(error)
            return ("invalid" if code == "invalid" else "unavailable"), code
        if not profile["entry_count"]:
            return "invalid", "invalid"
        info = os.stat(item["path"])
        identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        valid = _dashboard_content_valid(item["path"], profile["sha256"], profile["entry_count"], identity)
    except FileNotFoundError:
        return "unavailable", "unavailable"
    except OSError:
        return "unavailable", "temporary"
    return ("available", None) if valid else ("invalid", "invalid")


def _public_label(value, fallback=""):
    """Display fields are single-line labels, never arbitrary nested metadata."""
    if not isinstance(value, str) or len(value) > 256 or not value.isprintable() or value.startswith(("{", "[")):
        return fallback
    token = os.environ.get("SCANNER_API_TOKEN")
    if (token and token in value) or re.search(
            r"[/\\]|bearer\s|(?:token|password)\s*[:=]|traceback|permissionerror|runtimeerror|\[errno ",
            value, re.IGNORECASE):
        return fallback
    return value


def public_wordlist_profile(profile):
    """Return profile metadata suitable for API responses; omit filesystem paths."""
    availability, issue = _wordlist_dashboard_status(profile)
    return {
        "id": _public_label(profile["id"]),
        "display_name": _public_label(profile["display_name"]),
        "description": _public_label(profile["description"]),
        "category": _public_label(profile["category"]),
        "source": _public_label(profile["source"]),
        "sha256": profile.get("sha256", ""),
        "entry_count": profile["entry_count"],
        "enabled": profile["enabled"],
        "installation": profile["installation"],
        "installed": availability == "available",
        "availability": availability,
        **({"issue": issue} if issue else {}),
    }


def merge_wordlist_profiles(profile_ids, output_dir):
    """Create a deterministic, de-duplicated job-local wordlist from registry IDs."""
    resolved, error = resolve_wordlist_profiles(profile_ids)
    if error:
        return None, error
    output_created = False
    merge_completed = False
    try:
        output_root = Path(output_dir).resolve(strict=True)
        if not output_root.is_dir():
            return _wordlist_error("job wordlist output directory is unavailable", "preparation")
        output_path = output_root / "merged_wordlist.txt"
        if not is_safe_path(str(output_root), str(output_path)):
            return _wordlist_error("job wordlist output path is unsafe", "preparation")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        output_fd = os.open(str(output_path), flags, 0o600)
        output_created = True
        os.fchmod(output_fd, 0o600)
        output_file = os.fdopen(output_fd, "w", encoding="utf-8", newline="\n")
        total_output_bytes = 0
        entry_count = 0
        seen_entries = set()
        contributors = []
        try:
            for item in resolved:
                # Revalidate before use so a modified registry file cannot be
                # silently consumed after initial profile resolution.
                _validated, validation_error = _validate_wordlist_content(item)
                if validation_error:
                    return None, validation_error
                added = 0
                with open(item["path"], encoding="utf-8", newline=None) as wordlist_file:
                    for line in wordlist_file:
                        entry = line.strip()
                        if not entry or entry in seen_entries:
                            continue
                        if entry_count >= WORDLIST_MAX_ENTRIES:
                            return _wordlist_error("merged wordlist exceeds the configured entry limit", "selection")
                        encoded_entry = (entry + "\n").encode("utf-8")
                        if total_output_bytes + len(encoded_entry) > WORDLIST_MAX_FILE_BYTES:
                            return _wordlist_error("merged wordlist exceeds the configured size limit", "selection")
                        if total_output_bytes + len(encoded_entry) > WORDLIST_MAX_COMBINED_BYTES:
                            return _wordlist_error("merged wordlist exceeds the configured combined size limit", "selection")
                        seen_entries.add(entry)
                        output_file.write(entry + "\n")
                        total_output_bytes += len(encoded_entry)
                        entry_count += 1
                        added += 1
                contributors.append({"id": item["profile"]["id"], "entry_count": added})
        finally:
            output_file.close()
        if not entry_count:
            return _wordlist_error("merged wordlist contains no entries")
        merge_completed = True
    except (OSError, UnicodeDecodeError):
        return _wordlist_error("could not create job wordlist. Retry or ask an administrator to check access.", "preparation")
    finally:
        # A failed merge must not leave a partial list for a later job to use.
        # It is safe to unlink because O_EXCL proves this invocation created it.
        if output_created and not merge_completed:
            try:
                os.unlink(output_path)
            except OSError:
                pass
    return {"path": str(output_path), "entry_count": entry_count, "profiles": contributors}, ""

# --- Validation ---
def is_valid_domain(domain):
    if not domain or len(domain) > 253:
        return False
    return bool(re.match(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$", domain))

def is_valid_url(url):
    """
    Return True for http/https URLs whose host is either a valid domain
    name or a valid IPv4 address (with an optional port).

    NOTE: This function is called by /api/scan/common-dirs only.
    The /api/gitdump/* endpoints use their own inline validation and
    do NOT call this function — gitdump behaviour is therefore unchanged
    by this extension.
    """
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ["http", "https"]:
            return False
        if not parsed.hostname:
            return False

        # Determine whether the host is IP-shaped.
        # If it is, ONLY pass it through is_valid_ip_target() — do NOT fall
        # through to is_valid_domain(), which would otherwise accept any
        # IP-octet string (including ones with invalid ports) because the
        # domain regex matches numeric dot-separated labels.
        try:
            import ipaddress as _ipa
            _ipa.ip_address(parsed.hostname)
            host_is_ip = True
        except ValueError:
            host_is_ip = False

        if host_is_ip:
            return is_valid_ip_target(url)

        # Accept domain-based URLs
        return is_valid_domain(parsed.hostname)
    except Exception:
        return False


def normalize_sensitive_target_url(value):
    """Normalize one Sensitive File Scan target without changing its host."""
    target = str(value or "").strip()
    if not target:
        return "", "target_url is required"
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target) and not re.match(r"^https?://", target, re.I):
        return "", "Invalid target_url. Use a hostname, IPv4 address, or HTTP/HTTPS URL."
    if not re.match(r"^https?://", target, re.I):
        target = "http://" + target
    if not is_valid_url(target):
        return "", "Invalid target_url. Use a hostname, IPv4 address, or HTTP/HTTPS URL."
    return target.rstrip("/"), ""

def is_safe_path(base_dir, target_path):
    try:
        base = Path(base_dir).resolve(strict=False)
        target = Path(target_path).resolve(strict=False)
        return target == base or base in target.parents
    except Exception:
        return False


def is_valid_ip_target(target: str) -> bool:
    """
    Return True if *target* is a syntactically valid IPv4 address
    (bare) or an http/https URL whose host is a syntactically valid
    IPv4 address with an optional valid port.

    This is a format-only check.  Whether the address is a safe scan
    target (e.g. not loopback) is enforced separately by
    is_safe_scan_target_ip().

    Rejects:
      - IPv6  (documented limitation — shell bracketing not verified)
      - CIDR notation
      - Hostnames / domain names
      - Malformed octets
      - Ports outside 1-65535
    """
    if not target:
        return False
    target = target.strip()

    # Case 1: bare IPv4 address  (e.g. '10.10.10.10')
    try:
        addr = ipaddress.ip_address(target)
        return addr.version == 4
    except ValueError:
        pass

    # Case 2: http(s)://IPv4[:port][/path]  (e.g. 'http://10.10.10.10:8080')
    try:
        parsed = urlparse(target)
        if parsed.scheme not in ('http', 'https'):
            return False
        host = parsed.hostname  # urlparse lowercases and strips port
        if not host:
            return False
        # urlparse puts path CIDR components in path, not hostname,
        # but guard explicitly anyway.
        if '/' in host:
            return False
        addr = ipaddress.ip_address(host)
        if addr.version != 4:
            return False
        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            return False
        return True
    except ValueError:
        return False


def is_safe_scan_target_ip(ip: str):
    """
    Return (True, "") if *ip* is acceptable as a discovery/scan target,
    or (False, reason) if it must be rejected.

    Rejected categories (RFC / IANA special-use address registries):
      Loopback       127.0.0.0/8     — local machine only
      Unspecified    0.0.0.0         — invalid destination
      Multicast      224.0.0.0/4     — group addresses, not hosts
      Link-local     169.254.0.0/16  — APIPA / auto-configuration
      Reserved       240.0.0.0/4     — future use (Class E)

    Explicitly ALLOWED (CTF / VPN lab use cases):
      Private        10.0.0.0/8      — HTB / THM VPN range
                     172.16.0.0/12
                     192.168.0.0/16
      Public routable addresses

    The check uses ipaddress.IPv4Address attribute flags and does NOT
    use .is_private, so private ranges remain allowed.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, "Not a valid IPv4 address"

    if addr.version != 4:
        return False, "Only IPv4 is supported in this version"
    if addr.is_loopback:
        return False, "Loopback addresses (127.x.x.x) are not valid scan targets"
    if addr.is_unspecified:
        return False, "The unspecified address (0.0.0.0) is not a valid scan target"
    if addr.is_multicast:
        return False, "Multicast addresses (224.x.x.x) are not valid scan targets"
    if addr.is_link_local:
        return False, "Link-local addresses (169.254.x.x) are not valid scan targets"
    if addr.is_reserved:
        return False, "Reserved addresses are not valid scan targets"

    return True, ""


# --- Git-Dumper config ---
# NOTE: dumps are ONLY ever triggered by an explicit, per-target confirmation
# from the UI (see /api/gitdump/start). This is intentionally NOT wired to
# fire automatically when a directory scan finds an exposed /.git/HEAD —
# a human has to review the finding and click "Dump" for that specific
# target. Only run this against hosts you are explicitly authorized to test.
GITDUMP_OUTPUT_DIR = os.environ.get("GITDUMP_OUTPUT_DIR", os.path.join(BASE_DIR, "reports"))

# --- In-memory job store ---
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", 2))
MAX_PENDING_SCANS = int(os.environ.get("MAX_PENDING_SCANS", 10))
MAX_JOB_RETENTION = int(os.environ.get("MAX_JOB_RETENTION", 50))
MAX_LOG_LINES = int(os.environ.get("MAX_LOG_LINES", 2000))
MAX_SCAN_DURATION = int(os.environ.get("MAX_SCAN_DURATION", 1800))


def effective_cpu_count():
    """Return CPUs available to this runtime, honoring cgroup quota/cpuset."""
    host = os.cpu_count() or 1
    limits = [host]
    for path in ("/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/cpu/cpu.cfs_quota_us"):
        try:
            raw = open(path, encoding="ascii").read().strip().split()
            if path.endswith("cpu.max"):
                quota, period = raw[0], int(raw[1])
                if quota != "max" and int(quota) > 0 and period > 0:
                    limits.append(max(1, math.ceil(int(quota) / period)))
            else:
                period = int(open("/sys/fs/cgroup/cpu/cpu.cfs_period_us", encoding="ascii").read().strip())
                if int(raw[0]) > 0 and period > 0:
                    limits.append(max(1, math.ceil(int(raw[0]) / period)))
            break
        except (OSError, ValueError, IndexError):
            continue
    for path in ("/sys/fs/cgroup/cpuset.cpus.effective", "/sys/fs/cgroup/cpuset/cpuset.cpus"):
        try:
            value = open(path, encoding="ascii").read().strip()
            if value:
                count = 0
                for part in value.split(","):
                    bounds = part.split("-")
                    count += int(bounds[-1]) - int(bounds[0]) + 1
                if count > 0:
                    limits.append(count)
            break
        except (OSError, ValueError, IndexError):
            continue
    return max(1, min(limits))


def ffuf_thread_count():
    """Bound FFUF concurrency using effective CPUs, not host CPU count."""
    try:
        multiplier = min(max(int(os.environ.get("FFUF_THREADS_PER_CPU", os.environ.get("THREAD_MULTIPLIER", "10"))), 1), 50)
    except ValueError:
        multiplier = 10
    try:
        maximum = min(max(int(os.environ.get("FFUF_THREADS_MAX", os.environ.get("MAX_THREADS", "50"))), 1), 250)
    except ValueError:
        maximum = 50
    return min(maximum, max(1, effective_cpu_count() * multiplier))

# Nmap integration is deliberately allowlisted.  The scanner never accepts
# arbitrary Nmap arguments or NSE expressions from the browser.
NMAP_SCRIPT_DIRS = [
    os.environ.get("NMAP_SCRIPT_DIR", ""),
    "/usr/share/nmap/scripts",
    "/usr/local/share/nmap/scripts",
]
NMAP_QUICK_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,2049,2375,3000,3306,3389,5000,5432,5900,6379,8000,8080,8443,9200,27017"
NMAP_FORBIDDEN_CATEGORIES = {"brute", "exploit", "dos", "fuzzer", "intrusive"}


def _nmap_duration_env(name, default):
    value = os.environ.get(name, default)
    return value if re.fullmatch(r"[1-9][0-9]*(?:s|m|h|ms)", str(value)) else default


def _nmap_number_env(name, default, minimum, maximum):
    try:
        return min(max(int(os.environ.get(name, default)), minimum), maximum)
    except (TypeError, ValueError):
        return default


NMAP_SCRIPT_TIMEOUT = _nmap_duration_env("NMAP_SCRIPT_TIMEOUT", "60s")
NMAP_HOST_TIMEOUT = _nmap_duration_env("NMAP_HOST_TIMEOUT", "300s")
NMAP_APP_TIMEOUT = _nmap_number_env("NMAP_APP_TIMEOUT", 900, 30, 86400)
NMAP_TERM_GRACE_SECONDS = _nmap_number_env("NMAP_TERM_GRACE_SECONDS", 2, 0, 30)
NMAP_SCRIPT_RECOMMENDATIONS = {
    "http": ["http-title", "http-server-header"],
    "https": ["ssl-cert", "http-title", "http-server-header"],
    "ssh": ["ssh-hostkey"],
    "smb": ["smb-os-discovery"],
}
NMAP_VULN_SCRIPT_RECOMMENDATIONS = {
    "http": ["http-vuln-cve2017-5638"],
    "https": ["ssl-ccs-injection", "ssl-dh-params", "ssl-heartbleed", "ssl-poodle"],
    "smb": ["smb-vuln-ms17-010"],
}
NMAP_PROFILES = {
    "quick": {"label": "Quick Port Scan", "description": "Common TCP ports using TCP connect scanning."},
    "full": {"label": "Full TCP Port Scan", "description": "All TCP ports using TCP connect scanning."},
    "service": {"label": "Service Detection", "description": "Selected TCP ports with service/version detection."},
}


def effective_nmap_ports(scan_profile, requested_ports):
    """Return the exact port expression Nmap receives and its UI-safe label."""
    if scan_profile == "full":
        return "-", "1–65535 TCP (Full Port Range)"
    port_value, error = validate_nmap_ports(requested_ports)
    if error:
        return None, error
    if requested_ports in (None, "", "quick"):
        return port_value, f"{len(NMAP_QUICK_PORTS.split(','))} Common TCP Ports (Profile Default)"
    return port_value, port_value
NMAP_NSE_PROFILES = {
    "none": {"label": "No NSE", "description": "Port and service discovery only."},
    "safe": {"label": "Safe Discovery", "description": "Explicit service-aware discovery scripts."},
    "default": {"label": "Default NSE", "description": "Nmap's default category, limited to matching services."},
    "vuln": {"label": "Vulnerability Assessment", "description": "Curated service-aware vulnerability scripts with bounded execution."},
    "custom": {"label": "Custom Script Selection", "description": "Explicit installed, non-intrusive scripts only."},
}

# Nuclei is intentionally policy-driven.  Browser input can select a profile,
# targets and bounded tuning values, but never arbitrary CLI arguments.
NUCLEI_BINARY = os.environ.get("NUCLEI_BINARY", "nuclei")
NUCLEI_OFFICIAL_TEMPLATES_DIR = os.environ.get("NUCLEI_OFFICIAL_TEMPLATES_DIR", "/app/nuclei-official")
NUCLEI_CUSTOM_TEMPLATES_DIR = os.environ.get("NUCLEI_CUSTOM_TEMPLATES_DIR", os.path.join(BASE_DIR, "nuclei-data", "custom"))
NUCLEI_METADATA_DIR = os.environ.get("NUCLEI_METADATA_DIR", os.path.join(BASE_DIR, "nuclei-data", "meta"))
NUCLEI_TEMPLATES_REF = os.environ.get("NUCLEI_TEMPLATES_REF", "v10.5.1")
NUCLEI_MAX_TARGETS = _nmap_number_env("NUCLEI_MAX_TARGETS", 25, 1, 100)
NUCLEI_RATE_LIMIT = _nmap_number_env("NUCLEI_RATE_LIMIT", 5, 1, 100)
NUCLEI_CONCURRENCY = _nmap_number_env("NUCLEI_CONCURRENCY", 5, 1, 50)
NUCLEI_BULK_SIZE = _nmap_number_env("NUCLEI_BULK_SIZE", 5, 1, 50)
NUCLEI_REQUEST_TIMEOUT = _nmap_number_env("NUCLEI_REQUEST_TIMEOUT", 8, 1, 120)
NUCLEI_RETRIES = _nmap_number_env("NUCLEI_RETRIES", 1, 0, 3)
NUCLEI_APP_TIMEOUT = _nmap_number_env("NUCLEI_APP_TIMEOUT", 900, 30, 86400)
NUCLEI_STAGE_TIMEOUT = _nmap_number_env("NUCLEI_STAGE_TIMEOUT", 300, 10, 3600)
NUCLEI_VALIDATION_BATCH_SIZE = _nmap_number_env("NUCLEI_VALIDATION_BATCH_SIZE", 50, 1, 200)
NUCLEI_VALIDATION_TIMEOUT = _nmap_number_env("NUCLEI_VALIDATION_TIMEOUT", 30, 5, 120)
NUCLEI_UPLOAD_MAX_BYTES = _nmap_number_env("NUCLEI_UPLOAD_MAX_BYTES", 512 * 1024, 1024, 5 * 1024 * 1024)
NUCLEI_DANGEROUS_TAGS = {"dos", "brute", "bruteforce", "brute-force", "fuzz", "fuzzing", "intrusive", "destructive", "code", "javascript", "headless", "oast", "interactsh", "workflow"}
# These are deliberately small, explicit policy sets.  Operators may extend
# them through environment configuration, but a broad repository tag is never
# treated as an allowlist by itself.
def _nuclei_csv_env(name, default):
    return {x.strip().lower() for x in os.environ.get(name, default).split(",") if x.strip()}


NUCLEI_BASIC_ALLOWLIST = _nuclei_csv_env(
    "NUCLEI_BASIC_ALLOWLIST",
    "http-missing-security-headers,http-security-headers,http-methods,http-trace,http-cors,exposed-panel,exposed-panels",
)
NUCLEI_WEB_ALLOWLIST = _nuclei_csv_env(
    "NUCLEI_WEB_ALLOWLIST",
    "http-missing-security-headers,http-security-headers,http-methods,http-trace,http-cors,xss,sqli,csrf",
)
NUCLEI_WEB_QUICK_BUDGET = _nmap_number_env("NUCLEI_WEB_QUICK_BUDGET", 25, 1, 500)
NUCLEI_WEB_STANDARD_BUDGET = _nmap_number_env("NUCLEI_WEB_STANDARD_BUDGET", 100, 1, 1000)
NUCLEI_WEB_THOROUGH_BUDGET = _nmap_number_env("NUCLEI_WEB_THOROUGH_BUDGET", 300, 1, 3000)
NUCLEI_PROFILES = {
    "full": {"label": "Full Automated Assessment", "categories": ["basic", "cve", "web", "custom"], "web_budget": NUCLEI_WEB_STANDARD_BUDGET, "web_stage_timeout": 300},
    "basic": {"label": "Basic Security Checks", "categories": ["basic"]},
    "cve": {"label": "CVE Assessment", "categories": ["cve"]},
    "web_quick": {"label": "Quick Web Assessment", "categories": ["web"], "web_budget": NUCLEI_WEB_QUICK_BUDGET, "web_stage_timeout": 120},
    "web": {"label": "Standard Web Assessment", "categories": ["web"], "web_budget": NUCLEI_WEB_STANDARD_BUDGET, "web_stage_timeout": 300},
    "web_thorough": {"label": "Thorough Web Assessment", "categories": ["web"], "web_budget": NUCLEI_WEB_THOROUGH_BUDGET, "web_stage_timeout": 900},
    "custom": {"label": "Custom Templates", "categories": ["custom"]},
}
NUCLEI_CATEGORY_LABELS = {"basic": "Basic Security Checks", "cve": "CVE Assessment", "web": "Web Vulnerability Assessment", "custom": "Custom Templates"}
_nuclei_inventory_cache = {"items": [], "loaded_at": 0}
_nuclei_inventory_lock = threading.Lock()
_nuclei_validation_cache = {}
_nuclei_validation_cache_lock = threading.Lock()
_nuclei_version_cache = {"value": None, "loaded_at": 0}

scan_executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONCURRENT_SCANS)

jobs = {}  # job_id -> { status, output_lines, result, created_at, type, domain }
jobs_lock = threading.Lock()



def terminate_process_group(pid, job_id=None, reason="termination"):
    """Terminate a job process group and escalate if it remains alive."""
    events = []
    try:
        os.killpg(pid, signal.SIGTERM)
        events.append("SIGTERM sent")
    except ProcessLookupError:
        events.append("process group already exited")
    except Exception as exc:
        events.append(f"SIGTERM failed: {type(exc).__name__}")
    deadline = time.monotonic() + max(0.0, NMAP_TERM_GRACE_SECONDS)
    while time.monotonic() < deadline:
        try:
            os.killpg(pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            break
        except Exception:
            break
    else:
        try:
            os.killpg(pid, signal.SIGKILL)
            events.append("SIGKILL sent")
        except ProcessLookupError:
            events.append("process group exited during grace period")
        except Exception as exc:
            events.append(f"SIGKILL failed: {type(exc).__name__}")
    message = f"[NMAP] event=process_termination reason={reason} result={' ; '.join(events)}"
    if job_id:
        append_line(job_id, message)
    return events


def stream_process_output(job_id, process, max_duration=None, timeout_callback=None):
    duration = MAX_SCAN_DURATION if max_duration is None else max_duration

    def timeout_handler():
        append_line(job_id, f"[!] Scan exceeded maximum duration ({duration}s). Terminating...")
        if timeout_callback:
            timeout_callback(process)
        else:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                time.sleep(1)
                os.killpg(process.pid, signal.SIGKILL)
            except Exception:
                pass

    timer = threading.Timer(duration, timeout_handler)
    timer.start()
    
    with jobs_lock:
        jobs[job_id]["pid"] = process.pid

    try:
        for line in iter(process.stdout.readline, ""):
            line = line.rstrip("\n")
            if line:
                append_line(job_id, line)
    finally:
        timer.cancel()
        process.stdout.close()
        process.wait()

TERMINAL_STATES = ("completed", "failed", "partial", "stopped", "CANCELLED", "TIMED_OUT")


def new_job(job_type, domain, target_type="domain"):
    """
    Create a new job entry in the in-memory store.

    target_type: "domain" (default, existing behaviour) or "ip" (IP-mode jobs).
    All existing callers omit target_type and receive the default — fully
    backward-compatible.
    """
    job_id = str(uuid.uuid4())
    with jobs_lock:
        active_jobs = sum(1 for j in jobs.values() if j["status"] in ("pending", "running"))
        if active_jobs >= (MAX_CONCURRENT_SCANS + MAX_PENDING_SCANS):
            return None

        if len(jobs) >= MAX_JOB_RETENTION:
            removable = [jid for jid, j in jobs.items() if j["status"] in TERMINAL_STATES
                         and not j.get("cleanup_pending") and not j.get("result_pending")]
            removable.sort(key=lambda jid: jobs[jid]["created_at"])
            to_remove = len(jobs) - MAX_JOB_RETENTION + 1
            for jid in removable[:to_remove]:
                del jobs[jid]

        jobs[job_id] = {
            "id": job_id,
            "type": job_type,        # "subdomain" | "dirscan" | "commondir" | "gitdump" | "ip_discovery" | "nmap"
            "domain": domain,        # label — may be an IP string for IP-mode jobs
            "target_type": target_type,  # "domain" | "ip"
            "status": "pending",     # pending | running | completed | failed | stopped
            "output_lines": [],
            "result": {},
            "created_at": datetime.now().isoformat(),
            "finished_at": None,
        }
    return job_id


def append_line(job_id, line):
    with jobs_lock:
        if job_id in jobs:
            jobs[job_id]["output_lines"].append(line)
            if len(jobs[job_id]["output_lines"]) > MAX_LOG_LINES:
                jobs[job_id]["output_lines"] = jobs[job_id]["output_lines"][-MAX_LOG_LINES:]


def set_job_status(job_id, status, result=None):
    with jobs_lock:
        if job_id in jobs:
            # Cancellation is terminal. A worker racing its cleanup must not
            # resurrect a cancelled scan as completed or failed.
            if jobs[job_id].get("status") == "CANCELLED" and status != "CANCELLED":
                if result:
                    jobs[job_id]["result"].update(result)
                return
            job = jobs[job_id]
            if job.get("result_pending"):
                if status not in TERMINAL_STATES:
                    return
                job["result_pending"] = False
                status = "stopped"
            job["status"] = status
            if status in TERMINAL_STATES:
                job["finished_at"] = job.get("finished_at") or datetime.now().isoformat()
            else:
                job["finished_at"] = None
            if jobs[job_id].get("type") in ("nmap", "nuclei") and status in ("completed", "failed", "partial", "CANCELLED", "TIMED_OUT"):
                jobs[job_id]["cleanup_pending"] = False
            if result:
                jobs[job_id]["result"].update(result)
            try:
                with app.app_context():
                    save_snapshot(jobs[job_id])
            except Exception:
                log_event(logger, logging.WARNING, "asset_snapshot_failed")


def run_subdomain_script(job_id, domain):
    """Run subdomain_finder.sh <domain> from inside the results dir so output lands there."""
    set_job_status(job_id, "running")
    script = os.path.join(SCRIPTS_DIR, "subdomain_finder.sh")
    recon_dir_name = f"recon_{domain}"

    # Run from RESULTS_DIR so recon_<domain>/ is created there
    try:
        process = subprocess.Popen(
            ["bash", script, domain],
            cwd=RESULTS_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        stream_process_output(job_id, process)

        recon_path = os.path.join(RESULTS_DIR, recon_dir_name)
        if not is_safe_path(RESULTS_DIR, recon_path):
            append_line(job_id, "[ERROR] Path traversal detected.")
            set_job_status(job_id, "failed")
            return
        alive_file = os.path.join(recon_path, "alive_subdomains.txt")
        all_file = os.path.join(recon_path, "all_subdomains.txt")

        total = 0
        alive = 0
        if os.path.exists(all_file):
            with open(all_file) as f:
                total = sum(1 for l in f if l.strip())
        if os.path.exists(alive_file):
            with open(alive_file) as f:
                alive = sum(1 for l in f if l.strip())

        result = {
            "domain": domain,
            "recon_dir": recon_path,
            "alive_file": alive_file if os.path.exists(alive_file) else None,
            "all_file": all_file if os.path.exists(all_file) else None,
            "total_subdomains": total,
            "alive_count": alive,
        }

        if process.returncode == 0:
            append_line(job_id, f"[✓] Job completed. {alive} alive domains found.")
            set_job_status(job_id, "completed", result)
        else:
            append_line(job_id, f"[!] Script exited with code {process.returncode}")
            set_job_status(job_id, "failed", result)

    except Exception as e:
        log_event(logger, logging.WARNING, "job_error", job_id)
        append_line(job_id, "[ERROR] Scan operation failed. Check server logs for details.")
        set_job_status(job_id, "failed")


def run_dirscan_script(job_id, alive_file, domain, target_url=None):
    """Run dir_search_async.py capturing output to results."""
    set_job_status(job_id, "running")
    script = os.path.join(SCRIPTS_DIR, "dir_search_async.py")

    # Each dir scan gets its own results folder
    scan_id = f"dirscan_{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    scan_dir = os.path.join(RESULTS_DIR, scan_id)
    if not is_safe_path(RESULTS_DIR, scan_dir):
        append_line(job_id, "[ERROR] Path traversal detected.")
        set_job_status(job_id, "failed")
        return
    os.makedirs(scan_dir, exist_ok=True)
    output_file = os.path.join(scan_dir, "exposed_secrets.txt")

    if not alive_file and target_url:
        targets_file = os.path.join(scan_dir, "targets.txt")
        with open(targets_file, "w") as f:
            f.write(target_url.strip() + "\n")
        input_target_file = targets_file
    else:
        input_target_file = alive_file

    try:
        # The script writes exposed_secrets.txt in CWD — we run from scan_dir
        process = subprocess.Popen(
            ["python3", script, input_target_file],
            cwd=scan_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        stream_process_output(job_id, process)

        findings = []
        if os.path.exists(output_file):
            with open(output_file) as f:
                # Use a set to deduplicate, but keep order if desired (using dict keys)
                lines = [l.strip() for l in f if l.strip()]
                findings = list(dict.fromkeys(lines))

        hosts_audited = 0
        if input_target_file and os.path.exists(input_target_file):
            with open(input_target_file) as f:
                hosts_audited = len(set(line.strip() for line in f if line.strip()))

        result = {
            "domain": domain,
            "scan_dir": scan_dir,
            "output_file": output_file,
            "findings": findings,
            "total_findings": len(findings),
            "hosts_audited": hosts_audited,
        }

        if process.returncode == 0:
            append_line(job_id, f"[✓] Scan complete. {len(findings)} verified exposures found.")
            set_job_status(job_id, "completed", result)
        else:
            append_line(job_id, f"[!] Script exited with code {process.returncode}")
            set_job_status(job_id, "failed", result)

    except Exception as e:
        log_event(logger, logging.WARNING, "job_error", job_id)
        append_line(job_id, "[ERROR] Scan operation failed. Check server logs for details.")
        set_job_status(job_id, "failed")


def sanitize_label(label):
    """Turn a hostname/label into a filesystem-safe folder name component."""
    label = label.strip().lower()
    label = re.sub(r"^https?://", "", label)
    label = re.sub(r"[^a-z0-9._-]+", "_", label)
    return label.strip("._-") or "target"


def unique_dump_path(base_dir, dump_name):
    """Avoid clobbering an existing dump for the same target."""
    candidate = os.path.join(base_dir, dump_name)
    if not is_safe_path(base_dir, candidate):
        raise Exception("Path traversal detected")
    if not os.path.exists(candidate):
        return candidate
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    candidate_ts = os.path.join(base_dir, f"{dump_name}_{ts}")
    if not is_safe_path(base_dir, candidate_ts):
        raise Exception("Path traversal detected")
    return candidate_ts


def build_gitdump_command(git_head_url, label):
    """
    Build (but never run) the git-dumper command for a confirmed finding.
    Returns dict with the ready-to-copy shell command and metadata.

    IMPORTANT: this project intentionally does NOT execute git-dumper on the
    user's behalf. Pulling the full contents of a target's .git repository
    is a deliberate data-extraction step against a third-party server, so
    it stays a manual, conscious action the analyst runs themselves in
    their own terminal — this function only prepares that command string.
    """
    base_url = git_head_url[: -len("/HEAD")]  # "<scheme>://<host>/.git"
    safe_label = sanitize_label(label)
    dump_name = f"{safe_label}_dump"
    dump_path = os.path.join(GITDUMP_OUTPUT_DIR, dump_name)
    if not is_safe_path(GITDUMP_OUTPUT_DIR, dump_path):
        return {"error": "Path traversal detected in dump_path."}
    activate_rel = os.path.join("venv", "bin", "activate")

    command = (
        f'source {activate_rel} && '
        f'git-dumper "{base_url}" "{dump_path}"'
    )

    return {
        "label": safe_label,
        "target": base_url,
        "dump_path": dump_path,
        "command": command,
        "venv_hint": f"Run from {BASE_DIR} so `{activate_rel}` resolves "
                     f"(or activate your own venv with git-dumper installed).",
    }


def find_gitdumper_binary():
    """Locate git-dumper from PATH."""
    return shutil.which("git-dumper")


def run_gitdump_job(job_id, base_url, label):
    """
    Run git-dumper against a SINGLE confirmed target.

    Only ever invoked from /api/gitdump/start, which requires the caller to
    pass authorized=true for this specific target — there is no automatic
    scan -> dump chaining anywhere in this app. base_url is the "<scheme>://
    <host>/.git" prefix (already validated + stripped of "/HEAD" by the
    caller), so this always writes to a fresh, uniquely-named folder under
    GITDUMP_OUTPUT_DIR and never touches anything outside it.
    """
    set_job_status(job_id, "running")

    gitdumper_bin = find_gitdumper_binary()
    if not gitdumper_bin:
        append_line(job_id, "[ERROR] git-dumper binary not found.")
        append_line(job_id, "[!] Checked PATH for git-dumper.")
        append_line(job_id, "[!] Ensure it is installed and accessible.")
        set_job_status(job_id, "failed")
        return

    try:
        os.makedirs(GITDUMP_OUTPUT_DIR, exist_ok=True)
    except Exception as e:
        log_event(logger, logging.WARNING, "directory_creation_error", job_id)
        append_line(job_id, "[ERROR] Scan operation failed. Check server logs for details.")
        set_job_status(job_id, "failed")
        return

    safe_label = sanitize_label(label)
    dump_path = unique_dump_path(GITDUMP_OUTPUT_DIR, f"{safe_label}_dump")

    append_line(job_id, f"[+] Target      : {base_url}")
    append_line(job_id, f"[+] Dump folder : {dump_path}")
    append_line(job_id, f"[+] Using       : {gitdumper_bin}")
    append_line(job_id, "------------------------------------------------")

    try:
        process = subprocess.Popen(
            [gitdumper_bin, base_url, dump_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        stream_process_output(job_id, process)

        file_count = 0
        if os.path.isdir(dump_path):
            for _root, _dirs, files in os.walk(dump_path):
                file_count += len(files)

        result = {
            "target": base_url,
            "label": safe_label,
            "dump_path": dump_path,
            "file_count": file_count,
        }

        if process.returncode == 0 and file_count > 0:
            append_line(job_id, f"[\u2713] Dump complete. {file_count} files saved to {dump_path}")
            set_job_status(job_id, "completed", result)
        else:
            append_line(job_id, f"[!] git-dumper exited with code {process.returncode} "
                                 f"({file_count} files retrieved)")
            set_job_status(job_id, "failed", result)

    except Exception as e:
        log_event(logger, logging.WARNING, "job_error", job_id)
        append_line(job_id, "[ERROR] Scan operation failed. Check server logs for details.")
        set_job_status(job_id, "failed")


def _recover_top_level_ffuf_results(raw_payload):
    """Return complete objects from a truncated top-level FFUF results array.

    This deliberately walks the top-level object with JSONDecoder instead of
    searching text. Nested ``results`` keys and the word inside a JSON string
    are consumed as values and can never be selected as the FFUF result array.
    ``None`` means the top-level results array was not safely identified.
    """
    decoder = json.JSONDecoder()
    position = 0
    length = len(raw_payload)

    def skip_whitespace(index):
        while index < length and raw_payload[index] in " \t\r\n":
            index += 1
        return index

    position = skip_whitespace(position)
    if position >= length or raw_payload[position] != "{":
        return None
    position += 1

    while True:
        position = skip_whitespace(position)
        if position >= length:
            return None
        if raw_payload[position] == "}":
            return None
        try:
            key, position = decoder.raw_decode(raw_payload, position)
        except ValueError:
            return None
        if not isinstance(key, str):
            return None
        position = skip_whitespace(position)
        if position >= length or raw_payload[position] != ":":
            return None
        position = skip_whitespace(position + 1)

        if key == "results":
            if position >= length or raw_payload[position] != "[":
                return None
            position += 1
            rows = []
            while True:
                position = skip_whitespace(position)
                if position >= length:
                    return rows
                if raw_payload[position] == "]":
                    return rows
                try:
                    row, position = decoder.raw_decode(raw_payload, position)
                except ValueError:
                    return rows
                if not isinstance(row, dict):
                    return None
                rows.append(row)
                position = skip_whitespace(position)
                if position >= length:
                    return rows
                if raw_payload[position] == "]":
                    return rows
                if raw_payload[position] != ",":
                    return rows
                position += 1

        # A malformed value before the top-level results member means its
        # position cannot be established safely, so do not recover anything.
        try:
            _value, position = decoder.raw_decode(raw_payload, position)
        except ValueError:
            return None
        position = skip_whitespace(position)
        if position >= length:
            return None
        if raw_payload[position] == "}":
            return None
        if raw_payload[position] != ",":
            return None
        position += 1


def _parse_ffuf_json_file(path, report=None):
    """Parse FFUF JSON, retaining only complete top-level result objects."""
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return [], "missing or empty FFUF JSON output"
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw_payload = fh.read()
    except OSError as exc:
        return [], f"invalid FFUF JSON output: {type(exc).__name__}"
    try:
        payload = json.loads(raw_payload)
    except ValueError as exc:
        # FFUF writes one JSON document. If it is terminated while writing,
        # retain only complete result objects already present in its top-level
        # results array; never attempt to repair or infer a truncated record.
        rows = _recover_top_level_ffuf_results(raw_payload)
        if rows is None:
            return [], f"invalid FFUF JSON output: {type(exc).__name__}"
        payload = {"results": rows}
        parse_error = f"partial FFUF JSON output: {type(exc).__name__}"
    else:
        parse_error = ""
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return [], "FFUF JSON output has no results array"
    findings = []
    # Legacy parser callers expect zero defaults. Saved reports retain unknowns.
    def measurement(value):
        if isinstance(value, str) and re.fullmatch(r"[0-9]{1,16}", value):
            value = int(value)
        if type(value) is int and 0 <= value <= 2**53 - 1:
            return value
        return None if report is not None else 0

    for row in payload["results"]:
        if (not isinstance(row, dict) or not isinstance(row.get("url"), str)
                or not row["url"].strip() or not re.fullmatch(r"[0-9]{1,3}", str(row.get("status")))):
            if report is not None:
                report["malformed"] = report.get("malformed", 0) + 1
            continue
        finding = {"code": str(row["status"]), "url": row["url"]}
        for key in ("length", "words", "lines"):
            finding[key] = measurement(row.get(key))
        for key, source in (("content_type", "content-type"), ("redirect", "redirectlocation"), ("host", "host")):
            finding[key] = row[source] if isinstance(row.get(source), str) else ""
        findings.append(finding)
    if report and report.get("malformed") and not parse_error:
        parse_error = "invalid result records"
    return findings, parse_error


def _save_text_report(path, findings, include_redirect=False):
    if not findings:
        return None
    try:
        with open(path, "x", encoding="utf-8") as output:
            for row in findings:
                suffix = " -> " + row["redirect"] if include_redirect and row["redirect"] else ""
                output.write(f"{row['code']} {row['url']}{suffix}\n")
        return path
    except (OSError, UnicodeError):
        # Structured findings remain usable even if the optional file failed.
        return None


def run_common_dirscan_script(job_id, target_url, domain, alive_file=None, wordlist_profiles=None):
    """Run common_dir_scan.sh against a single target URL or a list of alive subdomains."""
    set_job_status(job_id, "running")
    script = os.path.join(SCRIPTS_DIR, "common_dir_scan.sh")
    # Include the job UUID so each merged list is isolated even for identical
    # targets started in the same second.
    scan_id = f"commondir_{domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{job_id}"
    scan_dir = os.path.join(RESULTS_DIR, scan_id)
    if not is_safe_path(RESULTS_DIR, scan_dir):
        append_line(job_id, "[ERROR] Path traversal detected.")
        set_job_status(job_id, "failed")
        return
    os.makedirs(scan_dir, exist_ok=True)
    output_file = os.path.join(scan_dir, "common_dirs_found.txt")
    output_json = os.path.join(scan_dir, "ffuf_results.json")

    merged_wordlist, merge_error = merge_wordlist_profiles(wordlist_profiles, scan_dir)
    if merge_error:
        message = _CONFIG_ERRORS[_profile_error_code(merge_error)]
        append_line(job_id, f"[ERROR] Wordlist preparation failed: {message}")
        set_job_status(job_id, "failed")
        return
    wordlist = merged_wordlist["path"]
    append_line(job_id, "[*] Wordlist profiles: " + ", ".join(item["id"] for item in merged_wordlist["profiles"]))
    append_line(job_id, f"[*] Merged wordlist entries: {merged_wordlist['entry_count']}")

    if alive_file and os.path.exists(alive_file):
        target_file = alive_file
    else:
        # Write the single URL to a temp file so the script can read it
        import tempfile
        tmp = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False, dir=scan_dir)
        tmp.write(target_url.strip() + "\n")
        tmp.close()
        target_file = tmp.name

    try:
        process = subprocess.Popen(
            ["bash", script, target_file, wordlist, output_json],
            cwd=scan_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        timeout_triggered = [False]
        def _common_timeout(proc):
            timeout_triggered[0] = True
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except Exception:
                pass
        stream_process_output(job_id, process, timeout_callback=_common_timeout)

        # Clean up temp file
        try:
            if not alive_file:
                os.unlink(target_file)
        except Exception:
            pass

        report = {}
        findings, parse_error = _parse_ffuf_json_file(output_json, report)
        output_file = _save_text_report(output_file, findings)
        with jobs_lock:
            final_job_status = jobs.get(job_id, {}).get("status")

        result = {
            "domain": domain,
            "scan_dir": scan_dir,
            "output_file": output_file,
            **report,
            "output_json": output_json if os.path.isfile(output_json) else None,
            "findings": findings,
            "total_findings": len(findings),
            "wordlist_profiles": merged_wordlist["profiles"],
            "wordlist_entry_count": merged_wordlist["entry_count"],
        }

        if final_job_status == "stopped":
            append_line(job_id, f"[!] Scan stopped ({len(findings)} partial paths recovered).")
            set_job_status(job_id, "stopped", result)
        elif timeout_triggered[0]:
            append_line(job_id, f"[!] Scan timed out ({len(findings)} partial paths recovered).")
            set_job_status(job_id, "TIMED_OUT", result)
        elif parse_error:
            append_line(job_id, f"[!] FFUF JSON was incomplete or malformed ({parse_error}); preserving {len(findings)} recovered paths. Scan failed.")
            set_job_status(job_id, "failed", result)
        elif process.returncode != 0 and findings:
            append_line(job_id, f"[!] FFUF exited with code {process.returncode}; preserving {len(findings)} partial paths.")
            set_job_status(job_id, "partial", result)
        elif process.returncode == 0 and not parse_error:
            append_line(job_id, f"[\u2713] Scan complete. {len(findings)} paths found.")
            set_job_status(job_id, "completed", result)
        else:
            append_line(job_id, f"[ERROR] FFUF result unavailable ({parse_error or 'exit code ' + str(process.returncode)}). Scan failed.")
            set_job_status(job_id, "failed", result)

    except Exception as e:
        log_event(logger, logging.WARNING, "job_error", job_id)
        append_line(job_id, "[ERROR] Scan operation failed. Check server logs for details.")
        set_job_status(job_id, "failed")



def run_ip_discovery(job_id, ip):
    """
    Perform network reconnaissance on an IPv4 target:
    1. Reverse DNS (PTR query via socket.gethostbyaddr)
    2. TLS certificate SAN extraction on port 443 with a dedicated scoped SSL context
    3. Candidate forward DNS resolution (candidates remain unverified per R2).
    """
    set_job_status(job_id, "running")
    append_line(job_id, f"[*] Starting IP reconnaissance on {ip}")
    append_line(job_id, "[*] Safety check passed (RFC special-use addresses rejected)")

    recon_ip_dir = os.path.join(RESULTS_DIR, f"ip_{ip}")
    if not is_safe_path(RESULTS_DIR, recon_ip_dir):
        append_line(job_id, "[ERROR] Path traversal detected.")
        set_job_status(job_id, "failed")
        return
    os.makedirs(recon_ip_dir, exist_ok=True)
    hostnames_file = os.path.join(recon_ip_dir, "hostnames.json")

    candidates_map = {}

    # Check if stopped
    with jobs_lock:
        if jobs.get(job_id, {}).get("status") == "stopped":
            return

    # 1. Reverse DNS (PTR)
    append_line(job_id, f"[*] Querying reverse DNS (PTR) for {ip}...")
    orig_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(5)
        host_info = socket.gethostbyaddr(ip)
        found_hosts = [host_info[0]] + list(host_info[1])
        for h in found_hosts:
            h = (h or "").strip().lower().rstrip(".")
            if h and is_valid_domain(h):
                if h not in candidates_map:
                    candidates_map[h] = {
                        "hostname": h,
                        "sources": set(),
                        "verified": False,
                        "resolves_to_target": None,
                        "resolved_ips": [],
                    }
                candidates_map[h]["sources"].add("reverse_dns")
                append_line(job_id, f"[+] Reverse DNS returned: {h}")
    except (socket.herror, socket.gaierror) as e:
        append_line(job_id, f"[-] Reverse DNS query returned no PTR record: {e}")
    except (socket.timeout, TimeoutError):
        append_line(job_id, "[-] Reverse DNS query timed out.")
    except Exception as e:
        append_line(job_id, f"[-] Reverse DNS query failed: {e}")
    finally:
        socket.setdefaulttimeout(orig_timeout)

    # Check if stopped
    with jobs_lock:
        if jobs.get(job_id, {}).get("status") == "stopped":
            return

    # 2. TLS Certificate SAN extraction on port 443
    append_line(job_id, f"[*] Connecting to {ip}:443 to retrieve TLS certificate...")
    try:
        tls_ctx = ssl.create_default_context()
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, 443), timeout=5) as sock:
            with tls_ctx.wrap_socket(sock) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

        if der_cert:
            pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
            decoded_cert = {}
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                tf.write(pem_cert)
                tf_path = tf.name
            try:
                if hasattr(ssl, "_ssl") and hasattr(ssl._ssl, "_test_decode_cert"):
                    decoded_cert = ssl._ssl._test_decode_cert(tf_path)
            except Exception as e:
                append_line(job_id, f"[-] Could not decode certificate: {e}")
            finally:
                try:
                    os.unlink(tf_path)
                except Exception:
                    pass

            # Extract subjectAltName DNS entries
            san_list = decoded_cert.get("subjectAltName", ())
            for item in san_list:
                if len(item) == 2 and item[0] == "DNS":
                    val = (item[1] or "").strip().lower().rstrip(".")
                    if val.startswith("*.") or "*" in val:
                        append_line(job_id, f"[*] Wildcard SAN skipped: {val}")
                        continue
                    if val and is_valid_domain(val):
                        if val not in candidates_map:
                            candidates_map[val] = {
                                "hostname": val,
                                "sources": set(),
                                "verified": False,
                                "resolves_to_target": None,
                                "resolved_ips": [],
                            }
                        candidates_map[val]["sources"].add("tls_cert_san")
                        append_line(job_id, f"[+] TLS SAN discovered: {val}")

            # Also extract commonName from subject
            def _find_cn(entry):
                if isinstance(entry, (tuple, list)):
                    if len(entry) == 2 and entry[0] == "commonName" and isinstance(entry[1], str):
                        return entry[1]
                    for sub in entry:
                        found = _find_cn(sub)
                        if found:
                            return found
                return None

            for rdn in decoded_cert.get("subject", ()):
                val = _find_cn(rdn)
                if val:
                    val = val.strip().lower().rstrip(".")
                    if val.startswith("*.") or "*" in val:
                        append_line(job_id, f"[*] Wildcard CN skipped: {val}")
                        continue
                    if val and is_valid_domain(val):
                        if val not in candidates_map:
                            candidates_map[val] = {
                                "hostname": val,
                                "sources": set(),
                                "verified": False,
                                "resolves_to_target": None,
                                "resolved_ips": [],
                            }
                        candidates_map[val]["sources"].add("tls_cert_san")
                        append_line(job_id, f"[+] TLS CN discovered: {val}")

    except (ConnectionRefusedError, socket.timeout, TimeoutError) as e:
        append_line(job_id, f"[-] TLS connection to {ip}:443 failed or timed out: {e}")
    except (ssl.SSLError, OSError) as e:
        append_line(job_id, f"[-] TLS negotiation with {ip}:443 failed: {e}")
    except Exception as e:
        append_line(job_id, f"[-] TLS certificate inspection error: {e}")

    # Check if stopped
    with jobs_lock:
        if jobs.get(job_id, {}).get("status") == "stopped":
            return

    # 3. Forward DNS resolution check for all candidates (R2)
    append_line(job_id, "[*] Checking forward DNS resolution for candidate hostnames...")
    orig_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(4)
        for h, cand in candidates_map.items():
            try:
                resolved = socket.gethostbyname_ex(h)[2]
                cand["resolved_ips"] = resolved
                cand["resolves_to_target"] = (ip in resolved)
                if cand["resolves_to_target"]:
                    append_line(job_id, f"[✓] Candidate {h} forward-resolves to target {ip}")
                else:
                    append_line(job_id, f"[!] Candidate {h} resolves to {', '.join(resolved)} (differs from {ip})")
            except Exception:
                cand["resolved_ips"] = []
                cand["resolves_to_target"] = False
                append_line(job_id, f"[!] Candidate {h} forward resolution failed")
    finally:
        socket.setdefaulttimeout(orig_timeout)

    candidates_list = []
    for h in sorted(candidates_map.keys()):
        c = candidates_map[h]
        candidates_list.append({
            "hostname": c["hostname"],
            "sources": sorted(list(c["sources"])),
            "verified": False,
            "resolves_to_target": c["resolves_to_target"],
            "resolved_ips": c["resolved_ips"],
        })

    result = {
        "ip": ip,
        "recon_dir": recon_ip_dir,
        "hostnames_file": hostnames_file,
        "candidates": candidates_list,
        "total_candidates": len(candidates_list),
    }

    try:
        with open(hostnames_file, "w") as f:
            json.dump(result, f, indent=2)
    except Exception as e:
        append_line(job_id, f"[-] Failed to write {hostnames_file}: {e}")

    append_line(job_id, f"[✓] IP reconnaissance complete. {len(candidates_list)} unverified candidate(s) discovered.")
    set_job_status(job_id, "completed", result)


# ─────────────────────────────────────────────────────────────────────────────
#  NMAP / NSE INTEGRATION (additive IP-target module)
# ─────────────────────────────────────────────────────────────────────────────

def nmap_binary():
    return shutil.which("nmap")


def get_installed_nse_scripts():
    """Return installed NSE script IDs from Nmap's script database directory."""
    scripts = set()
    for directory in NMAP_SCRIPT_DIRS:
        if not directory or not os.path.isdir(directory):
            continue
        try:
            for entry in os.listdir(directory):
                if entry.endswith(".nse") and re.match(r"^[A-Za-z0-9_.-]+\.nse$", entry):
                    scripts.add(entry[:-4])
        except OSError:
            continue
    return scripts


def nmap_script_metadata():
    """Return a bounded metadata view of the installed NSE database."""
    metadata = []
    for name in sorted(get_installed_nse_scripts()):
        item = {"id": name, "installed": True, "categories": []}
        for directory in NMAP_SCRIPT_DIRS:
            script_path = os.path.join(directory, name + ".nse") if directory else ""
            if not script_path or not os.path.isfile(script_path):
                continue
            try:
                with open(script_path, "r", encoding="utf-8", errors="ignore") as handle:
                    source = handle.read(8192)
                match = re.search(r"categories\s*=\s*\{([^}]*)\}", source, re.IGNORECASE | re.DOTALL)
                if match:
                    item["categories"] = re.findall(r"['\"]([A-Za-z0-9_-]+)['\"]", match.group(1))
            except OSError:
                pass
            break
        metadata.append(item)
    return metadata


def _nmap_script_is_forbidden(script_name):
    """Reject scripts whose installed help advertises an intrusive category."""
    binary = nmap_binary()
    if not binary:
        return False, ""
    try:
        proc = subprocess.run(
            [binary, "--script-help", script_name],
            capture_output=True, text=True, timeout=8, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return True, "Unable to validate NSE script metadata"
    if proc.returncode != 0:
        return True, "NSE script is not available in the installed database"
    help_text = proc.stdout + "\n" + proc.stderr
    category_line = re.search(r"^Categories:\s*(.+)$", help_text, re.IGNORECASE | re.MULTILINE)
    categories = set()
    if category_line:
        categories = set(re.findall(r"\b(?:brute|exploit|dos|fuzzer|intrusive)\b", category_line.group(1).lower()))
    if categories:
        return True, "forbidden NSE category: " + ", ".join(sorted(categories))
    return False, ""


def validate_nmap_scripts(script_names):
    if not isinstance(script_names, list) or not script_names:
        return None, "At least one NSE script is required for custom selection."
    if len(script_names) > 20:
        return None, "A maximum of 20 custom NSE scripts may be selected."
    installed = get_installed_nse_scripts()
    validated = []
    for raw_name in script_names:
        if not isinstance(raw_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}", raw_name):
            return None, "Invalid NSE script name."
        name = raw_name.strip()
        if not name or name not in installed:
            return None, f"NSE script is not installed: {name}"
        forbidden, reason = _nmap_script_is_forbidden(name)
        if forbidden:
            return None, f"NSE script rejected ({name}): {reason}"
        validated.append(name)
    return list(dict.fromkeys(validated)), ""


def validate_nmap_ports(ports):
    """Validate a comma-separated port list without expanding it unboundedly."""
    if ports in (None, "", "quick"):
        return NMAP_QUICK_PORTS, ""
    if not isinstance(ports, str):
        return None, "Ports must be a comma-separated string."
    value = ports.strip()
    if value == "full":
        return "-", ""
    if len(value) > 512 or not re.fullmatch(r"[0-9,-]+", value):
        return None, "Invalid port selection. Use ports and ranges such as 22,80,443,8000-8100."
    for part in value.split(","):
        if not part:
            return None, "Invalid empty port element."
        bounds = part.split("-")
        if len(bounds) > 2:
            return None, "Invalid port range."
        try:
            start = int(bounds[0])
            end = int(bounds[-1])
        except ValueError:
            return None, "Invalid port value."
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            return None, "Ports must be between 1 and 65535."
    return value, ""


def recommend_nmap_scripts(services):
    """Return service-aware, explicit script recommendations."""
    if not isinstance(services, list):
        services = []
    text = " ".join(str(item).lower() for item in services)
    selected = []
    for service, scripts in NMAP_SCRIPT_RECOMMENDATIONS.items():
        if service in text:
            selected.extend(scripts)
    if not selected:
        selected = ["http-title", "http-server-header", "ssl-cert", "ssh-hostkey", "smb-os-discovery"]
    return list(dict.fromkeys(selected))


def recommend_nmap_vulnerability_scripts(services):
    """Return a small, service-aware vulnerability script allowlist."""
    if not isinstance(services, list):
        services = []
    text = " ".join(str(item).lower() for item in services)
    selected = []
    for service, scripts in NMAP_VULN_SCRIPT_RECOMMENDATIONS.items():
        if service in text:
            selected.extend(scripts)
    if not selected:
        # Before service detection has produced hints, use only the curated
        # list. Each script still applies its own Nmap portrule.
        for scripts in NMAP_VULN_SCRIPT_RECOMMENDATIONS.values():
            selected.extend(scripts)
    return list(dict.fromkeys(selected))


def _service_text(port_result, script_results=None):
    parts = [
        port_result.get("service", ""), port_result.get("product", ""),
        port_result.get("version", ""), port_result.get("extra_info", ""),
        " ".join(port_result.get("cpe", [])),
    ]
    for script in script_results or []:
        parts.extend([script.get("script_id", ""), script.get("result", "")])
    return " ".join(parts).lower()


def _has_tls_evidence(text):
    return bool(re.search(r"\b(?:ssl|tls|https|smtps|imaps|pop3s)\b", text))


def _has_smb_evidence(text):
    return bool(re.search(r"\b(?:smb|microsoft-ds|netbios-ssn|samba)\b", text))


def _has_http_evidence(text):
    return bool(re.search(r"\bhttps?\b|\bhttp[-_]|apache httpd|nginx|gunicorn|lighttpd|caddy", text))


def _has_struts_evidence(text):
    # An Apache banner alone does not match.  Require an explicit Struts
    # application/fingerprint token from service data or HTTP NSE output.
    return bool(re.search(r"apache[ /_-]+struts|struts(?:2| framework)?|org\.apache\.struts", text))


def select_nmap_vulnerability_scripts(parsed):
    """Select curated vulnerability checks from actual service evidence."""
    services = []
    for host in (parsed or {}).get("hosts", []):
        by_port_scripts = {}
        for script in host.get("nse", []):
            by_port_scripts.setdefault(script.get("port"), []).append(script)
        for port in host.get("ports", []):
            text = _service_text(port, by_port_scripts.get(port.get("port"), []))
            services.append({
                "ip": host.get("ip", ""),
                "port": port.get("port"),
                "protocol": port.get("protocol", "tcp"),
                "service": port.get("service", ""),
                "product": port.get("product", ""),
                "version": port.get("version", ""),
                "evidence": text,
                "http": _has_http_evidence(text),
                "tls": _has_tls_evidence(text),
                "smb": _has_smb_evidence(text),
                "struts": _has_struts_evidence(text),
            })

    installed = get_installed_nse_scripts()
    selected = []
    skipped = []

    def consider(script_id, matched, reason):
        if not matched:
            skipped.append({"script_id": script_id, "reason": reason})
            return
        if script_id not in installed:
            skipped.append({"script_id": script_id, "reason": "not installed in the NSE database"})
            return
        forbidden, forbidden_reason = _nmap_script_is_forbidden(script_id)
        if forbidden:
            skipped.append({"script_id": script_id, "reason": forbidden_reason})
            return
        selected.append(script_id)

    struts_services = [s for s in services if s["http"] and s["struts"]]
    tls_services = [s for s in services if s["tls"]]
    smb_services = [s for s in services if s["smb"]]
    consider(
        "http-vuln-cve2017-5638", bool(struts_services),
        "no credible Apache Struts application fingerprint was found",
    )
    for script_id in ("ssl-ccs-injection", "ssl-dh-params", "ssl-heartbleed", "ssl-poodle"):
        consider(script_id, bool(tls_services), "no TLS/SSL service was identified")
    consider("smb-vuln-ms17-010", bool(smb_services), "no SMB service was identified")

    return {
        "detected_services": services,
        "selected_scripts": list(dict.fromkeys(selected)),
        "skipped_scripts": skipped,
    }


def select_nmap_safe_scripts(parsed):
    """Explain service eligibility for the explicit Safe Discovery allowlist."""
    evidence = []
    for host in (parsed or {}).get("hosts", []):
        for port in host.get("ports", []):
            evidence.append(_service_text(port))
    text = " ".join(evidence)
    checks = {
        "http-title": (_has_http_evidence(text), "no HTTP service was identified"),
        "http-server-header": (_has_http_evidence(text), "no HTTP service was identified"),
        "ssl-cert": (_has_tls_evidence(text), "no TLS/SSL service was identified"),
        "ssh-hostkey": (bool(re.search(r"\bssh\b|openssh", text)), "no SSH service was identified"),
        "smb-os-discovery": (_has_smb_evidence(text), "no SMB service was identified"),
    }
    selected, skipped = [], []
    for script in recommend_nmap_scripts([]):
        matches, reason = checks[script]
        if matches:
            selected.append(script)
        else:
            skipped.append({"script_id": script, "reason": reason})
    return {"selected_scripts": selected, "skipped_scripts": skipped}


def _xml_element_value(element):
    if element is None:
        return ""
    return (element.text or "").strip()


def _xml_script_table(element):
    """Convert nested Nmap <table>/<elem> nodes into JSON-safe structures."""
    result = {}
    for child in element:
        if child.tag == "elem":
            result[child.attrib.get("key", "value")] = _xml_element_value(child)
        elif child.tag == "table":
            key = child.attrib.get("key", "table")
            result[key] = _xml_script_table(child)
    return result


def parse_nmap_xml(xml_path):
    """Parse Nmap XML into stable structured results; XML is authoritative."""
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError) as exc:
        raise ValueError(f"Nmap XML could not be parsed: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Nmap XML root is not nmaprun")
    if root.find("./runstats/finished") is None:
        raise ValueError("Nmap XML has no completed runstats marker")

    hosts = []
    for host in root.findall("host"):
        status_el = host.find("status")
        address = host.find("address[@addrtype='ipv4']")
        if address is None:
            address = host.find("address")
        hostnames = [h.attrib.get("name", "") for h in host.findall("./hostnames/hostname") if h.attrib.get("name")]
        ports = []
        port_state_counts = {}
        scripts = []
        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            port_result = {
                "port": int(port.attrib.get("portid", "0")),
                "protocol": port.attrib.get("protocol", "tcp"),
                "state": state_el.attrib.get("state", "unknown") if state_el is not None else "unknown",
                "service": service_el.attrib.get("name", "") if service_el is not None else "",
                "product": service_el.attrib.get("product", "") if service_el is not None else "",
                "version": service_el.attrib.get("version", "") if service_el is not None else "",
                "extra_info": service_el.attrib.get("extrainfo", "") if service_el is not None else "",
                "cpe": [c.text.strip() for c in port.findall("./service/cpe") if c.text and c.text.strip()],
            }
            ports.append(port_result)
            port_state_counts[port_result["state"]] = port_state_counts.get(port_result["state"], 0) + 1
            for script in port.findall("script"):
                script_result = {
                    "port": port_result["port"],
                    "script_id": script.attrib.get("id", ""),
                    "result": script.attrib.get("output", "").strip(),
                    "table": _xml_script_table(script),
                }
                script_result["classification"] = classify_nse_output(script_result["script_id"], script_result["result"])
                scripts.append(script_result)
        for extra_ports in host.findall("./ports/extraports"):
            state = extra_ports.attrib.get("state", "unknown")
            try:
                count = int(extra_ports.attrib.get("count", "0"))
            except ValueError:
                count = 0
            if count > 0:
                port_state_counts[state] = port_state_counts.get(state, 0) + count
        for script in host.findall("./hostscript/script"):
            script_result = {
                "port": None,
                "script_id": script.attrib.get("id", ""),
                "result": script.attrib.get("output", "").strip(),
                "table": _xml_script_table(script),
            }
            script_result["classification"] = classify_nse_output(script_result["script_id"], script_result["result"])
            scripts.append(script_result)
        os_fingerprints = []
        for osmatch in host.findall("./os/osmatch"):
            os_fingerprints.append({
                "name": osmatch.attrib.get("name", ""),
                "accuracy": osmatch.attrib.get("accuracy", ""),
                "cpe": [c.text.strip() for c in osmatch.findall("./osclass/cpe") if c.text and c.text.strip()],
            })
        hosts.append({
            "ip": address.attrib.get("addr", "") if address is not None else "",
            "status": status_el.attrib.get("state", "unknown") if status_el is not None else "unknown",
            "status_reason": status_el.attrib.get("reason", "") if status_el is not None else "",
            "reachability": "inconclusive" if status_el is not None and status_el.attrib.get("reason") == "user-set" else (status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"),
            "hostnames": hostnames,
            "ports": ports,
            "port_state_counts": port_state_counts,
            "nse": scripts,
            "os": [item["name"] for item in os_fingerprints if item["name"]],
            "os_fingerprints": os_fingerprints,
        })
    finished = root.find("./runstats/finished")
    duration = (finished.attrib.get("elapsed") if finished is not None else "")
    return {
        "scanner": "nmap",
        "version": root.attrib.get("version", ""),
        "hosts": hosts,
        "host_count": len(hosts),
        "scan_duration": duration or None,
        "port_state_counts": {
            state: sum(host.get("port_state_counts", {}).get(state, 0) for host in hosts)
            for state in {state for host in hosts for state in host.get("port_state_counts", {})}
        },
    }


def classify_nse_output(script_id, output):
    """Conservative classification; NSE output is never treated as confirmed vuln."""
    text = (output or "").lower()
    if any(word in text for word in ("not vulnerable", "not affected", "not vulnerable to", "state: not vulnerable")):
        return "informational observation"
    if any(word in text for word in ("vulnerable", "risk factor", "state: vulnerable")):
        return "potential vulnerability"
    if any(word in text for word in ("configuration", "supported", "enabled", "cipher", "protocol")):
        return "service configuration observation"
    return "informational observation"


def build_nmap_command(target_ip, scan_profile, nse_profile, ports, custom_scripts, service_hints=None, vulnerability_scripts=None):
    if scan_profile not in NMAP_PROFILES:
        raise ValueError("Invalid Nmap scan profile.")
    if nse_profile not in NMAP_NSE_PROFILES:
        raise ValueError("Invalid NSE profile.")
    port_value, error = validate_nmap_ports(ports)
    if error:
        raise ValueError(error)
    if scan_profile == "full":
        port_value = "-"
    command = [nmap_binary() or "nmap", "-sT", "-Pn"]
    # -n disables name resolution. Keep it for literal IP scans, but omit it
    # for hostnames so Nmap uses the container's shared DNS resolver.
    if is_valid_ip_target(str(target_ip)):
        command.append("-n")
    command.extend(["--reason", "--stats-every", "5s"])
    if port_value == "-":
        command.extend(["-p-"])
    else:
        command.extend(["-p", port_value])
    # Quick is deliberately discovery-only.  Service/version detection is
    # enabled for its dedicated profile and for NSE scans, which require
    # service evidence to make safe script decisions.
    if scan_profile == "service" or nse_profile != "none":
        command.extend(["-sV", "--version-light"])
    if nse_profile == "safe":
        safe_scripts, error = validate_nmap_scripts(recommend_nmap_scripts([]))
        if error:
            raise ValueError(error)
        command.extend(["--script", ",".join(safe_scripts)])
    elif nse_profile == "default":
        command.extend(["--script", "default"])
    elif nse_profile == "vuln":
        scripts_to_validate = vulnerability_scripts if vulnerability_scripts is not None else recommend_nmap_vulnerability_scripts(service_hints or [])
        scripts, error = validate_nmap_scripts(scripts_to_validate)
        if error:
            raise ValueError(error)
        command.extend([
            "--script", ",".join(scripts),
            "--script-timeout", NMAP_SCRIPT_TIMEOUT,
            "--host-timeout", NMAP_HOST_TIMEOUT,
        ])
    elif nse_profile == "custom":
        scripts, error = validate_nmap_scripts(custom_scripts)
        if error:
            raise ValueError(error)
        command.extend(["--script", ",".join(scripts)])
    return command + ["-oX", "OUTPUT_XML", target_ip]


def _run_nmap_stage(job_id, target_ip, command, xml_path, deadline, stage_name, timeout_requested):
    """Run one Nmap stage while retaining the existing job/SSE lifecycle."""
    remaining = max(1, deadline - time.monotonic())

    def on_timeout(process):
        timeout_requested.set()
        append_line(job_id, f"[NMAP] job_id={job_id} event=timeout stage={stage_name} target={target_ip} timeout_seconds={NMAP_APP_TIMEOUT}")
        terminate_process_group(process.pid, job_id, reason=f"application_timeout_{stage_name}")

    process = subprocess.Popen(
        command, cwd=os.path.dirname(xml_path), stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, bufsize=1, start_new_session=True,
    )
    stream_process_output(job_id, process, max_duration=remaining, timeout_callback=on_timeout)
    parsed = None
    xml_complete = False
    if os.path.isfile(xml_path):
        try:
            parsed = parse_nmap_xml(xml_path)
            xml_complete = True
        except ValueError as exc:
            append_line(job_id, f"[NMAP] event=xml_incomplete stage={stage_name} detail={type(exc).__name__}")
    return process, parsed, xml_complete


def _nmap_timed_out_scripts(lines, selected_scripts):
    timed_out = []
    for line in lines:
        lowered = line.lower()
        if not re.search(r"(?:timeout|timed out)", lowered):
            continue
        matches = [script for script in selected_scripts if script.lower() in lowered]
        timed_out.extend(matches or ["unknown script"])
    return list(dict.fromkeys(timed_out))


def _nmap_assessment_summary(parsed, selection, selected_scripts, output_lines, timed_out=False, execution_failed=False):
    nse_results = [script for host in (parsed or {}).get("hosts", []) for script in host.get("nse", [])]
    executed = list(dict.fromkeys(item.get("script_id") for item in nse_results if item.get("script_id")))
    findings = [item for item in nse_results if item.get("classification") == "potential vulnerability"]
    informational = [item for item in nse_results if item.get("classification") != "potential vulnerability"]
    failed = list(selected_scripts) if execution_failed and not timed_out else []
    if timed_out:
        failed = _nmap_timed_out_scripts(output_lines, selected_scripts)
    return {
        "detected_services": selection.get("detected_services", []),
        "selected_scripts": selected_scripts,
        "skipped_scripts": selection.get("skipped_scripts", []),
        "executed_scripts": executed,
        "scripts_without_output": [script for script in selected_scripts if script not in executed],
        "timed_out_scripts": failed,
        "failed_scripts": failed,
        "informational_results": informational,
        "vulnerability_findings": findings,
    }


def _nmap_execution_summary(parsed, nse_profile, selected_scripts, output_lines, timed_out=False, execution_failed=False, skipped_scripts=None):
    """Report evidence, not assumptions: XML output is the execution proof."""
    nse_results = [script for host in (parsed or {}).get("hosts", []) for script in host.get("nse", [])]
    output_scripts = list(dict.fromkeys(item.get("script_id") for item in nse_results if item.get("script_id")))
    requested = selected_scripts if nse_profile != "default" else ["Nmap default category"]
    return {
        "requested_scripts": requested,
        "scripts_with_xml_output": output_scripts,
        "scripts_without_reportable_output": [script for script in selected_scripts if script not in output_scripts],
        "skipped_scripts": skipped_scripts or [],
        "timed_out_scripts": _nmap_timed_out_scripts(output_lines, selected_scripts) if timed_out else [],
        "failed_scripts": list(selected_scripts) if execution_failed and not timed_out else [],
    }


def run_nmap_job(job_id, target_ip, scan_profile, nse_profile, ports, custom_scripts, service_hints=None):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job or job.get("status") == "CANCELLED":
            return
        job["status"] = "running"
        job["started_at"] = datetime.now().isoformat()
    scan_id = f"nmap_{sanitize_label(target_ip)}_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}"
    scan_dir = os.path.join(RESULTS_DIR, scan_id)
    if not is_safe_path(RESULTS_DIR, scan_dir):
        append_line(job_id, "[ERROR] Invalid Nmap result path.")
        set_job_status(job_id, "failed")
        return
    os.makedirs(scan_dir, exist_ok=True)
    timeout_requested = threading.Event()
    deadline = time.monotonic() + NMAP_APP_TIMEOUT
    stage_files = []
    stage_commands = []
    selected_scripts = []
    selection = {"detected_services": [], "selected_scripts": [], "skipped_scripts": []}
    parsed = None
    xml_complete = False
    process = None

    try:
        effective_ports, port_description = effective_nmap_ports(scan_profile, ports)
        if not effective_ports:
            raise ValueError(port_description)
        append_line(job_id, f"[NMAP] job_id={job_id} event=start target={target_ip} scan_profile={scan_profile} nse_profile={nse_profile} started_at={jobs[job_id].get('started_at')}")
        append_line(job_id, f"[*] Nmap profile: {NMAP_PROFILES[scan_profile]['label']}")
        append_line(job_id, f"[*] NSE profile: {NMAP_NSE_PROFILES[nse_profile]['label']}")
        append_line(job_id, f"[*] Target: {target_ip}")
        append_line(job_id, "[*] TCP connect scan (-sT); no privileged capabilities required.")

        if nse_profile == "vuln":
            # Stage 1: service/version detection plus lightweight HTTP/TLS/SMB
            # fingerprints. The resulting XML is the evidence source for stage 2.
            stage1_xml = os.path.join(scan_dir, "service_detection.xml")
            stage1_command = build_nmap_command(target_ip, scan_profile, "safe", ports, [], service_hints)
            stage1_command[stage1_command.index("OUTPUT_XML")] = stage1_xml
            stage_files.append(stage1_xml)
            stage_commands.append(stage1_command)
            append_line(job_id, "[NMAP] stage=service_detection selected_scripts=http-title,http-server-header,ssl-cert,ssh-hostkey,smb-os-discovery")
            process, parsed, xml_complete = _run_nmap_stage(job_id, target_ip, stage1_command, stage1_xml, deadline, "service_detection", timeout_requested)
            with jobs_lock:
                current_status = jobs.get(job_id, {}).get("status")
            if current_status == "CANCELLED" or timeout_requested.is_set() or not xml_complete:
                selected_scripts = []
            else:
                selection = select_nmap_vulnerability_scripts(parsed)
                selected_scripts = selection["selected_scripts"]
                append_line(job_id, f"[NMAP] stage=selection selected_scripts={','.join(selected_scripts) if selected_scripts else 'none'}")
                for skipped in selection["skipped_scripts"]:
                    append_line(job_id, f"[NMAP] stage=selection skipped_script={skipped['script_id']} reason={skipped['reason']}")
                if selected_scripts:
                    stage2_xml = os.path.join(scan_dir, "nmap.xml")
                    stage2_command = build_nmap_command(target_ip, scan_profile, "vuln", ports, [], service_hints, selected_scripts)
                    stage2_command[stage2_command.index("OUTPUT_XML")] = stage2_xml
                    stage_files.append(stage2_xml)
                    stage_commands.append(stage2_command)
                    append_line(job_id, f"[NMAP] stage=vulnerability_assessment selected_scripts={','.join(selected_scripts)}")
                    append_line(job_id, f"[NMAP] limits script_timeout={NMAP_SCRIPT_TIMEOUT} host_timeout={NMAP_HOST_TIMEOUT} app_timeout={NMAP_APP_TIMEOUT}s")
                    process, parsed, xml_complete = _run_nmap_stage(job_id, target_ip, stage2_command, stage2_xml, deadline, "vulnerability_assessment", timeout_requested)
                else:
                    append_line(job_id, "No compatible vulnerability checks were selected because the discovered services did not match the available script requirements.")
        else:
            xml_path = os.path.join(scan_dir, "nmap.xml")
            command = build_nmap_command(target_ip, scan_profile, nse_profile, ports, custom_scripts, service_hints)
            command[command.index("OUTPUT_XML")] = xml_path
            stage_files.append(xml_path)
            stage_commands.append(command)
            selected_scripts = recommend_nmap_scripts(service_hints or []) if nse_profile == "safe" else list(custom_scripts or []) if nse_profile == "custom" else []
            process, parsed, xml_complete = _run_nmap_stage(job_id, target_ip, command, xml_path, deadline, "scan", timeout_requested)
            if nse_profile == "safe" and xml_complete:
                selection = select_nmap_safe_scripts(parsed)
                for skipped in selection["skipped_scripts"]:
                    append_line(job_id, f"[NMAP] stage=selection skipped_script={skipped['script_id']} reason={skipped['reason']}")

        with jobs_lock:
            current_status = jobs.get(job_id, {}).get("status")
            output_lines = list(jobs.get(job_id, {}).get("output_lines", []))
        assessment = _nmap_assessment_summary(
            parsed, selection, selected_scripts, output_lines,
            timeout_requested.is_set(), bool(process is not None and process.returncode != 0),
        ) if nse_profile == "vuln" else None
        nse_execution = _nmap_execution_summary(
            parsed, nse_profile, selected_scripts, output_lines,
            timeout_requested.is_set(), bool(process is not None and process.returncode != 0),
            selection.get("skipped_scripts", []),
        ) if nse_profile != "none" else None
        result = {
            "target_ip": target_ip, "scan_profile": scan_profile, "nse_profile": nse_profile,
            "ports": effective_ports, "port_description": port_description, "scan_dir": scan_dir,
            "xml_file": next((path for path in reversed(stage_files) if os.path.isfile(path)), None),
            "stage_files": [path for path in stage_files if os.path.isfile(path)],
            "command_summary": [[x if x not in stage_files else "<job XML output>" for x in command] for command in stage_commands],
            "parsed": parsed, "selected_scripts": selected_scripts,
            "partial_xml": bool(stage_files and any(os.path.isfile(path) for path in stage_files) and not xml_complete),
            "assessment": assessment,
            "nse_execution": nse_execution,
        }
        if current_status == "CANCELLED":
            append_line(job_id, "Nmap scan cancelled by user.")
            append_line(job_id, f"[NMAP] job_id={job_id} event=final_status status=CANCELLED")
            set_job_status(job_id, "CANCELLED", result)
        elif timeout_requested.is_set():
            append_line(job_id, "Nmap scan timed out.")
            append_line(job_id, f"[NMAP] job_id={job_id} event=final_status status=TIMED_OUT")
            set_job_status(job_id, "TIMED_OUT", result)
        elif process is not None and process.returncode != 0:
            append_line(job_id, f"[!] Nmap exited with code {process.returncode}.")
            append_line(job_id, f"[NMAP] job_id={job_id} event=final_status status=FAILED")
            set_job_status(job_id, "failed", result)
        elif not xml_complete:
            append_line(job_id, "[!] Nmap XML was incomplete; the scan was not reported as successful.")
            append_line(job_id, f"[NMAP] job_id={job_id} event=final_status status=FAILED")
            set_job_status(job_id, "failed", result)
        else:
            open_ports = sum(1 for h in parsed["hosts"] for p in h["ports"] if p["state"] == "open")
            append_line(job_id, f"[✓] Nmap complete. {open_ports} open TCP port(s) recorded from XML.")
            filtered = (parsed.get("port_state_counts") or {}).get("filtered", 0)
            if not open_ports and filtered:
                append_line(job_id, "[!] Nmap executed successfully, but all scanned TCP ports were filtered or received no response. Verify that the target is online, the IP is current, and the VPN/network route is working.")
            append_line(job_id, f"[NMAP] job_id={job_id} event=final_status status=COMPLETED")
            set_job_status(job_id, "completed", result)
    except Exception as exc:
        with jobs_lock:
            current_status = jobs.get(job_id, {}).get("status")
        if current_status == "CANCELLED":
            append_line(job_id, "Nmap scan cancelled by user.")
            set_job_status(job_id, "CANCELLED")
        elif timeout_requested.is_set():
            append_line(job_id, "Nmap scan timed out.")
            set_job_status(job_id, "TIMED_OUT")
        else:
            log_event(logger, logging.WARNING, "job_error", job_id)
            append_line(job_id, "[ERROR] Nmap scan operation failed. Check server logs for details.")
            set_job_status(job_id, "failed")


# ─────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────

# ─────────────────────────────────────────────
#  NUCLEI WEB VULNERABILITY ASSESSMENT
# ─────────────────────────────────────────────

def _nuclei_tokens(value):
    if isinstance(value, str):
        return {x.strip().lower() for x in re.split(r"[,\s]+", value) if x.strip()}
    if isinstance(value, list):
        return {str(x).strip().lower() for x in value if str(x).strip()}
    return set()


def _nuclei_hash(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _nuclei_safe_values(value):
    """Reject includes/remote references and unsafe protocol declarations."""
    if isinstance(value, dict):
        return all(_nuclei_safe_values(k) and _nuclei_safe_values(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_nuclei_safe_values(v) for v in value)
    if isinstance(value, str):
        lower = value.lower()
        return not ("file://" in lower or "javascript:" in lower or "code:" in lower or "../" in lower or re.search(r"https?://", lower))
    return True


def _read_custom_approval(item):
    """Only exact, typed decisions for this ID and content can grant approval."""
    template_id = item["id"]
    if not template_id.strip() or any(c in template_id for c in ("/", "\\", "\x00")):
        item["unsafe_reason"] = "invalid custom template identifier"
        return
    try:
        with open(os.path.join(NUCLEI_METADATA_DIR, template_id + ".json"), encoding="utf-8") as fh:
            meta = json.load(fh, object_pairs_hook=unique_fields)
    except FileNotFoundError:
        # A new upload has no administrative decision yet.
        item["approval_issue"] = "missing"
        return
    except OSError:
        item["approval_issue"] = "unavailable"
        return
    except (ValueError, RecursionError):
        item["approval_issue"] = "invalid"
        return
    # Historical records omit id and are keyed by filename.
    if (not isinstance(meta, dict) or meta.get("id", template_id) != template_id
            or not isinstance(meta.get("approved"), bool) or not isinstance(meta.get("enabled"), bool)
            or not isinstance(meta.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", meta["sha256"])):
        item["approval_issue"] = "invalid"
    elif meta["sha256"] != item["sha256"]:
        item["approval_issue"] = "changed"
    else:
        item.update(approved=meta["approved"], enabled=meta["enabled"], approval_hash=meta["sha256"])


def _nuclei_item_from_yaml(path, source):
    if yaml is None:
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            doc = next((d for d in yaml.safe_load_all(fh) if isinstance(d, dict)), None)
        if not isinstance(doc, dict) or not isinstance(doc.get("id"), str) or not isinstance(doc.get("info"), dict):
            return None
        info = doc["info"]
        tags = _nuclei_tokens(info.get("tags", []))
        protocols = _nuclei_tokens(doc.get("type", doc.get("protocols", [])))
        if not protocols:
            protocols = {k.lower() for k in ("http", "dns", "network", "headless", "javascript") if k in doc}
        item = {
            "id": doc["id"], "name": str(info.get("name", doc["id"])),
            "severity": str(info.get("severity", "unknown")).lower(), "tags": sorted(tags),
            "protocols": sorted(protocols), "author": info.get("author", ""),
            "description": info.get("description", ""), "reference": info.get("reference", []),
            "path": os.path.abspath(path), "source": source, "sha256": _nuclei_hash(path),
            "approved": False, "enabled": source == "official", "approval_hash": None,
            "unsafe_reason": None,
        }
        # Keep the template's own applicability metadata.  A tag match is not
        # sufficient evidence for a CVE; these fields let selection explain
        # what was actually observed and what remains unverified.
        metadata = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
        item["metadata"] = metadata
        item["cve_classified"] = bool(
            "cve" in tags or re.search(r"^cve[-_]\d{4}[-_]\d+", doc["id"], re.I)
        )
        item["relative_path"] = os.path.relpath(path, NUCLEI_OFFICIAL_TEMPLATES_DIR if source == "official" else NUCLEI_CUSTOM_TEMPLATES_DIR)
        if source == "custom":
            _read_custom_approval(item)
            if item["unsafe_reason"]:
                return item
        dangerous = sorted(tags & NUCLEI_DANGEROUS_TAGS)
        if dangerous:
            item["unsafe_reason"] = "prohibited tags: " + ", ".join(dangerous)
        elif source == "custom" and (not _nuclei_safe_values(doc) or protocols - {"http", "https"}):
            item["unsafe_reason"] = "custom template contains remote/includes or a non-HTTP protocol"
        return item
    except (OSError, ValueError, StopIteration, yaml.YAMLError):
        return None


def nuclei_template_inventory(refresh=False, *, refresh_custom=False):
    with _nuclei_inventory_lock:
        cached = _nuclei_inventory_cache["items"]
        if cached and not refresh and not refresh_custom:
            return list(cached)
        reuse_official = cached and not refresh
        items = [x for x in cached if x["source"] == "official"] if reuse_official else []
        custom_ids = {}
        for root, source in ((NUCLEI_OFFICIAL_TEMPLATES_DIR, "official"), (NUCLEI_CUSTOM_TEMPLATES_DIR, "custom")):
            if source == "official" and reuse_official:
                continue
            if not os.path.isdir(root):
                continue
            for directory, _, files in os.walk(root):
                for name in sorted(files):
                    if name.endswith((".yaml", ".yml")):
                        item = _nuclei_item_from_yaml(os.path.join(directory, name), source)
                        if item:
                            if source == "custom":
                                prior = custom_ids.setdefault(item["id"], item)
                                if prior is not item:
                                    prior["unsafe_reason"] = item["unsafe_reason"] = "ambiguous custom template ID"
                            items.append(item)
        _nuclei_inventory_cache.update({"items": items, "loaded_at": time.time()})
        return list(items)


def _nuclei_policy(item, category):
    if category == "custom" and item.get("source") != "custom":
        return False, "official templates are not eligible for the custom category"
    if category != "custom" and item.get("source") != "official":
        return False, "operator templates are isolated from official categories"
    if item.get("unsafe_reason"):
        return False, item["unsafe_reason"]
    if item["source"] == "custom" and (
            item.get("approval_issue") is not None or item.get("approved") is not True or item.get("enabled") is not True
            or not isinstance(item.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
            or item.get("approval_hash") != item["sha256"]):
        return False, "custom template is not approved and enabled for this exact hash"
    if category == "cve" and not item.get("cve_classified"):
        return False, "template is not classified as CVE"
    if category == "basic":
        if item["id"].lower() not in NUCLEI_BASIC_ALLOWLIST:
            return False, "template ID is not in the curated basic allowlist"
    if category == "web" and not ({"http", "https"} & set(item["protocols"])):
        return False, "not an HTTP template"
    if category == "web":
        # Official repositories contain many valid HTTP checks that are not in
        # our historical small allowlist.  Keep the allowlist as an explicit
        # fast path, but discover safe HTTP vulnerability/misconfiguration
        # templates by their signed repository path and metadata as well.
        rel = item.get("relative_path", "").lower().replace(os.sep, "/")
        web_path = any(part in rel.split("/") for part in ("misconfiguration", "vulnerabilities", "exposures", "miscellaneous"))
        if item["id"].lower() not in NUCLEI_WEB_ALLOWLIST and not web_path:
            return False, "HTTP template is outside the safe web vulnerability/misconfiguration scope"
        if re.search(r"(^|[-_/])(cve|cloud|kubernetes)([-_/]|$)", rel):
            return False, "CVE/cloud template is assessed by the CVE or infrastructure policy"
    return True, "selected by the curated policy"


def _nuclei_web_rank(item, evidence):
    """Rank safe web checks; inferred evidence never proves applicability."""
    rel = item.get("relative_path", "").lower().replace(os.sep, "/")
    tags = set(item.get("tags", []))
    unsupported = {"cloud", "azure", "aws", "gcp", "iot", "wordpress", "drupal", "joomla", "cms", "kubernetes", "network", "dns", "ssl"}
    if tags & unsupported or any(token in rel for token in ("cloud/", "/iot/", "/cms/", "/kubernetes/")):
        return None, "unrelated cloud, IoT, CMS, or infrastructure template"
    if item["id"].lower() in NUCLEI_WEB_ALLOWLIST:
        return 0, "curated high-priority web check"
    if tags & {"misconfig", "exposure", "swagger", "openapi", "api", "headers", "cors"}:
        return 1, "safe exposure or misconfiguration metadata"
    confirmed = evidence["technologies"]
    if tags & confirmed:
        return 2, "confirmed technology tag matched"
    if tags & evidence["inferred"]:
        return 3, "inferred technology tag used only for prioritization"
    return 4, "generic safe web check"


def _nuclei_technology_evidence(technologies):
    """Normalize explicit HTTPX evidence without inventing fingerprints."""
    evidence = {"technologies": set(), "inferred": set(), "versions": {}, "fingerprints": {}, "cpes": set(), "generic_http": [], "provenance": [], "raw": technologies or []}
    rows = technologies if isinstance(technologies, list) else [technologies]
    for value in rows:
        if isinstance(value, dict):
            names = value.get("confirmed") or value.get("tech") or value.get("technologies") or value.get("technology") or []
            inferred = value.get("inferred") or []
            version = value.get("version")
            row_versions = value.get("versions") if isinstance(value.get("versions"), dict) else {}
            row_fingerprints = value.get("fingerprints") if isinstance(value.get("fingerprints"), dict) else {}
            fingerprint = value.get("fingerprint") or value.get("product") or value.get("webserver") or value.get("server")
            cpes = value.get("cpe") or value.get("cpes") or []
            generic = value.get("generic_http")
            if generic:
                evidence["generic_http"].append(generic)
            evidence["inferred"].update(_nuclei_tokens(inferred))
            if value.get("provenance"):
                evidence["provenance"].append(value["provenance"])
        else:
            names, version, fingerprint = value, None, None
            row_versions, row_fingerprints = {}, {}
            cpes = []
        for name in _nuclei_tokens(names):
            match = re.match(r"(.+?)[@:](\d+(?:\.\d+){1,3})$", name)
            if match:
                name, version = match.group(1), version or match.group(2)
            evidence["technologies"].add(name)
            if version:
                evidence["versions"][name] = str(version)
            elif name in row_versions:
                evidence["versions"][name] = str(row_versions[name])
            if fingerprint:
                evidence["fingerprints"][name] = str(fingerprint)
            elif name in row_fingerprints:
                evidence["fingerprints"][name] = str(row_fingerprints[name])
        evidence["cpes"].update(_nuclei_tokens(cpes))
    return evidence


def _nuclei_cve_applicability(item, evidence):
    """Return (state, reason, matched technologies) for conservative CVE scope."""
    template_id = item["id"].lower()
    tech = evidence["technologies"]
    metadata = item.get("metadata") or {}
    required_cpes = _nuclei_tokens(metadata.get("cpe") or metadata.get("cpe23") or metadata.get("cpes") or [])
    if required_cpes:
        matched_cpes = sorted(required_cpes & evidence["cpes"])
        if not matched_cpes:
            return "insufficient_evidence", "template CPE prerequisite is not present in reliable target evidence", []
        return "confirmed", "template CPE matched reliable target evidence", matched_cpes
    required = metadata.get("technology") or metadata.get("technologies") or metadata.get("product")
    required = _nuclei_tokens(required)
    if required and not (required & tech):
        return "insufficient_evidence", "template metadata prerequisites are not present in reliable technology evidence", []
    required_version = metadata.get("version") or metadata.get("versions")
    if required_version and not any(name in evidence["versions"] for name in required or tech):
        return "possible", "technology is present, but the template's required version is not verified", sorted(required & tech or tech)
    # These CVEs are commonly over-selected when only the front-end server is
    # detected.  nginx is not ingress-nginx and nginx is not PHP-FPM.
    if "1974-k8s" in template_id or "ingress-nginx" in " ".join(item.get("tags", [])):
        required = {"ingress-nginx", "kubernetes", "k8s"}
        if not ("ingress-nginx" in tech or ("kubernetes" in tech and ("ingress" in tech or "k8s" in tech))):
            return "insufficient_evidence", "requires verified Kubernetes ingress-nginx evidence; nginx alone is insufficient", []
        return "confirmed", "verified ingress-nginx/Kubernetes evidence", sorted(required & tech or {"ingress-nginx"})
    if template_id in {"cve-2019-11043"} or "php-fpm" in " ".join(item.get("tags", [])):
        if not ({"php", "php-fpm", "php-fpm"} & tech):
            return "insufficient_evidence", "requires verified PHP-FPM/PHP evidence; nginx alone is insufficient", []
        if not any(name in evidence["versions"] for name in ("php", "php-fpm")):
            return "possible", "PHP/PHP-FPM detected, but the required version is not verified", sorted({"php", "php-fpm"} & tech)
        return "confirmed", "PHP/PHP-FPM and version evidence verified", sorted({"php", "php-fpm"} & tech)
    tags = set(item.get("tags", []))
    required = tags - {"cve", "http", "https", "vulnerability", "vuln"}
    matched = sorted(required & tech)
    if not matched:
        return "insufficient_evidence", "template prerequisites are not present in reliable technology evidence", []
    if any(name in evidence["versions"] for name in matched):
        return "confirmed", "technology and version evidence matched", matched
    return "possible", "technology matched, but a required version/configuration is not verified", matched


def select_nuclei_templates(categories, technologies=None, web_budget=None):
    evidence = _nuclei_technology_evidence(technologies or [])
    # Other processes can revoke approval or replace a file without invalidating
    # this process's cache. Recheck custom hashes and policy on every selection.
    inventory = nuclei_template_inventory(refresh_custom="custom" in categories)
    selected, skipped, seen = [], [], set()
    for category in categories:
        for item in inventory:
            if item["id"] in seen:
                continue
            ok, reason = _nuclei_policy(item, category)
            web_rank = None
            if ok and category == "web":
                web_rank, reason = _nuclei_web_rank(item, evidence)
                if web_rank is None:
                    ok = False
            if ok and category == "cve":
                applicability, applicability_reason, matched = _nuclei_cve_applicability(item, evidence)
                if applicability == "insufficient_evidence":
                    ok, reason = False, applicability_reason
            if ok:
                selected.append({"category": category, "id": item["id"], "path": item["path"], "reason": reason,
                                 "required_technology": matched if category == "cve" else [],
                                 "applicability": applicability if category == "cve" else "not_applicable",
                                 "applicability_reason": applicability_reason if category == "cve" else "policy-selected check",
                                 "web_rank": web_rank,
                                 "severity": item["severity"],
                                 "validation_status": "pending", "signature_status": "enforced", "source": item["source"]})
                seen.add(item["id"])
            else:
                skipped.append({"category": category, "id": item["id"], "reason": reason,
                                "applicability": "insufficient_evidence" if category == "cve" and "evidence" in reason else "not_selected"})
    budget_excluded = []
    if "web" in categories and web_budget is not None:
        web_selected = [item for item in selected if item["category"] == "web"]
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
        web_selected.sort(key=lambda item: (item.get("web_rank", 99), severity_rank.get(item.get("severity"), 5), item["id"]))
        keep = {item["id"] for item in web_selected[:web_budget]}
        for item in web_selected[web_budget:]:
            skipped.append({"category": "web", "id": item["id"], "reason": f"excluded by web template budget ({web_budget})", "applicability": "budget_excluded"})
            budget_excluded.append(item["id"])
        selected = [item for item in selected if item["category"] != "web" or item["id"] in keep]
        selected.sort(key=lambda item: (0, item.get("web_rank", 99), severity_rank.get(item.get("severity"), 5), item["id"]) if item["category"] == "web" else (1, 0, 0, item["id"]))
    cve_candidates = [item for item in inventory if item.get("source") == "official" and item.get("cve_classified")]
    reason_counts = {}
    for item in skipped:
        reason_counts[item["reason"]] = reason_counts.get(item["reason"], 0) + 1
    return {"selected": selected, "skipped": skipped, "technologies": sorted(evidence["technologies"]),
            "technology_evidence": {"detected": sorted(evidence["technologies"]), "inferred": sorted(evidence["inferred"]), "versions": evidence["versions"], "fingerprints": evidence["fingerprints"], "cpes": sorted(evidence["cpes"]), "generic_http": evidence["generic_http"], "provenance": evidence["provenance"], "raw": evidence["raw"]},
            "cve_candidate_count": len(cve_candidates), "skipped_by_reason": reason_counts,
            "applicable_count": len(selected) + len(budget_excluded), "web_budget": web_budget,
            "budget_excluded": budget_excluded}


def validate_nuclei_targets(raw_targets):
    if isinstance(raw_targets, str):
        raw_targets = re.split(r"[\r\n,]+", raw_targets)
    if not isinstance(raw_targets, list):
        return [], "targets must be a list or newline-separated string"
    normalized = []
    for raw in raw_targets:
        target = str(raw).strip()
        if not target:
            continue
        if not re.match(r"^https?://", target, re.I):
            target = "https://" + target
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or len(target) > 2048 or not (is_valid_domain(parsed.hostname) or is_valid_ip_target(parsed.hostname)):
            return [], f"invalid web target: {raw}"
        normalized.append(target.rstrip("/"))
    normalized = list(dict.fromkeys(normalized))
    if not normalized:
        return [], "at least one target is required"
    if len(normalized) > NUCLEI_MAX_TARGETS:
        return [], f"maximum target count is {NUCLEI_MAX_TARGETS}"
    return normalized, ""


def validate_virtual_host_mapping(mapping):
    """Validate an authorized, discovered IP/hostname route for HTTP tools.

    The hostname remains the logical URL host while the job-scoped proxy pins
    the connection to the discovered IP.  This deliberately requires discovery
    provenance and an authorization marker; callers cannot submit an arbitrary
    hostname-to-IP pair as an implicit DNS override.
    """
    if not isinstance(mapping, dict):
        return None, "virtual-host mapping must be an object"
    ip = str(mapping.get("original_target_ip") or mapping.get("ip") or "").strip()
    hostname = str(mapping.get("discovered_hostname") or mapping.get("hostname") or "").strip().lower().rstrip(".")
    scheme = str(mapping.get("scheme") or "").strip().lower()
    source = str(mapping.get("discovery_source") or "").strip()
    evidence = mapping.get("discovery_evidence")
    authorized = mapping.get("authorized") is True or mapping.get("authorization_status") in (True, "authorized", "in_scope")
    try:
        port = int(mapping.get("port"))
    except (TypeError, ValueError):
        port = 0
    if not is_valid_ip_target(ip) or "://" in ip or not is_safe_scan_target_ip(ip)[0]:
        return None, "virtual-host original target IP is not allowed"
    if not is_valid_domain(hostname):
        return None, "virtual-host hostname is invalid"
    if scheme not in ("http", "https") or not (1 <= port <= 65535):
        return None, "virtual-host scheme or port is invalid"
    if not source or evidence in (None, "", [], {}):
        return None, "virtual-host discovery provenance is required"
    if not authorized:
        return None, "virtual-host mapping is not authorized/in scope"
    url = f"{scheme}://{hostname}"
    if port != (443 if scheme == "https" else 80):
        url += f":{port}"
    return {"original_target_ip": ip, "discovered_hostname": hostname, "scheme": scheme,
            "port": port, "discovery_source": source, "discovery_evidence": evidence,
            "authorization_status": "authorized", "authorized": True, "url": url}, ""


def normalize_nuclei_target_mappings(raw_targets):
    """Return logical URLs plus validated virtual-host records for a job."""
    values = re.split(r"[\r\n,]+", raw_targets) if isinstance(raw_targets, str) else raw_targets
    if not isinstance(values, list):
        return [], [], "targets must be a list or newline-separated string"
    urls, mappings = [], []
    for value in values:
        if isinstance(value, dict):
            mapping, error = validate_virtual_host_mapping(value)
            if error:
                return [], [], error
            urls.append(mapping["url"])
            mappings.append(mapping)
            continue
        target, error = validate_nuclei_targets([value])
        if error:
            return [], [], error
        urls.extend(target)
    urls = list(dict.fromkeys(urls))
    if len(urls) > NUCLEI_MAX_TARGETS:
        return [], [], f"maximum target count is {NUCLEI_MAX_TARGETS}"
    return urls, mappings, ""


def resolve_hostname_diagnostic(target, timeout=5):
    """Resolve and probe HTTP/HTTPS without inventing HTTPS availability."""
    raw_target = str(target or "").strip()
    if not raw_target:
        return {"target": raw_target, "status": "UNREACHABLE", "error": "target is required"}
    explicit_scheme = bool(re.match(r"^https?://", raw_target, re.I))
    candidate = raw_target if explicit_scheme else "http://" + raw_target
    if not is_valid_url(candidate):
        return {"target": raw_target, "status": "UNREACHABLE", "error": "Invalid target. Use a hostname, IPv4 address, or HTTP/HTTPS URL."}
    parsed = urlparse(candidate)
    hostname = parsed.hostname
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [str(literal)]
        source = "literal IP target"
    except ValueError:
        try:
            resolved = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(item[4][0] for item in resolved))
            source = "container resolver (Docker/CoreDNS)"
        except (OSError, socket.gaierror) as exc:
            protocols = [parsed.scheme] if explicit_scheme else ["http", "https"]
            protocol_results = {scheme: {"attempted": False, "connection_success": False,
                                         "response_received": False, "resolved_ip": None,
                                         "error_category": "dns_failure",
                                         "error": "hostname could not be resolved"}
                                for scheme in protocols}
            return {"target": raw_target, "hostname": hostname, "status": "DNS_FAILURE",
                    "resolved_ips": [], "resolution_source": "container resolver (Docker/CoreDNS)",
                    "resolution_error": f"{type(exc).__name__}: hostname could not be resolved",
                    "protocol_results": protocol_results}

    protocols = [parsed.scheme] if explicit_scheme else ["http", "https"]
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    protocol_results = {}
    for scheme in protocols:
        port = parsed.port if explicit_scheme and parsed.port else (443 if scheme == "https" else 80)
        host_header = hostname if port == (443 if scheme == "https" else 80) else f"{hostname}:{port}"
        check = {"attempted": True, "connection_success": False, "response_received": False,
                 "http_status": None, "resolved_ip": None, "host_header": host_header,
                 "host_header_preserved": False, "tls_sni": hostname if scheme == "https" else None,
                 "tls_sni_status": "not_applicable" if scheme == "http" else "not_attempted",
                 "error_category": None, "error": None}
        for address in addresses:
            sock = None
            try:
                sock = socket.create_connection((address, port), timeout=timeout)
                check["connection_success"] = True
                check["resolved_ip"] = address
                if scheme == "https":
                    context = ssl.create_default_context()
                    sock = context.wrap_socket(sock, server_hostname=hostname)
                    check["tls_sni_status"] = "verified_handshake"
                request_bytes = f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode()
                sock.sendall(request_bytes)
                response = b""
                while len(response) < 8192:
                    chunk = sock.recv(min(4096, 8192 - len(response)))
                    if not chunk:
                        break
                    response += chunk
                    if b"\r\n\r\n" in response:
                        break
                match = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", response)
                if not match:
                    check["error_category"] = "protocol_error"
                    check["error"] = "no HTTP response received"
                    continue
                check["http_status"] = int(match.group(1))
                check["response_received"] = True
                check["host_header_preserved"] = True
                check["error_category"] = None
                check["error"] = None
                break
            except ssl.SSLCertVerificationError as exc:
                check["tls_sni_status"] = "sent_certificate_verification_failed"
                check["error_category"] = "tls_certificate"
                check["error"] = f"TLS certificate verification failed: {type(exc).__name__}"
            except ssl.SSLError as exc:
                check["tls_sni_status"] = "handshake_failed"
                check["error_category"] = "tls_handshake"
                check["error"] = f"TLS handshake failed: {type(exc).__name__}"
            except socket.timeout:
                check["error_category"] = "timeout"
                check["error"] = "connection timed out"
            except ConnectionRefusedError:
                check["error_category"] = "connection_refused"
                check["error"] = "connection refused"
            except OSError as exc:
                check["error_category"] = "connection_error"
                check["error"] = f"connection failed: {type(exc).__name__}"
            finally:
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass
        protocol_results[scheme] = check

    successful = [check for check in protocol_results.values() if check["response_received"]]
    failed = [check for check in protocol_results.values() if check["attempted"] and not check["response_received"]]
    if successful and failed:
        status = "PARTIAL"
    elif successful:
        status = "REACHABLE"
    else:
        status = "UNREACHABLE"
    first_success = successful[0] if successful else {}
    return {"target": raw_target, "hostname": hostname, "status": status,
            "resolved_ips": addresses, "resolution_source": source,
            "resolution_error": None, "protocol_results": protocol_results,
            # Legacy top-level fields retained for existing consumers.
            "host_header": first_success.get("host_header", hostname),
            "host_header_preserved": bool(first_success.get("host_header_preserved")),
            "tls_sni": first_success.get("tls_sni"),
            "tls_sni_status": first_success.get("tls_sni_status", "not_attempted"),
            "http_status": first_success.get("http_status"),
            "connected_ip": first_success.get("resolved_ip")}


def verify_virtual_host_connectivity(mapping, timeout=5):
    """Verify IP connectivity and Host/SNI routing without changing DNS."""
    ip, hostname = mapping["original_target_ip"], mapping["discovered_hostname"]
    port, scheme = mapping["port"], mapping["scheme"]
    result = {"dns_resolution": "not_required", "ip_connectivity": False,
              "host_header_routing": False, "tls_sni": "not_applicable",
              "status_code": None, "error": None}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            result["ip_connectivity"] = True
            if scheme == "https":
                context = ssl.create_default_context()
                with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    result["tls_sni"] = True
                    request_bytes = f"GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode()
                    tls_sock.sendall(request_bytes)
                    response = tls_sock.recv(4096)
            else:
                sock.sendall(f"GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode())
                response = sock.recv(4096)
            match = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", response or b"")
            if match:
                result["status_code"] = int(match.group(1))
                result["host_header_routing"] = True
            else:
                result["error"] = "virtual host returned no valid HTTP status"
    except ssl.SSLCertVerificationError as exc:
        result["tls_sni"] = False
        result["error"] = f"TLS certificate verification failed: {type(exc).__name__}"
    except (OSError, TimeoutError) as exc:
        result["error"] = f"IP connectivity failed: {type(exc).__name__}"
    return result


def _nuclei_findings_from_jsonl(path, category):
    findings, malformed = [], 0
    if not os.path.isfile(path):
        return findings, malformed
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if (not isinstance(row, dict) or not isinstance(row.get("template-id", ""), str)
                        or not isinstance(row.get("info", {}), dict)
                        or not isinstance(row.get("info", {}).get("classification", {}), dict)):
                    malformed += 1
                    continue
                info = row.get("info", {})
                extracted = row.get("extracted-results") or row.get("extracted_results") or []
                if not isinstance(extracted, list):
                    extracted = [extracted]
                target = row.get("matched-at") or row.get("matched_at") or row.get("host") or row.get("url") or ""
                normalized = re.sub(r"/$", "", str(target).strip()).lower()
                matcher = row.get("matcher-name") or row.get("matcher_name") or row.get("matcher") or ""
                fingerprint = hashlib.sha256(json.dumps([row.get("template-id", ""), normalized, matcher, extracted], sort_keys=True, default=str).encode()).hexdigest()
                finding = {"fingerprint": fingerprint, "name": info.get("name", row.get("template-id", "")), "template_id": row.get("template-id", ""), "severity": str(info.get("severity", "unknown")).lower(), "target": row.get("host", target), "matched_at": target, "matched_urls": [target] if target else [], "ip": row.get("ip"), "protocol": row.get("type"), "matcher_name": matcher, "extracted_results": extracted, "occurrences": 1, "cve": row.get("cve-id") or info.get("classification", {}).get("cve-id"), "cwe": row.get("cwe-id") or info.get("classification", {}).get("cwe-id"), "cvss": row.get("cvss-score") or info.get("classification", {}).get("cvss-score"), "tags": info.get("tags", []), "author": info.get("author", ""), "description": info.get("description", ""), "reference": info.get("reference", []), "category": category, "status": "potential finding",
                            "evidence": row.get("matcher-name") or row.get("matcher_name") or row.get("extracted-results") or row.get("response") or "", "details": [{"header": extracted[0] if extracted else matcher, "matched_at": target, "evidence": row.get("response") or extracted or matcher, "occurrences": 1}]}
                findings.append(finding)
            except (ValueError, TypeError):
                malformed += 1
    grouped = {}
    for finding in findings:
        # http-missing-security-headers emits one JSONL row per missing header.
        # Group by template and URL while retaining every observation in
        # details; the old fingerprint included the header and split the one
        # finding into many misleading findings.
        if finding["template_id"].lower() == "http-missing-security-headers":
            group_key = "headers:" + finding["template_id"] + ":" + re.sub(r"/$", "", str(finding.get("matched_at", "")).lower())
        else:
            group_key = finding["fingerprint"]
        current = grouped.get(group_key)
        if current is None:
            finding["fingerprint"] = hashlib.sha256(group_key.encode()).hexdigest()
            grouped[group_key] = finding
            continue
        current["occurrences"] += 1
        for value in finding.get("matched_urls", []):
            if value not in current["matched_urls"]:
                current["matched_urls"].append(value)
        for value in finding.get("extracted_results", []):
            if value not in current["extracted_results"]:
                current["extracted_results"].append(value)
        current.setdefault("details", []).extend(finding.get("details", []))
    return list(grouped.values()), malformed


def _nuclei_execution_evidence(lines):
    # Signed/loaded counts describe Nuclei's loading pipeline, not execution.
    # A JSONL finding is the only portable per-template execution proof.
    evidence = {"signed_templates_reported": None, "templates_loaded_reported": None, "runtime_errors": 0}
    diagnostics = []
    for line in lines:
        match = re.search(r"Executing\s+(\d+)\s+signed templates", line, re.I)
        if match:
            evidence["signed_templates_reported"] = int(match.group(1))
        match = re.search(r"Templates loaded for current scan:\s*(\d+)", line, re.I)
        if match:
            evidence["templates_loaded_reported"] = int(match.group(1))
        match = re.search(r"Found\s+(\d+)\s+templates? with runtime error", line, re.I)
        if match:
            evidence["runtime_errors"] += int(match.group(1))
        if re.search(r"(could not load|failed to load|unable to load|skipping template|template.*(invalid|failed))", line, re.I):
            diagnostics.append(str(line).strip()[:1000])
    if diagnostics:
        evidence["diagnostics"] = diagnostics[-100:]
    return evidence


def _nuclei_execution_accounting(chosen, findings, evidence, returncode=0):
    """Account for execution without treating template loading as execution."""
    selected_ids = list(dict.fromkeys(item["id"] for item in chosen))
    matched_ids = list(dict.fromkeys(f["template_id"] for f in findings if f.get("template_id")))
    proven_ids = [template_id for template_id in selected_ids if template_id in matched_ids]
    unverified_ids = [template_id for template_id in selected_ids if template_id not in proven_ids]
    if returncode != 0:
        status = "FAILED"
    elif not selected_ids:
        status = "UNKNOWN"
    elif not unverified_ids:
        status = "VERIFIED"
    elif proven_ids:
        status = "PARTIAL"
    else:
        status = "UNKNOWN"
    return {
        "status": status,
        "actually_executed": len(proven_ids) if status == "VERIFIED" else "UNKNOWN",
        "verified_executed": len(proven_ids),
        "verified_template_ids": proven_ids,
        "unverified_template_ids": unverified_ids,
        "matched_template_ids": matched_ids,
        "basis": "template match in Nuclei JSONL output" if proven_ids else "Nuclei provides no reliable per-template execution count",
    }


def _nuclei_missing_templates(chosen, evidence):
    """Resolve missing IDs when Nuclei diagnostics name a path or template."""
    diagnostics = "\n".join(evidence.get("diagnostics", []))
    missing = []
    for item in chosen:
        if item["id"] in diagnostics or os.path.basename(item["path"]) in diagnostics or item["path"] in diagnostics:
            missing.append({"id": item["id"], "path": item["path"], "reason": diagnostics})
    if not missing and evidence.get("templates_loaded_reported") is not None and evidence["templates_loaded_reported"] < len(chosen):
        missing = [{"id": None, "path": None, "reason": "Nuclei reported fewer loaded templates than were passed; diagnostics did not identify the template."}]
    return missing


def _collect_nuclei_process(process, job_id, deadline):
    """Drain stdout and stderr concurrently so diagnostics cannot deadlock."""
    events = queue.Queue()
    def drain(stream, name):
        try:
            for line in iter(stream.readline, ""):
                events.put((name, line.rstrip("\n")))
        finally:
            events.put((name, None))
    threads = [threading.Thread(target=drain, args=(process.stdout, "stdout"), daemon=True), threading.Thread(target=drain, args=(process.stderr, "stderr"), daemon=True)]
    for thread in threads:
        thread.start()
    closed = set()
    timed_out = False
    output_lines, stderr_lines = [], []
    while len(closed) < 2:
        with jobs_lock:
            if jobs.get(job_id, {}).get("status") == "CANCELLED":
                terminate_process_group(process.pid, job_id, "user_cancellation")
        if time.monotonic() >= deadline:
            timed_out = True
            terminate_process_group(process.pid, job_id, "application_timeout")
        try:
            stream, line = events.get(timeout=0.1)
        except queue.Empty:
            if process.poll() is not None and len(closed) == 2:
                break
            continue
        if line is None:
            closed.add(stream)
            continue
        if stream == "stderr":
            stderr_lines.append(line)
            append_line(job_id, "[NUCLEI STDERR] " + line)
        else:
            output_lines.append(line)
            append_line(job_id, line)
        if timed_out and process.poll() is not None and len(closed) == 2:
            break
    process.wait()
    return timed_out, output_lines, stderr_lines


def _nuclei_command(target_file, template_paths, output_file, options):
    command = [NUCLEI_BINARY, "-l", target_file]
    for path in template_paths:
        command.extend(["-t", path])
    if options.get("proxy_url"):
        command += ["-p", options["proxy_url"]]
    for header in options.get("headers", []):
        command += ["-H", header]
    if options.get("sni"):
        command += ["-sni", options["sni"]]
    command += ["-jsonl", "-o", output_file, "-nc", "-omit-raw", "-disable-unsigned-templates", "-disable-update-check", "-rate-limit", str(options["rate_limit"]), "-c", str(options["concurrency"]), "-bs", str(options["bulk_size"]), "-timeout", str(options["timeout"]), "-retries", str(options["retries"]), "-no-interactsh"]
    return command


def nuclei_template_provenance():
    """Read build-time provenance without trusting a user-supplied version string."""
    path = os.path.join(NUCLEI_OFFICIAL_TEMPLATES_DIR, "PROVENANCE.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if data.get("ref") and data.get("commit"):
            return data
    except (OSError, ValueError, TypeError):
        pass
    return {"ref": None, "commit": None, "verified": False}


def _nuclei_version_for_validation(binary):
    with _nuclei_validation_cache_lock:
        if _nuclei_version_cache["value"] and time.monotonic() - _nuclei_version_cache["loaded_at"] < 3600:
            return _nuclei_version_cache["value"]
    try:
        output = subprocess.check_output([binary, "-version"], text=True, stderr=subprocess.STDOUT, timeout=5)
        version = next((line.strip() for line in output.splitlines() if "Version" in line), output.strip().splitlines()[0])
    except (OSError, subprocess.TimeoutExpired, IndexError):
        version = "unknown"
    with _nuclei_validation_cache_lock:
        _nuclei_version_cache.update({"value": version, "loaded_at": time.monotonic()})
    return version


def _nuclei_validation_key(item, version):
    return (os.path.abspath(item["path"]), item.get("sha256") or _nuclei_hash(item["path"]), version)


def _register_nuclei_process(job_id, process, role):
    if not job_id:
        return
    with jobs_lock:
        job = jobs.get(job_id)
        if job is not None:
            job.setdefault("processes", {})[process.pid] = {"process": process, "role": role}
            job["pid"] = process.pid


def _unregister_nuclei_process(job_id, process):
    if not job_id:
        return
    with jobs_lock:
        job = jobs.get(job_id)
        if job is not None:
            job.get("processes", {}).pop(process.pid, None)
            if job.get("pid") == process.pid:
                job.pop("pid", None)


def _nuclei_job_cancelled(job_id):
    with jobs_lock:
        return bool(job_id and jobs.get(job_id, {}).get("status") == "CANCELLED")


def _terminate_nuclei_job_processes(job_id, reason):
    """Terminate every tracked validation/scan process owned by a Nuclei job."""
    with jobs_lock:
        job = jobs.get(job_id, {})
        pids = set(job.get("processes", {}).keys())
        if job.get("pid"):
            pids.add(job["pid"])
    for pid in pids:
        terminate_process_group(pid, job_id, reason=reason)


def _validate_nuclei_selection(selected, job_id=None, progress=None):
    """Batch validate only policy-selected templates with hash/version caching."""
    validated, rejected = [], []
    stats = progress if progress is not None else {}
    stats.update({"awaiting_validation": 0, "validated": 0, "validation_failures": 0, "cache_hits": 0, "batches_total": 0, "batches_completed": 0})
    if _nuclei_job_cancelled(job_id):
        rejected = [{**item, "validation_status": "rejected", "validation_reason": "validation cancelled"} for item in selected]
        stats["validation_failures"] = len(rejected)
        return validated, rejected
    binary = shutil.which(NUCLEI_BINARY)
    if not binary:
        return [], [{**item, "validation_status": "rejected", "validation_reason": "Nuclei binary unavailable"} for item in selected]
    version = _nuclei_version_for_validation(binary)
    pending = []
    for item in selected:
        try:
            key = _nuclei_validation_key(item, version)
        except OSError:
            rejected.append({**item, "validation_status": "rejected", "validation_reason": "template file unavailable"})
            continue
        with _nuclei_validation_cache_lock:
            cached = _nuclei_validation_cache.get(key)
        if cached:
            stats["cache_hits"] += 1
            destination = validated if cached["ok"] else rejected
            destination.append({**item, "validation_status": "validated" if cached["ok"] else "rejected", **({} if cached["ok"] else {"validation_reason": cached["reason"]}), "validation_cache_hit": True})
        else:
            pending.append((item, key))
    stats["awaiting_validation"] = len(pending)
    stats["batches_total"] = (len(pending) + NUCLEI_VALIDATION_BATCH_SIZE - 1) // NUCLEI_VALIDATION_BATCH_SIZE
    for offset in range(0, len(pending), NUCLEI_VALIDATION_BATCH_SIZE):
        if _nuclei_job_cancelled(job_id):
            rejected.extend({**item, "validation_status": "rejected", "validation_reason": "validation cancelled"} for item, _ in pending[offset:])
            break
        batch = pending[offset:offset + NUCLEI_VALIDATION_BATCH_SIZE]
        command = [binary, "-validate", "-disable-unsigned-templates"]
        for item, _ in batch:
            command.extend(["-t", item["path"]])
        append_line(job_id, f"[NUCLEI] validation batch {stats['batches_completed'] + 1}/{stats['batches_total']}: {len(batch)} template(s)") if job_id else None
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            _register_nuclei_process(job_id, process, "nuclei_validation")
            deadline = time.monotonic() + NUCLEI_VALIDATION_TIMEOUT
            cancelled = False
            while process.poll() is None and time.monotonic() < deadline:
                if _nuclei_job_cancelled(job_id):
                    cancelled = True
                    terminate_process_group(process.pid, job_id, "validation_cancellation")
                    break
                time.sleep(0.05)
            if process.poll() is None:
                if not cancelled:
                    terminate_process_group(process.pid, job_id, "validation_timeout")
                stdout, stderr = process.communicate()
                reason = "validation cancelled" if cancelled else "validation timed out"
            else:
                stdout, stderr = process.communicate()
                reason = (stderr or stdout or "batch validation failed").strip().splitlines()[-1][:500]
            _unregister_nuclei_process(job_id, process)
            if _nuclei_job_cancelled(job_id):
                rejected.extend({**item, "validation_status": "rejected", "validation_reason": "validation cancelled"} for item, _ in batch)
                break
            for item, key in batch:
                failed_for_item = process.returncode != 0 and (item["id"].lower() in (stdout + stderr).lower() or os.path.basename(item["path"]).lower() in (stdout + stderr).lower())
                ok = process.returncode == 0 or not failed_for_item
                # A batch-level error that cannot be attributed safely rejects
                # the batch rather than executing unvalidated templates.
                if process.returncode != 0 and not failed_for_item:
                    ok = False
                result = {"ok": ok, "reason": reason}
                with _nuclei_validation_cache_lock:
                    _nuclei_validation_cache[key] = result
                if ok:
                    validated.append({**item, "validation_status": "validated"})
                else:
                    rejected.append({**item, "validation_status": "rejected", "validation_reason": reason})
            stats["batches_completed"] += 1
        except OSError as exc:
            rejected.extend({**item, "validation_status": "rejected", "validation_reason": type(exc).__name__} for item, _ in batch)
            stats["batches_completed"] += 1
    stats["validated"] = len(validated)
    stats["validation_failures"] = len(rejected)
    return validated, rejected


def _nuclei_runtime_error_count(lines):
    count = 0
    for line in lines:
        match = re.search(r"Found\s+(\d+)\s+templates? with runtime error", line, re.I)
        if match:
            count += int(match.group(1))
    return count


def _nuclei_httpx_evidence_row(row):
    """Convert one HTTPX JSON object into provenance-preserving evidence.

    HTTPX's Wappalyzer result is confirmed technology evidence.  Header
    product names are also confirmed as observations, while HTML markers and
    script names are only inferred.  Neither inference creates a version or
    CPE.
    """
    if not isinstance(row, dict):
        return None
    confirmed = set(_nuclei_tokens(row.get("tech") or row.get("technologies") or []))
    inferred = set()
    versions = {}
    fingerprints = {}
    cpes = set(_nuclei_tokens(row.get("cpe") or row.get("cpes") or []))
    provenance = []
    for name in (row.get("webserver"), row.get("server")):
        if not name or not isinstance(name, str):
            continue
        match = re.match(r"^\s*([^/\s]+)(?:/([0-9][0-9A-Za-z._-]*))?", name)
        if match:
            product = match.group(1).lower()
            confirmed.add(product)
            fingerprints[product] = name
            if match.group(2):
                versions[product] = match.group(2)
            provenance.append({"source": "httpx", "field": "webserver/server", "value": name, "confidence": "high"})
    for header_name, header_value in (row.get("header") or {}).items() if isinstance(row.get("header"), dict) else []:
        lowered = str(header_name).lower()
        value = str(header_value)
        if lowered not in {"server", "x-powered-by", "x-generator"}:
            continue
        match = re.match(r"^\s*([^/\s]+)(?:/([0-9][0-9A-Za-z._-]*))?", value)
        if match:
            product = match.group(1).lower()
            confirmed.add(product)
            fingerprints[product] = value
            if match.group(2):
                versions[product] = match.group(2)
            provenance.append({"source": "response_header", "field": lowered, "value": value, "confidence": "high"})
    body = str(row.get("body_preview") or row.get("body-preview") or "")
    if re.search(r"<app-root\b|\bng-version\s*=", body, re.I):
        inferred.add("angular")
        provenance.append({"source": "html", "field": "angular_marker", "confidence": "medium"})
    if re.search(r"\bjuice\s*shop\b|owasp\s+juice", body, re.I) or re.search(r"\bjuice\s*shop\b|owasp\s+juice", str(row.get("title") or ""), re.I):
        inferred.add("owasp juice shop")
        provenance.append({"source": "html/title", "field": "juice_shop_marker", "confidence": "medium"})
    for script in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.I):
        lowered = script.lower()
        for marker, technology in (("jquery", "jquery"), ("bootstrap", "bootstrap"), ("react", "react"), ("vue", "vue")):
            if marker in lowered:
                inferred.add(technology)
                provenance.append({"source": "html_script", "field": "script_src", "value": script, "confidence": "low"})
    generic_http = {"url": row.get("url") or row.get("input"), "status_code": row.get("status_code") or row.get("status-code"), "title": row.get("title"), "content_type": row.get("content_type") or row.get("content-type")}
    generic_http = {key: value for key, value in generic_http.items() if value not in (None, "")}
    if not confirmed and not inferred and not cpes and not generic_http:
        return None
    return {"confirmed": sorted(confirmed), "inferred": sorted(inferred), "versions": versions, "fingerprints": fingerprints, "cpes": sorted(cpes), "generic_http": generic_http, "provenance": provenance, "source": "httpx", "raw": row}


def _detect_nuclei_technologies(job_id, target_file, deadline, proxy_url=None):
    """Use the already-installed HTTPX probe for transparent tech evidence.

    It is best-effort: inability to fingerprint never expands the template
    scope. The subprocess remains part of the same application job.
    """
    httpx = shutil.which("httpx")
    if not httpx:
        append_line(job_id, "[!] Technology detection unavailable; using conservative generic selection.")
        return []
    try:
        command = [httpx, "-l", target_file, "-tech-detect", "-json", "-silent", "-status-code", "-content-type", "-title", "-server", "-body-preview", "4096", "-include-response-header"]
        if proxy_url:
            command += ["-proxy", proxy_url]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, start_new_session=True)
        detection_deadline = min(deadline, time.monotonic() + NUCLEI_STAGE_TIMEOUT)
        _register_nuclei_process(job_id, process, "httpx_technology_detection")
        evidence_rows = []
        while True:
            with jobs_lock:
                if jobs.get(job_id, {}).get("status") == "CANCELLED":
                    terminate_process_group(process.pid, job_id, "user_cancellation")
                    process.wait()
                    _unregister_nuclei_process(job_id, process)
                    return []
            if time.monotonic() >= detection_deadline:
                terminate_process_group(process.pid, job_id, "technology_detection_timeout")
                process.wait()
                _unregister_nuclei_process(job_id, process)
                append_line(job_id, "[!] Technology detection timed out; continuing conservatively.")
                return []
            line = process.stdout.readline()
            if line:
                append_line(job_id, "[HTTPX] " + line.rstrip("\n"))
                try:
                    row = json.loads(line)
                    evidence = _nuclei_httpx_evidence_row(row)
                    if evidence:
                        evidence_rows.append(evidence)
                except (ValueError, TypeError):
                    continue
            elif process.poll() is not None:
                break
            else:
                time.sleep(0.05)
        _unregister_nuclei_process(job_id, process)
        detected = sorted({name for row in evidence_rows for name in _nuclei_tokens(row.get("confirmed", []) or row.get("tech", []))})
        append_line(job_id, f"[+] Technology detection completed: {', '.join(detected) or 'no reliable technology evidence'}")
        return evidence_rows
    except OSError:
        append_line(job_id, "[!] Technology detection could not be started; continuing conservatively.")
        return []


def run_nuclei_job(job_id, targets, profile, options, target_mappings=None):
    scan_dir = os.path.join(RESULTS_DIR, f"nuclei_{job_id}")
    os.makedirs(scan_dir, exist_ok=True)
    set_job_status(job_id, "running")
    deadline = time.monotonic() + options["app_timeout"]
    profile_config = NUCLEI_PROFILES[profile]
    categories = profile_config["categories"]
    result = {"targets": targets, "profile": profile, "categories": {}, "findings": [], "selection": {}, "technologies": [], "scan_dir": scan_dir,
              "template_provenance": nuclei_template_provenance()}
    virtual_proxy = None
    try:
        target_mappings = target_mappings or []
        if target_mappings:
            connectivity = []
            for mapping in target_mappings:
                check = verify_virtual_host_connectivity(mapping)
                check.update({"original_target_ip": mapping["original_target_ip"], "discovered_hostname": mapping["discovered_hostname"], "scheme": mapping["scheme"], "port": mapping["port"]})
                connectivity.append(check)
            result["virtual_host_mappings"] = target_mappings
            result["target_connectivity"] = connectivity
            failed = [x for x in connectivity if not (x["ip_connectivity"] and x["host_header_routing"] and (x["tls_sni"] in (True, "not_applicable")))]
            if failed:
                result["status"] = "FAILED"
                result["message"] = "Virtual-host target connectivity failed; Nuclei was not started."
                append_line(job_id, "[FAILED] Virtual-host connectivity verification failed; Nuclei was not started.")
                set_job_status(job_id, "failed", result)
                return
            virtual_proxy = PinningProxyServer(mappings=[{"hostname": x["discovered_hostname"], "ip": x["original_target_ip"], "port": x["port"]} for x in target_mappings]).start()
            result["host_header_routing"] = "verified"
            result["tls_sni"] = "verified" if any(x["scheme"] == "https" for x in target_mappings) else "not_applicable"
            append_line(job_id, f"[+] Virtual-host routing verified; job-scoped proxy listening on 127.0.0.1:{virtual_proxy.proxy_port}")
        target_file = os.path.join(scan_dir, "targets.txt")
        with open(target_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(targets) + "\n")
        append_line(job_id, f"[+] Target validation completed ({len(targets)} target(s))")
        proxy_url = f"http://127.0.0.1:{virtual_proxy.proxy_port}" if virtual_proxy else None
        technologies = _detect_nuclei_technologies(job_id, target_file, deadline, proxy_url=proxy_url)
        result["technologies"] = technologies
        with open(os.path.join(scan_dir, "technology-evidence.json"), "w") as fh:
            json.dump({"technologies": technologies}, fh, indent=2)
        selection = select_nuclei_templates(categories, technologies, web_budget=profile_config.get("web_budget"))
        selected_before_validation = list(selection["selected"])
        validation_progress = {}
        validated, rejected = _validate_nuclei_selection(selection["selected"], job_id=job_id, progress=validation_progress)
        selection["candidate_count"] = len(nuclei_template_inventory())
        selection["candidates_filtered_by_applicability"] = selection.get("applicable_count", len(selected_before_validation))
        selection["validation"] = validation_progress
        selection["selected_before_validation"] = selected_before_validation
        selection["validated"] = validated
        selection["rejected"] = rejected
        selection["validation_failures_by_reason"] = {}
        for item in rejected:
            reason = item.get("validation_reason", "validation failed")
            selection["validation_failures_by_reason"][reason] = selection["validation_failures_by_reason"].get(reason, 0) + 1
        selection["selected"] = validated
        result["selection"] = selection
        append_line(job_id, f"[+] Template selection completed: {len(validated)} validated, {len(rejected)} rejected, cache_hits={validation_progress.get('cache_hits', 0)}, {len(selection['skipped'])} skipped")
        if _nuclei_job_cancelled(job_id):
            set_job_status(job_id, "CANCELLED", result)
            return
        with open(os.path.join(scan_dir, "selection-manifest.json"), "w") as fh:
            json.dump(selection, fh, indent=2)
        for category in categories:
            label = NUCLEI_CATEGORY_LABELS[category]
            selected_stage = [x for x in selected_before_validation if x["category"] == category]
            chosen = [x for x in selection["selected"] if x["category"] == category]
            rejected_stage = [x for x in selection["rejected"] if x["category"] == category]
            skipped_stage = [x for x in selection["skipped"] if x["category"] == category]
            if not chosen:
                if category == "custom" and not rejected_stage:
                    reason = "No approved custom templates are available. This assessment category was skipped."
                    stage_status = "SKIPPED"
                elif rejected_stage:
                    reason = "All policy-selected templates failed Nuclei validation."
                    stage_status = "FAILED"
                elif category == "cve":
                    reason = "No applicable CVE templates were selected; reliable product/version/CPE evidence was not available or did not match."
                    stage_status = "SKIPPED"
                else:
                    reason = "No compatible templates were selected for the discovered target evidence."
                    stage_status = "SKIPPED"
                discovered_stage = [x for x in nuclei_template_inventory() if x.get("source") == ("custom" if category == "custom" else "official")]
                cve_stage = [x for x in discovered_stage if x.get("cve_classified")] if category == "cve" else []
                skipped_reasons = {}
                for skipped in skipped_stage:
                    skipped_reasons[skipped["reason"]] = skipped_reasons.get(skipped["reason"], 0) + 1
                result["categories"][category] = {"status": stage_status, "message": reason, "discovered": [x["id"] for x in discovered_stage], "discovered_count": len(discovered_stage), "selected": [x["id"] for x in selected_stage], "selected_count": len(selected_stage),
                                                   "cve_classified_count": len(cve_stage), "skipped_by_reason": skipped_reasons,
                                                   "candidate_templates": [x["id"] for x in nuclei_template_inventory() if x.get("source") == ("custom" if category == "custom" else "official")],
                                                   "candidate_count": len([x for x in nuclei_template_inventory() if x.get("source") == ("custom" if category == "custom" else "official")]),
                                                   "validated": 0, "passed_to_nuclei": 0, "loaded_by_nuclei": None, "actually_executed": "UNKNOWN", "execution_status": "UNKNOWN",
                                                   "matched_findings": 0, "skipped": skipped_stage,
                                                   "rejected": rejected_stage, "runtime_errors": 0, "findings": [], "missing_templates": []}
                append_line(job_id, f"[SKIPPED] {label}: {reason}")
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError("application timeout")
            output_file = os.path.join(scan_dir, f"{category}.jsonl")
            stage_started = time.monotonic()
            append_line(job_id, f"[RUNNING] {label} ({len(chosen)} template(s))")
            with jobs_lock:
                stage_output_start = len(jobs.get(job_id, {}).get("output_lines", []))
            stage_options = dict(options)
            if proxy_url:
                stage_options["proxy_url"] = proxy_url
                # Keep Nuclei's logical URL hostname explicit for templates
                # that inspect Host/BaseURL, while the proxy pins transport.
                if len(target_mappings) == 1:
                    stage_options["headers"] = [f"Host: {target_mappings[0]['discovered_hostname']}"]
                    if target_mappings[0]["scheme"] == "https":
                        stage_options["sni"] = target_mappings[0]["discovered_hostname"]
            command = _nuclei_command(target_file, [x["path"] for x in chosen], output_file, stage_options)
            log_event(logger, logging.INFO, "job_configuration", job_id)
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1, start_new_session=True)
            _register_nuclei_process(job_id, process, "nuclei_scan")
            stage_deadline = min(deadline, time.monotonic() + (profile_config.get("web_stage_timeout", NUCLEI_STAGE_TIMEOUT) if category == "web" else NUCLEI_STAGE_TIMEOUT))
            timed_out, stage_stdout, stage_stderr = _collect_nuclei_process(process, job_id, stage_deadline)
            _unregister_nuclei_process(job_id, process)
            findings, malformed = _nuclei_findings_from_jsonl(output_file, category)
            with jobs_lock:
                stage_output_lines = list(jobs.get(job_id, {}).get("output_lines", []))[stage_output_start:]
            execution_evidence = _nuclei_execution_evidence(stage_output_lines + ["[NUCLEI STDERR] " + line for line in stage_stderr])
            execution_evidence["stderr"] = stage_stderr[-200:]
            execution_evidence["stdout_diagnostics"] = stage_stdout[-200:]
            execution_evidence["missing_templates"] = _nuclei_missing_templates(chosen, execution_evidence)
            execution = _nuclei_execution_accounting(chosen, findings, execution_evidence, process.returncode)
            with jobs_lock:
                current = jobs.get(job_id, {}).get("status")
            if current == "CANCELLED":
                result["categories"][category] = {"status": "CANCELLED", "selected": [x["id"] for x in chosen], "findings": findings}
                break
            if timed_out:
                result["categories"][category] = {"status": "TIMED_OUT", "selected": [x["id"] for x in selected_stage], "validated_templates": [x["id"] for x in chosen], "validated": len(chosen), "passed_to_nuclei": len(chosen), "findings": findings, "matched_findings": len(findings), "message": "Nuclei stage exceeded its application-level time limit; partial findings were preserved.", "malformed_lines": malformed, "runtime_errors": execution_evidence["runtime_errors"], "execution_status": "UNKNOWN", "actually_executed": "UNKNOWN", "requests_sent": None, "requests_completed": None, "elapsed_seconds": round(time.monotonic() - stage_started, 2), "remaining_seconds": 0, "execution_evidence": execution_evidence, "rejected": rejected_stage, "skipped": skipped_stage}
                result["findings"].extend(findings)
                result["findings"] = list({x["fingerprint"]: x for x in result["findings"]}.values())
                with open(os.path.join(scan_dir, "result.json"), "w") as fh:
                    json.dump(result, fh, indent=2, default=str)
                set_job_status(job_id, "TIMED_OUT", result)
                return
            runtime_errors = execution_evidence["runtime_errors"]
            execution_mismatch = (
                execution_evidence["signed_templates_reported"] is not None and execution_evidence["signed_templates_reported"] != len(chosen)
            ) or (
                execution_evidence["templates_loaded_reported"] is not None and execution_evidence["templates_loaded_reported"] != len(chosen)
            )
            execution_unverified = execution_evidence["templates_loaded_reported"] is None
            if process.returncode != 0:
                result["categories"][category] = {"status": "FAILED", "discovered": [x["id"] for x in nuclei_template_inventory()], "selected": [x["id"] for x in selected_stage], "selected_count": len(selected_stage), "findings": findings, "malformed_lines": malformed, "validated": len(chosen), "passed_to_nuclei": len(chosen), "execution_status": "FAILED", "actually_executed": "UNKNOWN", "execution_evidence": execution_evidence, "runtime_errors": runtime_errors, "rejected": rejected_stage, "skipped": skipped_stage}
                append_line(job_id, f"[FAILED] {label}: Nuclei exited with code {process.returncode}")
                set_job_status(job_id, "failed", result)
                return
            stage_status = "COMPLETED" if execution["status"] == "VERIFIED" and not (rejected_stage or runtime_errors or execution_mismatch) else "PARTIAL"
            discovered_stage = [x for x in nuclei_template_inventory() if x.get("source") == ("custom" if category == "custom" else "official")]
            cve_stage = [x for x in discovered_stage if x.get("cve_classified")] if category == "cve" else []
            skipped_reasons = {}
            for skipped in skipped_stage:
                skipped_reasons[skipped["reason"]] = skipped_reasons.get(skipped["reason"], 0) + 1
            result["categories"][category] = {"status": stage_status, "discovered": [x["id"] for x in discovered_stage], "discovered_count": len(discovered_stage), "cve_classified_count": len(cve_stage), "skipped_by_reason": skipped_reasons, "selected": [x["id"] for x in selected_stage], "selected_count": len(selected_stage), "validated_templates": [x["id"] for x in chosen], "findings": findings, "malformed_lines": malformed,
                                               "validated": len(chosen), "passed_to_nuclei": len(chosen), "runtime_errors": runtime_errors,
                                               "loaded_by_nuclei": execution_evidence.get("templates_loaded_reported"),
                                               "actually_executed": execution["actually_executed"],
                                               "execution_status": execution["status"], "execution_verifiable": execution["status"] == "VERIFIED", "verified_executed": execution["verified_executed"],
                                               "requests_sent": None, "requests_completed": None, "elapsed_seconds": round(time.monotonic() - stage_started, 2), "remaining_seconds": max(0, round(stage_deadline - time.monotonic(), 2)),
                                               "matched_findings": len(findings),
                                               "execution_unverified": execution_unverified,
                                               "execution_evidence": execution_evidence, "execution_count_mismatch": execution_mismatch, "rejected": rejected_stage, "skipped": skipped_stage,
                                               "missing_templates": execution_evidence["missing_templates"]}
            result["findings"].extend(findings)
            append_line(job_id, f"[{stage_status}] {label}: {len(findings)} returned finding(s); loaded={execution_evidence.get('templates_loaded_reported', 'unknown')}; execution={execution['status']}")
        result["findings"] = list({x["fingerprint"]: x for x in result["findings"]}.values())
        with open(os.path.join(scan_dir, "result.json"), "w") as fh:
            json.dump(result, fh, indent=2, default=str)
        with jobs_lock:
            final_status = jobs.get(job_id, {}).get("status")
        if final_status == "CANCELLED":
            append_line(job_id, "Nuclei scan cancelled by user.")
            set_job_status(job_id, "CANCELLED", result)
        else:
            overall = "PARTIAL" if any(stage.get("status") == "PARTIAL" for stage in result["categories"].values()) else "COMPLETED"
            append_line(job_id, f"[+] Full Automated Assessment {overall.lower()}")
            set_job_status(job_id, "partial" if overall == "PARTIAL" else "completed", result)
    except TimeoutError:
        append_line(job_id, "[TIMED_OUT] Nuclei application timeout exceeded.")
        set_job_status(job_id, "TIMED_OUT", result)
    except Exception as exc:
        log_event(logger, logging.ERROR, "job_failure", job_id)
        with jobs_lock:
            cancelled = jobs.get(job_id, {}).get("status") == "CANCELLED"
        if cancelled:
            append_line(job_id, "Nuclei scan cancelled by user.")
            set_job_status(job_id, "CANCELLED", result)
        else:
            append_line(job_id, f"[ERROR] Nuclei execution error: {type(exc).__name__}")
            set_job_status(job_id, "failed", result)
    finally:
        if virtual_proxy:
            try:
                virtual_proxy.stop()
                append_line(job_id, "[*] Virtual-host proxy stopped.")
            except Exception as exc:
                log_event(logger, logging.WARNING, "proxy_cleanup_error", job_id)


def _nuclei_options(data):
    raw = data or {}
    return {"rate_limit": _nmap_number_env_value(raw.get("rate_limit"), NUCLEI_RATE_LIMIT, 1, 100), "concurrency": _nmap_number_env_value(raw.get("concurrency"), NUCLEI_CONCURRENCY, 1, 50), "bulk_size": _nmap_number_env_value(raw.get("bulk_size"), NUCLEI_BULK_SIZE, 1, 50), "timeout": _nmap_number_env_value(raw.get("timeout"), NUCLEI_REQUEST_TIMEOUT, 1, 120), "retries": _nmap_number_env_value(raw.get("retries"), NUCLEI_RETRIES, 0, 3), "app_timeout": _nmap_number_env_value(raw.get("app_timeout"), NUCLEI_APP_TIMEOUT, 30, 86400)}


def _nmap_number_env_value(value, default, minimum, maximum):
    try:
        return min(max(int(value), minimum), maximum)
    except (TypeError, ValueError):
        return default


def _custom_approval_status(item):
    if _nuclei_policy(item, "custom")[0]:
        return "approved"
    if item.get("unsafe_reason") or item.get("approval_issue") == "invalid":
        return "invalid"
    if item.get("approval_issue") in ("missing", "unavailable"):
        return "unavailable"
    if item.get("approved") is False:
        return "not_approved"
    if item.get("enabled") is False:
        return "disabled"
    return "invalid"


def _administrative_body(*, allow_empty=False):
    raw = request.get_data()
    if not raw:
        if allow_empty:
            return {}
        raise BadRequest()
    if not request.is_json:
        raise UnsupportedMediaType()
    try:
        data = json.loads(raw, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise BadRequest() from None
    if not isinstance(data, dict):
        raise BadRequest()
    return data


def _administrative_id():
    # The route is the decision. Additional flags must not override it.
    data = _administrative_body()
    template_id = data.get("id")
    if (set(data) != {"id"} or not isinstance(template_id, str) or not template_id.strip()
            or not template_id.isprintable() or "/" in template_id or "\\" in template_id):
        raise BadRequest()
    return template_id


def _template_endpoint(view):
    """Keep exceptions and request contents out of configuration responses and logs."""
    @wraps(view)
    def guarded(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except UnsupportedMediaType:
            return jsonify(error="Send a JSON object with Content-Type application/json."), 415
        except BadRequest:
            return jsonify(error="Check the JSON object and supply only the required fields once."), 400
        except HTTPException as exc:
            return jsonify(error="Check the request format and size."), exc.code
        except Exception:
            # Final API boundary. Never log exception arguments or administrative input.
            log_event(logger, logging.ERROR, "configuration_error")
            return jsonify(error="Configuration operation failed. Retry or contact an administrator."), 500
    return guarded


def _public_provenance():
    provenance = nuclei_template_provenance()
    ref = _public_label(provenance.get("ref"), None)
    commit = _public_label(provenance.get("commit"), None)
    if not isinstance(commit, str) or not re.fullmatch(r"[a-fA-F0-9]{7,64}", commit):
        commit = None
    return {"official_template_ref": ref, "official_template_commit": commit,
            "official_template_provenance_verified": bool(ref and commit and provenance.get("verified") is True)}


def _public_template(item):
    public = {key: item[key] for key in ("source", "sha256", "approved", "enabled", "approval_hash")}
    public.update(id=_public_label(item["id"]), name=_public_label(item["name"], "Unnamed template"),
                  unsafe_reason="Restricted by policy" if item.get("unsafe_reason") else None)
    if item["source"] == "custom":
        public["approval_status"] = _custom_approval_status(item)
        if item.get("approval_issue"):
            public["approval_issue"] = item["approval_issue"]
    return public


def _public_preview(selection):
    # Do not serialize internal paths, raw evidence or nested technology input.
    result = {key: selection[key] for key in ("applicable_count", "cve_candidate_count", "web_budget")}
    for group in ("selected", "skipped", "budget_excluded"):
        result[group] = [
            {key: _public_label(row[key]) for key in ("id", "category", "source", "severity", "applicability")
             if key in row} for row in selection[group]
        ]
    return result


@app.route("/api/nuclei/status")
@_template_endpoint
def nuclei_status():
    binary = shutil.which(NUCLEI_BINARY)
    version = ""
    if binary:
        try:
            output = subprocess.check_output([NUCLEI_BINARY, "-version"], text=True, stderr=subprocess.STDOUT, timeout=5)
            match = re.search(r"\bv?\d+\.\d+\.\d+\b", output)
            version = match.group() if match else "unavailable"
        except (OSError, subprocess.SubprocessError, UnicodeError):
            version = "unavailable"
    inventory = nuclei_template_inventory(refresh_custom=True)
    return jsonify({"available": bool(binary), "binary": "nuclei" if binary else None, "version": version,
                    "official_templates": os.path.isdir(NUCLEI_OFFICIAL_TEMPLATES_DIR),
                    **_public_provenance(),
                    "custom_templates": os.path.isdir(NUCLEI_CUSTOM_TEMPLATES_DIR),
                    "template_count": len(inventory),
                    "custom_approved_count": sum(1 for x in inventory if x["source"] == "custom" and _custom_approval_status(x) == "approved")})


@app.route("/api/network/resolve", methods=["POST"])
def network_resolve_diagnostic():
    data = request.get_json() or {}
    target = data.get("target") or data.get("hostname") or ""
    if not isinstance(target, str) or len(target) > 2048:
        return jsonify({"error": "target must be a valid hostname, URL, or IPv4 address"}), 400
    return jsonify(resolve_hostname_diagnostic(target))


@app.route("/api/nuclei/profiles")
def nuclei_profiles():
    return jsonify({"profiles": NUCLEI_PROFILES, "defaults": {"rate_limit": NUCLEI_RATE_LIMIT, "concurrency": NUCLEI_CONCURRENCY, "bulk_size": NUCLEI_BULK_SIZE, "timeout": NUCLEI_REQUEST_TIMEOUT, "retries": NUCLEI_RETRIES, "app_timeout": NUCLEI_APP_TIMEOUT, "stage_timeout": NUCLEI_STAGE_TIMEOUT}})


@app.route("/api/nuclei/templates")
@_template_endpoint
def nuclei_templates():
    inventory = nuclei_template_inventory(request.args.get("refresh") == "1", refresh_custom=True)
    templates = [_public_template(item) for item in inventory]
    return jsonify(templates=templates, **_public_provenance()), 200, {"Cache-Control": "no-store"}


@app.route("/api/nuclei/templates/preview", methods=["POST"])
@_template_endpoint
def nuclei_preview():
    data = _administrative_body()
    if (not isinstance(data.get("profile", "full"), str)
            or not isinstance(data.get("technologies", []), (str, list, dict))):
        raise BadRequest()
    profile = data.get("profile", "full").lower()
    if profile not in NUCLEI_PROFILES:
        return jsonify({"error": "invalid Nuclei profile"}), 400
    config = NUCLEI_PROFILES[profile]
    selection = select_nuclei_templates(config["categories"], data.get("technologies", []),
                                        web_budget=config.get("web_budget"))
    return jsonify(_public_preview(selection))


@app.route("/api/nuclei/scan", methods=["POST"])
def start_nuclei_scan():
    data = request.get_json() or {}
    if data.get("authorized") is not True:
        return jsonify({"error": "explicit authorization confirmation is required"}), 400
    profile = str(data.get("profile", "full")).lower()
    if profile not in NUCLEI_PROFILES:
        return jsonify({"error": "invalid Nuclei profile"}), 400
    targets, target_mappings, error = normalize_nuclei_target_mappings(data.get("targets", data.get("target", [])))
    if error:
        return jsonify({"error": error}), 400
    supplied_mappings = data.get("virtual_host_mappings") or []
    if supplied_mappings:
        _, explicit_mappings, mapping_error = normalize_nuclei_target_mappings(supplied_mappings)
        if mapping_error:
            return jsonify({"error": mapping_error}), 400
        by_url = {item["url"]: item for item in explicit_mappings}
        for url in by_url:
            if url not in targets:
                targets.append(url)
        target_mappings.extend(item for url, item in by_url.items() if not any(existing["url"] == url for existing in target_mappings))
    if not shutil.which(NUCLEI_BINARY):
        return jsonify({"error": "Nuclei is not installed or unavailable in PATH"}), 503
    job_id = new_job("nuclei", targets[0], target_type="web")
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429
    scan_executor.submit(run_nuclei_job, job_id, targets, profile, _nuclei_options(data), target_mappings)
    return jsonify({"job_id": job_id, "targets": targets, "virtual_host_mappings": target_mappings, "profile": profile})


@app.route("/api/nuclei/results/<job_id>")
def nuclei_results(job_id):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job or job.get("type") != "nuclei":
            return jsonify({"error": "Nuclei job not found"}), 404
        return jsonify({"job_id": job_id, "status": job["status"], "result": job.get("result", {})})


@app.route("/api/nuclei/cancel/<job_id>", methods=["POST"])
def nuclei_cancel(job_id):
    return stop_job(job_id)


@contextmanager
def _staged_configuration(destination, content):
    """Stage beside the target for atomic replacement, outside the YAML inventory."""
    staged = tempfile.NamedTemporaryFile(dir=os.path.dirname(destination), suffix=".tmp", delete=False)
    try:
        with staged:
            staged.write(content)
        yield staged.name
    finally:
        Path(staged.name).unlink(missing_ok=True)


@app.route("/api/nuclei/templates/upload", methods=["POST"])
@_template_endpoint
def nuclei_upload_template():
    uploaded = request.files.get("template")
    if not uploaded or not uploaded.filename or not uploaded.filename.lower().endswith((".yaml", ".yml")):
        return jsonify({"error": "upload a .yaml or .yml template"}), 400
    content = uploaded.read(NUCLEI_UPLOAD_MAX_BYTES + 1)
    if len(content) > NUCLEI_UPLOAD_MAX_BYTES:
        return jsonify({"error": "template exceeds upload size limit"}), 413
    name = os.path.basename(uploaded.filename)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        return jsonify({"error": "invalid template filename"}), 400
    if yaml is None:
        return jsonify({"error": "Template processing is unavailable."}), 503
    try:
        doc = yaml.safe_load(content.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError):
        return jsonify({"error": "invalid YAML"}), 400
    if not isinstance(doc, dict) or not doc.get("id") or not isinstance(doc.get("info"), dict):
        return jsonify({"error": "template must contain id and info"}), 400
    os.makedirs(NUCLEI_CUSTOM_TEMPLATES_DIR, exist_ok=True)
    os.makedirs(NUCLEI_METADATA_DIR, exist_ok=True)
    path = os.path.join(NUCLEI_CUSTOM_TEMPLATES_DIR, name)
    with _staged_configuration(path, content) as staged:
        item = _nuclei_item_from_yaml(staged, "custom")
        if not item or item.get("unsafe_reason"):
            return jsonify({"error": "Template rejected by policy."}), 400
        os.replace(staged, path)
    _nuclei_inventory_cache["items"] = []
    return jsonify({"template": _public_template(item), "approval_required": True}), 201


def _nuclei_custom_action(action):
    template_id = _administrative_id()
    item = next((x for x in nuclei_template_inventory(True) if x["source"] == "custom" and x["id"] == template_id), None)
    if not item:
        return jsonify({"error": "custom template not found"}), 404
    if item.get("unsafe_reason") in ("invalid custom template identifier", "ambiguous custom template ID"):
        return jsonify(error="Invalid custom template identifier."), 400
    if action in ("approve", "enable") and (item.get("unsafe_reason") or item.get("approval_issue") in ("invalid", "unavailable")):
        return jsonify(error="Check the template and approval record before continuing."), 400
    os.makedirs(NUCLEI_METADATA_DIR, exist_ok=True)
    meta_path = os.path.join(NUCLEI_METADATA_DIR, f"{template_id}.json")
    if action == "delete":
        os.unlink(item["path"])
        if os.path.exists(meta_path): os.unlink(meta_path)
    else:
        current = {"approved": bool(item.get("approved")), "enabled": bool(item.get("enabled"))}
        approved = action == "approve" or (action not in ("approve", "reject") and current["approved"])
        enabled = action == "enable" or (action not in ("enable", "disable") and current["enabled"])
        if action == "reject": approved, enabled = False, False
        if action == "disable": enabled = False
        meta = {"id": template_id, "sha256": item["sha256"], "approved": approved, "enabled": enabled, "updated_at": datetime.now().isoformat()}
        # Publish a complete decision or leave the previous record intact.
        with _staged_configuration(meta_path, json.dumps(meta).encode("utf-8")) as staged:
            os.replace(staged, meta_path)
    _nuclei_inventory_cache["items"] = []
    return jsonify({"ok": True, "action": action})


@app.route("/api/nuclei/templates/<action>", methods=["POST"])
@_template_endpoint
def nuclei_template_action(action):
    if action not in ("approve", "reject", "enable", "disable", "delete"):
        return jsonify({"error": "unsupported template action"}), 400
    return _nuclei_custom_action(action)


@app.route("/api/nuclei/templates/validate", methods=["POST"])
@_template_endpoint
def nuclei_validate_template():
    template_id = _administrative_id()
    item = next((x for x in nuclei_template_inventory(True) if x["source"] == "custom" and x["id"] == template_id), None)
    if not item:
        return jsonify({"error": "custom template not found"}), 404
    if item.get("unsafe_reason"):
        return jsonify({"valid": False, "error": "Template rejected by policy."}), 400
    try:
        check = subprocess.run([NUCLEI_BINARY, "-validate", "-t", item["path"]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, check=False)
        return jsonify({"valid": check.returncode == 0, "output": "Validation passed." if check.returncode == 0 else "Validation failed."})
    except (OSError, subprocess.TimeoutExpired):
        return jsonify({"valid": False, "error": "Validation unavailable. Retry later."}), 503


@app.route("/api/nuclei/templates/update", methods=["POST"])
@_template_endpoint
def nuclei_update_templates():
    """Operator-controlled update: fixed upstream, pinned ref, staged then installed."""
    if _administrative_body(allow_empty=True):
        raise BadRequest()
    stage = os.path.join(tempfile.gettempdir(), f"nuclei-templates-{uuid.uuid4().hex}")
    try:
        subprocess.run(["git", "clone", "--depth", "1", "--branch", NUCLEI_TEMPLATES_REF, "https://github.com/projectdiscovery/nuclei-templates.git", stage], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300, check=True)
        if not any(name.endswith((".yaml", ".yml")) for _, _, files in os.walk(stage) for name in files):
            return jsonify({"error": "staged template collection contains no YAML templates"}), 400
        if shutil.which(NUCLEI_BINARY):
            check = subprocess.run([NUCLEI_BINARY, "-validate", "-t", stage], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300, check=False)
            if check.returncode != 0:
                return jsonify({"error": "Nuclei rejected staged templates", "output": "Validation failed."}), 400
        current = NUCLEI_OFFICIAL_TEMPLATES_DIR
        backup = current + ".previous"
        if os.path.exists(backup): shutil.rmtree(backup)
        moved_current = False
        if os.path.exists(current):
            os.rename(current, backup)
            moved_current = True
        try:
            os.rename(stage, current)
        except Exception:
            if moved_current and not os.path.exists(current) and os.path.exists(backup):
                os.rename(backup, current)
            raise
        if os.path.exists(backup): shutil.rmtree(backup)
        _nuclei_inventory_cache["items"] = []
        log_event(logger, logging.INFO, "templates_updated")
        return jsonify({"ok": True, "revision": _public_label(NUCLEI_TEMPLATES_REF), "updated_at": datetime.now().isoformat()})
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return jsonify({"error": "Template update failed. Retry later."}), 502
    finally:
        if os.path.isdir(stage): shutil.rmtree(stage, ignore_errors=True)

@app.route("/")
def index():
    return render_template("index.html", configuration_errors=_CONFIG_ERRORS)


@app.route("/api/scan/subdomains", methods=["POST"])
def start_subdomain_scan():
    data = request.get_json()
    domain = (data or {}).get("domain", "").strip().lower()
    if not domain:
        return jsonify({"error": "domain is required"}), 400
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid target domain."}), 400

    job_id = new_job("subdomain", domain)
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429
    scan_executor.submit(run_subdomain_script, job_id, domain)
    return jsonify({"job_id": job_id, "domain": domain})


@app.route("/api/scan/directories", methods=["POST"])
def start_dir_scan():
    data = request.get_json() or {}
    domain = (data.get("domain") or "unknown").strip()
    alive_file = (data.get("alive_file") or "").strip()
    target_url = (data.get("target_url") or "").strip()

    if not alive_file and not target_url:
        return jsonify({"error": "alive_file or target_url is required"}), 400

    if target_url:
        target_url, target_error = normalize_sensitive_target_url(target_url)
        if target_error:
            return jsonify({"error": target_error}), 400
        if domain == "unknown" or not domain:
            domain = urlparse(target_url).hostname or target_url

    if not is_valid_domain(domain) and not is_valid_ip_target(domain):
        return jsonify({"error": "Invalid target domain."}), 400

    if alive_file:
        if not is_safe_path(RESULTS_DIR, alive_file) or not os.path.isfile(alive_file):
            return jsonify({"error": "Invalid alive_file path."}), 400

    target_type = "ip" if is_valid_ip_target(domain) else "domain"
    job_id = new_job("dirscan", domain, target_type=target_type)
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429
    scan_executor.submit(run_dirscan_script, job_id, alive_file, domain, target_url)
    return jsonify({"job_id": job_id, "domain": domain})


def _report_metadata(job):
    if job["type"] not in ("commondir", "hostscan"):
        return {}
    result = job.get("result", {})
    path = result.get("output_file")
    pending = bool(job.get("result_pending"))
    available = (not pending and job["status"] in TERMINAL_STATES and result.get("findings")
                 and isinstance(path, str) and is_safe_path(RESULTS_DIR, path) and os.path.isfile(path))
    return {"report_available": bool(available), "result_pending": pending}


@app.route("/api/jobs/<job_id>/stream")
def stream_job(job_id):
    """SSE endpoint — streams job output lines to the browser."""
    def event_stream():
        sent_index = 0
        while True:
            with jobs_lock:
                job = jobs.get(job_id)
                if not job:
                    yield "data: {\"error\": \"job not found\"}\n\n"
                    return

                lines = job["output_lines"]
                status = job["status"]

                # Send any new lines
                while sent_index < len(lines):
                    line = lines[sent_index]
                    payload = json.dumps({"line": line, "status": status})
                    yield f"data: {payload}\n\n"
                    sent_index += 1

                if status in TERMINAL_STATES and not job.get("cleanup_pending") and not job.get("result_pending"):
                    # Send final status event
                    final = json.dumps({
                        "done": True,
                        "id": job_id,
                        "created_at": job["created_at"],
                        "finished_at": job["finished_at"],
                        **_report_metadata(job),
                        "status": status,
                        "result": job.get("result", {}),
                    })
                    yield f"data: {final}\n\n"
                    return

            time.sleep(0.3)

    return Response(event_stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/jobs/<job_id>/report-access")
def report_access(job_id):
    """Recheck authenticated report availability before local serialization."""
    with jobs_lock:
        job = jobs.get(job_id)
        if not job or job["type"] not in ("commondir", "hostscan"):
            return jsonify(error="Report unavailable"), 404
        if (job.get("result_pending") or job["status"] not in TERMINAL_STATES
                or not isinstance(job.get("result", {}).get("findings"), list)):
            return jsonify(error="Report unavailable"), 409
        response = jsonify(id=job_id, status=job["status"])
        response.headers["Cache-Control"] = "no-store"
        return response


@app.route("/api/jobs/<job_id>/status")
def job_status(job_id):
    with jobs_lock:
        current = jobs.get(job_id)
        # Capture status, pending state and result together before checking disk.
        job = dict(current, result=current.get("result", {}).copy()) if current else None
    if not job:
        return jsonify({"error": "not found"}), 404
    # Return safe subset
    return jsonify({
        "id": job["id"],
        "type": job["type"],
        "domain": job["domain"],
        "status": job["status"],
        "created_at": job["created_at"],
        "finished_at": job["finished_at"],
        "result": job.get("result", {}),
        "line_count": len(job["output_lines"]),
        **_report_metadata(job),
    })


@app.route("/api/jobs/<job_id>/stop", methods=["POST"])
def stop_job(job_id):
    """Kill the running subprocess for this job (not Flask itself).
    Each script is launched with start_new_session=True so it has its
    own process group — killing that group does not affect Flask.
    """
    import signal
    with jobs_lock:
        job = jobs.get(job_id)
        if not job:
            return jsonify({"error": "not found"}), 404
        if job["status"] not in ("running", "pending"):
            return jsonify({"error": "job is not running"}), 400
        pid = job.get("pid")
        is_managed_assessment = job.get("type") in ("nmap", "nuclei")
        is_nmap = job.get("type") == "nmap"
        job["status"] = "CANCELLED" if is_managed_assessment else "stopped"
        job["result_pending"] = job.get("type") in ("commondir", "hostscan")
        job["finished_at"] = None if job["result_pending"] else datetime.now().isoformat()
        if is_managed_assessment:
            job["cancellation_requested_at"] = datetime.now().isoformat()
            job["cleanup_pending"] = bool(pid)
            job["output_lines"].append(f"[{job.get('type', 'scan').upper()}] job_id={job_id} event=cancellation_request")
            job["output_lines"].append("Nmap scan cancelled by user." if is_nmap else "Nuclei scan cancelled by user.")
        else:
            job["output_lines"].append("[!] Scan stopped by user.")

    if pid:
        if is_managed_assessment:
            if job.get("type") == "nuclei":
                _terminate_nuclei_job_processes(job_id, reason="user_cancellation")
            else:
                terminate_process_group(pid, job_id, reason="user_cancellation")
        else:
            try:
                # Kill the child's own process group (safe — isolated from Flask)
                os.killpg(pid, signal.SIGTERM)
            except Exception:
                try:
                    os.kill(pid, signal.SIGTERM)
                except Exception:
                    pass

    return jsonify({"ok": True, "job_id": job_id, "status": "CANCELLED" if is_managed_assessment else "stopped",
                    "result_pending": job["result_pending"]})


@app.route("/api/sessions")
def list_sessions():
    """List all past scan job summaries."""
    with jobs_lock:
        session_list = []
        for job in jobs.values():
            session_list.append({
                "id": job["id"],
                "type": job["type"],
                "domain": job["domain"],
                "target_type": job.get("target_type", "domain"),
                "status": job["status"],
                "created_at": job["created_at"],
                "finished_at": job["finished_at"],
                "result_pending": bool(job.get("result_pending")),
                "result_summary": {
                    "alive_count": job.get("result", {}).get("alive_count"),
                    "total_findings": job.get("result", {}).get("total_findings"),
                    "common_dirs_count": job.get("result", {}).get("total_findings") if job.get("type") in ("commondir", "hostscan") else None,
                }
            })
    session_list.sort(key=lambda x: x["created_at"], reverse=True)
    return jsonify(session_list)


@app.route("/api/download")
def download_file():
    """Download any result file by path (must be inside RESULTS_DIR)."""
    filepath = request.args.get("path", "")
    # Security: ensure file is strictly within RESULTS_DIR
    if not is_safe_path(RESULTS_DIR, filepath):
        return jsonify({"error": "access denied"}), 403
    abs_path = os.path.realpath(filepath)
    if not os.path.isfile(abs_path):
        return jsonify({"error": "file not found"}), 404
    return send_file(abs_path, as_attachment=True)


@app.route("/api/wordlists/profiles", methods=["GET"])
def list_wordlist_profiles():
    """List registry metadata without disclosing server filesystem paths."""
    try:
        profiles, error = _load_wordlist_manifest()
        if error:
            return _configuration_error(_profile_error_code(error), 500)
        return jsonify({"profiles": [public_wordlist_profile(profile) for profile in profiles.values()]})
    except Exception:
        return _configuration_error("registry_failure", 500)


@app.route("/api/results/subdomains/<domain>")
def get_subdomain_results(domain):
    """Return alive subdomains list for a given domain."""
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid target domain."}), 400

    recon_dir = os.path.join(RESULTS_DIR, f"recon_{domain}")
    
    if not is_safe_path(RESULTS_DIR, recon_dir):
        return jsonify({"error": "Invalid path."}), 400

    alive_file = os.path.join(recon_dir, "alive_subdomains.txt")
    all_file = os.path.join(recon_dir, "all_subdomains.txt")

    if not os.path.isdir(recon_dir):
        return jsonify({"error": "no results for domain"}), 404

    alive = []
    all_subs = []
    if os.path.exists(alive_file):
        with open(alive_file) as f:
            alive = [l.strip() for l in f if l.strip()]
    if os.path.exists(all_file):
        with open(all_file) as f:
            all_subs = [l.strip() for l in f if l.strip()]

    return jsonify({
        "domain": domain,
        "alive": alive,
        "all_subdomains": all_subs,
        "alive_file": alive_file,
        "all_file": all_file,
    })


@app.route("/api/gitdump/start", methods=["POST"])
def start_gitdump():
    """
    Kick off a git-dumper run for a SINGLE, explicitly confirmed target.

    Required body:
      git_head_url  — the exact "<scheme>://<host>/.git/HEAD" URL that was
                       flagged by the Sensitive File Scan (or pasted in
                       manually). We require the literal /.git/HEAD suffix
                       so this can't silently be pointed at an arbitrary path.
      authorized    — must be `true`. This is the person confirming, for
                       this specific target, that they have permission to
                       test it. There is no automatic scan -> dump chaining;
                       this endpoint only ever fires from a manual click.
      label         — optional folder name override (defaults to hostname).
    """
    data = request.get_json() or {}
    git_head_url = (data.get("git_head_url") or "").strip()
    label = (data.get("label") or "").strip()
    authorized = bool(data.get("authorized"))

    if not authorized:
        return jsonify({"error": "You must confirm you are authorized to test this target."}), 400

    if not git_head_url.startswith(("http://", "https://")):
        return jsonify({"error": "git_head_url must start with http:// or https://"}), 400
    if not git_head_url.endswith("/.git/HEAD"):
        return jsonify({"error": "git_head_url must be a discovered /.git/HEAD finding"}), 400
    if any(c in git_head_url for c in [";", "&", "|", "$", "`", "\n"]):
        return jsonify({"error": "invalid url"}), 400

    base_url = git_head_url[: -len("/HEAD")]  # "<scheme>://<host>/.git"

    if not label:
        label = urlparse(git_head_url).netloc or "target"

    job_id = new_job("gitdump", label)
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429
    scan_executor.submit(run_gitdump_job, job_id, base_url, label)
    return jsonify({"job_id": job_id, "label": sanitize_label(label), "target": base_url})


@app.route("/api/gitdump/check")
def gitdump_check():
    """Lets the UI show an upfront warning if git-dumper isn't installed yet,
    instead of only discovering that mid-job."""
    binary = find_gitdumper_binary()
    return jsonify({
        "available": bool(binary),
        "binary_path": binary,
        "output_dir": GITDUMP_OUTPUT_DIR,
    })


@app.route("/api/gitdump/preview", methods=["POST"])
def gitdump_preview():
    """Returns the exact command + destination path for a candidate finding
    WITHOUT running anything, so the analyst can review it before confirming."""
    data = request.get_json() or {}
    git_head_url = (data.get("git_head_url") or "").strip()
    label = (data.get("label") or "").strip()

    if not git_head_url.startswith(("http://", "https://")):
        return jsonify({"error": "git_head_url must start with http:// or https://"}), 400
    if not git_head_url.endswith("/.git/HEAD"):
        return jsonify({"error": "git_head_url must be a discovered /.git/HEAD finding"}), 400
    if any(c in git_head_url for c in [";", "&", "|", "$", "`", "\n"]):
        return jsonify({"error": "invalid url"}), 400

    if not label:
        label = urlparse(git_head_url).netloc or "target"

    return jsonify(build_gitdump_command(git_head_url, label))


@app.route("/api/scan/common-dirs", methods=["POST"])
def start_common_dir_scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "request body must be a JSON object"}), 400
    if not isinstance(data.get("url", ""), str):
        return jsonify({"error": "url must be a string"}), 400
    if not isinstance(data.get("domain", "unknown"), str):
        return jsonify({"error": "domain must be a string"}), 400
    if not isinstance(data.get("alive_file", ""), str):
        return jsonify({"error": "alive_file must be a string"}), 400

    target_url = data.get("url", "").strip()
    domain = data.get("domain", "unknown").strip()
    alive_file = data.get("alive_file", "").strip()
    wordlist_profiles = data.get("wordlist_profiles")

    # Raw filesystem paths are intentionally unsupported.  Only IDs from the
    # server-owned registry can select a wordlist.
    if "wordlist_path" in data or "wordlist" in data:
        return _configuration_error("selection")
    try:
        _resolved_profiles, profile_error = resolve_wordlist_profiles(wordlist_profiles)
    except Exception:
        return _configuration_error("registry_failure", 500)
    if profile_error:
        return _configuration_error(_profile_error_code(profile_error))

    if not target_url and not alive_file:
        return jsonify({"error": "url or alive_file is required"}), 400
    if target_url and not is_valid_url(target_url):
        return jsonify({"error": "Invalid URL."}), 400
    if alive_file and not is_safe_path(RESULTS_DIR, alive_file):
        return jsonify({"error": "Invalid alive_file path."}), 400

    if not domain or domain == "unknown":
        from urllib.parse import urlparse
        domain = urlparse(target_url).netloc or target_url
    if not is_valid_domain(domain) and not is_valid_ip_target(domain):
        return jsonify({"error": "Invalid target domain."}), 400

    target_type = "ip" if is_valid_ip_target(domain) else "domain"
    job_id = new_job("commondir", domain, target_type=target_type)
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429
    scan_executor.submit(run_common_dirscan_script, job_id, target_url, domain, alive_file, wordlist_profiles)
    return jsonify({"job_id": job_id, "domain": domain})


@app.route("/api/ip/discover", methods=["POST"])
def start_ip_discovery():
    data = request.get_json() or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"error": "ip is required"}), 400

    if not is_valid_ip_target(ip):
        return jsonify({"error": "Invalid IP target format."}), 400

    if "://" in ip:
        parsed = urlparse(ip)
        bare_ip = parsed.hostname or ip
    else:
        bare_ip = ip

    is_safe, reason = is_safe_scan_target_ip(bare_ip)
    if not is_safe:
        return jsonify({"error": f"Target IP not allowed: {reason}"}), 400

    job_id = new_job("ip_discovery", bare_ip, target_type="ip")
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429

    scan_executor.submit(run_ip_discovery, job_id, bare_ip)
    return jsonify({"job_id": job_id, "ip": bare_ip})


@app.route("/api/ip/discovery-results/<ip>")
def get_ip_discovery_results(ip):
    ip = ip.strip()
    if not is_valid_ip_target(ip):
        return jsonify({"error": "Invalid IP target format."}), 400

    if "://" in ip:
        parsed = urlparse(ip)
        bare_ip = parsed.hostname or ip
    else:
        bare_ip = ip

    recon_ip_dir = os.path.join(RESULTS_DIR, f"ip_{bare_ip}")
    if not is_safe_path(RESULTS_DIR, recon_ip_dir):
        return jsonify({"error": "Invalid path."}), 400

    hostnames_file = os.path.join(recon_ip_dir, "hostnames.json")
    if not os.path.isfile(hostnames_file):
        return jsonify({"error": "No discovery results for IP"}), 404

    try:
        with open(hostnames_file) as f:
            data = json.load(f)
        return jsonify(data)
    except Exception as e:
        log_event(logger, logging.WARNING, "report_read_error")
        return jsonify({"error": "Failed to read results file"}), 500


@app.route("/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "ok",
        "version": os.environ.get("APP_VERSION", "1.0.0"),
        "mode": "docker",
        "tools": "ready"
    }), 200


@app.route("/api/ip/nmap/profiles", methods=["GET"])
def nmap_profiles():
    return jsonify({
        "available": bool(nmap_binary()),
        "binary": nmap_binary(),
        "scan_profiles": NMAP_PROFILES,
        "nse_profiles": NMAP_NSE_PROFILES,
        "quick_ports": NMAP_QUICK_PORTS,
        "quick_port_description": f"{len(NMAP_QUICK_PORTS.split(','))} Common TCP Ports (Profile Default)",
        "vulnerability_scripts": NMAP_VULN_SCRIPT_RECOMMENDATIONS,
        "timeouts": {
            "script": NMAP_SCRIPT_TIMEOUT,
            "host": NMAP_HOST_TIMEOUT,
            "application_seconds": NMAP_APP_TIMEOUT,
        },
        "forbidden_categories": sorted(NMAP_FORBIDDEN_CATEGORIES),
    })


@app.route("/api/ip/nmap/scripts", methods=["GET"])
def nmap_scripts():
    binary = nmap_binary()
    version = None
    script_help_default = False
    if binary:
        try:
            version_proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=8, check=False)
            version = (version_proc.stdout or version_proc.stderr).splitlines()[0] if version_proc.returncode == 0 else None
            help_proc = subprocess.run([binary, "--script-help", "default"], capture_output=True, text=True, timeout=12, check=False)
            script_help_default = help_proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    return jsonify({
        "available": bool(binary), "version": version,
        "script_database_available": bool(get_installed_nse_scripts()),
        "default_script_help_available": script_help_default,
        "scripts": nmap_script_metadata(),
    })


@app.route("/api/ip/nmap/recommend", methods=["POST"])
def nmap_recommend():
    data = request.get_json() or {}
    services = data.get("services", [])
    return jsonify({"scripts": recommend_nmap_scripts(services)})


@app.route("/api/ip/nmap/diagnostic", methods=["POST"])
def nmap_network_diagnostic():
    """Read-only route diagnostic from the scanner runtime/container.

    This deliberately does not change VPN routes, Docker networking, or run an
    unbounded scan.  It helps distinguish an application failure from the
    container's current route visibility.
    """
    target_ip = (request.get_json() or {}).get("ip", "").strip()
    if not is_valid_ip_target(target_ip):
        return jsonify({"error": "Invalid IP target format."}), 400
    if "://" in target_ip:
        target_ip = urlparse(target_ip).hostname or target_ip
    is_safe, reason = is_safe_scan_target_ip(target_ip)
    if not is_safe:
        return jsonify({"error": f"Target IP not allowed: {reason}"}), 400
    try:
        route = subprocess.run(["ip", "route", "get", target_ip], capture_output=True, text=True, timeout=5, check=False)
        route_output = (route.stdout or route.stderr).strip()[:1024]
        route_available = route.returncode == 0
    except (OSError, subprocess.TimeoutExpired) as exc:
        route_output = f"route diagnostic unavailable: {type(exc).__name__}"
        route_available = False
    return jsonify({
        "target_ip": target_ip,
        "runtime": "container" if os.path.exists("/.dockerenv") else "host",
        "route_available": route_available,
        "route": route_output,
        "nmap_available": bool(nmap_binary()),
        "note": "A route does not prove host reachability. Use the Nmap XML port states as the scan evidence.",
    })


@app.route("/api/ip/nmap/scan", methods=["POST"])
def start_nmap_scan():
    data = request.get_json() or {}
    target_ip = (data.get("ip") or "").strip()
    scan_profile = (data.get("scan_profile") or "quick").strip().lower()
    nse_profile = (data.get("nse_profile") or "none").strip().lower()
    ports = data.get("ports")
    custom_scripts = data.get("custom_scripts", [])
    service_hints = data.get("service_hints", [])
    if not isinstance(service_hints, list) or len(service_hints) > 50 or any(not isinstance(item, str) or len(item) > 160 for item in service_hints):
        return jsonify({"error": "Invalid service hint list."}), 400
    if "://" in target_ip:
        parsed_target = urlparse(target_ip)
        target_ip = parsed_target.hostname or target_ip
    if is_valid_ip_target(target_ip):
        is_safe, reason = is_safe_scan_target_ip(target_ip)
        if not is_safe:
            return jsonify({"error": f"Target IP not allowed: {reason}"}), 400
    elif is_valid_domain(target_ip):
        try:
            addresses = list(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(target_ip, None, type=socket.SOCK_STREAM)))
        except (OSError, socket.gaierror):
            return jsonify({"error": "Target hostname could not be resolved by the container DNS resolver."}), 400
        if not addresses:
            return jsonify({"error": "Target hostname resolved to no addresses."}), 400
        for address in addresses:
            is_safe, reason = is_safe_scan_target_ip(address)
            if not is_safe:
                return jsonify({"error": f"Resolved target address not allowed: {reason}"}), 400
    else:
        return jsonify({"error": "Target must be a valid hostname or IPv4 address."}), 400
    if not nmap_binary():
        return jsonify({"error": "Nmap is not installed or unavailable in PATH."}), 503
    if scan_profile not in NMAP_PROFILES:
        return jsonify({"error": "Invalid Nmap scan profile."}), 400
    if nse_profile not in NMAP_NSE_PROFILES:
        return jsonify({"error": "Invalid NSE profile."}), 400
    _, port_error = validate_nmap_ports(ports)
    if port_error:
        return jsonify({"error": port_error}), 400
    if nse_profile == "custom":
        _, script_error = validate_nmap_scripts(custom_scripts)
        if script_error:
            return jsonify({"error": script_error}), 400
    job_id = new_job("nmap", target_ip, target_type="ip")
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429
    scan_executor.submit(run_nmap_job, job_id, target_ip, scan_profile, nse_profile, ports, custom_scripts, service_hints)
    effective_ports, port_description = effective_nmap_ports(scan_profile, ports)
    return jsonify({"job_id": job_id, "ip": target_ip, "scan_profile": scan_profile,
                    "nse_profile": nse_profile, "effective_ports": effective_ports,
                    "port_description": port_description})


@app.route("/api/ip/nmap/results/<job_id>", methods=["GET"])
def nmap_results(job_id):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job or job.get("type") != "nmap":
            return jsonify({"error": "Nmap job not found"}), 404
        result = dict(job.get("result", {}))
        status = job.get("status")
    if status not in ("completed", "failed", "partial", "stopped", "CANCELLED", "TIMED_OUT"):
        return jsonify({"error": "Nmap scan is still running", "status": status}), 409
    return jsonify({"job_id": job_id, "status": status, "result": result})




# ─────────────────────────────────────────────────────────────────────────────
#  HOSTNAME-AWARE DIRECTORY SCANNING (Additive Extension)
# ─────────────────────────────────────────────────────────────────────────────

def _get_saved_candidates(ip: str):
    """
    Return the list of hostname candidates previously saved by run_ip_discovery,
    or None if no results file exists for the given IP.
    """
    recon_ip_dir = os.path.join(RESULTS_DIR, f"ip_{ip}")
    hostnames_file = os.path.join(recon_ip_dir, "hostnames.json")
    if not is_safe_path(RESULTS_DIR, recon_ip_dir):
        return None
    if not os.path.isfile(hostnames_file):
        return None
    try:
        with open(hostnames_file) as f:
            data = json.load(f)
        return data.get("candidates", [])
    except Exception:
        return None


def run_hostscan_job(job_id: str, ip: str, hostname: str,
                     protocol: str, port: int, wordlist_path: str):
    """
    Run a hostname-aware common directory scan using FFUF + job-scoped IP-pinning proxy.

    Steps:
    1. Start a PinningProxyServer bound to 127.0.0.1 with the ip->hostname mapping.
    2. Build the FFUF command using the proxy (-x http://127.0.0.1:<port>).
    3. The target URL uses the real hostname so FFUF sends the correct Host header and SNI.
    4. Save structured results to a dedicated JSON file (-o ... -of json) and stream via SSE.
    5. Stop the proxy when the job finishes, fails, times out, or is cancelled.
    """
    set_job_status(job_id, "running")
    append_line(job_id, f"[*] Hostname-Aware Directory Scan initialising")
    append_line(job_id, f"[*] Target IP      : {ip}")
    append_line(job_id, f"[*] Hostname       : {hostname}")
    append_line(job_id, f"[*] Protocol       : {protocol}")
    append_line(job_id, f"[*] Port           : {port}")
    append_line(job_id, f"[*] Wordlist       : {wordlist_path}")
    append_line(job_id, "------------------------------------------------")

    scan_id = f"hostscan_{sanitize_label(ip)}_{sanitize_label(hostname)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{job_id}"
    scan_dir = os.path.join(RESULTS_DIR, scan_id)
    if not is_safe_path(RESULTS_DIR, scan_dir):
        append_line(job_id, "[ERROR] Path traversal detected.")
        set_job_status(job_id, "failed")
        return
    os.makedirs(scan_dir, exist_ok=True)
    output_file = os.path.join(scan_dir, "common_dirs_found.txt")
    output_json = os.path.join(scan_dir, "ffuf_results.json")

    proxy = None
    process = None

    try:
        # ── 1. Start job-scoped IP-pinning proxy ──────────────────────────
        try:
            proxy = PinningProxyServer(
                pinned_hostname=hostname,
                pinned_ip=ip,
                pinned_port=port,
            ).start()
        except Exception as exc:
            append_line(job_id, f"[ERROR] Failed to start IP-pinning proxy: {exc}")
            set_job_status(job_id, "failed")
            return

        proxy_url = f"http://127.0.0.1:{proxy.proxy_port}"
        append_line(job_id, f"[*] IP-pinning proxy started on {proxy_url}")
        append_line(job_id, f"[*] Proxy mapping : {hostname}:{port} -> {ip}:{port}")

        # ── 2. Build target URL (uses real hostname for Host header + SNI) ─
        default_port = (443 if protocol == "https" else 80)
        if port == default_port:
            target_base = f"{protocol}://{hostname}"
        else:
            target_base = f"{protocol}://{hostname}:{port}"
        fuzz_url = f"{target_base}/FUZZ"

        # ── 3. Check for job cancellation ─────────────────────────────────
        with jobs_lock:
            stopped = jobs.get(job_id, {}).get("status") == "stopped"
        if stopped:
            append_line(job_id, "[!] Scan stopped before FFUF launch.")
            set_job_status(job_id, "stopped")
            return

        # ── 4. Launch FFUF ────────────────────────────────────────────────
        cores = effective_cpu_count()
        threads = ffuf_thread_count()

        ffuf_cmd = [
            "ffuf",
            "-w", f"{wordlist_path}:FUZZ",
            "-u", fuzz_url,
            "-x", proxy_url,
            "-t", str(threads),
            "-ac",
            "-mc", "200,301,302,403",
            "-s",
            "-json",
            "-k",
            "-o", output_json,
            "-of", "json",
        ]

        append_line(job_id, f"[*] Launching FFUF: ffuf -w {wordlist_path} -u {fuzz_url} -x {proxy_url} -t {threads} -ac -mc 200,301,302,403 -k")
        append_line(job_id, f"[*] Hardware Auto-Tuning: {cores} CPU cores detected. Scaling FFUF to {threads} threads.")

        process = subprocess.Popen(
            ffuf_cmd,
            cwd=scan_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )

        with jobs_lock:
            jobs[job_id]["pid"] = process.pid

        # ── 5. Stream terminal diagnostics only; parse JSON after exit ───
        findings = []
        timeout_triggered = [False]

        def _record_finding(finding_obj):
            status_str, url, redirect = finding_obj["code"], finding_obj["url"], finding_obj["redirect"]
            finding_obj["host"] = finding_obj["host"] or hostname
            findings.append(finding_obj)

            # Terminal log
            extra_parts = [f"Size: {finding_obj['length']}"]
            if redirect:
                extra_parts.append(f"Redirect: {redirect}")
            extra_info = f" ({', '.join(extra_parts)})"
            append_line(job_id, f"[FOUND] [{status_str}] {url}{extra_info}")

        def _timeout_handler():
            timeout_triggered[0] = True
            append_line(job_id, f"[!] Scan exceeded maximum duration ({MAX_SCAN_DURATION}s). Terminating...")
            try:
                os.killpg(process.pid, signal.SIGTERM)
                time.sleep(1)
                os.killpg(process.pid, signal.SIGKILL)
            except Exception:
                pass

        timer = threading.Timer(MAX_SCAN_DURATION, _timeout_handler)
        timer.start()

        try:
            for raw_line in iter(process.stdout.readline, ""):
                raw_line = raw_line.rstrip("\n")
                if not raw_line:
                    continue

                # Check for cancellation
                with jobs_lock:
                    if jobs.get(job_id, {}).get("status") == "stopped":
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except Exception:
                            pass
                        break

                # Never treat stdout/stderr as result JSON. It may contain
                # progress, warnings, or partial error text.
                if raw_line.strip() and not raw_line.strip().startswith(":: Progress:"):
                    append_line(job_id, raw_line)
        finally:
            timer.cancel()
            process.stdout.close()
            process.wait()

        # ── 5b. Authoritative check from output_json ──────────────────────
        report = {}
        parsed_findings, parse_error = _parse_ffuf_json_file(output_json, report)
        for finding in parsed_findings:
            _record_finding(finding)
        output_file = _save_text_report(output_file, findings, include_redirect=True)

        # ── 6. Final result ───────────────────────────────────────────────
        result = {
            "ip": ip,
            "hostname": hostname,
            "protocol": protocol,
            "port": port,
            "domain": hostname,
            "scan_dir": scan_dir,
            "output_file": output_file,
            **report,
            "output_json": output_json if os.path.exists(output_json) else None,
            "findings": findings,
            "total_findings": len(findings),
            "scan_type": "hostscan",
        }

        with jobs_lock:
            current_status = jobs.get(job_id, {}).get("status")

        if current_status == "stopped":
            append_line(job_id, "[!] Scan stopped by user.")
            set_job_status(job_id, "stopped", result)
        elif timeout_triggered[0]:
            append_line(job_id, "[!] Hostname-aware scan timed out.")
            set_job_status(job_id, "TIMED_OUT", result)
        elif parse_error:
            append_line(job_id, f"[!] FFUF JSON was incomplete or malformed ({parse_error}); preserving {len(findings)} recovered paths. Scan failed.")
            set_job_status(job_id, "failed", result)
        elif process.returncode == 0:
            append_line(job_id, f"[✓] Hostname-aware scan complete. {len(findings)} path(s) found.")
            set_job_status(job_id, "completed", result)
        elif findings:
            append_line(job_id, f"[!] FFUF exited with code {process.returncode}; preserving partial findings.")
            set_job_status(job_id, "partial", result)
        else:
            append_line(job_id, f"[ERROR] FFUF result unavailable ({parse_error or 'exit code ' + str(process.returncode)}). Scan failed.")
            set_job_status(job_id, "failed", result)

    except Exception as exc:
        log_event(logger, logging.WARNING, "job_error", job_id)
        append_line(job_id, "[ERROR] Scan operation failed. Check server logs for details.")
        set_job_status(job_id, "failed")

    finally:
        # ── 7. Always stop the proxy ──────────────────────────────────────
        if proxy:
            try:
                proxy.stop()
                append_line(job_id, "[*] IP-pinning proxy stopped.")
            except Exception as exc:
                log_event(logger, logging.WARNING, "proxy_cleanup_error", job_id)

@app.route("/api/ip/hostscan", methods=["POST"])
def start_hostscan():
    """
    Start a hostname-aware directory scan for a candidate discovered during IP recon.

    Required body fields:
      ip              : str   Target IP address (must be a valid scan target)
      hostname        : str   Discovered hostname (must appear in saved recon results)
      protocol        : str   "http" or "https"
      port            : int   TCP port (1-65535)
      accept_unverified: bool Required=True when the candidate is unverified
    """
    data = request.get_json() or {}

    # ── Field extraction ──────────────────────────────────────────────────
    ip        = (data.get("ip")       or "").strip()
    hostname  = (data.get("hostname") or "").strip().lower()
    protocol  = (data.get("protocol") or "").strip().lower()
    port_raw  = data.get("port")
    accept_uv = bool(data.get("accept_unverified", False))

    # ── Input validation ──────────────────────────────────────────────────
    if not ip:
        return jsonify({"error": "ip is required"}), 400
    if not hostname:
        return jsonify({"error": "hostname is required"}), 400
    if protocol not in ("http", "https"):
        return jsonify({"error": "protocol must be 'http' or 'https'"}), 400

    try:
        port = int(port_raw)
        if not (1 <= port <= 65535):
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"error": "port must be an integer between 1 and 65535"}), 400

    if not is_valid_ip_target(ip):
        return jsonify({"error": "Invalid IP target format."}), 400

    is_safe, reason = is_safe_scan_target_ip(ip)
    if not is_safe:
        return jsonify({"error": f"Target IP not allowed: {reason}"}), 400

    if not is_valid_domain(hostname):
        return jsonify({"error": "Invalid hostname."}), 400

    # ── Candidate membership check ────────────────────────────────────────
    # Reject arbitrary hostname/IP combinations that were never discovered.
    candidates = _get_saved_candidates(ip)
    if candidates is None:
        return jsonify({"error": "No IP discovery results found for this IP. Run IP reconnaissance first."}), 400

    matched = None
    for cand in candidates:
        if cand.get("hostname", "").lower() == hostname:
            matched = cand
            break

    if matched is None:
        return jsonify({
            "error": f"Hostname '{hostname}' was not discovered for IP '{ip}'. "
                     "Only candidates from a prior IP reconnaissance run are accepted."
        }), 400

    # ── Unverified candidate gate ─────────────────────────────────────────
    is_verified = matched.get("resolves_to_target", False)
    if not is_verified and not accept_uv:
        return jsonify({
            "error": "unverified_candidate",
            "message": (
                f"Hostname '{hostname}' could not be verified via forward DNS. "
                "Pass accept_unverified=true to proceed."
            ),
            "hostname": hostname,
            "ip": ip,
            "sources": matched.get("sources", []),
        }), 409

    # ── Wordlist ──────────────────────────────────────────────────────────
    wordlist_path = os.path.join(SCRIPTS_DIR, "common.txt")
    if not os.path.isfile(wordlist_path):
        return jsonify({"error": "Default wordlist not found."}), 500

    # ── Launch job ────────────────────────────────────────────────────────
    job_label = f"{hostname}@{ip}"
    job_id = new_job("hostscan", job_label, target_type="ip")
    if not job_id:
        return jsonify({"error": "Scanner is busy. Please try again later."}), 429

    scan_executor.submit(
        run_hostscan_job,
        job_id, ip, hostname, protocol, port, wordlist_path,
    )

    return jsonify({
        "job_id": job_id,
        "ip": ip,
        "hostname": hostname,
        "protocol": protocol,
        "port": port,
        "verified": is_verified,
    })


if __name__ == "__main__":
    port = int(os.environ.get("FLASK_PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    log_event(logger, logging.INFO, "application_start")
    app.run(host="0.0.0.0", port=port, debug=debug_mode, threaded=True)
