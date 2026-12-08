#!/usr/bin/env python3
"""Manual GitHub-subdomain scan smoke test for an authorized target."""

import os
import sys
import time

import requests


DEFAULT_TIMEOUT = 10
POLL_INTERVAL = 1
MAX_WAIT_SECONDS = 120


def _response_json(response, context):
    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(f"{context} returned malformed JSON") from exc


def main():
    base_url = os.environ.get("VAPT_API_BASE_URL", "http://localhost:5000/api").rstrip("/")
    token = os.environ.get("SCANNER_API_TOKEN")
    domain = os.environ.get("VAPT_SMOKE_DOMAIN")

    if not token:
        print("SCANNER_API_TOKEN must be set.", file=sys.stderr)
        return 2
    if not domain:
        print("VAPT_SMOKE_DOMAIN must be set to an authorized target.", file=sys.stderr)
        return 2

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    try:
        response = requests.post(
            f"{base_url}/scan/subdomains",
            headers=headers,
            json={"domain": domain},
            timeout=DEFAULT_TIMEOUT,
        )
        response.raise_for_status()
        payload = _response_json(response, "Scan request")
        job_id = payload.get("job_id") if isinstance(payload, dict) else None
        if not job_id:
            raise RuntimeError("Scan request succeeded but returned no job_id")

        print(f"Job ID: {job_id}")
        deadline = time.monotonic() + MAX_WAIT_SECONDS
        while time.monotonic() < deadline:
            response = requests.get(
                f"{base_url}/jobs/{job_id}/status", headers=headers, timeout=DEFAULT_TIMEOUT
            )
            response.raise_for_status()
            status_payload = _response_json(response, "Job status request")
            status = status_payload.get("status") if isinstance(status_payload, dict) else None
            if status == "completed":
                break
            if status in {"failed", "stopped"}:
                print(f"Job {job_id} ended with status: {status}", file=sys.stderr)
                return 1
            if not status:
                raise RuntimeError("Job status response contained no status")
            time.sleep(POLL_INTERVAL)
        else:
            print(f"Timed out waiting {MAX_WAIT_SECONDS} seconds for job {job_id}.", file=sys.stderr)
            return 1

        response = requests.get(
            f"{base_url}/jobs/{job_id}/stream", headers=headers, timeout=DEFAULT_TIMEOUT
        )
        response.raise_for_status()
        print("Logs output:")
        print(response.text[:500])
        if any(marker in response.text for marker in ("github-subdomains", "GitHub", "github")):
            print("GitHub tool executed.")
            if "Skipping" in response.text:
                print("Warning: Tool skipped.")
        return 0
    except requests.RequestException as exc:
        print(f"HTTP request failed: {exc}", file=sys.stderr)
    except RuntimeError as exc:
        print(f"Smoke test failed: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
