#!/usr/bin/env python3
"""Safely mirror operator host mappings for the Docker DNS service.

Only the mounted hosts file is read.  The generated file contains validated
address/name pairs and deliberately excludes loopback and link-local entries.
It is replaced atomically so CoreDNS never observes a partial update.
"""
import ipaddress
import os
import re
import time

SOURCE = os.environ.get("HOSTS_SOURCE", "/host/etc-hosts")
DEST = os.environ.get("HOSTS_DEST", "/run/host-mappings/hosts")
INTERVAL = max(1.0, float(os.environ.get("HOSTS_REFRESH_SECONDS", "2")))
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def _valid_hostname(value):
    return len(value) <= 253 and bool(HOST_RE.fullmatch(value.rstrip(".")))


def read_safe_mappings(path=None):
    path = path or SOURCE
    mappings = []
    seen = set()
    try:
        with open(path, encoding="utf-8", errors="strict") as handle:
            for raw in handle:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                fields = line.split()
                if len(fields) < 2:
                    continue
                try:
                    address = ipaddress.ip_address(fields[0])
                except ValueError:
                    continue
                if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
                    continue
                for hostname in fields[1:]:
                    hostname = hostname.rstrip(".").lower()
                    if not _valid_hostname(hostname) or hostname in seen:
                        continue
                    seen.add(hostname)
                    mappings.append((str(address), hostname))
    except (OSError, UnicodeError):
        return []
    return mappings


def render(mappings):
    return "".join(f"{address} {hostname}\n" for address, hostname in mappings)


def refresh():
    os.makedirs(os.path.dirname(DEST), exist_ok=True)
    content = render(read_safe_mappings())
    temporary = f"{DEST}.tmp"
    with open(temporary, "w", encoding="ascii") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, DEST)
    ready = os.path.join(os.path.dirname(DEST), ".ready")
    with open(ready, "w", encoding="ascii") as handle:
        handle.write(str(time.time()))


if __name__ == "__main__":
    while True:
        refresh()
        time.sleep(INTERVAL)
