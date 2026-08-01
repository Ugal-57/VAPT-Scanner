#!/usr/bin/env python3
import sys
from urllib.parse import urlparse

def deduplicate(lines):
    seen = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        
        parsed = urlparse(line)
        # Fallback if there is no scheme (e.g. raw domains somehow got in)
        if not parsed.scheme:
            line = "http://" + line
            parsed = urlparse(line)
            
        domain = parsed.netloc.lower()
        if domain.startswith('www.'):
            base_domain = domain[4:]
        else:
            base_domain = domain
            
        scheme = parsed.scheme.lower()
        
        if base_domain not in seen:
            seen[base_domain] = line
        else:
            existing = seen[base_domain]
            existing_parsed = urlparse(existing)
            existing_scheme = existing_parsed.scheme.lower()
            existing_domain = existing_parsed.netloc.lower()
            
            # Rule 1: Prefer HTTPS over HTTP
            if scheme == 'https' and existing_scheme == 'http':
                seen[base_domain] = line
            # Rule 2: If schemes are the same, prefer non-www over www
            elif scheme == existing_scheme:
                if existing_domain.startswith('www.') and not domain.startswith('www.'):
                    seen[base_domain] = line

    for url in sorted(seen.values()):
        print(url)

if __name__ == '__main__':
    deduplicate(sys.stdin)
