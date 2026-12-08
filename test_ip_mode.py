#!/usr/bin/env python3
"""
test_ip_mode.py - Complete automated test suite for IP Target Mode.
Covers Stages 1 through 6.
Run: python test_ip_mode.py
"""
import os
import sys
import json
import socket
import ssl
import tempfile
from unittest.mock import patch, MagicMock

def main():
    os.environ["SCANNER_API_TOKEN"] = "test-token"

    from app import (
        app,
        is_valid_ip_target,
        is_safe_scan_target_ip,
        is_valid_url,
        is_valid_domain,
        new_job,
        jobs,
        jobs_lock,
        run_ip_discovery,
        RESULTS_DIR,
        is_safe_path,
    )

    AUTH_HEADERS = {
        "Authorization": "Bearer test-token",
        "Content-Type": "application/json",
    }

    errors = []
    passed = []

    def ok(name):
        passed.append(name)
        print(f"  PASS  {name}")

    def fail(name, detail=""):
        errors.append(name)
        print(f"  FAIL  {name}" + (f": {detail}" if detail else ""))


    # ===========================================================================
    print("\n=== Stage 1: is_valid_ip_target() ===")

    TRUE_CASES = [
        "10.10.10.10",
        "8.8.8.8",
        "192.168.1.100",
        "172.16.5.5",
        "127.0.0.1",         # syntactically valid; safety checked elsewhere
        "http://10.10.10.10",
        "https://10.10.10.10",
        "http://10.10.10.10:8080",
        "http://10.10.10.10:1",
        "http://10.10.10.10:65535",
        "http://10.10.10.10/path",
    ]
    FALSE_CASES = [
        "",
        "10.10.10.10/24",
        "::1",
        "2001:db8::1",
        "example.com",
        "10.300.1.1",
        "10.10.10",
        "ftp://10.10.10.10",
        "http://10.10.10.10:99999",
        "http://10.10.10.10:0",
        "10.10.10.10; id",
        "10.10.10.10\nid",
    ]

    for t in TRUE_CASES:
        name = f"is_valid_ip_target({t!r}) -> True"
        if is_valid_ip_target(t):
            ok(name)
        else:
            fail(name)

    for t in FALSE_CASES:
        name = f"is_valid_ip_target({t!r}) -> False"
        if not is_valid_ip_target(t):
            ok(name)
        else:
            fail(name)


    # ===========================================================================
    print("\n=== Stage 1: is_safe_scan_target_ip() ===")

    SAFE = ["10.10.10.10", "10.129.45.200", "172.16.5.5", "192.168.1.100", "8.8.8.8", "1.1.1.1"]
    UNSAFE = [
        ("127.0.0.1",       "loopback"),
        ("127.100.50.1",    "loopback"),
        ("0.0.0.0",         "unspecified"),
        ("224.0.0.1",       "multicast"),
        ("239.255.255.255", "multicast"),
        ("169.254.1.1",     "link-local"),
        ("169.254.0.0",     "link-local"),
        ("240.0.0.1",       "reserved"),
        ("not-an-ip",       None),
        ("::1",             None),
    ]

    for ip in SAFE:
        good, reason = is_safe_scan_target_ip(ip)
        name = f"is_safe_scan_target_ip({ip!r}) -> allowed"
        if good:
            ok(name)
        else:
            fail(name, reason)

    for ip, kw in UNSAFE:
        good, reason = is_safe_scan_target_ip(ip)
        name = f"is_safe_scan_target_ip({ip!r}) -> blocked"
        if good:
            fail(name, "was allowed")
        elif kw and kw.lower() not in reason.lower():
            fail(name, f"reason {reason!r} should mention {kw!r}")
        else:
            ok(name)

    good, reason = is_safe_scan_target_ip("255.255.255.255")
    name = "is_safe_scan_target_ip(255.255.255.255) -> blocked"
    if not good:
        ok(name)
    else:
        fail(name, "was allowed")


    # ===========================================================================
    print("\n=== Stage 1: is_valid_url() ===")

    URL_TRUE = [
        "http://example.com",
        "https://sub.example.co.uk",
        "http://10.10.10.10",
        "https://10.10.10.10",
        "http://10.10.10.10:8080",
        "http://8.8.8.8",
    ]
    URL_FALSE = [
        "ftp://example.com",
        "example.com",
        "",
        "10.10.10.10",
        "ftp://10.10.10.10",
        "http://10.10.10.10:99999",
    ]

    for t in URL_TRUE:
        name = f"is_valid_url({t!r}) -> True"
        if is_valid_url(t):
            ok(name)
        else:
            fail(name)

    for t in URL_FALSE:
        name = f"is_valid_url({t!r}) -> False"
        if not is_valid_url(t):
            ok(name)
        else:
            fail(name)


    # ===========================================================================
    print("\n=== Stage 1: is_valid_domain() regression ===")

    DOM_TRUE  = ["example.com", "sub.example.co.uk", "localhost"]
    DOM_FALSE = ["http://example.com", "example com", "example.com; id",
                 "../../../etc/passwd", "a" * 254]

    for t in DOM_TRUE:
        name = f"is_valid_domain({t!r}) -> True"
        if is_valid_domain(t):
            ok(name)
        else:
            fail(name)

    for t in DOM_FALSE:
        name = f"is_valid_domain({t!r}) -> False"
        if not is_valid_domain(t):
            ok(name)
        else:
            fail(name)


    # ===========================================================================
    print("\n=== Stage 1: new_job() target_type ===")

    with jobs_lock:
        jobs.clear()

    jid1 = new_job("subdomain", "example.com")
    jid2 = new_job("ip_discovery", "10.10.10.10", target_type="ip")
    jid3 = new_job("dirscan", "example.com")

    with jobs_lock:
        j1 = dict(jobs[jid1])
        j2 = dict(jobs[jid2])
        j3 = dict(jobs[jid3])

    if j1["target_type"] == "domain":
        ok("new_job default target_type is 'domain'")
    else:
        fail("new_job default target_type is 'domain'", repr(j1["target_type"]))

    if j2["target_type"] == "ip":
        ok("new_job explicit target_type='ip'")
    else:
        fail("new_job explicit target_type='ip'", repr(j2["target_type"]))

    if j3["target_type"] == "domain":
        ok("new_job dirscan default target_type is 'domain'")
    else:
        fail("new_job dirscan default target_type is 'domain'", repr(j3["target_type"]))

    for field in ["id", "type", "domain", "target_type", "status", "output_lines", "result", "created_at", "finished_at"]:
        name = f"new_job has field '{field}'"
        if field in j1:
            ok(name)
        else:
            fail(name)

    if j1["status"] == "pending":
        ok("new_job initial status is 'pending'")
    else:
        fail("new_job initial status is 'pending'", repr(j1["status"]))

    with jobs_lock:
        jobs.clear()
    jid_old = new_job("subdomain", "example.com")
    if jid_old:
        ok("new_job backward-compat: two positional args still work")
    else:
        fail("new_job backward-compat: two positional args still work")


    # ===========================================================================
    print("\n=== Stage 2: run_ip_discovery() Discovery Function Unit & Mock Tests ===")

    # Test 1: PTR returns hostname, forward resolves to target
    with jobs_lock:
        jobs.clear()
    jid = new_job("ip_discovery", "10.10.10.10", target_type="ip")

    with patch("socket.gethostbyaddr", return_value=("gateway.target.local", ["alias.target.local"], ["10.10.10.10"])), \
         patch("socket.create_connection", side_effect=ConnectionRefusedError("port 443 closed")), \
         patch("socket.gethostbyname_ex", side_effect=lambda h: (h, [], ["10.10.10.10"])):
        run_ip_discovery(jid, "10.10.10.10")

    with jobs_lock:
        res = dict(jobs[jid]["result"])
        status = jobs[jid]["status"]

    if status == "completed":
        ok("run_ip_discovery completed successfully when PTR present")
    else:
        fail("run_ip_discovery completed successfully when PTR present", status)

    candidates = {c["hostname"]: c for c in res.get("candidates", [])}
    if "gateway.target.local" in candidates:
        ok("PTR primary hostname recorded")
        c = candidates["gateway.target.local"]
        if "reverse_dns" in c["sources"]:
            ok("PTR source is 'reverse_dns'")
        else:
            fail("PTR source is 'reverse_dns'", str(c["sources"]))
        if c["verified"] is False:
            ok("Candidate explicitly marked verified=False per R2")
        else:
            fail("Candidate explicitly marked verified=False per R2")
        if c["resolves_to_target"] is True:
            ok("Forward DNS resolves_to_target is True")
        else:
            fail("Forward DNS resolves_to_target is True")
    else:
        fail("PTR primary hostname recorded")

    if "alias.target.local" in candidates:
        ok("PTR alias hostname recorded")
    else:
        fail("PTR alias hostname recorded")


    # Test 2: PTR returns herror (no PTR) and TLS refused -> completes cleanly with 0 candidates
    with jobs_lock:
        jobs.clear()
    jid = new_job("ip_discovery", "10.10.10.11", target_type="ip")

    with patch("socket.gethostbyaddr", side_effect=socket.herror(1, "Unknown host")), \
         patch("socket.create_connection", side_effect=ConnectionRefusedError("Connection refused")):
        run_ip_discovery(jid, "10.10.10.11")

    with jobs_lock:
        res = dict(jobs[jid]["result"])
        status = jobs[jid]["status"]

    if status == "completed" and res.get("total_candidates") == 0:
        ok("run_ip_discovery completes cleanly with 0 candidates when PTR and TLS fail")
    else:
        fail("run_ip_discovery completes cleanly with 0 candidates when PTR and TLS fail", status)


    # Test 3: PTR times out -> continues cleanly
    with jobs_lock:
        jobs.clear()
    jid = new_job("ip_discovery", "10.10.10.12", target_type="ip")

    with patch("socket.gethostbyaddr", side_effect=socket.timeout("timed out")), \
         patch("socket.create_connection", side_effect=ConnectionRefusedError("Connection refused")):
        run_ip_discovery(jid, "10.10.10.12")

    with jobs_lock:
        status = jobs[jid]["status"]
    if status == "completed":
        ok("run_ip_discovery handles PTR timeout cleanly")
    else:
        fail("run_ip_discovery handles PTR timeout cleanly", status)


    # Test 4: TLS SAN extraction, wildcard skipped, resolves to different IP flagged (R2)
    with jobs_lock:
        jobs.clear()
    jid = new_job("ip_discovery", "10.10.10.13", target_type="ip")

    mock_sock = MagicMock()
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = b"fake-der-bytes"

    fake_decoded = {
        "subject": (((("commonName", "admin.corp.local"),),),),
        "subjectAltName": (
            ("DNS", "app.corp.local"),
            ("DNS", "*.wildcard.corp.local"),  # Wildcard must be skipped
            ("DNS", "external.other.com"),     # Resolves to different IP
            ("IP Address", "10.10.10.13"),
        )
    }

    def mock_gethostbyname_ex(host):
        if host in ("admin.corp.local", "app.corp.local"):
            return (host, [], ["10.10.10.13"])
        if host == "external.other.com":
            return (host, [], ["93.184.216.34"])  # Different IP!
        raise socket.gaierror("not found")

    with patch("socket.gethostbyaddr", side_effect=socket.herror(1, "Unknown")), \
         patch("socket.create_connection", return_value=mock_sock), \
         patch("ssl.SSLContext.wrap_socket", return_value=mock_ssock), \
         patch("ssl.DER_cert_to_PEM_cert", return_value="fake-pem"), \
         patch("ssl._ssl._test_decode_cert", return_value=fake_decoded), \
         patch("socket.gethostbyname_ex", side_effect=mock_gethostbyname_ex):
        run_ip_discovery(jid, "10.10.10.13")

    with jobs_lock:
        res = dict(jobs[jid]["result"])
        status = jobs[jid]["status"]

    if status == "completed":
        ok("run_ip_discovery completed with TLS SAN extraction")
    else:
        fail("run_ip_discovery completed with TLS SAN extraction", status)

    cand_map = {c["hostname"]: c for c in res.get("candidates", [])}

    if "app.corp.local" in cand_map and "tls_cert_san" in cand_map["app.corp.local"]["sources"]:
        ok("TLS SAN candidate extracted")
    else:
        fail("TLS SAN candidate extracted")

    if "admin.corp.local" in cand_map:
        ok("TLS CN candidate extracted from subject")
    else:
        fail("TLS CN candidate extracted from subject")

    if "*.wildcard.corp.local" not in cand_map:
        ok("Wildcard SAN was skipped")
    else:
        fail("Wildcard SAN was skipped")

    if "external.other.com" in cand_map:
        ext_c = cand_map["external.other.com"]
        if ext_c["resolves_to_target"] is False and "93.184.216.34" in ext_c["resolved_ips"]:
            ok("SAN resolving to different IP flagged with resolves_to_target=False (R2)")
        else:
            fail("SAN resolving to different IP flagged with resolves_to_target=False (R2)")
    else:
        fail("external.other.com present in candidate map")


    # Test 5: Dedup between PTR and TLS SAN
    with jobs_lock:
        jobs.clear()
    jid = new_job("ip_discovery", "10.10.10.14", target_type="ip")

    fake_decoded_shared = {
        "subject": (),
        "subjectAltName": (("DNS", "shared.target.local"),)
    }

    with patch("socket.gethostbyaddr", return_value=("shared.target.local", [], ["10.10.10.14"])), \
         patch("socket.create_connection", return_value=mock_sock), \
         patch("ssl.SSLContext.wrap_socket", return_value=mock_ssock), \
         patch("ssl.DER_cert_to_PEM_cert", return_value="fake-pem"), \
         patch("ssl._ssl._test_decode_cert", return_value=fake_decoded_shared), \
         patch("socket.gethostbyname_ex", side_effect=lambda h: (h, [], ["10.10.10.14"])):
        run_ip_discovery(jid, "10.10.10.14")

    with jobs_lock:
        res = dict(jobs[jid]["result"])

    if len(res.get("candidates", [])) == 1:
        c = res["candidates"][0]
        if set(c["sources"]) == {"reverse_dns", "tls_cert_san"}:
            ok("Duplicate hostname across PTR and SAN deduplicated and lists both sources")
        else:
            fail("Duplicate hostname across PTR and SAN deduplicated and lists both sources", str(c["sources"]))
    else:
        fail("Duplicate hostname deduplicated into single candidate", str(res.get("candidates")))


    # Test 6: Path containment of results
    recon_dir = res.get("recon_dir")
    hostnames_file = res.get("hostnames_file")
    if is_safe_path(RESULTS_DIR, recon_dir) and is_safe_path(RESULTS_DIR, hostnames_file):
        ok("Results path containment verified within RESULTS_DIR (R4)")
    else:
        fail("Results path containment verified within RESULTS_DIR (R4)")

    if os.path.isfile(hostnames_file):
        ok("hostnames.json was written to disk")
    else:
        fail("hostnames.json was written to disk")


    # ===========================================================================
    print("\n=== Flask Client API Integration Tests ===")

    client = app.test_client()

    # Auth tests (R6)
    r = client.post("/api/ip/discover", json={"ip": "10.10.10.10"})
    if r.status_code == 401:
        ok("POST /api/ip/discover without auth returns 401")
    else:
        fail("POST /api/ip/discover without auth returns 401", r.status_code)

    r = client.post("/api/ip/discover", json={"ip": "10.10.10.10"}, headers={"Authorization": "Bearer bad-token"})
    if r.status_code == 401:
        ok("POST /api/ip/discover with bad auth returns 401")
    else:
        fail("POST /api/ip/discover with bad auth returns 401", r.status_code)

    # Special-use IP safety at endpoint before thread pool (R1)
    r = client.post("/api/ip/discover", json={"ip": "127.0.0.1"}, headers=AUTH_HEADERS)
    if r.status_code == 400 and "loopback" in r.get_json().get("error", "").lower():
        ok("POST /api/ip/discover with loopback 127.0.0.1 rejected with 400")
    else:
        fail("POST /api/ip/discover with loopback 127.0.0.1 rejected with 400", f"{r.status_code}: {r.get_json()}")

    r = client.post("/api/ip/discover", json={"ip": "0.0.0.0"}, headers=AUTH_HEADERS)
    if r.status_code == 400 and "unspecified" in r.get_json().get("error", "").lower():
        ok("POST /api/ip/discover with unspecified 0.0.0.0 rejected with 400")
    else:
        fail("POST /api/ip/discover with unspecified 0.0.0.0 rejected with 400", f"{r.status_code}: {r.get_json()}")

    r = client.post("/api/ip/discover", json={"ip": "169.254.1.1"}, headers=AUTH_HEADERS)
    if r.status_code == 400 and "link-local" in r.get_json().get("error", "").lower():
        ok("POST /api/ip/discover with link-local 169.254.1.1 rejected with 400")
    else:
        fail("POST /api/ip/discover with link-local 169.254.1.1 rejected with 400", f"{r.status_code}: {r.get_json()}")

    r = client.post("/api/ip/discover", json={"ip": "224.0.0.1"}, headers=AUTH_HEADERS)
    if r.status_code == 400 and "multicast" in r.get_json().get("error", "").lower():
        ok("POST /api/ip/discover with multicast 224.0.0.1 rejected with 400")
    else:
        fail("POST /api/ip/discover with multicast 224.0.0.1 rejected with 400", f"{r.status_code}: {r.get_json()}")

    # Malformed targets
    r = client.post("/api/ip/discover", json={"ip": "example.com"}, headers=AUTH_HEADERS)
    if r.status_code == 400:
        ok("POST /api/ip/discover with domain name rejected with 400")
    else:
        fail("POST /api/ip/discover with domain name rejected with 400", r.status_code)

    r = client.post("/api/ip/discover", json={"ip": "10.10.10.10/24"}, headers=AUTH_HEADERS)
    if r.status_code == 400:
        ok("POST /api/ip/discover with CIDR rejected with 400")
    else:
        fail("POST /api/ip/discover with CIDR rejected with 400", r.status_code)

    # Valid CTF target accepted
    with patch("app.scan_executor.submit") as mock_submit:
        r = client.post("/api/ip/discover", json={"ip": "10.10.10.50"}, headers=AUTH_HEADERS)
        if r.status_code == 200 and r.get_json().get("job_id"):
            ok("POST /api/ip/discover with private target 10.10.10.50 returns 200")
        else:
            fail("POST /api/ip/discover with private target 10.10.50 returns 200", f"{r.status_code}: {r.get_json()}")

    # GET /api/ip/discovery-results/<ip>
    r = client.get("/api/ip/discovery-results/10.10.10.14", headers=AUTH_HEADERS)
    if r.status_code == 200 and len(r.get_json().get("candidates", [])) == 1:
        ok("GET /api/ip/discovery-results/10.10.10.14 returns 200 with saved json")
    else:
        fail("GET /api/ip/discovery-results/10.10.10.14 returns 200 with saved json", f"{r.status_code}: {r.get_json()}")

    r = client.get("/api/ip/discovery-results/10.99.99.99", headers=AUTH_HEADERS)
    if r.status_code == 404:
        ok("GET /api/ip/discovery-results for non-existent IP returns 404")
    else:
        fail("GET /api/ip/discovery-results for non-existent IP returns 404", r.status_code)

    r = client.get("/api/ip/discovery-results/invalid_ip", headers=AUTH_HEADERS)
    if r.status_code == 400:
        ok("GET /api/ip/discovery-results for malformed IP returns 400")
    else:
        fail("GET /api/ip/discovery-results for malformed IP returns 400", r.status_code)


    # ===========================================================================
    print("\n=== Stage 3: Scan Endpoints Extended ===")

    # POST /api/scan/directories with target_url
    with patch("app.scan_executor.submit"):
        r = client.post("/api/scan/directories", json={"target_url": "http://10.10.10.10"}, headers=AUTH_HEADERS)
        if r.status_code == 200 and r.get_json().get("job_id"):
            ok("POST /api/scan/directories with target_url=http://10.10.10.10 -> 200")
        else:
            fail("POST /api/scan/directories with target_url=http://10.10.10.10 -> 200", f"{r.status_code}: {r.get_json()}")

        r = client.post("/api/scan/directories", json={"target_url": "http://10.10.10.10:8080"}, headers=AUTH_HEADERS)
        if r.status_code == 200 and r.get_json().get("job_id"):
            ok("POST /api/scan/directories with target_url=http://10.10.10.10:8080 -> 200")
        else:
            fail("POST /api/scan/directories with target_url=http://10.10.10.10:8080 -> 200", f"{r.status_code}: {r.get_json()}")

        # Invalid scheme
        r = client.post("/api/scan/directories", json={"target_url": "ftp://10.10.10.10"}, headers=AUTH_HEADERS)
        if r.status_code == 400:
            ok("POST /api/scan/directories with ftp:// scheme -> 400")
        else:
            fail("POST /api/scan/directories with ftp:// scheme -> 400", r.status_code)

        # Missing both alive_file and target_url
        r = client.post("/api/scan/directories", json={"domain": "example.com"}, headers=AUTH_HEADERS)
        if r.status_code == 400:
            ok("POST /api/scan/directories with neither alive_file nor target_url -> 400 (regression)")
        else:
            fail("POST /api/scan/directories with neither alive_file nor target_url -> 400", r.status_code)

        # Operator explicitly providing loopback target url for dirscan (authorized VAPT flow)
        r = client.post("/api/scan/directories", json={"target_url": "http://127.0.0.1"}, headers=AUTH_HEADERS)
        if r.status_code == 200:
            ok("POST /api/scan/directories with explicit operator URL http://127.0.0.1 -> 200")
        else:
            fail("POST /api/scan/directories with explicit operator URL http://127.0.0.1 -> 200", r.status_code)

        # Regression: existing alive_file flow
        test_alive_file = os.path.join(RESULTS_DIR, "test_alive_regression.txt")
        with open(test_alive_file, "w") as f:
            f.write("http://example.com\n")
        try:
            with patch("app.scan_executor.submit"):
                r = client.post("/api/scan/directories", json={"domain": "example.com", "alive_file": test_alive_file}, headers=AUTH_HEADERS)
                if r.status_code == 200:
                    ok("POST /api/scan/directories with alive_file -> 200 (regression)")
                else:
                    fail("POST /api/scan/directories with alive_file -> 200", r.status_code)
        finally:
            if os.path.exists(test_alive_file):
                os.unlink(test_alive_file)

    # POST /api/scan/common-dirs
    with patch("app.scan_executor.submit"):
        r = client.post("/api/scan/common-dirs", json={"url": "http://10.10.10.10"}, headers=AUTH_HEADERS)
        if r.status_code == 200:
            ok("POST /api/scan/common-dirs with url=http://10.10.10.10 -> 200")
        else:
            fail("POST /api/scan/common-dirs with url=http://10.10.10.10 -> 200", f"{r.status_code}: {r.get_json()}")

        r = client.post("/api/scan/common-dirs", json={"url": "http://10.10.10.10:8080", "domain": "10.10.10.10"}, headers=AUTH_HEADERS)
        if r.status_code == 200:
            ok("POST /api/scan/common-dirs with domain=10.10.10.10 accepted as label -> 200")
        else:
            fail("POST /api/scan/common-dirs with domain=10.10.10.10 -> 200", f"{r.status_code}: {r.get_json()}")

    # Subdomain regression & auth check
    with patch("app.scan_executor.submit"):
        r = client.post("/api/scan/subdomains", json={"domain": "example.com"}, headers=AUTH_HEADERS)
        if r.status_code == 200:
            ok("POST /api/scan/subdomains with domain=example.com -> 200 (regression)")
        else:
            fail("POST /api/scan/subdomains with domain=example.com -> 200", r.status_code)

    r = client.post("/api/scan/subdomains", json={"domain": "example.com"})
    if r.status_code == 401:
        ok("POST /api/scan/subdomains without auth -> 401 (regression)")
    else:
        fail("POST /api/scan/subdomains without auth -> 401", r.status_code)

    # Gitdump regression
    with patch("app.scan_executor.submit"):
        r = client.post("/api/gitdump/start", json={"git_head_url": "http://10.10.10.10/.git/HEAD", "authorized": True}, headers=AUTH_HEADERS)
        if r.status_code in (200, 429):
            ok("POST /api/gitdump/start with IP URL validates via inline checks (regression)")
        else:
            fail("POST /api/gitdump/start with IP URL", f"{r.status_code}: {r.get_json()}")

    # Cancellation test (R4)
    jid_run = new_job("ip_discovery", "10.10.10.99", target_type="ip")
    with jobs_lock:
        jobs[jid_run]["status"] = "running"

    r = client.post(f"/api/jobs/{jid_run}/stop", headers=AUTH_HEADERS)
    if r.status_code == 200 and r.get_json().get("ok") is True:
        with jobs_lock:
            if jobs[jid_run]["status"] == "stopped":
                ok("POST /api/jobs/<id>/stop on running ip_discovery job sets status to stopped (R4)")
            else:
                fail("Status not stopped in jobs dictionary", jobs[jid_run]["status"])
    else:
        fail("POST /api/jobs/<id>/stop on running ip_discovery job", f"{r.status_code}: {r.get_json()}")

    # /api/sessions includes target_type
    r = client.get("/api/sessions", headers=AUTH_HEADERS)
    if r.status_code == 200:
        sess_list = r.get_json()
        if any("target_type" in s for s in sess_list):
            ok("GET /api/sessions exposes target_type field")
        else:
            fail("GET /api/sessions exposes target_type field", str(sess_list))
    else:
        fail("GET /api/sessions failed", r.status_code)


    # ===========================================================================
    print("\n=== Summary ===")
    total = len(passed) + len(errors)
    print(f"  Passed: {len(passed)}/{total}")
    if errors:
        print(f"  FAILED ({len(errors)}):")
        for e in errors:
            print(f"    - {e}")
        return 1
    else:
        print("  ALL TESTS PASSED")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
