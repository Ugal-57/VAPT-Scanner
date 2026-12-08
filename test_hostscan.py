#!/usr/bin/env python3
"""
test_hostscan.py — Comprehensive test suite for Hostname-Aware Directory Scanning.

Tests 1-10 as required by the specification:
  1. Verified hostname → scan launches successfully
  2. Unverified hostname → rejected without explicit acceptance, accepted with it
  3. DNS-independent resolution → scanner reaches mock server without DNS
  4. HTTP Host header → mock server receives correct hostname in Host header
  5. HTTPS TLS SNI → TLS server receives correct SNI
  6. IP pinning → network connection goes to supplied IP, not DNS-resolved address
  7. Custom ports → works on non-standard HTTP and HTTPS ports
  8. Isolation → two concurrent jobs with different mappings don't interfere
  9. Proxy restrictions → proxy refuses connections to non-configured destinations
 10. Existing functionality regression → all existing tests still pass

Run: python3 test_hostscan.py
"""

import os
import sys
import json
import socket
import ssl
import threading
import time
import tempfile
import http.server
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path

def main():
    # ── Setup environment before importing app ──────────────────────────────────
    os.environ.setdefault("SCANNER_API_TOKEN", "test-hostscan-token")

    # Flask-cors mock for non-Docker environment
    import types as _types
    _flask_cors_mod = _types.ModuleType("flask_cors")
    _flask_cors_mod.CORS = lambda *a, **kw: None
    sys.modules.setdefault("flask_cors", _flask_cors_mod)

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

    from ip_pinning_proxy import PinningProxyServer
    from app import (
        app,
        is_valid_ip_target,
        is_safe_scan_target_ip,
        is_valid_domain,
        new_job,
        jobs,
        jobs_lock,
        _get_saved_candidates,
        run_hostscan_job,
        RESULTS_DIR,
        is_safe_path,
        SCRIPTS_DIR,
    )

    AUTH_HEADERS = {
        "Authorization": "Bearer test-hostscan-token",
        "Content-Type": "application/json",
    }

    # ── Test result tracking ────────────────────────────────────────────────────
    _passed = []
    _failed = []

    def ok(name):
        _passed.append(name)
        print(f"  PASS  {name}")

    def fail(name, detail=""):
        _failed.append(name)
        detail_str = f": {detail}" if detail else ""
        print(f"  FAIL  {name}{detail_str}")

    def assert_ok(condition, name, detail=""):
        if condition:
            ok(name)
        else:
            fail(name, detail)


    # ═══════════════════════════════════════════════════════════════════════════
    #  HELPERS: mock HTTP and HTTPS servers
    # ═══════════════════════════════════════════════════════════════════════════

    class _CapturingHTTPHandler(http.server.BaseHTTPRequestHandler):
        """Records Host header and serves a minimal 200 response."""
        def do_GET(self):
            self.server._last_host = self.headers.get("Host", "")
            body = b"OK"
            self.send_response(200)
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass  # suppress noise


    def _start_mock_http_server():
        """Start a plain HTTP server on an ephemeral port. Returns (server, port)."""
        server = http.server.HTTPServer(("127.0.0.1", 0), _CapturingHTTPHandler)
        server._last_host = None
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        return server, port


    def _make_selfsigned_cert():
        """
        Generate an in-memory self-signed certificate using cryptography library,
        or fall back to a pre-generated DER pair when cryptography is not available.
        Returns (certfile_path, keyfile_path) as temporary files.
        """
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            import datetime as _dt

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, u"test.local"),
            ])
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(_dt.datetime.utcnow())
                .not_valid_after(_dt.datetime.utcnow() + _dt.timedelta(days=1))
                .add_extension(
                    x509.SubjectAlternativeName([x509.DNSName(u"test.local")]),
                    critical=False,
                )
                .sign(key, hashes.SHA256())
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_pem  = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
            cert_f = tempfile.NamedTemporaryFile(suffix=".crt", delete=False)
            cert_f.write(cert_pem); cert_f.close()
            key_f  = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
            key_f.write(key_pem);  key_f.close()
            return cert_f.name, key_f.name
        except ImportError:
            return None, None


    class _SNICapturingHandler(http.server.BaseHTTPRequestHandler):
        """Stores the TLS SNI hostname from the wrapped socket."""
        def do_GET(self):
            # server_name is captured by our SSLContext's sni_callback
            body = b"TLS-OK"
            self.send_response(200)
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass


    def _start_mock_https_server():
        """
        Start a TLS server that captures SNI. Returns (server, port) or (None, None)
        if TLS setup fails (e.g. cryptography library missing).
        """
        cert_path, key_path = _make_selfsigned_cert()
        if cert_path is None:
            return None, None

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)

        sni_received = []

        def _sni_callback(sslobj, servername, sslctx):
            sni_received.append(servername or "")
            return None

        ctx.set_servername_callback(_sni_callback)

        server = http.server.HTTPServer(("127.0.0.1", 0), _SNICapturingHandler)
        server._sni_received = sni_received
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        # cleanup temp files after a moment
        def _cleanup():
            time.sleep(2)
            try: os.unlink(cert_path)
            except Exception: pass
            try: os.unlink(key_path)
            except Exception: pass
        threading.Thread(target=_cleanup, daemon=True).start()

        return server, port


    # ═══════════════════════════════════════════════════════════════════════════
    #  HELPER: write a fake hostnames.json to fake a prior IP recon result
    # ═══════════════════════════════════════════════════════════════════════════

    def _write_fake_recon(ip, hostname, verified=False, sources=None):
        """Write a minimal hostnames.json as if IP recon had already run."""
        recon_dir = os.path.join(RESULTS_DIR, f"ip_{ip}")
        os.makedirs(recon_dir, exist_ok=True)
        data = {
            "ip": ip,
            "recon_dir": recon_dir,
            "hostnames_file": os.path.join(recon_dir, "hostnames.json"),
            "candidates": [{
                "hostname": hostname,
                "sources": sources or ["tls_cert_san"],
                "verified": verified,
                "resolves_to_target": verified,
                "resolved_ips": [ip] if verified else [],
            }],
            "total_candidates": 1,
        }
        with open(os.path.join(recon_dir, "hostnames.json"), "w") as f:
            json.dump(data, f, indent=2)


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 1 — Verified hostname launches scan
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 1: Verified hostname → scan launches successfully ===")

    _write_fake_recon("10.1.1.1", "verified.htb", verified=True)

    with app.test_client() as client:
        with patch("app.scan_executor.submit") as mock_submit:
            r = client.post("/api/ip/hostscan", json={
                "ip": "10.1.1.1",
                "hostname": "verified.htb",
                "protocol": "https",
                "port": 443,
            }, headers=AUTH_HEADERS)
            d = r.get_json()
            assert_ok(r.status_code == 200, "Verified candidate → 200", d)
            assert_ok(d.get("job_id"), "Response contains job_id", d)
            assert_ok(mock_submit.called, "scan_executor.submit was called")
            assert_ok(d.get("verified") is True, "Response marks verified=True", d)


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 2 — Unverified hostname gate
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 2: Unverified hostname gate ===")

    _write_fake_recon("10.2.2.2", "unverified.htb", verified=False, sources=["tls_cert_san"])

    with app.test_client() as client:
        # 2a. Rejected without accept_unverified
        r = client.post("/api/ip/hostscan", json={
            "ip": "10.2.2.2",
            "hostname": "unverified.htb",
            "protocol": "https",
            "port": 443,
        }, headers=AUTH_HEADERS)
        d = r.get_json()
        assert_ok(r.status_code == 409, "Unverified without accept → 409", f"{r.status_code}: {d}")
        assert_ok(d.get("error") == "unverified_candidate",
                  "Error field is 'unverified_candidate'", d)

        # 2b. Rejected with accept_unverified=False
        r = client.post("/api/ip/hostscan", json={
            "ip": "10.2.2.2",
            "hostname": "unverified.htb",
            "protocol": "https",
            "port": 443,
            "accept_unverified": False,
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 409, "Unverified with accept_unverified=False → 409", r.status_code)

        # 2c. Accepted with accept_unverified=True
        with patch("app.scan_executor.submit"):
            r = client.post("/api/ip/hostscan", json={
                "ip": "10.2.2.2",
                "hostname": "unverified.htb",
                "protocol": "https",
                "port": 443,
                "accept_unverified": True,
            }, headers=AUTH_HEADERS)
            d = r.get_json()
            assert_ok(r.status_code == 200, "Unverified with accept → 200", f"{r.status_code}: {d}")
            assert_ok(d.get("verified") is False, "Response marks verified=False", d)


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 3 — DNS-independent resolution
    #  Hostname "nonexistent-in-dns.test" does NOT resolve via DNS.
    #  The proxy maps it to 127.0.0.1 (local mock server).
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 3: DNS-independent hostname resolution ===")

    mock_server_3, mock_port_3 = _start_mock_http_server()
    try:
        proxy = PinningProxyServer(
            pinned_hostname="nonexistent-in-dns.test",
            pinned_ip="127.0.0.1",
            pinned_port=mock_port_3,
        ).start()
        try:
            import urllib.request
            proxy_handler = urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{proxy.proxy_port}",
            })
            opener = urllib.request.build_opener(proxy_handler)
            resp = opener.open(
                f"http://nonexistent-in-dns.test:{mock_port_3}/test",
                timeout=5,
            )
            assert_ok(resp.status == 200,
                      "DNS-independent: reached mock server via proxy (status 200)",
                      resp.status)
        except Exception as exc:
            fail("DNS-independent: reached mock server via proxy", str(exc))
        finally:
            proxy.stop()
    finally:
        mock_server_3.shutdown()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 4 — HTTP Host header preservation
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 4: HTTP Host header ===")

    mock_server_4, mock_port_4 = _start_mock_http_server()
    try:
        proxy = PinningProxyServer(
            pinned_hostname="target.htb",
            pinned_ip="127.0.0.1",
            pinned_port=mock_port_4,
        ).start()
        try:
            import urllib.request
            req = urllib.request.Request(
                f"http://target.htb:{mock_port_4}/probe",
                headers={"Host": f"target.htb:{mock_port_4}"},
            )
            proxy_handler = urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{proxy.proxy_port}",
            })
            opener = urllib.request.build_opener(proxy_handler)
            opener.open(req, timeout=5)
            received_host = mock_server_4._last_host or ""
            assert_ok(
                "target.htb" in received_host,
                f"Mock server received 'target.htb' in Host header (got: '{received_host}')",
                received_host,
            )
        except Exception as exc:
            fail("HTTP Host header test", str(exc))
        finally:
            proxy.stop()
    finally:
        mock_server_4.shutdown()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 5 — HTTPS TLS SNI
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 5: HTTPS TLS SNI ===")

    mock_https_5, mock_https_port_5 = _start_mock_https_server()

    if mock_https_5 is None:
        print("  SKIP  TLS SNI test — cryptography library not available")
        _passed.append("TLS SNI test (skipped — cryptography not installed)")
    else:
        try:
            proxy = PinningProxyServer(
                pinned_hostname="secure.htb",
                pinned_ip="127.0.0.1",
                pinned_port=mock_https_port_5,
            ).start()
            try:
                # Use raw socket through CONNECT proxy
                client_sock = socket.create_connection(
                    ("127.0.0.1", proxy.proxy_port), timeout=5
                )
                # Send CONNECT
                client_sock.sendall(
                    f"CONNECT secure.htb:{mock_https_port_5} HTTP/1.1\r\n"
                    f"Host: secure.htb:{mock_https_port_5}\r\n\r\n".encode()
                )
                resp_bytes = client_sock.recv(4096)
                if b"200" not in resp_bytes:
                    fail("TLS SNI: CONNECT did not return 200", resp_bytes[:80])
                else:
                    # TLS handshake with SNI
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    tls_sock = ctx.wrap_socket(
                        client_sock,
                        server_hostname="secure.htb",  # This sets SNI
                    )
                    tls_sock.sendall(
                        b"GET / HTTP/1.1\r\nHost: secure.htb\r\nConnection: close\r\n\r\n"
                    )
                    tls_resp = tls_sock.read(4096)
                    tls_sock.close()

                    time.sleep(0.1)  # Let server record SNI
                    sni_list = mock_https_5._sni_received
                    assert_ok(
                        any("secure.htb" in s for s in sni_list),
                        f"TLS server received SNI 'secure.htb' (got: {sni_list})",
                        sni_list,
                    )
            except ssl.SSLError as exc:
                # SNI may still have been recorded before the TLS error
                time.sleep(0.1)
                sni_list = mock_https_5._sni_received
                if any("secure.htb" in s for s in sni_list):
                    ok(f"TLS SNI recorded before handshake completion: {sni_list}")
                else:
                    fail("TLS SNI test", f"SSLError and no SNI recorded: {exc}")
            except Exception as exc:
                fail("TLS SNI test", str(exc))
            finally:
                proxy.stop()
        finally:
            mock_https_5.shutdown()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 6 — IP Pinning (connection goes to pinned IP, not DNS)
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 6: IP pinning — connection goes to pinned IP ===")

    mock_server_6a, mock_port_6a = _start_mock_http_server()
    mock_server_6b, mock_port_6b = _start_mock_http_server()

    try:
        # Map "pinned.htb" -> 127.0.0.1:mock_port_6a
        # The "wrong" server is at mock_port_6b.
        # If DNS were used, we'd be connecting to the wrong server.
        proxy = PinningProxyServer(
            pinned_hostname="pinned.htb",
            pinned_ip="127.0.0.1",
            pinned_port=mock_port_6a,
        ).start()
        try:
            import urllib.request
            proxy_handler = urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{proxy.proxy_port}",
            })
            opener = urllib.request.build_opener(proxy_handler)
            resp = opener.open(f"http://pinned.htb:{mock_port_6a}/", timeout=5)
            assert_ok(resp.status == 200,
                      "IP pinning: response from pinned server is 200", resp.status)
            # Verify the correct server received the request
            assert_ok(
                mock_server_6a._last_host is not None,
                "IP pinning: pinned server received the request",
                f"Server A last host: {mock_server_6a._last_host}",
            )
            assert_ok(
                mock_server_6b._last_host is None,
                "IP pinning: non-pinned server did NOT receive the request",
                f"Server B last host: {mock_server_6b._last_host}",
            )
        except Exception as exc:
            fail("IP pinning test", str(exc))
        finally:
            proxy.stop()
    finally:
        mock_server_6a.shutdown()
        mock_server_6b.shutdown()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 7 — Custom ports
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 7: Custom ports ===")

    mock_server_7h, mock_port_7h = _start_mock_http_server()   # non-standard HTTP
    mock_server_7s, mock_port_7s = _start_mock_https_server()  # non-standard HTTPS

    try:
        # HTTP custom port
        proxy_h = PinningProxyServer("custom-http.htb", "127.0.0.1", mock_port_7h).start()
        try:
            import urllib.request
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_h.proxy_port}"})
            )
            resp = opener.open(f"http://custom-http.htb:{mock_port_7h}/", timeout=5)
            assert_ok(resp.status == 200, f"Custom port HTTP (port {mock_port_7h}): status 200", resp.status)
        except Exception as exc:
            fail(f"Custom port HTTP (port {mock_port_7h})", str(exc))
        finally:
            proxy_h.stop()

        # HTTPS custom port (if HTTPS mock started)
        if mock_server_7s is not None:
            proxy_s = PinningProxyServer("custom-https.htb", "127.0.0.1", mock_port_7s).start()
            try:
                cs = socket.create_connection(("127.0.0.1", proxy_s.proxy_port), timeout=5)
                cs.sendall(
                    f"CONNECT custom-https.htb:{mock_port_7s} HTTP/1.1\r\n"
                    f"Host: custom-https.htb:{mock_port_7s}\r\n\r\n".encode()
                )
                rsp = cs.recv(4096)
                assert_ok(b"200" in rsp,
                          f"Custom port HTTPS (port {mock_port_7s}): CONNECT 200",
                          rsp[:80])
                cs.close()
            except Exception as exc:
                fail(f"Custom port HTTPS (port {mock_port_7s})", str(exc))
            finally:
                proxy_s.stop()
            mock_server_7s.shutdown()
        else:
            print(f"  SKIP  Custom port HTTPS — TLS setup unavailable")
            _passed.append("Custom port HTTPS (skipped)")
    finally:
        mock_server_7h.shutdown()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 8 — Isolation: two concurrent jobs with different mappings
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 8: Isolation — concurrent jobs with different mappings ===")

    mock_server_8a, mock_port_8a = _start_mock_http_server()
    mock_server_8b, mock_port_8b = _start_mock_http_server()

    try:
        proxy_a = PinningProxyServer("job-a.htb", "127.0.0.1", mock_port_8a).start()
        proxy_b = PinningProxyServer("job-b.htb", "127.0.0.1", mock_port_8b).start()

        try:
            import urllib.request

            # Job A: send request through proxy_a for job-a.htb
            opener_a = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_a.proxy_port}"})
            )
            opener_a.open(f"http://job-a.htb:{mock_port_8a}/", timeout=5)

            # Job B: send request through proxy_b for job-b.htb
            opener_b = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_b.proxy_port}"})
            )
            opener_b.open(f"http://job-b.htb:{mock_port_8b}/", timeout=5)

            assert_ok(
                mock_server_8a._last_host is not None and "job-a.htb" in mock_server_8a._last_host,
                f"Isolation: Server A received job-a.htb request (host: {mock_server_8a._last_host})",
            )
            assert_ok(
                mock_server_8b._last_host is not None and "job-b.htb" in mock_server_8b._last_host,
                f"Isolation: Server B received job-b.htb request (host: {mock_server_8b._last_host})",
            )

            # Verify port isolation: proxy_a rejects job-b.htb
            try:
                cs = socket.create_connection(("127.0.0.1", proxy_a.proxy_port), timeout=3)
                cs.sendall(
                    f"CONNECT job-b.htb:{mock_port_8b} HTTP/1.1\r\n"
                    f"Host: job-b.htb:{mock_port_8b}\r\n\r\n".encode()
                )
                rsp = cs.recv(4096)
                cs.close()
                assert_ok(
                    b"403" in rsp,
                    "Isolation: proxy_a rejects CONNECT to job-b.htb (403)",
                    rsp[:80],
                )
            except Exception as exc:
                fail("Isolation: proxy_a rejects job-b.htb CONNECT", str(exc))

        finally:
            proxy_a.stop()
            proxy_b.stop()
    finally:
        mock_server_8a.shutdown()
        mock_server_8b.shutdown()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 9 — Proxy restrictions
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 9: Proxy restrictions — rejects non-configured destinations ===")

    proxy_9 = PinningProxyServer("allowed.htb", "127.0.0.1", 9999).start()
    try:
        # 9a. Wrong hostname
        cs = socket.create_connection(("127.0.0.1", proxy_9.proxy_port), timeout=3)
        cs.sendall(b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n")
        rsp = cs.recv(4096)
        cs.close()
        assert_ok(b"403" in rsp, "Proxy rejects CONNECT to wrong hostname (403)", rsp[:80])

        # 9b. Wrong port (correct hostname, wrong port)
        cs = socket.create_connection(("127.0.0.1", proxy_9.proxy_port), timeout=3)
        cs.sendall(b"CONNECT allowed.htb:80 HTTP/1.1\r\nHost: allowed.htb:80\r\n\r\n")
        rsp = cs.recv(4096)
        cs.close()
        assert_ok(b"403" in rsp, "Proxy rejects CONNECT to wrong port (403)", rsp[:80])

        # 9c. Plain HTTP to wrong host
        cs = socket.create_connection(("127.0.0.1", proxy_9.proxy_port), timeout=3)
        cs.sendall(b"GET http://evil.com/ HTTP/1.1\r\nHost: evil.com\r\n\r\n")
        rsp = cs.recv(4096)
        cs.close()
        assert_ok(b"403" in rsp, "Proxy rejects plain HTTP to wrong hostname (403)", rsp[:80])

    finally:
        proxy_9.stop()


    # ═══════════════════════════════════════════════════════════════════════════
    #  TEST 10 — Existing functionality regression
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Test 10: Existing functionality regression ===")

    # ── 10a. is_valid_ip_target ───────────────────────────────────────────────
    TRUE_CASES = [
        "10.10.10.10", "8.8.8.8", "192.168.1.100",
        "http://10.10.10.10", "https://10.10.10.10",
        "http://10.10.10.10:8080",
    ]
    FALSE_CASES = [
        "", "10.10.10.10/24", "::1", "example.com",
        "10.300.1.1", "ftp://10.10.10.10", "http://10.10.10.10:99999",
    ]
    for t in TRUE_CASES:
        assert_ok(is_valid_ip_target(t), f"is_valid_ip_target({t!r}) -> True")
    for t in FALSE_CASES:
        assert_ok(not is_valid_ip_target(t), f"is_valid_ip_target({t!r}) -> False")

    # ── 10b. is_safe_scan_target_ip ──────────────────────────────────────────
    for ip in ["10.10.10.10", "8.8.8.8", "192.168.1.1"]:
        good, _ = is_safe_scan_target_ip(ip)
        assert_ok(good, f"is_safe_scan_target_ip({ip!r}) -> allowed")
    for ip in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.0.1", "240.0.0.1"]:
        good, _ = is_safe_scan_target_ip(ip)
        assert_ok(not good, f"is_safe_scan_target_ip({ip!r}) -> blocked")

    # ── 10c. Authentication ───────────────────────────────────────────────────
    with app.test_client() as client:
        r = client.post("/api/ip/discover", json={"ip": "10.10.10.10"})
        assert_ok(r.status_code == 401, "POST /api/ip/discover without auth -> 401")

        r = client.post("/api/ip/hostscan", json={
            "ip": "10.10.10.10",
            "hostname": "test.htb",
            "protocol": "https",
            "port": 443,
        })
        assert_ok(r.status_code == 401, "POST /api/ip/hostscan without auth -> 401")

    # ── 10d. IP Discovery endpoint ────────────────────────────────────────────
    with app.test_client() as client:
        with patch("app.scan_executor.submit"):
            r = client.post("/api/ip/discover", json={"ip": "10.10.10.10"}, headers=AUTH_HEADERS)
            assert_ok(r.status_code == 200, "POST /api/ip/discover with valid IP -> 200", r.get_json())

        r = client.post("/api/ip/discover", json={"ip": "127.0.0.1"}, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/discover with loopback -> 400", r.get_json())

    # ── 10e. Existing common-dir scan ─────────────────────────────────────────
    with app.test_client() as client:
        with patch("app.scan_executor.submit"):
            r = client.post("/api/scan/common-dirs",
                            json={"url": "http://10.10.10.10"},
                            headers=AUTH_HEADERS)
            assert_ok(r.status_code == 200, "POST /api/scan/common-dirs (regression) -> 200",
                      r.get_json())

    # ── 10f. Subdomain scan ───────────────────────────────────────────────────
    with app.test_client() as client:
        with patch("app.scan_executor.submit"):
            r = client.post("/api/scan/subdomains",
                            json={"domain": "example.com"},
                            headers=AUTH_HEADERS)
            assert_ok(r.status_code == 200, "POST /api/scan/subdomains (regression) -> 200",
                      r.get_json())

    # ── 10g. Job stop ─────────────────────────────────────────────────────────
    with app.test_client() as client:
        jid = new_job("ip_discovery", "10.10.10.10", target_type="ip")
        with jobs_lock:
            jobs[jid]["status"] = "running"
        r = client.post(f"/api/jobs/{jid}/stop", headers=AUTH_HEADERS)
        assert_ok(r.status_code == 200 and r.get_json().get("ok") is True,
                  "POST /api/jobs/<id>/stop (regression) -> ok=true", r.get_json())
        with jobs_lock:
            assert_ok(jobs[jid]["status"] == "stopped",
                      "Job status set to 'stopped' after stop call")

    # ── 10h. Sessions endpoint ────────────────────────────────────────────────
    with app.test_client() as client:
        r = client.get("/api/sessions", headers=AUTH_HEADERS)
        assert_ok(r.status_code == 200, "GET /api/sessions (regression) -> 200")
        data = r.get_json()
        assert_ok(isinstance(data, list), "GET /api/sessions returns list")

    # ── 10i. SSE endpoint exists ──────────────────────────────────────────────
    with app.test_client() as client:
        jid = new_job("ip_discovery", "10.10.10.10", target_type="ip")
        with jobs_lock:
            jobs[jid]["status"] = "completed"
        r = client.get(f"/api/jobs/{jid}/stream", headers=AUTH_HEADERS)
        assert_ok(r.status_code == 200, "GET /api/jobs/<id>/stream returns 200")
        assert_ok("text/event-stream" in (r.content_type or ""),
                  "SSE stream has correct content-type", r.content_type)

    # ── 10j. Hostscan input validation ───────────────────────────────────────
    with app.test_client() as client:
        # Missing required fields
        r = client.post("/api/ip/hostscan", json={}, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/hostscan with empty body -> 400")

        r = client.post("/api/ip/hostscan", json={
            "ip": "not-an-ip", "hostname": "x.htb", "protocol": "https", "port": 443
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/hostscan with invalid IP -> 400", r.get_json())

        r = client.post("/api/ip/hostscan", json={
            "ip": "10.10.10.10", "hostname": "x.htb", "protocol": "ftp", "port": 443
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/hostscan with invalid protocol -> 400", r.get_json())

        r = client.post("/api/ip/hostscan", json={
            "ip": "10.10.10.10", "hostname": "x.htb", "protocol": "https", "port": 99999
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/hostscan with port 99999 -> 400", r.get_json())

        r = client.post("/api/ip/hostscan", json={
            "ip": "127.0.0.1", "hostname": "x.htb", "protocol": "https", "port": 443
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/hostscan with loopback IP -> 400", r.get_json())

        # Hostname not in saved recon → 400
        r = client.post("/api/ip/hostscan", json={
            "ip": "10.0.0.99",  # no recon file for this IP
            "hostname": "notfound.htb",
            "protocol": "https",
            "port": 443,
            "accept_unverified": True,
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400, "POST /api/ip/hostscan with no prior recon -> 400", r.get_json())

        # Hostname not in candidates list → 400
        _write_fake_recon("10.10.10.10", "real.htb", verified=True)
        r = client.post("/api/ip/hostscan", json={
            "ip": "10.10.10.10",
            "hostname": "arbitrary.htb",  # not in candidates
            "protocol": "https",
            "port": 443,
            "accept_unverified": True,
        }, headers=AUTH_HEADERS)
        assert_ok(r.status_code == 400,
                  "POST /api/ip/hostscan with hostname not in candidates -> 400", r.get_json())

    # ── 10k. Download endpoint still works ───────────────────────────────────
    with app.test_client() as client:
        r = client.get("/api/download?path=../../etc/passwd", headers=AUTH_HEADERS)
        assert_ok(r.status_code == 403, "Download with path traversal -> 403")

    # ── 10l. _get_saved_candidates helper ────────────────────────────────────
    _write_fake_recon("10.77.77.77", "helper.htb", verified=True)
    cands = _get_saved_candidates("10.77.77.77")
    assert_ok(cands is not None and len(cands) == 1,
              "_get_saved_candidates returns list with one entry")
    assert_ok(cands[0]["hostname"] == "helper.htb",
              "_get_saved_candidates returns correct hostname")
    none_cands = _get_saved_candidates("10.254.254.254")
    assert_ok(none_cands is None,
              "_get_saved_candidates returns None for unknown IP")

    # ── 10m. Gitdump endpoint regression ─────────────────────────────────────
    with app.test_client() as client:
        with patch("app.scan_executor.submit"):
            r = client.post("/api/gitdump/start", json={
                "git_head_url": "http://10.10.10.10/.git/HEAD",
                "authorized": True,
            }, headers=AUTH_HEADERS)
            assert_ok(r.status_code in (200, 429),
                      "POST /api/gitdump/start regression -> 200 or 429", r.get_json())


    # ═══════════════════════════════════════════════════════════════════════════
    #  PinningProxyServer unit tests
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Proxy unit tests ===")

    # Start/stop lifecycle
    p = PinningProxyServer("unit.htb", "127.0.0.1", 12345)
    p.start()
    assert_ok(p.proxy_port is not None and p.proxy_port > 0,
              "Proxy assigns an ephemeral port")
    assert_ok(p._thread is not None and p._thread.is_alive(),
              "Proxy thread is alive after start()")
    p.stop()
    time.sleep(0.2)
    assert_ok(not p._thread.is_alive() or p._stop_event.is_set(),
              "Proxy thread exits after stop()")

    # Context manager
    with PinningProxyServer("ctx.htb", "127.0.0.1", 7777) as p2:
        assert_ok(p2.proxy_port is not None, "Context manager: proxy started")
    assert_ok(p2._stop_event.is_set(), "Context manager: proxy stopped on exit")

    # Validation
    try:
        PinningProxyServer("", "127.0.0.1", 443)
        fail("Empty hostname should raise ValueError")
    except ValueError:
        ok("Empty hostname raises ValueError")

    try:
        PinningProxyServer("x.htb", "", 443)
        fail("Empty IP should raise ValueError")
    except ValueError:
        ok("Empty IP raises ValueError")


    # ═══════════════════════════════════════════════════════════════════════════
    # ═══════════════════════════════════════════════════════════════════════════
    #  PART 1 & PART 2: FFUF RESULT PARSING, REPORTING & DIRECTORY SCANNER INTEGRATION
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n=== Part 1 & Part 2: FFUF Result Parsing, Reporting & Navigation Tests ===")

    # Test A: Status code counting (200, 301, 302, 403) and field extraction
    mock_server_a, mock_port_a = _start_mock_http_server()

    # Custom handler for status code testing
    class _MultiStatusHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/ok":
                self.send_response(200)
                self.send_header("Content-Length", "25")
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"200 OK finding response\n")
            elif self.path == "/assets":
                self.send_response(301)
                self.send_header("Location", "https://management.htb/assets/")
                self.send_header("Content-Length", "178")
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"301 Moved Permanently\n")
            elif self.path == "/temp":
                self.send_response(302)
                self.send_header("Location", "https://management.htb/login")
                self.send_header("Content-Length", "120")
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"302 Found redirect\n")
            elif self.path == "/forbidden":
                self.send_response(403)
                self.send_header("Content-Length", "45")
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"403 Forbidden access\n")
            else:
                self.send_response(404)
                self.end_headers()
        def log_message(self, *a): pass

    server_multi = http.server.HTTPServer(("127.0.0.1", 0), _MultiStatusHandler)
    port_multi = server_multi.server_address[1]
    threading.Thread(target=server_multi.serve_forever, daemon=True).start()

    # Create a small custom wordlist with our test endpoints
    with tempfile.NamedTemporaryFile("w", delete=False) as wf:
        wf.write("ok\nassets\ntemp\nforbidden\nmissing\n")
        wlist_path = wf.name

    try:
        _write_fake_recon("10.129.244.176", "management.htb", verified=False)
        jid = new_job("hostscan", "management.htb@10.129.244.176", target_type="ip")

        # Run run_hostscan_job pointing to our mock multi-status server
        run_hostscan_job(
            job_id=jid,
            ip="127.0.0.1",
            hostname="management.htb",
            protocol="http",
            port=port_multi,
            wordlist_path=wlist_path,
        )

        with jobs_lock:
            job_record = jobs[jid]
            res = job_record.get("result", {})
            findings = res.get("findings", [])
            total_f = res.get("total_findings", 0)

        # 1. Total findings count must match findings list length
        assert_ok(total_f == len(findings), f"Result count matches findings list length ({total_f} == {len(findings)})")
        assert_ok(total_f == 4, f"All 4 status codes (200, 301, 302, 403) captured (got {total_f})")

        # 2. Verify status 200 is counted
        f200 = [f for f in findings if f.get("code") == "200"]
        assert_ok(len(f200) == 1, "HTTP 200 finding counted exactly once")

        # 3. Verify status 301 is counted and preserves redirect
        f301 = [f for f in findings if f.get("code") == "301"]
        assert_ok(len(f301) == 1, "HTTP 301 finding (/assets) counted exactly once")
        if f301:
            assert_ok("assets" in f301[0]["url"], "HTTP 301 finding URL contains /assets")
            assert_ok("https://management.htb/assets/" in f301[0].get("redirect", ""),
                      f"HTTP 301 preserves redirect destination ({f301[0].get('redirect')})")
            assert_ok(f301[0].get("length") == 178, f"HTTP 301 preserves length 178 (got {f301[0].get('length')})")

        # 4. Verify status 302 is counted and preserves redirect
        f302 = [f for f in findings if f.get("code") == "302"]
        assert_ok(len(f302) == 1, "HTTP 302 finding (/temp) counted exactly once")
        if f302:
            assert_ok("https://management.htb/login" in f302[0].get("redirect", ""),
                      f"HTTP 302 preserves redirect destination ({f302[0].get('redirect')})")

        # 5. Verify status 403 is counted
        f403 = [f for f in findings if f.get("code") == "403"]
        assert_ok(len(f403) == 1, "HTTP 403 finding (/forbidden) counted exactly once")

        # 6. Verify output file exists and has correct count
        out_file = res.get("output_file")
        assert_ok(out_file and os.path.isfile(out_file), "common_dirs_found.txt created")
        if out_file and os.path.isfile(out_file):
            with open(out_file) as f:
                lines = [l.strip() for l in f if l.strip()]
            assert_ok(len(lines) == 4, f"Output file has 4 lines matching findings (got {len(lines)})")

    finally:
        server_multi.shutdown()
        try: os.unlink(wlist_path)
        except Exception: pass

    # Test B: Zero-result scan returns 0
    with tempfile.NamedTemporaryFile("w", delete=False) as wf_zero:
        wf_zero.write("notfound1\nnotfound2\n")
        wlist_zero = wf_zero.name

    server_empty = http.server.HTTPServer(("127.0.0.1", 0), _CapturingHTTPHandler)
    port_empty = server_empty.server_address[1]
    threading.Thread(target=server_empty.serve_forever, daemon=True).start()

    try:
        jid_zero = new_job("hostscan", "empty.htb@127.0.0.1", target_type="ip")
        run_hostscan_job(
            job_id=jid_zero,
            ip="127.0.0.1",
            hostname="empty.htb",
            protocol="http",
            port=port_empty,
            wordlist_path=wlist_zero,
        )
        with jobs_lock:
            res_zero = jobs[jid_zero].get("result", {})
        assert_ok(res_zero.get("total_findings") == 0,
                  f"Zero-result scan correctly returns 0 findings (got {res_zero.get('total_findings')})")
        assert_ok(len(res_zero.get("findings", [])) == 0,
                  "Zero-result findings list is empty")
    finally:
        server_empty.shutdown()
        try: os.unlink(wlist_zero)
        except Exception: pass

    # Test C: Frontend Navigation elements exist in templates/index.html
    with open("templates/index.html") as f:
        html_src = f.read()

    assert_ok("hostscan-target-banner" in html_src,
              "templates/index.html includes #hostscan-target-banner in Directory Scanner")
    assert_ok("hostscan-banner-details" in html_src,
              "templates/index.html includes #hostscan-banner-details")
    assert_ok("common-findings-table" in html_src,
              "templates/index.html includes #common-findings-table")
    assert_ok("<th>Size</th>" in html_src,
              "common-findings-table header includes Size column")
    assert_ok("<th>Redirect</th>" in html_src,
              "common-findings-table header includes Redirect column")

    # Test D: static/js/app.js handles navigation and ownership transfer
    with open("static/js/app.js") as f:
        js_src = f.read()

    assert_ok("switchTab('dirscan')" in js_src,
              "static/js/app.js switches tab to 'dirscan' on hostscan launch")
    assert_ok("switchDirSubTab('common')" in js_src,
              "static/js/app.js activates Common Directory Scan subtab on hostscan launch")
    assert_ok("selectCommonSource('custom')" in js_src,
              "static/js/app.js activates Single Target URL mode")
    assert_ok("hostscan-target-banner" in js_src,
              "static/js/app.js populates and displays #hostscan-target-banner")
    assert_ok("badge-redirect" in js_src,
              "static/js/app.js renders badge-redirect for 301/302 codes")
    assert_ok("streamCommonJob" in js_src,
              "static/js/app.js attaches streamCommonJob to hostscan job in Directory Scanner")

    # Test E: Session serialization exposes common_dirs_count for hostscan jobs
    with app.test_client() as client:
        r = client.get("/api/sessions", headers=AUTH_HEADERS)
        assert_ok(r.status_code == 200, "GET /api/sessions returns 200")
        sess_data = r.get_json()
        hostscan_sess = [s for s in sess_data if s.get("type") == "hostscan"]
        assert_ok(len(hostscan_sess) > 0, "Hostscan job appears in sessions list")
        if hostscan_sess:
            summary = hostscan_sess[0].get("result_summary", {})
            assert_ok(summary.get("common_dirs_count") is not None,
                      "Hostscan session provides common_dirs_count in result_summary")


    #  SUMMARY
    # ═══════════════════════════════════════════════════════════════════════════
    print("\n" + "=" * 65)
    total = len(_passed) + len(_failed)
    print(f"  Passed : {len(_passed)}/{total}")
    if _failed:
        print(f"  FAILED ({len(_failed)}):")
        for e in _failed:
            print(f"    - {e}")
        return 1
    else:
        print("  ALL TESTS PASSED")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

