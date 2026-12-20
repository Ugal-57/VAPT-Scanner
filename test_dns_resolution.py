import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import host_mapping_sync

# This module must also collect on its own in the minimal offline environment.
if "flask_cors" not in sys.modules:
    import importlib.util
    if importlib.util.find_spec("flask_cors") is None:
        import types
        cors = types.ModuleType("flask_cors")
        cors.CORS = lambda *args, **kwargs: None
        sys.modules["flask_cors"] = cors


def test_host_file_parser_filters_loopback_comments_duplicates_and_supports_ipv6(tmp_path):
    source = tmp_path / "hosts"
    source.write_text("""
        # comment
        127.0.0.1 ignored.local
        10.10.10.10 app.local app-alias.local # duplicate-safe
        10.10.10.10 app.local
        ::1 ignored-v6.local
        2001:db8::10 v6.local
        malformed line
    """)
    assert host_mapping_sync.read_safe_mappings(str(source)) == [
        ("10.10.10.10", "app.local"),
        ("10.10.10.10", "app-alias.local"),
        ("2001:db8::10", "v6.local"),
    ]


def test_host_mapping_refresh_is_atomic_and_updates_between_scans(tmp_path, monkeypatch):
    source = tmp_path / "hosts"
    destination = tmp_path / "run" / "hosts"
    source.write_text("10.10.10.10 first.local\n")
    monkeypatch.setattr(host_mapping_sync, "SOURCE", str(source))
    monkeypatch.setattr(host_mapping_sync, "DEST", str(destination))
    host_mapping_sync.refresh()
    assert destination.read_text() == "10.10.10.10 first.local\n"
    source.write_text("10.10.10.20 second.local\n")
    host_mapping_sync.refresh()
    assert destination.read_text() == "10.10.10.20 second.local\n"
    assert (destination.parent / ".ready").exists()


def test_nmap_uses_dns_for_hostname_but_disables_it_for_literal_ip():
    hostname_command = __import__("app").build_nmap_command("app.local", "quick", "none", "80", [])
    ip_command = __import__("app").build_nmap_command("10.10.10.10", "quick", "none", "80", [])
    assert "-n" not in hostname_command
    assert "-n" in ip_command


def test_resolution_diagnostic_reports_literal_ip_without_dns():
    app = __import__("app")
    with patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS")) as dns, \
            patch.object(socket, "create_connection", side_effect=ConnectionRefusedError()) as connect:
        result = app.resolve_hostname_diagnostic("10.10.10.10")
    dns.assert_not_called()
    assert [call.args[0] for call in connect.call_args_list] == [("10.10.10.10", 80), ("10.10.10.10", 443)]
    assert all(check["error_category"] == "connection_refused" for check in result["protocol_results"].values())
    assert result["resolved_ips"] == ["10.10.10.10"]
    assert result["resolution_source"] == "literal IP target"


def test_resolution_diagnostic_reports_unmapped_hostname(monkeypatch):
    app = __import__("app")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: (_ for _ in ()).throw(socket.gaierror("not found")))
    result = app.resolve_hostname_diagnostic("unmapped.invalid")
    assert result["status"] == "DNS_FAILURE"
    assert result["resolved_ips"] == []
    assert "could not be resolved" in result["resolution_error"]


def test_resolution_diagnostic_uses_get_and_preserves_http_host_header():
    app = __import__("app")
    seen = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(("GET", self.headers.get("Host")))
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_HEAD(self):
            self.send_response(405)
            self.end_headers()
        def log_message(self, *args): pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = app.resolve_hostname_diagnostic(f"http://localhost:{server.server_port}")
    finally:
        server.shutdown()
        server.server_close()
    check = result["protocol_results"]["http"]
    assert result["status"] == "REACHABLE"
    assert check["http_status"] == 200
    assert check["host_header_preserved"] is True
    assert check["host_header"] == f"localhost:{server.server_port}"
    assert seen == [("GET", f"localhost:{server.server_port}")]


def test_explicit_https_refused_is_not_hidden_by_http_result():
    app = __import__("app")
    server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = server.server_port
    server.server_close()
    result = app.resolve_hostname_diagnostic(f"https://localhost:{port}")
    assert result["status"] == "UNREACHABLE"
    assert result["protocol_results"]["https"]["attempted"] is True
    assert result["protocol_results"]["https"]["error_category"] in {"connection_refused", "connection_error"}


def test_https_probe_preserves_sni_with_controlled_tls_server(tmp_path, monkeypatch):
    app = __import__("app")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seen = {"sni": None, "host": None}
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["host"] = self.headers.get("Host")
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args): pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    def sni_callback(_sslobj, name, _ctx): seen["sni"] = name
    context.set_servername_callback(sni_callback)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # The certificate is intentionally local/self-signed; retain SNI testing
    # while avoiding any global verification bypass in application code.
    monkeypatch.setattr(ssl, "create_default_context", ssl._create_unverified_context)
    try:
        result = app.resolve_hostname_diagnostic(f"https://localhost:{server.server_port}")
    finally:
        server.shutdown()
        server.server_close()
    check = result["protocol_results"]["https"]
    assert result["status"] == "REACHABLE"
    assert check["tls_sni_status"] == "verified_handshake"
    assert seen["sni"] == "localhost"
    assert seen["host"] == f"localhost:{server.server_port}"


def test_schemelss_target_runs_independent_protocol_checks(monkeypatch):
    app = __import__("app")
    calls = []
    class FakeSocket:
        def __init__(self, address): self.address = address
        def settimeout(self, _): pass
        def sendall(self, _): pass
        def recv(self, _): return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" if self.address[1] == 80 else b""
        def close(self): pass
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))])
    def connect(address, timeout=None):
        calls.append(address)
        if address[1] == 443:
            raise ConnectionRefusedError()
        return FakeSocket(address)
    monkeypatch.setattr(socket, "create_connection", connect)
    result = app.resolve_hostname_diagnostic("vhost.test")
    assert result["status"] == "PARTIAL"
    assert result["protocol_results"]["http"]["http_status"] == 200
    assert result["protocol_results"]["https"]["error_category"] == "connection_refused"
    assert calls == [("10.0.0.5", 80), ("10.0.0.5", 443)]

