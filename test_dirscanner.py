import json
import os
import sys
import types
import threading
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

cors = types.ModuleType("flask_cors")
cors.CORS = lambda *args, **kwargs: None
sys.modules.setdefault("flask_cors", cors)

import app


def _job():
    with app.jobs_lock:
        app.jobs.clear()
    return app.new_job("commondir", "example.test")


def _dir_job():
    with app.jobs_lock:
        app.jobs.clear()
    return app.new_job("dirscan", "example.test")


def test_sensitive_single_target_normalization_preserves_hostname_and_path():
    assert app.normalize_sensitive_target_url("example.test")[0] == "http://example.test"
    assert app.normalize_sensitive_target_url("10.10.10.10:8080")[0] == "http://10.10.10.10:8080"
    assert app.normalize_sensitive_target_url("https://example.test/app")[0] == "https://example.test/app"
    assert app.normalize_sensitive_target_url("ftp://example.test")[1]
    assert app.normalize_sensitive_target_url("")[1]


def test_sensitive_single_target_api_creates_isolated_job_without_subdomain_scan(monkeypatch, tmp_path):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    with app.jobs_lock:
        app.jobs.clear()
    with patch.object(app.scan_executor, "submit") as submit:
        with app.app.test_client() as client:
            response = client.post("/api/scan/directories", json={"target_url": "https://vhost.test:8443/app", "domain": ""}, headers={"Authorization": "Bearer dir-test-token"})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["domain"] == "vhost.test"
    assert submit.call_args.args[2] == ""
    assert submit.call_args.args[3] == "vhost.test"
    assert submit.call_args.args[4] == "https://vhost.test:8443/app"


def test_sensitive_single_target_writes_exact_hostname_url_for_http_https_and_ip(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(app, "SCRIPTS_DIR", str(tmp_path))
    (tmp_path / "dir_search_async.py").write_text("")

    class Process:
        pid = 905
        returncode = 0

    captured = []
    def fake_popen(command, **kwargs):
        captured.append(Path(command[2]).read_text())
        return Process()

    with patch.object(app.subprocess, "Popen", side_effect=fake_popen), patch.object(app, "stream_process_output"):
        for target in ("http://vhost.test:8080", "https://vhost.test/app", "http://10.10.10.10"):
            job_id = _dir_job()
            app.run_dirscan_script(job_id, "", "vhost.test", target)
    assert captured == ["http://vhost.test:8080\n", "https://vhost.test/app\n", "http://10.10.10.10\n"]


def test_sensitive_single_target_executes_analyzer_against_controlled_http_vhost(tmp_path, monkeypatch):
    seen_hosts = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen_hosts.append(self.headers.get("Host"))
            if self.path == "/package.json":
                body = b'{"name":"controlled-vhost","version":"1.0.0"}'
                self.send_response(200)
            else:
                body = b"not found"
                self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    job_id = _dir_job()
    try:
        app.run_dirscan_script(job_id, "", "localhost", f"http://localhost:{server.server_port}")
    finally:
        server.shutdown()
    assert app.jobs[job_id]["status"] == "completed"
    assert app.jobs[job_id]["result"]["hosts_audited"] == 1
    assert any("localhost" in host for host in seen_hosts if host)
    assert any("package.json" in finding for finding in app.jobs[job_id]["result"]["findings"])


def test_sensitive_single_target_executes_https_with_hostname_sni(tmp_path, monkeypatch):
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
            body = b'{"name":"controlled-https","version":"1.0.0"}' if self.path == "/package.json" else b"not found"
            self.send_response(200 if self.path == "/package.json" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args): pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    context.set_servername_callback(lambda _sock, name, _ctx: seen.update(sni=name))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    job_id = _dir_job()
    try:
        app.run_dirscan_script(job_id, "", "localhost", f"https://localhost:{server.server_port}")
    finally:
        server.shutdown()
    assert app.jobs[job_id]["status"] == "completed"
    assert seen["sni"] == "localhost"
    assert seen["host"] == f"localhost:{server.server_port}"
    assert any("package.json" in finding for finding in app.jobs[job_id]["result"]["findings"])


def test_sensitive_existing_file_modes_remain_backward_compatible(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    alive = tmp_path / "alive_subdomains.txt"
    alive.write_text("https://one.example\n")
    with app.app.test_client() as client, patch.object(app.scan_executor, "submit") as submit:
        from_scan = client.post("/api/scan/directories", json={"alive_file": str(alive), "domain": "example.com"}, headers={"Authorization": "Bearer dir-test-token"})
        custom = client.post("/api/scan/directories", json={"alive_file": str(alive), "domain": "example.com"}, headers={"Authorization": "Bearer dir-test-token"})
    assert from_scan.status_code == custom.status_code == 200
    assert submit.call_count == 2


def test_sensitive_single_target_rejects_invalid_and_empty_values(monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    with app.app.test_client() as client:
        empty = client.post("/api/scan/directories", json={"target_url": ""}, headers={"Authorization": "Bearer dir-test-token"})
        invalid = client.post("/api/scan/directories", json={"target_url": "javascript:alert(1)"}, headers={"Authorization": "Bearer dir-test-token"})
    assert empty.status_code == 400
    assert invalid.status_code == 400


def test_sensitive_ui_has_three_modes_and_single_target_controls():
    html = Path(__file__).with_name("templates").joinpath("index.html").read_text(encoding="utf-8")
    js = Path(__file__).with_name("static").joinpath("js/app.js").read_text(encoding="utf-8")
    assert 'id="src-single"' in html
    assert 'id="dir-target-url"' in html
    assert "selectFileSource('single')" in html
    assert "src-single-panel" in js
    assert "target_url: targetUrl" in js


def test_ffuf_json_parser_rejects_missing_and_malformed_files(tmp_path):
    assert app._parse_ffuf_json_file(str(tmp_path / "missing.json"))[1]
    malformed = tmp_path / "bad.json"
    malformed.write_text("[FOUND] [200] https://example.test/admin\n")
    assert app._parse_ffuf_json_file(str(malformed))[1]


def test_ffuf_json_parser_reads_only_structured_results(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text(json.dumps({"results": [{"status": 200, "url": "https://example.test/admin", "length": 12}]}))
    findings, error = app._parse_ffuf_json_file(str(output))
    assert not error
    assert findings == [{"code": "200", "url": "https://example.test/admin", "length": 12, "words": 0, "lines": 0, "content_type": "", "redirect": "", "host": ""}]


def test_common_scan_nonzero_without_json_is_failed_not_zero_success(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    script = tmp_path / "common_dir_scan.sh"; script.write_text("#!/bin/sh\n")
    wordlist = tmp_path / "common.txt"; wordlist.write_text("admin\n")
    monkeypatch.setattr(app, "SCRIPTS_DIR", str(tmp_path))
    class Process:
        pid = 901
        returncode = 2
    with patch.object(app.subprocess, "Popen", return_value=Process()), patch.object(app, "stream_process_output"):
        job_id = _job()
        app.run_common_dirscan_script(job_id, "https://example.test", "example.test")
    assert app.jobs[job_id]["status"] == "failed"
    assert "Scan complete. 0 paths found." not in "\n".join(app.jobs[job_id]["output_lines"])


def test_common_scan_zero_exit_with_malformed_json_is_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    (tmp_path / "common_dir_scan.sh").write_text("#!/bin/sh\n")
    (tmp_path / "common.txt").write_text("admin\n")
    monkeypatch.setattr(app, "SCRIPTS_DIR", str(tmp_path))
    class Process:
        pid = 903
        returncode = 0
    def fake_popen(command, **kwargs):
        Path(command[-1]).write_text("not-json")
        return Process()
    with patch.object(app.subprocess, "Popen", side_effect=fake_popen), patch.object(app, "stream_process_output"):
        job_id = _job()
        app.run_common_dirscan_script(job_id, "https://example.test", "example.test")
    assert app.jobs[job_id]["status"] == "failed"


def test_common_scan_nonzero_with_valid_json_preserves_partial_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    script = tmp_path / "common_dir_scan.sh"; script.write_text("#!/bin/sh\n")
    (tmp_path / "common.txt").write_text("admin\n")
    monkeypatch.setattr(app, "SCRIPTS_DIR", str(tmp_path))
    class Process:
        pid = 902
        returncode = 2
    def fake_popen(command, **kwargs):
        Path(command[-1]).write_text(json.dumps({"results": [{"status": 403, "url": "https://example.test/admin"}]}))
        return Process()
    with patch.object(app.subprocess, "Popen", side_effect=fake_popen), patch.object(app, "stream_process_output"):
        job_id = _job()
        app.run_common_dirscan_script(job_id, "https://example.test", "example.test")
    assert app.jobs[job_id]["status"] == "partial"
    assert app.jobs[job_id]["result"]["total_findings"] == 1


def test_ffuf_threads_use_effective_quota_and_configured_bound(monkeypatch):
    monkeypatch.setattr(app, "effective_cpu_count", lambda: 2)
    monkeypatch.setenv("FFUF_THREADS_PER_CPU", "10")
    monkeypatch.setenv("FFUF_THREADS_MAX", "30")
    assert app.ffuf_thread_count() == 20
    monkeypatch.setenv("FFUF_THREADS_MAX", "15")
    assert app.ffuf_thread_count() == 15


def test_ffuf_script_uses_structured_output_and_no_jq_pipeline():
    script = (Path(__file__).parent / "scripts" / "common_dir_scan.sh").read_text(encoding="utf-8")
    assert "-o \"$OUTPUT_JSON\" -of json" in script
    assert "jq" not in script
    assert "FFUF_THREADS_MAX" in script
    assert "cpu.max" in script
