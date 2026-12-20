import json
import pytest
import hashlib
import importlib.util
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
        server.server_close()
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
        server.server_close()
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


def test_ffuf_json_parser_accepts_empty_valid_results_array(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text(json.dumps({"results": []}), encoding="utf-8")
    findings, error = app._parse_ffuf_json_file(str(output))
    assert findings == []
    assert not error


def test_ffuf_json_parser_recovers_only_top_level_results_after_nested_results_key(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text(
        '{"metadata":{"results":[{"status":500,"url":"https://nested.test/nope"}]},'
        '"results":[{"status":200,"url":"https://example.test/admin"},{"status":403',
        encoding="utf-8",
    )
    findings, error = app._parse_ffuf_json_file(str(output))
    assert [item["url"] for item in findings] == ["https://example.test/admin"]
    assert error.startswith("partial FFUF JSON output:")


def test_ffuf_json_parser_ignores_results_text_inside_json_string(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text(
        '{"note":"the text \\"results\\": [ is not a member",'
        '"results":[{"status":200,"url":"https://example.test/admin"},{"status":403',
        encoding="utf-8",
    )
    findings, error = app._parse_ffuf_json_file(str(output))
    assert [item["url"] for item in findings] == ["https://example.test/admin"]
    assert error.startswith("partial FFUF JSON output:")


def test_ffuf_json_parser_rejects_malformed_content_before_top_level_results(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text(
        '{"metadata":{"broken":},"results":[{"status":200,"url":"https://example.test/admin"}',
        encoding="utf-8",
    )
    findings, error = app._parse_ffuf_json_file(str(output))
    assert findings == []
    assert error.startswith("invalid FFUF JSON output:")


def test_ffuf_json_parser_recovers_multiple_complete_records_before_trailing_object(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text(
        '{"results":[{"status":200,"url":"https://example.test/admin"},'
        '{"status":403,"url":"https://example.test/private"},{"status":302',
        encoding="utf-8",
    )
    findings, error = app._parse_ffuf_json_file(str(output))
    assert [item["url"] for item in findings] == ["https://example.test/admin", "https://example.test/private"]
    assert error.startswith("partial FFUF JSON output:")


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


def _run_common_lifecycle(tmp_path, monkeypatch, *, returncode, output, terminal_status=None, trigger_timeout=False):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    (tmp_path / "common_dir_scan.sh").write_text("#!/bin/sh\n")
    monkeypatch.setattr(app, "SCRIPTS_DIR", str(tmp_path))

    class Process:
        pid = 991
        def __init__(self):
            self.returncode = returncode

    def fake_popen(command, **kwargs):
        Path(command[-1]).write_text(output, encoding="utf-8")
        return Process()

    def fake_stream(job_id, process, timeout_callback=None, **_kwargs):
        if trigger_timeout:
            timeout_callback(process)
        if terminal_status:
            app.set_job_status(job_id, terminal_status)

    with patch.object(app.subprocess, "Popen", side_effect=fake_popen), patch.object(app, "stream_process_output", side_effect=fake_stream):
        job_id = _job()
        app.run_common_dirscan_script(job_id, "https://example.test", "example.test")
    return app.jobs[job_id]


def test_common_scan_completed_retains_structured_findings(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=0,
        output=json.dumps({"results": [{"status": 200, "url": "https://example.test/admin"}]}),
    )
    assert job["status"] == "completed"
    assert job["result"]["findings"][0]["url"].endswith("/admin")


def test_common_scan_stopped_retains_partial_findings(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=143, terminal_status="stopped",
        output=json.dumps({"results": [{"status": 403, "url": "https://example.test/private"}]}),
    )
    assert job["status"] == "stopped"
    assert job["result"]["total_findings"] == 1


def test_common_scan_timed_out_retains_partial_findings(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=143, trigger_timeout=True,
        output=json.dumps({"results": [{"status": 301, "url": "https://example.test/login"}]}),
    )
    assert job["status"] == "TIMED_OUT"
    assert job["result"]["total_findings"] == 1


def test_common_scan_failed_process_with_findings_is_partial_and_retained(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=2,
        output=json.dumps({"results": [{"status": 302, "url": "https://example.test/redirect"}]}),
    )
    assert job["status"] == "partial"
    assert job["result"]["total_findings"] == 1


def test_common_scan_nonzero_with_valid_empty_json_is_failed(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=2,
        output=json.dumps({"results": []}),
    )
    assert job["status"] == "failed"
    assert job["result"]["findings"] == []


def test_common_scan_stopped_without_findings_keeps_empty_result(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=143, terminal_status="stopped",
        output=json.dumps({"results": []}),
    )
    assert job["status"] == "stopped"
    assert job["result"]["findings"] == []


def test_common_scan_timed_out_without_findings_keeps_empty_result(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=143, trigger_timeout=True,
        output=json.dumps({"results": []}),
    )
    assert job["status"] == "TIMED_OUT"
    assert job["result"]["findings"] == []


def test_common_scan_stop_and_timeout_take_precedence_over_malformed_recovery(tmp_path, monkeypatch):
    truncated = '{"results":[{"status":200,"url":"https://example.test/admin"},{"status":403'
    stopped = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=143, terminal_status="stopped", output=truncated,
    )
    timed_out = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=143, trigger_timeout=True, output=truncated,
    )
    assert stopped["status"] == "stopped"
    assert timed_out["status"] == "TIMED_OUT"
    assert stopped["result"]["total_findings"] == timed_out["result"]["total_findings"] == 1


def test_ffuf_parser_recovers_complete_records_before_malformed_trailing_json(tmp_path):
    output = tmp_path / "ffuf_results.json"
    output.write_text('{"results":[{"status":200,"url":"https://example.test/admin"},{"status":403', encoding="utf-8")
    findings, error = app._parse_ffuf_json_file(str(output))
    assert [item["url"] for item in findings] == ["https://example.test/admin"]
    assert error.startswith("partial FFUF JSON output:")


def test_common_scan_incomplete_json_is_failed_but_retains_complete_records(tmp_path, monkeypatch):
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=0,
        output='{"results":[{"status":200,"url":"https://example.test/admin"},{"status":403',
    )
    assert job["status"] == "failed"
    assert [item["url"] for item in job["result"]["findings"]] == ["https://example.test/admin"]


def test_partial_common_report_is_downloadable(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    job = _run_common_lifecycle(
        tmp_path, monkeypatch, returncode=2,
        output=json.dumps({"results": [{"status": 403, "url": "https://example.test/private"}]}),
    )
    assert job["status"] == "partial"
    with app.app.test_client() as client:
        response = client.get(
            "/api/download",
            query_string={"path": job["result"]["output_file"]},
            headers={"Authorization": "Bearer dir-test-token"},
        )
    assert response.status_code == 200
    assert b"403 https://example.test/private" in response.data


def test_common_history_api_returns_terminal_statuses_and_results(monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    with app.jobs_lock:
        app.jobs.clear()
    expected = {}
    for job_type, status in (("commondir", "completed"), ("commondir", "partial"), ("commondir", "stopped"), ("commondir", "TIMED_OUT"), ("hostscan", "failed")):
        job_id = app.new_job(job_type, f"{status}.example.test")
        result = {"findings": [{"url": f"https://{status}.example.test/admin"}], "total_findings": 1}
        app.set_job_status(job_id, status, result)
        expected[job_id] = (status, result)

    with app.app.test_client() as client:
        for job_id, (status, result) in expected.items():
            response = client.get(f"/api/jobs/{job_id}/status", headers={"Authorization": "Bearer dir-test-token"})
            assert response.status_code == 200
            payload = response.get_json()
            assert payload["status"] == status
            assert payload["result"] == result
        denied = client.get(f"/api/jobs/{next(iter(expected))}/status")
    assert denied.status_code == 401


def test_download_remains_authenticated_and_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    safe_file = tmp_path / "partial.txt"
    safe_file.write_text("partial finding\n", encoding="utf-8")
    with app.app.test_client() as client:
        denied = client.get("/api/download", query_string={"path": str(safe_file)})
        traversal = client.get("/api/download", query_string={"path": "/etc/passwd"}, headers={"Authorization": "Bearer dir-test-token"})
    assert denied.status_code == 401
    assert traversal.status_code == 403


# Browser-level JavaScript tests are not available in this repository. These
# assertions intentionally verify that the frontend source retains the terminal
# result, stale-state, history, and wording guards wired above.
def test_frontend_source_handles_terminal_results_without_stale_rows():
    js = Path(__file__).with_name("static").joinpath("js/app.js").read_text(encoding="utf-8")
    assert "tbody.innerHTML = '';" in js
    assert "loadCommonDirResults(data.result || {}, data.status);" in js
    assert "['partial', 'stopped', 'TIMED_OUT', 'failed']" in js
    assert "state.commonResults = { findings: [], _outputFile: null };" in js
    assert "commonScanStatusMessage(status, findings.length)" in js
    assert js.count("['partial', 'stopped', 'TIMED_OUT', 'failed']") == 3


def test_frontend_source_describes_actual_ffuf_status_matches():
    js = Path(__file__).with_name("static").joinpath("js/app.js").read_text(encoding="utf-8")
    assert "reporting HTTP 200, 301, 302, and 403 responses" in js
    assert "reporting 200 OK only" not in js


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


def _profile(profile_id, path, content, **overrides):
    profile = {
        "id": profile_id,
        "display_name": profile_id.title(),
        "description": f"Test profile {profile_id}",
        "category": "test",
        "path": path,
        "source": "test",
        "sha256": hashlib.sha256(content).hexdigest(),
        "entry_count": sum(1 for line in content.decode("utf-8").splitlines() if line.strip()),
        "enabled": True,
    }
    profile.update(overrides)
    return profile


def _configure_wordlist_registry(monkeypatch, tmp_path, profiles):
    root = tmp_path / "wordlists"
    root.mkdir()
    manifest = root / "wordlist_profiles.json"
    manifest.write_text(json.dumps({"version": 1, "profiles": profiles}), encoding="utf-8")
    monkeypatch.setattr(app, "WORDLIST_ROOT", str(root))
    monkeypatch.setattr(app, "WORDLIST_MANIFEST", str(manifest))
    return root


def test_default_common_wordlist_profile_is_registered_and_resolves():
    resolved, error = app.resolve_wordlist_profiles()
    assert not error
    assert [item["profile"]["id"] for item in resolved] == ["common"]
    assert Path(resolved[0]["path"]).name == "common.txt"
    assert resolved[0]["profile"]["entry_count"] == 4750


def test_wordlist_profile_resolution_rejects_unknown_and_disabled_ids(monkeypatch, tmp_path):
    content = b"admin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("disabled", "disabled.txt", content, enabled=False)])
    (root / "disabled.txt").write_bytes(content)
    assert app.resolve_wordlist_profiles(["missing"])[1] == "unknown wordlist profile: missing"
    assert app.resolve_wordlist_profiles(["disabled"])[1] == "wordlist profile is disabled: disabled"


def test_wordlist_resolution_rejects_missing_traversal_and_symlink_escape(monkeypatch, tmp_path):
    content = b"admin\n"
    profiles = [
        _profile("missing", "missing.txt", content),
        _profile("traversal", "../outside.txt", content),
        _profile("escape", "escape.txt", content),
        _profile("directory", "directory.txt", content),
    ]
    root = _configure_wordlist_registry(monkeypatch, tmp_path, profiles)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(content)
    (root / "escape.txt").symlink_to(outside)
    (root / "directory.txt").mkdir()
    assert "missing" in app.resolve_wordlist_profiles(["missing"])[1]
    assert "not allowed" in app.resolve_wordlist_profiles(["traversal"])[1]
    assert "escapes" in app.resolve_wordlist_profiles(["escape"])[1]
    assert "regular file" in app.resolve_wordlist_profiles(["directory"])[1]


def test_wordlist_integrity_hash_is_verified(monkeypatch, tmp_path):
    expected = b"admin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("integrity", "integrity.txt", expected)])
    (root / "integrity.txt").write_bytes(b"changed\n")
    assert "integrity check failed" in app.resolve_wordlist_profiles(["integrity"])[1]


def test_wordlist_declared_entry_count_is_verified(monkeypatch, tmp_path):
    content = b"admin\nlogin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("count", "count.txt", content, entry_count=1)])
    (root / "count.txt").write_bytes(content)
    assert "entry count" in app.resolve_wordlist_profiles(["count"])[1]


def test_wordlist_manifest_rejects_invalid_metadata_hash_and_nul_path(monkeypatch, tmp_path):
    root = tmp_path / "wordlists"; root.mkdir()
    manifest = root / "wordlist_profiles.json"
    invalid_profiles = [
        {"id": "bad", "display_name": 1, "description": "x", "category": "x", "path": "x.txt", "source": "x", "sha256": "0" * 64, "entry_count": 1, "enabled": True},
        {"id": "bad", "display_name": "x", "description": "x", "category": "x", "path": "x.txt", "source": "x", "sha256": "invalid", "entry_count": 1, "enabled": True},
        {"id": "bad", "display_name": "x", "description": "x", "category": "x", "path": "bad\x00.txt", "source": "x", "sha256": "0" * 64, "entry_count": 1, "enabled": True},
    ]
    monkeypatch.setattr(app, "WORDLIST_ROOT", str(root))
    monkeypatch.setattr(app, "WORDLIST_MANIFEST", str(manifest))
    for profile in invalid_profiles:
        manifest.write_text(json.dumps({"version": 1, "profiles": [profile]}), encoding="utf-8")
        _profiles, error = app._load_wordlist_manifest()
        assert error


def test_wordlist_manifest_rejects_missing_or_unsupported_version(monkeypatch, tmp_path):
    root = tmp_path / "wordlists"; root.mkdir()
    manifest = root / "wordlist_profiles.json"
    monkeypatch.setattr(app, "WORDLIST_ROOT", str(root))
    monkeypatch.setattr(app, "WORDLIST_MANIFEST", str(manifest))

    manifest.write_text(json.dumps({"profiles": []}), encoding="utf-8")
    _profiles, error = app._load_wordlist_manifest()
    assert error == "wordlist registry has an invalid version"

    manifest.write_text(json.dumps({"version": "1", "profiles": []}), encoding="utf-8")
    _profiles, error = app._load_wordlist_manifest()
    assert error == "wordlist registry has an invalid version"

    manifest.write_text(json.dumps({"version": 2, "profiles": []}), encoding="utf-8")
    _profiles, error = app._load_wordlist_manifest()
    assert error == "wordlist registry has an unsupported version"


def test_wordlist_manifest_accepts_version_1(monkeypatch, tmp_path):
    content = b"admin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("valid", "valid.txt", content)])
    profiles, error = app._load_wordlist_manifest()
    assert not error
    assert profiles["valid"]["id"] == "valid"


def test_merge_wordlist_profiles_deduplicates_normalizes_and_orders(monkeypatch, tmp_path):
    one = b"admin\r\nlogin\n\napi\n"
    two = b"login\r\nbackup\nadmin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [
        _profile("one", "one.txt", one), _profile("two", "two.txt", two),
    ])
    (root / "one.txt").write_bytes(one)
    (root / "two.txt").write_bytes(two)
    output = tmp_path / "job"; output.mkdir()
    merged, error = app.merge_wordlist_profiles(["one", "two", "one"], str(output))
    assert not error
    assert Path(merged["path"]).read_text(encoding="utf-8") == "admin\nlogin\napi\nbackup\n"
    assert merged["entry_count"] == 4
    assert merged["profiles"] == [{"id": "one", "entry_count": 3}, {"id": "two", "entry_count": 1}]


def test_wordlist_resolution_rejects_empty_malformed_and_non_text_files(monkeypatch, tmp_path):
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [
        _profile("empty", "empty.txt", b""),
        _profile("bad", "bad.txt", b"placeholder\n"),
        _profile("binary", "binary.bin", b"entry\n"),
    ])
    (root / "empty.txt").write_bytes(b"")
    (root / "bad.txt").write_bytes(b"\xff\xfe")
    (root / "binary.bin").write_bytes(b"entry\n")
    output = tmp_path / "job"; output.mkdir()
    assert "no entries" in app.merge_wordlist_profiles(["empty"], str(output))[1]
    assert "UTF-8" in app.resolve_wordlist_profiles(["bad"])[1]
    assert "text file" in app.resolve_wordlist_profiles(["binary"])[1]


def test_wordlist_limits_are_enforced(monkeypatch, tmp_path):
    content = b"one\ntwo\nthree\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("limited", "limited.txt", content)])
    (root / "limited.txt").write_bytes(content)
    output = tmp_path / "job"; output.mkdir()
    monkeypatch.setattr(app, "WORDLIST_MAX_ENTRIES", 2)
    assert "entry limit" in app.merge_wordlist_profiles(["limited"], str(output))[1]
    monkeypatch.setattr(app, "WORDLIST_MAX_ENTRIES", 10)
    monkeypatch.setattr(app, "WORDLIST_MAX_FILE_BYTES", 2)
    assert "size limit" in app.resolve_wordlist_profiles(["limited"])[1]


def test_merged_wordlist_size_limit_is_enforced(monkeypatch, tmp_path):
    one = b"aa\n"
    two = b"bb\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [
        _profile("one", "one.txt", one), _profile("two", "two.txt", two),
    ])
    (root / "one.txt").write_bytes(one)
    (root / "two.txt").write_bytes(two)
    output = tmp_path / "job"; output.mkdir()
    monkeypatch.setattr(app, "WORDLIST_MAX_FILE_BYTES", 3)
    assert "size limit" in app.merge_wordlist_profiles(["one", "two"], str(output))[1]


def test_combined_wordlist_size_limit_is_checked_before_content_validation(monkeypatch, tmp_path):
    one = b"one\n"
    two = b"two\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [
        _profile("one", "one.txt", one), _profile("two", "two.txt", two),
    ])
    (root / "one.txt").write_bytes(one)
    (root / "two.txt").write_bytes(two)
    monkeypatch.setattr(app, "WORDLIST_MAX_COMBINED_BYTES", len(one) + len(two) - 1)
    with patch.object(app, "_validate_wordlist_content", side_effect=AssertionError("must not read content")):
        assert "combined size" in app.resolve_wordlist_profiles(["one", "two"])[1]


def test_merge_creation_is_exclusive_private_and_does_not_follow_symlinks(monkeypatch, tmp_path):
    content = b"admin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("safe", "safe.txt", content)])
    (root / "safe.txt").write_bytes(content)
    output = tmp_path / "job"; output.mkdir()
    merged, error = app.merge_wordlist_profiles(["safe"], str(output))
    assert not error
    assert (Path(merged["path"]).stat().st_mode & 0o777) == 0o600

    outside = tmp_path / "outside.txt"
    outside.write_text("unchanged", encoding="utf-8")
    collision_output = tmp_path / "collision"; collision_output.mkdir()
    (collision_output / "merged_wordlist.txt").symlink_to(outside)
    _merged, error = app.merge_wordlist_profiles(["safe"], str(collision_output))
    assert "unsafe" in error
    assert outside.read_text(encoding="utf-8") == "unchanged"


def test_merge_does_not_overwrite_an_existing_merged_wordlist(monkeypatch, tmp_path):
    content = b"admin\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("safe", "safe.txt", content)])
    (root / "safe.txt").write_bytes(content)
    output = tmp_path / "job"; output.mkdir()
    existing = output / "merged_wordlist.txt"
    existing.write_text("existing\n", encoding="utf-8")
    _merged, error = app.merge_wordlist_profiles(["safe"], str(output))
    assert "could not create" in error
    assert existing.read_text(encoding="utf-8") == "existing\n"


def test_dashboard_wordlist_availability(tmp_path, monkeypatch):
    content = b"sample\n"
    profiles = [_profile(name, name + ".txt", content, enabled=name != "disabled")
                for name in ("common", "disabled", "missing", "changed")]
    root = _configure_wordlist_registry(monkeypatch, tmp_path, profiles)
    for name in ("common", "disabled"):
        (root / (name + ".txt")).write_bytes(content)
    (root / "changed.txt").write_bytes(b"private-fixture-value\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    with app.app.test_client() as client:
        response = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer fixture-token"})
    assert response.status_code == 200
    assert all(value not in response.text for value in (str(root), "private-fixture-value", "fixture-token", "missing.txt"))
    rows = response.get_json()["profiles"]
    assert [(p["id"], p["enabled"], p["installed"], p["availability"]) for p in rows] == [
        ("common", True, True, "available"),
        ("disabled", False, True, "available"),
        ("missing", True, False, "unavailable"),
        ("changed", True, False, "invalid"),
    ]


def test_dashboard_declared_installation_and_validation_are_independent(tmp_path, monkeypatch):
    content = b"sample\n"
    profiles = [
        _profile("common", "common.txt", content, enabled=False),
        _profile("missing", "missing.txt", content, storage="optional", installation="installed"),
        _profile("blocked", "blocked.txt", content, storage="optional", installation="unavailable"),
    ]
    root = _configure_wordlist_registry(monkeypatch, tmp_path, profiles)
    monkeypatch.setattr(app, "OPTIONAL_WORDLIST_ROOT", str(root))
    (root / "common.txt").write_bytes(content)
    (root / "blocked.txt").write_bytes(content)
    records, error = app._load_wordlist_manifest()
    assert not error
    rows = [app.public_wordlist_profile(record) for record in records.values()]
    assert [(p["installation"], p["enabled"], p["installed"], p["availability"]) for p in rows] == [
        ("built-in", False, True, "available"),
        ("installed", True, False, "unavailable"),
        ("unavailable", True, False, "unavailable"),
    ]


def test_dashboard_refresh_rechecks_changed_resources(tmp_path, monkeypatch):
    profile = _profile("common", "common.txt", b"sample\n")
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [profile])
    resource = root / "common.txt"
    resource.write_bytes(b"sample\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    with app.app.test_client() as client, patch.object(
        app, "_validate_wordlist_content", wraps=app._validate_wordlist_content
    ) as validate:
        def status():
            response = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer fixture-token"})
            return response.get_json()["profiles"][0]["availability"]

        assert status() == status() == "available"
        assert validate.call_count == 1
        assert not app.resolve_wordlist_profiles(["common"])[1]
        assert validate.call_count == 2
        replacement = root / "replacement.txt"
        replacement.write_bytes(b"edited\n")
        replacement.replace(resource)
        assert status() == "invalid"
        resource.unlink()
        assert status() == "unavailable"
        resource.write_bytes(b"sample\n")
        assert status() == "available"


@pytest.fixture
def dashboard_cache():
    cache = app._dashboard_content_valid
    cache.cache_clear()
    yield cache
    cache.cache_clear()


@pytest.mark.parametrize("failed_mode", ["rb", "r"])
def test_dashboard_retries_transient_read_failure(tmp_path, monkeypatch, dashboard_cache, failed_mode):
    profile = _profile("common", "common.txt", b"sample\n")
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [profile])
    resource = root / "common.txt"
    resource.write_bytes(b"sample\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    real_open = open

    def fail_resource(path, mode="r", **kwargs):
        if Path(path) == resource and mode == failed_mode:
            raise PermissionError("private fixture detail")
        return real_open(path, mode, **kwargs)

    with app.app.test_client() as client:
        def listing():
            response = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer fixture-token"})
            assert response.status_code == 200
            assert "private fixture detail" not in response.text
            return response.get_json()["profiles"][0]

        with patch.object(app, "open", fail_resource, create=True):
            row = listing()
            assert row["availability"] == "unavailable" and row["installed"] is False
            assert row["issue"] == "temporary"
            assert dashboard_cache.cache_info().currsize == 0
        assert listing()["availability"] == "available"
        assert listing()["installed"] is True
        assert dashboard_cache.cache_info().hits == 1


def test_dashboard_cache_metadata_and_policy(tmp_path, monkeypatch, dashboard_cache):
    profile = _profile("common", "common.txt", b"sample\n")
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [profile])
    resource = root / "common.txt"
    resource.write_bytes(b"sample\n")

    def refresh(**changes):
        record = dict(profile, **changes)
        Path(app.WORDLIST_MANIFEST).write_text(json.dumps({"version": 1, "profiles": [record]}))
        profiles, error = app._load_wordlist_manifest()
        assert not error
        return app.public_wordlist_profile(profiles["common"])

    assert refresh()["installed"]
    disabled = refresh(enabled=False)
    assert disabled["enabled"] is False and disabled["installed"] is True
    assert refresh()["enabled"] is True
    assert dashboard_cache.cache_info().misses == 1
    assert refresh(sha256="0" * 64)["availability"] == "invalid"
    assert refresh(entry_count=2)["availability"] == "invalid"
    assert dashboard_cache.cache_info().misses == 3
    assert refresh()["installed"]
    resource.write_bytes(b"edited\n")
    os.utime(resource, (1000000000, 1000000000))
    assert refresh()["availability"] == "invalid"
    resource.write_bytes(b"\xff")
    assert refresh()["availability"] == refresh()["availability"] == "invalid"
    assert dashboard_cache.cache_info().misses == 5


def test_dashboard_cache_evicts_oldest_verdict(tmp_path, dashboard_cache):
    resource = tmp_path / "sample.txt"
    resource.write_bytes(b"sample\n")
    digest = hashlib.sha256(resource.read_bytes()).hexdigest()
    for count in range(1, 130):
        assert dashboard_cache(str(resource), digest, count, ()) == (count == 1)
    info = dashboard_cache.cache_info()
    assert info.currsize == info.maxsize == 128
    assert dashboard_cache(str(resource), digest, 1, ())
    assert dashboard_cache.cache_info().misses == 130


def test_dashboard_registry_failure_is_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    monkeypatch.setattr(app, "WORDLIST_MANIFEST", str(tmp_path / "private-registry.json"))
    with app.app.test_client() as client:
        response = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer fixture-token"})
    assert response.status_code == 500
    assert response.get_json() == {"error": "Cannot load wordlist profiles. Ask an administrator to check the registry."}


def test_dashboard_renderer_with_local_dom_stub():
    import shutil
    if not shutil.which("node"):
        import pytest
        pytest.skip("Node required for renderer test")
    js = (Path(__file__).parent / "static/js/app.js").read_text(encoding="utf-8")
    renderer = js[js.index("let commonWordlistProfiles"):js.index("async function loadCommonWordlistProfiles")]
    subprocess.run(["node", "-e", renderer + """
        const assert = require('node:assert/strict');
        const rows = [], summary = {};
        const container = { replaceChildren(){rows.length=0}, append(row){rows.push(row)} };
        const document = {
          getElementById: id => id.endsWith('summary') ? summary : container,
          createElement: () => ({style:{}, append(box,text){this.box=box; this.text=text}}),
          createTextNode: text => text
        };
        const legacy = {id:'common', enabled:true, installed:true};
        renderCommonWordlistProfiles([legacy]);
        assert.equal(rows[0].box.checked, true);
        assert.match(summary.textContent, /0 ready.*unverified|0 ready.*lack file verification/);
        for (const change of [{enabled:'true'}, {enabled:1}, {installed:'false'}, {installed:1}]) {
          renderCommonWordlistProfiles([{...legacy, ...change}]);
          assert(rows[0].box.disabled && !rows[0].box.checked);
        }
        const valid = {...legacy, installation:'built-in', availability:'available'};
        const mixed = [valid, {...valid,id:'off',enabled:false},
          {...valid,id:'missing',installation:'installed',installed:false,availability:'unavailable'},
          {...valid,id:'bad',installed:false,availability:'invalid'}];
        renderCommonWordlistProfiles(mixed);
        renderCommonWordlistProfiles(mixed);
        assert.equal(rows.length, 4);
        assert.match(summary.textContent, /4 configured · 1 ready/);
        assert.match(summary.textContent, /checked individually.*Combined limits/);
        assert.equal(rows[0].box.checked,true);
        assert.match(rows[0].text,/Enabled.*built-in.*File available and validated/);
        assert.match(rows[1].text,/Disabled.*File available and validated/);
        assert.match(rows[2].text,/installed.*Unavailable/);
        assert.match(rows[3].text,/Invalid/);
        assert(rows.slice(1).every(row=>row.box.disabled));
        for (const change of [{enabled:'false'}, {enabled:undefined}, {installed:1},
          {installed:undefined}, {installed:false}, {installation:'unavailable'},
          {installation:null}, {availability:null}, {availability:''}, {availability:'unknown'},
          {issue:'temporary'}, {entry_count:0}, {entry_count:'1'}]) {
          renderCommonWordlistProfiles([{...valid,...change}]);
          assert(rows[0].box.disabled && !rows[0].box.checked);
          assert.match(summary.textContent,/0 ready/);
          assert.doesNotMatch(rows[0].text,/File available/);
        }
        renderCommonWordlistProfiles([{...legacy, enabled:false},
          {...legacy,id:'a',availability:'invalid'}, {...legacy,id:'b',availability:'unavailable'}]);
        assert.equal(rows.length, 3);
        assert(rows.every(row => row.box.disabled && !row.box.checked));
        assert.match(rows[0].text, /Disabled/);
        assert.match(rows[1].text, /Invalid/);
        assert.match(rows[2].text, /Unavailable/);
        assert.match(summary.textContent, /3 configured · 0 ready/);
        renderCommonWordlistProfiles([]);
        assert.equal(rows.length, 0);
        assert.match(summary.textContent, /0 configured · 0 ready/);
    """], check=True)


def test_wordlist_profiles_endpoint_is_authenticated_and_hides_paths(monkeypatch, tmp_path):
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("common", "common.txt", b"x\n")])
    (root / "common.txt").write_bytes(b"x\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    with app.app.test_client() as client:
        denied = client.get("/api/wordlists/profiles")
        allowed = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer dir-test-token"})
    assert denied.status_code == 401
    assert allowed.status_code == 200
    payload = allowed.get_json()
    assert payload["profiles"][0]["id"] == "common"
    assert "path" not in payload["profiles"][0]


def test_common_directory_api_accepts_profile_ids_and_preserves_default(monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    with app.jobs_lock:
        app.jobs.clear()
    headers = {"Authorization": "Bearer dir-test-token"}
    with patch.object(app.scan_executor, "submit") as submit, app.app.test_client() as client:
        default_response = client.post("/api/scan/common-dirs", json={"url": "https://example.test"}, headers=headers)
        selected_response = client.post("/api/scan/common-dirs", json={"url": "https://example.test", "wordlist_profiles": ["common"]}, headers=headers)
        invalid_response = client.post("/api/scan/common-dirs", json={"url": "https://example.test", "wordlist_profiles": ["../../etc/passwd"]}, headers=headers)
        raw_path_response = client.post("/api/scan/common-dirs", json={"url": "https://example.test", "wordlist_path": "/etc/passwd"}, headers=headers)
    assert default_response.status_code == selected_response.status_code == 200
    assert invalid_response.status_code == raw_path_response.status_code == 400
    assert submit.call_count == 2
    assert submit.call_args_list[0].args[-1] is None
    assert submit.call_args_list[1].args[-1] == ["common"]


def test_common_directory_api_rejects_non_object_json_bodies(monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    headers = {"Authorization": "Bearer dir-test-token"}
    with app.app.test_client() as client:
        array_response = client.post("/api/scan/common-dirs", json=["https://example.test"], headers=headers)
        string_response = client.post(
            "/api/scan/common-dirs", data=json.dumps("https://example.test"),
            content_type="application/json", headers=headers,
        )
    assert array_response.status_code == string_response.status_code == 400
    assert array_response.get_json() == string_response.get_json() == {"error": "request body must be a JSON object"}


def test_common_directory_api_rejects_non_string_target_fields(monkeypatch):
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    headers = {"Authorization": "Bearer dir-test-token"}
    invalid_fields = {
        "url": 123,
        "domain": ["example.test"],
        "alive_file": {"path": "results/alive.txt"},
    }
    with app.app.test_client() as client:
        for field, value in invalid_fields.items():
            response = client.post("/api/scan/common-dirs", json={field: value}, headers=headers)
            assert response.status_code == 400
            assert response.get_json() == {"error": f"{field} must be a string"}


def test_seclists_profiles_are_registered_installed_and_resolvable():
    expected = {
        "raft-small-directories", "raft-small-files", "common-api-endpoints",
        "raft-medium-directories", "raft-medium-files", "raft-large-directories",
        "raft-large-files", "raft-small-directories-lowercase", "raft-small-files-lowercase",
    }
    profiles, error = app._load_wordlist_manifest()
    assert not error
    assert expected <= set(profiles)
    for profile_id in expected:
        profile = profiles[profile_id]
        assert profile["storage"] == "optional"
        assert profile["installation"] == "installed"
        assert profile["entry_count"] > 0
        assert profile["file_size"] > 0
    resolved, error = app.resolve_wordlist_profiles(["raft-small-directories", "common-api-endpoints"])
    assert not error
    assert [item["profile"]["id"] for item in resolved] == ["raft-small-directories", "common-api-endpoints"]


def test_unavailable_optional_profile_is_not_selectable_and_common_still_resolves(monkeypatch, tmp_path):
    common = b"admin\n"
    optional = b"api\n"
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [
        _profile("common", "common.txt", common),
        _profile("installed", "installed.txt", optional, storage="optional", installation="installed"),
        _profile("unavailable", "unavailable.txt", optional, storage="optional", installation="unavailable"),
    ])
    optional_root = tmp_path / "optional"; optional_root.mkdir()
    (root / "common.txt").write_bytes(common)
    (optional_root / "installed.txt").write_bytes(optional)
    monkeypatch.setattr(app, "OPTIONAL_WORDLIST_ROOT", str(optional_root))
    assert not app.resolve_wordlist_profiles()[1]
    assert not app.resolve_wordlist_profiles(["installed"])[1]
    assert "unavailable" in app.resolve_wordlist_profiles(["unavailable"])[1]
    monkeypatch.setenv("SCANNER_API_TOKEN", "dir-test-token")
    with app.app.test_client() as client:
        payload = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer dir-test-token"}).get_json()
    unavailable = next(profile for profile in payload["profiles"] if profile["id"] == "unavailable")
    assert unavailable["installed"] is False
    assert "path" not in unavailable


def _load_seclists_importer():
    path = Path(__file__).with_name("scripts") / "import_seclists.py"
    spec = importlib.util.spec_from_file_location("import_seclists_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("installed", [False, True])
def test_seclists_importer_preserves_policy_on_refresh(tmp_path, enabled, installed):
    importer = _load_seclists_importer()
    importer.PROFILES = (("sample", "sample.txt", "Sample", "test"),)
    source = tmp_path / "source"
    source.mkdir()
    destination = tmp_path / "destination"
    content = b"sample\n"
    (source / "sample.txt").write_bytes(content)
    if installed:
        destination.mkdir()
        (destination / "sample.txt").write_bytes(content)
    manifest = tmp_path / "registry.json"
    unrelated = _profile("other", "other.txt", content, enabled=False)
    existing = _profile("sample", "sample.txt", content, enabled=enabled)
    manifest.write_text(json.dumps({"version": 1, "profiles": [existing, unrelated]}))

    assert importer.run(source, destination, manifest) == 0
    first = manifest.read_bytes()
    registry = json.loads(first)
    assert registry["version"] == 1
    other, refreshed = registry["profiles"]
    assert other == unrelated
    assert refreshed["enabled"] is enabled
    assert refreshed["installation"] == "installed"
    assert (destination / "sample.txt").read_bytes() == content
    assert importer.run(source, destination, manifest) == 0
    assert manifest.read_bytes() == first


@pytest.mark.parametrize("policies", [[{}], [{"enabled": "false"}], [{"enabled": 0}],
                                      [{"enabled": None}], [{"enabled": False}, {"enabled": True}]])
def test_seclists_importer_rejects_ambiguous_policy_before_copy(tmp_path, policies):
    importer = _load_seclists_importer()
    importer.PROFILES = (("sample", "sample.txt", "Sample", "test"),)
    (tmp_path / "sample.txt").write_bytes(b"sample\n")
    destination = tmp_path / "destination"
    manifest = tmp_path / "registry.json"
    records = [dict(policy, id="sample") for policy in policies]
    original = json.dumps({"version": 1, "profiles": records})
    manifest.write_text(original)
    for dry_run in (True, False):
        assert importer.run(tmp_path, destination, manifest, dry_run=dry_run) == 1
        assert manifest.read_text() == original
        assert not destination.exists()


def test_seclists_importer_dry_run_and_failure_preserve_existing_registry(tmp_path):
    importer = _load_seclists_importer()
    importer.PROFILES = (("sample", "sample.txt", "Sample", "test"),)
    source = tmp_path / "source"; source.mkdir()
    destination = tmp_path / "destination"
    manifest = tmp_path / "profiles.json"
    source_file = source / "sample.txt"; source_file.write_text("admin\napi\n", encoding="utf-8")
    original_manifest = {"version": 1, "profiles": [{"id": "custom", "note": "preserve"}]}
    manifest.write_text(json.dumps(original_manifest), encoding="utf-8")

    assert importer.run(source, destination, manifest, dry_run=True) == 0
    assert not destination.exists()
    assert importer.run(source, destination, manifest) == 0
    installed_manifest = json.loads(manifest.read_text(encoding="utf-8"))
    assert next(p for p in installed_manifest["profiles"] if p["id"] == "sample")["enabled"] is True
    assert any(profile.get("id") == "custom" for profile in installed_manifest["profiles"])
    assert (destination / "sample.txt").read_text(encoding="utf-8") == "admin\napi\n"

    source_file.write_text("changed\n", encoding="utf-8")
    before_failure = manifest.read_bytes()
    assert importer.run(source, destination, manifest) == 1
    assert manifest.read_bytes() == before_failure
    assert (destination / "sample.txt").read_text(encoding="utf-8") == "admin\napi\n"


@pytest.mark.parametrize("failure,code", [
    ("missing", "registry_missing"), ("syntax", "registry_invalid"),
    ("metadata", "registry_invalid"), ("permission", "temporary"),
    ("unexpected", "registry_failure"),
])
def test_dashboard_registry_errors_and_recovery(tmp_path, monkeypatch, failure, code):
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [_profile("common", "common.txt", b"x\n")])
    (root / "common.txt").write_bytes(b"x\n")
    manifest = Path(app.WORDLIST_MANIFEST)
    original = manifest.read_bytes()
    secret = "/private/SCANNER_API_TOKEN=fixture-secret <script>"
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-secret")
    headers = {"Authorization": "Bearer fixture-secret"}
    with app.app.test_client() as client:
        with monkeypatch.context() as context:
            if failure == "missing":
                manifest.unlink()
            elif failure == "syntax":
                manifest.write_text(secret)
            elif failure == "metadata":
                data = json.loads(original)
                data["profiles"][0]["enabled"] = secret
                manifest.write_text(json.dumps(data))
            elif failure == "permission":
                def denied(*args, **kwargs):
                    raise PermissionError(secret)
                context.setattr(app, "open", denied, raising=False)
            else:
                def unexpected():
                    raise RuntimeError(secret)
                context.setattr(app, "_load_wordlist_manifest", unexpected)
            for response, status in [
                (client.get("/api/wordlists/profiles", headers=headers), 500),
                (client.post("/api/scan/common-dirs", json={}, headers=headers),
                 500 if failure == "unexpected" else 400),
            ]:
                assert response.status_code == status
                assert response.headers["X-Configuration-Error"] == code
                assert response.get_json() == {"error": app._CONFIG_ERRORS[code]}
                for private in ("fixture-secret", "/private", str(root), "SCANNER_API_TOKEN",
                                "RuntimeError", "PermissionError", "Traceback", "<script>"):
                    assert private not in response.text
        manifest.write_bytes(original)
        restored = client.get("/api/wordlists/profiles", headers=headers)
        assert restored.get_json()["profiles"][0]["availability"] == "available"


@pytest.mark.parametrize("profile_id,code", [
    ("/private/fixture-secret", "missing"), ("off", "disabled"),
    ("gone", "unavailable"), ("bad", "invalid"),
])
def test_dashboard_selection_errors(tmp_path, monkeypatch, profile_id, code):
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [
        _profile("off", "off.txt", b"x\n", enabled=False),
        _profile("gone", "gone.txt", b"x\n"),
        _profile("bad", "bad.txt", b"x\n"),
    ])
    (root / "bad.txt").write_bytes(b"private resource contents")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    with app.app.test_client() as client, patch.object(app.scan_executor, "submit") as submit:
        response = client.post("/api/scan/common-dirs", json={"wordlist_profiles": [profile_id]},
                               headers={"Authorization": "Bearer fixture-token"})
        assert response.status_code == 400
        assert response.headers["X-Configuration-Error"] == code
        assert response.get_json() == {"error": app._CONFIG_ERRORS[code]}
        assert "private" not in response.text
        submit.assert_not_called()


def test_dashboard_error_rendering_and_refresh():
    import shutil
    if not shutil.which("node"):
        pytest.skip("Node required for renderer test")
    js = (Path(__file__).parent / "static/js/app.js").read_text(encoding="utf-8")
    start = js.index("let commonWordlistProfiles")
    renderer = js[start:js.index("document.addEventListener", start)]
    subprocess.run(["node", "-e", renderer + """
        const assert = require('node:assert/strict');
        const rows = [], summary = {dataset:{errors:process.argv[1]},
          set innerHTML(value){throw Error('unsafe rendering')}};
        const container = {style:{}, setAttribute(){}, querySelectorAll(){return rows.filter(row=>row.box.checked).map(row=>row.box)},
          replaceChildren(){rows.length=0}, append(row){rows.push(row)}};
        const document = {
          getElementById: id => id.endsWith('summary') ? summary : container,
          createElement: () => ({style:{}, append(box,text){this.box=box;this.text=text}}),
          createTextNode: text => text
        };
        const unsafe = '<img src=x onerror=alert(1)> /secret';
        const valid = {id:'common',enabled:true,installed:true,installation:'built-in',availability:'available'};
        const reply = (body, ok=true, code=null) => ({ok, headers:{get:()=>code}, json:async()=>body});
        let next;
        const fetch = () => next;
        (async () => {
          next = reply({profiles:[valid]});
          await loadCommonWordlistProfiles();
          assert.equal(rows.length,1);
          let finish;
          next = new Promise(resolve=>finish=resolve);
          const slow = loadCommonWordlistProfiles();
          assert.equal(rows.length,0);
          for (next of [reply({error:unsafe},false),reply({error:unsafe,profiles:[valid]}),
                        reply({error:unsafe},false,unsafe),reply({profiles:{}}),
                        reply({profiles:[valid, {...valid, enabled:false}]})]) {
            await loadCommonWordlistProfiles();
            assert.equal(rows.length,0);
            assert.equal(commonWordlistProfiles.length,0);
            assert.match(summary.textContent,/Check your sign-in/);
            assert.doesNotMatch(summary.textContent,/secret|img/);
          }
          next = reply({},false,'temporary');
          await loadCommonWordlistProfiles();
          finish(reply({profiles:[valid]}));
          await slow;
          assert.equal(summary.textContent,JSON.parse(process.argv[1]).temporary);
          assert.equal(rows.length,0);
          next = reply({profiles:[valid]});
          await loadCommonWordlistProfiles();
          await loadCommonWordlistProfiles();
          assert.equal(rows.length,1);
          assert.match(summary.textContent,/1 ready/);
        })().catch(error=>{console.error(error);process.exitCode=1});
    """, json.dumps(app._CONFIG_ERRORS)], check=True)


def test_dashboard_error_catalog_in_template():
    from html import unescape
    with app.app.test_request_context("/"):
        page = app.index()
    catalog = page.split("data-errors='", 1)[1].split("'", 1)[0]
    assert json.loads(unescape(catalog)) == app._CONFIG_ERRORS


@pytest.mark.parametrize("change", ["disabled", "unavailable", "invalid", "removed", "legacy"])
def test_dashboard_manual_refresh_preserves_selection(change):
    import shutil
    if not shutil.which("node"):
        pytest.skip("Node required for renderer test")
    js = (Path(__file__).parent / "static/js/app.js").read_text(encoding="utf-8")
    component = js[js.index("let commonWordlistProfiles"):js.index("function startCommonDirScan")]
    stub = """
        const document = {addEventListener(_,fn){init=fn},getElementById:id=>nodes[id],
          createElement:()=>({style:{},append(box){this.box=box}}),createTextNode:text=>text};
        let init;
    """
    subprocess.run(["node", "-e", stub + component + """
        const assert = require('node:assert/strict');
        const change = process.argv[1];
        const rows = [], summary = {}, button = {addEventListener(_,fn){this.click=fn}};
        const container = {style:{}, offsetHeight:80, setAttribute(key,val){this[key]=val},
          querySelectorAll(){return rows.filter(box=>box.checked)},
          replaceChildren(){rows.length=0}, append(label){rows.push(label.box)}};
        const nodes = {'common-wordlist-summary':summary,'common-wordlist-profiles':container,
          'common-wordlist-refresh':button};
        let calls=0, reply;
        function fetch(){calls++; return new Promise(resolve=>reply=resolve)}
        function loaded(profiles){
          reply({ok:true,json:async()=>({profiles})});
          return new Promise(resolve=>setImmediate(resolve));
        }
        function checked(){return rows.filter(box=>box.checked).map(box=>box.value)}
        function profile(id){return {id,enabled:true,installed:true,installation:'installed',availability:'available'}}
        const original = [profile('common'), profile('extra')];
        (async()=>{
          init();
          assert(button.disabled);
          assert.equal(container['aria-busy'],'true');
          await loaded(original);
          assert.deepEqual(checked(),['common']);
          rows[0].checked=false; rows[1].checked=true;
          button.click(); button.click(); button.click();
          assert.equal(calls,2);
          assert.equal(rows.length,0);
          await loaded([...original,profile('new')]);
          assert.deepEqual(checked(),['extra']);
          assert.equal(rows.length,3);
          button.click();
          reply({ok:false,headers:{get:()=>null}});
          await new Promise(resolve=>setImmediate(resolve));
          assert.match(button.textContent,/Retry/);
          assert.equal(rows.length,0);
          button.click();
          await loaded(original);
          assert.deepEqual(checked(),['extra']);
          const extra = profile('extra');
          if(change==='disabled') extra.enabled=false;
          if(['invalid','unavailable'].includes(change)) Object.assign(extra,{installed:false,availability:change});
          if(change==='legacy') delete extra.availability;
          button.click();
          await loaded(change==='removed'?[]:[extra]);
          assert.equal(container['aria-busy'],'false');
          if(change==='legacy') {
            assert.deepEqual(checked(),['extra']);
            assert.match(summary.textContent,/lack file verification/);
          } else {
            assert.deepEqual(checked(),[]);
            assert.match(summary.textContent,/0 ready.*Cleared 1/);
            button.click(); await loaded(original);
            assert.deepEqual(checked(),[]);
          }
        })().catch(error=>{console.error(error);process.exitCode=1});
    """, change], check=True)


@pytest.mark.parametrize("case", [
    "conflicting", "identical", "id", "hash", "top", "nested", "multiple", "escaped", "record_id",
])
def test_registry_ambiguous_json_rejected_before_writes(tmp_path, monkeypatch, capsys, case):
    importer = _load_seclists_importer()
    importer.PROFILES = (("sample", "sample.txt", "Sample", "test"),)
    (tmp_path / "sample.txt").write_bytes(b"sample\n")
    destination = tmp_path / "destination"
    registry = tmp_path / "registry.json"
    row = json.dumps(_profile("sample", "sample.txt", b"sample\n", enabled=True))
    extra = {
        "conflicting": '"enabled":false,',
        "identical": '"enabled":true,',
        "id": '"id":"private-marker",',
        "hash": '"sha256":"private-marker",',
        "nested": '"details":{"nested":[{"a":1,"a":2}]},',
        "escaped": r'"en\u0061bled":false,',
        "multiple": '"enabled":false,',
    }.get(case, "")
    records = "{" + extra + row[1:]
    if case == "multiple":
        records += "," + records.replace('"id": "sample"', '"id": "other"')
    elif case == "record_id":
        records += "," + records
    raw = ('{"version":1,' + ('"version":1,' if case == "top" else "") +
           '"profiles":[' + records + ']}').encode()
    registry.write_bytes(raw)
    monkeypatch.setattr(app, "WORDLIST_MANIFEST", str(registry))
    monkeypatch.setenv("SCANNER_API_TOKEN", "test-token")
    with app.app.test_client() as client:
        response = client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer test-token"})
    rc = importer.run(tmp_path, destination, registry)
    assert (response.status_code, rc, destination.exists(), registry.read_bytes() == raw) == (500, 1, False, True)
    assert response.headers["X-Configuration-Error"] == "registry_invalid"
    assert "private-marker" not in response.text + capsys.readouterr().err


def test_dashboard_private_metadata_and_path_labels(tmp_path, monkeypatch):
    profile = _profile("sample", "sample.txt", b"PRIVATE_MARKER\n", description="/private/path",
                       display_name="Bearer fixture-token", source=r"C:\private\file",
                       source_directory="/private/path", metadata={"internal": "PRIVATE_MARKER"})
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [profile])
    (root / "sample.txt").write_bytes(b"PRIVATE_MARKER\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    response = app.app.test_client().get("/api/wordlists/profiles",
                                         headers={"Authorization": "Bearer fixture-token"})
    assert response.status_code == 200
    assert response.json["profiles"][0]["availability"] == "available"
    for secret in ("PRIVATE_MARKER", "private", "fixture-token", str(root)):
        assert secret not in response.text + str(response.headers)


def test_dashboard_concurrent_registry_updates_and_empty_state(tmp_path, monkeypatch, dashboard_cache):
    from concurrent.futures import ThreadPoolExecutor

    profile = _profile("common", "common.txt", b"sample\n")
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [profile])
    (root / "common.txt").write_bytes(b"sample\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    registry = Path(app.WORDLIST_MANIFEST)

    def listing():
        with app.app.test_client() as client:
            return client.get("/api/wordlists/profiles", headers={"Authorization": "Bearer fixture-token"})

    assert listing().json["profiles"][0]["enabled"] is True
    with ThreadPoolExecutor(max_workers=8) as pool:
        for enabled in (False, True):
            profile["enabled"] = enabled
            registry.write_text(json.dumps({"version": 1, "profiles": [profile]}))
            responses = [pool.submit(listing) for _ in range(32)]
            for future in responses:
                row, = future.result().json["profiles"]
                assert row["enabled"] is enabled and row["availability"] == "available"
            assert bool(app.resolve_wordlist_profiles(["common"])[0]) is enabled
    assert dashboard_cache.cache_info().misses == 1 and dashboard_cache.cache_info().hits == 64
    registry.write_text('{"version":1,"profiles":[]}')
    assert listing().json == {"profiles": []}
    registry.unlink()
    assert listing().headers["X-Configuration-Error"] == "registry_missing"


def test_dashboard_one_invalid_record_blocks_listing(tmp_path, monkeypatch):
    valid = _profile("common", "common.txt", b"sample\n")
    invalid = dict(valid, id="other", enabled="false")
    root = _configure_wordlist_registry(monkeypatch, tmp_path, [valid, invalid])
    (root / "common.txt").write_bytes(b"sample\n")
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    response = app.app.test_client().get("/api/wordlists/profiles",
                                         headers={"Authorization": "Bearer fixture-token"})
    assert response.status_code == 500
    assert response.headers["X-Configuration-Error"] == "registry_invalid"
    assert "profiles" not in response.json
    assert app.resolve_wordlist_profiles(["common"])[0] is None


def test_dashboard_error_category_independent_of_message():
    for code, state in [("temporary", "unavailable"), ("unavailable", "unavailable"), ("invalid", "invalid")]:
        with patch.object(app, "_inspect_registered_wordlist",
                          return_value=app._wordlist_error("same internal diagnostic", code)):
            assert app._wordlist_dashboard_status({"installation": "installed"}) == (state, code)


def test_dashboard_builtin_examples_have_no_fixed_remainder():
    import re
    page = Path(__file__).parent.joinpath("templates/index.html").read_text(encoding="utf-8")
    examples = page.split("BUILT-IN PROFILE EXAMPLES", 1)[1].split("</div>", 2)[1]
    assert "/admin" in examples
    assert not re.search(r"\+\s*[\d,]+\s+more", examples)
