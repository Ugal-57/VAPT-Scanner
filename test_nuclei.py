import json
import pytest
import io
import os
import sys
import types
import time
from pathlib import Path
from unittest.mock import patch

# The minimal local test environment used for this project may not include the
# optional Flask-CORS wheel.  Docker installs the real dependency.
cors = types.ModuleType("flask_cors")
cors.CORS = lambda *args, **kwargs: None
sys.modules.setdefault("flask_cors", cors)

import app


def write_template(root, name, template):
    path = root / name
    path.write_text(template, encoding="utf-8")
    return path


def test_target_validation_accepts_private_ip_and_deduplicates():
    targets, error = app.validate_nuclei_targets(["10.10.10.10", "https://example.test", "https://example.test/"])
    assert not error
    assert targets == ["https://10.10.10.10", "https://example.test"]


def test_virtual_host_mapping_preserves_provenance_and_does_not_require_dns():
    mapping, error = app.validate_virtual_host_mapping({
        "original_target_ip": "10.129.11.104",
        "discovered_hostname": "2million.htb",
        "scheme": "http", "port": 80,
        "discovery_source": "nmap_http_redirect",
        "discovery_evidence": {"redirect": "http://2million.htb/"},
        "authorization_status": "authorized", "authorized": True,
    })
    assert not error
    assert mapping["url"] == "http://2million.htb"
    assert mapping["original_target_ip"] == "10.129.11.104"
    assert mapping["authorization_status"] == "authorized"
    urls, mappings, error = app.normalize_nuclei_target_mappings([mapping])
    assert not error and urls == ["http://2million.htb"] and len(mappings) == 1


def test_virtual_host_mapping_rejects_untrusted_or_out_of_scope_input():
    _, error = app.validate_virtual_host_mapping({
        "original_target_ip": "10.129.11.104", "discovered_hostname": "2million.htb",
        "scheme": "http", "port": 80, "discovery_source": "user_input",
        "discovery_evidence": "none", "authorized": False,
    })
    assert "authorized" in error
    _, error = app.validate_virtual_host_mapping({
        "original_target_ip": "127.0.0.1", "discovered_hostname": "internal.test",
        "scheme": "http", "port": 80, "discovery_source": "nmap",
        "discovery_evidence": {"port": 80}, "authorized": True,
    })
    assert "not allowed" in error


def test_nuclei_command_uses_job_scoped_proxy_host_header_and_sni(tmp_path):
    command = app._nuclei_command(str(tmp_path / "targets.txt"), ["/safe/template.yaml"], str(tmp_path / "out.jsonl"), {
        "rate_limit": 5, "concurrency": 5, "bulk_size": 5, "timeout": 8, "retries": 1,
        "proxy_url": "http://127.0.0.1:45678", "headers": ["Host: 2million.htb"], "sni": "2million.htb",
    })
    assert command[command.index("-p") + 1] == "http://127.0.0.1:45678"
    assert command[command.index("-H") + 1] == "Host: 2million.htb"
    assert command[command.index("-sni") + 1] == "2million.htb"


def test_httpx_detection_receives_the_same_pinned_proxy(monkeypatch, tmp_path):
    class Process:
        pid = 900
        returncode = 0
        stdout = io.StringIO("")
        def poll(self): return 0
        def wait(self): return 0
    monkeypatch.setattr(app.shutil, "which", lambda name: "/usr/bin/httpx")
    with patch.object(app.subprocess, "Popen", return_value=Process()) as popen:
        rows = app._detect_nuclei_technologies("job", str(tmp_path / "targets.txt"), time.monotonic() + 10, "http://127.0.0.1:45678")
    assert rows == []
    command = popen.call_args.args[0]
    assert command[command.index("-proxy") + 1] == "http://127.0.0.1:45678"


def test_nuclei_job_does_not_scan_failed_virtual_host_connectivity(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "http://vhost.test", target_type="web")
    mapping = {"original_target_ip": "10.129.11.104", "discovered_hostname": "vhost.test", "scheme": "http", "port": 80,
               "discovery_source": "nmap_http_redirect", "discovery_evidence": {"redirect": "http://vhost.test"},
               "authorization_status": "authorized", "authorized": True}
    monkeypatch.setattr(app, "verify_virtual_host_connectivity", lambda value: {
        "dns_resolution": "not_required", "ip_connectivity": False, "host_header_routing": False,
        "tls_sni": "not_applicable", "status_code": None, "error": "connection refused"})
    with patch.object(app.subprocess, "Popen") as popen:
        app.run_nuclei_job(job_id, ["http://vhost.test"], "web_quick", {"app_timeout": 30}, [mapping])
    assert not popen.called
    assert app.jobs[job_id]["status"] == "failed"
    assert "connectivity failed" in app.jobs[job_id]["result"]["message"]


def test_inventory_and_dangerous_policy(tmp_path, monkeypatch):
    official = tmp_path / "official"
    custom = tmp_path / "custom"
    meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "exposure.yaml", """id: exposed-panel\ninfo:\n  name: Exposed panel\n  severity: medium\n  tags: exposure,http\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/admin']\n""")
    write_template(official, "danger.yaml", """id: dangerous-fuzz\ninfo:\n  name: Unsafe\n  severity: high\n  tags: fuzz,http\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/FUZZ']\n""")
    items = app.nuclei_template_inventory(True)
    assert {x["id"] for x in items} == {"exposed-panel", "dangerous-fuzz"}
    selection = app.select_nuclei_templates(["basic", "web"])
    assert [x["id"] for x in selection["selected"]] == ["exposed-panel"]
    assert any(x["id"] == "dangerous-fuzz" for x in selection["skipped"])


def test_official_templates_never_enter_custom_category(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "official.yaml", """id: http-security-headers
info: {name: Headers, severity: low, tags: [http, misconfig]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selection = app.select_nuclei_templates(["custom"])
    assert selection["selected"] == []
    assert any(x["id"] == "http-security-headers" and "official" in x["reason"] for x in selection["skipped"])


def test_empty_custom_profile_is_skipped_without_launching_process(tmp_path, monkeypatch):
    monkeypatch.setattr(app, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "https://example.test", target_type="web")
    with patch.object(app, "_detect_nuclei_technologies", return_value=[]), patch.object(app, "_validate_nuclei_selection", return_value=([], [])), patch.object(app.subprocess, "Popen") as popen:
        app.run_nuclei_job(job_id, ["https://example.test"], "custom", {"app_timeout": 30})
    assert not popen.called
    assert app.jobs[job_id]["result"]["categories"]["custom"]["status"] == "SKIPPED"
    assert app.jobs[job_id]["result"]["categories"]["custom"]["selected"] == []
    assert "No approved custom templates are available" in app.jobs[job_id]["result"]["categories"]["custom"]["message"]


def test_cve_requires_technology_evidence_and_manifest_metadata(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "cve.yaml", """id: cve-2024-1234
info: {name: Apache CVE, severity: high, tags: [cve, apache]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    no_evidence = app.select_nuclei_templates(["cve"], [])
    assert no_evidence["selected"] == []
    selected = app.select_nuclei_templates(["cve"], ["apache"])["selected"]
    assert len(selected) == 1
    assert selected[0]["path"].endswith("cve.yaml")
    assert selected[0]["required_technology"] == ["apache"]
    assert selected[0]["validation_status"] == "pending"
    assert selected[0]["signature_status"] == "enforced"


def test_selected_template_validation_rejects_only_selected_files(tmp_path, monkeypatch):
    template = write_template(tmp_path, "bad.yaml", "id: bad\ninfo: {name: bad, severity: low}\nhttp: []\n")
    class Process:
        pid = 123
        returncode = 1
        def poll(self): return 1
        def communicate(self): return "", "unsupported field: flow"
    monkeypatch.setattr(app.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(app, "_nuclei_version_for_validation", lambda _: "v-test")
    with patch.object(app.subprocess, "Popen", return_value=Process()) as popen:
        valid, rejected = app._validate_nuclei_selection([{"id": "bad", "path": str(template), "category": "web"}])
    assert valid == []
    assert rejected[0]["validation_reason"] == "unsupported field: flow"
    assert popen.call_count == 1


def test_validation_uses_one_bounded_batch_and_cache_invalidation(tmp_path, monkeypatch):
    templates = [write_template(tmp_path, f"{name}.yaml", f"id: {name}\ninfo: {{name: {name}, severity: low}}\nhttp: []\n") for name in ("one", "two", "three")]
    class Process:
        pid = 701
        returncode = 0
        def poll(self): return 0
        def communicate(self): return "all valid", ""
    monkeypatch.setattr(app.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(app, "_nuclei_version_for_validation", lambda _: "v-test")
    monkeypatch.setattr(app, "NUCLEI_VALIDATION_BATCH_SIZE", 50)
    monkeypatch.setattr(app, "_nuclei_validation_cache", {})
    selected = [{"id": path.stem, "path": str(path), "category": "cve"} for path in templates]
    with patch.object(app.subprocess, "Popen", return_value=Process()) as popen:
        progress = {}
        validated, rejected = app._validate_nuclei_selection(selected, progress=progress)
        assert len(validated) == 3 and rejected == []
        assert popen.call_count == 1
        command = popen.call_args.args[0]
        assert command.count("-t") == 3
        again, rejected = app._validate_nuclei_selection(selected, progress={})
        assert len(again) == 3 and rejected == []
        assert popen.call_count == 1
    templates[0].write_text(templates[0].read_text() + "# changed\n")
    with patch.object(app.subprocess, "Popen", return_value=Process()) as popen:
        validated, rejected = app._validate_nuclei_selection(selected, progress={})
        assert len(validated) == 3 and rejected == []
        assert popen.call_count == 1


def test_validation_timeout_rejects_the_batch(tmp_path, monkeypatch):
    template = write_template(tmp_path, "slow.yaml", "id: slow\ninfo: {name: slow, severity: low}\nhttp: []\n")
    class Process:
        pid = 702
        returncode = None
        def poll(self): return None
        def communicate(self): return "", ""
    monkeypatch.setattr(app.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(app, "_nuclei_version_for_validation", lambda _: "v-timeout")
    monkeypatch.setattr(app, "NUCLEI_VALIDATION_TIMEOUT", 0)
    with patch.object(app.subprocess, "Popen", return_value=Process()), patch.object(app, "terminate_process_group") as terminate:
        valid, rejected = app._validate_nuclei_selection([{"id": "slow", "path": str(template), "category": "cve"}])
    assert valid == [] and rejected[0]["validation_reason"] == "validation timed out"
    terminate.assert_called_once_with(702, None, "validation_timeout")


def test_cancelled_validation_does_not_spawn_or_leave_processes(tmp_path, monkeypatch):
    template = write_template(tmp_path, "cancel.yaml", "id: cancel\ninfo: {name: cancel, severity: low}\nhttp: []\n")
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "https://example.test", target_type="web")
    app.set_job_status(job_id, "CANCELLED")
    monkeypatch.setattr(app.shutil, "which", lambda _: "/usr/bin/nuclei")
    with patch.object(app.subprocess, "Popen") as popen:
        valid, rejected = app._validate_nuclei_selection([{"id": "cancel", "path": str(template), "category": "cve"}], job_id=job_id)
    assert valid == [] and rejected[0]["validation_reason"] == "validation cancelled"
    assert not popen.called
    with app.jobs_lock:
        assert app.jobs[job_id].get("processes", {}) == {}


def test_cancellation_during_validation_terminates_and_unregisters_process(tmp_path, monkeypatch):
    template = write_template(tmp_path, "during.yaml", "id: during\ninfo: {name: during, severity: low}\nhttp: []\n")
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "https://example.test", target_type="web")
    app.set_job_status(job_id, "running")
    class Process:
        pid = 703
        returncode = None
        def poll(self):
            app.set_job_status(job_id, "CANCELLED")
            return None
        def communicate(self): return "", ""
    monkeypatch.setattr(app.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(app, "_nuclei_version_for_validation", lambda _: "v-cancel")
    with patch.object(app.subprocess, "Popen", return_value=Process()), patch.object(app, "terminate_process_group") as terminate:
        valid, rejected = app._validate_nuclei_selection([{"id": "during", "path": str(template), "category": "cve"}], job_id=job_id)
    assert valid == [] and rejected[0]["validation_reason"] == "validation cancelled"
    terminate.assert_called_once_with(703, job_id, "validation_cancellation")
    with app.jobs_lock:
        assert app.jobs[job_id].get("processes", {}) == {}


def test_validation_command_contains_only_applicable_selected_templates(tmp_path, monkeypatch):
    selected = write_template(tmp_path, "selected.yaml", "id: selected\ninfo: {name: selected, severity: low}\nhttp: []\n")
    unrelated = write_template(tmp_path, "unrelated.yaml", "id: unrelated\ninfo: {name: unrelated, severity: low}\nhttp: []\n")
    class Process:
        pid = 704
        returncode = 0
        def poll(self): return 0
        def communicate(self): return "", ""
    monkeypatch.setattr(app.shutil, "which", lambda _: "/usr/bin/nuclei")
    monkeypatch.setattr(app, "_nuclei_version_for_validation", lambda _: "v-scope")
    with patch.object(app.subprocess, "Popen", return_value=Process()) as popen:
        app._validate_nuclei_selection([{"id": "selected", "path": str(selected), "category": "cve"}])
    command = popen.call_args.args[0]
    assert str(selected) in command
    assert str(unrelated) not in command


def test_nuclei_cancellation_terminates_all_tracked_process_groups():
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "https://example.test", target_type="web")
    with app.jobs_lock:
        app.jobs[job_id]["pid"] = 710
        app.jobs[job_id]["processes"] = {710: {"process": None, "role": "nuclei_validation"}, 711: {"process": None, "role": "nuclei_scan"}}
    with patch.object(app, "terminate_process_group") as terminate:
        app._terminate_nuclei_job_processes(job_id, "test_cancellation")
    assert {call.args[0] for call in terminate.call_args_list} == {710, 711}


def test_runtime_error_count_is_reported_without_confusing_findings():
    assert app._nuclei_runtime_error_count(["[WRN] Found 207 templates with runtime error"]) == 207
    assert app._nuclei_runtime_error_count(["[INF] 0 results"]) == 0


def test_docker_runtime_provisions_ignore_file_and_template_provenance():
    dockerfile = (Path(__file__).parent / "Dockerfile").read_text(encoding="utf-8")
    assert "ENV HOME=/home/scanner" in dockerfile
    assert "/home/scanner/.config/subfinder" in dockerfile
    assert "/home/scanner/.config/ffuf/scraper" in dockerfile
    assert "/home/scanner/.config/ffuf/history" in dockerfile
    assert "config.yaml" in dockerfile
    assert "provider-config.yaml" in dockerfile
    assert "/home/scanner/.config/nuclei/.nuclei-ignore" in dockerfile
    assert "/home/scanner/.config/nuclei" in dockerfile
    assert "rev-parse HEAD" in dockerfile
    assert "PROVENANCE.json" in dockerfile
    assert "-disable-unsigned-templates" in Path(__file__).parent.joinpath("app.py").read_text(encoding="utf-8")


def test_startup_verification_initializes_config_without_eval_or_overwrite():
    script = (Path(__file__).parent / "verify_tools.sh").read_text(encoding="utf-8")
    assert "export HOME=/home/scanner" in script
    assert "export XDG_CONFIG_HOME=/home/scanner/.config" in script
    assert "initialize_tool_config" in script
    assert "provider-config.yaml" in script
    assert "nuclei-ignore" in script
    assert "if [ ! -e" in script
    assert "eval " not in script
    assert '"$cmd" "${version_args[@]}"' in script
    assert "repair_application_ownership" in script
    assert 'exec gosu scanner "$0" "$@"' in script
    for path in ("/app/results", "/app/reports", "/app/logs", "/app/uploads", "/app/screenshots", "/app/wordlists", "/app/nuclei-data", "/home/scanner/.config/uncover"):
        assert path in script
    assert "/home/scanner/.config/ffuf" in script


def test_custom_approval_is_bound_to_current_hash(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    path = write_template(custom, "custom.yaml", """id: custom-check\ninfo:\n  name: Custom\n  severity: info\n  tags: http\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}']\n""")
    digest = app._nuclei_hash(path)
    (meta / "custom-check.json").write_text(json.dumps({"sha256": digest, "approved": True, "enabled": True}))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    assert app.select_nuclei_templates(["custom"])["selected"]
    path.write_text(path.read_text() + "\n# changed\n")
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    assert not app.select_nuclei_templates(["custom"])["selected"]


def test_jsonl_parser_deduplicates_and_handles_malformed(tmp_path):
    output = tmp_path / "web.jsonl"
    row = {"template-id": "test-xss", "type": "http", "host": "https://example.test", "matched-at": "https://example.test/a", "matcher-name": "reflected", "info": {"name": "XSS", "severity": "medium", "tags": ["xss"]}}
    output.write_text(json.dumps(row) + "\nnot-json\n" + json.dumps(row) + "\n")
    findings, malformed = app._nuclei_findings_from_jsonl(str(output), "web")
    assert len(findings) == 1
    assert malformed == 1
    assert findings[0]["status"] == "potential finding"


def test_jsonl_parser_groups_missing_headers_and_preserves_each_observation(tmp_path):
    output = tmp_path / "headers.jsonl"
    base = {"template-id": "http-missing-security-headers", "type": "http", "host": "http://10.0.0.1/", "matched-at": "http://10.0.0.1/", "matcher-name": "missing-header", "info": {"name": "HTTP Missing Security Headers", "severity": "info"}}
    rows = [dict(base, **{"extracted-results": ["x-frame-options"]}), dict(base, **{"extracted-results": ["x-frame-options"]}), dict(base, **{"extracted-results": ["content-security-policy"]})]
    output.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
    findings, malformed = app._nuclei_findings_from_jsonl(str(output), "basic")
    assert malformed == 0
    assert len(findings) == 1
    assert findings[0]["occurrences"] == 3
    assert {x for x in findings[0]["extracted_results"]} == {"x-frame-options", "content-security-policy"}
    assert len(findings[0]["details"]) == 3


def test_nuclei_execution_evidence_explains_signed_template_count():
    evidence = app._nuclei_execution_evidence([
        "[INF] Executing 5 signed templates from projectdiscovery/nuclei-templates",
        "[INF] Templates loaded for current scan: 2056",
        "[WRN] Found 2 templates with runtime error",
    ])
    assert evidence == {"signed_templates_reported": 5, "templates_loaded_reported": 2056, "runtime_errors": 2}


def test_cve_selection_requires_specific_prerequisites_not_nginx_presence(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "ingress.yaml", """id: CVE-2025-1974-k8s
info: {name: ingress, severity: critical, tags: [cve, nginx]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    write_template(official, "php.yaml", """id: CVE-2019-11043
info: {name: php, severity: critical, tags: [cve, nginx]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selection = app.select_nuclei_templates(["cve"], ["nginx"])
    assert selection["selected"] == []
    assert all("insufficient" in x["reason"] for x in selection["skipped"])


def test_cve_selection_marks_verified_version_evidence_confirmed(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "jquery.yaml", """id: CVE-2021-20086
info: {name: jquery, severity: high, tags: [cve, jquery]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selected = app.select_nuclei_templates(["cve"], [{"tech": ["jquery:3.4.1"], "version": "3.4.1"}])["selected"]
    assert selected[0]["applicability"] == "confirmed"


def test_http_200_without_httpx_technology_is_generic_evidence_only():
    evidence = app._nuclei_technology_evidence([{"generic_http": {"status_code": 200}, "source": "httpx"}])
    assert evidence["technologies"] == set()
    assert evidence["generic_http"] == [{"status_code": 200}]


def test_juice_shop_response_preserves_inferred_html_evidence_without_version():
    row = {"url": "http://juice-shop:3000", "status_code": 200, "title": "OWASP Juice Shop", "body_preview": '<app-root></app-root><script src="runtime.js"></script>'}
    evidence = app._nuclei_httpx_evidence_row(row)
    assert "owasp juice shop" in evidence["inferred"]
    assert "angular" in evidence["inferred"]
    assert evidence["generic_http"]["status_code"] == 200
    assert evidence["versions"] == {}
    assert any(item["source"] == "html" for item in evidence["provenance"])


def test_generic_http_server_response_does_not_create_technology():
    row = {"url": "http://example.test", "status_code": 200, "content_type": "text/html", "body_preview": "<html><body>hello</body></html>"}
    evidence = app._nuclei_httpx_evidence_row(row)
    assert evidence["confirmed"] == []
    assert evidence["inferred"] == []
    assert evidence["versions"] == {}


def test_known_header_product_version_has_header_provenance():
    row = {"status_code": 200, "header": {"X-Powered-By": "Express/4.18.2"}}
    evidence = app._nuclei_httpx_evidence_row(row)
    assert evidence["confirmed"] == ["express"]
    assert evidence["versions"] == {"express": "4.18.2"}
    assert evidence["provenance"][0]["source"] == "response_header"


def test_missing_and_malformed_httpx_metadata_are_safe():
    assert app._nuclei_httpx_evidence_row(None) is None
    assert app._nuclei_httpx_evidence_row({"status_code": 200})["generic_http"] == {"status_code": 200}


def test_httpx_explicit_product_version_and_cpe_are_preserved():
    evidence = app._nuclei_technology_evidence([{"tech": ["express"], "version": "4.18.2", "cpes": ["cpe:2.3:a:expressjs:express:4.18.2:*:*:*:*:node.js:*:*"]}])
    assert evidence["technologies"] == {"express"}
    assert evidence["versions"] == {"express": "4.18.2"}
    assert "cpe:2.3:a:expressjs:express:4.18.2:*:*:*:*:node.js:*:*" in evidence["cpes"]


def test_cve_metadata_cpe_requires_matching_target_cpe(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    cpe = "cpe:2.3:a:expressjs:express:4.18.2:*:*:*:*:node.js:*:*"
    write_template(official, "express.yaml", f"""id: CVE-2024-1234
info:
  name: Express CVE
  severity: high
  tags: [cve, express]
  metadata:
    cpe: {cpe}
http: [{{method: GET, path: ['{{{{BaseURL}}}}']}}]
""")
    assert app.select_nuclei_templates(["cve"], [{"tech": ["express"], "version": "4.18.2"}])["selected"] == []
    selected = app.select_nuclei_templates(["cve"], [{"tech": ["express"], "cpes": [cpe]}])["selected"]
    assert selected[0]["applicability"] == "confirmed"


def test_cve_template_with_mismatched_technology_is_skipped(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "apache.yaml", """id: CVE-2024-1235
info: {name: Apache CVE, severity: high, tags: [cve, apache]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selection = app.select_nuclei_templates(["cve"], ["nginx"])
    assert selection["selected"] == []
    assert "prerequisites" in selection["skipped"][0]["reason"]


def test_cloud_cve_is_not_selected_without_cloud_evidence(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "azure.yaml", """id: CVE-2024-1236
info: {name: Azure issue, severity: high, tags: [cve, azure, cloud]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selection = app.select_nuclei_templates(["cve"], [])
    assert selection["selected"] == []
    assert selection["cve_candidate_count"] == 1


def test_template_missing_required_metadata_is_not_treated_as_cve(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official, "looks-like-cve.yaml", """id: generic-check
info: {name: Generic check, severity: low, tags: [http]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selection = app.select_nuclei_templates(["cve"], ["http"])
    assert selection["selected"] == []
    assert selection["cve_candidate_count"] == 0


def test_web_policy_discovers_safe_http_vulnerability_template(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    (official / "http" / "vulnerabilities").mkdir(parents=True); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    write_template(official / "http" / "vulnerabilities", "new-web-check.yaml", """id: new-web-check
info: {name: web check, severity: medium, tags: [http, vulnerability]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selected = app.select_nuclei_templates(["web"])["selected"]
    assert [x["id"] for x in selected] == ["new-web-check"]


def test_web_selection_ranks_evidence_and_excludes_irrelevant_templates(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    web = official / "vulnerabilities"; web.mkdir()
    write_template(web, "headers.yaml", """id: http-security-headers
info: {name: headers, severity: low, tags: [http, misconfig]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    write_template(web, "angular.yaml", """id: angular-safe-check
info: {name: angular, severity: medium, tags: [http, angular]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    write_template(web, "cloud.yaml", """id: cloud-check
info: {name: cloud, severity: high, tags: [http, cloud, azure]}
http: [{method: GET, path: ['{{BaseURL}}']}]
""")
    selection = app.select_nuclei_templates(["web"], [{"inferred": ["angular"]}], web_budget=2)
    assert [item["id"] for item in selection["selected"]] == ["http-security-headers", "angular-safe-check"]
    assert any(item["id"] == "cloud-check" and "unrelated" in item["reason"] for item in selection["skipped"])


def test_web_budget_is_explicit_and_profiles_have_increasing_limits(tmp_path, monkeypatch):
    official = tmp_path / "official"; custom = tmp_path / "custom"; meta = tmp_path / "meta"
    official.mkdir(); custom.mkdir(); meta.mkdir()
    monkeypatch.setattr(app, "NUCLEI_OFFICIAL_TEMPLATES_DIR", str(official))
    monkeypatch.setattr(app, "NUCLEI_CUSTOM_TEMPLATES_DIR", str(custom))
    monkeypatch.setattr(app, "NUCLEI_METADATA_DIR", str(meta))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    for name in ("http-security-headers", "http-methods", "http-cors"):
        write_template(official, f"{name}.yaml", f"""id: {name}
info: {{name: {name}, severity: low, tags: [http, misconfig]}}
http: [{{method: GET, path: ['{{{{BaseURL}}}}']}}]
""")
    selection = app.select_nuclei_templates(["web"], [], web_budget=2)
    assert len(selection["selected"]) == 2
    assert len(selection["budget_excluded"]) == 1
    assert app.NUCLEI_PROFILES["web_quick"]["web_budget"] < app.NUCLEI_PROFILES["web"]["web_budget"] < app.NUCLEI_PROFILES["web_thorough"]["web_budget"]


def test_web_timeout_preserves_partial_finding_artifact(tmp_path):
    output = tmp_path / "web.jsonl"
    output.write_text(json.dumps({"template-id": "swagger", "matched-at": "http://juice-shop:3000/api-docs/swagger.json", "info": {"name": "Swagger", "severity": "info"}}) + "\n")
    findings, malformed = app._nuclei_findings_from_jsonl(str(output), "web")
    assert malformed == 0 and len(findings) == 1
    assert findings[0]["template_id"] == "swagger"


def test_execution_mismatch_retains_missing_template_diagnostics():
    chosen = [{"id": "CVE-2025-24514", "path": "/templates/CVE-2025-24514.yaml"}, {"id": "other", "path": "/templates/other.yaml"}]
    evidence = app._nuclei_execution_evidence([
        "Executing 1 signed templates from projectdiscovery/nuclei-templates",
        "Templates loaded for current scan: 1",
        "[ERR] failed to load template CVE-2025-24514.yaml: unsupported request",
    ])
    assert app._nuclei_missing_templates(chosen, evidence)[0]["id"] == "CVE-2025-24514"


def test_execution_accounting_is_verified_only_when_every_selected_template_matches():
    chosen = [{"id": "one"}, {"id": "two"}]
    findings = [{"template_id": "one"}, {"template_id": "two"}]
    accounting = app._nuclei_execution_accounting(chosen, findings, {}, 0)
    assert accounting["status"] == "VERIFIED"
    assert accounting["actually_executed"] == 2
    assert accounting["verified_template_ids"] == ["one", "two"]


def test_execution_accounting_reports_unknown_for_successful_no_match_scan():
    accounting = app._nuclei_execution_accounting([{"id": "one"}], [], {"templates_loaded_reported": 1}, 0)
    assert accounting["status"] == "UNKNOWN"
    assert accounting["actually_executed"] == "UNKNOWN"
    assert accounting["verified_executed"] == 0


def test_execution_accounting_reports_failed_process_without_inventing_execution():
    accounting = app._nuclei_execution_accounting([{"id": "one"}], [{"template_id": "one"}], {}, 2)
    assert accounting["status"] == "FAILED"
    assert accounting["actually_executed"] == "UNKNOWN"


def test_execution_accounting_reports_partial_match_and_unverified_templates():
    accounting = app._nuclei_execution_accounting([{"id": "one"}, {"id": "two"}], [{"template_id": "one"}], {}, 0)
    assert accounting["status"] == "PARTIAL"
    assert accounting["actually_executed"] == "UNKNOWN"
    assert accounting["verified_executed"] == 1
    assert accounting["unverified_template_ids"] == ["two"]


def test_frontend_does_not_present_loaded_count_as_execution_proof():
    source = (Path(__file__).parent / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "loaded (not execution proof)" in source
    assert "execution_status || 'UNKNOWN'" in source


def test_command_is_argument_array_and_safe_defaults(tmp_path):
    command = app._nuclei_command(str(tmp_path / "targets.txt"), ["/safe/template.yaml"], str(tmp_path / "out.jsonl"), {"rate_limit": 5, "concurrency": 5, "bulk_size": 5, "timeout": 8, "retries": 1})
    assert command[0] == app.NUCLEI_BINARY
    assert "-jsonl" in command and "-omit-raw" in command and "-no-interactsh" in command
    assert all(isinstance(part, str) for part in command)


def test_profile_and_authentication(client=None):
    client = app.app.test_client()
    old = os.environ.get("SCANNER_API_TOKEN")
    os.environ["SCANNER_API_TOKEN"] = "test-token"
    try:
        assert client.get("/api/nuclei/profiles").status_code == 401
        response = client.get("/api/nuclei/profiles", headers={"Authorization": "Bearer test-token"})
        assert response.status_code == 200
        assert "full" in response.get_json()["profiles"]
    finally:
        if old is None:
            os.environ.pop("SCANNER_API_TOKEN", None)
        else:
            os.environ["SCANNER_API_TOKEN"] = old


def test_nuclei_job_stream_requires_bearer_authentication():
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "https://example.test", target_type="web")
    app.set_job_status(job_id, "completed", {"targets": ["https://example.test"]})
    old = os.environ.get("SCANNER_API_TOKEN")
    os.environ["SCANNER_API_TOKEN"] = "test-token"
    try:
        with app.app.test_client() as client:
            assert client.get(f"/api/jobs/{job_id}/stream").status_code == 401
            response = client.get(f"/api/jobs/{job_id}/stream", headers={"Authorization": "Bearer test-token"})
            assert response.status_code == 200
            assert '"done": true' in response.get_data(as_text=True)
    finally:
        if old is None:
            os.environ.pop("SCANNER_API_TOKEN", None)
        else:
            os.environ["SCANNER_API_TOKEN"] = old


def test_streaming_existing_nuclei_job_does_not_create_another_job(monkeypatch):
    with app.jobs_lock:
        app.jobs.clear()
    old = os.environ.get("SCANNER_API_TOKEN")
    os.environ["SCANNER_API_TOKEN"] = "test-token"
    try:
        with patch.object(app.shutil, "which", return_value="/usr/bin/nuclei"), \
             patch.object(app.scan_executor, "submit") as submit, \
             app.app.test_client() as client:
            response = client.post("/api/nuclei/scan", json={"targets": ["https://example.test"], "profile": "full", "authorized": True}, headers={"Authorization": "Bearer test-token"})
            assert response.status_code == 200
            job_id = response.get_json()["job_id"]
            assert submit.call_count == 1
            app.set_job_status(job_id, "completed", {})
            stream = client.get(f"/api/jobs/{job_id}/stream", headers={"Authorization": "Bearer test-token"})
            assert stream.status_code == 200
            assert submit.call_count == 1
    finally:
        if old is None:
            os.environ.pop("SCANNER_API_TOKEN", None)
        else:
            os.environ["SCANNER_API_TOKEN"] = old


def test_nuclei_cancel_uses_job_manager_and_preserves_terminal_status():
    with app.jobs_lock:
        app.jobs.clear()
    job_id = app.new_job("nuclei", "https://example.test", target_type="web")
    with app.jobs_lock:
        app.jobs[job_id]["status"] = "running"
        app.jobs[job_id]["pid"] = 12345
    old = os.environ.get("SCANNER_API_TOKEN")
    os.environ["SCANNER_API_TOKEN"] = "test-token"
    try:
        with patch.object(app, "terminate_process_group") as terminate, app.app.test_client() as client:
            response = client.post(f"/api/nuclei/cancel/{job_id}", headers={"Authorization": "Bearer test-token"})
            assert response.status_code == 200
            assert response.get_json()["status"] == "CANCELLED"
            terminate.assert_called_once_with(12345, job_id, reason="user_cancellation")
            status = client.get(f"/api/jobs/{job_id}/status", headers={"Authorization": "Bearer test-token"})
            assert status.get_json()["status"] == "CANCELLED"
    finally:
        if old is None:
            os.environ.pop("SCANNER_API_TOKEN", None)
        else:
            os.environ["SCANNER_API_TOKEN"] = old


def test_nuclei_frontend_uses_shared_authenticated_stream_and_recovers():
    source = (Path(__file__).parent / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "window.EventSource = AuthEventSource" in source
    assert "function createAuthenticatedJobStream(url)" in source
    assert "new window.EventSource(url)" in source
    assert "Authenticated SSE helper is unavailable." in source
    assert "new AuthEventSource" not in source
    assert "function attachNucleiStream(jobId)" in source
    assert "fetch(`/api/jobs/${jobId}/status`)" in source
    assert "function recoverNucleiStream(jobId, error)" in source
    # Stream attachment must not include the scan-creation endpoint; reconnects
    # always use the job id already returned by /api/nuclei/scan.
    attach = source[source.index("function attachNucleiStream(jobId)"):source.index("function finishNuclei(status, result)")]
    assert "/api/nuclei/scan" not in attach


@pytest.fixture
def approval_catalog(tmp_path, monkeypatch):
    for name in ("OFFICIAL_TEMPLATES", "CUSTOM_TEMPLATES", "METADATA"):
        root = tmp_path / name
        root.mkdir()
        monkeypatch.setattr(app, f"NUCLEI_{name}_DIR", str(root))
    monkeypatch.setattr(app, "_nuclei_inventory_cache", {"items": [], "loaded_at": 0})
    monkeypatch.setattr(app.shutil, "which", lambda _: None)
    monkeypatch.setenv("SCANNER_API_TOKEN", "fixture-token")
    path = write_template(tmp_path / "CUSTOM_TEMPLATES", "sample.yaml",
                          "id: sample\ninfo: {name: Sample, tags: http}\nhttp: []\n")
    record = tmp_path / "METADATA" / "sample.json"
    decision = dict(id="sample", sha256=app._nuclei_hash(path), approved=True, enabled=True)
    with app.app.test_client() as client:
        client.environ_base["HTTP_AUTHORIZATION"] = "Bearer fixture-token"
        yield client, path, record, decision


@pytest.mark.parametrize("case,expected", [
    ("explicit", "approved"), ("legacy", "approved"), ("rejected", "not_approved"),
    ("disabled", "disabled"), ("absent", "unavailable"), ("missing_flag", "invalid"),
    ("string", "invalid"), ("numeric", "invalid"), ("other_id", "invalid"),
    ("wrong_hash", "not_approved"), ("unsafe", "invalid"), ("duplicate", "invalid"),
    ("array", "invalid"), ("malformed", "invalid"),
])
def test_approval_catalog_policy(approval_catalog, case, expected):
    client, path, record, decision = approval_catalog
    if case == "legacy":
        del decision["id"]
    elif case == "missing_flag":
        del decision["approved"]
    elif case == "unsafe":
        path.write_text(path.read_text().replace("tags: http", "tags: fuzz"))
        decision["sha256"] = app._nuclei_hash(path)
    decision.update({
        "rejected": {"approved": False}, "disabled": {"enabled": False},
        "string": {"approved": "false"}, "numeric": {"enabled": 1},
        "other_id": {"id": "other"}, "wrong_hash": {"sha256": "0" * 64},
    }.get(case, {}))
    if case != "absent":
        raw = json.dumps(decision)
        record.write_text({"array": "[]", "malformed": "/private/secret",
                           "duplicate": '{"approved":false,' + raw[1:]}.get(case, raw))
    response = client.get("/api/nuclei/templates")
    assert response.status_code == 200 and response.cache_control.no_store
    row, = response.json["templates"]
    assert "path" not in row and "/private/secret" not in response.text
    assert row["approval_status"] == expected
    assert app._nuclei_policy(row, "custom")[0] is (expected == "approved")
    assert client.get("/api/nuclei/status").json["custom_approved_count"] == int(expected == "approved")


def test_approval_refresh_and_revocation(approval_catalog):
    client, path, record, decision = approval_catalog
    def status():
        return client.get("/api/nuclei/templates").json["templates"][0]["approval_status"]
    record.write_text(json.dumps(decision))
    assert status() == "approved"
    record.write_text(json.dumps(dict(decision, approved=False)))
    assert status() == "not_approved"
    record.write_text(json.dumps(decision))
    assert status() == "approved"
    path.write_text(path.read_text() + "# changed\n")
    assert status() == "not_approved"
    record.unlink()
    assert status() == "unavailable"
    assert client.post("/api/nuclei/templates/approve", json={"id": "sample"}).status_code == 200
    assert status() == "disabled"
    assert client.post("/api/nuclei/templates/reject", json={"id": "sample"}).status_code == 200
    assert status() == "not_approved"


def test_approval_access_and_invalid_record(approval_catalog):
    client, _, record, decision = approval_catalog
    record.write_text(json.dumps(dict(decision, approved="false")))
    original = record.read_bytes()
    assert client.post("/api/nuclei/templates/approve", json={"id": "sample"}).status_code == 400
    with app.app.test_client() as anonymous:
        for endpoint in ("templates", "status"):
            assert anonymous.get("/api/nuclei/" + endpoint).status_code == 401
        assert anonymous.post("/api/nuclei/templates/approve", json={"id": "sample"}).status_code == 401
    assert record.read_bytes() == original


def test_approval_duplicate_ids_denied(approval_catalog):
    client, path, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    path.with_name("second.yaml").write_bytes(path.read_bytes())
    rows = client.get("/api/nuclei/templates").json["templates"]
    assert len(rows) == 2 and all(row["approval_status"] == "invalid" for row in rows)
    assert client.post("/api/nuclei/templates/approve", json={"id": "sample"}).status_code == 400


def test_approval_dashboard_refresh():
    import shutil
    import subprocess
    if not shutil.which("node"):
        pytest.skip("Node required for dashboard component test")
    js = Path(__file__).parent.joinpath("static/js/app.js").read_text()
    component = js[js.index("let catalogRequest"):js.index("async function nucleiTemplateAction")]
    subprocess.run(["node", "-e", component + """
      const assert = require('node:assert/strict');
      function element() {
        return {children:[], setAttribute(){},addEventListener(){},
          replaceChildren(){this.children=[]},append(...args){this.children.push(...args)},
          set innerHTML(value){throw Error('unsafe HTML')}};
      }
      const list=element(), status=element(), pending=[];
      const document={createElement:element,getElementById:id=>id.endsWith('list')?list:status};
      const fetch=()=>new Promise(resolve=>pending.push(resolve));
      const hash='a'.repeat(64);
      const row={id:'fixture',name:'<img src=x>',source:'custom',sha256:hash,approval_hash:hash,
        approved:true,enabled:true,unsafe_reason:null,approval_status:'approved'};
      function reply(index, change){
        pending.splice(index,1)[0]({ok:true,json:async()=>({templates:[{...row,...change}]})});
      }
      (async()=>{
        for(const change of [{approval_status:undefined},{approved:'true'},{enabled:false},
          {approval_hash:null},{unsafe_reason:'blocked'},{approval_issue:'invalid'}]){
          assert.notEqual(customApprovalState({...row,...change}),'approved');
        }
        for(let i=0;i<2;i++){
          const done=loadNucleiTemplates();reply(0,{});await done;
          assert.equal(list.children.length,1);
          assert.match(status.textContent,/approved custom: 1/);
        }
        const slow=loadNucleiTemplates(), current=loadNucleiTemplates();
        assert.equal(list.children.length,0);
        reply(1,{approved:false,approval_status:'not_approved'});await current;
        reply(0,{});await slow;
        assert.match(status.textContent,/approved custom: 0/);
        assert(list.children[0].children.includes('Not approved'));
        const failed=loadNucleiTemplates();
        pending.shift()({ok:false,json:async()=>({error:'/private/secret'})});await failed;
        assert.equal(list.children.length,0);
        assert.match(status.textContent,/Approval unavailable/);
        assert.doesNotMatch(status.textContent,/secret/);
      })().catch(error=>{console.error(error);process.exitCode=1});
    """],check=True)


def test_approval_unreadable_then_restored(approval_catalog):
    client, _, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    original_open = open

    def restricted(path, *args, **kwargs):
        if Path(path) == record:
            raise PermissionError("/private/secret")
        return original_open(path, *args, **kwargs)

    with patch.object(app, "open", restricted, create=True):
        response = client.get("/api/nuclei/templates")
        assert response.json["templates"][0]["approval_status"] == "unavailable"
        assert "secret" not in response.text
        assert client.post("/api/nuclei/templates/approve", json={"id": "sample"}).status_code == 400
    assert client.get("/api/nuclei/templates").json["templates"][0]["approval_status"] == "approved"


def _preview_custom_ids(client):
    response = client.post("/api/nuclei/templates/preview", json={"profile": "custom"})
    assert response.status_code == 200
    return [row["id"] for row in response.json["selected"]]


@pytest.mark.parametrize("change", [
    "revoke", "disable", "remove", "malformed", "wrong_id", "wrong_type",
    "duplicate_field", "changed_content", "unreadable",
])
def test_approval_freshness_without_dashboard(approval_catalog, change):
    client, path, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    assert _preview_custom_ids(client) == ["sample"]

    if change == "remove":
        record.unlink()
    elif change == "changed_content":
        path.write_text(path.read_text().replace("Sample", "Edited"))
    elif change == "malformed":
        record.write_text('{"approved":')
    elif change == "duplicate_field":
        record.write_text('{"approved":false,' + json.dumps(decision)[1:])
    elif change == "unreadable":
        original_open = open

        def restricted(filename, *args, **kwargs):
            if Path(filename) == record:
                raise PermissionError("temporary fixture failure")
            return original_open(filename, *args, **kwargs)

        with patch.object(app, "open", restricted, create=True):
            assert _preview_custom_ids(client) == []
        assert _preview_custom_ids(client) == ["sample"]
        return
    else:
        update = {"revoke": {"approved": False}, "disable": {"enabled": False},
                  "wrong_id": {"id": "other"}, "wrong_type": {"approved": "false"}}[change]
        record.write_text(json.dumps({**decision, **update}))

    assert _preview_custom_ids(client) == []
    record.write_text(json.dumps(dict(decision, sha256=app._nuclei_hash(path))))
    assert _preview_custom_ids(client) == ["sample"]


def _reject_fixture_in_process(root):
    """Use a separate Flask application and inventory cache over shared fixture files."""
    os.environ["SCANNER_API_TOKEN"] = "fixture-token"
    app.NUCLEI_OFFICIAL_TEMPLATES_DIR = str(root / "OFFICIAL_TEMPLATES")
    app.NUCLEI_CUSTOM_TEMPLATES_DIR = str(root / "CUSTOM_TEMPLATES")
    app.NUCLEI_METADATA_DIR = str(root / "METADATA")
    with app.app.test_client() as client:
        response = client.post("/api/nuclei/templates/reject", json={"id": "sample"},
                               headers={"Authorization": "Bearer fixture-token"})
        assert response.status_code == 200 and response.json["ok"] is True


def test_approval_freshness_across_processes(approval_catalog, tmp_path):
    import multiprocessing

    client, _, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    assert _preview_custom_ids(client) == ["sample"]
    writer = multiprocessing.get_context("spawn").Process(target=_reject_fixture_in_process, args=(tmp_path,))
    writer.start()
    writer.join(timeout=20)
    if writer.is_alive():
        writer.terminate()
        writer.join()
        pytest.fail("Fixture administrative action timed out")
    assert writer.exitcode == 0
    assert json.loads(record.read_text())["approved"] is False
    assert _preview_custom_ids(client) == []


def test_approval_freshness_reuses_official_inventory(approval_catalog):
    client, _, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    write_template(Path(app.NUCLEI_OFFICIAL_TEMPLATES_DIR), "official.yaml",
                   "id: official\ninfo: {name: Official}\nhttp: []\n")
    with patch.object(app, "_nuclei_item_from_yaml", wraps=app._nuclei_item_from_yaml) as read:
        assert _preview_custom_ids(client) == ["sample"]
        read.reset_mock()
        app.select_nuclei_templates(["basic"])
        read.assert_not_called()
        record.write_text(json.dumps(dict(decision, enabled=False)))
        assert not app.select_nuclei_templates(["basic", "custom"])["selected"]
        assert [call.args[1] for call in read.call_args_list] == ["custom"]


def _assert_public_response(response):
    wire = response.get_data(as_text=True) + str(response.headers)
    for private in ("PRIVATE_SENTINEL", "fixture-token", "/private/", "SCANNER_API_TOKEN",
                    "PermissionError", "RuntimeError", "Traceback", "ENV_SENTINEL"):
        assert private not in wire


def test_configuration_public_catalog_preview_and_upload(approval_catalog, monkeypatch):
    client, path, record, decision = approval_catalog
    monkeypatch.setenv("PRIVATE_TEST_VALUE", "ENV_SENTINEL")
    payload = b"""id: sample
info:
  name: Sample
  description: /private/PRIVATE_SENTINEL
  author: fixture-token
  metadata: {internal: [ENV_SENTINEL]}
http: []
"""
    uploaded = client.post("/api/nuclei/templates/upload",
                           data={"template": (io.BytesIO(payload), path.name)})
    assert uploaded.status_code == 201
    record.write_text(json.dumps(dict(decision, sha256=app._nuclei_hash(path))))
    listing = client.get("/api/nuclei/templates")
    preview = client.post("/api/nuclei/templates/preview",
                          json={"profile": "custom", "technologies": ["PRIVATE_SENTINEL"]})
    assert listing.json["templates"][0]["approval_status"] == "approved"
    assert preview.json["selected"][0]["id"] == "sample"
    for response in (uploaded, listing, preview):
        assert str(path.parent) not in response.text
        _assert_public_response(response)


def test_configuration_public_status_and_validation(approval_catalog, monkeypatch):
    client, _, _, _ = approval_catalog
    monkeypatch.setattr(app.shutil, "which", lambda _: "/private/tool")
    output = "Traceback /private/tool SCANNER_API_TOKEN=fixture-token"
    with patch.object(app.subprocess, "check_output", return_value=output), patch.object(
            app, "nuclei_template_provenance", return_value={"ref": "/private/ref", "commit": "ENV_SENTINEL"}):
        response = client.get("/api/nuclei/status")
        assert response.status_code == 200
        _assert_public_response(response)
    with patch.object(app.subprocess, "run") as run:
        run.return_value.returncode = 1
        run.return_value.stdout = output
        response = client.post("/api/nuclei/templates/validate", json={"id": "sample"})
        assert response.json["valid"] is False
        _assert_public_response(response)
        run.side_effect = PermissionError(output)
        response = client.post("/api/nuclei/templates/validate", json={"id": "sample"})
        assert response.status_code == 503
        _assert_public_response(response)


def test_configuration_catalog_exception_redaction(approval_catalog, caplog):
    client, _, _, _ = approval_catalog
    with patch.object(app, "nuclei_template_inventory", side_effect=RuntimeError("PRIVATE_SENTINEL")):
        response = client.get("/api/nuclei/templates")
    assert response.status_code == 500 and set(response.json) == {"error"}
    _assert_public_response(response)
    assert "PRIVATE_SENTINEL" not in caplog.text


@pytest.mark.parametrize("body", [
    b"", b"{", b"null", b"[]", b'["PRIVATE_SENTINEL"]', b'"sample"', b"42", b"false", b"{}",
    b'{"id":123}', b'{"id":false}', b'{"id":" "}', b'{"id":[]}', b'{"id":null}',
    b'{"id":"sample","approved":"false"}', b'{"id":"sample","enabled":1}',
    b'{"id":"sample","approved":false}', b'{"id":"sample","action":"reject"}',
    b'{"id":"sample","id":"sample"}', br'{"id":"other","\u0069d":"sample"}',
    b'{"id":"sample","extra":{"x":true,"x":false}}', b'{"id":"../private/PRIVATE_SENTINEL"}',
])
def test_administrative_request_rejected(approval_catalog, body):
    client, path, record, decision = approval_catalog
    record.write_text(json.dumps(dict(decision, approved=False)))
    before = path.read_bytes(), record.read_bytes()
    with patch.object(app, "nuclei_template_inventory", wraps=app.nuclei_template_inventory) as inventory:
        response = client.post("/api/nuclei/templates/approve", data=body, content_type="application/json")
    assert response.status_code == 400
    assert set(response.json) == {"error"} and response.json["error"]
    _assert_public_response(response)
    assert (path.read_bytes(), record.read_bytes()) == before
    inventory.assert_not_called()


@pytest.mark.parametrize("action,media,body,expected", [
    ("approve", None, None, 400), ("approve", "text/plain", b'{"id":"sample"}', 415),
    ("unknown", "application/json", b'{"id":"sample"}', 400),
    ("approve", "application/json", b'{"id":"missing"}', 404),
    ("validate", "application/json", b'["PRIVATE_SENTINEL"]', 400),
    ("preview", "application/json", b'{"profile":1}', 400),
    ("preview", "application/json", b'{"profile":"custom","profile":"full"}', 400),
    ("update", "application/json", b'{"enabled":false}', 400),
])
def test_administrative_request_contract(approval_catalog, action, media, body, expected):
    client, path, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    before = path.read_bytes(), record.read_bytes()
    url = "/api/nuclei/templates/" + action
    with patch.object(app.subprocess, "run") as execute:
        response = client.post(url, data=body, content_type=media)
        execute.assert_not_called()
    assert response.status_code == expected and set(response.json) == {"error"}
    _assert_public_response(response)
    denied = app.app.test_client().post(url, data=body, content_type=media)
    assert denied.status_code == 401 and denied.json == {"error": "Unauthorized"}
    _assert_public_response(denied)
    assert (path.read_bytes(), record.read_bytes()) == before


def test_administrative_request_write_failure(approval_catalog):
    client, path, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    before = path.read_bytes(), record.read_bytes()
    with patch.object(app.os, "replace", side_effect=OSError("/private/PRIVATE_SENTINEL")):
        response = client.post("/api/nuclei/templates/reject", json={"id": "sample"})
    assert response.status_code == 500 and set(response.json) == {"error"}
    _assert_public_response(response)
    assert (path.read_bytes(), record.read_bytes()) == before
    assert list(record.parent.iterdir()) == [record]


def test_administrative_rejected_upload_preserves_existing_files(approval_catalog):
    client, path, record, decision = approval_catalog
    record.write_text(json.dumps(decision))
    before = path.read_bytes(), record.read_bytes()
    rejected = b"id: sample\ninfo: {name: PRIVATE_SENTINEL, tags: fuzz}\nhttp: []\n"
    response = client.post("/api/nuclei/templates/upload",
                           data={"template": (io.BytesIO(rejected), path.name)})
    assert response.status_code == 400
    _assert_public_response(response)
    assert list(path.parent.iterdir()) == [path]
    assert (path.read_bytes(), record.read_bytes()) == before


def test_configuration_update_failure_does_not_echo_diagnostics(approval_catalog, caplog):
    client, _, _, _ = approval_catalog
    with patch.object(app.subprocess, "run", side_effect=OSError("/private/PRIVATE_SENTINEL")) as command:
        response = client.post("/api/nuclei/templates/update")
        command.assert_called_once()
    assert response.status_code == 502 and set(response.json) == {"error"}
    _assert_public_response(response)
    assert "PRIVATE_SENTINEL" not in caplog.text


def test_configuration_upload_frontend_safe_message():
    import shutil
    import subprocess
    if not shutil.which("node"):
        pytest.skip("Node required for dashboard component test")
    js = Path(__file__).parent.joinpath("static/js/app.js").read_text()
    component = js[js.index("function uploadNucleiTemplate"):js.index("let catalogRequest")]
    subprocess.run(["node", "-e", component + """
      const assert = require('node:assert/strict');
      const document = {getElementById:()=>({files:['fixture']})};
      class FormData { append(){} }
      const fetch = async()=>({ok:false,json:async()=>({error:'/private/PRIVATE_SENTINEL'})});
      const messages = [];
      const toast = (text,error)=>messages.push([text,error]);
      uploadNucleiTemplate();
      setImmediate(()=>{
        assert.equal(messages.length,1);
        assert.equal(messages[0][1],true);
        assert.match(messages[0][0],/Upload failed/);
        assert.doesNotMatch(messages[0][0],/private|PRIVATE_SENTINEL/);
      });
    """], check=True)
