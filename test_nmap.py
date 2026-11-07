#!/usr/bin/env python3
"""Focused Nmap integration tests; no external targets or real scans."""
import json
import io
import os
import tempfile
import sys
import types
from unittest.mock import patch

os.environ["SCANNER_API_TOKEN"] = "test-token"

cors = types.ModuleType("flask_cors")
cors.CORS = lambda *args, **kwargs: None
sys.modules.setdefault("flask_cors", cors)

import app as scanner

AUTH = {"Authorization": "Bearer test-token", "Content-Type": "application/json"}


SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun version="7.95">
 <host><status state="up"/><address addr="10.10.10.10" addrtype="ipv4"/>
  <hostnames><hostname name="target.local"/></hostnames>
  <ports>
   <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/><script id="ssh-hostkey" output="2048 SHA256:abc"><table key="keys"><elem key="type">rsa</elem></table></script></port>
   <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25" extrainfo="TLS" ><cpe>cpe:/a:nginx:nginx:1.25</cpe></service></port>
  </ports>
  <os><osmatch name="Linux"/></os>
 </host>
 <runstats><finished elapsed="1.23"/></runstats>
</nmaprun>"""

NO_MATCH_XML = """<?xml version="1.0"?>
<nmaprun version="7.95"><host><status state="up"/><address addr="10.10.10.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="25"><state state="open"/><service name="smtp" product="Postfix" version="3"/></port>
</ports></host><runstats><finished elapsed="0.10"/></runstats></nmaprun>"""

FILTERED_XML = """<?xml version="1.0"?>
<nmaprun version="7.95"><host><status state="up" reason="user-set"/><address addr="10.10.10.10" addrtype="ipv4"/><ports>
<extraports state="filtered" count="33"><extrareasons reason="no-response" count="33"/></extraports>
</ports></host><runstats><finished elapsed="9.17"/></runstats></nmaprun>"""


def test_xml_parser_handles_services_scripts_and_nested_tables():
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as handle:
        handle.write(SAMPLE_XML)
        path = handle.name
    try:
        result = scanner.parse_nmap_xml(path)
    finally:
        os.unlink(path)
    host = result["hosts"][0]
    assert host["ip"] == "10.10.10.10"
    assert host["ports"][1]["version"] == "1.25"
    assert host["ports"][1]["cpe"] == ["cpe:/a:nginx:nginx:1.25"]
    assert host["nse"][0]["table"]["keys"]["type"] == "rsa"
    assert host["nse"][0]["classification"] == "informational observation"
    assert result["scan_duration"] == "1.23"


def test_xml_parser_rejects_malformed_xml():
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as handle:
        handle.write("<nmaprun>")
        path = handle.name
    try:
        try:
            scanner.parse_nmap_xml(path)
            assert False, "malformed XML should fail"
        except ValueError:
            pass
    finally:
        os.unlink(path)


def test_xml_parser_reports_filtered_zero_open_ports_and_inconclusive_pn_host():
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as handle:
        handle.write(FILTERED_XML)
        path = handle.name
    try:
        result = scanner.parse_nmap_xml(path)
    finally:
        os.unlink(path)
    host = result["hosts"][0]
    assert host["ports"] == []
    assert host["port_state_counts"] == {"filtered": 33}
    assert result["port_state_counts"] == {"filtered": 33}
    assert host["reachability"] == "inconclusive"


def test_port_and_script_validation():
    assert scanner.validate_nmap_ports("22,80,8000-8100")[0] == "22,80,8000-8100"
    assert scanner.validate_nmap_ports("0")[1]
    assert scanner.validate_nmap_ports("22;id")[1]
    with patch.object(scanner, "get_installed_nse_scripts", return_value={"http-title"}), patch.object(scanner, "_nmap_script_is_forbidden", return_value=(False, "")):
        assert scanner.validate_nmap_scripts(["http-title"])[0] == ["http-title"]
        assert scanner.validate_nmap_scripts(["missing"])[1]


def test_existing_nmap_profiles_build_without_unrestricted_arguments():
    for profile in ("quick", "full", "service"):
        command = scanner.build_nmap_command("10.10.10.10", profile, "none", "22", [])
        assert "-sT" in command
        assert "--script" not in command
        assert "10.10.10.10" in command
    full = scanner.build_nmap_command("10.10.10.10", "full", "none", "quick", [])
    assert "-p-" in full
    assert "-sV" not in full
    quick = scanner.build_nmap_command("10.10.10.10", "quick", "none", "quick", [])
    assert "-sV" not in quick
    assert scanner.NMAP_QUICK_PORTS in quick
    service = scanner.build_nmap_command("10.10.10.10", "service", "none", "quick", [])
    assert "-sV" in service


def test_effective_port_descriptions_never_expose_internal_quick_alias():
    assert scanner.effective_nmap_ports("quick", "quick") == (scanner.NMAP_QUICK_PORTS, "33 Common TCP Ports (Profile Default)")
    assert scanner.effective_nmap_ports("full", "22,80") == ("-", "1–65535 TCP (Full Port Range)")
    assert scanner.effective_nmap_ports("service", "22,80,8000-8100") == ("22,80,8000-8100", "22,80,8000-8100")


def test_nmap_routes_validate_auth_and_input_without_launching():
    with scanner.app.test_client() as client:
        assert client.get("/api/ip/nmap/profiles").status_code == 401
        with patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"):
            response = client.post("/api/ip/nmap/scan", json={"ip": "127.0.0.1"}, headers=AUTH)
            assert response.status_code == 400
            response = client.post("/api/ip/nmap/scan", json={"ip": "10.10.10.10", "ports": "22;id"}, headers=AUTH)
            assert response.status_code == 400


def test_nmap_network_diagnostic_is_read_only_and_reports_runtime_route():
    class RouteResult:
        returncode = 0
        stdout = "10.10.10.10 via 172.17.0.1 dev eth0 src 172.17.0.2\n"
        stderr = ""
    with scanner.app.test_client() as client, \
         patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), \
         patch.object(scanner.subprocess, "run", return_value=RouteResult()) as route:
        response = client.post("/api/ip/nmap/diagnostic", json={"ip": "10.10.10.10"}, headers=AUTH)
    assert response.status_code == 200
    assert response.get_json()["route_available"] is True
    route.assert_called_once_with(["ip", "route", "get", "10.10.10.10"], capture_output=True, text=True, timeout=5, check=False)


def test_nmap_start_uses_existing_job_manager():
    with scanner.app.test_client() as client, patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), patch.object(scanner.scan_executor, "submit") as submit:
        response = client.post("/api/ip/nmap/scan", json={"ip": "10.10.10.10", "scan_profile": "quick", "nse_profile": "none", "ports": "22"}, headers=AUTH)
        assert response.status_code == 200
        assert response.get_json()["job_id"]
        assert submit.called


def test_nmap_job_stores_xml_and_marks_completion():
    class FakeProcess:
        pid = 4242
        returncode = 0
        stdout = io.StringIO("Nmap scan report\n")
        def wait(self):
            return self.returncode
    with scanner.jobs_lock:
        scanner.jobs.clear()
    job_id = scanner.new_job("nmap", "10.10.10.10", target_type="ip")

    def fake_popen(command, **kwargs):
        xml_path = command[command.index("-oX") + 1]
        with open(xml_path, "w") as handle:
            handle.write(SAMPLE_XML)
        return FakeProcess()

    with patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), \
         patch.object(scanner.subprocess, "Popen", side_effect=fake_popen), \
         patch.object(scanner, "get_installed_nse_scripts", return_value=set()):
        scanner.run_nmap_job(job_id, "10.10.10.10", "quick", "none", "22", [])
    with scanner.jobs_lock:
        job = dict(scanner.jobs[job_id])
    assert job["status"] == "completed"
    assert job["result"]["parsed"]["hosts"][0]["ports"][0]["port"] == 22
    assert os.path.isfile(job["result"]["xml_file"])


def test_filtered_zero_open_scan_is_completed_with_inconclusive_warning():
    class FakeProcess:
        pid = 4243
        returncode = 0
        stdout = io.StringIO("All ports filtered\n")
        def wait(self):
            return self.returncode
    with scanner.jobs_lock:
        scanner.jobs.clear()
    job_id = scanner.new_job("nmap", "10.10.10.10", target_type="ip")

    def fake_popen(command, **kwargs):
        xml_path = command[command.index("-oX") + 1]
        with open(xml_path, "w") as handle:
            handle.write(FILTERED_XML)
        return FakeProcess()

    with patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), \
         patch.object(scanner.subprocess, "Popen", side_effect=fake_popen):
        scanner.run_nmap_job(job_id, "10.10.10.10", "quick", "none", "quick", [])
    with scanner.jobs_lock:
        job = dict(scanner.jobs[job_id])
    assert job["status"] == "completed"
    assert job["result"]["parsed"]["port_state_counts"] == {"filtered": 33}
    assert any("all scanned TCP ports were filtered" in line for line in job["output_lines"])


def test_vulnerability_job_completes_when_no_compatible_scripts_exist():
    class FakeProcess:
        pid = 4343
        returncode = 0
        stdout = io.StringIO("Nmap service detection complete\n")
        def wait(self):
            return self.returncode

    with scanner.jobs_lock:
        scanner.jobs.clear()
    job_id = scanner.new_job("nmap", "10.10.10.10", target_type="ip")

    def fake_popen(command, **kwargs):
        xml_path = command[command.index("-oX") + 1]
        with open(xml_path, "w") as handle:
            handle.write(NO_MATCH_XML)
        return FakeProcess()

    installed = set(scanner.recommend_nmap_scripts([])) | set(scanner.recommend_nmap_vulnerability_scripts([]))
    with patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), \
         patch.object(scanner, "get_installed_nse_scripts", return_value=installed), \
         patch.object(scanner, "_nmap_script_is_forbidden", return_value=(False, "")), \
         patch.object(scanner.subprocess, "Popen", side_effect=fake_popen):
        scanner.run_nmap_job(job_id, "10.10.10.10", "service", "vuln", "25", [], [])
    with scanner.jobs_lock:
        job = dict(scanner.jobs[job_id])
    assert job["status"] == "completed"
    assert job["result"]["assessment"]["selected_scripts"] == []
    assert any("No compatible vulnerability checks" in line for line in job["output_lines"])


def test_vulnerability_profile_is_curated_and_bounded():
    installed = set(scanner.recommend_nmap_vulnerability_scripts(["80 http nginx"]))
    with patch.object(scanner, "get_installed_nse_scripts", return_value=installed), \
         patch.object(scanner, "_nmap_script_is_forbidden", return_value=(False, "")):
        command = scanner.build_nmap_command("10.10.10.10", "service", "vuln", "80", [], ["80 http nginx"])
    script_arg = command[command.index("--script") + 1]
    assert script_arg == "http-vuln-cve2017-5638"
    assert "--script-timeout" in command
    assert "--host-timeout" in command
    assert "vuln and not" not in script_arg


def test_safe_and_custom_nse_scripts_are_passed_to_nmap():
    safe = scanner.recommend_nmap_scripts([])
    with patch.object(scanner, "get_installed_nse_scripts", return_value=set(safe) | {"http-title", "ssl-cert"}), \
         patch.object(scanner, "_nmap_script_is_forbidden", return_value=(False, "")):
        safe_command = scanner.build_nmap_command("10.10.10.10", "quick", "safe", "quick", [])
        assert safe_command[safe_command.index("--script") + 1] == ",".join(safe)
        custom_command = scanner.build_nmap_command("10.10.10.10", "quick", "custom", "80", ["http-title", "ssl-cert"])
        assert custom_command[custom_command.index("--script") + 1] == "http-title,ssl-cert"
        assert "-sV" in custom_command


def _service_fixture(*items):
    return {"hosts": [{"ip": "10.10.10.10", "ports": list(items), "nse": []}]}


def _port(port, service, product="", version="", extra_info="", cpe=None):
    return {"port": port, "protocol": "tcp", "state": "open", "service": service,
            "product": product, "version": version, "extra_info": extra_info, "cpe": cpe or []}


def test_vulnerability_selection_requires_struts_evidence():
    gunicorn = scanner.select_nmap_vulnerability_scripts(_service_fixture(_port(80, "http", "gunicorn", "21")))
    assert "http-vuln-cve2017-5638" not in gunicorn["selected_scripts"]
    assert any(item["script_id"] == "http-vuln-cve2017-5638" for item in gunicorn["skipped_scripts"])

    apache_only = scanner.select_nmap_vulnerability_scripts(_service_fixture(_port(80, "http", "Apache httpd", "2.4")))
    assert "http-vuln-cve2017-5638" not in apache_only["selected_scripts"]

    struts = scanner.select_nmap_vulnerability_scripts(_service_fixture(_port(8080, "http", "Apache Struts", "2.5")))
    assert "http-vuln-cve2017-5638" in struts["selected_scripts"]


def test_vulnerability_selection_matches_tls_and_smb_only():
    result = scanner.select_nmap_vulnerability_scripts(_service_fixture(
        _port(8443, "https", "nginx", "1.25"),
        _port(445, "microsoft-ds", "Microsoft Windows", "", "SMB"),
        _port(3306, "mysql", "MySQL", "8"),
    ))
    assert set(result["selected_scripts"]) == {
        "ssl-ccs-injection", "ssl-dh-params", "ssl-heartbleed", "ssl-poodle", "smb-vuln-ms17-010"
    }
    assert "http-vuln-cve2017-5638" not in result["selected_scripts"]


def test_no_compatible_services_returns_explanatory_selection():
    result = scanner.select_nmap_vulnerability_scripts(_service_fixture(_port(25, "smtp", "Postfix", "3")))
    assert result["selected_scripts"] == []
    reasons = {item["script_id"]: item["reason"] for item in result["skipped_scripts"]}
    assert "no TLS/SSL service was identified" in reasons["ssl-heartbleed"]
    assert "no SMB service was identified" in reasons["smb-vuln-ms17-010"]


def test_nse_output_without_finding_is_not_a_vulnerability():
    assert scanner.classify_nse_output("ssl-heartbleed", "STATE: NOT VULNERABLE") == "informational observation"
    assert scanner.classify_nse_output("ssl-heartbleed", "The service is vulnerable") == "potential vulnerability"


def test_nmap_cancellation_is_terminal_and_does_not_become_failure():
    with scanner.jobs_lock:
        scanner.jobs.clear()
    job_id = scanner.new_job("nmap", "10.10.10.10", target_type="ip")
    with scanner.jobs_lock:
        scanner.jobs[job_id]["status"] = "running"
        scanner.jobs[job_id]["pid"] = 555
    with patch.object(scanner, "terminate_process_group") as terminate:
        with scanner.app.test_client() as client:
            response = client.post(f"/api/jobs/{job_id}/stop", headers=AUTH)
    assert response.status_code == 200
    assert response.get_json()["status"] == "CANCELLED"
    terminate.assert_called_once()
    with scanner.jobs_lock:
        assert scanner.jobs[job_id]["status"] == "CANCELLED"
        scanner.jobs[job_id]["status"] = "running"

    def cancellation_then_error(_job_id, _process, **_kwargs):
        with scanner.jobs_lock:
            scanner.jobs[job_id]["status"] = "CANCELLED"
        raise RuntimeError("simulated read/termination race")

    class FakeProcess:
        pid = 555
        returncode = -15
        stdout = io.StringIO("")
        def wait(self):
            return self.returncode

    with patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), \
         patch.object(scanner, "get_installed_nse_scripts", return_value={"http-vuln-cve2017-5638"}), \
         patch.object(scanner, "_nmap_script_is_forbidden", return_value=(False, "")), \
         patch.object(scanner.subprocess, "Popen", return_value=FakeProcess()), \
         patch.object(scanner, "stream_process_output", side_effect=cancellation_then_error):
        scanner.run_nmap_job(job_id, "10.10.10.10", "quick", "none", "22", [])
    with scanner.jobs_lock:
        assert scanner.jobs[job_id]["status"] == "CANCELLED"
        assert not any("operation failed" in line for line in scanner.jobs[job_id]["output_lines"])


def test_nmap_application_timeout_is_distinguishable():
    with scanner.jobs_lock:
        scanner.jobs.clear()
    job_id = scanner.new_job("nmap", "10.10.10.10", target_type="ip")

    class FakeProcess:
        pid = 777
        returncode = -9
        stdout = io.StringIO("")
        def wait(self):
            return self.returncode

    def simulated_stream(_job_id, process, max_duration=None, timeout_callback=None):
        assert 0 < max_duration <= scanner.NMAP_APP_TIMEOUT
        timeout_callback(process)

    with patch.object(scanner, "nmap_binary", return_value="/usr/bin/nmap"), \
         patch.object(scanner, "get_installed_nse_scripts", return_value=set(scanner.recommend_nmap_scripts([])) | {"http-vuln-cve2017-5638"}), \
         patch.object(scanner, "_nmap_script_is_forbidden", return_value=(False, "")), \
         patch.object(scanner.subprocess, "Popen", return_value=FakeProcess()), \
         patch.object(scanner, "stream_process_output", side_effect=simulated_stream), \
         patch.object(scanner, "terminate_process_group") as terminate:
        scanner.run_nmap_job(job_id, "10.10.10.10", "quick", "vuln", "80", [], ["80 http"])
    with scanner.jobs_lock:
        assert scanner.jobs[job_id]["status"] == "TIMED_OUT"
    terminate.assert_called_once()


def test_nmap_sse_emits_cancellation_status():
    with scanner.jobs_lock:
        scanner.jobs.clear()
    job_id = scanner.new_job("nmap", "10.10.10.10", target_type="ip")
    with scanner.jobs_lock:
        scanner.jobs[job_id]["status"] = "CANCELLED"
        scanner.jobs[job_id]["output_lines"] = ["Nmap scan cancelled by user."]
    with scanner.app.test_client() as client:
        response = client.get(f"/api/jobs/{job_id}/stream", headers=AUTH)
    body = response.get_data(as_text=True)
    assert '"status": "CANCELLED"' in body
    assert '"done": true' in body
    assert "Nmap scan cancelled by user." in body


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))
