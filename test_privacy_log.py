"""Offline checks without importing the server or opening runtime storage."""
import ast
import fnmatch
import hmac
import io
import os
import json
import logging
from pathlib import Path
import subprocess
import uuid

import pytest
from flask import Flask, jsonify, request
from werkzeug.serving import WSGIRequestHandler

import privacy_log

ROOT = Path(__file__).resolve().parent


def test_exception_context_and_untrusted_fields(caplog):
    logger = logging.getLogger("privacy.test")
    handlers = tuple(logger.handlers)
    identifier = str(uuid.uuid4())
    try:
        raise PermissionError("PRIVATE_SENTINEL")
    except PermissionError:
        privacy_log.log_event(logger, logging.ERROR, "configuration_error", identifier)
        privacy_log.log_event(logger, logging.WARNING, "PRIVATE_SENTINEL\nλ",
                              identifier[:-2] + "\nλ")
    assert [json.loads(r.getMessage()) for r in caplog.records] == [
        {"event": "configuration_error", "job_id": identifier},
        {"event": "unknown"},
    ]
    assert "PRIVATE_SENTINEL" not in caplog.text
    assert tuple(logger.handlers) == handlers


def test_application_log_fields():
    tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8"))
    setup = [ast.unparse(node) for node in tree.body if isinstance(node, (ast.Expr, ast.Assign))]
    assert setup.index("logger = event_logger()") < setup.index("protect_framework_logs(app, logger)")
    seen = set()
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        name = ast.unparse(call.func)
        assert not name.startswith("logger.")
        if name == "log_event":
            assert not call.keywords
            assert ast.unparse(call.args[0]) == "logger"
            assert ast.unparse(call.args[1]) in {
                "logging.INFO", "logging.WARNING", "logging.ERROR"
            }
            seen.add(ast.literal_eval(call.args[2]))
            assert [ast.unparse(arg) for arg in call.args[3:]] in ([], ["job_id"])
    assert seen == privacy_log._EVENTS


def test_private_artifact_rules(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
    names = ["history.db", "history.sqlite-wal", "history.sqlite3-shm",
             "history.db-journal", "server.log.1", "dump.pcapng", "write.tmp"]
    paths = [prefix + name for name in names for prefix in ("", "nested/")]
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "--", *paths], cwd=tmp_path,
        capture_output=True, text=True, check=True,
    )
    assert result.stdout.splitlines() == paths
    rules = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for pattern in ["*.sqlite-*", "*.sqlite3-*", "*.db-*", "*.log.*", "*.tmp",
                    "*.pem", "*.key", ".env.*", "credentials", "secrets"]:
        assert "**/" + pattern in rules


@pytest.fixture
def framework(monkeypatch):
    app = Flask("privacy_fixture")
    app.config.update(DEBUG=False, PROPAGATE_EXCEPTIONS=False)
    for name in (app.name, "werkzeug", "flask_cors", "flask_cors.core",
                 "flask_cors.extension", "flask_cors.decorator"):
        source = logging.getLogger(name)
        monkeypatch.setattr(source, "filters", [])
        monkeypatch.setattr(source, "_cache", {})
        monkeypatch.setattr(source, "level", logging.INFO)

    @app.get("/<path:private>")
    def failure(private):
        raise PermissionError(private, request.headers["Authorization"])

    return app


def test_flask_and_access_logs(framework, caplog, capsys, monkeypatch):
    sink = io.StringIO()
    output = privacy_log.event_logger(sink)
    for _ in range(3):
        privacy_log.protect_framework_logs(framework, output)
    monkeypatch.setenv("PRIVATE_VARIABLE", "PRIVATE_ENV_VALUE")
    with framework.test_client() as client:
        result = client.get("/PRIVATE_PATH?key=PRIVATE_QUERY",
                            headers={"Authorization": "Bearer PRIVATE_TOKEN"})
    assert result.status_code == 500
    assert b"PRIVATE_" not in result.data
    # Invoke the real access formatter without constructing a socket.
    handler = object.__new__(WSGIRequestHandler)
    handler.client_address = ("192.0.2.1", 1234)
    handler.path = "/PRIVATE_PATH?token=PRIVATE_QUERY"
    handler.command = "GET"
    handler.request_version = "HTTP/1.1"
    handler.log_request(500)
    try:
        raise RuntimeError("PRIVATE_EXCEPTION\nλ /home/PRIVATE_USER/file")
    except RuntimeError:
        logging.getLogger("flask_cors.core").exception(
            "user:PRIVATE_PASSWORD %s", os.environ["PRIVATE_VARIABLE"],
            extra={"report": "PRIVATE_REPORT"}, stack_info=True)
    framework.logger.warning("PRIVATE_REPORT\r\nλ user:PRIVATE_PASSWORD %s",
                             os.environ["PRIVATE_VARIABLE"])
    lines = sink.getvalue().splitlines()
    assert [json.loads(line.split("] ", 1)[1]) for line in lines] == [
        {"event": "flask_error"}, {"event": "werkzeug_event"},
        {"event": "cors_error"}, {"event": "flask_event"},
    ]
    assert "PRIVATE_" not in sink.getvalue() + caplog.text + "".join(capsys.readouterr())
    assert len(output.handlers) == 1


@pytest.mark.parametrize("error", [PermissionError, FileNotFoundError, BrokenPipeError, ValueError])
def test_destination_failure(framework, error, capsys):
    class Unavailable(io.StringIO):
        def write(self, message):
            raise error("PRIVATE_DESTINATION")

    output = privacy_log.event_logger(Unavailable())
    privacy_log.protect_framework_logs(framework, output)
    with framework.test_client() as client:
        response = client.get("/PRIVATE_PATH", headers={"Authorization": "PRIVATE_TOKEN"})
    assert response.status_code == 500
    assert b"PRIVATE_" not in response.data
    privacy_log.log_event(output, logging.WARNING, "authorization_rejected")
    handler = output.handlers[0]
    assert handler.failed_writes == 2
    recovered = io.StringIO()
    handler.setStream(recovered)
    privacy_log.log_event(output, logging.INFO, "application_start")
    assert recovered.getvalue().endswith('[INFO] {"event": "application_start"}\n')
    assert "".join(capsys.readouterr()) == ""


def docker_excluded(relative, rules):
    """Model only root names and **/basename patterns used by this file."""
    for rule in rules:
        pattern = rule.rstrip("/")
        recursive = pattern.startswith("**/")
        pattern = pattern.removeprefix("**/")
        assert "/" not in pattern and not pattern.startswith("!")
        parts = relative.parts if recursive else relative.parts[:1]
        if any(fnmatch.fnmatchcase(part, pattern) for part in parts):
            return True
    return False


def test_synthetic_build_context(tmp_path):
    rules = [line.strip() for line in (ROOT / ".dockerignore").read_text().splitlines()
             if line.strip() and not line.startswith("#")]
    assert not (ROOT / "Dockerfile.dockerignore").exists()
    assert "COPY --chown=scanner:scanner . ." in (ROOT / "Dockerfile").read_text().splitlines()
    assert "      context: .\n      dockerfile: Dockerfile" in (ROOT / "docker-compose.yml").read_text()
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
    private = ["credentials/example", "secrets/example", ".env.local", "user.env",
               "cert.pem", "user.key", "state.db", "history.sqlite-wal",
               "index.sqlite3-shm", "state.db-journal", "reports/sample.json",
               "server.log", "server.log.1", "scratch.tmp", "capture.pcapng"]
    excluded = {prefix + item for prefix in ("", "a/b/") for item in private}
    packaged = {"privacy_log.py", "app.py", "templates/index.html"}
    docker_only = {"a/.git/config", "docker-compose.override.yml"}
    for item in excluded | packaged | docker_only:
        path = tmp_path / item
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("synthetic", encoding="utf-8")
        assert docker_excluded(path.relative_to(tmp_path), rules) == (item not in packaged)
    result = subprocess.run(["git", "-c", f"core.excludesFile={os.devnull}", "check-ignore",
                             "--no-index", "--", *sorted(excluded | packaged)],
                            cwd=tmp_path, capture_output=True, text=True, check=True)
    assert set(result.stdout.splitlines()) == excluded


def test_flush_failure_is_counted(capsys):
    class FlushError(io.StringIO):
        def flush(self):
            raise PermissionError("PRIVATE_FLUSH")

    sink = FlushError()
    output = privacy_log.event_logger(sink)
    privacy_log.log_event(output, logging.INFO, "application_start")
    assert output.handlers[0].failed_writes == 1
    assert "PRIVATE_" not in sink.getvalue() + "".join(capsys.readouterr())


def test_authentication_response_compatibility(framework, monkeypatch):
    # Load only the existing request guard, without server startup or storage.
    tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8"))
    guard = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name == "require_api_token")
    stream = io.StringIO()
    output = privacy_log.event_logger(stream)
    privacy_log.protect_framework_logs(framework, output)
    scope = dict(app=framework, os=os, logging=logging, logger=output, request=request,
                 jsonify=jsonify, hmac=hmac, log_event=privacy_log.log_event)
    exec(compile(ast.Module(body=[guard], type_ignores=[]), "guard", "exec"), scope)
    framework.add_url_rule("/api/private", "fixture", lambda: ("", 204))
    monkeypatch.delenv("SCANNER_API_TOKEN", raising=False)
    with framework.test_client() as client:
        assert client.get("/api/private").status_code == 500
        monkeypatch.setenv("SCANNER_API_TOKEN", "PRIVATE_EXPECTED")
        for headers in ({}, {"Authorization": "Bearer PRIVATE_WRONG"}):
            denied = client.get("/api/private", headers=headers)
            assert denied.status_code == 401
            assert denied.get_json() == {"error": "Unauthorized"}
        assert client.get("/api/private", headers={
            "Authorization": "Bearer PRIVATE_EXPECTED"}).status_code == 204
    assert "PRIVATE_" not in stream.getvalue()
    assert stream.getvalue().count("authorization_rejected") == 2
