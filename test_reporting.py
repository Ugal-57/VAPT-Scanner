"""Historical reporting uses only temporary synthetic documents."""
import sqlite3
import sys
import types

import pytest

from reporting import ingest

try:
    import flask_cors
except ImportError:
    sys.modules["flask_cors"] = types.SimpleNamespace(CORS=lambda *a, **kw: None)

from app import app

AUTH = {"Authorization": "Bearer fictional-token"}
BASE = "/api/history"
PAIR = BASE + "/A/F"
EDIT = dict(status="Resolved", notes="Done", verification="Checked",
            due="2026-12-01", owner="Alex", revision=0)


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("HISTORY_DB", str(tmp_path / "test.sqlite"))
    monkeypatch.setenv("SCANNER_API_TOKEN", "fictional-token")
    return app.test_client()


@pytest.mark.parametrize("path,method", [(BASE, "GET"), (PAIR, "GET"), (PAIR, "PUT")])
def test_guard(client, path, method):
    for headers in ({}, {"Authorization": "Bearer wrong"}):
        assert client.open(path, method=method, headers=headers).status_code == 401


def test_snapshot_and_conflict(client):
    assert client.get(BASE, headers=AUTH).json["records"] == []
    ingest(dict(id="A", findings=[dict(id="F", description="<b>", status="Open")]))
    assert client.get(BASE, headers=AUTH).json["records"][0]["assets"] == []
    ingest(dict(id="B", findings=[dict(id="F")]))
    with pytest.raises(sqlite3.IntegrityError):
        ingest(dict(id="A"))
    assert client.put(PAIR, headers=AUTH, json=EDIT).json["revision"] == 1
    assert client.put(PAIR, headers=AUTH, json=EDIT).status_code == 409
    assert client.put(PAIR+"2", headers=AUTH, json=EDIT).status_code == 404
    response = client.get(BASE, headers=AUTH)
    assert response.headers["Cache-Control"] == "no-store"
    a, b = response.json["records"]
    assert a["findings"][0]["description"] == "<b>"
    assert a["findings"][0]["status"] == "Resolved"
    assert b["findings"] == [{"id": "F"}]
    assert client.get(PAIR, headers=AUTH).json[0]["verification"] == "Checked"


@pytest.mark.parametrize("invalid", [
    dict(date="2025-02-29"), dict(id="../"), dict(findings=[{}, {}]),
    dict(findings=[dict(id="F")] * 2), dict(findings=[dict(id="F", severity="bad")])
])
def test_import_validation(client, invalid):
    with pytest.raises(ValueError):
        ingest({"id": "A", **invalid})


@pytest.mark.parametrize("change", [
    dict(status="unknown"), dict(revision=True), dict(notes="x"*4001),
    dict(due="tomorrow"), dict(description="replace"), dict(owner=None)
])
def test_invalid_update(client, change):
    assert client.put(PAIR, headers=AUTH, json=EDIT | change).status_code == 400


def test_capacity_rolls_back(client, monkeypatch):
    import reporting
    ingest(dict(id="A", findings=[dict(id="F")]))
    monkeypatch.setattr(reporting, "ARCHIVE_LIMIT", 120)
    with pytest.raises(reporting.ArchiveFull):
        ingest(dict(id="B", name="Capacity"))
    assert client.put(PAIR, headers=AUTH, json=EDIT).status_code == 413
    assert len(client.get(BASE, headers=AUTH).json["records"]) == 1
    assert client.get(PAIR, headers=AUTH).json == []


def test_history_isolates_invalid_records(client, tmp_path):
    ingest({"id": "Good", "findings": [{"id": "F", "title": "Ω <sample>"}]})
    with sqlite3.connect(tmp_path / "test.sqlite") as db:
        db.executemany("INSERT INTO assessments VALUES (?,?)", [
            ("invalid", "{"), ("array", "[]"), ("older", '{"id":"older"}')])
        db.execute("INSERT INTO changes_log VALUES ('absent','F',1,'{}')")
    response = client.get(BASE, headers=AUTH)
    assert response.status_code == 200
    records = {doc["id"]: doc for doc in response.json["records"]}
    assert records["older"]["findings"] == []
    assert records["Good"]["findings"][0]["title"] == "Ω <sample>"
    assert response.json["invalid_records"] == 3


def test_restart_reads_committed_revision(client):
    from datetime import datetime, timedelta
    from flask import Flask
    from reporting import reporting

    ingest({"id": "A", "findings": [{"id": "F"}]})
    updated = client.put(PAIR, headers=AUTH, json=EDIT).json["updated"]
    assert datetime.fromisoformat(updated).utcoffset() == timedelta(0)
    restarted = Flask("restart_fixture")
    restarted.register_blueprint(reporting)
    record = restarted.test_client().get(BASE).json["records"][0]["findings"][0]
    assert (record["revision"], record["updated"], record["status"]) == (1, updated, "Resolved")


def test_inaccessible_archive_returns_private_error(client, monkeypatch, tmp_path):
    monkeypatch.setenv("HISTORY_DB", str(tmp_path))
    response = client.get(BASE, headers=AUTH)
    assert response.status_code == 503
    assert response.json == {"error": "Storage unavailable"}


@pytest.mark.parametrize("path", ["/api/assets", "/api/assets/example.test/summary"])
def test_asset_guard(client, path):
    assert client.get(path).status_code == 401


def test_corrupt_revision_never_displays_source_as_current(client, tmp_path):
    ingest({"id": "A", "findings": [{"id": "F", "status": "Resolved"}]})
    with sqlite3.connect(tmp_path / "test.sqlite") as db:
        db.execute("INSERT INTO changes_log VALUES ('A','F',1,'{')")
    archive = client.get(BASE, headers=AUTH).json
    assert archive["invalid_records"] == 1
    assert archive["records"][0]["findings"][0]["status"] == "Unverified"
    assert client.get(PAIR, headers=AUTH).status_code == 503
    assert client.put(PAIR, headers=AUTH, json=EDIT).status_code == 409
