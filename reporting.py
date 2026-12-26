"""Manually documented assessments. Import only from a trusted local operator."""
import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from datetime import date, datetime, timezone
from pathlib import Path

from flask import Blueprint, jsonify, request

reporting = Blueprint("history", __name__, url_prefix="/api/history")
STATES = ["Open", "In progress", "Pending verification", "Resolved",
          "Accepted risk", "False positive", "Unverified"]
LEVELS = ["Critical", "High", "Medium", "Low", "Informational", "Unknown"]
META = {"status", "owner", "due", "notes", "verification"}
FIELDS = META | {"id", "title", "description", "severity", "category",
                 "impact", "recommendation", "created", "updated"}


def database():
    path = Path(os.getenv("HISTORY_DB", Path(__file__).parent / "data/history/store.sqlite"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY, document TEXT);
        CREATE TABLE IF NOT EXISTS changes_log(
            aid TEXT, fid TEXT, revision INTEGER, snapshot TEXT,
            PRIMARY KEY(aid, fid, revision));
    """)
    return db


def validate(fields):
    for key, value in fields.items():
        if not isinstance(value, str) or len(value) > (120 if key in {
                "owner", "name", "category", "title"} else 4000):
            raise ValueError
        value.encode()
        if key in {"owner", "category", "name"} and value != value.strip():
            raise ValueError
        if key == "id" and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
            raise ValueError
        if key in ("date", "due", "created", "updated") and value:
            if date.fromisoformat(value).isoformat() != value:
                raise ValueError
        if key == "status" and value not in STATES:
            raise ValueError
        if key == "severity" and value not in LEVELS:
            raise ValueError


ARCHIVE_LIMIT = 32_000_000


class ArchiveFull(ValueError):
    pass


def check_capacity(db):
    """Reserve space for originals and the largest edit for each observation."""
    size = db.execute("SELECT coalesce(sum(length(document)),0) FROM assessments").fetchone()[0]
    size += db.execute("""SELECT coalesce(sum(n),0) FROM
                         (SELECT max(length(snapshot)) n FROM changes_log
                          GROUP BY aid,fid)""").fetchone()[0]
    if size > ARCHIVE_LIMIT:
        raise ArchiveFull


def normalize(record):
    if not isinstance(record, dict) or set(record) - {
            "id", "name", "date", "scope", "assets", "findings"}:
        raise ValueError
    doc = dict(name="", date="", scope="", assets=[], findings=[])
    doc.update(record)
    if "id" not in doc or any(not isinstance(doc[k], list) for k in ("assets", "findings")):
        raise ValueError
    validate({k: doc[k] for k in ("id", "name", "date", "scope")})
    seen = set()
    for asset in doc["assets"]:
        validate({"name": asset})
    for item in doc["findings"]:
        if not isinstance(item, dict) or "id" not in item or item.keys() - FIELDS:
            raise ValueError
        validate(item)
        if item["id"] in seen:
            raise ValueError
        seen.add(item["id"])
    return doc


def ingest(record):
    doc = normalize(record)
    with closing(database()) as db, db:
        db.execute("INSERT INTO assessments VALUES (?,?)", (doc["id"], json.dumps(doc)))
        check_capacity(db)


@reporting.after_request
def private(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@reporting.errorhandler(ArchiveFull)
def full(_):
    return jsonify(error="Archive exceeds 32 MB"), 413


@reporting.errorhandler(sqlite3.Error)
@reporting.errorhandler(OSError)
def unavailable(_):
    return jsonify(error="Storage unavailable"), 503


def read_revision(raw):
    snapshot = json.loads(raw)
    if not isinstance(snapshot, dict) or snapshot.keys() != META | {"updated"}:
        raise ValueError
    validate({k: snapshot[k] for k in META})
    datetime.fromisoformat(snapshot["updated"])
    return snapshot


@reporting.get("")
def records():
    with closing(database()) as db:
        db.execute("BEGIN")
        docs, items = {}, {}
        invalid = 0
        for key, raw in db.execute("SELECT id, document FROM assessments ORDER BY id"):
            try:
                doc = normalize(json.loads(raw))
                if doc["id"] != key:
                    raise ValueError
            except (TypeError, ValueError, RecursionError):
                invalid += 1
                continue
            docs[key] = doc
            for item in doc["findings"]:
                items[key, item["id"]] = item
        for aid, fid, revision, raw in db.execute("""
                SELECT aid, fid, max(revision), snapshot
                FROM changes_log GROUP BY aid, fid"""):
            try:
                if type(revision) is not int or revision < 1:
                    raise ValueError
                items[aid, fid].update(read_revision(raw), revision=revision)
            except (ValueError, TypeError, KeyError, RecursionError):
                invalid += 1
                if (aid, fid) in items:
                    items[aid, fid]["status"] = "Unverified"
    return jsonify(records=list(docs.values()), statuses=STATES, levels=LEVELS,
                   invalid_records=invalid)


@reporting.route("/<aid>/<fid>", methods=["GET", "PUT"])
def remediation(aid, fid):
    with closing(database()) as db, db:
        pair = aid, fid
        if request.method == "GET":
            rows = db.execute("""SELECT snapshot FROM changes_log
                WHERE aid=? AND fid=? ORDER BY revision DESC LIMIT 100""", pair)
            try:
                return jsonify([read_revision(row[0]) for row in rows])
            except (TypeError, ValueError, RecursionError):
                return jsonify(error="Stored revision is unreadable"), 503
        if not request.content_length or request.content_length > 64000:
            return jsonify(error="Invalid size"), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or data.keys() != META | {"revision"}:
            return jsonify(error="Invalid fields"), 400
        version = data.pop("revision")
        try:
            validate(data)
            if type(version) is not int or data["status"] == "Unverified":
                raise ValueError
        except ValueError:
            return jsonify(error="Invalid metadata"), 400
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT document FROM assessments WHERE id=?", (aid,)).fetchone()
        try:
            doc = normalize(json.loads(row[0])) if row else None
        except (TypeError, ValueError, RecursionError):
            return jsonify(error="Stored assessment is unreadable"), 503
        if not doc or doc["id"] != aid or not any(f["id"] == fid for f in doc["findings"]):
            return jsonify(error="Unknown finding"), 404
        current = db.execute("""SELECT max(revision) FROM changes_log
                              WHERE aid=? AND fid=?""", pair).fetchone()[0] or 0
        if version != current:
            return jsonify(error="Record changed. Copy your edits and reload."), 409
        data["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.execute("INSERT INTO changes_log VALUES (?,?,?,?)",
                   (*pair, version + 1, json.dumps(data)))
        check_capacity(db)
        return jsonify(dict(data, revision=version + 1))


if __name__ == "__main__":
    try:
        ingest(json.load(sys.stdin))
    except ArchiveFull:
        sys.exit("Import would exceed the 32 MB archive limit.")
    except (ValueError, sqlite3.Error, OSError):
        sys.exit("Import failed. Check format, unique identifiers and storage.")
