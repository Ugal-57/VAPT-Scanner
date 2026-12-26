"""Read-only per-asset view of results the scanners have already produced."""
import json, os, re
import tempfile
from urllib.parse import urlsplit, urlunsplit
from flask import Blueprint, current_app, jsonify

asset_view = Blueprint("asset_view", __name__)
DONE = ("completed", "partial", "stopped", "failed", "CANCELLED", "TIMED_OUT")


def _dir():
    path = os.path.join(current_app.config["ASSET_VIEW_DIR"])
    os.makedirs(path, exist_ok=True)
    return path


def clean_url(value):
    """Drop credentials, query strings and fragments."""
    try:
        p = urlsplit(str(value or ""))
        return urlunsplit((p.scheme, p.netloc.rsplit("@", 1)[-1], p.path, "", ""))
    except ValueError:
        return ""


def host_of(value):
    value = str(value or "").strip()
    try:
        return (urlsplit(value if "://" in value else "//" + value).hostname or "").lower()
    except ValueError:
        return ""


def _lines(path):
    if not path or not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return [line.strip() for line in f if line.strip()]


def rows_for(job):
    """Return (rows, available). Never copies extracted values or dumped files."""
    kind, result, rows = job["type"], job.get("result") or {}, []

    def add(section, item, detail="", level=""):
        rows.append({"section": section, "item": str(item), "detail": str(detail), "level": str(level)})

    if kind == "subdomain":
        found, alive = _lines(result.get("all_file")), _lines(result.get("alive_file"))
        for name in found or []:
            add("Subdomains", name)
        for url in alive or []:
            add("Alive hosts", clean_url(url.split()[0]))
        return rows, found is not None or alive is not None
    if kind == "ip_discovery":
        for c in result.get("candidates", []):
            add("Subdomains", c.get("hostname"), ", ".join(c.get("sources", [])))
        return rows, "candidates" in result
    if kind == "nmap":
        parsed = result.get("parsed") or {}
        for host in parsed.get("hosts", []):
            for p in host.get("ports", []):
                add("Ports", f'{p.get("port")}/{p.get("protocol")}',
                    " ".join(filter(None, (p.get("service"), p.get("product"), p.get("version")))), p.get("state"))
        return rows, bool(parsed)
    if kind == "nuclei":
        for f in result.get("findings", []):
            add("Findings", f.get("name"), clean_url(f.get("matched_at")), f.get("severity") or "unknown")
        return rows, "findings" in result
    if kind in ("dirscan", "commondir", "hostscan"):
        for f in result.get("findings", []):
            f = f if isinstance(f, dict) else {"url": f}
            size = f.get("length")
            add("Paths", clean_url(f.get("url")), "" if size is None else f"{size} B", f.get("status", f.get("code", "")))
        return rows, "findings" in result
    if kind == "gitdump":
        count = result.get("file_count")
        if count is not None:
            add("Git exposure", clean_url(result.get("target")), f"{count} files retrieved")
        return rows, count is not None
    return rows, False


def save_snapshot(job):
    """Persist a finished job so the view survives a restart."""
    if job.get("status") not in DONE or not re.fullmatch(r"[\w-]{1,80}", job.get("id", "")):
        return
    rows, available = rows_for(job)
    result = job.get("result") or {}
    target = result.get("hostname") or job.get("domain")
    record = {"id": job["id"], "type": job["type"], "asset": host_of(target), "status": job["status"],
              "finished_at": job.get("finished_at"), "available": available, "rows": rows}
    path = os.path.join(_dir(), job["id"] + ".json")
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(path),
                                         delete=False) as f:
            temp_path = f.name
            json.dump(record, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, path)
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


def _records():
    directory = _dir()
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                record = json.load(f)
        except (FileNotFoundError, ValueError, RecursionError):
            continue
        if not isinstance(record, dict) or not isinstance(record.get("asset"), str):
            continue
        rows = record.get("rows")
        if not isinstance(rows, list) or not all(isinstance(row, dict) and
                all(isinstance(row.get(k, ""), str) for k in ("item", "section", "detail", "level"))
                and "item" in row and "section" in row for row in rows):
            continue
        if record.get("finished_at") is not None and not isinstance(record["finished_at"], str):
            continue
        record["rows"] = [{k: row.get(k, "") for k in ("item", "section", "detail", "level")}
                          for row in rows]
        for row in record["rows"]:
            if row["section"] == "Findings":
                level = row["level"].lower()
                if level == "informational":
                    level = "info"
                row["level"] = level if level in {"critical", "high", "medium", "low", "info"} else "unknown"
        yield record


@asset_view.errorhandler(OSError)
def unavailable(_):
    return jsonify(error="Storage unavailable"), 503


@asset_view.route("/api/assets")
def assets():
    return jsonify(sorted({r["asset"] for r in _records() if r.get("asset")}))


@asset_view.route("/api/assets/<asset>/summary")
def summary(asset):
    asset = asset.lower()
    is_ip = re.fullmatch(r"[\d.]+|[0-9a-f:]+", asset)
    scans = [r for r in _records() if r.get("asset") == asset
             or (not is_ip and r.get("asset", "").endswith("." + asset))]
    if not scans:
        return jsonify({"error": "No stored results"}), 404
    scans.sort(key=lambda r: r.get("finished_at") or "", reverse=True)
    rows, seen = [], set()
    for scan in scans:  # newest first, so the latest state of each item wins
        for row in scan["rows"]:
            key = (row["section"], scan["asset"], row["item"], row["detail"] if row["section"] == "Findings" else "")
            if key not in seen:
                seen.add(key)
                rows.append({**row, "host": scan["asset"]})
    return jsonify({"asset": asset, "rows": rows,
                    "scans": [{**{k: s.get(k) for k in ("type", "asset", "status", "finished_at", "available")},
                               "results": len(s["rows"])} for s in scans]})
