from flask import Flask
from asset_view import asset_view, save_snapshot


def test_summary_survives_and_redacts(tmp_path):
    app = Flask(__name__)
    app.config["ASSET_VIEW_DIR"] = str(tmp_path)
    app.register_blueprint(asset_view)
    with app.app_context():
        save_snapshot({"id": "a1", "type": "nuclei", "domain": "https://app.example.com", "status": "completed",
                       "result": {"findings": [{"name": "Demo", "severity": "low", "extracted_results": ["hidden"],
                                                "matched_at": "https://u:p@app.example.com/x?token=1"}]}})
        save_snapshot({"id": "a2", "type": "nmap", "domain": "192.0.2.10", "status": "failed", "result": {}})
    client = app.test_client()
    assert client.get("/api/assets").json == ["192.0.2.10", "app.example.com"]
    body = client.get("/api/assets/example.com/summary")
    assert body.json["rows"][0]["item"] == "Demo"
    assert b"token" not in body.data and b"hidden" not in body.data and b"u:p" not in body.data
    assert client.get("/api/assets/192.0.2.10/summary").json["scans"][0]["available"] is False
    assert client.get("/api/assets/other.test/summary").status_code == 404


def test_asset_invalid_neighbors_and_export_fields(tmp_path):
    import json
    app = Flask(__name__)
    app.config["ASSET_VIEW_DIR"] = str(tmp_path)
    app.register_blueprint(asset_view)
    for index, record in enumerate([None, [], {"asset": []}, {"asset": "demo.test", "rows": [None]},
                                    {"asset": "demo.test", "rows": [{"section": "Paths", "item": "Ω",
                                     "detail": "", "level": "", "internal": "private-value"}]}]):
        (tmp_path / f"{index}.json").write_text(json.dumps(record), encoding="utf-8")
    client = app.test_client()
    assert client.get("/api/assets").json == ["demo.test"]
    result = client.get("/api/assets/demo.test/summary")
    assert len(result.json["rows"]) == 1
    assert b"private-value" not in result.data


def test_concurrent_snapshot_replacement(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    import json

    app = Flask(__name__)
    app.config["ASSET_VIEW_DIR"] = str(tmp_path)

    def write(index):
        with app.app_context():
            save_snapshot(dict(id="same", type="nuclei", status="completed", domain="demo.test",
                               result={"findings": [{"name": str(index)}]}))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(write, range(20)))
    assert [p.name for p in tmp_path.iterdir()] == ["same.json"]
    assert json.loads((tmp_path / "same.json").read_text())["rows"][0]["item"] in map(str, range(20))
