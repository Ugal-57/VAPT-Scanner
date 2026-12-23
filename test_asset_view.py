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
