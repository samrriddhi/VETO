import json
from pathlib import Path
from fastapi.testclient import TestClient
from veto.api import research
from veto.api.main import app
from veto.auth import current_role


def test_report_selection(tmp_path, monkeypatch):
    replay = tmp_path / "latest"
    live = tmp_path / "live"
    replay.mkdir()
    live.mkdir()
    monkeypatch.setattr(research, "report_dir", replay)
    (replay / "metrics.json").write_text(
        json.dumps(dict(mode="fixture", configurations=[{}] * 6))
    )
    client = TestClient(app)
    app.dependency_overrides[current_role] = lambda: "auditor"
    try:
        assert client.get("/research/report").json()["mode"] == "fixture"
        assert client.get("/research/report?source=live").json() == {}
        (live / "metrics.json").write_text(
            json.dumps(dict(model="qwen3:1.7b", configurations=[{}] * 6))
        )
        assert client.get("/research/report").json()["model"] == "qwen3:1.7b"
        assert client.get("/research/report?source=replay").json()["mode"] == "fixture"
        assert client.get("/research/report?source=other").status_code == 422
    finally:
        app.dependency_overrides.clear()
