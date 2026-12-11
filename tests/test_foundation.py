from pathlib import Path

from fastapi.testclient import TestClient

from veto.api.main import app
from veto.policy import load_policy


def test_health():
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_policy_parses():
    policy = load_policy(
        Path(__file__).resolve().parents[1] / "policies" / "default.yaml"
    )
    assert "employee" in policy.allowed_roles
    assert policy.layers["mcp"] is True


def test_policy_endpoint():
    response = TestClient(app).get("/policy")
    assert response.status_code == 200
    assert "retrieval" in response.json()["active_layers"]
