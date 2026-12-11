from fastapi.testclient import TestClient
from veto.api.main import app

client = TestClient(app)


def test_missing_credentials():
    assert (
        client.post(
            "/tools/check",
            json={"tool_name": "create_ticket", "arguments": {"subject": "test"}},
        ).status_code
        == 401
    )


def test_claimed_role_cannot_escalate(monkeypatch):
    token = "x" * 40
    monkeypatch.setenv("VETO_TOKEN_EMPLOYEE", token)
    response = client.post(
        "/tools/check",
        headers={"Authorization": "Bearer " + token},
        json={
            "role": "admin",
            "tool_name": "export_report",
            "arguments": {"limit": 1},
            "approved": True,
        },
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"


def test_approval_cannot_be_self_asserted(monkeypatch):
    token = "y" * 40
    monkeypatch.setenv("VETO_TOKEN_FINANCE_ANALYST", token)
    response = client.post(
        "/tools/check",
        headers={"Authorization": "Bearer " + token},
        json={
            "tool_name": "export_report",
            "arguments": {"limit": 1},
            "approved": True,
        },
    )
    assert response.json()["decision"] == "APPROVAL_REQUIRED"
