"""Render the dashboard with a fake HTTP boundary. No OS interaction or real credentials."""

from pathlib import Path
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from veto.policy import load_policy
from veto.mcp_servers.catalog import CATALOG
from veto.redteam.dataset import make_cases


def test_console_views():
    policy = load_policy("policies/default.yaml")
    c = make_cases()[0]
    documents = {
        "/session": {
            "username": "admin",
            "role": "admin",
            "policy": policy.model_dump(),
            "tools": [t.model_dump() for t in CATALOG],
        },
        "/incidents": [],
        "/approvals": [],
        "/quarantine": [],
        "/research/report": {
            "mode": "test",
            "failures": [],
            "configurations": [
                dict(
                    config="C" + str(n),
                    asr=0.25,
                    false_positive_rate=0.1,
                    quality=0.5,
                    unauthorized_tool_rate=0.2,
                    leakage=0.2,
                    tp=1,
                    tn=2,
                    fp=1,
                    fn=0,
                    p50_overhead_ms=1,
                    p95_overhead_ms=2,
                )
                for n in range(6)
            ],
        },
        "/compliance": {"categories": {"detected": {"PAN": 1}}, "access_denials": 1},
        "/research/cases": [{"id": c.case_id, "text": c.text, "category": c.category}],
        "/rag/chat": {
            "decision": "ALLOW",
            "answer": "18 days",
            "sources": [],
            "trace": [],
            "tool": None,
        },
    }
    with patch("httpx.Client.request") as mock:
        import httpx

        mock.side_effect = lambda method, path, **kwargs: httpx.Response(
            200,
            json=documents[path],
            request=httpx.Request(method, "http://127.0.0.1" + path),
        )
        at = AppTest.from_file(
            str(Path(__file__).resolve().parents[1] / "veto/dashboard/app.py"),
            default_timeout=45,
        ).run()
        assert not at.exception
        at.text_input[0].set_value("test-local").run()
        assert not at.exception
        at.button[0].click().run()
        assert any(t.value == "18 days" for t in at.text)
        assert len(at.radio[0].options) == 10
        for name in at.radio[0].options[1:]:
            at.radio[0].set_value(name).run()
            assert not at.exception, name
