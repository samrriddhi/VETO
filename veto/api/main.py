"""VETO FastAPI entry point."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from veto.config import get_settings
from veto.policy import load_policy

app = FastAPI(title="VETO", version="0.1.0")


class PolicySummary(BaseModel):
    active_layers: list[str]
    registered_roles: list[str]
    block_threshold: float


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "veto"}


@app.get("/policy", response_model=PolicySummary)
def get_policy() -> PolicySummary:
    try:
        policy = load_policy(get_settings().policy_file)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return PolicySummary(
        active_layers=[key for key, enabled in policy.layers.items() if enabled],
        registered_roles=policy.allowed_roles,
        block_threshold=policy.block_threshold,
    )
