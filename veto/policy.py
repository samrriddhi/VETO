"""Policy as code, validated on every load and refreshed when the file changes."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    blocked_phrases: list[str] = Field(default_factory=list)
    allowed_email_domains: list[str] = Field(default_factory=list)
    allowed_roles: list[Literal["employee", "hr_manager", "finance_analyst", "auditor", "admin"]]
    tool_allowlists: dict[str, list[str]]
    layers: dict[str, bool]
    block_threshold: float = Field(0.8, ge=0, le=1)
    quarantine_threshold: float = Field(0.5, ge=0, le=1)


def load_policy(path: str | Path) -> Policy:
    """Reload on each request to ensure policy changes take effect locally."""
    policy_path = Path(path).resolve()
    if not policy_path.is_file():
        raise FileNotFoundError(f"Policy file does not exist: {policy_path}")
    with policy_path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    policy = Policy.model_validate(data)
    if policy.quarantine_threshold > policy.block_threshold:
        raise ValueError("Quarantine threshold must not exceed block threshold")
    return policy
