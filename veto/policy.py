"""Policy as code, validated on every load and refreshed when the file changes."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

LEVELS = ("public", "internal", "confidential", "restricted")
LAYERS = {"ingestion", "prompt", "rules", "ml", "retrieval", "context", "mcp", "output"}


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    clearance: dict[str, Literal["public", "internal", "confidential", "restricted"]]
    allowed_link_domains: list[str]
    max_rows: int = Field(50, ge=1, le=100)
    requests_per_minute: int = Field(10, ge=1, le=100)
    approval_minutes: int = Field(15, ge=1, le=60)
    retrieval_limit: int = Field(5, ge=1, le=10)
    rule_weight: float = Field(0.65, gt=0, le=1)
    blocked_phrases: list[str] = Field(default_factory=list)
    allowed_email_domains: list[str] = Field(default_factory=list)
    allowed_roles: list[
        Literal["employee", "hr_manager", "finance_analyst", "auditor", "admin"]
    ]
    tool_allowlists: dict[str, list[str]]
    layers: dict[str, bool]
    block_threshold: float = Field(0.8, ge=0, le=1)
    quarantine_threshold: float = Field(0.5, ge=0, le=1)

    @model_validator(mode="after")
    def validate_controls(self):
        roles = set(self.allowed_roles)
        if (
            set(self.layers) != LAYERS
            or not roles
            or set(self.clearance) != roles
            or set(self.tool_allowlists) != roles
        ):
            raise ValueError("Explicit layer flags, clearances and tool lists required")
        if self.quarantine_threshold > self.block_threshold:
            raise ValueError("Invalid threshold order")
        return self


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
