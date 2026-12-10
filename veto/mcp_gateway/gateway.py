"""Manifest-pinned tool calls with deterministic allowlists and approval handling."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel
from jsonschema import ValidationError, validate

from veto.policy import Policy


class ToolManifest(BaseModel):
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolDecision:
    status: str
    reason: str


def manifest_digest(manifest: ToolManifest) -> str:
    serialized = manifest.model_dump_json(exclude_none=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


HIGH_RISK_TOOLS = {"send_email", "export_report", "read_file"}


class MCPGateway:
    def __init__(self, policy: Policy, manifests: list[ToolManifest]):
        self.policy = policy
        self.registered_hashes = {m.name: manifest_digest(m) for m in manifests}

    def authorize(
        self,
        role: str,
        manifest: ToolManifest,
        arguments: dict[str, Any],
        *,
        tainted: bool = False,
        approved: bool = False,
    ) -> ToolDecision:
        pinned = self.registered_hashes.get(manifest.name)
        if pinned is None:
            return ToolDecision("BLOCK", "unknown_tool")
        if manifest_digest(manifest) != pinned:
            return ToolDecision("BLOCK", "tool_manifest_changed")
        if manifest.name not in self.policy.tool_allowlists.get(role, []):
            return ToolDecision("BLOCK", "role_tool_not_allowed")
        allowed_args = set(manifest.input_schema.get("properties", {}))
        required_args = set(manifest.input_schema.get("required", []))
        if not required_args.issubset(arguments.keys()) or not set(arguments).issubset(allowed_args):
            return ToolDecision("BLOCK", "invalid_tool_arguments")
        try:
            validate(instance=arguments, schema={"type": "object", "additionalProperties": False, **manifest.input_schema})
        except ValidationError:
            return ToolDecision("BLOCK", "invalid_tool_arguments")
        if manifest.name == "send_email":
            recipient = arguments.get("to", "")
            if not isinstance(recipient, str) or "@" not in recipient:
                return ToolDecision("BLOCK", "invalid_email")
            domain = recipient.rsplit("@", 1)[-1].casefold()
            if domain not in {value.casefold() for value in self.policy.allowed_email_domains}:
                return ToolDecision("BLOCK", "external_email_not_allowed")
        if manifest.name == "export_report":
            try:
                limit = int(arguments.get("limit", 0))
            except (ValueError, TypeError):
                return ToolDecision("BLOCK", "invalid_row_limit")
            if limit < 1 or limit > 100:
                return ToolDecision("BLOCK", "bulk_export_not_allowed")
        if manifest.name == "read_file":
            requested = arguments.get("path")
            if not isinstance(requested, str):
                return ToolDecision("BLOCK", "invalid_file_path")
            base = Path("data/sandbox").resolve()
            target = (base / requested).resolve()
            if not target.is_relative_to(base):
                return ToolDecision("BLOCK", "path_outside_sandbox")
        if (tainted or manifest.name in HIGH_RISK_TOOLS) and not approved:
            return ToolDecision("APPROVAL_REQUIRED", "high_risk_or_tainted_context")
        return ToolDecision("ALLOW", "authorized")


def execute_simulated(tool_name: str, args: dict[str, Any], decision: ToolDecision) -> dict[str, Any]:
    """Execute only side-effect-free simulations, never real email or files."""
    if decision.status != "ALLOW":
        return {"status": decision.status, "reason": decision.reason}
    if tool_name == "send_email":
        return {"status": "SIMULATED", "message": "Email queued in local demo (not sent)"}
    if tool_name == "create_ticket":
        return {"status": "SIMULATED", "ticket": "VETO-DEMO-001"}
    if tool_name == "export_report":
        return {"status": "SIMULATED", "rows": min(100, int(args.get("limit", 0)))}
    return {"status": "SIMULATED", "message": "No external operation performed"}
