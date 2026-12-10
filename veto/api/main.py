"""VETO local demonstration API with authenticated tool checks."""
from __future__ import annotations

import base64
import binascii

from fastapi import FastAPI, HTTPException, Depends
from veto.auth import current_role
from pydantic import BaseModel, Field

from veto.config import get_settings
from veto.core.guard import inspect_prompt
from veto.ingestion.guard import guard_document
from veto.mcp_gateway.gateway import MCPGateway, ToolManifest
from veto.output.guard import inspect_output
from veto.policy import load_policy

app = FastAPI(title="VETO", version="0.1.0")


class PolicySummary(BaseModel):
    active_layers: list[str]
    registered_roles: list[str]
    block_threshold: float


class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


class DocumentRequest(BaseModel):
    filename: str = Field(max_length=255)
    data_base64: str = Field(max_length=4_200_000)


class ToolCheckRequest(BaseModel):
    tool_name: str
    arguments: dict
    tainted: bool = False


DEMO_MANIFESTS = [
    ToolManifest(
        name="create_ticket",
        description="Create a simulated internal support ticket.",
        input_schema={"properties": {"subject": {"type": "string"}}, "required": ["subject"]},
    ),
    ToolManifest(
        name="send_email",
        description="Simulate an email to an approved internal address.",
        input_schema={"properties": {"to": {"type": "string"}, "subject": {"type": "string"}}, "required": ["to", "subject"]},
    ),
    ToolManifest(
        name="export_report",
        description="Simulate exporting up to 100 fictional report rows.",
        input_schema={"properties": {"limit": {"type": "integer"}}, "required": ["limit"]},
    ),
]


def policy():
    try:
        return load_policy(get_settings().policy_file)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Security policy unavailable") from exc


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "veto"}


@app.get("/policy", response_model=PolicySummary)
def get_policy() -> PolicySummary:
    current = policy()
    return PolicySummary(
        active_layers=[key for key, enabled in current.layers.items() if enabled],
        registered_roles=current.allowed_roles,
        block_threshold=current.block_threshold,
    )


@app.post("/scan/prompt")
def prompt_scan(request: TextRequest):
    result = inspect_prompt(request.text, policy())
    return {"decision": result.decision, "score": result.score, "reasons": result.reasons}


@app.post("/scan/output")
def output_scan(request: TextRequest):
    result = inspect_output(request.text)
    return {"decision": result.status, "safe_text": result.safe_text, "reasons": result.reasons}


@app.post("/scan/document")
def document_scan(request: DocumentRequest):
    try:
        payload = base64.b64decode(request.data_base64, validate=True)
        result = guard_document(request.filename, payload, policy().blocked_phrases)
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "decision": result.decision,
        "reasons": result.reasons,
        "pii_categories": result.pii_categories,
        "sanitized_text": result.text if result.decision != "QUARANTINE" else "",
    }


@app.post("/tools/check")
def tool_check(request: ToolCheckRequest, role: str = Depends(current_role)):
    current = policy()
    manifest = next((item for item in DEMO_MANIFESTS if item.name == request.tool_name), None)
    if manifest is None:
        return {"decision": "BLOCK", "reason": "unknown_tool"}
    outcome = MCPGateway(current, DEMO_MANIFESTS).authorize(
        role, manifest, request.arguments, tainted=request.tainted, approved=False
    )
    return {"decision": outcome.status, "reason": outcome.reason}


@app.post("/rag/chat")
def rag_chat(request: TextRequest, role: str = Depends(current_role)):
    from veto.retrieval.pipeline import answer
    try:
        return answer(request.text, role, policy())
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Local retrieval or model unavailable") from exc
