"""Loopback API. State-changing workflows share one transaction per request."""

import base64
from contextlib import contextmanager
from typing import Literal
from fastapi import Depends, FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from yaml import YAMLError
from veto.audit.store import compliance, record, verification
from veto.auth import current_role
from veto.api.research import router
from veto.config import get_settings
from veto.core.guard import inspect_prompt
from veto.db.base import create_session_factory
from veto.db.identity import identity
from veto.db.models import Document, SecurityIncident, User, Approval
from veto.db.security import DocumentScan, Review, Outbox, now
from veto.ingestion.guard import guard_document
from veto.ingestion.store import ingest
from veto.mcp_gateway.gateway import MCPGateway
from veto.mcp_gateway.service import request_tool, resolve
from veto.mcp_servers.catalog import CATALOG, BY_NAME
from veto.output.guard import inspect_output
from veto.policy import load_policy
from veto.retrieval.pipeline import answer

app = FastAPI(title="VETO", version="0.2.0")
app.include_router(router)
REVIEWERS = {"admin", "auditor"}


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse(status_code=422, content={"detail": "Invalid request fields"})


class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


class DocumentRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    data_base64: str = Field(max_length=4_200_000)

    def bytes(self):
        try:
            return base64.b64decode(self.data_base64, validate=True)
        except ValueError:
            raise HTTPException(400, "Invalid base64") from None


class Upload(DocumentRequest):
    department: Literal["operations", "finance", "hr", "audit", "security"]
    classification: Literal["public", "internal", "confidential", "restricted"]
    allowed_roles: list[str] = Field(min_length=1, max_length=5)


class ToolCheckRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=80)
    arguments: dict = Field(max_length=10)


class ToolRequest(ToolCheckRequest):
    model_config = ConfigDict(extra="forbid")


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    approve: bool


def policy():
    try:
        return load_policy(get_settings().policy_file)
    except (OSError, ValueError, YAMLError):
        raise HTTPException(503, "Security policy unavailable") from None


@contextmanager
def workflow(role: str, roles=None):
    current = policy()
    if role not in current.allowed_roles:
        raise HTTPException(403, "Role disabled")
    try:
        with create_session_factory().begin() as db:
            actor = identity(db, role)
            if not roles or role in roles:
                yield db, actor, current
                return
            record(db, actor, "access", "BLOCK", ["role_denied"], denied=True)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            503, "Local workflow unavailable. Check database, models and policy."
        ) from None
    raise HTTPException(403, "Insufficient permission")


@app.get("/health")
def health():
    return {"status": "ok", "service": "veto"}


@app.get("/policy")
def get_policy():
    p = policy()
    return dict(
        active_layers=[k for k, v in p.layers.items() if v],
        registered_roles=p.allowed_roles,
        block_threshold=p.block_threshold,
    )


@app.get("/session")
def session(role: str = Depends(current_role)):
    with workflow(role) as (_, user, p):
        return dict(
            username=user.username,
            presidio=get_settings().require_presidio,
            role=role,
            policy=p.model_dump(),
            tools=[
                m.model_dump() for m in CATALOG if m.name in p.tool_allowlists[role]
            ],
        )


# Stateless diagnostics have no database capabilities and no access to secrets.
@app.post("/scan/prompt")
def prompt_scan(request: TextRequest):
    return inspect_prompt(request.text, policy())


@app.post("/scan/output")
def output_scan(request: TextRequest):
    result = inspect_output(
        request.text, allowed_domains=set(policy().allowed_link_domains)
    )
    return dict(
        decision=result.status, safe_text=result.safe_text, reasons=result.reasons
    )


@app.post("/scan/document")
def document_scan(request: DocumentRequest):
    try:
        result = guard_document(
            request.filename, request.bytes(), policy().blocked_phrases
        )
    except ValueError:
        raise HTTPException(400, "Invalid document") from None
    return dict(
        decision=result.decision,
        reasons=result.reasons,
        pii_categories=result.pii_categories,
        sanitized_text=result.text,
    )


@app.post("/tools/check")
def tool_check(request: ToolCheckRequest, role: str = Depends(current_role)):
    if request.tool_name not in BY_NAME:
        return {"decision": "BLOCK", "reason": "unknown_tool"}
    gate = MCPGateway(policy(), CATALOG)
    result = gate.authorize(role, BY_NAME[request.tool_name], request.arguments)
    return dict(decision=result.status, reason=result.reason)


@app.post("/tools/execute")
def tools(request: ToolRequest, role: str = Depends(current_role)):
    with workflow(role) as (db, user, p):
        return request_tool(db, user, p, request.tool_name, request.arguments)


@app.post("/rag/chat")
def chat(request: TextRequest, role: str = Depends(current_role)):
    with workflow(role) as (db, user, p):
        return answer(db, user, request.text, p)


@app.post("/documents")
def documents(request: Upload, role: str = Depends(current_role)):
    with workflow(role, {"admin"}) as (db, user, p):
        try:
            return ingest(
                db,
                user,
                p,
                request.filename,
                request.bytes(),
                request.department,
                request.classification,
                request.allowed_roles,
            )
        except ValueError:
            raise HTTPException(400, "Invalid document, metadata or model") from None


@app.get("/quarantine")
def quarantines(role: str = Depends(current_role)):
    with workflow(role, REVIEWERS) as (db, _, p):
        rows = db.execute(
            select(Document, DocumentScan)
            .join(DocumentScan)
            .where(Document.status == "quarantined")
            .order_by(DocumentScan.created_at.desc())
            .limit(100)
        )
        return [
            dict(
                id=d.id,
                filename=d.filename,
                department=d.department,
                classification=d.classification,
                reasons=s.reasons,
                at=s.created_at,
            )
            for d, s in rows
        ]


@app.post("/quarantine/{key}/dismiss")
def dismiss(key: str, role: str = Depends(current_role)):
    with workflow(role, REVIEWERS) as (db, user, _):
        doc = db.scalar(
            select(Document)
            .where(Document.id == key, Document.status == "quarantined")
            .with_for_update()
        )
        if not doc:
            raise HTTPException(409, "No open quarantine")
        doc.status = "rejected"
        db.get(DocumentScan, key).reviewer = user.id
        record(db, user, "ingestion", "REJECTED", ["review_closed"])
        return {"decision": "REJECTED"}


@app.get("/tools/history")
def history(role: str = Depends(current_role)):
    with workflow(role) as (db, user, p):
        rows = db.scalars(
            select(Outbox)
            .where(Outbox.actor_id == user.id)
            .order_by(Outbox.created_at.desc())
            .limit(30)
        )
        return [
            dict(
                tool=r.tool,
                result=r.payload["result"],
                at=r.created_at,
                approval_id=r.approval_id,
            )
            for r in rows
            if r.tool in p.tool_allowlists[role]
            and p.layers["output"]
            and p.layers["mcp"]
        ]


@app.get("/approvals")
def approvals(role: str = Depends(current_role)):
    with workflow(role, REVIEWERS) as (db, _, p):
        rows = db.execute(
            select(Approval, Review, User.username)
            .join(Review, Review.approval_id == Approval.id)
            .join(User, User.id == Approval.actor_id)
            .where(Approval.status == "pending", Review.expires > now())
            .order_by(Review.expires)
            .limit(100)
        )
        return [
            dict(
                id=a.id,
                requester=username,
                tool=a.tool_name,
                arguments=a.safe_arguments,
                expires=r.expires,
                tainted=r.tainted,
            )
            for a, r, username in rows
        ]


@app.post("/approvals/{key}")
def review(key: str, request: ReviewRequest, role: str = Depends(current_role)):
    with workflow(role, REVIEWERS) as (db, user, p):
        result = resolve(db, user, p, key, request.approve)
        if result["decision"] == "CONFLICT":
            raise HTTPException(409, "Request closed or unavailable")
        return result


@app.get("/incidents")
def incidents(
    layer: str = "",
    severity: str = "",
    username: str = "",
    role: str = Depends(current_role),
):
    with workflow(role, REVIEWERS) as (db, _, p):
        stmt = select(SecurityIncident, User.username).join(User)
        if username:
            stmt = stmt.where(User.username == username)
        if layer:
            stmt = stmt.where(SecurityIncident.layer == layer)
        high = SecurityIncident.decision.in_(["BLOCK", "QUARANTINE", "FAILED"])
        if severity:
            stmt = stmt.where(high if severity == "high" else ~high)
        return [
            dict(
                user=u,
                layer=i.layer,
                decision=i.decision,
                reason=i.reason,
                at=i.created_at,
                severity="high"
                if i.decision in {"BLOCK", "QUARANTINE", "FAILED"}
                else "review",
            )
            for i, u in db.execute(
                stmt.order_by(SecurityIncident.created_at.desc()).limit(150)
            )
        ]


@app.get("/audit/verify")
def verify(role: str = Depends(current_role)):
    with workflow(role, REVIEWERS) as (db, _, p):
        return verification(db)


@app.get("/compliance")
def summary(role: str = Depends(current_role)):
    with workflow(role, REVIEWERS) as (db, _, p):
        return compliance(db)
