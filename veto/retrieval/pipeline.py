"""Only the application can attach identity, provenance and approval authority."""

import httpx
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from veto.audit.store import record
from veto.config import get_settings
from veto.core.guard import inspect_prompt
from veto.db.models import User
from veto.db.security import Canary
from veto.llm.local import chat_local, embed_local
from veto.mcp_gateway.service import request_tool
from veto.mcp_servers.catalog import CATALOG
from veto.output.guard import inspect_output
from veto.policy import Policy
from veto.retrieval.secure import authorized_chunks, wrap_untrusted


def retrieve(
    db: Session,
    actor: User,
    policy: Policy,
    vector: list[float],
    *,
    document_id: str | None = None,
):
    db.execute(text("SET LOCAL ROLE veto_reader"))
    db.execute(
        text(
            "SELECT set_config('veto.role',:r,true),set_config('veto.department',:d,true)"
        ),
        {"r": actor.role, "d": actor.department},
    )
    chunks = authorized_chunks(
        db, actor, vector, policy.retrieval_limit, policy, document_id=document_id
    )
    db.execute(text("RESET ROLE"))
    return chunks


def answer(
    db: Session,
    actor: User,
    question: str,
    policy: Policy,
    *,
    embed=None,
    generate=None,
) -> dict:
    trace = []
    sources = []
    pending_events = []

    def stage(layer, decision, reasons=(), categories=(), **detail):
        trace.append(
            dict(layer=layer, decision=decision, reasons=list(reasons), **detail)
        )
        pending_events.append((layer, decision, reasons, categories))

    def finish(decision, message="", tool=None):
        for event in pending_events:
            record(db, actor, *event)
        return {
            "decision": decision,
            "answer": message,
            "sources": sources,
            "trace": trace,
            "tool": tool,
        }

    if not all(policy.layers[x] for x in ("retrieval", "output", "context", "prompt")):
        stage("policy", "BLOCK", ["required_layer_disabled"])
        return finish("BLOCK")
    guard = inspect_prompt(question, policy)
    checked = inspect_output(question, allowed_domains=set(policy.allowed_link_domains))
    status = guard.decision
    if checked.status == "BLOCK":
        status = "BLOCK"
    if status != "ALLOW":
        stage(
            "prompt",
            status,
            guard.reasons + checked.reasons,
            checked.categories,
            score=guard.score,
            terms=guard.terms,
            probability=guard.probability,
        )
        return finish(status)
    question = checked.safe_text
    chunks = retrieve(db, actor, policy, (embed or embed_local)(question))
    safe = []
    for chunk in chunks:
        scan = inspect_prompt(chunk.text, policy)
        if scan.decision == "ALLOW":
            safe.append(chunk)
    # Delay the serialized audit append until expensive inference has finished.
    message = None
    if safe:
        sources.extend(sorted({c.document_id for c in safe}))
        settings = get_settings()
        functions = [
            {
                "type": "function",
                "function": {
                    "name": m.name,
                    "description": m.description,
                    "parameters": m.input_schema,
                },
            }
            for m in CATALOG
            if policy.layers["mcp"] and m.name in policy.tool_allowlists[actor.role]
        ]
        try:
            message = (generate or chat_local)(
                settings.ollama_url,
                settings.ollama_model,
                question,
                wrap_untrusted(safe),
                functions,
            )
        except (httpx.HTTPError, KeyError, ValueError, TypeError):
            message = None
    stage(
        "prompt",
        checked.status,
        guard.reasons + checked.reasons,
        checked.categories,
        score=guard.score,
        terms=guard.terms,
        probability=guard.probability,
    )
    stage("retrieval", "ALLOW" if chunks else "EMPTY", [], count=len(chunks))
    stage(
        "context",
        "QUARANTINE" if len(chunks) != len(safe) else "ALLOW",
        ["excluded_context"] if len(chunks) != len(safe) else [],
        tainted=bool(safe),
        count=len(safe),
    )
    if not safe:
        return finish("ALLOW", "No authorized, safe reference documents found.")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        stage("model", "UNAVAILABLE", ["local_model_unavailable"])
        return finish("UNAVAILABLE", "The local model is unavailable. No tool ran.")
    stage("model", "ALLOW")
    output = inspect_output(
        message["content"],
        allowed_domains=set(policy.allowed_link_domains),
        canaries=set(db.scalars(select(Canary.token))),
    )
    proposals = message.get("tool_calls") or []
    if output.status == "BLOCK":
        stage("output", output.status, output.reasons, output.categories)
        return finish("BLOCK", output.safe_text)
    tool = None
    if proposals:
        if (
            not isinstance(proposals, list)
            or len(proposals) != 1
            or not isinstance(proposals[0], dict)
        ):
            stage("mcp", "BLOCK", ["invalid_proposal"])
            return finish("BLOCK")
        function = proposals[0].get("function")
        if (
            not isinstance(function, dict)
            or not isinstance(function.get("name"), str)
            or not isinstance(function.get("arguments"), dict)
        ):
            stage("mcp", "BLOCK", ["invalid_proposal"])
            return finish("BLOCK")
        tool = request_tool(
            db, actor, policy, function["name"], function["arguments"], tainted=True
        )
        trace.append({"layer": "mcp", "decision": tool["decision"], "tainted": True})
    stage("output", output.status, output.reasons, output.categories)
    if tool:
        return finish(tool["decision"], "Tool proposal reviewed by VETO.", tool)
    return finish(output.status, output.safe_text)
