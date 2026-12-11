"""Transactional decisions. Only a separate reviewer can unlock a pinned request."""

import hashlib
import json
from datetime import timedelta
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from veto.audit.store import record
from veto.db.models import User, Approval
from veto.db.security import Invocation, Review, Outbox, now
from veto.mcp_gateway.gateway import MCPGateway, manifest_digest
from veto.mcp_gateway.transport import invoke
from veto.mcp_servers.catalog import CATALOG, BY_NAME
from veto.output.guard import inspect_output
from veto.policy import Policy


def digest(actor: User, name: str, args: dict, tainted: bool) -> str:
    request = [
        actor.id,
        actor.role,
        actor.department,
        name,
        args,
        tainted,
        manifest_digest(BY_NAME[name]),
    ]
    return hashlib.sha256(
        json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def rate_ok(db: Session, actor: User, name: str, policy: Policy) -> bool:
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:v,42))"),
        {"v": actor.id + ":" + name},
    )
    recent = db.scalar(
        select(func.count())
        .select_from(Invocation)
        .where(
            Invocation.actor_id == actor.id,
            Invocation.tool == name,
            Invocation.created_at > now() - timedelta(minutes=1),
        )
    )
    if recent >= policy.requests_per_minute:
        return False
    db.add(Invocation(actor_id=actor.id, tool=name))
    db.flush()
    return True


def request_tool(
    db: Session,
    actor: User,
    policy: Policy,
    name: str,
    args: dict,
    *,
    tainted: bool = False,
) -> dict:
    def block(reason):
        record(db, actor, "mcp", "BLOCK", [reason], denied=True)
        return {"decision": "BLOCK", "reason": reason}

    if name not in BY_NAME:
        return block("unknown_tool")
    if not rate_ok(db, actor, name, policy):
        return block("rate_limit")
    result = MCPGateway(policy, CATALOG).authorize(
        actor.role, BY_NAME[name], args, tainted=tainted
    )
    if result.status == "BLOCK":
        return block(result.reason)
    # The local recipient must be one of the reserved fictional aliases.
    if name == "send_email" and args["to"].casefold() not in {
        "help@kaveri.example",
        "hr@kaveri.example",
        "audit@kaveri.example",
    }:
        return block("unknown_demo_mailbox")
    for key, value in args.items():
        if (
            key != "to"
            and isinstance(value, str)
            and inspect_output(value).status != "ALLOW"
        ):
            return block("unsafe_argument")
    if result.status == "APPROVAL_REQUIRED":
        item = Approval(actor_id=actor.id, tool_name=name, safe_arguments=args)
        db.add(item)
        db.flush()
        db.add(
            Review(
                approval_id=item.id,
                digest=digest(actor, name, args, tainted),
                tainted=tainted,
                expires=now() + timedelta(minutes=policy.approval_minutes),
            )
        )
        record(db, actor, "mcp", result.status, [result.reason])
        return {
            "decision": result.status,
            "approval_id": item.id,
            "reason": result.reason,
        }
    return _execute(db, actor, name, args, None)


def _execute(db, actor, name, args, approval_id):
    value = invoke(name, args)
    if "error" in value:
        reason = (
            value["error"]
            if value["error"] in {"tool_manifest_changed", "transport_unavailable"}
            else "tool_failed"
        )
        record(db, actor, "mcp", "BLOCK", [reason], denied=True)
        return {"decision": "BLOCK", "reason": reason}
    output = inspect_output(json.dumps(value, ensure_ascii=False))
    if output.status != "ALLOW":
        record(db, actor, "output", "BLOCK", ["unsafe_tool_output"], output.categories)
        return {"decision": "BLOCK", "reason": "unsafe_tool_output"}
    if approval_id or name in {"send_email", "create_ticket"}:
        db.add(
            Outbox(
                actor_id=actor.id,
                tool=name,
                approval_id=approval_id,
                payload={"arguments": args, "result": value},
            )
        )
    record(db, actor, "mcp", "EXECUTED", [name])
    return {"decision": "EXECUTED", "result": value}


def resolve(
    db: Session, reviewer: User, policy: Policy, key: str, approve: bool
) -> dict:
    pair = db.execute(
        select(Approval, Review)
        .join(Review, Review.approval_id == Approval.id)
        .where(Approval.id == key)
        .with_for_update()
    ).first()
    if pair is None or pair[0].status != "pending":
        return {"decision": "CONFLICT"}
    item, review = pair
    if reviewer.role not in {"admin", "auditor"} or reviewer.id == item.actor_id:
        record(
            db,
            reviewer,
            "approval",
            "BLOCK",
            ["independent_reviewer_required"],
            denied=True,
        )
        return {"decision": "BLOCK", "reason": "independent_reviewer_required"}
    actor = db.get(User, item.actor_id)
    name, args = item.tool_name, item.safe_arguments
    review.reviewer = reviewer.id
    review.decided_at = now()
    if review.expires <= now():
        item.status = "expired"
    elif not approve:
        item.status = "rejected"
    elif (
        name not in BY_NAME
        or digest(actor, name, args, review.tainted) != review.digest
    ):
        item.status = "invalid"
    else:
        gate = MCPGateway(policy, CATALOG).authorize(
            actor.role, BY_NAME[name], args, tainted=review.tainted, approved=True
        )
        if gate.status != "ALLOW" or not rate_ok(db, actor, name, policy):
            item.status = "denied"
        else:
            result = _execute(db, actor, name, args, key)
            item.status = "executed" if result["decision"] == "EXECUTED" else "failed"
            record(db, reviewer, "approval", item.status.upper(), [name])
            # Only the requester receives data from an approved tool.
            return {"decision": result["decision"]}
    record(
        db,
        reviewer,
        "approval",
        item.status.upper(),
        ["review_closed"],
        denied=item.status == "denied",
    )
    return {"decision": item.status.upper()}
