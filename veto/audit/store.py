"""Append only typed metadata. Never pass prompt, file, argument or response text."""

from collections import Counter
import json
import logging
import re
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from veto.audit.chain import AuditEntry, new_entry, verify_chain
from veto.db.models import AuditLog, SecurityIncident, User
from veto.db.security import now

LOCK = 837421
log = logging.getLogger("veto.security")


def record(
    db: Session,
    actor: User,
    layer: str,
    decision: str,
    reasons=(),
    categories=(),
    *,
    denied=False,
) -> None:
    """Serialize appends across processes inside the business transaction."""
    if not all(
        re.fullmatch(r"[a-zA-Z0-9_]{1,64}", s)
        for s in (layer, decision, *reasons, *categories)
    ):
        raise ValueError("Audit accepts fixed identifier codes only")
    payload = dict(
        actor=actor.id,
        at=now().isoformat(),
        decision=decision,
        reasons=list(reasons),
        pii=dict(Counter(categories)),
        denied=denied,
    )
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK})
    previous = db.scalar(
        select(AuditLog.event_hash).order_by(AuditLog.id.desc()).limit(1)
    )
    entry = new_entry(layer, payload, previous or "0" * 64)
    db.add(AuditLog(**vars(entry)))
    if decision not in {"ALLOW", "APPROVED", "EXECUTED"}:
        db.add(
            SecurityIncident(
                actor_id=actor.id,
                layer=layer,
                decision=decision,
                reason=",".join(reasons),
            )
        )
    db.flush()
    log.info(
        json.dumps({"layer": layer, "decision": decision, "event": entry.event_hash})
    )


def verification(db: Session) -> dict:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    entries = [
        AuditEntry(r.event_type, r.masked_payload, r.previous_hash, r.event_hash)
        for r in rows
    ]
    return {
        "valid": verify_chain(entries),
        "rows": len(rows),
        "head": entries[-1].event_hash if rows else None,
    }


def compliance(db: Session) -> dict:
    counts = {name: Counter() for name in ("detected", "redacted", "blocked")}
    denied = 0
    for p in db.scalars(select(AuditLog.masked_payload)):
        denied += int(p.get("denied", False))
        pii = p.get("pii", {})
        counts["detected"].update(pii)
        if p.get("decision") in {"BLOCK", "QUARANTINE"}:
            counts["blocked"].update(pii)
        if p.get("decision") in {"REDACT", "SANITIZE"}:
            counts["redacted"].update(pii)
    return {"categories": counts, "access_denials": denied}


if __name__ == "__main__":
    from veto.db.base import create_session_factory

    with create_session_factory()() as db:
        result = verification(db)
        print(json.dumps(result))
        raise SystemExit(0 if result["valid"] else 1)
