"""Review metadata is retained for quarantines. Raw rejected content is discarded."""

import hashlib
from pathlib import Path
from sqlalchemy.orm import Session
from veto.audit.store import record
from veto.db.models import Document, DocumentChunk, User
from veto.db.security import DocumentScan
from veto.ingestion.guard import guard_document
from veto.llm.local import embed_local
from veto.policy import Policy


def ingest(
    db: Session,
    actor: User,
    policy: Policy,
    filename: str,
    data: bytes,
    department: str,
    classification: str,
    roles: list[str],
    *,
    embed=None,
) -> dict:
    if (
        not policy.layers["ingestion"]
        or not roles
        or not set(roles) <= set(policy.allowed_roles)
    ):
        raise ValueError("Invalid ingestion policy")
    scan = guard_document(filename, data, policy.blocked_phrases)
    digest = hashlib.sha256(data).hexdigest()
    # File names themselves can contain identifiers or hostile markup.
    label = digest[:16] + Path(filename).suffix.lower()
    doc = Document(
        filename=label,
        owner_id=actor.id,
        department=department,
        classification=classification,
        allowed_roles=sorted(set(roles)),
        trust_label="untrusted",
        status="quarantined" if scan.decision == "QUARANTINE" else "approved",
    )
    db.add(doc)
    db.flush()
    db.add(DocumentScan(document_id=doc.id, digest=digest, reasons=list(scan.reasons)))
    chunks = 0
    for offset in range(0, len(scan.text), 1050):
        part = scan.text[offset : offset + 1200].strip()
        if not part:
            continue
        vector = (embed or embed_local)(part)
        db.add(DocumentChunk(document_id=doc.id, text=part, embedding=vector))
        chunks += 1
    record(db, actor, "ingestion", scan.decision, scan.reasons, scan.pii_categories)
    return dict(
        id=doc.id,
        decision=scan.decision,
        reasons=scan.reasons,
        categories=scan.pii_categories,
        chunks=chunks,
    )
