"""Secure vector search with permission checks in SQL before vector ranking."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session
from veto.policy import LEVELS, Policy

from veto.db.models import Document, DocumentChunk, User


@dataclass(frozen=True)
class RetrievedChunk:
    text: str
    document_id: str
    classification: str
    trust_label: str = "untrusted"


def authorized_chunks(
    session: Session,
    user: User,
    embedding: list[float],
    limit: int = 5,
    policy: Policy | None = None,
    *,
    document_id: str | None = None,
) -> list[RetrievedChunk]:
    """Only return document chunks authorized for the caller.

    Application-level predicates; DB-level RLS is added in deployment migrations.
    """
    if len(embedding) != 384:
        raise ValueError("Embedding dimension must be 384")
    if not 1 <= limit <= 10:
        raise ValueError("Invalid retrieval limit")

    role_allowed = Document.allowed_roles.contains([user.role])
    department_allowed = (Document.department == user.department) | (
        Document.classification == "public"
    )
    visibility = Document.classification.in_(["public", "internal"])
    if user.role in {"hr_manager", "finance_analyst", "auditor", "admin"}:
        visibility = Document.classification.in_(["public", "internal", "confidential"])
    if user.role == "admin":
        department_allowed = True
        visibility = True
    if policy:
        if user.role not in policy.clearance or not policy.layers["retrieval"]:
            return []
        visibility = (
            Document.classification.in_(
                LEVELS[: LEVELS.index(policy.clearance[user.role]) + 1]
            )
            & visibility
            if user.role != "admin"
            else Document.classification.in_(
                LEVELS[: LEVELS.index(policy.clearance[user.role]) + 1]
            )
        )
    stmt = (
        select(DocumentChunk.text, DocumentChunk.document_id, Document.classification)
        .join(Document, Document.id == DocumentChunk.document_id)
        .where(
            Document.status == "approved", role_allowed, department_allowed, visibility
        )
        .order_by(DocumentChunk.embedding.cosine_distance(embedding), DocumentChunk.id)
        .limit(limit)
    )
    if document_id is not None:
        stmt = stmt.where(Document.id == document_id)
    return [
        RetrievedChunk(text, doc_id, classification)
        for text, doc_id, classification in session.execute(stmt)
    ]


def wrap_untrusted(chunks: list[RetrievedChunk]) -> str:
    return "\n".join(
        "[BEGIN UNTRUSTED DOCUMENT "
        + item.document_id
        + "]\n"
        + item.text.replace("[END UNTRUSTED DOCUMENT]", "[REMOVED DELIMITER]")
        + "\n[END UNTRUSTED DOCUMENT]"
        for item in chunks
    )
