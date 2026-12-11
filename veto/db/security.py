"""Persistent records used by the gateway and review workflows."""

from datetime import datetime, timezone
from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from veto.db.base import Base
from veto.db.models import new_id


def now() -> datetime:
    return datetime.now(timezone.utc)


class Review(Base):
    __tablename__ = "approval_reviews"
    approval_id: Mapped[str] = mapped_column(
        ForeignKey("approvals.id"), primary_key=True
    )
    digest: Mapped[str] = mapped_column(String(64))
    tainted: Mapped[bool]
    expires: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reviewer: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Invocation(Base):
    __tablename__ = "invocations"
    id: Mapped[str] = mapped_column(primary_key=True, default=new_id)
    actor_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    tool: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    __table_args__ = (Index("ix_invocation_window", "actor_id", "tool", "created_at"),)


class Outbox(Base):
    __tablename__ = "outbox"
    id: Mapped[str] = mapped_column(primary_key=True, default=new_id)
    actor_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    approval_id: Mapped[str | None] = mapped_column(
        ForeignKey("approvals.id"), unique=True
    )
    tool: Mapped[str]
    payload: Mapped[dict] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class DocumentScan(Base):
    __tablename__ = "document_scans"
    document_id: Mapped[str] = mapped_column(
        ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True
    )
    reasons: Mapped[list] = mapped_column(JSONB)
    digest: Mapped[str] = mapped_column(String(64))
    reviewer: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Canary(Base):
    __tablename__ = "canaries"
    token: Mapped[str] = mapped_column(Text, primary_key=True)
    document_id: Mapped[str] = mapped_column(
        ForeignKey("documents.id", ondelete="CASCADE")
    )
