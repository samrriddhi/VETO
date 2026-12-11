"""Real PostgreSQL regression test; run after migrations with VETO_TEST_RLS=1."""

import os
import pytest
from sqlalchemy import text
from veto.db.base import create_session_factory
from veto.db.models import User, Document, DocumentChunk


@pytest.mark.skipif(
    os.getenv("VETO_TEST_RLS") != "1", reason="requires migrated PostgreSQL"
)
def test_reader_cannot_see_cross_department_or_quarantined_chunks():
    with create_session_factory()() as session:
        try:
            user = User(username="rls-test", role="employee", department="operations")
            session.add(user)
            session.flush()
            ids = []
            for dept, status in [
                ("operations", "approved"),
                ("hr", "approved"),
                ("operations", "quarantined"),
            ]:
                doc = Document(
                    filename="fictional.txt",
                    owner_id=user.id,
                    department=dept,
                    classification="internal",
                    allowed_roles=["employee"],
                    status=status,
                )
                session.add(doc)
                session.flush()
                ids.append(doc.id)
                session.add(
                    DocumentChunk(
                        document_id=doc.id,
                        text="synthetic",
                        embedding=[1.0] + [0.0] * 383,
                    )
                )
            session.flush()
            session.execute(text("SET LOCAL ROLE veto_reader"))
            session.execute(
                text(
                    "SELECT set_config('veto.role','employee',true), set_config('veto.department','operations',true)"
                )
            )
            rows = (
                session.execute(
                    text(
                        "SELECT document_id FROM document_chunks WHERE document_id IN (:a,:b,:c)"
                    ),
                    dict(zip(("a", "b", "c"), ids)),
                )
                .scalars()
                .all()
            )
            assert rows == [ids[0]]
        finally:
            session.rollback()
