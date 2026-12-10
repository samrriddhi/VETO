"""Initial tables and pgvector extension.

Revision ID: 0001_initial
Revises:
"""
from alembic import op

from veto.db.base import Base
from veto.db import models  # noqa: F401

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    Base.metadata.create_all(bind=op.get_bind())


def downgrade():
    Base.metadata.drop_all(bind=op.get_bind())
