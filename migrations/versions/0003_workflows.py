"""Review bindings, local outbox, rate windows and document metadata."""

from alembic import op
from veto.db.security import Review, Invocation, Outbox, DocumentScan, Canary

revision = "0003_workflows"
down_revision = "0002_rls"
branch_labels = depends_on = None
TABLES = [Review, Invocation, Outbox, DocumentScan, Canary]


def upgrade():
    for model in TABLES:
        model.__table__.create(op.get_bind())


def downgrade():
    for model in reversed(TABLES):
        model.__table__.drop(op.get_bind())
