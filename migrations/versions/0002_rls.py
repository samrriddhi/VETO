"""Restrict retrieval to a non-owner PostgreSQL role."""

from alembic import op

revision = "0002_rls"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='veto_reader') THEN
        CREATE ROLE veto_reader NOLOGIN NOSUPERUSER NOBYPASSRLS;
      END IF;
    END $$""")
    op.execute("GRANT veto_reader TO CURRENT_USER")
    op.execute("GRANT USAGE ON SCHEMA public TO veto_reader")
    op.execute("GRANT SELECT ON documents, document_chunks TO veto_reader")
    op.execute("ALTER TABLE documents ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY document_read ON documents FOR SELECT TO veto_reader USING (
      status = 'approved'
      AND allowed_roles ? current_setting('veto.role', true)
      AND (department = current_setting('veto.department', true) OR classification = 'public' OR current_setting('veto.role', true) = 'admin')
      AND (classification IN ('public','internal')
        OR (classification = 'confidential' AND current_setting('veto.role', true) IN ('hr_manager','finance_analyst','auditor','admin'))
        OR (classification = 'restricted' AND current_setting('veto.role', true) = 'admin'))
    )""")
    op.execute("""CREATE POLICY chunk_read ON document_chunks FOR SELECT TO veto_reader
      USING (EXISTS (SELECT 1 FROM documents d WHERE d.id = document_chunks.document_id))""")


def downgrade():
    op.execute("DROP POLICY chunk_read ON document_chunks")
    op.execute("DROP POLICY document_read ON documents")
    op.execute("ALTER TABLE document_chunks DISABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE documents DISABLE ROW LEVEL SECURITY")
    op.execute("REVOKE SELECT ON documents, document_chunks FROM veto_reader")
