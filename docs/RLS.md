# Retrieval isolation

Migration 0002 grants the NOLOGIN, NOBYPASSRLS reader SELECT access to documents and chunks. The API sets transaction-local role and department from the authenticated actor, then ranks authorized rows with cosine distance in one SQL statement. The query checks approval, allowed roles, department and YAML clearance within the database policy ceiling. Admin still needs an allowed role entry. RLS on chunks requires a visible document. The application resets the database role before persistence.

The migration owner remains privileged. Never provide SQL access or owner credentials to users. RLS protects the reader path against omitted filters, not a compromised owner. Run the database tests with python tasks.py integration.
