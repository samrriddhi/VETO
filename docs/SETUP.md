# Local setup

Prerequisites: Python 3.11, Docker Desktop (or PostgreSQL 16 + pgvector manually), local Ollama for later RAG demos.

1. Create a virtual environment: `python -m venv .venv`.
2. Activate it using the shell supported by your operating system.
3. Install: `python -m pip install -e ".[dev]"`.
4. Copy `.env.example` to `.env` and adjust local-only values.
5. Start PostgreSQL: `python tasks.py up`.
6. Apply database migrations: `python tasks.py migrate`.
7. Load fictional users: `python tasks.py seed`.
8. Start FastAPI: `python tasks.py serve`.
9. Run tests: `python tasks.py test`.
10. Run the synthetic evaluation: `python -m veto.redteam`.
11. Start dashboard: `streamlit run veto/dashboard/app.py`.

If Docker is unavailable, use a locally installed PostgreSQL instance with the
pgvector extension and update `VETO_DATABASE_URL`. Do not expose demo services
to the network or use real records.

The project is under active development; see the threat model for incomplete features.
