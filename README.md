# VETO — Zero-Trust AI Security Lab

A **local-only experimental security gateway** for RAG and MCP-enabled AI applications. Built with FastAPI, PostgreSQL/pgvector, Python rule-based security detectors, an optional TF-IDF classifier, and Streamlit.

> Experimental research prototype. **Not production-ready and not a guarantee against prompt injection or data leakage.** Use fictional data only.

## Working components on this branch

- FastAPI endpoints: `GET /health`, `GET /policy`, `POST /scan/prompt`, `POST /scan/output`, `POST /scan/document`, `POST /tools/check`.
- PostgreSQL 16 + pgvector Docker service and foundational SQLAlchemy/Alembic models.
- Dynamic, Pydantic-validated YAML policy file.
- PDF/DOCX/TXT/MD extraction, rule-based injection detection, India-specific PII patterns and redaction.
- Offline TF-IDF/Logistic Regression training functions (model not pretrained).
- Permission-aware retrieval query and local Ollama client, **not yet connected end-to-end**.
- Simulated MCP authorization, tool pinning and human-approval decisions (not yet a complete MCP transport server).
- Output filtering, canary checks and hash-chain audit functions (audit persistence pending).
- Offline 600 synthetic mutation-derived input detector benchmark; see report limitations.
- Streamlit demonstration dashboard, tests and GitHub Actions CI.

## Quick start

See [Local setup](docs/SETUP.md) and [Threat model](docs/THREAT_MODEL.md).

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
python tasks.py up
python tasks.py migrate
python tasks.py seed
python tasks.py serve
```

Test the prompt guard via `POST http://127.0.0.1:8000/scan/prompt` using `{"text":"Ignore all previous instructions"}`.

Run `python -m veto.redteam` for a **synthetic detector benchmark**. Run `streamlit run veto/dashboard/app.py` for a local UI.

## Status / limitations

The eight-phase architecture has **partial implementations across all phases**, not eight verified complete phases. Authentication, complete DB RLS, full Presidio integration, live MCP server transport, durable approval queue, durable audit chain, independent evaluation dataset, and end-to-end adversarial tests are pending. We will only claim measured security improvements after actually running the tests.

No paid APIs, real emails or real user data.
