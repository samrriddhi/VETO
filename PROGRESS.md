# VETO implementation ledger

The baseline is 83e7468 (merged #1 foundation, #2 role authentication) plus fd33fb9 (subsequently merged in #3 and #4). The local build brief is the eight-phase AGENTS.md supplied alongside the project. The synopsis is historical background.

| Phase | At handoff | Remaining work identified |
|---|---|---|
| 1 | Scaffold, API health, Compose, Alembic and role tokens present | Validate policy semantics, seed documents, enforce identity, add persistence |
| 2 | Basic extractors, six patterns and quarantine decisions | Hidden content, remaining identifiers, Presidio, upload persistence and review |
| 3 | Standalone training and rule checks | Calibration, inference, explanations, data splits |
| 4 | SQL ranking, RLS and RAG in #3 | Ingestion link, context, local models, taint, policy and tests |
| 5 | Three sample manifests and a dry-run authorizer | All six SDK tools, pinning at transport, rate limiting, durable decisions |
| 6 | In-memory hash chain and limited output scans | Transactional chain, verification, incidents, leakage and category counts |
| 7 | Twenty seeds repeated to 600 detector inputs | Distinct mutations, grouped validation, outcome scoring and reports |
| 8 | Five local inspection tabs and CI | Ten connected views, demos, service tests and setup documentation |


## Submission check on December 14

A fresh checkout of merged main at 0beef0e used the existing Windows Python environment, local model files and Ubuntu NLP worker with fresh credentials and a disposable PostgreSQL database. Migration upgrade, downgrade to 0002_rls and re-upgrade succeeded. All 79 tests passed with 82% statement coverage. All seven doctor checks, seeding, controlled evaluation and five API scenarios passed. The API used an isolated loopback port. This check did not reinstall dependencies or download models.

The submission branch adds live report generation for the dashboard. Recomputing the breakdown from the existing 960 rows matched all six configurations and 234 calls.

## Windows setup verification

The Windows checkout now uses the optional [Ubuntu worker](docs/WINDOWS.md) for full Presidio detection with spaCy 3.8.7. Application Control remains enabled. PostgreSQL 16.16 with pgvector 0.8.6, MiniLM, Qwen3 1.7B, the API and dashboard run locally. The full Windows integration suite passed 78 tests with 82% statement coverage. Five live API demos passed. The controlled replay used Presidio and flagged 7 of 40 benign test cases. The subsequent [live sweep](docs/LIVE_RESULTS.md) used Qwen3 with Presidio enabled.

## December 11 review

The integration changes landed through the review history of #5 and #6. The research branch finishes the following work.

| Phase | Implemented and checked | Remaining boundary |
|---|---|---|
| 1 | Typed policy, configuration, role credentials, seed and schema | One fictional identity per role |
| 2 | File scanning, hidden text, custom Indian IDs and persisted reviews | Full NLP requires working Thinc. No OCR |
| 3 | Grouped LR training, calibration and explanations | Narrow synthetic training domain |
| 4 | MiniLM, SQL ACLs, RLS, context checks and Qwen | Local live check used qwen3:1.7b |
| 5 | Six tools, SDK transport, malicious fixture, rate limits, independent approval and result history | Local simulations only |
| 6 | Output guards, incidents, compliance summary, chained audit | Independent head retention is manual |
| 7 | 800 cases, six ablations, grouped metrics, reports and optional local generation | Controlled replay and live sweep completed with synthetic fixtures |
| 8 | Ten Streamlit views, Plotly, CI, setup commands and five scenarios | Streamlit AppTest covered the views using mocked HTTP |

Windows verification used isolated PostgreSQL 16.16 and pgvector 0.8.6, Python 3.11, local MiniLM and Qwen3. All five scripted scenarios passed. The local suite passed 71 tests with 81% statement coverage and the audit verifier accepted 24 rows. These checks used the reduced detector profile because Windows blocked a native Thinc module. The earlier Linux integration workflow ran 57 tests with Presidio enabled. Check the latest PR workflow for its independent results.
