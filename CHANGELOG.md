# Changelog

## Submission verification

- The live evaluation command now records generation counts and a per-layer breakdown for the dashboard, CSV and Markdown reports.
- Added a report regression test and a [measured results snapshot](docs/LIVE_RESULTS.md).

## Windows runtime update

- Added an optional local Ubuntu WSL worker for Presidio and spaCy on Windows hosts with application control restrictions. Native processing remains the default.
- Added pipe protocol and failure handling tests.

## 0.2.0 · 2026-12-11

- Phase 1 adds credential generation, policy validation, persistent workflow tables and fictional seed documents.
- Phase 2 inspects hidden content, registers Indian recognizers and stores guarded chunks or quarantine metadata.
- Phase 3 calibrates the grouped classifier and exposes contributing terms.
- Phase 4 connects authenticated pgvector retrieval and untrusted context to local Qwen.
- Phase 5 adds local MCP transport, manifest verification, rate limits, independent approval, an outbox and requester history.
- Phase 6 persists chained audit metadata and incidents, checks leak channels and summarizes identifier counts.
- Phase 7 replaces repeated detector inputs with grouped fixtures and measured C0–C5 replay reports.
- Phase 8 connects ten dashboard views, CI, setup checks and five local scenarios.

## 2026-12-10
- Phase 1: FastAPI, PostgreSQL 16/pgvector, schema, migration, YAML policies, seed users.
- Phase 2 (partial): TXT/MD/PDF/DOCX extraction, basic India-specific PII rules and document quarantine.
- Phase 3 (partial): prompt rules, risk scoring and locally trainable TF-IDF classifier.
- Phase 4 (partial): permission-aware SQL retrieval predicates and local Ollama client.
- Phase 5 (partial): independent MCP tool authorization, manifest hashing and simulated operations.
- Phase 6 (partial): output PII/URL/canary filtering and audit hash-chain primitives.
- Phase 7 (partial): 600 synthetic mutation-derived detector cases, evaluation metrics and report exporter.
- Phase 8 (partial): Streamlit security lab, setup/threat-model documentation and CI pipeline.
- Unimplemented advanced requirements and safety limitations are explicitly documented in `docs/THREAT_MODEL.md`.
