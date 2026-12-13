# VETO · Local AI security lab

Investigate how an internal assistant handles untrusted documents, sensitive identifiers and tool proposals at fictional Kaveri Finserv. Run the same controlled attack with different defenses, inspect the decision trace and verify the database audit chain.

[Windows NLP setup](docs/WINDOWS.md) · [Setup and demos](docs/SETUP.md) · [Eight-phase progress](PROGRESS.md) · [Threat model](docs/THREAT_MODEL.md) · [Evaluation design](docs/EVALUATION.md) · [Changes](CHANGELOG.md)

[Measured Qwen sweep](docs/LIVE_RESULTS.md) covers 960 scored evaluations. With all guards enabled, no attack met the success criterion in 120 trials and 10 of 40 benign requests triggered intervention.

## Run on a new computer

```sh
git clone https://github.com/samrriddhi/VETO.git
cd VETO
```

Follow the [Windows and Linux installation guide](docs/SETUP.md) to install Python 3.11 dependencies, generate credentials, download models, migrate PostgreSQL and sign in. A clone contains source code only. Each computer creates its own local database, tokens and reports. The original laptop's shortcuts are optional.

## Architecture

```mermaid
flowchart LR
  UI[Streamlit] --> API[FastAPI + role credentials]
  API --> Scan[Document guard]
  Scan -->|sanitized chunks| PG[(PostgreSQL 16 + pgvector)]
  Scan -->|reasons only| Review[Quarantine]
  API --> Input[Rules + calibrated LR]
  Input --> ACL[SQL permissions + RLS]
  ACL --> PG
  PG --> Context[Untrusted context guard]
  Context --> Q[Local Qwen]
  Q --> Output[Output guard]
  Output --> UI
  Q --> Gate[MCP gateway]
  Gate --> Approval[Independent approval]
  Approval --> SDK[Local stdio tools]
  Gate --> SDK
  API --> Audit[Chained audit + incidents]
  Audit --> PG
```

Start with Python 3.11 and the [setup guide](docs/SETUP.md). After setup run `python tasks.py serve` and `python tasks.py dashboard` in separate terminals. Run `python tasks.py demo` for five assertions against the API or `python tasks.py evaluate` for the held-out C0–C5 report. API documentation is at http://127.0.0.1:8000/docs.

Only fictional data belongs here. Local model downloads are a setup step. Inference, storage, MCP and evaluation are local. The benchmark uses scripted vulnerable responses by default. It cannot establish a live attack success rate, production security or legal compliance.
