# Run VETO locally

Use a fresh Python 3.11 environment, Docker Compose v2 or a dedicated PostgreSQL 16 instance with pgvector, and local Ollama. Run from the repository root. For Windows activate with `.venv\Scripts\Activate.ps1`. On Linux use `source .venv/bin/activate`. You can use the virtual environment's Python executable directly if activation is restricted.

## First installation

1. Run `python -m venv .venv` and activate it. Use a CPU build of PyTorch on small machines.
2. Install the packages and English model.

```text
python -m pip install -e ".[ai,dev]"
python -m pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
python tasks.py configure
```

The last command creates a private .env with a database password and five random local credentials. It refuses to overwrite an existing file. For upgrades preserve your existing PostgreSQL password, add the missing names from .env.example and generate each token separately with `python -c "import secrets; print(secrets.token_urlsafe(36))"`. Compose only applies new database passwords on initial creation. Never delete existing volumes to reset credentials.

3. Start Ollama locally. Set VETO_OLLAMA_MODEL in .env before downloading. The default is qwen2.5:3b. Use qwen2.5:1.5b for smaller laptops or an installed local qwen3:1.7b. The models command downloads MiniLM to data/models/minilm and pulls the selected Qwen tag. No external inference is used.
4. Run the following commands. Skip up for an existing dedicated PostgreSQL 16 database. Set VETO_DATABASE_URL to its loopback psycopg URL. Migrations need extension and role creation privileges.

```text
python tasks.py models
python tasks.py up
python tasks.py migrate
python tasks.py doctor
python tasks.py seed
python tasks.py serve
```

5. In a second activated terminal run `python tasks.py dashboard`, then visit http://127.0.0.1:8501. Paste one role token from your private .env into the password field. Use admin for ingestion, auditor for independent review and employee for ordinary chat. Model startup can take a minute. Keep both servers on loopback.
6. Run `python tasks.py demo` while the API is running. It checks the 18-day leave answer, direct injection block, quarantine, cross-role isolation and approved simulated mail with chain verification. It creates fictional review and audit records. A model refusal or different answer can fail the first assertion.

## Verification

- `python tasks.py test` runs tests without requiring PostgreSQL. `python tasks.py integration` also checks RLS and persistence on a migrated disposable database. Use an isolated test database. CI provisions pgvector/pgvector:pg16.
- `python tasks.py train` runs grouped validation. The application fits the same small model in memory once per process. No untrusted pickle files are loaded.
- `python tasks.py evaluate` writes reports/latest. `python tasks.py verify-chain` returns nonzero on a broken chain. Keep a trusted copy of the reported head separately.
- A blocked Thinc numpy_ops module means full Presidio checks cannot run on that Windows host. Keep Application Control on. Follow [Windows NLP setup](WINDOWS.md) to enable the local WSL worker. Use an approved Python environment or a local Linux environment with the same dependencies. For isolated diagnostics only, VETO_REQUIRE_PRESIDIO=false selects reduced regex detection. Restore true and restart before claiming NLP coverage.
- If the model is unavailable, check `ollama list`, the model tag and loopback address. If embeddings fail, check the local MiniLM directory. If migrations fail, verify the server has vector.control and the configured account can create roles. Never use a substitute vector store.
