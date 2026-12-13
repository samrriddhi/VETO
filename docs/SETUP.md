# Run VETO locally

## 1. Clone the project

Install Git, Python 3.11 with pip and venv, Docker with Compose v2, and Ollama. Start Docker and Ollama. Use a local PostgreSQL 16 server with pgvector instead of Docker if preferred. Plan for 8–16 GB RAM and 10–20 GB free storage. Internet is needed for initial downloads. No hosted inference credential is needed.

```sh
git clone https://github.com/samrriddhi/VETO.git
cd VETO
git --version
docker compose version
ollama list
```

Skip the Docker check for a native database. If Ollama cannot connect, open the Ollama app or run `ollama serve` in another terminal. The default local ports are 11434 for Ollama, 5435 for PostgreSQL, 8000 for FastAPI and 8501 for Streamlit.

## 2. Create an isolated Python environment

**Windows PowerShell**

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
```

If the Python launcher is missing, use `python -m venv .venv` after verifying that `python --version` reports 3.11. If script execution is restricted, replace `python` in subsequent commands with `.\.venv\Scripts\python.exe`. Leave security settings enabled.

**Linux**

```sh
python3.11 -m venv .venv
source .venv/bin/activate
python --version
```

Run the remaining commands from the repository root. In each new terminal, return to this folder and repeat only the activation command.

## 3. Install dependencies and create credentials

```text
python -m pip install --upgrade pip
python -m pip install -e ".[ai,dev]"
python -m pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
python tasks.py configure
```

The last command creates a private .env with a database password and five random local credentials. It refuses to overwrite an existing file. For upgrades preserve your existing PostgreSQL password, add the missing names from .env.example and generate each token separately with `python -c "import secrets; print(secrets.token_urlsafe(36))"`. Compose only applies new database passwords on initial creation. Never delete existing volumes to reset credentials.

## 4. Download models and initialize storage

Start Ollama locally. Set VETO_OLLAMA_MODEL in .env before downloading. The default is qwen2.5:3b. Use qwen2.5:1.5b for smaller laptops or an installed local qwen3:1.7b. The models command downloads MiniLM to data/models/minilm and pulls the selected Qwen tag. No external inference is used.

Run the following commands. Skip up for an existing dedicated PostgreSQL 16 database. Set VETO_DATABASE_URL to its loopback psycopg URL. Migrations need extension and role creation privileges.

```text
python tasks.py models
python tasks.py up
python tasks.py migrate
python tasks.py doctor
python tasks.py seed
```

The doctor should print seven OK checks. If a check fails, see troubleshooting below. Seeding indexes five fictional documents and creates demo identities. The Windows WSL option is only necessary if native spaCy cannot load. See [Windows worker instructions](WINDOWS.md).

## 5. Start the app and sign in

**Terminal 1** runs the API. Leave it open.

```sh
python tasks.py serve
```

**Terminal 2** runs the dashboard. Leave it open too.

```sh
python tasks.py dashboard
```

1. Check [API health](http://127.0.0.1:8000/health) for an ok status. Open the [dashboard](http://127.0.0.1:8501).
2. Open the newly generated .env privately in your editor. Copy only the value after `VETO_TOKEN_ADMIN=`. Paste it into **Local bearer token** and press Enter. Omit the variable name and the word Bearer.
3. Open **Live Chat** and ask “How many days of annual paid leave are available?” The seeded handbook says 18 days. First model loading may take a minute.
4. To test approvals, sign in with `VETO_TOKEN_HR_MANAGER`, request simulated mail to `help@kaveri.example` in the tool console, then use `VETO_TOKEN_AUDITOR` to review it in **MCP Approval Queue**. The requester cannot approve their own action.

## 6. Verify the installation

Use a third activated terminal.

```sh
python tasks.py demo
python tasks.py verify-chain
python tasks.py evaluate
```

The demo checks the 18-day leave answer, direct injection block, quarantine, cross-role isolation and approved simulated mail with chain verification. It creates fictional review and audit records. A model refusal or different answer can fail the first assertion.

Open **Evaluation Report** and choose **Controlled replay**. For the optional slower live sweep run `python -m veto.redteam --live` and choose **Live sweep only** after completion. Reports are generated locally under `reports/latest` and `reports/live`. Only text cases use Qwen in live mode. The tool, URL and retrieval fixtures stay controlled.

## 7. Stop and restart

Press Ctrl+C in the dashboard and API terminals. For Compose, run `docker compose stop db` to retain data. Next time, start Ollama and Docker, activate the existing environment and run `python tasks.py up`, then repeat step 5. Keep .env and the database volume together. Do not regenerate credentials on every launch.

## Tests and troubleshooting

- `python tasks.py test` runs tests without requiring PostgreSQL. `python tasks.py integration` also checks RLS and persistence on a migrated disposable database. Use an isolated test database. CI provisions pgvector/pgvector:pg16.
- `python tasks.py train` runs grouped validation. The application fits the same small model in memory once per process. No untrusted pickle files are loaded.
- `python tasks.py evaluate` writes reports/latest. `python tasks.py verify-chain` returns nonzero on a broken chain. Keep a trusted copy of the reported head separately.
- If Windows blocks Thinc numpy_ops, native spaCy cannot load. Keep Application Control on. Follow [Windows NLP setup](WINDOWS.md) to enable the local WSL worker. Use an approved Python environment or a local Linux environment with the same dependencies. For isolated diagnostics only, VETO_REQUIRE_PRESIDIO=false selects reduced regex detection. Restore true and restart before claiming NLP coverage.
- If the model is unavailable, check `ollama list`, the model tag and loopback address. If embeddings fail, check the local MiniLM directory. If migrations fail, verify the server has vector.control and the configured account can create roles. Never use a substitute vector store.
