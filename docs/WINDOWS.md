# Optional Windows NLP worker

Keep native spaCy as the default when it loads successfully. On Windows hosts where Application Control blocks a native Thinc module, VETO also supports a local Ubuntu WSL 2 worker. Windows continues to run FastAPI, Streamlit, MiniLM, PostgreSQL and Ollama. Only the NLP detector runs inside the distribution. No TCP listener or external inference is required.

Use the distribution named Ubuntu and a Windows checkout readable by its unprivileged nobody account through the mounted drive. In Ubuntu provision a Python 3.11 virtual environment at /opt/veto-nlp/env with read and execute access for that account. Install the following packages in it using pip or uv.

```text
presidio-analyzer==2.2.366
spacy==3.8.7
thinc==8.3.6
numpy==2.2.6
https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
```

Set VETO_NLP_BACKEND=wsl and VETO_REQUIRE_PRESIDIO=true in the Windows .env. Restart the API and run python tasks.py doctor. The worker loads the project's existing recognizers, receives one JSON string per line over stdin and returns entity types and offsets. An invalid response, timeout or failed launch stops the scan. The first request may take longer as Ubuntu and the model start.

In environments with native spaCy use VETO_NLP_BACKEND=native. The WSL worker requires a locally trusted project checkout and Ubuntu installation. Never run the API as administrator. Keep Windows security controls enabled.
