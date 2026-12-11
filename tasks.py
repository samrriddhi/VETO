"""Cross-platform commands. Run from the repository root with Python 3.11."""

from pathlib import Path
import secrets
import subprocess
import sys
import os

PY = [sys.executable, "-m"]
COMMANDS = {
    "up": ["docker", "compose", "up", "-d", "--wait", "db"],
    "migrate": PY + ["alembic", "upgrade", "head"],
    "serve": PY
    + [
        "uvicorn",
        "veto.api.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
        "--no-access-log",
    ],
    "dashboard": PY
    + [
        "streamlit",
        "run",
        "veto/dashboard/app.py",
        "--server.address=127.0.0.1",
        "--browser.gatherUsageStats=false",
        "--server.headless=true",
    ],
    "test": PY + ["pytest", "-q"],
    "integration": PY + ["pytest", "-q", "--cov=veto", "--cov-report=term-missing"],
    "seed": PY + ["veto.db.seed"],
    "train": PY + ["veto.detectors.ml"],
    "evaluate": PY + ["veto.redteam"],
    "verify-chain": PY + ["veto.audit.store"],
    "demo": PY + ["veto.demo"],
    "doctor": PY + ["veto.doctor"],
}


def configure():
    """Create unique credentials once. Never replace existing database settings."""
    path = Path(".env")
    if path.exists():
        raise SystemExit("Existing .env preserved. See docs/SETUP.md for upgrades.")
    password = secrets.token_urlsafe(32)
    lines = (
        Path(".env.example")
        .read_text(encoding="utf8")
        .replace("CHANGE_DATABASE_PASSWORD", password)
        .splitlines()
    )
    with path.open("x", encoding="utf8") as handle:
        for line in lines:
            if line.startswith("VETO_TOKEN_") and line.endswith("="):
                line += secrets.token_urlsafe(36)
            handle.write(line + "\n")
    if os.name == "posix":
        path.chmod(0o600)
    print("Created .env with local credentials. Keep it private.")


def models():
    """Explicit one-time model acquisition. No inference data is transmitted."""
    from huggingface_hub import snapshot_download
    from veto.config import get_settings
    from veto.llm.local import require_loopback

    settings = get_settings()
    require_loopback(settings.ollama_url)
    if (
        not settings.ollama_model.startswith("qwen")
        or "cloud" in settings.ollama_model.lower()
        or "/" in settings.ollama_model
    ):
        raise SystemExit("Expected local Qwen tag")
    snapshot_download(
        "sentence-transformers/all-MiniLM-L6-v2",
        revision="1110a243fdf4706b3f48f1d95db1a4f5529b4d41",
        allow_patterns=["*.json", "vocab.txt", "model.safetensors"],
        local_dir="data/models/minilm",
        token=False,
    )
    subprocess.run(
        ["ollama", "pull", settings.ollama_model],
        check=True,
        env={**os.environ, "OLLAMA_HOST": settings.ollama_url},
    )


def main():
    options = ["configure", "models", *COMMANDS]
    if len(sys.argv) != 2 or sys.argv[1] not in options:
        raise SystemExit("Usage: python tasks.py [" + "|".join(options) + "]")
    name = sys.argv[1]
    if name == "configure":
        return configure()
    if name == "models":
        return models()
    env = {
        **os.environ,
        "HF_HUB_OFFLINE": "1",
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "TOKENIZERS_PARALLELISM": "false",
    }
    if name == "integration":
        env["VETO_TEST_RLS"] = "1"
    raise SystemExit(subprocess.call(COMMANDS[name], env=env))


if __name__ == "__main__":
    main()
