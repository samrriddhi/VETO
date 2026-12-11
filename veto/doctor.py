"""Check local prerequisites without printing any connection strings or tokens."""

import sys
import httpx
from sqlalchemy import text
from veto.auth import ROLES
from veto.config import get_settings
from veto.db.base import create_session_factory
from veto.llm.local import require_loopback, embed_local
from veto.policy import load_policy


def database():
    with create_session_factory()() as db:
        major, version, revision = db.execute(
            text(
                "SELECT current_setting('server_version_num')::int/10000,extversion,version_num FROM pg_extension CROSS JOIN alembic_version WHERE extname='vector'"
            )
        ).one()
        return major == 16 and bool(version) and revision == "0003_workflows"


def main():
    cfg = get_settings()
    tokens = [getattr(cfg, "token_" + r) for r in ROLES]

    def nlp():
        from veto.detectors.presidio import spans

        return cfg.require_presidio and any(
            k == "PAN" for k, _, _ in spans("PAN ABCDE1234F")
        )

    def model():
        with httpx.Client(timeout=5, trust_env=False) as client:
            tags = (
                client.get(require_loopback(cfg.ollama_url) + "/api/tags")
                .raise_for_status()
                .json()["models"]
            )
        return any(m["name"] == cfg.ollama_model for m in tags)

    checks = {
        "Python 3.11": lambda: sys.version_info[:2] == (3, 11),
        "Policy": lambda: all(load_policy(cfg.policy_file).layers.values()),
        "Distinct credentials": lambda: (
            len(set(tokens)) == len(ROLES) and min(map(len, tokens)) >= 32
        ),
        "PostgreSQL 16, pgvector, schema": database,
        "Local Qwen": model,
        "Presidio and spaCy": nlp,
        "MiniLM 384": lambda: len(embed_local("Kaveri Finserv")) == 384,
    }
    failed = False
    for name, check in checks.items():
        try:
            ok = check()
        except Exception as exc:
            ok = False
            name += f" ({type(exc).__name__})"
        print("OK" if ok else "CHECK", name, flush=True)
        failed |= not ok
    raise SystemExit(int(failed))


if __name__ == "__main__":
    main()
