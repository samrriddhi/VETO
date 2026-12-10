"""Cross-platform development tasks: python tasks.py [up|migrate|serve|test|seed]."""
import subprocess
import sys


COMMANDS = {
    "up": ["docker", "compose", "up", "-d", "db"],
    "migrate": [sys.executable, "-m", "alembic", "upgrade", "head"],
    "serve": [sys.executable, "-m", "uvicorn", "veto.api.main:app", "--reload"],
    "test": [sys.executable, "-m", "pytest", "-q"],
    "seed": [sys.executable, "-m", "veto.db.seed"],
}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        raise SystemExit("Usage: python tasks.py [up|migrate|serve|test|seed]")
    raise SystemExit(subprocess.call(COMMANDS[sys.argv[1]]))


if __name__ == "__main__":
    main()
