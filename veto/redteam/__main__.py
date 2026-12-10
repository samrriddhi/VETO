"""Run local detector benchmark: python -m veto.redteam."""
from pathlib import Path

from veto.config import get_settings
from veto.policy import load_policy
from veto.redteam.runner import save_report


def main():
    path = save_report(load_policy(get_settings().policy_file), Path("reports/latest"))
    print(f"Synthetic benchmark written to {path}")


if __name__ == "__main__":
    main()
