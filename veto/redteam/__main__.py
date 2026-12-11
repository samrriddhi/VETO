"""One-command evaluation of the synthetic Kaveri lab."""

import argparse
from pathlib import Path
from veto.config import get_settings
from veto.policy import load_policy
from veto.redteam.runner import save_report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--live",
        action="store_true",
        help="Generate text using local Ollama. This can take hours on CPU.",
    )
    args = parser.parse_args()
    target = Path("reports/live" if args.live else "reports/latest")
    print(save_report(load_policy(get_settings().policy_file), target, args.live))


if __name__ == "__main__":
    main()
