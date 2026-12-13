"""Optional persistent local Presidio worker for Windows hosts with Ubuntu WSL."""

from __future__ import annotations

import atexit
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading

_lock = threading.Lock()
_process = None
_responses = None


def _read(pipe, results):
    try:
        for line in pipe:
            results.put(line)
    finally:
        results.put(None)


def close():
    global _process
    proc, _process = _process, None
    if proc is None:
        return
    try:
        proc.stdin.close()
        proc.wait(timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        proc.kill()
        proc.wait(timeout=5)


atexit.register(close)


def scan(text: str) -> list[tuple[str, int, int]]:
    """Pass untrusted data only through stdin. Never fall back to weaker detection."""
    global _process, _responses
    with _lock:
        try:
            if _process is None or _process.poll() is not None:
                root = Path(__file__).resolve().parents[2]
                cmd = [
                    str(Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"),
                    "-d",
                    "Ubuntu",
                    "-u",
                    "nobody",
                    "--cd",
                    str(root),
                    "--exec",
                    "/opt/veto-nlp/env/bin/python",
                    "-B",
                    "-u",
                    "-m",
                    "veto.detectors.wsl_nlp",
                ]
                _process = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                _responses = queue.Queue()
                threading.Thread(
                    target=_read, args=(_process.stdout, _responses), daemon=True
                ).start()
            _process.stdin.write(json.dumps(text, ensure_ascii=True) + "\n")
            _process.stdin.flush()
            line = _responses.get(timeout=90)
            if line is None:
                raise RuntimeError("NLP worker exited")
            rows = json.loads(line)
            if not isinstance(rows, list):
                raise ValueError("Invalid result")
            from veto.detectors.pii import _PATTERNS

            for name, start, end in rows:
                if name not in {
                    *_PATTERNS,
                    "CREDIT_CARD",
                    "EMAIL_ADDRESS",
                } or not 0 <= start < end <= len(text):
                    raise ValueError("Invalid span")
            return [tuple(row) for row in rows]
        except Exception:
            close()
            raise RuntimeError("Local WSL Presidio worker unavailable") from None


def serve():
    from veto.detectors.presidio import native_spans

    for line in sys.stdin:
        try:
            result = list(native_spans(json.loads(line)))
        except Exception:
            result = None
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    serve()
