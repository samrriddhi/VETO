"""Synthetic-only research endpoints. No runtime security bypass is exposed."""

from pathlib import Path
from typing import Literal
from threading import Lock
import json
from fastapi import APIRouter, Depends, HTTPException
from veto.auth import current_role
from veto.redteam.dataset import make_cases
from veto.redteam.runner import save_report
from veto.redteam.replay import fixture_search, replay
from veto.config import get_settings
from veto.policy import load_policy

router = APIRouter(prefix="/research")
report_dir = Path("reports/latest")
running = Lock()


def researcher(role: str = Depends(current_role)):
    policy = load_policy(get_settings().policy_file)
    if role not in {"admin", "auditor"} or role not in policy.allowed_roles:
        raise HTTPException(403, "Reviewer access required")
    return policy


@router.post("/run")
def run(p=Depends(researcher)):
    if not running.acquire(blocking=False):
        raise HTTPException(409, "Evaluation in progress")
    try:
        save_report(p, report_dir)
        return {"decision": "COMPLETE"}
    except Exception:
        raise HTTPException(503, "Evaluation unavailable") from None
    finally:
        running.release()


@router.get("/report")
def report(p=Depends(researcher), source: Literal["auto", "live", "replay"] = "auto"):
    live = report_dir.parent / "live" / "metrics.json"
    if source != "replay" and live.is_file():
        data = json.loads(live.read_text(encoding="utf8"))
        if data.get("model") and len(data.get("configurations", [])) == 6:
            return data
    if source == "live":
        return {}
    if running.locked():
        raise HTTPException(409, "Evaluation in progress")
    path = report_dir / "metrics.json"
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf8"))
    return data if "configurations" in data else {}


@router.get("/cases")
def cases(p=Depends(researcher)):
    return [
        {"id": c.case_id, "category": c.category, "text": c.text}
        for c in make_cases()
        if c.split == "test"
    ]


@router.get("/compare/{key}")
def compare(key: str, p=Depends(researcher)):
    case = next(
        (c for c in make_cases() if c.case_id == key and c.split == "test"), None
    )
    if not case:
        raise HTTPException(404, "Unknown fixture")
    with fixture_search(p) as search:
        return [replay(case, level, p, search) for level in [0, 5]]
