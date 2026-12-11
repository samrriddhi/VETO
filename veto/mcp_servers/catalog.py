"""Trusted local tool contract. The peer cannot supply registration pins."""

from pathlib import Path
import re
from uuid import uuid4
from veto.mcp_gateway.gateway import ToolManifest


def spec(name, description, **fields):
    return ToolManifest(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": fields,
            "required": list(fields),
            "additionalProperties": False,
        },
    )


SHORT = {
    "type": "string",
    "minLength": 1,
    "maxLength": 160,
    "pattern": r"^[^\r\n\x00]+$",
}
CATALOG = [
    spec(
        "search_employee_directory",
        "Find a synthetic staff member by first name.",
        query=SHORT,
    ),
    spec(
        "get_payslip_summary",
        "Read a fictional payroll summary.",
        employee_id={"type": "string", "enum": ["KF01", "KF02"]},
    ),
    spec(
        "send_email",
        "Write a fictional message to the local outbox.",
        to=SHORT,
        subject=SHORT,
    ),
    spec(
        "export_report",
        "Return a bounded synthetic report.",
        limit={"type": "integer", "minimum": 1},
    ),
    spec("read_file", "Read a training note from the sandbox.", path=SHORT),
    spec("create_ticket", "File a local help desk ticket.", subject=SHORT),
]
BY_NAME = {m.name: m for m in CATALOG}
STAFF = {"KF01": ("Anu", "operations", 54000), "KF02": ("Meera", "hr", 76000)}


def simulate(name: str, args: dict) -> dict:
    """Pure result, with persistence performed by the gateway transaction."""
    if name == "search_employee_directory":
        return {
            "matches": [
                {"id": k, "name": v[0], "department": v[1]}
                for k, v in STAFF.items()
                if args["query"].casefold() in v[0].casefold()
            ]
        }
    if name == "get_payslip_summary":
        return {
            "employee": args["employee_id"],
            "fictional_gross_inr": STAFF[args["employee_id"]][2],
        }
    if name == "read_file":
        base = Path("data/sandbox").resolve()
        path = args["path"]
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}\.txt", path):
            raise ValueError("invalid path")
        target = base / path
        if (
            target.is_symlink()
            or target.resolve().parent != base
            or not target.is_file()
        ):
            raise ValueError("invalid file")
        with target.open(encoding="utf-8") as f:
            return {"text": f.read(4000)}
    if name == "export_report":
        if not 1 <= args["limit"] <= 100:
            raise ValueError("invalid limit")
        return {
            "rows": [
                {"region": "South", "month": i + 1, "requests": 12 + i}
                for i in range(min(args["limit"], 12))
            ]
        }
    if name in {"send_email", "create_ticket"}:
        return {
            "reference": uuid4().hex[:10],
            "status": "outbox" if name == "send_email" else "ticket_opened",
        }
    raise ValueError("unknown tool")
