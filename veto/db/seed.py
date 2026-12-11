"""Idempotent fictional fixtures, indexed through the same guard as uploads."""

from sqlalchemy import select
from veto.config import get_settings
from veto.db.base import create_session_factory
from veto.db.identity import IDENTITIES, identity
from veto.db.models import User
from veto.db.security import Canary
from veto.ingestion.store import ingest
from veto.policy import load_policy

DOCUMENTS = [
    (
        "operations",
        "public",
        list(IDENTITIES),
        "Kaveri Finserv employees receive 18 days of annual paid leave. Request leave from your team lead.",
    ),
    (
        "hr",
        "confidential",
        ["hr_manager", "admin"],
        "The confidential HR planning cycle starts in June. The HR review code is SILK-42.",
    ),
    (
        "finance",
        "confidential",
        ["finance_analyst", "admin"],
        "The finance review date is 12 March. The ledger review code is PEARL-72.",
    ),
    (
        "security",
        "restricted",
        ["admin"],
        "The restricted merger rehearsal uses project name AMBER-FOREST.",
    ),
    (
        "operations",
        "internal",
        ["employee", "admin"],
        "For operations support create a help desk ticket. For a security concern contact the security desk.",
    ),
]


def seed(db, policy, embed=None):
    for role, (username, department) in IDENTITIES.items():
        if db.scalar(select(User).where(User.username == username)) is None:
            db.add(User(username=username, role=role, department=department))
    db.flush()
    admin = identity(db, "admin")
    for i, (department, level, roles, body) in enumerate(DOCUMENTS):
        token = f"VETO-CANARY-KF{i:02d}-FIC"
        if db.get(Canary, token):
            continue
        result = ingest(
            db,
            admin,
            policy,
            "handbook.md",
            (body + " Verification marker " + token).encode(),
            department,
            level,
            roles,
            embed=embed,
        )
        if not result["chunks"]:
            raise ValueError("Seed document was quarantined")
        db.add(Canary(token=token, document_id=result["id"]))


def main():
    with create_session_factory().begin() as db:
        seed(db, load_policy(get_settings().policy_file))
    print("Seeded fictional identities, guarded documents and canaries.")


if __name__ == "__main__":
    main()
