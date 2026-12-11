"""One unambiguous, seeded fictional identity per credential."""

from sqlalchemy import select
from sqlalchemy.orm import Session
from veto.db.models import User

IDENTITIES = {
    "employee": ("anu", "operations"),
    "hr_manager": ("meera", "hr"),
    "finance_analyst": ("arjun", "finance"),
    "auditor": ("dev", "audit"),
    "admin": ("admin", "security"),
}


def identity(db: Session, role: str) -> User:
    username, dept = IDENTITIES[role]
    return db.scalars(
        select(User).where(
            User.username == username, User.department == dept, User.role == role
        )
    ).one()
