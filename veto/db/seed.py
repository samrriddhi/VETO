"""Idempotently seed fictional Kaveri Finserv demonstration users."""
from sqlalchemy import select

from veto.db.base import create_session_factory
from veto.db.models import User

DEMO_USERS = [
    ("anu", "employee", "operations"),
    ("meera", "hr_manager", "hr"),
    ("arjun", "finance_analyst", "finance"),
    ("dev", "auditor", "audit"),
    ("admin", "admin", "security"),
]


def main():
    with create_session_factory()() as session:
        for username, role, department in DEMO_USERS:
            if session.scalar(select(User).where(User.username == username)) is None:
                session.add(User(username=username, role=role, department=department))
        session.commit()
    print("Fictional Kaveri Finserv users seeded")


if __name__ == "__main__":
    main()
