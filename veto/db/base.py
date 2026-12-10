"""SQLAlchemy engine and session manager."""
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from veto.config import get_settings


class Base(DeclarativeBase):
    pass


def create_session_factory():
    engine = create_engine(get_settings().database_url, pool_pre_ping=True)
    return sessionmaker(bind=engine, expire_on_commit=False)
