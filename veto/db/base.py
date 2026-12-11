"""SQLAlchemy engine and session manager."""

from functools import lru_cache
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from veto.config import get_settings


class Base(DeclarativeBase):
    pass


@lru_cache
def create_session_factory():
    url = make_url(get_settings().database_url)
    if (
        url.drivername != "postgresql+psycopg"
        or url.host not in {"localhost", "127.0.0.1", "::1"}
        or url.query
    ):
        raise ValueError(
            "A loopback psycopg PostgreSQL URL without overrides is required"
        )
    engine = create_engine(
        url,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": 5},
    )
    return sessionmaker(bind=engine, expire_on_commit=False)
