from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


def _build_engine():
    settings = get_settings()
    settings.validate_production()
    # SQL Server only — resolve_database_url() rejects anything else.
    url = settings.resolve_database_url()
    # fast_executemany: without it pyodbc sends an executemany one row per round
    # trip, so every bulk ORM flush (a key rotation, a subtree transfer) cost
    # ~1 ms per row — 2007 re-wrapped group keys took 2.2 s, 27 ms with it.
    return create_engine(url, pool_pre_ping=True, fast_executemany=True)


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
