"""SQLAlchemy 2.0 database engine and session factory."""

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    connect_args={"connect_timeout": 1},
    future=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db_from_sql(sql_path: Path | None = None) -> None:
    """Apply canonical PostgreSQL DDL (including immutable audit_logs triggers)."""
    target = sql_path or (Path(__file__).resolve().parents[1] / "sql" / "init.sql")
    ddl = target.read_text(encoding="utf-8")
    with engine.begin() as conn:
        conn.execute(text(ddl))
