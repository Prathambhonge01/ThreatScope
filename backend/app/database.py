from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from .config import get_settings

settings = get_settings()

connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def ensure_schema_columns() -> None:
    """Idempotently adds newly introduced columns when upgrading an existing local SQLite/Postgres DB."""
    inspector = inspect(engine)
    alterations: list[tuple[str, str, str]] = [
        ("security_events", "destination_ip", "VARCHAR(64) DEFAULT '10.0.1.10' NOT NULL"),
        ("security_events", "source_system", "VARCHAR(64) DEFAULT 'edge-waf' NOT NULL"),
        ("alerts", "assigned_to", "VARCHAR(255)"),
    ]
    with engine.begin() as conn:
        for table, col, ddl in alterations:
            if inspector.has_table(table):
                existing_cols = {c["name"] for c in inspector.get_columns(table)}
                if col not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
