import uuid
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
        ("security_events", "event_uid", "VARCHAR(64)"),
        ("security_events", "idempotency_key", "VARCHAR(128)"),
        ("security_events", "hostname", "VARCHAR(128) DEFAULT '' NOT NULL"),
        ("security_events", "data_origin", "VARCHAR(32) DEFAULT 'imported' NOT NULL"),
        ("security_events", "parse_status", "VARCHAR(24) DEFAULT 'parsed' NOT NULL"),
        ("security_events", "parse_error", "VARCHAR(255) DEFAULT '' NOT NULL"),
        ("security_events", "detection_status", "VARCHAR(32) DEFAULT 'detected' NOT NULL"),
        ("security_events", "response_status", "VARCHAR(32) DEFAULT 'none' NOT NULL"),
        ("security_events", "detection_evidence", "JSON"),
        ("detection_rules", "version", "INTEGER DEFAULT 1 NOT NULL"),
        ("detection_rules", "hit_count", "INTEGER DEFAULT 0 NOT NULL"),
        ("detection_rules", "false_positive_count", "INTEGER DEFAULT 0 NOT NULL"),
        ("alerts", "assigned_to", "VARCHAR(255)"),
        ("alerts", "dedup_key", "VARCHAR(128)"),
        ("alerts", "occurrence_count", "INTEGER DEFAULT 1 NOT NULL"),
        ("alerts", "last_seen_at", "DATETIME"),
        ("alerts", "false_positive", "BOOLEAN DEFAULT 0 NOT NULL"),
        ("ml_model_versions", "artifact_sha256", "VARCHAR(64) DEFAULT '' NOT NULL"),
        ("ml_model_versions", "dataset_version", "VARCHAR(64) DEFAULT '' NOT NULL"),
        ("ml_model_versions", "feature_schema_version", "VARCHAR(32) DEFAULT '3.0.0' NOT NULL"),
    ]
    with engine.begin() as conn:
        for table, col, ddl in alterations:
            if inspector.has_table(table):
                existing_cols = {c["name"] for c in inspector.get_columns(table)}
                if col not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}"))

        # Backfill event_uid and last_seen_at on pre-existing rows
        if inspector.has_table("security_events"):
            rows = conn.execute(text("SELECT id FROM security_events WHERE event_uid IS NULL OR event_uid = ''")).fetchall()
            for (row_id,) in rows:
                conn.execute(
                    text("UPDATE security_events SET event_uid = :uid WHERE id = :id"),
                    {"uid": str(uuid.uuid4()), "id": row_id},
                )
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_security_events_event_uid ON security_events (event_uid)"))
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_security_events_idempotency_key ON security_events (idempotency_key)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_events_source_ip_ts ON security_events (source_ip, timestamp)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_events_severity_ts ON security_events (severity, timestamp)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_events_type_ts ON security_events (event_type, timestamp)"))

        if inspector.has_table("alerts"):
            conn.execute(text("UPDATE alerts SET last_seen_at = created_at WHERE last_seen_at IS NULL"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_dedup_key ON alerts (dedup_key)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_status_sev ON alerts (status, severity)"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
