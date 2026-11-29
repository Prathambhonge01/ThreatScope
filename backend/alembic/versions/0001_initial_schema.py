"""Initial ThreatScope 2.0 schema with event UIDs, idempotency, indexes, and retention policies.

Revision ID: 0001_initial
Revises:
Create Date: 2026-11-29 10:45:00
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    from app.database import Base
    import app.models  # noqa: F401

    if not inspector.has_table("users"):
        Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    from app.database import Base
    import app.models  # noqa: F401

    Base.metadata.drop_all(bind=op.get_bind())

