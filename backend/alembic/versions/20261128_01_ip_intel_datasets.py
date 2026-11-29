"""Reference data for source-address details (country, network, Tor exit list).

Revision ID: 20261128_01
Revises: 20261122_01
Create Date: 2026-11-28 18:00:00.000000+00:00

A new, empty table: no existing data is touched and nothing is locked. Run
``python -m app.db.privileges grant`` afterwards, as after every upgrade (ip_intel_datasets is
ordinary mutable state for the runtime role).
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261128_01"
down_revision: Union[str, None] = "20261122_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ip_intel_datasets",
        sa.Column("name", sa.String(length=16), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("source", sa.String(length=255), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("name", name=op.f("pk_ip_intel_datasets")),
    )


def downgrade() -> None:
    op.drop_table("ip_intel_datasets")
