"""Weekly email report: a per-user opt-out and one row per tenant per week.

Revision ID: 20261129_01
Revises: 20261128_01
Create Date: 2026-11-29 12:00:00.000000+00:00

Online on PostgreSQL: adding a column with a constant default is a metadata-only change (no table
rewrite), and the new table is empty. Run ``python -m app.db.privileges grant`` afterwards, as after
every upgrade (weekly_reports is ordinary mutable state for the runtime role).
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261129_01"
down_revision: Union[str, None] = "20261128_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("weekly_report", sa.Boolean(), nullable=False, server_default=sa.text("true")))
    op.create_table(
        "weekly_reports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("week_start", sa.Date(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("recipients", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('PENDING', 'SENT', 'SKIPPED', 'FAILED', 'EXPIRED')",
                           name=op.f("ck_weekly_reports_status_valid")),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_weekly_reports_tenant_id_tenants"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_weekly_reports")),
        sa.UniqueConstraint("tenant_id", "week_start", name="uq_weekly_reports_tenant_week"),
    )
    op.create_index("ix_weekly_reports_status_next_attempt_at", "weekly_reports", ["status", "next_attempt_at"])


def downgrade() -> None:
    op.drop_index("ix_weekly_reports_status_next_attempt_at", table_name="weekly_reports")
    op.drop_table("weekly_reports")
    with op.batch_alter_table("users") as batch:
        batch.drop_column("weekly_report")
