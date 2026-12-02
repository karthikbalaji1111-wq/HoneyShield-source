"""SAML single sign-on and SCIM provisioning.

Revision ID: 20261202_01
Revises: 20261129_01
Create Date: 2026-12-02 12:00:00.000000+00:00

* saml_assertions_seen: hashes of SAML assertion IDs already used, until they expire (replay guard);
* scim_configs: one SCIM bearer token (stored as an HMAC) per tenant, and the admin group name;
* scim_groups and scim_group_members: the groups the identity provider pushes;
* users: the IdP's external id, the name fields it sent, and when it deleted the user.

Online on PostgreSQL: the new columns are nullable with no default (metadata-only) and the new tables
are empty. Run ``python -m app.db.privileges grant`` afterwards, as after every upgrade.
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261202_01"
down_revision: Union[str, None] = "20261129_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _timestamps() -> list[sa.Column]:
    return [sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())]


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("scim_external_id", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("scim_profile", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("deprovisioned_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_users_scim_external_id", "users", ["scim_external_id"])

    op.create_table(
        "saml_assertions_seen",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("id_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_saml_assertions_seen")),
        sa.UniqueConstraint("id_hash", name=op.f("uq_saml_assertions_seen_id_hash")),
    )
    op.create_index("ix_saml_assertions_seen_expires_at", "saml_assertions_seen", ["expires_at"])

    op.create_table(
        "scim_configs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_hint", sa.String(length=16), nullable=False),
        sa.Column("admin_group", sa.String(length=255), nullable=True),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_scim_configs_tenant_id_tenants"),
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"],
                                name=op.f("fk_scim_configs_created_by_user_id_users"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scim_configs")),
        sa.UniqueConstraint("tenant_id", name=op.f("uq_scim_configs_tenant_id")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_scim_configs_token_hash")),
    )

    op.create_table(
        "scim_groups",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("public_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=False),
        sa.Column("external_id", sa.String(length=255), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_scim_groups_tenant_id_tenants"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scim_groups")),
        sa.UniqueConstraint("public_id", name=op.f("uq_scim_groups_public_id")),
    )
    op.create_index("ix_scim_groups_tenant_id", "scim_groups", ["tenant_id"])
    op.create_index("uq_scim_groups_tenant_name", "scim_groups", ["tenant_id", sa.text("lower(display_name)")],
                    unique=True)

    op.create_table(
        "scim_group_members",
        sa.Column("group_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["group_id"], ["scim_groups.id"],
                                name=op.f("fk_scim_group_members_group_id_scim_groups"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_scim_group_members_user_id_users"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("group_id", "user_id", name=op.f("pk_scim_group_members")),
    )
    op.create_index("ix_scim_group_members_user_id", "scim_group_members", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_scim_group_members_user_id", table_name="scim_group_members")
    op.drop_table("scim_group_members")
    op.drop_index("uq_scim_groups_tenant_name", table_name="scim_groups")
    op.drop_index("ix_scim_groups_tenant_id", table_name="scim_groups")
    op.drop_table("scim_groups")
    op.drop_table("scim_configs")
    op.drop_index("ix_saml_assertions_seen_expires_at", table_name="saml_assertions_seen")
    op.drop_table("saml_assertions_seen")
    op.drop_index("ix_users_scim_external_id", table_name="users")
    with op.batch_alter_table("users") as batch:
        batch.drop_column("deprovisioned_at")
        batch.drop_column("scim_profile")
        batch.drop_column("scim_external_id")
