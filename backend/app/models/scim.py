"""SCIM 2.0 provisioning (app/api/scim): one token per tenant, and the groups the IdP pushes."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.base import BaseModel

TOKEN_PREFIX = "hs_scim_"


class ScimConfig(BaseModel):
    """A tenant's SCIM connection. Only an HMAC of the bearer token is stored.

    ``admin_group``: members of the pushed group with this display name are tenant admins; other
    pushed members are tenant users. Unset: SCIM never changes roles.
    """

    __tablename__ = "scim_configs"

    tenant_id: Mapped[int] = mapped_column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
                                           unique=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    token_hint: Mapped[str] = mapped_column(String(16), nullable=False)
    admin_group: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id", ondelete="SET NULL"),
                                                              nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


def new_group_id() -> str:
    return str(uuid.uuid4())


class ScimGroup(BaseModel):
    __tablename__ = "scim_groups"
    __table_args__ = (Index("uq_scim_groups_tenant_name", "tenant_id", func.lower(text("display_name")), unique=True),)

    public_id: Mapped[str] = mapped_column(String(36), nullable=False, unique=True, default=new_group_id)
    tenant_id: Mapped[int] = mapped_column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
                                           index=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    external_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)


class ScimGroupMember(Base):
    __tablename__ = "scim_group_members"

    group_id: Mapped[int] = mapped_column(Integer, ForeignKey("scim_groups.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True,
                                         index=True)
