"""A tenant's SCIM connection: status, token (shown once), admin group, removal.

Tenant admins manage their own tenant; system administrators name the tenant with ?tenant_id=.
"""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Query, Request, status
from pydantic import Field
from sqlalchemy import select

from app.api.dependencies import SessionDependency, TenantAdminRequired, get_audit_log_service
from app.core.auth_exceptions import ForbiddenError
from app.core.config import get_settings
from app.core.exceptions import BusinessRuleViolationError
from app.models.enums import Role
from app.models.scim import ScimConfig
from app.models.tenant import Tenant
from app.schemas.base import SchemaBase
from app.services import scim

router = APIRouter(prefix="/scim", tags=["scim"])


class ScimStatus(SchemaBase):
    enabled: bool
    tenant_id: int
    base_url: str = Field(description="Give this to the identity provider as the SCIM base URL.")
    token_hint: str | None = Field(default=None, description="Last four characters of the current token.")
    admin_group: str | None = None
    created_at: datetime | None = None
    last_used_at: datetime | None = None


class ScimTokenCreated(ScimStatus):
    token: str = Field(description="Send as 'Authorization: Bearer <token>'. Shown once.")


class ScimSettings(SchemaBase):
    admin_group: str | None = Field(default=None, max_length=255,
                                    description="Members of the pushed group with this name are tenant admins. "
                                                "Empty: SCIM never changes roles.")


def _tenant(user, session, tenant_id: int | None) -> int:
    if user.role == Role.SYSTEM_ADMIN:
        if tenant_id is None:
            raise BusinessRuleViolationError("tenant_id is required for system administrators")
        if session.get(Tenant, tenant_id) is None:
            raise BusinessRuleViolationError("Tenant not found")
        return tenant_id
    if tenant_id is not None and tenant_id != user.tenant_id:
        raise ForbiddenError("Cannot manage another tenant's SCIM connection")
    return user.tenant_id


def _base_url(request: Request) -> str:
    s = get_settings()
    host = f"https://{s.control_plane_hostnames[0]}" if s.control_plane_hostnames else str(request.base_url).rstrip("/")
    return host + "/scim/v2"


def _out(cfg: ScimConfig | None, tenant_id: int, request: Request, model=ScimStatus, **extra):
    if cfg is None:
        return model(enabled=False, tenant_id=tenant_id, base_url=_base_url(request), **extra)
    return model(enabled=True, tenant_id=tenant_id, base_url=_base_url(request), token_hint=cfg.token_hint,
                 admin_group=cfg.admin_group, created_at=cfg.updated_at, last_used_at=cfg.last_used_at, **extra)


def _config(session, tenant_id: int, for_update: bool = False) -> ScimConfig | None:
    stmt = select(ScimConfig).where(ScimConfig.tenant_id == tenant_id)
    return session.scalar(stmt.with_for_update() if for_update else stmt)


@router.get("", response_model=ScimStatus, summary="SCIM provisioning status for a tenant")
def get_status(user: TenantAdminRequired, session: SessionDependency, request: Request,
               tenant_id: int | None = Query(default=None)):
    tid = _tenant(user, session, tenant_id)
    return _out(_config(session, tid), tid, request)


@router.post("/token", response_model=ScimTokenCreated, status_code=status.HTTP_201_CREATED,
             summary="Create or replace the tenant's SCIM token (shown once; the old one stops working)")
def create_token(user: TenantAdminRequired, session: SessionDependency, request: Request,
                 tenant_id: int | None = Query(default=None)):
    if getattr(request.state, "auth_method", None) == "api_key":
        raise ForbiddenError("API keys cannot create SCIM tokens")
    tid = _tenant(user, session, tenant_id)
    replaced = _config(session, tid) is not None
    raw, cfg = scim.issue_token(session, tid, user)
    get_audit_log_service(session, user).record_action(
        event_type="SCIM_TOKEN_CREATED", severity="WARNING",
        message=f"SCIM token {'replaced' if replaced else 'created'} by user ID {user.id}",
        actor_source="api", actor_user_id=user.id, target_entity="scim_config", target_id=str(tid),
        tenant_id=tid, event_metadata={"replaced": replaced, "token_hint": cfg.token_hint})
    session.commit()
    session.refresh(cfg)
    return _out(cfg, tid, request, ScimTokenCreated, token=raw)


@router.put("", response_model=ScimStatus, summary="Set the admin group")
def update_settings(body: ScimSettings, user: TenantAdminRequired, session: SessionDependency, request: Request,
                    tenant_id: int | None = Query(default=None)):
    tid = _tenant(user, session, tenant_id)
    cfg = _config(session, tid, for_update=True)
    if cfg is None:
        raise BusinessRuleViolationError("Create a SCIM token first")
    old = cfg.admin_group
    cfg.admin_group = (body.admin_group or "").strip() or None
    if cfg.admin_group != old:
        get_audit_log_service(session, user).record_action(
            event_type="SCIM_SETTINGS_CHANGED", severity="WARNING",
            message=f"SCIM admin group changed by user ID {user.id}", actor_source="api", actor_user_id=user.id,
            target_entity="scim_config", target_id=str(tid), tenant_id=tid,
            event_metadata={"old_admin_group": old, "new_admin_group": cfg.admin_group})
        # Apply the new mapping to everyone in the old and new admin groups now, but never to the
        # administrator making the change (they cannot lock themselves out from here).
        from app.core.ip_trust import extract_client_ip

        ctx = scim.Ctx(session=session, cfg=cfg, base_url=_base_url(request), source=extract_client_ip(request, get_settings()))
        scim.sync_roles(ctx, scim.admin_group_members(session, tid, {old or "", cfg.admin_group or ""}),
                        skip_user_id=user.id)
    session.commit()
    return _out(cfg, tid, request)


@router.delete("", status_code=status.HTTP_204_NO_CONTENT,
               summary="Turn SCIM off for the tenant (the token stops working; accounts stay)")
def disable(user: TenantAdminRequired, session: SessionDependency, tenant_id: int | None = Query(default=None)):
    tid = _tenant(user, session, tenant_id)
    cfg = _config(session, tid, for_update=True)
    if cfg is not None:
        session.delete(cfg)
        get_audit_log_service(session, user).record_action(
            event_type="SCIM_TOKEN_REVOKED", severity="WARNING", message=f"SCIM turned off by user ID {user.id}",
            actor_source="api", actor_user_id=user.id, target_entity="scim_config", target_id=str(tid),
            tenant_id=tid, event_metadata={"token_hint": cfg.token_hint})
        session.commit()
