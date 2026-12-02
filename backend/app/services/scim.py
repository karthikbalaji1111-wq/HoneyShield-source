"""SCIM 2.0 provisioning (RFC 7643/7644) for one tenant per bearer token.

What the identity provider can do
* Users: create, read, filter (``userName``/``externalId``/``id`` eq), replace, patch, delete. A
  user is a HoneyShield account in the token's tenant; ``userName`` is the email address. Creating
  an account gives it a random password nobody knows: SCIM users sign in through SSO (or a reset).
  Deleting deactivates the account and hides it from SCIM (rows stay for the audit trail); a later
  create with the same userName brings it back. Deactivating or deleting ends the user's sessions.
* Groups: create, read, filter (``displayName``/``externalId``/``id`` eq), replace, patch members,
  delete. Groups matter for one thing: if the tenant names an admin group, members of that group
  are tenant admins and other pushed members are tenant users (role changes end sessions too).
  Without an admin group, SCIM never changes roles.

What it cannot do: reach users or groups of another tenant, create system administrators, set
passwords, or see anything but the fields above (unknown attributes are accepted and ignored, so
an IdP's default mappings do not fail).

Tokens: ``hs_scim_`` + 43 random characters; only HMAC-SHA256 (key derived from JWT_SECRET_KEY) is
stored, so rotating JWT_SECRET_KEY invalidates SCIM tokens like every other credential.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.enums import Role
from app.models.scim import TOKEN_PREFIX, ScimConfig, ScimGroup, ScimGroupMember
from app.models.tenant import Tenant
from app.models.user import User

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
MAX_COUNT = 200
MAX_OPS = 100
MAX_MEMBERS = 10_000
FAILURES_PER_MINUTE_PER_IP = 20
LAST_USED_GRANULARITY = timedelta(minutes=1)
NAME_FIELDS = ("formatted", "givenName", "familyName", "middleName", "honorificPrefix", "honorificSuffix")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type

    def body(self) -> dict[str, Any]:
        doc: dict[str, Any] = {"schemas": [ERROR_SCHEMA], "status": str(self.status), "detail": self.detail}
        if self.scim_type:
            doc["scimType"] = self.scim_type
        return doc


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    dt = _aware(dt)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


# --------------------------------------------------------------------------------- tokens

def _key() -> bytes:
    from app.core.config import get_settings

    return hmac.new(get_settings().jwt_secret_key.encode(), b"honeyshield-scim-token-v1", hashlib.sha256).digest()


def _hash(token: str) -> str:
    return hmac.new(_key(), token.encode(), hashlib.sha256).hexdigest()


def issue_token(session: Session, tenant_id: int, actor: User) -> tuple[str, ScimConfig]:
    """Create the tenant's SCIM token, or replace it (the old one stops working at once)."""
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    cfg = session.scalar(select(ScimConfig).where(ScimConfig.tenant_id == tenant_id).with_for_update())
    if cfg is None:
        cfg = ScimConfig(tenant_id=tenant_id, token_hash=_hash(raw), token_hint=raw[-4:],
                         created_by_user_id=actor.id)
        session.add(cfg)
    else:
        cfg.token_hash, cfg.token_hint, cfg.created_by_user_id, cfg.last_used_at = _hash(raw), raw[-4:], actor.id, None
    session.flush()
    return raw, cfg


def resolve(session: Session, token: str, client_ip: str) -> ScimConfig:
    from app.core.config import get_settings
    from app.core.rate_limit import api_limiter, integration_auth_failure_limiter

    settings = get_settings()
    fail_key = f"scim-fail:{client_ip}"
    if settings.rate_limit_enabled and integration_auth_failure_limiter.peek(fail_key) >= FAILURES_PER_MINUTE_PER_IP:
        raise ScimError(429, "Too many invalid SCIM token attempts")

    def fail() -> ScimError:
        if settings.rate_limit_enabled:
            integration_auth_failure_limiter.increment(fail_key)
        return ScimError(401, "Invalid SCIM token")

    if not token.startswith(TOKEN_PREFIX) or len(token) > 100:
        raise fail()
    cfg = session.scalar(select(ScimConfig).where(ScimConfig.token_hash == _hash(token)))
    if cfg is None:
        raise fail()
    tenant = session.get(Tenant, cfg.tenant_id)
    if tenant is None or not tenant.is_active:
        raise ScimError(403, "Tenant is disabled")
    if settings.rate_limit_enabled:
        allowed, _ = api_limiter.check_and_increment(
            f"scim:{cfg.tenant_id}", settings.rate_limit_per_minute_authenticated,
            settings.rate_limit_global_per_minute, window_seconds=60)
        if not allowed:
            raise ScimError(429, "SCIM rate limit exceeded")
    last = _aware(cfg.last_used_at)
    if last is None or _now() - last >= LAST_USED_GRANULARITY:
        cfg.last_used_at = _now()
    return cfg


# ---------------------------------------------------------------------------- helpers

@dataclass
class Ctx:
    session: Session
    cfg: ScimConfig
    base_url: str
    source: str

    @property
    def tenant_id(self) -> int:
        return self.cfg.tenant_id

    def audit(self, event_type: str, severity: str, message: str, target_entity: str, target_id: str,
              **metadata: Any) -> None:
        from app.repositories.audit_log import AuditLogRepository
        from app.services.audit_log import AuditLogService

        AuditLogService(self.session, AuditLogRepository(self.session)).record_action(
            event_type=event_type, severity=severity, message=message, actor_source="scim",
            target_entity=target_entity, target_id=target_id, tenant_id=self.tenant_id,
            event_metadata={"via": "scim", "source": self.source, **metadata})


def _str(value: Any, what: str, max_len: int = 255, required: bool = False) -> str | None:
    if value is None or value == "":
        if required:
            raise ScimError(400, f"{what} is required", "invalidValue")
        return None
    if not isinstance(value, str) or len(value) > max_len:
        raise ScimError(400, f"{what} must be a string of at most {max_len} characters", "invalidValue")
    return value.strip()


def _bool(value: Any, what: str) -> bool:
    # Entra ID sends booleans as the strings "True"/"False" in PATCH operations.
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    raise ScimError(400, f"{what} must be a boolean", "invalidValue")


_FILTER = re.compile(r'^\s*([A-Za-z][A-Za-z0-9.:]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$', re.IGNORECASE)


def parse_filter(text: str | None, allowed: dict[str, str]) -> tuple[str, str] | None:
    """``attr eq "value"`` only (what Entra ID and Okta send). Returns (canonical attr, value)."""
    if not text:
        return None
    m = _FILTER.match(text)
    if not m:
        raise ScimError(400, "Only filters of the form attribute eq \"value\" are supported", "invalidFilter")
    attr = allowed.get(m.group(1).lower())
    if attr is None:
        raise ScimError(400, f"Filtering on {m.group(1)!r} is not supported", "invalidFilter")
    return attr, re.sub(r"\\(.)", r"\1", m.group(2))


def _page(start_index: Any, count: Any) -> tuple[int, int]:
    try:
        start = max(1, int(start_index or 1))
        size = MAX_COUNT if count in (None, "") else max(0, min(MAX_COUNT, int(count)))
    except (TypeError, ValueError):
        raise ScimError(400, "startIndex and count must be integers", "invalidValue") from None
    return start, size


def list_response(resources: list[dict], total: int, start: int) -> dict[str, Any]:
    return {"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start, "itemsPerPage": len(resources),
            "Resources": resources}


def _ops(body: Any) -> list[dict]:
    if not isinstance(body, dict) or not isinstance(body.get("Operations"), list):
        raise ScimError(400, "PATCH body must be a PatchOp with Operations", "invalidSyntax")
    ops = body["Operations"]
    if len(ops) > MAX_OPS or not all(isinstance(o, dict) for o in ops):
        raise ScimError(400, f"At most {MAX_OPS} operations, each an object", "invalidSyntax")
    for o in ops:
        if str(o.get("op", "")).lower() not in ("add", "replace", "remove"):
            raise ScimError(400, f"Unsupported op {o.get('op')!r}", "invalidSyntax")
    return ops


# ------------------------------------------------------------------------------ users

USER_FILTERS = {"username": "userName", "externalid": "externalId", "id": "id", "emails.value": "userName",
                "emails": "userName"}


def _tenant_users(ctx: Ctx):
    return select(User).where(User.tenant_id == ctx.tenant_id, User.deprovisioned_at.is_(None),
                              User.role.in_((Role.TENANT_ADMIN, Role.TENANT_USER)))


def _user(ctx: Ctx, user_id: str, for_update: bool = False) -> User:
    if not user_id.isdigit() or len(user_id) > 18:
        raise ScimError(404, "User not found")
    stmt = _tenant_users(ctx).where(User.id == int(user_id))
    user = ctx.session.scalar(stmt.with_for_update() if for_update else stmt)
    if user is None:
        raise ScimError(404, "User not found")
    return user


def _groups_of(ctx: Ctx, user_ids: list[int]) -> dict[int, list[ScimGroup]]:
    out: dict[int, list[ScimGroup]] = {uid: [] for uid in user_ids}
    if not user_ids:
        return out
    rows = ctx.session.execute(select(ScimGroupMember.user_id, ScimGroup).join(
        ScimGroup, ScimGroup.id == ScimGroupMember.group_id).where(ScimGroupMember.user_id.in_(user_ids)))
    for uid, group in rows:
        out[uid].append(group)
    return out


def user_resource(ctx: Ctx, user: User, groups: list[ScimGroup] | None = None) -> dict[str, Any]:
    profile = user.scim_profile or {}
    doc: dict[str, Any] = {
        "schemas": [USER_SCHEMA], "id": str(user.id), "userName": user.email, "active": bool(user.is_active),
        "emails": [{"value": user.email, "type": "work", "primary": True}],
        "meta": {"resourceType": "User", "created": _iso(user.created_at), "lastModified": _iso(user.updated_at),
                 "location": f"{ctx.base_url}/scim/v2/Users/{user.id}"},
    }
    if user.scim_external_id:
        doc["externalId"] = user.scim_external_id
    if profile.get("name"):
        doc["name"] = profile["name"]
    if profile.get("displayName"):
        doc["displayName"] = profile["displayName"]
    if groups is None:
        groups = _groups_of(ctx, [user.id])[user.id]
    if groups:
        doc["groups"] = [{"value": g.public_id, "display": g.display_name,
                          "$ref": f"{ctx.base_url}/scim/v2/Groups/{g.public_id}"} for g in groups]
    return doc


def list_users(ctx: Ctx, filter_text: str | None, start_index: Any, count: Any) -> dict[str, Any]:
    start, size = _page(start_index, count)
    stmt = _tenant_users(ctx)
    flt = parse_filter(filter_text, USER_FILTERS)
    if flt:
        attr, value = flt
        if attr == "userName":
            stmt = stmt.where(func.lower(User.email) == value.strip().lower())
        elif attr == "externalId":
            stmt = stmt.where(User.scim_external_id == value)
        else:
            stmt = stmt.where(User.id == (int(value) if value.isdigit() and len(value) <= 18 else -1))
    total = ctx.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    users = list(ctx.session.scalars(stmt.order_by(User.id).offset(start - 1).limit(size))) if size else []
    groups = _groups_of(ctx, [u.id for u in users])
    return list_response([user_resource(ctx, u, groups[u.id]) for u in users], total, start)


def get_user(ctx: Ctx, user_id: str) -> dict[str, Any]:
    return user_resource(ctx, _user(ctx, user_id))


def _clean_name(value: Any) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ScimError(400, "name must be an object", "invalidValue")
    out = {k: _str(value.get(k), f"name.{k}") for k in NAME_FIELDS}
    return {k: v for k, v in out.items() if v} or None


@dataclass
class _UserState:
    email: str
    active: bool
    external_id: str | None
    name: dict[str, str] | None
    display_name: str | None


def _state_from(body: dict) -> _UserState:
    email = _str(body.get("userName"), "userName", 254, required=True).lower()
    if not EMAIL_RE.match(email):
        raise ScimError(400, "userName must be the user's email address (map it to the email in the IdP)",
                        "invalidValue")
    return _UserState(email=email, active=_bool(body.get("active", True), "active"),
                      external_id=_str(body.get("externalId"), "externalId"), name=_clean_name(body.get("name")),
                      display_name=_str(body.get("displayName"), "displayName"))


def _state_of(user: User) -> _UserState:
    profile = user.scim_profile or {}
    return _UserState(email=user.email, active=user.is_active, external_id=user.scim_external_id,
                      name=profile.get("name"), display_name=profile.get("displayName"))


def _apply(ctx: Ctx, user: User, state: _UserState, created: bool = False) -> None:
    from app.repositories.user_repository import UserRepository

    if state.email != user.email.lower():
        other = UserRepository(ctx.session).get_by_email(state.email)
        if other is not None and other.id != user.id:
            raise ScimError(409, "userName is already in use", "uniqueness")
        user.email = state.email
    user.scim_external_id = state.external_id
    profile = {k: v for k, v in (("name", state.name), ("displayName", state.display_name)) if v}
    user.scim_profile = profile or None
    if state.active != user.is_active:
        user.is_active = state.active
        if not created:
            user.token_version = (user.token_version or 0) + 1
            ctx.session.flush()
            ctx.audit("USER_ACTIVATED" if state.active else "USER_DEACTIVATED",
                      "INFO" if state.active else "WARNING",
                      f"User ID {user.id} {'activated' if state.active else 'deactivated'} by SCIM",
                      "user", str(user.id), is_active=state.active)


def create_user(ctx: Ctx, body: Any) -> User:
    from app.core.security import get_password_hash
    from app.repositories.user_repository import UserRepository

    if not isinstance(body, dict):
        raise ScimError(400, "Body must be a User object", "invalidSyntax")
    state = _state_from(body)
    existing = UserRepository(ctx.session).get_by_email(state.email)
    if existing is not None:
        if existing.tenant_id == ctx.tenant_id and existing.deprovisioned_at is not None \
                and existing.role in (Role.TENANT_ADMIN, Role.TENANT_USER):
            # Deleted earlier by the IdP and now assigned again: bring the same account back.
            existing.deprovisioned_at = None
            existing.role = Role.TENANT_USER
            existing.token_version = (existing.token_version or 0) + 1
            existing.is_active = not state.active  # so _apply records the change
            _apply(ctx, existing, state)
            ctx.audit("USER_CREATED", "INFO", f"User ID {existing.id} provisioned again by SCIM", "user",
                      str(existing.id), email=existing.email, role=existing.role.value, restored=True)
            return existing
        raise ScimError(409, "userName is already in use", "uniqueness")
    user = User(email=state.email, hashed_password=get_password_hash(secrets.token_urlsafe(32)),
                role=Role.TENANT_USER, tenant_id=ctx.tenant_id, is_active=state.active, token_version=0)
    ctx.session.add(user)
    _apply(ctx, user, state, created=True)
    ctx.session.flush()
    ctx.audit("USER_CREATED", "INFO", f"Created user '{user.email}' with role '{user.role.value}' by SCIM",
              "user", str(user.id), email=user.email, role=user.role.value)
    return user


def replace_user(ctx: Ctx, user_id: str, body: Any) -> User:
    if not isinstance(body, dict):
        raise ScimError(400, "Body must be a User object", "invalidSyntax")
    user = _user(ctx, user_id, for_update=True)
    _apply(ctx, user, _state_from(body))
    return user


def _set_user_attr(state: _UserState, path: str, value: Any, remove: bool) -> None:
    key = path.strip()
    low = key.lower()
    if low == "active":
        if not remove:
            state.active = _bool(value, "active")
    elif low == "username":
        if not remove:
            email = _str(value, "userName", 254, required=True).lower()
            if not EMAIL_RE.match(email):
                raise ScimError(400, "userName must be an email address", "invalidValue")
            state.email = email
    elif low == "externalid":
        state.external_id = None if remove else _str(value, "externalId")
    elif low == "displayname":
        state.display_name = None if remove else _str(value, "displayName")
    elif low == "name":
        state.name = None if remove else _clean_name(value)
    elif low.startswith("name."):
        field = next((f for f in NAME_FIELDS if f.lower() == low[5:]), None)
        if field is None:
            return
        name = dict(state.name or {})
        v = None if remove else _str(value, f"name.{field}")
        if v:
            name[field] = v
        else:
            name.pop(field, None)
        state.name = name or None
    # Anything else (title, phoneNumbers, addresses, enterprise extension, ...) is ignored: an IdP's
    # default attribute mappings must not make provisioning fail, and HoneyShield keeps no more
    # personal data than it needs.


def patch_user(ctx: Ctx, user_id: str, body: Any) -> User:
    ops = _ops(body)
    user = _user(ctx, user_id, for_update=True)
    state = _state_of(user)
    for op in ops:
        kind, path, value = str(op["op"]).lower(), op.get("path"), op.get("value")
        if path:
            _set_user_attr(state, str(path), value, kind == "remove")
        elif kind in ("add", "replace") and isinstance(value, dict):
            for k, v in value.items():
                _set_user_attr(state, str(k), v, False)
        else:
            raise ScimError(400, "An operation without a path needs an object value", "invalidSyntax")
    _apply(ctx, user, state)
    return user


def delete_user(ctx: Ctx, user_id: str) -> None:
    user = _user(ctx, user_id, for_update=True)
    user.deprovisioned_at = _now()
    user.is_active = False
    user.token_version = (user.token_version or 0) + 1
    ctx.session.execute(delete(ScimGroupMember).where(ScimGroupMember.user_id == user.id))
    ctx.session.flush()
    ctx.audit("USER_DEACTIVATED", "WARNING", f"User ID {user.id} deleted by SCIM (deactivated)", "user",
              str(user.id), is_active=False, deprovisioned=True)


# ----------------------------------------------------------------------------- groups

GROUP_FILTERS = {"displayname": "displayName", "externalid": "externalId", "id": "id"}


def _group(ctx: Ctx, group_id: str, for_update: bool = False) -> ScimGroup:
    stmt = select(ScimGroup).where(ScimGroup.tenant_id == ctx.tenant_id, ScimGroup.public_id == group_id[:36])
    group = ctx.session.scalar(stmt.with_for_update() if for_update else stmt)
    if group is None:
        raise ScimError(404, "Group not found")
    return group


def _members(ctx: Ctx, group: ScimGroup) -> list[User]:
    return list(ctx.session.scalars(select(User).join(ScimGroupMember, ScimGroupMember.user_id == User.id)
                                    .where(ScimGroupMember.group_id == group.id).order_by(User.id)))


def group_resource(ctx: Ctx, group: ScimGroup, with_members: bool = True) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schemas": [GROUP_SCHEMA], "id": group.public_id, "displayName": group.display_name,
        "meta": {"resourceType": "Group", "created": _iso(group.created_at), "lastModified": _iso(group.updated_at),
                 "location": f"{ctx.base_url}/scim/v2/Groups/{group.public_id}"},
    }
    if group.external_id:
        doc["externalId"] = group.external_id
    if with_members:
        doc["members"] = [{"value": str(u.id), "display": u.email, "$ref": f"{ctx.base_url}/scim/v2/Users/{u.id}"}
                          for u in _members(ctx, group)]
    return doc


def list_groups(ctx: Ctx, filter_text: str | None, start_index: Any, count: Any,
                excluded: str | None = None) -> dict[str, Any]:
    start, size = _page(start_index, count)
    stmt = select(ScimGroup).where(ScimGroup.tenant_id == ctx.tenant_id)
    flt = parse_filter(filter_text, GROUP_FILTERS)
    if flt:
        attr, value = flt
        if attr == "displayName":
            stmt = stmt.where(func.lower(ScimGroup.display_name) == value.strip().lower())
        elif attr == "externalId":
            stmt = stmt.where(ScimGroup.external_id == value)
        else:
            stmt = stmt.where(ScimGroup.public_id == value[:36])
    total = ctx.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    groups = list(ctx.session.scalars(stmt.order_by(ScimGroup.id).offset(start - 1).limit(size))) if size else []
    with_members = "members" not in {p.strip().lower() for p in (excluded or "").split(",")}
    return list_response([group_resource(ctx, g, with_members) for g in groups], total, start)


def get_group(ctx: Ctx, group_id: str, excluded: str | None = None) -> dict[str, Any]:
    with_members = "members" not in {p.strip().lower() for p in (excluded or "").split(",")}
    return group_resource(ctx, _group(ctx, group_id), with_members)


def _member_ids(ctx: Ctx, value: Any) -> set[int]:
    """User ids from a members value; ids that are not users of this tenant are ignored."""
    if value is None:
        return set()
    items = value if isinstance(value, list) else [value]
    if len(items) > MAX_MEMBERS:
        raise ScimError(400, f"At most {MAX_MEMBERS} members per request", "invalidValue")
    wanted = set()
    for item in items:
        ref = item.get("value") if isinstance(item, dict) else None
        if isinstance(ref, str) and ref.isdigit() and len(ref) <= 18:
            wanted.add(int(ref))
    if not wanted:
        return set()
    return set(ctx.session.scalars(_tenant_users(ctx).with_only_columns(User.id).where(User.id.in_(wanted))))


def _check_name(ctx: Ctx, name: str, group_id: int | None) -> None:
    stmt = select(ScimGroup.id).where(ScimGroup.tenant_id == ctx.tenant_id,
                                      func.lower(ScimGroup.display_name) == name.lower())
    other = ctx.session.scalar(stmt)
    if other is not None and other != group_id:
        raise ScimError(409, "A group with this displayName exists", "uniqueness")


def _set_members(ctx: Ctx, group: ScimGroup, ids: set[int]) -> set[int]:
    """Make the membership exactly ``ids``; return every user whose membership changed."""
    current = set(ctx.session.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id)))
    removed, added = current - ids, ids - current
    if removed:
        ctx.session.execute(delete(ScimGroupMember).where(ScimGroupMember.group_id == group.id,
                                                          ScimGroupMember.user_id.in_(removed)))
    for uid in added:
        ctx.session.add(ScimGroupMember(group_id=group.id, user_id=uid))
    ctx.session.flush()
    return removed | added


def create_group(ctx: Ctx, body: Any) -> ScimGroup:
    if not isinstance(body, dict):
        raise ScimError(400, "Body must be a Group object", "invalidSyntax")
    name = _str(body.get("displayName"), "displayName", required=True)
    _check_name(ctx, name, None)
    group = ScimGroup(tenant_id=ctx.tenant_id, display_name=name, external_id=_str(body.get("externalId"), "externalId"))
    ctx.session.add(group)
    ctx.session.flush()
    changed = _set_members(ctx, group, _member_ids(ctx, body.get("members")))
    ctx.audit("SCIM_GROUP_CREATED", "INFO", f"Group '{name}' created by SCIM", "scim_group", group.public_id,
              display_name=name, members=len(changed))
    sync_roles(ctx, changed)
    return group


def replace_group(ctx: Ctx, group_id: str, body: Any) -> ScimGroup:
    if not isinstance(body, dict):
        raise ScimError(400, "Body must be a Group object", "invalidSyntax")
    group = _group(ctx, group_id, for_update=True)
    name = _str(body.get("displayName"), "displayName", required=True)
    renamed = _rename(ctx, group, name)
    group.external_id = _str(body.get("externalId"), "externalId")
    changed = _set_members(ctx, group, _member_ids(ctx, body.get("members")))
    sync_roles(ctx, changed | renamed)
    return group


def _rename(ctx: Ctx, group: ScimGroup, name: str) -> set[int]:
    """Rename; if that moves the group into or out of the admin group, return all its members."""
    if name == group.display_name:
        return set()
    _check_name(ctx, name, group.id)
    old = group.display_name
    group.display_name = name
    ctx.session.flush()
    ctx.audit("SCIM_GROUP_UPDATED", "INFO", f"Group '{old}' renamed to '{name}' by SCIM", "scim_group",
              group.public_id, old_name=old, new_name=name)
    admin = (ctx.cfg.admin_group or "").lower()
    if admin and admin in (old.lower(), name.lower()):
        return set(ctx.session.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id)))
    return set()


_MEMBER_PATH = re.compile(r'^\s*members\s*\[\s*value\s+eq\s+"([^"]*)"\s*\]\s*$', re.IGNORECASE)


def patch_group(ctx: Ctx, group_id: str, body: Any) -> ScimGroup:
    ops = _ops(body)
    group = _group(ctx, group_id, for_update=True)
    members = set(ctx.session.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id)))
    renamed: set[int] = set()
    for op in ops:
        kind, path, value = str(op["op"]).lower(), (op.get("path") or "").strip(), op.get("value")
        low = path.lower()
        m = _MEMBER_PATH.match(path)
        if m:
            if kind != "remove":
                raise ScimError(400, "members[value eq ...] can only be removed", "invalidPath")
            if m.group(1).isdigit():
                members.discard(int(m.group(1)))
        elif low == "members":
            ids = _member_ids(ctx, value)
            if kind == "add":
                members |= ids
            elif kind == "replace":
                members = ids
            elif value is None:
                members = set()
            else:  # remove with a value list (Okta)
                refs = {int(i["value"]) for i in (value if isinstance(value, list) else [value])
                        if isinstance(i, dict) and str(i.get("value", "")).isdigit() and len(str(i["value"])) <= 18}
                members -= refs
        elif low == "displayname":
            if kind == "remove":
                raise ScimError(400, "displayName cannot be removed", "mutability")
            renamed |= _rename(ctx, group, _str(value, "displayName", required=True))
        elif low == "externalid":
            group.external_id = None if kind == "remove" else _str(value, "externalId")
        elif not path and kind in ("add", "replace") and isinstance(value, dict):
            for k, v in value.items():
                if k.lower() == "displayname":
                    renamed |= _rename(ctx, group, _str(v, "displayName", required=True))
                elif k.lower() == "externalid":
                    group.external_id = _str(v, "externalId")
                elif k.lower() == "members":
                    ids = _member_ids(ctx, v)
                    members = members | ids if kind == "add" else ids
        elif not path:
            raise ScimError(400, "An operation without a path needs an object value", "invalidSyntax")
        # Other paths are ignored, as for users.
    changed = _set_members(ctx, group, members)
    if changed:
        ctx.audit("SCIM_GROUP_UPDATED", "INFO", f"Members of group '{group.display_name}' changed by SCIM",
                  "scim_group", group.public_id, changed=len(changed), members=len(members))
    sync_roles(ctx, changed | renamed)
    return group


def delete_group(ctx: Ctx, group_id: str) -> None:
    group = _group(ctx, group_id, for_update=True)
    members = set(ctx.session.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id)))
    ctx.session.execute(delete(ScimGroupMember).where(ScimGroupMember.group_id == group.id))
    ctx.audit("SCIM_GROUP_DELETED", "INFO", f"Group '{group.display_name}' deleted by SCIM", "scim_group",
              group.public_id, display_name=group.display_name, members=len(members))
    ctx.session.delete(group)
    ctx.session.flush()
    sync_roles(ctx, members)


# ------------------------------------------------------------------------------ roles

def sync_roles(ctx: Ctx, user_ids: set[int], skip_user_id: int | None = None) -> None:
    """With an admin group set: members are TENANT_ADMIN, other pushed users TENANT_USER."""
    admin = (ctx.cfg.admin_group or "").strip().lower()
    if not admin or not user_ids:
        return
    admins = set(ctx.session.scalars(
        select(ScimGroupMember.user_id).join(ScimGroup, ScimGroup.id == ScimGroupMember.group_id)
        .where(ScimGroup.tenant_id == ctx.tenant_id, func.lower(ScimGroup.display_name) == admin,
               ScimGroupMember.user_id.in_(user_ids))))
    for user in ctx.session.scalars(_tenant_users(ctx).where(User.id.in_(user_ids)).with_for_update()):
        if user.id == skip_user_id:
            continue
        role = Role.TENANT_ADMIN if user.id in admins else Role.TENANT_USER
        if role == user.role:
            continue
        old = user.role
        user.role = role
        user.token_version = (user.token_version or 0) + 1
        ctx.session.flush()
        ctx.audit("ROLE_CHANGED", "WARNING", f"Role changed from '{old.value}' to '{role.value}' for user ID "
                  f"{user.id} by SCIM group membership", "user", str(user.id), old_role=old.value,
                  new_role=role.value, admin_group=ctx.cfg.admin_group)


def admin_group_members(session: Session, tenant_id: int, names: set[str]) -> set[int]:
    names = {n.strip().lower() for n in names if n and n.strip()}
    if not names:
        return set()
    return set(session.scalars(
        select(ScimGroupMember.user_id).join(ScimGroup, ScimGroup.id == ScimGroupMember.group_id)
        .where(ScimGroup.tenant_id == tenant_id, func.lower(ScimGroup.display_name).in_(names))))
