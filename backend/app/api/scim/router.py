"""SCIM 2.0 endpoints for identity providers (Okta, Entra ID, ...). See app/services/scim.py."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from app.api.dependencies import SessionDependency
from app.core.config import get_settings
from app.services import scim
from app.services.scim import Ctx, ScimError

router = APIRouter(prefix="/scim/v2", tags=["scim"])
MEDIA = "application/scim+json"
MAX_BODY = 1024 * 1024


class ScimResponse(JSONResponse):
    media_type = MEDIA


async def scim_error_handler(request: Request, exc: ScimError) -> Response:
    headers = {"Retry-After": "60"} if exc.status == 429 else None
    if exc.status == 401:
        headers = {"WWW-Authenticate": 'Bearer realm="scim"'}
    return ScimResponse(exc.body(), status_code=exc.status, headers=headers)


async def _body(request: Request) -> Any:
    if request.method not in ("POST", "PUT", "PATCH"):
        return None
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise ScimError(413, "Request too large", "tooMany")
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype not in ("application/scim+json", "application/json"):
        raise ScimError(415, "Send application/scim+json", "invalidSyntax")
    try:
        return json.loads(raw)
    except ValueError:
        raise ScimError(400, "Body is not valid JSON", "invalidSyntax") from None


def _ctx(request: Request, session: SessionDependency) -> Ctx:
    from app.core.ip_trust import extract_client_ip

    settings = get_settings()
    source = extract_client_ip(request, settings)
    auth = request.headers.get("authorization", "")
    if not auth[:7].lower() == "bearer ":
        raise ScimError(401, "Missing bearer token")
    cfg = scim.resolve(session, auth[7:].strip(), source)
    if settings.control_plane_hostnames:
        base = f"https://{settings.control_plane_hostnames[0]}"
    else:
        base = str(request.base_url).rstrip("/")
    return Ctx(session=session, cfg=cfg, base_url=base, source=source)


def _done(ctx: Ctx, doc: dict, status: int = 200) -> ScimResponse:
    ctx.session.commit()
    return ScimResponse(doc, status_code=status)


# ------------------------------------------------------------------- discovery

@router.get("/ServiceProviderConfig")
def service_provider_config(ctx: Ctx = Depends(_ctx)):
    ctx.session.commit()
    return ScimResponse({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://github.com/karthikbalaji1111-wq/HoneyShield-source/blob/main/docs/sso-and-provisioning.md",
        "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": scim.MAX_COUNT}, "changePassword": {"supported": False},
        "sort": {"supported": False}, "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token",
                                   "description": "The tenant's SCIM token from the HoneyShield console",
                                   "primary": True}],
        "meta": {"resourceType": "ServiceProviderConfig"},
    })


@router.get("/ResourceTypes")
def resource_types(ctx: Ctx = Depends(_ctx)):
    ctx.session.commit()
    types = [{"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": n, "name": n,
              "endpoint": f"/{n}s", "schema": s, "meta": {"resourceType": "ResourceType"}}
             for n, s in (("User", scim.USER_SCHEMA), ("Group", scim.GROUP_SCHEMA))]
    return ScimResponse(scim.list_response(types, len(types), 1))


def _attr(name: str, type_: str = "string", **kw) -> dict:
    return {"name": name, "type": type_, "multiValued": kw.get("multi", False), "required": kw.get("required", False),
            "caseExact": False, "mutability": kw.get("mutability", "readWrite"), "returned": "default",
            "uniqueness": kw.get("uniqueness", "none")}


@router.get("/Schemas")
def schemas(ctx: Ctx = Depends(_ctx)):
    ctx.session.commit()
    docs = [
        {"id": scim.USER_SCHEMA, "name": "User", "attributes": [
            _attr("userName", required=True, uniqueness="server"), _attr("active", "boolean"),
            _attr("externalId"), _attr("displayName"), _attr("name", "complex"), _attr("emails", "complex", multi=True),
            _attr("groups", "complex", multi=True, mutability="readOnly")]},
        {"id": scim.GROUP_SCHEMA, "name": "Group", "attributes": [
            _attr("displayName", required=True, uniqueness="server"), _attr("externalId"),
            _attr("members", "complex", multi=True)]},
    ]
    for d in docs:
        d["schemas"] = ["urn:ietf:params:scim:schemas:core:2.0:Schema"]
        d["meta"] = {"resourceType": "Schema"}
    return ScimResponse(scim.list_response(docs, len(docs), 1))


# ----------------------------------------------------------------------- users

@router.get("/Users")
def list_users(request: Request, ctx: Ctx = Depends(_ctx)):
    q = request.query_params
    return _done(ctx, scim.list_users(ctx, q.get("filter"), q.get("startIndex"), q.get("count")))


@router.post("/Users")
def create_user(ctx: Ctx = Depends(_ctx), body: Any = Depends(_body)):
    user = scim.create_user(ctx, body)
    return _done(ctx, scim.user_resource(ctx, user), 201)


@router.get("/Users/{user_id}")
def get_user(user_id: str, ctx: Ctx = Depends(_ctx)):
    return _done(ctx, scim.get_user(ctx, user_id))


@router.put("/Users/{user_id}")
def replace_user(user_id: str, ctx: Ctx = Depends(_ctx), body: Any = Depends(_body)):
    return _done(ctx, scim.user_resource(ctx, scim.replace_user(ctx, user_id, body)))


@router.patch("/Users/{user_id}")
def patch_user(user_id: str, ctx: Ctx = Depends(_ctx), body: Any = Depends(_body)):
    return _done(ctx, scim.user_resource(ctx, scim.patch_user(ctx, user_id, body)))


@router.delete("/Users/{user_id}", status_code=204)
def delete_user(user_id: str, ctx: Ctx = Depends(_ctx)):
    scim.delete_user(ctx, user_id)
    ctx.session.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------- groups

@router.get("/Groups")
def list_groups(request: Request, ctx: Ctx = Depends(_ctx)):
    q = request.query_params
    return _done(ctx, scim.list_groups(ctx, q.get("filter"), q.get("startIndex"), q.get("count"),
                                       q.get("excludedAttributes")))


@router.post("/Groups")
def create_group(ctx: Ctx = Depends(_ctx), body: Any = Depends(_body)):
    group = scim.create_group(ctx, body)
    return _done(ctx, scim.group_resource(ctx, group), 201)


@router.get("/Groups/{group_id}")
def get_group(group_id: str, request: Request, ctx: Ctx = Depends(_ctx)):
    return _done(ctx, scim.get_group(ctx, group_id, request.query_params.get("excludedAttributes")))


@router.put("/Groups/{group_id}")
def replace_group(group_id: str, ctx: Ctx = Depends(_ctx), body: Any = Depends(_body)):
    return _done(ctx, scim.group_resource(ctx, scim.replace_group(ctx, group_id, body)))


@router.patch("/Groups/{group_id}")
def patch_group(group_id: str, ctx: Ctx = Depends(_ctx), body: Any = Depends(_body)):
    scim.patch_group(ctx, group_id, body)
    ctx.session.commit()
    return Response(status_code=204)


@router.delete("/Groups/{group_id}", status_code=204)
def delete_group(group_id: str, ctx: Ctx = Depends(_ctx)):
    scim.delete_group(ctx, group_id)
    ctx.session.commit()
    return Response(status_code=204)
