"""SAML 2.0 single sign-on endpoints (app/services/saml.py has the protocol details)."""
from __future__ import annotations

import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app.api.auth.oidc import CONSOLE, PUBLIC_ERRORS, OidcConfig
from app.api.dependencies import SessionDependency, get_audit_log_service
from app.core.config import get_settings
from app.core.rate_limit import login_limiter
from app.services import oidc, saml

router = APIRouter(prefix="/auth/saml", tags=["auth"])
MAX_FORM = 600 * 1024


def _source(request: Request) -> str:
    from app.core.ip_trust import extract_client_ip
    return extract_client_ip(request, get_settings())


def _enabled():
    s = get_settings()
    if not s.saml_enabled:
        raise HTTPException(status_code=404, detail="Not Found")
    return s


def _to_console(fragment: str) -> RedirectResponse:
    # 303: the browser follows a POST from the IdP with a GET.
    resp = RedirectResponse(CONSOLE + "#" + fragment, status_code=303)
    resp.delete_cookie(saml.COOKIE_NAME, path=saml.COOKIE_PATH)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def _fail(session, request: Request, err: oidc.OidcError) -> RedirectResponse:
    code = err.code if err.code in PUBLIC_ERRORS else "idp_error"
    try:
        get_audit_log_service(session, None).record_action(
            event_type="AUTH_SSO_FAILURE", severity="WARNING", message=f"SAML sign-in failed: {code}",
            actor_source=_source(request), event_metadata={"reason": code, "method": "saml", "detail": err.detail[:200]})
        session.commit()
    except Exception:  # noqa: BLE001
        session.rollback()
    return _to_console("sso_error=" + urllib.parse.quote(code))


async def _form(request: Request) -> dict[str, str]:
    """The IdP's HTTP-POST binding form (read here so the endpoint itself can stay synchronous)."""
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/x-www-form-urlencoded":
        raise HTTPException(status_code=415, detail="Expected a form post")
    body = await request.body()
    if len(body) > MAX_FORM:
        raise HTTPException(status_code=413, detail="Too large")
    try:
        return dict(urllib.parse.parse_qsl(body.decode("ascii"), max_num_fields=10))
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Malformed form") from None


@router.get("/config", response_model=OidcConfig, summary="Whether SAML sign-in is offered (for the sign-in page)")
def config() -> OidcConfig:
    s = get_settings()
    return OidcConfig(enabled=s.saml_enabled, display_name=s.saml_display_name if s.saml_enabled else None)


@router.get("/metadata", summary="This service provider's SAML metadata, for the identity provider")
def sp_metadata() -> Response:
    s = _enabled()
    return Response(saml.sp_metadata(s), media_type="application/samlmetadata+xml",
                    headers={"Cache-Control": "no-cache"})


@router.get("/login", summary="Start SAML sign-in: redirect to the identity provider")
def login(request: Request, session: SessionDependency):
    s = _enabled()
    try:
        url, cookie = saml.start(s)
    except oidc.OidcError as err:
        return _fail(session, request, err)
    resp = RedirectResponse(url, status_code=302)
    secure = s.saml_acs_url.startswith("https://")
    # The IdP posts the response cross-site: a SameSite=Lax cookie would not come with it. None
    # requires Secure, so plain-http development (same site anyway) keeps Lax.
    resp.set_cookie(saml.COOKIE_NAME, cookie, max_age=saml.FLOW_TTL, path=saml.COOKIE_PATH, httponly=True,
                    secure=secure, samesite="none" if secure else "lax")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.post("/acs", summary="Assertion consumer service: the IdP posts the SAML response here")
def acs(request: Request, session: SessionDependency, form: dict[str, str] = Depends(_form)):
    s = _enabled()
    allowed, _ = login_limiter.check_and_increment(f"saml-acs:{_source(request)}", 20,
                                                   s.login_global_attempts_per_minute, window_seconds=60)
    if not allowed:
        return _fail(session, request, saml.SamlError("idp_error", "rate limited"))
    try:
        user, amr, auth_time, assertion = saml.complete(session, s, form.get("SAMLResponse", ""),
                                                        form.get("RelayState", ""), request.cookies.get(saml.COOKIE_NAME))
    except oidc.OidcError as err:
        return _fail(session, request, err)
    handoff = oidc.issue_login_code(session, user, amr, auth_time)
    get_audit_log_service(session, None).record_action(
        event_type="AUTH_LOGIN_SUCCESS", severity="INFO", message=f"User ID {user.id} signed in with SAML",
        actor_source=_source(request), actor_user_id=user.id, target_entity="user", target_id=str(user.id),
        tenant_id=user.tenant_id, event_metadata={"method": "saml", "amr": amr, "idp_subject": assertion.name_id[:200]})
    session.commit()
    return _to_console("sso_code=" + handoff)
