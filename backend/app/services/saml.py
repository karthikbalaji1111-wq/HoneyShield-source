"""SAML 2.0 single sign-on (service provider, SP-initiated, HTTP-Redirect request, HTTP-POST response).

Flow
1. ``/auth/saml/login``: an AuthnRequest with a random ID goes to the IdP's single sign-on URL
   (HTTP-Redirect binding). The request ID, a RelayState value and the time go into a short-lived
   signed cookie (path /auth/saml), so any replica can finish the flow.
2. ``/auth/saml/acs``: the IdP posts the SAML Response. Only XML that the IdP's signature covers is
   trusted ("see what is signed"): the signature is verified with signxml against the signing
   certificates in the IdP's metadata (SHA-1 refused), and every value below is read from the
   element the signature returned, never from the unsigned document:
   * Issuer is the IdP's entity ID;
   * a bearer SubjectConfirmation for our ACS URL, answering our request (InResponseTo), not
     expired;
   * Conditions in their time window, with an AudienceRestriction naming our entity ID;
   * an AuthnStatement;
   * an assertion ID not seen before (kept until it expires, so it cannot be replayed).
   Encrypted assertions are not supported (the response travels over TLS); documents with a DTD
   are refused before parsing.
3. The user must already exist and be active; they are matched by email (the NameID or the
   attribute named in SAML_EMAIL_ATTRIBUTE). The console then gets the same one-time code as
   with OIDC (app/services/oidc.py), so the session token never appears in a URL.

MFA: a SAML sign-in counts as MFA only if the assertion says so (an MFA authentication context
class, or Entra ID's authnmethodsreferences claim naming multipleauthn), or SAML_MFA=trust_idp.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape, quoteattr

from cryptography import x509
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import tls
from app.models.sso import SamlAssertionSeen
from app.models.user import User
from app.services.oidc import OidcError

COOKIE_NAME = "hs_saml"
COOKIE_PATH = "/auth/saml"
FLOW_PURPOSE = b"honeyshield-saml-flow-v1"
FLOW_TTL = 600
SKEW = 120
METADATA_TTL = 3600
METADATA_STALE_MAX = 24 * 3600
MAX_METADATA = 1024 * 1024
MAX_RESPONSE = 512 * 1024

NS = {
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}
RESPONSE = f"{{{NS['samlp']}}}Response"
ASSERTION = f"{{{NS['saml']}}}Assertion"
REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
MFA_CONTEXTS = {
    "http://schemas.microsoft.com/claims/multipleauthn",
    "https://refeds.org/profile/mfa",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI",
}
ENTRA_AUTHN_METHODS = "http://schemas.microsoft.com/claims/authnmethodsreferences"


class SamlError(OidcError):
    """A sign-in that must fail; ``code`` is one of the identifiers the console knows."""


# --------------------------------------------------------------------------- XML parsing

def _parse(raw: bytes):
    """Parse untrusted XML: no DTDs or entities (checked with defusedxml first), no network."""
    import defusedxml.ElementTree as safe_et
    from lxml import etree

    try:
        safe_et.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except Exception:  # noqa: BLE001 - DTD, entities or malformed: all refused the same way
        raise SamlError("invalid_token", "XML refused (malformed, DTD or entities)") from None
    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False, load_dtd=False)
    try:
        return etree.fromstring(raw, parser=parser)
    except etree.XMLSyntaxError:
        raise SamlError("invalid_token", "malformed XML") from None


# ----------------------------------------------------------------------------- metadata

@dataclass
class IdpMetadata:
    entity_id: str
    sso_url: str
    certs: list[x509.Certificate] = field(default_factory=list)


@dataclass
class _Cache:
    source: str | None = None
    meta: IdpMetadata | None = None
    fetched_at: float = 0.0


_cache = _Cache()
_lock = threading.Lock()


def reset_cache() -> None:
    global _cache
    with _lock:
        _cache = _Cache()


def parse_metadata(raw: bytes) -> IdpMetadata:
    root = _parse(raw)
    entities = [root] if root.tag == f"{{{NS['md']}}}EntityDescriptor" else root.findall("md:EntityDescriptor", NS)
    for ent in entities:
        idp = ent.find("md:IDPSSODescriptor", NS)
        if idp is None:
            continue
        entity_id = ent.get("entityID") or ""
        sso = next((s.get("Location") for s in idp.findall("md:SingleSignOnService", NS)
                    if s.get("Binding") == REDIRECT_BINDING and s.get("Location")), None)
        certs = []
        for kd in idp.findall("md:KeyDescriptor", NS):
            if kd.get("use") not in (None, "signing"):
                continue
            for c in kd.findall("ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS):
                try:
                    certs.append(x509.load_der_x509_certificate(base64.b64decode("".join((c.text or "").split()))))
                except (ValueError, TypeError):
                    continue
        if not entity_id or not sso:
            raise SamlError("idp_error", "IdP metadata lacks entityID or an HTTP-Redirect SingleSignOnService")
        if not sso.startswith(("https://", "http://")):
            raise SamlError("idp_error", "IdP single sign-on URL is not http(s)")
        if not certs:
            raise SamlError("idp_error", "IdP metadata has no signing certificate")
        return IdpMetadata(entity_id=entity_id, sso_url=sso, certs=certs)
    raise SamlError("idp_error", "IdP metadata has no IDPSSODescriptor")


def _read_metadata(settings) -> bytes:
    if settings.saml_idp_metadata_file:
        try:
            with open(settings.saml_idp_metadata_file, "rb") as f:
                raw = f.read(MAX_METADATA + 1)
        except OSError as exc:
            raise SamlError("idp_error", f"cannot read SAML_IDP_METADATA_FILE: {type(exc).__name__}") from None
    else:
        url = settings.saml_idp_metadata_url
        if not url.startswith("https://") and settings.app_env.lower() in ("production", "prod", "staging"):
            raise SamlError("idp_error", "metadata URL must use https")
        req = urllib.request.Request(url, headers={"Accept": "application/samlmetadata+xml, application/xml"})
        try:
            ctx = tls.client_context(settings.saml_ca_file) if url.startswith("https") else None
            # The scheme is checked above (https, or http only outside production).
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:  # nosec B310
                raw = r.read(MAX_METADATA + 1)
        except urllib.error.HTTPError as exc:
            raise SamlError("idp_error", f"metadata URL returned HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise SamlError("idp_unreachable", type(exc).__name__) from None
    if len(raw) > MAX_METADATA:
        raise SamlError("idp_error", "IdP metadata too large")
    return raw


def metadata(settings) -> IdpMetadata:
    """The IdP's metadata, cached for an hour; a failed refresh keeps the last copy for a day."""
    source = settings.saml_idp_metadata_file or settings.saml_idp_metadata_url
    with _lock:
        cached, age = _cache.meta if _cache.source == source else None, time.time() - _cache.fetched_at
        if cached is not None and age < METADATA_TTL:
            return cached
    try:
        meta = parse_metadata(_read_metadata(settings))
    except SamlError:
        if cached is not None and age < METADATA_STALE_MAX:
            return cached
        raise
    with _lock:
        _cache.source, _cache.meta, _cache.fetched_at = source, meta, time.time()
    return meta


def sp_metadata(settings) -> str:
    """Our SP metadata, for the IdP administrator to upload (or to copy the values from)."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="{NS["md"]}" entityID={quoteattr(settings.saml_entity_id)}>'
        f'<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        f'protocolSupportEnumeration="{NS["samlp"]}">'
        '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>'
        f'<md:AssertionConsumerService Binding="{POST_BINDING}" Location={quoteattr(settings.saml_acs_url)} '
        'index="0" isDefault="true"/>'
        '</md:SPSSODescriptor></md:EntityDescriptor>\n'
    )


# ------------------------------------------------------------------------------ login

def _instant(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def start(settings) -> tuple[str, str]:
    """Return (IdP URL carrying the AuthnRequest, sealed flow cookie value)."""
    from app.services.oidc import seal_flow

    meta = metadata(settings)
    request_id = "_" + secrets.token_hex(20)
    relay = secrets.token_urlsafe(24)
    now = int(time.time())
    xml = (
        f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{request_id}" '
        f'Version="2.0" IssueInstant="{_instant(datetime.fromtimestamp(now, timezone.utc))}" '
        f'Destination={quoteattr(meta.sso_url)} AssertionConsumerServiceURL={quoteattr(settings.saml_acs_url)} '
        f'ProtocolBinding="{POST_BINDING}">'
        f'<saml:Issuer>{escape(settings.saml_entity_id)}</saml:Issuer>'
        '</samlp:AuthnRequest>'
    )
    deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = base64.b64encode(deflater.compress(xml.encode()) + deflater.flush()).decode()
    sep = "&" if "?" in meta.sso_url else "?"
    url = meta.sso_url + sep + urllib.parse.urlencode({"SAMLRequest": packed, "RelayState": relay})
    cookie = seal_flow({"rid": request_id, "relay": relay, "iat": now, "exp": now + FLOW_TTL}, FLOW_PURPOSE)
    return url, cookie


# --------------------------------------------------------------------------- response

def _time(value: str | None, what: str) -> datetime:
    if not value:
        raise SamlError("invalid_token", f"{what} missing")
    text = value.strip()
    # xs:dateTime: Entra sends 7 fractional digits, Python takes at most 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise SamlError("invalid_token", f"{what} is not a date") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _text(el) -> str:
    """Text of a leaf element. Child nodes (e.g. an XML comment splitting a NameID) are refused."""
    if el is None:
        return ""
    if len(el):
        raise SamlError("invalid_token", "unexpected markup inside a value")
    return (el.text or "").strip()


def _verified(root, certs: list[x509.Certificate]):
    """Return (signed Response or None, signed Assertion): only what the IdP's signature covers."""
    from signxml import InvalidInput, InvalidSignature, SignatureConfiguration, XMLVerifier
    from signxml.exceptions import InvalidCertificate, InvalidDigest

    response_signed = root.find("ds:Signature", NS) is not None
    location = "./" if response_signed else f"./{{{NS['saml']}}}Assertion/"
    config = SignatureConfiguration(location=location, expect_references=1)
    last = "no certificate"
    for cert in certs:
        try:
            signed = XMLVerifier().verify(root, x509_cert=cert, expect_config=config).signed_xml
        except (InvalidSignature, InvalidInput, InvalidCertificate, InvalidDigest) as exc:
            last = f"{type(exc).__name__}: {str(exc)[:120]}"
            continue
        except Exception as exc:  # noqa: BLE001 - any other verifier failure refuses the response
            last = type(exc).__name__
            continue
        if signed is None:
            continue
        if response_signed:
            if signed.tag != RESPONSE:
                raise SamlError("invalid_token", "signature does not cover the Response")
            assertions = signed.findall("saml:Assertion", NS)
            if len(assertions) != 1:
                raise SamlError("invalid_token", "signed Response must hold exactly one Assertion")
            return signed, assertions[0]
        if signed.tag != ASSERTION:
            raise SamlError("invalid_token", "signature does not cover an Assertion")
        return None, signed
    raise SamlError("invalid_token", f"signature not valid for any IdP certificate ({last})")


@dataclass
class Assertion:
    assertion_id: str
    email: str
    name_id: str
    mfa: bool
    expires_at: datetime


def validate_response(settings, saml_response: str, flow: dict, now: datetime | None = None) -> Assertion:
    """Check the posted SAMLResponse against the flow cookie; return what the signed assertion says."""
    now = now or datetime.now(timezone.utc)
    skew = timedelta(seconds=SKEW)
    try:
        raw = base64.b64decode("".join(saml_response.split()), validate=True)
    except (ValueError, TypeError):
        raise SamlError("invalid_token", "SAMLResponse is not base64") from None
    if not raw or len(raw) > MAX_RESPONSE:
        raise SamlError("invalid_token", "SAMLResponse empty or too large")
    root = _parse(raw)
    if root.tag != RESPONSE or root.get("Version") != "2.0":
        raise SamlError("invalid_token", "not a SAML 2.0 Response")
    status = root.find("samlp:Status/samlp:StatusCode", NS)
    if status is None or status.get("Value") != SUCCESS:
        sub = status.find("samlp:StatusCode", NS) if status is not None else None
        detail = (sub.get("Value") if sub is not None else None) or (status.get("Value") if status is not None else "")
        raise SamlError("idp_denied", f"IdP status {str(detail)[-80:]}")
    if root.find("saml:EncryptedAssertion", NS) is not None:
        raise SamlError("idp_error", "encrypted assertions are not supported: turn assertion encryption off")
    if len(root.findall("saml:Assertion", NS)) != 1:
        raise SamlError("invalid_token", "Response must hold exactly one Assertion")
    meta = metadata(settings)
    response, assertion = _verified(root, meta.certs)

    acs = settings.saml_acs_url
    if response is not None:
        if response.get("Destination") not in (None, acs):
            raise SamlError("invalid_token", "Response Destination is not this ACS")
        if response.get("InResponseTo") not in (None, flow["rid"]):
            raise SamlError("session_expired", "Response answers another request")
        issuer = response.find("saml:Issuer", NS)
        if issuer is not None and _text(issuer) != meta.entity_id:
            raise SamlError("invalid_token", "Response Issuer is not the IdP")
    elif root.get("Destination") not in (None, acs):  # unsigned, but a mismatch is still a mistake
        raise SamlError("invalid_token", "Response Destination is not this ACS")

    if _text(assertion.find("saml:Issuer", NS)) != meta.entity_id:
        raise SamlError("invalid_token", "Assertion Issuer is not the IdP")
    assertion_id = assertion.get("ID") or ""
    if not assertion_id or len(assertion_id) > 256:
        raise SamlError("invalid_token", "Assertion has no ID")
    issued = _time(assertion.get("IssueInstant"), "IssueInstant")
    started = datetime.fromtimestamp(flow.get("iat", 0), timezone.utc)
    if issued < started - skew or issued > now + skew:
        raise SamlError("invalid_token", "Assertion was not issued for this sign-in")

    subject = assertion.find("saml:Subject", NS)
    if subject is None:
        raise SamlError("invalid_token", "Assertion has no Subject")
    name_id = _text(subject.find("saml:NameID", NS))
    expiry = None
    for sc in subject.findall("saml:SubjectConfirmation", NS):
        data = sc.find("saml:SubjectConfirmationData", NS)
        if sc.get("Method") != BEARER or data is None:
            continue
        if data.get("Recipient") != acs or data.get("InResponseTo") != flow["rid"]:
            continue
        not_after = _time(data.get("NotOnOrAfter"), "SubjectConfirmationData NotOnOrAfter")
        if now >= not_after + skew:
            continue
        if data.get("NotBefore") and now + skew < _time(data.get("NotBefore"), "NotBefore"):
            continue
        expiry = not_after
        break
    if expiry is None:
        raise SamlError("invalid_token", "no bearer confirmation for this ACS and request (or it expired)")

    conditions = assertion.find("saml:Conditions", NS)
    if conditions is None:
        raise SamlError("invalid_token", "Assertion has no Conditions")
    if conditions.get("NotBefore") and now + skew < _time(conditions.get("NotBefore"), "Conditions NotBefore"):
        raise SamlError("invalid_token", "Assertion not yet valid")
    if conditions.get("NotOnOrAfter"):
        cond_after = _time(conditions.get("NotOnOrAfter"), "Conditions NotOnOrAfter")
        if now >= cond_after + skew:
            raise SamlError("invalid_token", "Assertion expired")
        expiry = max(expiry, cond_after)
    restrictions = conditions.findall("saml:AudienceRestriction", NS)
    if not restrictions:
        raise SamlError("invalid_token", "Assertion has no AudienceRestriction")
    for r in restrictions:
        if settings.saml_entity_id not in {_text(a) for a in r.findall("saml:Audience", NS)}:
            raise SamlError("invalid_token", "Assertion is for another service provider")

    authn = assertion.findall("saml:AuthnStatement", NS)
    if not authn:
        raise SamlError("invalid_token", "Assertion has no AuthnStatement")
    contexts = {_text(a.find("saml:AuthnContext/saml:AuthnContextClassRef", NS)) for a in authn}

    attributes: dict[str, list[str]] = {}
    for attr in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
        attributes.setdefault(attr.get("Name") or "", []).extend(
            _text(v) for v in attr.findall("saml:AttributeValue", NS))

    if settings.saml_email_attribute:
        values = [v for v in attributes.get(settings.saml_email_attribute, []) if v]
        email = values[0] if values else ""
    else:
        email = name_id
    if not email or "@" not in email or len(email) > 254:
        what = settings.saml_email_attribute or "NameID"
        raise SamlError("no_email", f"assertion has no usable email in {what}")

    mfa = settings.saml_mfa == "trust_idp" or bool(contexts & MFA_CONTEXTS) or any(
        v.rstrip("/").endswith("multipleauthn") for v in attributes.get(ENTRA_AUTHN_METHODS, []))
    return Assertion(assertion_id=assertion_id, email=email.strip().lower(), name_id=name_id, mfa=mfa,
                     expires_at=expiry)


def _remember(session: Session, settings, assertion: Assertion) -> None:
    """Record the assertion ID; a second use is refused (replay)."""
    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(f"{metadata(settings).entity_id}\n{assertion.assertion_id}".encode()).hexdigest()
    session.execute(delete(SamlAssertionSeen).where(SamlAssertionSeen.expires_at < now))
    if session.scalar(select(SamlAssertionSeen.id).where(SamlAssertionSeen.id_hash == digest)) is not None:
        raise SamlError("invalid_token", "assertion already used")
    session.add(SamlAssertionSeen(id_hash=digest, expires_at=assertion.expires_at + timedelta(seconds=SKEW)))
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise SamlError("invalid_token", "assertion already used") from None


def complete(session: Session, settings, saml_response: str, relay_state: str,
             cookie: str | None) -> tuple[User, str, int, Assertion]:
    """Finish the flow. Returns (user, amr, auth_time, assertion)."""
    from app.core.security import AMR_MFA, AMR_PASSWORD
    from app.repositories.user_repository import UserRepository
    from app.services.oidc import open_flow

    flow = open_flow(cookie, FLOW_PURPOSE)
    if relay_state and not hmac.compare_digest(relay_state, flow.get("relay", "")):
        raise SamlError("session_expired", "RelayState mismatch")
    assertion = validate_response(settings, saml_response, flow)
    _remember(session, settings, assertion)
    user = UserRepository(session).get_by_email(assertion.email)
    if user is None:
        raise SamlError("unknown_user", "no HoneyShield account for this email")
    if not user.is_active:
        raise SamlError("account_disabled", "account disabled")
    amr = AMR_MFA if assertion.mfa else AMR_PASSWORD
    if user.has_second_factor and amr != AMR_MFA:
        raise SamlError("mfa_required", "IdP did not assert MFA and this account uses HoneyShield MFA")
    return user, amr, int(time.time()), assertion
