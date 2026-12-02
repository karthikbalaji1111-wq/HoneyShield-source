"""SAML 2.0 single sign-on against a mock identity provider that signs real XML.

The IdP has its own RSA key and self-signed certificate, publishes metadata, decodes our
AuthnRequest and signs responses with signxml (exclusive C14N, RSA-SHA256), as Okta and Entra ID do.
Every attack below goes through the real /auth/saml/login -> /auth/saml/acs flow.
"""
from __future__ import annotations

import base64
import copy
import time
import urllib.parse
import uuid
import zlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.models.audit_log import AuditLog
from app.services import saml

ACS = "http://testserver/auth/saml/acs"
SP = "http://testserver/auth/saml/metadata"
IDP = "https://idp.example.test/saml"
SSO = "https://idp.example.test/sso"
P = "urn:oasis:names:tc:SAML:2.0:protocol"
A = "urn:oasis:names:tc:SAML:2.0:assertion"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
PPT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"


def _keypair(cn: str, days: int = 365):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=days)).sign(key, hashes.SHA256()))
    return key, cert


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}1Z"  # 7 digits, like Entra ID


class MockSamlIdP:
    def __init__(self, path):
        self.key, self.cert = _keypair("idp")
        self.path = path
        self.write_metadata([self.cert])

    def write_metadata(self, certs):
        keys = "".join(
            '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>'
            f'<ds:X509Certificate>{base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()}'
            '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>' for c in certs)
        self.path.write_text(
            f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}">'
            f'<md:IDPSSODescriptor protocolSupportEnumeration="{P}">{keys}'
            '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://x/post"/>'
            f'<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SSO}"/>'
            '</md:IDPSSODescriptor></md:EntityDescriptor>')
        saml.reset_cache()

    @staticmethod
    def read_request(login_url: str) -> dict:
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(login_url).query))
        xml = zlib.decompress(base64.b64decode(q["SAMLRequest"]), -15)
        root = etree.fromstring(xml)
        return {"id": root.get("ID"), "acs": root.get("AssertionConsumerServiceURL"), "relay": q.get("RelayState"),
                "issuer": root.find(f"{{{A}}}Issuer").text, "destination": root.get("Destination")}

    def assertion(self, req, email, *, audience=SP, recipient=ACS, in_response_to=None, issuer=IDP,
                  lifetime=300, context=PPT, attributes=None, assertion_id=None, issued=None, name_id=None):
        now = datetime.now(timezone.utc)
        issued = issued or now
        aid = assertion_id or "_a" + uuid.uuid4().hex
        attrs = "".join(
            f'<saml:Attribute Name="{n}">' + "".join(f"<saml:AttributeValue>{v}</saml:AttributeValue>" for v in vals)
            + "</saml:Attribute>" for n, vals in (attributes or {}).items())
        return (
            f'<saml:Assertion xmlns:saml="{A}" ID="{aid}" Version="2.0" IssueInstant="{_iso(issued)}">'
            f'<saml:Issuer>{issuer}</saml:Issuer>'
            '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>'
            f'<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
            f'{name_id if name_id is not None else email}</saml:NameID>'
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            f'<saml:SubjectConfirmationData InResponseTo="{in_response_to or req["id"]}" Recipient="{recipient}" '
            f'NotOnOrAfter="{_iso(now + timedelta(seconds=lifetime))}"/></saml:SubjectConfirmation></saml:Subject>'
            f'<saml:Conditions NotBefore="{_iso(now - timedelta(seconds=5))}" '
            f'NotOnOrAfter="{_iso(now + timedelta(seconds=lifetime))}">'
            f'<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>'
            '</saml:Conditions>'
            f'<saml:AuthnStatement AuthnInstant="{_iso(now)}"><saml:AuthnContext>'
            f'<saml:AuthnContextClassRef>{context}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
            f'{"<saml:AttributeStatement>" + attrs + "</saml:AttributeStatement>" if attrs else ""}'
            '</saml:Assertion>')

    def sign(self, xml: str, key=None, cert=None):
        el = etree.fromstring(xml.encode())
        return XMLSigner(c14n_algorithm=EXC_C14N).sign(
            el, key=key or self.key, cert=[cert or self.cert], reference_uri="#" + el.get("ID"))

    def response(self, req, email="user@tenant-a.com", *, sign="assertion", status="urn:oasis:names:tc:SAML:2.0:status:Success",
                 destination=ACS, key=None, cert=None, tamper=None, raw_assertion=None, **kw) -> str:
        rid = "_r" + uuid.uuid4().hex
        resp = etree.fromstring(
            f'<samlp:Response xmlns:samlp="{P}" xmlns:saml="{A}" ID="{rid}" Version="2.0" '
            f'IssueInstant="{_iso(datetime.now(timezone.utc))}" Destination="{destination}" InResponseTo="{req["id"]}">'
            f'<saml:Issuer>{IDP}</saml:Issuer>'
            f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status></samlp:Response>'.encode())
        if raw_assertion is not None:
            resp.append(raw_assertion)
        else:
            xml = self.assertion(req, email, **kw)
            if sign == "assertion" or sign == "both":
                resp.append(self.sign(xml, key, cert))
            else:
                el = etree.fromstring(xml.encode())
                el.remove(el.find("{http://www.w3.org/2000/09/xmldsig#}Signature"))
                resp.append(el)
        if sign in ("response", "both"):
            issuer = resp.find(f"{{{A}}}Issuer")
            issuer.addnext(etree.fromstring(b'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>'))
            resp = XMLSigner(c14n_algorithm=EXC_C14N).sign(resp, key=key or self.key, cert=[cert or self.cert],
                                                           reference_uri="#" + rid)
        if tamper:
            tamper(resp)
        return base64.b64encode(etree.tostring(resp)).decode()


@pytest.fixture()
def idp(monkeypatch, tmp_path):
    p = MockSamlIdP(tmp_path / "idp-metadata.xml")
    s = get_settings()
    for k, v in (("saml_idp_metadata_file", str(p.path)), ("saml_idp_metadata_url", None), ("saml_acs_url", ACS),
                 ("saml_sp_entity_id", None), ("saml_display_name", "Acme SAML"), ("saml_email_attribute", None),
                 ("saml_mfa", "authn_context")):
        monkeypatch.setattr(s, k, v)
    saml.reset_cache()
    yield p
    saml.reset_cache()


def _login(client):
    r = client.get("/auth/saml/login", follow_redirects=False)
    assert r.status_code == 302, r.text
    return MockSamlIdP.read_request(r.headers["location"])


def _post(client, response: str, relay: str | None = None):
    form = {"SAMLResponse": response}
    if relay is not None:
        form["RelayState"] = relay
    r = client.post("/auth/saml/acs", content=urllib.parse.urlencode(form),
                    headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert r.headers["location"].startswith("/console/#")
    return urllib.parse.urlsplit(r.headers["location"]).fragment


def _sign_in(client, idp, email="user@tenant-a.com", **kw):
    req = _login(client)
    return _post(client, idp.response(req, email, **kw), req["relay"])


def _error(fragment):
    assert fragment.startswith("sso_error="), fragment
    return fragment.split("=", 1)[1]


def _exchange(client, fragment):
    assert fragment.startswith("sso_code="), fragment
    r = client.post("/auth/oidc/exchange", json={"code": fragment.split("=", 1)[1]})
    assert r.status_code == 200, r.text
    return decode_access_token(r.json()["access_token"])


# --------------------------------------------------------------------------- happy paths

def test_config_and_sp_metadata(client, idp):
    assert client.get("/auth/saml/config").json() == {"enabled": True, "display_name": "Acme SAML"}
    r = client.get("/auth/saml/metadata")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/samlmetadata+xml")
    root = etree.fromstring(r.content)
    assert root.get("entityID") == SP
    acs = root.find(".//{urn:oasis:names:tc:SAML:2.0:metadata}AssertionConsumerService")
    assert acs.get("Location") == ACS and acs.get("Binding").endswith("HTTP-POST")
    assert root.find(".//{urn:oasis:names:tc:SAML:2.0:metadata}SPSSODescriptor").get("WantAssertionsSigned") == "true"


def test_saml_disabled_by_default(client, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "saml_idp_metadata_file", None)
    monkeypatch.setattr(s, "saml_idp_metadata_url", None)
    monkeypatch.setattr(s, "oidc_issuer", None)
    assert client.get("/auth/saml/config").json() == {"enabled": False, "display_name": None}
    for path in ("/auth/saml/login", "/auth/saml/metadata"):
        assert client.get(path, follow_redirects=False).status_code == 404
    assert client.post("/auth/saml/acs", content="SAMLResponse=x",
                       headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 404
    assert client.post("/auth/oidc/exchange", json={"code": "x" * 20}).status_code == 404


def test_authn_request_and_full_sign_in(client, db_session, idp, user_a):
    req = _login(client)
    assert req["acs"] == ACS and req["issuer"] == SP and req["destination"] == SSO
    assert req["id"].startswith("_") and len(req["id"]) > 30 and req["relay"]
    cookie = client.cookies.get(saml.COOKIE_NAME)
    assert cookie and req["id"] not in cookie  # sealed (base64 + HMAC), not readable as plain text
    claims = _exchange(client, _post(client, idp.response(req, "USER@tenant-a.com"), req["relay"]))
    assert claims["sub"] == str(user_a.id) and claims["amr"] == "pwd"
    assert abs(claims["auth_time"] - int(time.time())) <= 5
    log = db_session.query(AuditLog).filter(AuditLog.event_type == "AUTH_LOGIN_SUCCESS").all()[-1]
    assert log.event_metadata["method"] == "saml" and log.actor_user_id == user_a.id


@pytest.mark.parametrize("sign", ["response", "both"])
def test_signed_response_is_accepted(client, idp, user_a, sign):
    assert _exchange(client, _sign_in(client, idp, sign=sign))["sub"] == str(user_a.id)


def test_email_from_attribute(client, idp, user_a, monkeypatch):
    monkeypatch.setattr(get_settings(), "saml_email_attribute", "mail")
    frag = _sign_in(client, idp, name_id="opaque-subject-123", attributes={"mail": ["user@tenant-a.com"]})
    assert _exchange(client, frag)["sub"] == str(user_a.id)
    assert _error(_sign_in(client, idp, name_id="user@tenant-a.com")) == "no_email"


@pytest.mark.parametrize("kw,expected", [
    ({"context": "http://schemas.microsoft.com/claims/multipleauthn"}, "mfa"),
    ({"context": "https://refeds.org/profile/mfa"}, "mfa"),
    ({"attributes": {saml.ENTRA_AUTHN_METHODS: ["http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password",
                                                "http://schemas.microsoft.com/claims/multipleauthn"]}}, "mfa"),
    ({}, "pwd"),
])
def test_mfa_from_assertion(client, idp, user_a, kw, expected):
    assert _exchange(client, _sign_in(client, idp, **kw))["amr"] == expected


def test_trust_idp_mfa(client, idp, user_a, monkeypatch):
    monkeypatch.setattr(get_settings(), "saml_mfa", "trust_idp")
    assert _exchange(client, _sign_in(client, idp))["amr"] == "mfa"


def test_certificate_rotation(client, idp, user_a):
    new_key, new_cert = _keypair("idp-next")
    idp.write_metadata([idp.cert, new_cert])
    assert _exchange(client, _sign_in(client, idp, key=new_key, cert=new_cert))["sub"] == str(user_a.id)


# ------------------------------------------------------------------------------- attacks

def test_unsigned_assertion_refused(client, idp, user_a):
    assert _error(_sign_in(client, idp, sign="none")) == "invalid_token"


def test_signature_by_another_key_refused(client, idp, user_a):
    key, cert = _keypair("attacker")
    assert _error(_sign_in(client, idp, key=key, cert=cert)) == "invalid_token"


def test_tampered_assertion_refused(client, idp, user_a, admin_a):
    def swap(resp):
        resp.find(f".//{{{A}}}NameID").text = admin_a.email
    assert _error(_sign_in(client, idp, tamper=swap)) == "invalid_token"


def test_comment_inside_name_id_does_not_truncate(client, idp, user_a):
    """CVE-2017-11427 class: an IdP signs 'user@tenant-a.com.evil.test'; a comment inserted after
    signing must not make the value read as 'user@tenant-a.com'."""
    def split(resp):
        nid = resp.find(f".//{{{A}}}NameID")
        nid.text = "user@tenant-a.com"
        comment = etree.Comment("")
        comment.tail = ".evil.test"
        nid.append(comment)
    frag = _sign_in(client, idp, email="user@tenant-a.com.evil.test", tamper=split)
    assert _error(frag) in ("unknown_user", "invalid_token")


def test_wrapped_second_assertion_refused(client, idp, user_a, admin_a):
    """Signature wrapping: an unsigned assertion for the admin next to a validly signed one."""
    def wrap(resp):
        evil = copy.deepcopy(resp.find(f"{{{A}}}Assertion"))
        evil.remove(evil.find("{http://www.w3.org/2000/09/xmldsig#}Signature"))
        evil.set("ID", "_evil")
        evil.find(f".//{{{A}}}NameID").text = admin_a.email
        resp.find(f"{{{A}}}Assertion").addprevious(evil)
    assert _error(_sign_in(client, idp, tamper=wrap)) == "invalid_token"


def test_signature_moved_onto_forged_assertion_refused(client, idp, user_a, admin_a):
    """The forged assertion carries the real signature; the signed one hides in an Extensions."""
    def wrap(resp):
        real = resp.find(f"{{{A}}}Assertion")
        forged = copy.deepcopy(real)
        forged.set("ID", "_forged")
        forged.find(f".//{{{A}}}NameID").text = admin_a.email
        sig = real.find("{http://www.w3.org/2000/09/xmldsig#}Signature")
        real.remove(sig)
        forged.remove(forged.find("{http://www.w3.org/2000/09/xmldsig#}Signature"))
        forged.insert(1, sig)
        ext = etree.SubElement(resp, f"{{{P}}}Extensions")
        resp.remove(real)
        ext.append(real)
        resp.append(forged)
    frag = _sign_in(client, idp, tamper=wrap)
    # Whatever happens, the forged identity (the admin) never signs in.
    if frag.startswith("sso_code="):
        assert _exchange(client, frag)["sub"] != str(admin_a.id)
    else:
        assert _error(frag) == "invalid_token"


@pytest.mark.parametrize("kw", [
    {"audience": "https://other-sp.example/metadata"},
    {"recipient": "https://evil.example/auth/saml/acs"},
    {"in_response_to": "_someone-elses-request"},
    {"issuer": "https://evil-idp.example/saml"},
    {"lifetime": -600},
    {"issued": datetime.now(timezone.utc) - timedelta(hours=2)},
])
def test_assertion_conditions_enforced(client, idp, user_a, kw):
    assert _error(_sign_in(client, idp, **kw)) in ("invalid_token", "session_expired")


def test_destination_mismatch_refused(client, idp, user_a):
    assert _error(_sign_in(client, idp, sign="response", destination="https://evil.example/acs")) == "invalid_token"


def test_replay_with_original_cookie_refused(client, idp, user_a):
    req = _login(client)
    cookie = client.cookies.get(saml.COOKIE_NAME)
    response = idp.response(req)
    _exchange(client, _post(client, response, req["relay"]))
    client.cookies.set(saml.COOKIE_NAME, cookie, path=saml.COOKIE_PATH)
    assert _error(_post(client, response, req["relay"])) == "invalid_token"


def test_missing_cookie_and_relay_mismatch(client, idp, user_a):
    req = _login(client)
    response = idp.response(req)
    assert _error(_post(client, response, "not-the-relay-state")) == "session_expired"
    client.cookies.clear()
    assert _error(_post(client, response, req["relay"])) == "session_expired"


def test_idp_failure_status(client, idp, user_a):
    frag = _sign_in(client, idp, status="urn:oasis:names:tc:SAML:2.0:status:Responder")
    assert _error(frag) == "idp_denied"


def test_encrypted_assertion_explained(client, idp, user_a):
    req = _login(client)
    enc = etree.fromstring(f'<saml:EncryptedAssertion xmlns:saml="{A}"/>'.encode())
    frag = _post(client, idp.response(req, raw_assertion=enc), req["relay"])
    assert _error(frag) == "idp_error"


def test_dtd_and_entities_refused(client, idp, user_a):
    req = _login(client)
    evil = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b'<samlp:Response xmlns:samlp="' + P.encode() + b'" Version="2.0">&x;</samlp:Response>')
    assert _error(_post(client, base64.b64encode(evil).decode(), req["relay"])) == "invalid_token"


def test_garbage_refused(client, idp, user_a):
    for junk in ("not base64!!", base64.b64encode(b"<x/>").decode(), ""):
        req = _login(client)  # a failed sign-in ends the flow (its cookie is cleared)
        assert _error(_post(client, junk, req["relay"])) == "invalid_token"


def test_unknown_disabled_and_mfa_users(client, db_session, idp, user_a, inactive_user):
    assert _error(_sign_in(client, idp, email="nobody@tenant-a.com")) == "unknown_user"
    assert _error(_sign_in(client, idp, email=inactive_user.email)) == "account_disabled"
    user_a.mfa_enabled, user_a.mfa_nonce = True, "n" * 32
    db_session.flush()
    assert _error(_sign_in(client, idp)) == "mfa_required"
    assert _exchange(client, _sign_in(client, idp, context="https://refeds.org/profile/mfa"))["amr"] == "mfa"


def test_failures_are_audited_without_reflecting_idp_text(client, db_session, idp, user_a):
    frag = _sign_in(client, idp, status="urn:oasis:names:tc:SAML:2.0:status:Responder&lt;script&gt;")
    assert _error(frag) == "idp_denied"
    log = db_session.query(AuditLog).filter(AuditLog.event_type == "AUTH_SSO_FAILURE").all()[-1]
    assert log.event_metadata["method"] == "saml" and log.event_metadata["reason"] == "idp_denied"


def test_acs_wants_a_form(client, idp):
    assert client.post("/auth/saml/acs", json={"SAMLResponse": "x"}).status_code == 415


# ------------------------------------------------------------------------------ metadata

def test_metadata_without_certificate_or_redirect_binding(tmp_path):
    bad = (b'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x">'
           b'<md:IDPSSODescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
           b'Location="https://idp/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>')
    with pytest.raises(saml.SamlError, match="no signing certificate"):
        saml.parse_metadata(bad)
    with pytest.raises(saml.SamlError):
        saml.parse_metadata(b'<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')


def test_settings_validation():
    from app.core.config import Settings

    base = {"jwt_secret_key": "k" * 40, "app_env": "test"}
    with pytest.raises(ValueError, match="SAML_ACS_URL"):
        Settings(**base, saml_idp_metadata_file="/x.xml")
    with pytest.raises(ValueError, match="not both"):
        Settings(**base, saml_idp_metadata_file="/x.xml", saml_idp_metadata_url="https://i/m", saml_acs_url=ACS)
    with pytest.raises(ValueError, match="end in /auth/saml/acs"):
        Settings(**base, saml_idp_metadata_file="/x.xml", saml_acs_url="https://hs/other")
    s = Settings(**base, saml_idp_metadata_file="/x.xml", saml_acs_url="https://hs.example/auth/saml/acs")
    assert s.saml_enabled and s.saml_entity_id == "https://hs.example/auth/saml/metadata"
