"""SCIM 2.0 provisioning: token management, Users, Groups, admin-group roles and tenant isolation.

Requests are shaped the way Microsoft Entra ID and Okta send them (Entra's string booleans,
"Replace" with a capital R, members[value eq "..."] removal paths; Okta's path-less replace).
"""
from __future__ import annotations

import pytest

from app.core.config import get_settings
from app.models.audit_log import AuditLog
from app.models.enums import Role
from app.models.user import User
from tests.conftest import auth_headers

SCIM = "application/scim+json"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"


def _token(client, admin, **params) -> str:
    r = client.post("/api/v1/scim/token", headers=auth_headers(admin), params=params)
    assert r.status_code == 201, r.text
    return r.json()["token"]


@pytest.fixture()
def scim_a(client, admin_a):
    token = _token(client, admin_a)

    class S:
        h = {"Authorization": f"Bearer {token}", "Content-Type": SCIM}

        def get(self, path, **kw):
            return client.get("/scim/v2" + path, headers=self.h, **kw)

        def post(self, path, body):
            return client.post("/scim/v2" + path, headers=self.h, json=body)

        def put(self, path, body):
            return client.put("/scim/v2" + path, headers=self.h, json=body)

        def patch(self, path, ops):
            return client.patch("/scim/v2" + path, headers=self.h,
                                json={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": ops})

        def delete(self, path):
            return client.delete("/scim/v2" + path, headers=self.h)

    s = S()
    s.token = token
    return s


def _user_body(email, **extra):
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": email, "active": True,
            "name": {"givenName": "Ada", "familyName": "Lovelace"}, "displayName": "Ada Lovelace",
            "externalId": "ext-" + email, "emails": [{"value": email, "type": "work", "primary": True}], **extra}


def _create(s, email, **extra) -> dict:
    r = s.post("/Users", _user_body(email, **extra))
    assert r.status_code == 201, r.text
    return r.json()


# ------------------------------------------------------------------- token management

def test_token_lifecycle(client, db_session, admin_a, user_a, system_admin, tenant_a):
    h = auth_headers(admin_a)
    status = client.get("/api/v1/scim", headers=h).json()
    assert status["enabled"] is False and status["base_url"].endswith("/scim/v2")
    old = _token(client, admin_a)
    assert old.startswith("hs_scim_") and len(old) > 40
    status = client.get("/api/v1/scim", headers=h).json()
    assert status["enabled"] and status["token_hint"] == old[-4:] and "token" not in status
    assert client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {old}"}).status_code == 200
    new = _token(client, admin_a)  # rotation: the old token stops working at once
    assert client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {old}"}).status_code == 401
    assert client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {new}"}).status_code == 200
    # Only admins; a system administrator names the tenant.
    assert client.post("/api/v1/scim/token", headers=auth_headers(user_a)).status_code == 403
    assert client.get("/api/v1/scim", headers=auth_headers(system_admin)).status_code == 409
    assert client.get("/api/v1/scim", headers=auth_headers(system_admin),
                      params={"tenant_id": tenant_a.id}).json()["enabled"] is True
    assert client.delete("/api/v1/scim", headers=h).status_code == 204
    assert client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {new}"}).status_code == 401
    events = [a.event_type for a in db_session.query(AuditLog).filter(AuditLog.tenant_id == tenant_a.id)]
    assert events.count("SCIM_TOKEN_CREATED") == 2 and "SCIM_TOKEN_REVOKED" in events


def test_tenant_admin_cannot_manage_another_tenant(client, admin_a, tenant_b):
    r = client.post("/api/v1/scim/token", headers=auth_headers(admin_a), params={"tenant_id": tenant_b.id})
    assert r.status_code == 403


def test_bad_tokens_and_budget(client, scim_a):
    r = client.get("/scim/v2/Users")
    assert r.status_code == 401 and r.json()["schemas"] == [ERROR]
    assert r.headers["content-type"].startswith(SCIM)
    for _ in range(20):
        assert client.get("/scim/v2/Users", headers={"Authorization": "Bearer hs_scim_wrong"}).status_code == 401
    # Over the per-address budget: refused before any lookup, even with the right token.
    assert client.get("/scim/v2/Users", headers={"Authorization": f"Bearer {scim_a.token}"}).status_code == 429


def test_disabled_tenant_refused(client, db_session, scim_a, tenant_a):
    tenant_a.is_active = False
    db_session.flush()
    assert scim_a.get("/Users").status_code == 403


def test_discovery(scim_a):
    cfg = scim_a.get("/ServiceProviderConfig").json()
    assert cfg["patch"]["supported"] and not cfg["bulk"]["supported"] and cfg["filter"]["supported"]
    assert {r["id"] for r in scim_a.get("/ResourceTypes").json()["Resources"]} == {"User", "Group"}
    assert len(scim_a.get("/Schemas").json()["Resources"]) == 2


# --------------------------------------------------------------------------------- users

def test_create_get_filter_user(client, db_session, scim_a, tenant_a):
    doc = _create(scim_a, "Ada@Example.com")
    assert doc["userName"] == "ada@example.com" and doc["active"] is True
    assert doc["externalId"] == "ext-Ada@Example.com" and doc["name"] == {"givenName": "Ada", "familyName": "Lovelace"}
    assert doc["meta"]["resourceType"] == "User" and doc["meta"]["location"].endswith(f"/scim/v2/Users/{doc['id']}")
    user = db_session.get(User, int(doc["id"]))
    assert user.tenant_id == tenant_a.id and user.role == Role.TENANT_USER
    # Nobody knows the password: password sign-in is impossible.
    assert client.post("/auth/login", json={"email": "ada@example.com", "password": ""}).status_code in (401, 422)
    assert scim_a.get(f"/Users/{doc['id']}").json()["userName"] == "ada@example.com"
    found = scim_a.get("/Users", params={"filter": 'userName eq "ADA@example.com"'}).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == doc["id"]
    assert scim_a.get("/Users", params={"filter": 'externalId eq "ext-Ada@Example.com"'}).json()["totalResults"] == 1
    assert scim_a.get("/Users", params={"filter": 'userName eq "nobody@example.com"'}).json() == {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": 0, "startIndex": 1,
        "itemsPerPage": 0, "Resources": []}
    bad = scim_a.get("/Users", params={"filter": 'userName sw "a"'})
    assert bad.status_code == 400 and bad.json()["scimType"] == "invalidFilter"
    log = db_session.query(AuditLog).filter(AuditLog.event_type == "USER_CREATED").all()[-1]
    assert log.actor_source == "scim" and log.tenant_id == tenant_a.id


def test_paging(scim_a, admin_a, user_a):
    for i in range(3):
        _create(scim_a, f"p{i}@example.com")
    page = scim_a.get("/Users", params={"startIndex": 2, "count": 2}).json()
    assert page["totalResults"] == 5 and page["startIndex"] == 2 and page["itemsPerPage"] == 2


def test_user_conflicts_and_validation(scim_a, admin_b, user_a):
    _create(scim_a, "dup@example.com")
    r = scim_a.post("/Users", _user_body("DUP@example.com"))
    assert r.status_code == 409 and r.json()["scimType"] == "uniqueness"
    # An address used in another tenant is also taken (emails are unique platform-wide).
    assert scim_a.post("/Users", _user_body(admin_b.email)).status_code == 409
    r = scim_a.post("/Users", _user_body("not-an-email"))
    assert r.status_code == 400 and r.json()["scimType"] == "invalidValue"
    assert scim_a.post("/Users", {"active": True}).status_code == 400


def test_unknown_attributes_are_ignored(db_session, scim_a):
    doc = _create(scim_a, "extra@example.com", title="CISO", phoneNumbers=[{"value": "+1 555", "type": "work"}],
                  **{"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Security"}})
    assert "title" not in doc and "phoneNumbers" not in doc
    user = db_session.get(User, int(doc["id"]))
    assert "CISO" not in str(user.scim_profile) and "555" not in str(user.scim_profile)


def test_entra_style_patch(db_session, scim_a):
    doc = _create(scim_a, "entra@example.com")
    user = db_session.get(User, int(doc["id"]))
    version = user.token_version
    r = scim_a.patch(f"/Users/{doc['id']}", [
        {"op": "Replace", "path": "active", "value": "False"},
        {"op": "Replace", "path": "name.givenName", "value": "Augusta"},
        {"op": "Add", "path": "title", "value": "ignored"},
        {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "entra@example.com"},
    ])
    assert r.status_code == 200, r.text
    assert r.json()["active"] is False and r.json()["name"]["givenName"] == "Augusta"
    db_session.refresh(user)
    assert user.is_active is False and user.token_version == version + 1  # sessions end
    events = [a.event_type for a in db_session.query(AuditLog).filter(AuditLog.target_id == doc["id"])]
    assert "USER_DEACTIVATED" in events


def test_okta_style_patch_and_put(db_session, scim_a):
    doc = _create(scim_a, "okta@example.com")
    r = scim_a.patch(f"/Users/{doc['id']}", [{"op": "replace", "value": {"active": False}}])
    assert r.json()["active"] is False
    put = _user_body("okta.renamed@example.com", active=True)
    r = scim_a.put(f"/Users/{doc['id']}", put)
    assert r.status_code == 200 and r.json()["userName"] == "okta.renamed@example.com" and r.json()["active"] is True
    assert db_session.get(User, int(doc["id"])).email == "okta.renamed@example.com"
    bad = scim_a.patch(f"/Users/{doc['id']}", [{"op": "move", "path": "active", "value": True}])
    assert bad.status_code == 400


def test_delete_hides_and_create_restores(db_session, scim_a):
    doc = _create(scim_a, "leaver@example.com")
    assert scim_a.delete(f"/Users/{doc['id']}").status_code == 204
    assert scim_a.get(f"/Users/{doc['id']}").status_code == 404
    assert scim_a.get("/Users", params={"filter": 'userName eq "leaver@example.com"'}).json()["totalResults"] == 0
    user = db_session.get(User, int(doc["id"]))
    assert user.is_active is False and user.deprovisioned_at is not None  # row kept for the audit trail
    again = _create(scim_a, "leaver@example.com")
    assert again["id"] == doc["id"] and again["active"] is True
    db_session.refresh(user)
    assert user.deprovisioned_at is None and user.is_active is True


# -------------------------------------------------------------------------------- groups

def test_groups_crud_and_filters(scim_a):
    u1, u2 = _create(scim_a, "g1@example.com"), _create(scim_a, "g2@example.com")
    r = scim_a.post("/Groups", {"displayName": "SecOps", "externalId": "g-ext",
                                "members": [{"value": u1["id"]}, {"value": "999999"}]})
    assert r.status_code == 201, r.text
    g = r.json()
    assert [m["value"] for m in g["members"]] == [u1["id"]]  # unknown ids are ignored
    assert scim_a.post("/Groups", {"displayName": "secops"}).status_code == 409
    found = scim_a.get("/Groups", params={"filter": 'displayName eq "SECOPS"', "excludedAttributes": "members"}).json()
    assert found["totalResults"] == 1 and "members" not in found["Resources"][0]
    assert scim_a.get(f"/Users/{u1['id']}").json()["groups"][0]["display"] == "SecOps"
    # Entra: add, then remove by filter path.
    assert scim_a.patch(f"/Groups/{g['id']}", [{"op": "Add", "path": "members", "value": [{"value": u2["id"]}]}]).status_code == 204
    assert {m["value"] for m in scim_a.get(f"/Groups/{g['id']}").json()["members"]} == {u1["id"], u2["id"]}
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "Remove", "path": f'members[value eq "{u1["id"]}"]'}])
    assert [m["value"] for m in scim_a.get(f"/Groups/{g['id']}").json()["members"]] == [u2["id"]]
    # Okta: remove with a value list, then replace the whole list and rename.
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "remove", "path": "members", "value": [{"value": u2["id"]}]}])
    assert scim_a.get(f"/Groups/{g['id']}").json()["members"] == []
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "replace", "value": {"displayName": "SecOps EU",
                                                                      "members": [{"value": u1["id"]}]}}])
    doc = scim_a.get(f"/Groups/{g['id']}").json()
    assert doc["displayName"] == "SecOps EU" and [m["value"] for m in doc["members"]] == [u1["id"]]
    r = scim_a.put(f"/Groups/{g['id']}", {"displayName": "SecOps EU", "members": [{"value": u2["id"]}]})
    assert [m["value"] for m in r.json()["members"]] == [u2["id"]]
    assert scim_a.delete(f"/Groups/{g['id']}").status_code == 204
    assert scim_a.get(f"/Groups/{g['id']}").status_code == 404


def test_admin_group_sets_roles(client, db_session, scim_a, admin_a):
    u = _create(scim_a, "lead@example.com")
    g = scim_a.post("/Groups", {"displayName": "HoneyShield Admins"}).json()
    user = db_session.get(User, int(u["id"]))
    # No admin group configured: membership changes no role.
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "add", "path": "members", "value": [{"value": u["id"]}]}])
    db_session.refresh(user)
    assert user.role == Role.TENANT_USER
    r = client.put("/api/v1/scim", headers=auth_headers(admin_a), json={"admin_group": "honeyshield admins"})
    assert r.status_code == 200 and r.json()["admin_group"] == "honeyshield admins"
    db_session.refresh(user)
    assert user.role == Role.TENANT_ADMIN  # applied at once to the existing members
    version = user.token_version
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "remove", "path": f'members[value eq "{u["id"]}"]'}])
    db_session.refresh(user)
    assert user.role == Role.TENANT_USER and user.token_version == version + 1
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "add", "path": "members", "value": [{"value": u["id"]}]}])
    db_session.refresh(user)
    assert user.role == Role.TENANT_ADMIN
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "replace", "path": "displayName", "value": "Former admins"}])
    db_session.refresh(user)
    assert user.role == Role.TENANT_USER  # renamed out of the admin group
    scim_a.patch(f"/Groups/{g['id']}", [{"op": "replace", "path": "displayName", "value": "HoneyShield Admins"}])
    db_session.refresh(user)
    assert user.role == Role.TENANT_ADMIN
    scim_a.delete(f"/Groups/{g['id']}")
    db_session.refresh(user)
    assert user.role == Role.TENANT_USER
    changes = db_session.query(AuditLog).filter(AuditLog.event_type == "ROLE_CHANGED", AuditLog.target_id == u["id"]).all()
    assert len(changes) == 6 and all(c.actor_source in ("scim", "api") for c in changes)


def test_admin_cannot_demote_themselves_through_settings(client, db_session, scim_a, admin_a):
    g = scim_a.post("/Groups", {"displayName": "Old admins", "members": [{"value": str(admin_a.id)}]}).json()
    assert g["members"][0]["value"] == str(admin_a.id)  # pre-existing accounts can be group members
    client.put("/api/v1/scim", headers=auth_headers(admin_a), json={"admin_group": "Old admins"})
    client.put("/api/v1/scim", headers=auth_headers(admin_a), json={"admin_group": "Someone else"})
    db_session.refresh(admin_a)
    assert admin_a.role == Role.TENANT_ADMIN


# -------------------------------------------------------------------------- isolation

def test_tenants_are_isolated(client, db_session, scim_a, admin_b, user_a):
    s_b = {"Authorization": f"Bearer {_token(client, admin_b)}", "Content-Type": SCIM}
    a_user = _create(scim_a, "alpha@example.com")
    a_group = scim_a.post("/Groups", {"displayName": "Alpha"}).json()
    assert client.get(f"/scim/v2/Users/{a_user['id']}", headers=s_b).status_code == 404
    assert client.get(f"/scim/v2/Users/{user_a.id}", headers=s_b).status_code == 404
    assert client.patch(f"/scim/v2/Users/{a_user['id']}", headers=s_b,
                        json={"Operations": [{"op": "replace", "path": "active", "value": False}]}).status_code == 404
    assert client.delete(f"/scim/v2/Users/{a_user['id']}", headers=s_b).status_code == 404
    assert client.get(f"/scim/v2/Groups/{a_group['id']}", headers=s_b).status_code == 404
    listed = client.get("/scim/v2/Users", headers=s_b).json()
    assert {r["userName"] for r in listed["Resources"]} == {admin_b.email}
    # Tenant B cannot pull tenant A's users into its groups.
    g = client.post("/scim/v2/Groups", headers=s_b, json={"displayName": "Beta", "members": [{"value": a_user["id"]}]})
    assert g.json()["members"] == []
    assert db_session.get(User, int(a_user["id"])).is_active is True


def test_system_admins_are_invisible(client, scim_a, system_admin):
    assert scim_a.get(f"/Users/{system_admin.id}").status_code == 404
    assert scim_a.get("/Users", params={"filter": f'userName eq "{system_admin.email}"'}).json()["totalResults"] == 0


def test_scim_allowlist(client, monkeypatch, scim_a):
    s = get_settings()
    monkeypatch.setattr(s, "control_plane_allowed_cidrs", "198.51.100.0/24")
    h = {**scim_a.h, "X-Forwarded-For": "203.0.113.9"}
    assert client.get("/scim/v2/Users", headers=h).status_code == 403  # operator list applies by default
    monkeypatch.setattr(s, "scim_allowed_cidrs", "203.0.113.0/24")
    assert client.get("/scim/v2/Users", headers=h).status_code == 200
    # The SCIM list opens only /scim/, not the console API.
    assert client.get("/api/v1/scim", headers={**h, "Authorization": "Bearer x"}).status_code == 403
