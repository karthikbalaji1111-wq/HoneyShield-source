# Single sign-on and provisioning

HoneyShield signs operators in through your identity provider (IdP) with **OpenID Connect** or
**SAML 2.0**: Okta, Microsoft Entra ID, Google Workspace, ADFS, Keycloak, Auth0 or Ping. Password
sign-in keeps working alongside SSO. With **SCIM 2.0** the IdP also creates, updates and
deactivates the accounts, and can set who is a tenant admin (see [SCIM provisioning](#scim-provisioning)).

You can turn on OIDC, SAML or both; the sign-in page shows a button for each.

## OpenID Connect

### Set up

1. At the IdP, create a **web application** (confidential client):
   * grant type: authorization code (PKCE is used automatically);
   * redirect URI: `https://<control host>/auth/oidc/callback`;
   * scopes: `openid email profile`.
2. Set the environment and restart the backend:

   | Variable | Example |
   |---|---|
   | `OIDC_ISSUER` | `https://acme.okta.com`, `https://login.microsoftonline.com/<tenant-id>/v2.0`, `https://accounts.google.com` |
   | `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | from the IdP |
   | `OIDC_REDIRECT_URI` | `https://app.example.com/auth/oidc/callback` |
   | `OIDC_DISPLAY_NAME` | `Acme SSO` (button text) |

3. Create the HoneyShield users (or keep the existing ones) with the **same email** as at the
   IdP. SSO never creates accounts or changes roles; access is still granted in HoneyShield.

The sign-in page then shows "Sign in with <display name>".

**Network access.** The API must reach the IdP over HTTPS, for discovery, signing keys and code
exchange. By default the API has no internet egress, so with SSO on:
* **Compose:** add `-f docker-compose.sso.yml`. It puts the API on the egress network.
* **Kubernetes:** set `backend.extraEnv.OIDC_ISSUER`. The chart then allows the API HTTPS egress,
  with link-local and metadata addresses excluded.

Without this, sign-in fails closed with `idp_unreachable`. For an IdP with a private CA, mount the
CA and set `OIDC_CA_FILE`.

**Verified on the Compose stack (2026-11-17)** against a standalone OIDC provider container (TLS,
private CA, RS256, PKCE enforced):
* sign-in through the public edge, IdP, callback and one-time code exchange;
* the flow cookie was HttpOnly, Secure, SameSite=Lax and path-scoped;
* the user was signed in with MFA satisfied from the IdP's `amr`;
* code replay was refused;
* without the egress file, sign-in failed with `idp_unreachable`.

### Provider notes

* **Microsoft Entra ID:** ID tokens often have no `email`/`email_verified`. Use
  `OIDC_EMAIL_CLAIM=preferred_username` and `OIDC_REQUIRE_EMAIL_VERIFIED=false`, and make sure
  every UPN equals the HoneyShield email. Add the `email` optional claim if you can.
* **Google Workspace:** `email` and `email_verified` are present; restrict the OAuth client to
  your organisation (internal app).
* **Okta / Keycloak / Auth0:** defaults work.

### MFA

`OIDC_MFA=amr_claim` (default): an SSO session counts as MFA only if the ID token's `amr` lists a
second factor (`mfa`, `otp`, `hwk`, `swk`, `fpt`, `face`, ...). Otherwise:
* a user with HoneyShield MFA enabled cannot use SSO (`mfa_required`);
* an administrator role that must use MFA gets the enrolment-only session.

If your IdP enforces MFA for this application, set `OIDC_MFA=trust_idp`. Every SSO session then
counts as MFA.

### Security properties

* **Code flow with PKCE (S256).** `state`, `nonce` and the PKCE verifier travel in an HMAC-signed,
  HttpOnly, SameSite=Lax cookie that lasts 10 minutes and is scoped to `/auth/oidc`. A callback
  without the cookie that started the flow is refused, which stops login CSRF. No server-side
  state is kept, so any replica can finish a flow.
* **ID token checks.** The signature is verified against the IdP's JWKS: RS/PS/ES algorithms
  only, never HS* or `none`. An unknown `kid` refetches the keys at most every 30 s, which covers
  key rotation. `iss`, `aud`, `azp` (with several audiences), `exp`, `iat` and `nonce` are all
  checked, with 60 s leeway.
* **Hand-off to the console.** The callback redirects with a **one-time code** (stored hashed,
  valid 60 s) that the console exchanges for a session. The session token never appears in a URL,
  in history or in `Referer`.
* **Errors.** The browser only sees a fixed error identifier; IdP text is never reflected. Every
  failure is audited as `AUTH_SSO_FAILURE` with the reason, and every success as
  `AUTH_LOGIN_SUCCESS` with `method: oidc` and the IdP subject.
* **Tests.** `tests/auth/test_oidc_sso.py` runs the real HTTP flow against a local IdP. It covers
  forged and invalid tokens (wrong audience, issuer or key, HS256 signed with the client secret,
  `alg: none`, expired, nonce mismatch), state and cookie tampering, PKCE, key rotation, ES256,
  MFA mapping and replayed or expired hand-off codes.

## SAML 2.0

### Set up

1. At the IdP, create a **SAML application** with these values. Most IdPs can also read them from
   `https://<control host>/auth/saml/metadata`.

   | Setting | Value |
   |---|---|
   | Assertion consumer service (ACS) / reply URL / single sign-on URL | `https://<control host>/auth/saml/acs` |
   | Audience / entity ID / identifier | `https://<control host>/auth/saml/metadata` (or `SAML_SP_ENTITY_ID`) |
   | Name ID format | email address |
   | Name ID value | the user's email (Okta: `user.email`; Entra ID: `user.mail` or `user.userprincipalname`) |
   | Signing | sign the assertion (SHA-256); signing the response as well is fine |
   | Assertion encryption | off (the response travels over TLS; encrypted assertions are refused) |

2. Set the environment and restart the backend:

   | Variable | Example |
   |---|---|
   | `SAML_IDP_METADATA_URL` | Entra ID: the *App Federation Metadata Url*; Okta: the app's *Metadata URL* |
   | or `SAML_IDP_METADATA_FILE` | the IdP's metadata XML, mounted into the container (no egress needed) |
   | `SAML_ACS_URL` | `https://app.example.com/auth/saml/acs` |
   | `SAML_DISPLAY_NAME` | `Acme SSO` (button text) |
   | `SAML_EMAIL_ATTRIBUTE` | empty: the email is the Name ID. Otherwise the attribute name, e.g. `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` |

3. Create the HoneyShield users with the **same email** as at the IdP, or let SCIM create them.
   SAML never creates accounts or changes roles.

**Network access.** Only `SAML_IDP_METADATA_URL` needs the API to reach the IdP (the response
itself comes through the browser). Compose: add `-f docker-compose.sso.yml`. Kubernetes: setting
`backend.extraEnv.SAML_IDP_METADATA_URL` opens HTTPS egress for the API, as for OIDC. With
`SAML_IDP_METADATA_FILE` nothing is opened; replace the file when the IdP's certificate changes.
The metadata is cached for an hour, and a failed refresh keeps the last copy for a day, so a
short IdP outage does not stop sign-ins. For a metadata URL with a private CA, set `SAML_CA_FILE`.

**Certificate rotation.** Every signing certificate in the metadata is accepted, so the IdP can
publish the new one before it switches. An expired certificate is refused.

**Verified against Keycloak 26.8.1 (2026-12-02).** HoneyShield ran on PostgreSQL 16, and the
SAML client signed both the response and the assertion with RSA-SHA256 (9 of 9 checks passed):
* metadata was fetched from Keycloak's descriptor URL;
* the login form led to the auto-posted response at the ACS, then the one-time code, a session and
  `/auth/me` as the right user;
* the same response replayed with a new flow was refused, and so was the same response replayed
  with the very cookie that started its flow (by the assertion-ID memory);
* a NameID edited inside Keycloak's signed response was refused;
* a response posted after a newer sign-in had started was refused.

### MFA

`SAML_MFA=authn_context` (default): a SAML sign-in counts as MFA only if the assertion says so:
an MFA authentication context (`https://refeds.org/profile/mfa`, Microsoft's `multipleauthn`,
the SAML two-factor and smartcard classes) or Entra ID's `authnmethodsreferences` claim naming
`multipleauthn`. Okta always sends `PasswordProtectedTransport`, so with Okta enforce MFA in the
app's sign-on policy and set `SAML_MFA=trust_idp`. The rules for users without MFA are the same as
for OIDC above.

### Security properties

* **SP-initiated only.** Sign-in starts at HoneyShield, which sends an AuthnRequest with a random
  ID. The ID, a RelayState value and the time travel in an HMAC-signed, HttpOnly cookie scoped to
  `/auth/saml` for 10 minutes. The assertion must answer that request (`InResponseTo`), which stops
  login CSRF and unsolicited responses. The cookie is `SameSite=None; Secure` because the IdP posts
  the response from its own site.
* **Only what the signature covers is read.** The signature is verified with
  [signxml](https://github.com/XML-Security/signxml) against the certificates in the IdP's metadata
  (never a certificate inside the response), with SHA-1 refused. Every value used afterwards is read
  from the element the signature returned, not from the posted document. A response must contain
  exactly one assertion. This stops signature wrapping, and an XML comment inside a value cannot
  shorten it (the CVE-2017-11427 class of attack).
* **Assertion checks.** Issuer equals the IdP's entity ID. There must be a bearer subject
  confirmation for this ACS URL and this request that has not expired. Conditions must be within
  their time window (2 minutes leeway), and every AudienceRestriction must name HoneyShield. There
  must be an AuthnStatement, and the assertion must have been issued after the sign-in started.
  Assertion IDs are remembered until they expire, so a response cannot be replayed.
* **Parsing.** Documents with a DTD or entities are refused before parsing. No network access
  happens while parsing. Responses over 512 KB are refused.
* **Hand-off, errors and audit** work as for OIDC: one-time code, fixed error identifiers, and
  `AUTH_SSO_FAILURE` / `AUTH_LOGIN_SUCCESS` with `method: saml`.
* **Tests.** `tests/auth/test_saml_sso.py` signs real responses with its own key and runs the
  login → IdP → ACS flow. It covers:
  * unsigned, wrongly signed and tampered assertions;
  * two kinds of signature wrapping and comment injection;
  * the wrong audience, recipient, request, issuer or time;
  * replay, a missing cookie and a RelayState mismatch;
  * DTD/XXE and encrypted assertions;
  * certificate rotation and MFA mapping.

## SCIM provisioning

SCIM 2.0 lets the IdP manage HoneyShield accounts: assigning someone to the app creates their
account, changes update it, and unassigning or disabling them deactivates it and ends their
sessions at once. Each tenant has its own SCIM connection.

### Set up

1. In HoneyShield, open **Users → Directory sync (SCIM)** as a tenant admin (a system administrator
   picks the tenant there) and select **Create token**. Copy the base URL and the token. The token
   is shown once.
2. At the IdP:
   * **Microsoft Entra ID:** in the enterprise app, go to *Provisioning*, then *Automatic*. Set
     *Tenant URL* to the base URL and *Secret token* to the token, then select *Test Connection*.
     Under *Mappings*, map `userPrincipalName` or `mail` to `userName` (it must be the email). You
     can delete the attributes HoneyShield ignores (see below).
   * **Okta:** in the app, enable *SCIM provisioning*, then set *SCIM connector base URL* to the base
     URL. Use *Unique identifier field* `userName` and *Authentication mode* *HTTP Header*, with the
     token as *Bearer*. Turn on *Create*, *Update* and *Deactivate Users*, and *Push Groups* if you
     use an admin group.
3. Optional, roles: under **Admin group**, enter the name of an IdP group (for example
   `HoneyShield Admins`) and push that group. Its members become tenant admins, and everyone else
   the IdP provisions is a tenant user. Leave it empty and provisioning never changes roles. Saving a
   new name applies it at once to the members of the old and new group, except you.

If `CONTROL_PLANE_ALLOWED_CIDRS` restricts the console to your networks, set `SCIM_ALLOWED_CIDRS` to
the IdP's provisioning addresses. Microsoft and Okta publish these lists. That opens `/scim/` only,
not the console.

### What it does

| IdP action | HoneyShield |
|---|---|
| Assign a user | account created in the tenant as tenant user, with a random password nobody knows; they sign in with SSO |
| Change name or email | account updated; the name fields are echoed back so the IdP sees no difference |
| Disable / unassign (`active=false`) | account deactivated, sessions ended |
| Delete | account deactivated, sessions ended and hidden from SCIM; the row stays for the audit trail. Assigning the same email again brings the same account back |
| Push a group / change members | group stored; if it is the admin group, members' roles change (sessions ended) |

* **Supported:** Users and Groups with create, read, replace, PATCH and delete. Filters are
  `userName`, `externalId` and `id` with `eq` for users, and `displayName`, `externalId` and `id`
  with `eq` for groups. Paging and `excludedAttributes=members` are supported.
  `ServiceProviderConfig`, `ResourceTypes` and `Schemas` are published.
* **Not supported:** bulk, sorting, ETags, password changes.
* **Tolerated:** Entra ID's string booleans (`"False"`), capitalised ops and
  `members[value eq "…"]` paths, and Okta's path-less replace. Attributes HoneyShield does not use,
  such as title, phone numbers, addresses and the enterprise extension, are accepted and **not
  stored**.
* **Limits:** the token reaches only its own tenant. It cannot see or change other tenants or system
  administrators, or create administrators other than through the admin group. Emails are unique
  across the platform, so an address used in another tenant is refused with `409 uniqueness`.

**Verified over HTTP on PostgreSQL 16 (2026-12-02)**, in the order Entra ID provisions (15 of 15
checks passed):
* the test-connection filter, then user lookup, create, and 409 on a duplicate;
* matching an account that existed before SCIM;
* group lookup and create, and 409 for a name differing only in case;
* member add making the user a tenant admin through the admin group;
* deactivation with a string boolean, then member removal turning them back into a tenant user;
* delete, restore with the same id, and group delete;
* every change in the audit log with `actor_source: scim`.

This was not yet tried against Okta's or Entra ID's own provisioning service; the request shapes
come from their documentation.

### Security properties

* **Tokens.** A token is `hs_scim_` followed by 256 random bits. Only an HMAC of it is stored.
  Replacing the token or turning SCIM off stops the old one at once, and rotating `JWT_SECRET_KEY`
  invalidates it like every credential. Wrong tokens are counted per source address: after 20 a
  minute, requests are refused before any lookup. Each tenant has a request budget.
* **Audit.** Every change is audited with `actor_source: scim` and the source address:
  `USER_CREATED`, `USER_ACTIVATED`, `USER_DEACTIVATED`, `ROLE_CHANGED` and `SCIM_GROUP_*`. So is
  every token change (`SCIM_TOKEN_CREATED`, `SCIM_TOKEN_REVOKED`, `SCIM_SETTINGS_CHANGED`).
* **Tests.** `tests/auth/test_scim.py` covers:
  * the token lifecycle, bad tokens and the failure budget;
  * user and group operations as Entra ID and Okta send them;
  * delete and restore;
  * admin-group roles, including rename and delete;
  * tenant isolation, the address allowlist, and system administrators being invisible.

