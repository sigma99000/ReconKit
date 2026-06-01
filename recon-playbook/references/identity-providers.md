# Identity Providers & SSO

## Goal
Map the identity surface — who hosts logins, what MFA is enforced, where SSO is wired, and what auth-adjacent endpoints are exposed.

## Mode
- Passive (mostly): metadata endpoints that the IdP publishes for legitimate clients.
- Light-active: single GETs to well-known auth discovery URLs.

## Inputs
- Verified in-scope hostnames likely to host login or auth.

## IdP discovery checks

### OIDC discovery
```
curl -sS "https://<host>/.well-known/openid-configuration"
```
Record: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `end_session_endpoint`, `response_types_supported`, `grant_types_supported`, `id_token_signing_alg_values_supported`.

Signals:
- `issuer` containing `okta.com`, `auth0.com`, `login.microsoftonline.com/<tenant>`, `accounts.google.com`, `*.cognito-idp.<region>.amazonaws.com`, `*.ciamlogin.com`, `*.b2clogin.com`, `keycloak`, `*.duosecurity.com` — identifies the provider and tenant.
- Weak algs (`RS256` only is fine; `none` allowed is a finding).
- `token_endpoint_auth_methods_supported` including `client_secret_post` over HTTP would be a finding (rare).

### SAML metadata
- `https://<host>/saml/metadata`, `/sso/saml/metadata`, `/auth/saml/metadata`, `/simplesaml/saml2/idp/metadata.php`, `/FederationMetadata/2007-06/FederationMetadata.xml`.
- Record: entity ID, certificate (note expiry), endpoint URLs, NameIDFormats.

### WebFinger / RFC 7033
```
curl -sS "https://<host>/.well-known/webfinger?resource=acct:user@<host>"
```
Some IdPs leak existence of accounts here. Do **not** enumerate users — note the endpoint exists and that user enumeration is possible, then stop.

### Microsoft Entra ID (Azure AD)
- `https://login.microsoftonline.com/<tenant>/.well-known/openid-configuration` — if the tenant ID is known.
- `https://login.microsoftonline.com/getuserrealm.srf?login=user@<domain>&xml=1` — returns federation realm info for the *domain*, not a specific user. Useful to know if the org federates with ADFS, runs cloud-only, or syncs from on-prem. **Use sparingly and only on in-scope domains.**

### Google Workspace
- DNS `TXT` for `_dmarc`, MX pointing to `aspmx.l.google.com` are workspace signals.
- `https://accounts.google.com/.well-known/openid-configuration` (Google's own, not the target's).

### Okta / Auth0
- A CNAME like `auth.<target>.com` → `<tenant>.okta.com` or `<tenant>.auth0.com` reveals the tenant.
- `https://<tenant>.okta.com/.well-known/openid-configuration` — public.

### MFA / WebAuthn signals
- Look at the login page's static JS (no submission) for references to `navigator.credentials.get`, `u2f`, `webauthn`, `duosecurity`, `okta-verify`, `microsoftauthenticator`.
- A login form that returns a JSON with `"mfa_required": true` after a *valid* email is a user-enumeration signal — note and stop.

### Auth-adjacent endpoints to record (do not exercise)
- `/login`, `/signin`, `/auth`, `/oauth2/authorize`, `/oauth/token`, `/saml/acs`, `/sso/callback`, `/logout`, `/forgot-password`, `/reset-password`, `/register`, `/verify`, `/mfa`, `/device`, `/.well-known/change-password`.
- Catalogue them. Do not submit forms.

## Outputs

```
host: <fqdn>
idp_kind: oidc | saml | proprietary | unknown
idp_provider: okta | auth0 | entra | workspace | ping | cognito | keycloak | custom
tenant_id: <if visible>
endpoints: { ... }
mfa_visible: true | false | unknown
user_enum_signal: true | false
notes:
```

## Refusals

- No password submission, ever.
- No MFA bypass attempts.
- No OAuth client impersonation.
- No abuse of password-reset flows ("does this email exist") — even though it's a known recon technique, treat user enumeration as a finding to report, not as a tool to wield.
- No JWT cracking or signing-key brute force.
- No SAML XML signature manipulation. Just record the issuer cert.
