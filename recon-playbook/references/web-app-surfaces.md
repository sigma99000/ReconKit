# Web App Surfaces

## Goal
Catalogue routes, parameters, JavaScript-derived endpoints, and framework hints for in-scope hosts.

## Mode
- Passive: archive.org, search engines, public crawls.
- Light-active: one well-formed GET per route at the agreed rate.

## Inputs
- Verified in-scope hostnames.
- Agreed rate limit.

## Archive-first crawl
- `https://web.archive.org/web/*/target.com/*` — pull the URL index. Read it offline; do not rehit every URL on the live site.
- Common Crawl index API: query for `target.com` prefix.

These two sources alone often surface admin paths, leftover staging paths, and old API versions.

## Robots / sitemaps / well-knowns
```
curl -sS https://<host>/robots.txt
curl -sS https://<host>/sitemap.xml
curl -sS https://<host>/sitemap_index.xml
curl -sS https://<host>/.well-known/security.txt
curl -sS https://<host>/.well-known/change-password
curl -sS https://<host>/humans.txt
```
Record disallowed paths in robots — those are usually the most interesting.

## Framework / tech fingerprinting
Single request to root:
```
curl -sS -k -D - -o /tmp/body.html --max-time 10 "https://<host>/"
```
Check:
- `Server`, `X-Powered-By`, `Via`, `X-AspNet-Version`, `X-Generator`, `X-Drupal-Cache`, `X-Magento-Cache`.
- Cookie names: `PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `connect.sid` (Express), `_session_id` (Rails), `laravel_session`, `csrftoken` + `sessionid` (Django), `XSRF-TOKEN` + `__Secure-next-auth.session-token` (Next.js NextAuth).
- HTML: `<meta name="generator">`, framework-specific script paths (`/_next/`, `/_nuxt/`, `/build/`, `/static/js/main.<hash>.js`).
- Favicon hash (mmh3) — match against public favicon databases for tech identification.

## JavaScript endpoint extraction (offline analysis)
Download the JS bundle(s) once. Then locally grep for:
- URL-shaped strings: `["'](/[\w\-./]+)["']`
- Full URLs: `https?://[^\s"'<>]+`
- API paths: `\b(?:api|v\d+|graphql|rest)/[\w\-./]+`
- AWS / GCP / Azure endpoints embedded.
- Feature flags and environment hints (`process.env.NEXT_PUBLIC_*` baked into the bundle).

This is offline analysis on a file you already fetched — no extra traffic to the target.

## Public API specs (only if visible)
```
curl -sS https://<host>/openapi.json
curl -sS https://<host>/swagger.json
curl -sS https://<host>/swagger-ui/
curl -sS https://<host>/v3/api-docs
curl -sS https://<host>/api/swagger.json
curl -sS https://<host>/graphql      # only with HTTP GET; do NOT send introspection unless explicitly allowed
```
If you find an OpenAPI doc, read it; do not call every endpoint to "verify" — that is exactly the fuzzing we don't do.

## Headers & security posture

Record for each host:
- `Strict-Transport-Security` (with max-age and `includeSubDomains`).
- `Content-Security-Policy` (paste verbatim; CSP hosts feed Section 7 Vendors).
- `Cross-Origin-*-Policy`.
- `X-Frame-Options` / `frame-ancestors`.
- `Permissions-Policy`.
- `Referrer-Policy`.
- TLS version + cipher (one `openssl s_client` per host).
- HTTP→HTTPS redirect behavior.

## Common findings (record, don't exercise)
- Debug endpoints exposed in production (`/__debug__/`, `/admin/`, `/_status/`, `/console`).
- Verbose error pages including stack traces (visit only the root; if errors leak on the root, that is the finding).
- CORS wildcard with credentials allowed (`Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true` is invalid but seen).
- Open redirects visible from query parameter docs — do not test, just note the parameter exists.
- Caching of authenticated content visible in `Cache-Control` and `Vary`.

## Refusals
- No directory brute force.
- No parameter mining with values.
- No SQL/SSRF/XSS payloads.
- No CSRF token bypass attempts.
- No GraphQL introspection unless the program explicitly allows it.
- No login form submission.
- No "let's just see if the password reset works."
