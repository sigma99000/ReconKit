# DNS & Certificate Transparency

## Goal
Verify candidate names from Phase 1, expand the inventory using DNS relationships, and map TLS posture.

## Mode
- Passive: CT logs, public passive-DNS, archived zone data.
- Light-active: single authoritative DNS queries and single TLS handshakes per name.

## Inputs
- Candidate name list from asset discovery.

## Passive checks

### Certificate Transparency
- `crt.sh` JSON queries: `https://crt.sh/?q=%25.target.com&output=json` (this is a query to crt.sh, not to the target). Deduplicate by common name + SAN list, record issuer, not-before, not-after.
- Look for **internal-looking names** in SANs: `*.corp.target.com`, `vpn.target.com`, `jenkins.target.com`, `gitlab.target.internal.target.com`.
- Look for **wildcard certs** — they hide subdomains; combine with passive DNS to fill in.
- Look for **mis-issued or short-lived certs** that suggest abandoned infra.

### Passive DNS
- Query third-party passive DNS for each candidate. Record A, AAAA, CNAME, MX, NS, TXT history.
- CNAME chains often reveal the underlying SaaS (e.g., `support.target.com` → `target.zendesk.com`).
- Dangling CNAMEs (target host no longer claimed) are a recurring high-severity finding — record them for Phase 8 attack-path synthesis. **Do not** attempt to claim the dangling resource as part of recon.

## Light-active checks (one request per name, in scope only)

### Authoritative DNS
```
dig +short A <name>
dig +short AAAA <name>
dig +short CNAME <name>
dig +short NS <name>
dig +short MX <name>
dig +short TXT <name>
dig +short CAA <name>
```
Record results with timestamp. Don't loop. Don't AXFR (zone transfer is allowed against a server that permits it but counts as active — only run if explicitly authorized).

### TLS leaf cert
```
echo | openssl s_client -connect <name>:443 -servername <name> 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```
Record subject, issuer, validity window, SAN list. New SANs feed back into asset discovery.

### HTTP fingerprint
```
curl -sS -o /dev/null -D - -k --max-time 10 "https://<name>/"
```
Record status code, `Server`, `X-Powered-By`, `Set-Cookie` names, redirect Location, HSTS header, CSP header. One request per host. Do not follow redirects to out-of-scope hosts.

## Outputs

For each verified asset:
```
name: <fqdn>
ip: <a/aaaa>
cname_chain: [...]
tls_issuer:
tls_san: [...]
http_status:
server_header:
tech_hints: [...]
in_scope: true
```

## Common findings to record

- Subdomain takeover candidates: CNAME points to a SaaS hostname that returns 404 / "no such bucket" / "not configured" — high severity.
- Expired or self-signed certs on production hosts.
- Internal hostnames leaked via SAN that should not be public.
- Wildcard certificate covering more than the intended scope.
- TXT records leaking provider verification (Atlassian, Google site verification, Slack, Stripe). Useful for vendor mapping (Section 7).
- CAA misconfigurations that allow any issuer.

## Refusals

- No zone transfers unless explicitly authorized.
- No DNS amplification testing.
- No DNS cache poisoning probes.
- No spraying queries across thousands of names per second — keep to the agreed rate.
