# Email Security Posture

## Goal
Score the target's email authentication and anti-spoofing posture across in-scope domains.

## Mode
Passive. All checks are DNS lookups against public resolvers.

## Inputs
- In-scope domains.

## Checks per domain

### SPF
```
dig +short TXT <domain> | grep -i spf
```
Record:
- Presence of `v=spf1`.
- Mechanisms (`include:`, `a`, `mx`, `ip4:`, `ip6:`, `ptr`, `exists`, `redirect`).
- Final qualifier: `-all` (hard fail), `~all` (soft fail), `?all` (neutral), `+all` (catastrophic — record as critical finding).
- Lookup count — SPF allows max 10 DNS lookups; over-budget SPF is a misconfig finding.

### DKIM
You can only verify DKIM selectors you know. Common selector names: `default`, `google`, `selector1`, `selector2`, `s1`, `s2`, `mail`, `dkim`, `k1`, `mandrill`, `mxvault`, `sendgrid`, `mailgun`, `mailjet`.
```
dig +short TXT <selector>._domainkey.<domain>
```
Record: key length, algorithm (`k=rsa`), revocation (empty `p=` means revoked). Missing DKIM altogether is a finding.

### DMARC
```
dig +short TXT _dmarc.<domain>
```
Record:
- `p=` (`none` / `quarantine` / `reject`).
- `sp=` (subdomain policy).
- `pct=` (percentage enforced).
- `rua=`, `ruf=` reporting addresses.
- `aspf=`, `adkim=` alignment (`r` relaxed / `s` strict).

Scorecard:
- `p=none` → low protection.
- `p=quarantine` → partial.
- `p=reject` + `pct=100` + DKIM + SPF strict → strong.

### MTA-STS
```
curl -sS https://mta-sts.<domain>/.well-known/mta-sts.txt
dig +short TXT _mta-sts.<domain>
```
Record policy mode: `none` | `testing` | `enforce`.

### TLS-RPT
```
dig +short TXT _smtp._tls.<domain>
```
Record reporting endpoint.

### BIMI
```
dig +short TXT default._bimi.<domain>
```
Record VMC presence (verified mark certificate) — informational unless the user cares about brand impersonation.

### DNSSEC
```
dig +dnssec <domain>
```
Record signed / unsigned. Unsigned is informational; combine with weak DMARC for spoofing impact.

### MX
```
dig +short MX <domain>
```
Note the email provider (Google, Microsoft, Proofpoint, Mimecast, Cisco, ProtonMail, Fastmail, self-hosted). Feeds Section 7 vendor map.

### SMTP banner (single connection, no auth, no commands)
```
timeout 5 openssl s_client -connect <mx-host>:25 -starttls smtp -crlf </dev/null 2>/dev/null | head -n 5
```
Record banner. Do **not** issue `MAIL FROM` / `RCPT TO` / `VRFY` / `EXPN`. Those are SMTP-layer probes and shade into user enumeration / spam testing.

## Look-alike domain awareness

Use a permutation generator (locally, dnstwist-style) on each in-scope apex to produce typosquats. For each candidate:
- Passive DNS / WHOIS lookup only.
- Do not visit live look-alike sites — they may be hostile.
- Flag any that resolve to a non-target IP as **defender intel**, not as targets to probe.

## Outputs

```
domain: <domain>
spf: { record, final_qualifier, lookups }
dkim_selectors_found: [ ... ]
dmarc: { p, sp, pct, rua, ruf, aspf, adkim }
mta_sts_mode:
tls_rpt:
bimi:
dnssec:
mx_provider:
smtp_banner:
score: weak | medium | strong
look_alike_candidates: [ ... ]
```

## Refusals

- No spam testing. No bounce harvesting.
- No `VRFY` / `EXPN` / `RCPT TO` user enumeration.
- No spoofed email sending to test DMARC enforcement against real recipients.
- If the user wants to test their **own** DMARC, suggest they use a controlled testing service against a recipient address they own — outside this skill's remit.
