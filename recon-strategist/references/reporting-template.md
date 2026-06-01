# Reporting Template

Use this structure for every reportable finding. Programs differ; this is a superset you can trim.

## Finding skeleton

```
TITLE: <short, specific, no hype>
SEVERITY: Informational | Low | Medium | High | Critical
SCOPE TAG: <in-scope asset id from Authorization Summary>
ASSET: <hostname / URL / repo / bucket>
DISCOVERED: <YYYY-MM-DD HH:MM TZ>
METHOD: passive | light-active
EVIDENCE: <redacted screenshot / curl excerpt / log line>
REPRODUCTION:
  1. ...
  2. ...
IMPACT: <plain-language consequence, no theater>
LIKELIHOOD: <how easily an adversary lands here>
RECOMMENDATION:
  - Short-term mitigation:
  - Root-cause fix:
REFERENCES: <CWE, vendor docs, CVE if applicable>
OUT-OF-SCOPE NOTE: <if the finding touches adjacent infra, say so explicitly>
```

## Severity rubric (defaults — override per program)

- **Critical** — Exposes production customer data, allows unauthenticated access to admin functions, leaks valid production credentials/signing keys.
- **High** — Exposes large amount of internal data, allows unauthenticated access to non-public business functions, valid non-production credentials with prod-adjacent reach.
- **Medium** — Misconfiguration enabling a clear pre-attack step (e.g., directory listing on a dev host that exposes a config without secrets), expired/misissued certs on prod, weak email auth.
- **Low** — Information disclosure without sensitive content, missing security headers on non-auth surfaces.
- **Informational** — Hardening recommendations, no immediate risk.

## Evidence hygiene

- Redact secrets after the first 4 characters: `AKIA1234********************`.
- Redact employee PII unless the program explicitly requests it.
- Screenshots: crop to the relevant element; never include third-party data.
- Never include exploit code beyond what is needed to demonstrate the issue, and never include working credentials.

## Duplicate handling

- Search the program's existing reports (when allowed) before submitting.
- If unsure, submit with a "possible duplicate of #..." note.

## Out-of-scope adjacent findings

If during recon you observe something serious in adjacent (out-of-scope) infrastructure:
- Do **not** investigate further.
- Report it to the in-scope target as "context only" so they can route it to the right owner.
- Do not submit to the vendor on behalf of the target unless explicitly asked.

## Reporting channel etiquette

- One finding per report unless the program asks for batching.
- No marketing language.
- Offer to retest after remediation.
- Honor disclosure timelines defined by the program.
