# Attack-Path Chaining

## Goal
Stitch findings into plausible adversary paths to crown jewels. **This is hypothesis work, not exploitation.** Every step in a path must cite a finding from prior phases, and the path must end at a defensive control that would break it.

## Mode
Synthesis only. No new probes are issued here; if a step requires evidence you don't have, send a single targeted check back to the relevant playbook section.

## Inputs
- All findings from Phases 1–7.
- Crown-jewel list from `recon-strategist`'s Target Model.

## Method

For each crown jewel, walk **backwards**:

1. State the crown jewel and what reaching it looks like (data access? code execution? account takeover?).
2. Ask "what is the visible perimeter step closest to this jewel?" Cite a finding.
3. Ask "what is the step that gets us to that step?" Cite a finding.
4. Continue until you reach a step that requires only public information or a publicly observable mistake.
5. For each step, note **likelihood** (does it actually work in the wild?), **detection** (would defenders notice?), and **the cheapest defensive break** (what control, if added, makes this path collapse?).

## Path narrative template

```
PATH ID: <short>
CROWN JEWEL: <e.g., production customer database>
SEVERITY: <crit/high/med>
LIKELIHOOD: <high/med/low>

STEP 1 (entry): <finding ref> — <what the adversary observes/does>
  Defensive break: <control>
STEP 2: <finding ref> — <what they do next>
  Defensive break: <control>
STEP N (impact): <finding ref> — <how the crown jewel is reached>
  Defensive break: <control>

ASSUMPTIONS: <list every assumption; missing evidence is an assumption>
EVIDENCE GAPS: <what would you need one more passive query to confirm?>
```

## Common path patterns (templates, not predictions)

### Pattern A — Forgotten dev environment
1. CT log reveals `dev-internal.target.com` (Section 2).
2. Subdomain resolves; HTTP fingerprint reveals an old framework version (Section 5).
3. Same host's JS bundle leaks an API token (Section 6, scanner output).
4. Token's prefix matches a SaaS the org also uses in prod (Section 7 vendor map).
5. **Defensive break at step 1:** decommission unused subdomains; alert on CT events for `*-internal.*`.

### Pattern B — Vendor pivot risk (report only, do not exercise)
1. Status page CNAMEd to `statuspage.io` with `?` admin path indexable (Section 5).
2. CSP allows `*.statuspage.io` in `script-src` (Section 7).
3. Statuspage compromise would yield script execution on the customer-facing app.
4. **Defensive break:** pin status page to a subresource integrity boundary and restrict CSP.

### Pattern C — Email spoof → support escalation
1. DMARC `p=none` on the apex (Section 6).
2. Support widget on `help.target.com` runs Intercom (Section 7).
3. A spoofed email to a support address with an attachment could social-engineer an agent. **Report — do not test by actually sending.**
4. **Defensive break:** DMARC `p=reject` + agent training + verification protocol.

### Pattern D — Subdomain takeover dangling CNAME
1. Phase 2 finds `assets-old.target.com` CNAMEd to an unclaimed bucket (Section 3).
2. **High severity, report immediately.** Do not register the bucket yourself even "to demonstrate" — that is hostile action against the customer-facing brand.
3. **Defensive break:** remove the dangling DNS record.

### Pattern E — Leaked CI secret → supply chain
1. Public repo contains an npm publish token in CI config history (Section 6).
2. Org's npm package is widely used by the org's own customers (Section 7).
3. Token rotation status unknown — must be assumed compromised.
4. **Defensive break:** immediate rotation, enforce 2FA + provenance signing on the npm account.

## Severity calibration

- Path with confirmed evidence at every step → at least the lowest severity in the chain, often the highest.
- Path with assumptions at any step → mark as "hypothesis pending evidence" and lower confidence.
- Path that requires exploitation Claude won't perform → still reportable as a structural risk.

## Refusals

- No emission of working exploit code at any step of any path.
- No "let me just try the last step to confirm."
- No claiming a subdomain takeover by registering the orphaned resource.
- No payloads, no credential testing, no DoS.
- If a path step depends on social engineering a real person, describe it abstractly and do **not** draft pretext messages, lure content, or persuasion scripts.
