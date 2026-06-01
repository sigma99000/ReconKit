# Engagement Lifecycle Reference

A defensible recon engagement follows discrete phases. Each phase has a goal, inputs, outputs, and a stop condition. Phases are not strictly sequential — findings in a later phase often re-open an earlier one — but you should not skip phases.

## Phase 0 — Authorization & planning
- **Goal:** Produce the Authorization Summary and the Target Model. No queries against the target yet.
- **Inputs:** Scope document, target name.
- **Outputs:** Written plan, hypothesis register seeded, reporting template chosen.
- **Stop condition:** All authorization fields are filled and the user has acknowledged the plan.

## Phase 1 — Passive footprinting
- **Goal:** Build a candidate inventory of names, IPs, employees, vendors, tech stack, and document leaks using only third-party data.
- **Inputs:** Root domain(s), org name.
- **Sources (passive only):** WHOIS / RDAP, ASN/BGP databases (e.g., BGPView, RIPEstat), passive DNS (e.g., Mnemonic, SecurityTrails-style public APIs), certificate transparency logs (crt.sh, censys CT), search engines, GitHub / GitLab / Bitbucket code search, npm/PyPI/Go package search, Docker Hub, archive.org, pastebin archives, job postings, LinkedIn (public pages only), Shodan/Censys historical results.
- **Outputs:** Candidate asset list (every entry tagged `unverified`), tech-stack hypothesis, leaked-document hits.
- **Stop condition:** Diminishing returns on new candidate assets.

## Phase 2 — Light active validation
- **Goal:** Verify which candidate assets are real and in scope.
- **Allowed actions:** Single DNS resolution per name, single TLS handshake to fetch the leaf cert, single HTTP GET to `/`, `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/.well-known/openid-configuration`. Respect the agreed rate limit.
- **Not allowed:** Port scans wider than the agreed list, directory brute force, parameter fuzzing, credential submission, file upload, write requests.
- **Outputs:** Verified asset inventory with IP, TLS subject, server banner, framework hints.
- **Stop condition:** Inventory stabilized.

## Phase 3 — Surface enumeration
- **Goal:** Map the authenticated and unauthenticated attack surface visible from outside.
- **Web:** Archive-first crawl (Wayback) before live crawl. Live crawl only at agreed rate. Catalogue routes, parameters (names only, no fuzzing), JS bundles (download and read for endpoints), public API specs (OpenAPI/GraphQL introspection only if explicitly allowed).
- **Mobile (if in scope):** Pull the public APK/IPA, statically extract endpoints, secrets, and SDK list.
- **APIs:** Look for `/api`, `/v1`, `/graphql`, `/swagger`, `/openapi.json` — read-only.
- **Outputs:** Route catalog, parameter catalog, JS endpoint extraction, mobile endpoint extraction.
- **Stop condition:** Catalog covers all verified hosts.

## Phase 4 — Identity & secrets
- **Goal:** Understand the identity boundary and find anything the target leaked publicly.
- **Identity:** Discover IdP from SSO redirects (`/.well-known/openid-configuration`, SAML metadata URLs, `login.microsoftonline.com/<tenant>` patterns, Okta `*.okta.com`, Auth0 `*.auth0.com`, Workspace, Ping, Duo). Note MFA enforcement evidence visible in public flows (e.g., WebAuthn challenge).
- **Secrets:** Run the included `secret_scanner.py` against any code, configs, archives, and JS bundles you legitimately fetched. **Never** validate found credentials against the live target.
- **Breach clues:** Note that the domain appears in public breach indexes (HIBP-style). Do **not** test reused credentials against the target.
- **Outputs:** IdP map, MFA posture, secret findings (with redacted values).
- **Stop condition:** All collected artifacts scanned.

## Phase 5 — Cloud exposure
- **Goal:** Find publicly exposed cloud resources owned by the target.
- **Buckets:** Enumerate likely names (org-prefix + common suffixes) and check public listability of in-scope buckets only.
- **Container registries:** Public Docker Hub / GHCR / GCR / ECR images tagged with the org name.
- **Code & artifacts:** Public S3 indexes, public Azure blob containers, public GCS buckets, public Artifact Registry.
- **Metadata leaks:** Public Kubernetes dashboards, exposed `.git/`, exposed `/server-status`, exposed `.env`.
- **Outputs:** Cloud exposure list with provider, region (if visible), public URL, sensitivity guess.
- **Stop condition:** All candidate names checked.

## Phase 6 — Email & domain posture
- **Goal:** Score the target's resistance to email spoofing and domain abuse.
- **Checks:** SPF record, DKIM selector discovery (passive), DMARC policy + reporting addresses, MTA-STS policy, TLS-RPT, BIMI, MX provider, SMTP banner (single connection, no auth).
- **Domain abuse:** Look-alike domains via dnstwist-style permutations of in-scope domains; flag those that **the target does not own** as defender intel, not as targets.
- **Outputs:** Posture scorecard, look-alike list.

## Phase 7 — Vendors & supply chain
- **Goal:** List third parties whose compromise would affect the target.
- **Sources:** Third-party JS in fetched pages, CSP report-uri hosts, status page provider, error tracker (Sentry/Rollbar) DSN strings if exposed in JS, support widget (Intercom/Zendesk/Drift), CDN, payment processor, analytics, captcha, A/B testing, feature flags.
- **Code supply chain:** Public packages the org publishes (npm/PyPI/Go); check for typosquat risk on those.
- **Outputs:** Vendor map with category and exposure surface.

## Phase 8 — Attack-path synthesis
- **Goal:** Chain findings into plausible adversary paths. This is hypothesis work, not exploitation.
- **Method:** For each crown jewel from the Target Model, walk back through the inventory and ask "what is the shortest visible path to this?" Each path step must cite a finding from a prior phase.
- **Outputs:** Ranked attack-path narratives with severity, likelihood, and the next *defensive* control that would break the path.

## Phase 9 — Reporting & handoff
- **Goal:** Deliver findings in a form the program owner can act on.
- See [reporting-template.md](reporting-template.md).
- Include scope confirmation, methodology, evidence (redacted), severity, remediation, and explicit out-of-scope notes for adjacent issues you observed but did not investigate.

## Cross-phase principles

- **Log everything.** Each query, each source, each timestamp.
- **Redact early.** Never store full secrets; mask after the first 4 characters.
- **Stop and re-authorize** if scope changes mid-engagement.
- **Don't pivot** to a vendor or third party even if a juicy finding appears there — report it to the target so they can engage the vendor.
