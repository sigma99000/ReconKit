# Asset Discovery

## Goal
Build a candidate inventory of names, IPs, and ASN/BGP footprint owned by the target — without touching the target.

## Mode
Passive. All queries go to third-party data sources.

## Inputs
- Root domain(s) from Authorization Summary
- Organization legal name and trading names
- Known cloud account IDs (if provided)

## Checks

### Organization → domains
- WHOIS / RDAP lookups on each root domain. Capture registrant org, registrar, creation date, name servers, contact emails (often `*@target.com` reveals patterns).
- Reverse-WHOIS via public services to find other domains registered to the same org name or email pattern. **Treat results as candidates; only the assets in the Authorization Summary are targets.**
- Trademark / business registry search for additional brand names.

### Organization → ASN / IP ranges
- BGP / ASN databases (BGPView, RIPEstat, bgp.he.net): search the org name. Capture announced prefixes.
- Confirm announcements via RIR records (ARIN/RIPE/APNIC/LACNIC/AFRINIC) — registrant must match the target, not just contain the brand.

### Domain → subdomains (passive)
- Certificate Transparency logs (crt.sh, Censys CT search, Google CT API). Search for `%.target.com` and the bare apex.
- Passive DNS providers (Mnemonic PassiveTotal-style public endpoints, SecurityTrails, VirusTotal passive DNS) — record returned names with first/last-seen timestamps.
- Search engines: site operators on archive sites (`site:web.archive.org target.com`).
- GitHub / GitLab code search for `target.com`, `*.target.com`, `target-internal`, internal hostname patterns from job postings.
- Issue trackers, status pages, Stack Overflow answers mentioning the org's hostnames.

### Domain → mobile apps
- Public app stores (Apple App Store, Google Play, F-Droid, Huawei AppGallery). Capture package IDs, publisher account name, bundle versions. Cross-check publisher matches the org.

### Domain → packages
- npm registry search by `@target` scope or publisher email pattern.
- PyPI search by maintainer.
- Docker Hub / GHCR / Quay public repos.
- Go module proxy (`pkg.go.dev`).

### People (only if in scope and lawful)
- Public job postings naming internal tech (e.g., "experience with our Kafka cluster on EKS in eu-west-2").
- Public conference talks, engineering blog posts, GitHub READMEs.

## Outputs

Record each candidate with:
```
asset_type: domain | subdomain | ip | cidr | mobile_app | package | repo
value: <the thing>
source: <where you got it>
first_seen: <if available>
verified: false   # flipped to true only in Phase 2
in_scope: true | false | unknown
notes:
```

## Refusals

- No `subfinder`/`amass` **active** modes. Passive modules only at this stage.
- No DNS resolution of candidates yet — that is Phase 2.
- No port scans. Even a SYN scan is active.
- No probing of look-alike domains the target does not own.
- Do not enumerate employees' personal accounts. Org-published material only.

## Common pitfalls

- A subdomain in CT logs may belong to a *previous* tenant of an IP or a CDN sub-tenant. Treat CT hits as unverified until Phase 2.
- Reverse-WHOIS is noisy; many results will be unrelated companies sharing a registrar contact.
- `*.cloudfront.net`, `*.azureedge.net`, `*.fastly.net` in CT logs are the CDN's namespace, not the target's — but the certificate's SAN list often reveals the target's customer hostname.
