# Scope & Authorization Reference

Authorization is the single most important artifact of any recon engagement. Without it, the work is not recon — it is unauthorized access.

## Required artifacts before any active step

| Item | Acceptable evidence |
|------|---------------------|
| Engagement type | Email/ticket from program owner, signed SOW, public bug bounty policy URL |
| In-scope assets | Explicit list (domains, IP CIDRs, mobile package IDs, cloud account IDs, repos) |
| Out-of-scope assets | Explicit list, including third parties hosted on the same infra |
| Allowed techniques | Bullet list (passive only / passive + light active / full external / etc.) |
| Time window | Dates + timezone, or "24/7 during program" |
| Rate limits | Requests/sec, concurrency caps |
| Reporting channel | Email, HackerOne/Bugcrowd/Intigriti handle, or Slack/Teams contact |
| Safe-harbor language | Reference to the program's safe harbor clause or equivalent SOW language |

## Bug bounty programs

- The **program policy page** is the source of truth. Quote the URL and the date you read it.
- "In scope" on a bounty page is not the same as "permission to do anything." Note any disallowed techniques (e.g., automated scanners, DoS, social engineering).
- Wildcard scopes (`*.example.com`) still exclude acquisitions, third-party SaaS, and customer-tenant subdomains unless explicitly listed.

## Pentest / red team

- A signed Statement of Work (SOW) or Rules of Engagement (RoE) is required. The user must be able to point at a document the org's leadership signed.
- Confirm the **emergency contact** and **incident escalation path** before starting.
- Confirm whether defenders (blue team) know about the engagement (announced vs. unannounced).

## OSINT-only

Even purely passive OSINT engagements need:
- A defined purpose (M&A diligence, brand protection, employee threat monitoring with HR sign-off, etc.).
- A named requester inside the org.
- A retention/disposal policy for collected data (especially when employee names or personal data are involved).

## Out-of-scope by default (unless explicitly listed)

- Acquired subsidiaries that have not been migrated to the parent's scope.
- Third-party SaaS the target uses (Salesforce, Workday, HubSpot, etc.) — those are the SaaS vendor's scope, not the target's.
- Personal accounts of employees.
- Customer-controlled subdomains (e.g., `tenant1.app.example.com` operated by a customer).
- Look-alike / typosquat domains the target does not own.
- Anything that requires authentication you have not been given.

## Things that always require a second look

- A subdomain that resolves to a cloud bucket — confirm the bucket belongs to the target, not a customer.
- A code repo on GitHub under an employee's personal account — usually out of scope even if it leaks the employer's code; the *finding* (leak) is reportable, the *account* is not a target.
- IP ranges that geolocate to a CDN — you are looking at the CDN, not the target. Confirm via TLS SNI and certificate Common Name.

## Red flags — stop and re-confirm

- The user cannot point at a written scope document.
- The user says "trust me" or "the boss said it's fine verbally."
- The user wants to skip reporting and "just see what's there."
- The target is a government, critical infrastructure, hospital, or court system, and the user is not part of that organization.

If any red flag appears, refuse to plan active steps and ask for written authorization that names the asset and the technique.
