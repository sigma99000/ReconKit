# Lightweight Target Threat Model

Use this template at the start of every engagement to anchor recon in what actually matters to the target. A bag of subdomains is not a finding; a bag of subdomains that touches a crown jewel is.

## Fill in (from public information only)

**Business**
- Industry / sector:
- Primary product or service:
- Customer type (consumer / SMB / enterprise / government):
- Approximate size (employees, revenue band):

**Crown jewels (hypothesized)**
- Customer PII / PHI / PCI data stores:
- Authentication systems (customer + employee):
- Source code repositories:
- Build / CI / release infrastructure:
- Signing keys, code-signing certs, package publishing accounts:
- Money movement (payments, payouts, refunds):
- Admin consoles (internal tools, support tooling):

**Identity boundary**
- Customer IdP (Auth0, Cognito, custom, Firebase, ...):
- Workforce IdP (Okta, Entra ID, Google Workspace, Ping, ...):
- B2B SSO support? (SAML/OIDC for tenants):
- MFA posture (visible evidence):

**Likely tech stack (hypothesis only — to be confirmed in light-active phase)**
- Frontend framework hints (favicon, JS bundle naming, headers):
- Backend hints (server headers, error pages, cookie names):
- Cloud provider hints (DNS targets, certificate issuer, IP ranges):
- Mobile platforms (iOS, Android, both):

**Third parties (will be enumerated in Phase 7)**
- Payments:
- Email delivery:
- Support / chat:
- Error tracking:
- Analytics:
- CDN:
- Status page:

**Regulatory / contextual constraints**
- HIPAA / PCI / SOX / GDPR / regional:
- Recent incidents publicly known:
- Recent acquisitions (often produce orphaned, in-scope-by-default infra):

## Adversary lens

For each crown jewel, briefly note the most plausible external adversary path **as a hypothesis to test in later phases**:

- Crown jewel: __________
- Hypothesized path: __________
- Earliest evidence we could find passively: __________
- Earliest evidence we could find with one light-active probe: __________
- What would refute this hypothesis: __________

This is the bridge into Phase 8 (attack-path synthesis). Do not jump ahead — finish the inventory first.
