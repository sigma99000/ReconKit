# Vendors & Supply Chain

## Goal
Enumerate third parties the target depends on, so the program owner understands their indirect attack surface.

## Mode
Passive. All evidence comes from artifacts you have already fetched (headers, JS bundles, DNS records).

## Inputs
- Captured HTTP response headers per host.
- Downloaded JS bundles.
- DNS records (TXT verifications, CNAMEs, MX).
- Public package metadata for org-published packages.

## Vendor categories to fill in

### Identity
- Customer IdP: from SSO redirect host.
- Workforce IdP: from `mail._domainkey`, MX, GetUserRealm, Okta CNAMEs.

### Payments
- Stripe (`js.stripe.com`, `pk_live_*`, `pk_test_*`), Adyen (`checkoutshopper-live.adyen.com`), Braintree, PayPal, Square, Authorize.net.

### Email delivery
- SendGrid (`sendgrid.net` in SPF), Mailgun (`mailgun.org`), Postmark (`pm.mtasv.net`), Amazon SES (`amazonses.com` in SPF), Mailchimp, Klaviyo.

### Support / chat / CRM
- Intercom (`widget.intercom.io`), Zendesk (`<org>.zendesk.com`), Drift, Crisp, Salesforce, HubSpot, Front, Help Scout.

### Error tracking
- Sentry (`*.ingest.sentry.io` in JS DSN strings), Rollbar, Bugsnag, Honeybadger, Raygun.

### Analytics / product
- Segment, Mixpanel, Amplitude, Heap, FullStory, Hotjar, LogRocket, Pendo, Posthog.

### A/B & feature flags
- LaunchDarkly, Optimizely, Split.io, GrowthBook, ConfigCat, Statsig, Unleash.

### CDN / WAF / DDoS
- Cloudflare, Akamai, Fastly, CloudFront, Imperva, Sucuri.

### Status / incident
- Statuspage.io (Atlassian), Better Stack, Incident.io, FireHydrant, PagerDuty (status pages).

### CI / build / SCM
- GitHub Actions, GitLab CI, CircleCI, Travis, Jenkins (often self-hosted but visible in DNS), Buildkite, Drone.
- Code signing: Apple Developer (in TeamID hash on mobile), Microsoft, Sigstore.

### Captcha / abuse
- reCAPTCHA, hCaptcha, Turnstile, Arkose Labs.

### Search / docs
- Algolia, Elastic Cloud, Typesense, Meilisearch hosted, Mintlify, Readme.

### Code supply chain (org-published)
- npm publisher account, PyPI maintainer, Docker Hub publisher, GitHub Releases — each is a potential supply-chain attack surface against the org's *customers*. Check for 2FA on these accounts (often visible via vendor's public profile pages).

## How to detect each (from already-collected data only)

- **Response headers**: `Server`, `X-Served-By`, `Via`, `X-Cache`, `X-Edge`, `X-Powered-By`, `CF-RAY` (Cloudflare), `X-Amz-Cf-Id` (CloudFront), `X-Akamai-*`, `X-Sucuri-*`.
- **CSP**: every host in `script-src`, `connect-src`, `img-src`, `frame-src`, `report-uri` / `report-to` is a vendor.
- **Cookies**: `__cfduid` (Cloudflare, legacy), `incap_ses_*` (Imperva), `optimizelyEndUserId`, `_ga` (Google Analytics), `_fbp` (Meta), `intercom-*`.
- **JS bundle strings**: vendor SDK module names, DSN URLs, public API keys (Stripe `pk_*`, LaunchDarkly client-side ID).
- **DNS TXT records**: `google-site-verification`, `MS=ms*`, `atlassian-domain-verification`, `stripe-verification`, `facebook-domain-verification`, `apple-domain-verification`, `_amazonses`, `mailgun.org` selectors.
- **Subdomain CNAMEs**: `support → zendesk`, `status → statuspage.io`, `help → intercom.help`, `docs → readme.io`, `careers → greenhouse.io`, `community → discourse.cloud`.

## Outputs

```
vendor: <name>
category: identity | payments | email | support | error-tracking | analytics | feature-flags | cdn | status | ci | captcha | search | other
evidence_source: header | csp | cookie | dns | js | cname
evidence_redacted: <snippet>
public_key_or_id_redacted: <if any>
indirect_risk_notes: <what a compromise of this vendor would expose>
```

## Supply-chain specific notes

- For each org-published package, check whether the latest version was uploaded recently from a new maintainer account — supply-chain takeover signal. **Do not** publish anything to test.
- Look for typosquats of the org's packages (different namespace, similar name). Report as defender intel.
- Note SBOM availability (`/.well-known/sbom`, or vendor-published in releases).

## Refusals

- Do not pivot to attack the vendor. The vendor is not in scope.
- Do not extract vendor customer data even if exposed — report it to the in-scope target so they can route it.
- Do not register lookalike packages "to demonstrate the risk." That is supply-chain attack rehearsal.
