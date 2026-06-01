# Regex Cheatsheet

Reference patterns for the secret scanner and for ad-hoc grepping of already-collected artifacts. **These patterns are for detection in material you already have.** Do not use them to probe live systems.

All regex strings here are PCRE-style. The Python scanner uses Python's `re` module; identical behavior for these.

## Cloud — AWS

| Provider | Pattern | Notes |
|----------|---------|-------|
| AWS Access Key ID | `\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}\b` | Different prefixes denote key type (user, role, etc.) |
| AWS Secret Access Key (context) | `(?i)aws(.{0,20})?(secret|sk).{0,3}[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?` | Pair with entropy ≥ 4.0 |
| AWS Session Token | `\bFwoGZXIvYXdzE[A-Za-z0-9/+=]{50,}\b` | Long base64 prefix |
| AWS Account ID | `\b\d{12}\b` | High false positive — only flag with AWS context |

## Cloud — Google

| Provider | Pattern | Notes |
|----------|---------|-------|
| GCP API Key | `\bAIza[0-9A-Za-z\-_]{35}\b` | Also matches Firebase/Maps client keys |
| GCP OAuth Client ID | `\b[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com\b` | |
| GCP Service Account JSON | `"type"\s*:\s*"service_account"` + `"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----` | Pair both for high confidence |
| GCP OAuth Refresh Token | `\b1//0[A-Za-z0-9_-]{30,}\b` | Be careful — partial overlap with other tokens |

## Cloud — Azure

| Provider | Pattern | Notes |
|----------|---------|-------|
| Azure Storage Account Key | `(?i)DefaultEndpointsProtocol=https;AccountName=[a-z0-9]+;AccountKey=[A-Za-z0-9+/=]{86,88}` | Connection-string form |
| Azure SAS Token | `\bsv=20\d{2}-\d{2}-\d{2}&[^&\s]*sig=[A-Za-z0-9%]{40,}` | URL-encoded |
| Azure AD Client Secret (context) | `(?i)(client_secret|AzureClientSecret).{0,5}[:=]\s*['"]?([A-Za-z0-9~._-]{30,})['"]?` | Context-based; verify with entropy |

## SCM platforms

| Provider | Pattern |
|----------|---------|
| GitHub Personal Access Token (classic) | `\bghp_[A-Za-z0-9]{36,}\b` |
| GitHub Fine-grained PAT | `\bgithub_pat_[A-Za-z0-9_]{82}\b` |
| GitHub OAuth Token | `\bgho_[A-Za-z0-9]{36}\b` |
| GitHub User-to-Server | `\bghu_[A-Za-z0-9]{36}\b` |
| GitHub Server-to-Server | `\bghs_[A-Za-z0-9]{36}\b` |
| GitHub Refresh Token | `\bghr_[A-Za-z0-9]{36}\b` |
| GitLab Personal Access Token | `\bglpat-[A-Za-z0-9_\-]{20}\b` |
| GitLab Pipeline Trigger | `\bglptt-[A-Za-z0-9_\-]{40}\b` |
| Bitbucket App Password | `(?i)bitbucket.{0,20}app(?:_)?password.{0,5}[:=]\s*['"]?([A-Za-z0-9]{20,32})['"]?` |

## Comms / collaboration

| Provider | Pattern |
|----------|---------|
| Slack Bot Token | `\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,}\b` |
| Slack User Token | `\bxoxp-[0-9A-Za-z\-]{40,}\b` |
| Slack Webhook | `\bhttps://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}\b` |
| Discord Bot Token | `\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27,}\b` |
| Discord Webhook | `\bhttps://discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_-]{60,}\b` |
| Microsoft Teams Webhook | `\bhttps://[a-z0-9.-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/_\-]+\b` |
| Telegram Bot Token | `\b\d{8,10}:[A-Za-z0-9_-]{35}\b` |

## Payments

| Provider | Pattern |
|----------|---------|
| Stripe Secret Key | `\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b` |
| Stripe Publishable Key | `\bpk_(?:live|test)_[A-Za-z0-9]{20,}\b` |
| Stripe Restricted Key | `\brk_(?:live|test)_[A-Za-z0-9]{20,}\b` |
| Square Access Token | `\bEAAA[A-Za-z0-9\-_]{60,}\b` |
| Braintree Access Token | `\baccess_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32}\b` |
| PayPal/Braintree token (context) | `(?i)paypal.{0,20}(client_secret|access_token).{0,5}[:=]\s*['"]?([A-Za-z0-9_-]{30,})['"]?` |

## Email & SMS

| Provider | Pattern |
|----------|---------|
| SendGrid API Key | `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b` |
| Mailgun API Key | `\bkey-[a-z0-9]{32}\b` |
| Postmark Server Token | `\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b` (context: `postmark`) |
| Twilio Account SID | `\bAC[a-f0-9]{32}\b` |
| Twilio Auth Token (context) | `(?i)twilio.{0,20}(auth_token).{0,5}[:=]\s*['"]?([a-f0-9]{32})['"]?` |
| Twilio API Key | `\bSK[a-f0-9]{32}\b` |

## AI / ML providers

| Provider | Pattern |
|----------|---------|
| OpenAI API Key | `\bsk-[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b` (legacy) or `\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b` |
| Anthropic API Key | `\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{90,}\b` |
| Hugging Face Token | `\bhf_[A-Za-z0-9]{34,}\b` |
| Replicate Token | `\br8_[A-Za-z0-9]{36,}\b` |
| Cohere API Key | `(?i)cohere.{0,20}api[_-]?key.{0,5}[:=]\s*['"]?([A-Za-z0-9]{40})['"]?` |

## Observability / ops

| Provider | Pattern |
|----------|---------|
| Datadog API Key | `\b[a-f0-9]{32}\b` (context: `dd_api_key`, `DD_API_KEY`) |
| New Relic | `\bNRAK-[A-Z0-9]{27}\b` (user key), `\bNRRA-[A-Za-z0-9]{42}\b` |
| Sentry DSN | `\bhttps://[a-f0-9]{32}@[a-z0-9.-]+\.ingest\.sentry\.io/\d+\b` |
| PagerDuty Token | `\b[A-Za-z0-9_+-]{20}\b` (context only — too generic alone) |

## Package registries

| Provider | Pattern |
|----------|---------|
| NPM Token | `\bnpm_[A-Za-z0-9]{36}\b` |
| PyPI Token | `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b` |
| Docker Hub PAT (context) | `(?i)docker.{0,20}(token|password).{0,5}[:=]\s*['"]?([A-Za-z0-9_-]{20,})['"]?` |

## Generic

| Type | Pattern |
|------|---------|
| Private key (any) | `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY(?: BLOCK)?-----` |
| SSH known_hosts entry | `\bssh-(?:rsa|ed25519|ecdsa-sha2-\w+) [A-Za-z0-9+/=]{40,}\b` |
| JWT | `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b` |
| Basic Auth in URL | `\bhttps?://[^/\s:@]+:[^/\s:@]{1,256}@[^/\s]+\b` |
| Generic high-entropy assignment | `(?i)(?:api[_-]?key|secret|token|passwd|password|bearer)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-]{20,})["']?` |

## PII shapes (for sensitivity flagging, not enumeration)

| Type | Pattern | Notes |
|------|---------|-------|
| Email | `\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b` | Too broad on its own — combine with breach context |
| US SSN-shaped | `\b\d{3}-\d{2}-\d{4}\b` | High FP; flag only if context says SSN |
| Credit card PAN-shaped | `\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b` | Validate with Luhn before treating as real |
| IBAN | `\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b` | Verify with country format |
| IPv4 | `\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b` | |
| Bearer token in header | `(?i)authorization:\s*bearer\s+([A-Za-z0-9._\-]+=*)` | Pair with HTTP context |

## Tips for low false positives

- Pair format regex with **context regex** (variable name nearby).
- Apply **entropy threshold** ≥ 4.0 (Shannon, bits per char) on the captured value.
- Reject if the file path matches `node_modules`, `vendor`, `\.lock$`, test fixtures with obvious dummy markers (`xxxxxxx`, `0000000`, `EXAMPLE`).
- Reject values that match a known dummy/test list (`AKIAIOSFODNN7EXAMPLE`, `sk-test_4eC39HqLyjWDarjtT1zdp7dc`, etc.).
- For JWTs, decode the payload and reject if `iss` indicates a public demo issuer.
