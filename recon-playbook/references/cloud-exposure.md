# Cloud Exposure

## Goal
Find publicly exposed cloud resources owned by the target.

## Mode
- Passive: catalogue patterns from inventory.
- Light-active: a single HEAD or GET to the cloud provider's listing endpoint for a candidate that plausibly belongs to the target.

## Inputs
- Org name, brand names, common project prefixes (often visible in job postings, README files, package names).
- Cloud provider hints from DNS (CNAMEs to `*.amazonaws.com`, `*.azureedge.net`, `*.googleusercontent.com`, etc.).

## Bucket / blob enumeration

Generate candidate names from these patterns (org-prefix variants):
```
<org>            <org>-prod          <org>-dev
<org>-staging    <org>-backup        <org>-data
<org>-logs       <org>-media         <org>-assets
<org>-public     <org>-private       <org>-internal
<org>-uploads    <org>-tmp           <org>-build
<org>-ci         <org>-artifacts     <org>-releases
<env>-<org>      <org>-<env>         <org>.<env>
```

Test each candidate against:
- AWS S3: `https://<name>.s3.amazonaws.com/` (HEAD). If 200 with XML index → public listing.
- AWS S3 regions: `https://<name>.s3.<region>.amazonaws.com/`.
- Azure Blob: `https://<name>.blob.core.windows.net/?comp=list`.
- GCS: `https://storage.googleapis.com/<name>/?list-type=2` or `https://<name>.storage.googleapis.com/`.
- DigitalOcean Spaces: `https://<name>.<region>.digitaloceanspaces.com/`.
- Linode Object Storage, Backblaze B2, Wasabi: provider-specific URL patterns.

**Stop conditions:** 1 request per candidate, no recursion into found prefixes beyond reading the listing. Do not download objects unless you have explicit written authorization and the object is small (config files are usually fine; never download user data dumps).

**Ownership check:** before flagging as a finding, confirm the bucket truly belongs to the target — via favicon, embedded references to in-scope hostnames, or org name in object metadata. Many `<org>-*` names are squatted by unrelated parties.

## Public container images

- Docker Hub: `https://hub.docker.com/u/<org>` and search `<org>` keyword. Public repos may contain internal Dockerfiles, base images with secrets in env vars (rare but high impact when present).
- GHCR: `https://github.com/orgs/<org>/packages` for public images.
- Quay, GCR public projects, ECR public.
- Pull manifests only (no full image layers) unless secrets analysis is authorized.

## Public code & artifacts

- GitHub org page: `https://github.com/<org>` — list repos, watch out for personal accounts of employees that may hold work code (treat as adjacent / out-of-scope unless explicitly listed).
- GitLab, Bitbucket equivalents.
- Public artifact stores: Maven Central, npm, PyPI under the org's publisher namespace.
- Exposed `.git/` directories on web hosts: `curl -sI https://host/.git/HEAD` — a 200 here is a finding.

## Exposed Kubernetes / orchestration

Light-active GET (one per candidate, in-scope only):
- `https://<host>:6443/version` — exposed kube-apiserver (very serious).
- `https://<host>/api/v1/namespaces` — exposed API.
- `https://<host>/healthz` — sometimes the only thing exposed.
- `http://<host>:2375/version` — exposed Docker daemon socket (critical).
- `http://<host>:9090/` — exposed Prometheus.
- `http://<host>:3000/` — Grafana with default creds is a common finding; do **not** attempt credentials, just record the surface.

## Exposed dev / ops surfaces

- `https://<host>/server-status` (Apache mod_status) — often leaks internal IPs and request paths.
- `https://<host>/.env` — direct config leak.
- `https://<host>/wp-config.php.bak`, `/.DS_Store`, `/.svn/entries`.
- `https://<host>/actuator/`, `/actuator/env`, `/actuator/heapdump` (Spring Boot Actuator).
- `https://<host>/metrics` (unauthenticated Prometheus exposition).

For each: single GET, record status, redact any secret values before reporting.

## Cloud metadata / IAM signals

- Public AMI listings, public EBS snapshots, public RDS snapshots (cloud-provider search consoles).
- Public Lambda layers / function URLs.
- Public Cloud Run services with no auth.
- Public Azure Functions on `*.azurewebsites.net`.

## Outputs

```
provider: aws | azure | gcp | do | other
resource_type: bucket | container | k8s-api | docker-api | git-dir | actuator | snapshot | ...
url: <https://...>
listable: true | false
sample_objects: <names only, redacted>
owned_by_target: confirmed | suspected | unknown
severity_guess: critical | high | medium | low
```

## Refusals

- No object downloads of user data, even from public buckets.
- No write attempts to test ACL (no PUT, no POST).
- No credential extraction from running cloud instances.
- No metadata service (`169.254.169.254`) probes — that requires being on the instance and is exploitation.
- If a bucket is public but does not belong to the target, do not include it in findings; note it as "not target-owned, ignored."
