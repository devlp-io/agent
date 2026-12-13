---
name: ssrf-cloud-metadata
description: "Invoke this skill when testing URL fetchers, webhooks, PDF/image processors, OAuth callbacks, or cloud storage integrations for Server-Side Request Forgery (SSRF), internal service pivoting, cloud IMDS metadata exposure, and exposed S3/GCP/Azure buckets."
---

# SSRF & Cloud Exposure Playbook

Methodical workflow for Server-Side Request Forgery and public cloud storage misconfigurations under an **authorized** scope.

## 1. Identify Outbound Fetch Surfaces
- Look for `url`, `webhook`, `callback`, `redirect`, `image`, `avatar`, `import`, `feed`, `proxy`, `pdf`, `html`, and `svg` upload parameters.
- Start a listener with `interactsh-client` to catch blind HTTP and DNS callbacks (`OOB`) from backend fetchers and note the `User-Agent` / source IP to fingerprint internal infrastructure.

## 2. Cloud Metadata & Internal Pivoting
- Test cloud IMDS endpoints (when authorized to demonstrate reachability — extract only non-sensitive identity/instance proof, never abuse credentials):
  - AWS IMDSv1: `http://169.254.169.254/latest/meta-data/`
  - GCP: `http://metadata.google.internal/computeMetadata/v1/` *(requires `Metadata-Flavor: Google` if header injection is possible)*
  - Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01`
- Test internal loopback/private services (`http://127.0.0.1:8080`, `6379`, `5432`, `9200`, `10250`) and common parser bypasses when naive allowlists exist (`http://127.0.0.1.nip.io`, `http://0177.0.0.1`, `http://[::1]`, `302` HTTP redirect from an external controlled URL to loopback).

## 3. Exposed Cloud Buckets & Storage
- Extract bucket names from HTML, JS bundles, CSP headers, and error messages.
- Audit permissions using `cloud_enum -k <company>` and `s3scanner` (check `ListBucket`, `GetObject`, and public ACLs without uploading or deleting objects).
