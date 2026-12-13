# Security exceptions

Every scan in this pipeline blocks by default. This file is the complete list of
places where a finding is allowed through, why, and what limits the risk instead.
An exception is narrow (one image or one rule), keeps the scan running and visible,
and is reviewed on the date shown. Anything not listed here blocks.

Standard (midterm plan): block every vulnerability severity, including UNKNOWN and
unfixed findings, for npm dependencies (including dev dependencies), the application
image, and the image that is published and signed. Remove or replace any component
that cannot be patched.

Current status of that standard:

| Target | Gate | Findings at every severity |
|---|---|---|
| `package-lock.json` (prod + dev) | **blocks** (`sca.yml`) | 0 |
| Application image (Chainguard `node`, Wolfi) | **blocks** (`container-security.yml`) | 0 |
| Published image (same digest, re-scanned before push) | **blocks** (`publish-sign`) | 0 |
| `mongo:8.0` (third-party database image) | reports only: **EX-01** | see below |
| Running app, logged in (ZAP baseline, `dast.yml`) | **blocks** on every WARN/FAIL | 0 after the rules in **EX-03** |

## EX-01: official MongoDB image does not block

| | |
|---|---|
| **Scope** | The `mongo:8.0` image, pinned by digest (`sha256:479e85ce…`), used by CI service containers, Docker Compose and `k8s/mongo.yaml`. Only this image; nothing this repository builds, signs or deploys. |
| **Scan** | `trivy image --scanners vuln --exit-code 0 mongo:8.0@sha256:…` (the same pinned digest) on every run of `container-security.yml`; results are in the job log. |
| **Findings when raised (2026-11-27)** | Ubuntu 24.04 OS: 144 (137 MEDIUM, 7 LOW), most with no Ubuntu fix. Each of the 8 bundled Go tools (`bsondump`, `mongodump`, …): 4 (1 HIGH). `gosu`: 62 (1 CRITICAL, 25 HIGH). A bundled `js-yaml`: 5 (3 HIGH). |
| **Why it cannot meet the standard** | We do not build this image. Its OS packages have no available fix, and its bundled tools are compiled by MongoDB with older Go toolchains. Free hardened MongoDB images require a registry login, which would put a credential into pull-request jobs (against the "no secrets in PR jobs" rule, threat T1/T4). |
| **What was done instead** | Upgraded from end-of-life `mongo:4.4` (which had 99 findings per bundled tool, 1 CRITICAL each) to supported `mongo:8.0`; made possible by porting the app to MongoDB driver 7.8. |
| **Compensating controls** | No published port; reachable only on an internal network (`backend: internal: true` in Compose, ClusterIP in Kubernetes), enforced by Conftest (`policy/compose`, `policy/k8s`) in CI. Runs as uid 999, read-only root filesystem, all capabilities dropped, no privilege escalation, CPU/memory limits. Holds synthetic seed data only. The app no longer sends server-side JavaScript (`$where` removed, A1). |
| **Residual risk** | A vulnerability in `mongod` or its OS libraries reachable over the internal network from a compromised app container. The bundled tools and `gosu` are not used at runtime. |
| **Exit condition** | Move to a hardened MongoDB image that can be pulled without credentials, or pull one only in `main`-branch jobs, and make the scan blocking. |
| **Review** | By 2026-12-16 (final report), then with every MongoDB image update. |

## EX-02: the EC2 host has a public IP address

| | |
|---|---|
| **Scope** | `aws_instance.app` in `infra/deploy.tf` only, suppressed inline on that resource (Semgrep `aws-ec2-has-public-ip`, Checkov `CKV_AWS_88`). The rules still apply to every other resource. |
| **Why** | The host must reach GHCR (image), Sigstore (signature check), SSM and Secrets Manager. Without a public address that needs a NAT gateway (about $33/month) or four VPC interface endpoints (about $29/month) plus a NAT for GHCR and Sigstore anyway, which exceeds the course's $20/month budget. |
| **Compensating controls** | The security group has **no ingress rules** (egress 80/443 only) and the instance has **no SSH key pair**; both are enforced by the OPA policy `terraform.ec2` (`infra/ec2_policy.rego`, 14 unit tests in CI). The app binds to `127.0.0.1:4000` and MongoDB to an internal Docker network (Conftest `policy/compose`). Administration and the demo go through SSM Session Manager (IAM-authenticated, logged). IMDSv2 with hop limit 1. |
| **Residual risk** | The address is visible to internet scanners, which find no open port. Outbound traffic is not restricted by destination. |
| **Exit condition** | A private subnet with a NAT gateway or a GHCR pull-through cache, if the deployment outlives the course budget. |
| **Review** | By 2026-12-16 (final report). |

## EX-03: ZAP baseline rules ignored or scoped (DAST)

| | |
|---|---|
| **Scope** | `.zap/rules.tsv` only. Ignored everywhere: 10031 User Controllable HTML Element Attribute (Informational hot-spot, reviewed; see Why), 90004 Site isolation (COEP/COOP/CORP; set on every page except `/tutorial`, asserted by the smoke test, because scoping it to `/tutorial` still counted a WARN with 0 instances), 10049 Non-Storable Content, 10109 Modern Web Application, 10111 Authentication Request Identified, 10112 Session Management Response Identified. Out of scope for `/tutorial` pages only: 10027 Suspicious Comments, 10099 Source Code Disclosure (SQL). Every other passive rule blocks, on every page. |
| **Why** | The four ignored rules are Informational in ZAP: they describe the app (it sends `no-store`, is a JavaScript app, has a login form and a session cookie), not a weakness. The tutorial pages are NodeGoat's training material and show vulnerable code and SQL on purpose, and they embed YouTube videos, which `require-corp` would block. 10031 is ZAP's Informational "review this" hot-spot: forms are refilled with the user's own values (`/login` user name, profile fields, memos). Reviewed: Nunjucks autoescapes every template, and the smoke test stores `<script>` and `"><img onerror>` values in the profile and in memos and requires escaped output. It was first scoped to `/login` only; a later scan that reached the profile and memo forms reported the same pattern there. |
| **Fixed instead of ignored** | 10055 wildcard sources (CSP `style-src` and `font-src` narrowed to `'self'`; the 28 inline `style=` attributes and two `<style>` blocks moved into `app.css` classes), 10015 cache directives (`Cache-Control: no-store, no-cache, must-revalidate` on dynamic pages), 10055 CSP on 404 responses (the app's own 404 handler keeps helmet's CSP; Express's default sent `default-src 'none'` without `frame-ancestors`, `form-action`, `base-uri`), 10063 Permissions-Policy, 90004 Cross-Origin-Embedder-Policy (`require-corp`, except `/tutorial`, which embeds YouTube), 10027 on the profile page and `ui.js` (comments removed from what is served). Smoke test asserts the headers. |
| **Residual risk** | A baseline scan is passive: it does not attack. Its crawl is not fully deterministic: ZAP still submitted some forms, so a run that submitted the logout form ended the session early and covered fewer pages (seen as `Session after scan: … 302`). Since 2026-12-13 `.zap/hooks.py` excludes `/logout` from the spider, and the after-scan session check is reported as informational (a warning when the session was lost), not presented as proof. Injection, access control and the other OWASP flaws are covered by the exploit tests in `test/ci` and `scripts/smoke-test.sh`. `/tutorial` has no COEP. |
| **Review** | By 2026-12-16 (final report). |

## Static analysis (Semgrep) rule exclusions

Excluded by rule id in `.github/workflows/sast.yml`; every other rule still blocks.
Each exclusion is backed by a test of the real control.

| Rule | Why it is a false positive here | Test of the real control |
|---|---|---|
| `express-cookie-session-no-expires` | Expiry is set with `maxAge`, which express-session recommends over `expires` | Smoke test asserts `Expires=` in `Set-Cookie` |
| `express-cookie-session-no-domain` | No `Domain` keeps the cookie host-only, stricter than any `Domain` value | Smoke test asserts no `Domain=` |
| `python.django.security.django-no-csrf-token` | Looks for Django's `{% csrf_token %}`, which Nunjucks does not have; the forms carry the `_csrf` field | Smoke test: forged POSTs without or with a wrong token get 403 |
| `express-check-csurf-middleware-usage` | Only recognises the `csurf` and `csrf` packages; protection is `csrf-sync` (`app/csrf.js`), which replaced the archived `csurf` | `test/ci/csrf.test.js`; smoke test: forged POSTs (including logout) get 403 |

## EX-04: reposcan findings accepted or suppressed (2026-12-06)

A whole-repository scan with reposcan (TruffleHog, Semgrep `p/default`, Checkov, zizmor,
Trivy) reported 70 findings on 2026-12-06. The workflow, configuration and Kubernetes
findings were fixed in the same PR (persist-credentials, registry login through `env`,
secrets from `*_FILE`, NetworkPolicy, probes, MongoDB UID, `HEALTHCHECK`); the database
password was also removed from the startup log. What remains is listed here.

| Finding | Where | Decision | Why |
|---|---|---|---|
| Semgrep `django-no-csrf-token` (5) | `app/views/*.html` forms | Suppressed inline (`nosemgrep` with the rule id) | Not Django. Every form carries the `_csrf` field checked by csrf-sync; the smoke test posts without it and expects 403 |
| Semgrep `express-check-csurf-middleware-usage` | `server.js` | Suppressed inline | CSRF is csrf-sync (`app/csrf.js`); csurf is archived |
| Semgrep cookie `no-domain`, `no-expires` | `server.js` session | Suppressed inline; already excluded in `sast.yml` | Host-only cookie is stricter than any Domain; idle expiry is `maxAge` (30 min) |
| TruffleHog "MongoDB" (3, all unverified) | `scripts/check-image-pins.sh` comment, `docs/kubernetes.md`, older commits | `trufflehog:ignore` on the current lines; history kept | Placeholders and a URI built from `$AppPw`. No credential was ever committed (full-history grep, 2026-12-06); rewriting history would break signed releases' provenance |
| Unverified Action creators (3) | `gitleaks/gitleaks-action`, `open-policy-agent/setup-opa` (2) | Accepted | Pinned to full commit SHAs, enforced by the *Enforce Action SHA Pins* required check; Dependabot proposes updates. Review: replace with checksum-verified binaries, as done for Conftest |
| Checkov `CKV_K8S_35` | `k8s/deployment.yaml`, `k8s/seed-job.yaml` | **Temporary**, until the k8s digest moves past release-209.1 | That image predates `*_FILE` support; the manifests switch to mounted files in the PR that updates the digest |
| Checkov, all checks | `k8s/tests/`, `k8s/deployment-invalid.yaml` | Skipped by `.checkov.yaml` | Deliberately non-compliant fixtures; the admission and Conftest tests require them to be rejected |

## Secret scanning (Gitleaks) inline allowances

| Location | Rule | Why it is not a secret | Scope |
|---|---|---|---|
| `scripts/host-falco.sh`, `FALCO_KEY_FPR` | `generic-api-key` | The value is the **public** fingerprint of Falco's package-signing key (published at falco.org/blog/gpg-key-rotation-2026); the script uses it to reject any other key. Matched only because of the variable name and a 40-character hex value. | That one line (`# gitleaks:allow`); every other line and file is still scanned |
