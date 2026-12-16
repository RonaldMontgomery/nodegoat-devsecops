# Threat model and security requirements

Ronald Montgomery | CAPS-CS.5023.01 | Final project | Final version, 2026-12-05; updated 2026-12-06 (reposcan), 2026-12-13 (self-attack tests) and 2026-12-15 (T4 status)

This document carries the Midterm Checkpoint threat model (October 14, 2026) forward to what
was built. For each threat it records the planned mitigation, what is implemented, the evidence
(CI runs, policies, tests, live checks) and the remaining risk. Threats found while building are
T9 to T12. Exceptions are in `docs/security-exceptions.md`; the deployment design is in
`docs/deployment.md`; the Kubernetes runbook and results are in `docs/kubernetes.md`; the
Dec 6 incident is in `docs/postmortem-2026-12-06-db-password-in-log.md`.

**Status key:** **Mitigated**: control built and shown working in CI, on the live AWS host or
on the local cluster. **Partial**: some planned controls are in place, others are open (listed).

## 1. System and scope

NodeGoat (OWASP's intentionally vulnerable Node.js/Express app) with MongoDB 8.0, built and
released by GitHub Actions, published to GitHub Container Registry (GHCR), and deployed with
Docker Compose to one EC2 host in AWS `us-east-1`. A local **kind** cluster on Windows is the
Kubernetes environment (the checkpoint planned minikube; kind was already used in Lab 8). All
data is synthetic.

```mermaid
flowchart TD
  Dev["Developer (Windows)<br/>Gitleaks pre-commit hook"] --> PR["Pull request"]
  PR --> CI
  subgraph CI["GitHub Actions: 8 required checks, no cloud credentials on pull requests"]
    S["Gitleaks · Semgrep (+ tested custom rules)"]
    B["Unit + exploit smoke tests vs real MongoDB · Trivy + retire.js SCA"]
    C["Hadolint · base-image Cosign check · hardened container test · Trivy image scan"]
    I["Checkov · OPA (S3, EC2) · Conftest (Compose, k8s) · image-pin check · action pins"]
    D["DAST: OWASP ZAP baseline, logged in"]
  end
  CI --> Main["Merge to main (ruleset: PR, up to date, no bypass)"]
  Main --> Gate["Release gate: all 8 checks green for this commit"]
  Gate --> Pub["Publish by digest · Cosign sign · SLSA provenance · signed SBOM"]
  Pub --> GHCR["GHCR: image + signature + attestations (OCI referrers)"]
  Pub --> Ver["Verify signature, provenance, SBOM (CI)"]
  Ver --> Rel["GitHub Release: evidence"]
  Ver --> Dep["Deploy job (environment: production)<br/>OIDC → nodegoat-github-deploy"]
  Dep -- "SSM: nodegoat-deploy(digest) only" --> Host
  subgraph AWS["AWS account"]
    Host["EC2 host: no inbound rules, no SSH key, IMDSv2 hop 1<br/>Falco must be active · cosign verify signature + provenance · compose up by digest"]
    SM["Secrets Manager: nodegoat/*"] --> Host
    Host --> App["NodeGoat (127.0.0.1:4000, HTTPS, nonroot, read-only)"]
    App --> DB["MongoDB (auth, least-privilege user, internal network)"]
    Host --> Falco["Falco → CloudWatch Logs (KMS)"]
  end
  User["Authorized user"] -- "SSM port forwarding" --> App
  GHCR --> K8s["kind: Restricted Pod Security · Kyverno (digest, limits, signature) · NetworkPolicy · Falco"]
```

### Trust boundaries

| # | Boundary | What crosses it | Main controls |
|---|---|---|---|
| B1 | Developer → GitHub | Commits, pull requests | Gitleaks hook and CI scan; ruleset: PR required, 8 required checks, no bypass |
| B2 | Pull-request CI → release | A commit becomes a signed image | Release gate on `main`; no `id-token` or AWS access in PR jobs; actions and tool images pinned; checkout tokens not persisted; no template expansion of secrets into scripts |
| B3 | GitHub → AWS | Deploy request | OIDC trust on numeric repo/owner IDs and the `production` environment; one SSM document, one parameter, one instance |
| B4 | Registry → host / cluster | Image bytes | Digest-only references; signature and provenance verified in CI and again on the host; signature verified at Kubernetes admission |
| B5 | User → application | HTTPS requests | No inbound rules; SSM tunnel; fixed OWASP flaws; CSRF, session, CSP and header hardening; DAST |
| B6 | Application → MongoDB | Queries and stored data | Authentication, `readWrite` on `nodegoat` only, `--noscripting`, internal network (Kubernetes: NetworkPolicy); parameterized queries; field encryption |
| B7 | Container → host | Syscalls, metadata, credentials | Nonroot, read-only, no capabilities, no-new-privileges, no Docker socket; IMDSv2 hop limit 1; Restricted Pod Security; Falco |

## 2. Threats (STRIDE)

Severity before mitigation, as in the checkpoint: **Critical** = possible host or cloud
takeover; **High** = substantial access or integrity impact; **Medium** = limited outage or
loss of audit evidence.

### Summary

| ID | Threat | STRIDE | Severity | Status |
|---|---|---|---|---|
| T1 | Another repository or branch assumes the deployment role | Spoofing | High | **Mitigated** |
| T2 | A workflow change disables checks or runs a compromised action | Tampering | High | **Mitigated** |
| T3 | An image changes after it passed scanning | Tampering | High | **Mitigated** |
| T4 | A real credential is committed, copied into the image or written to logs | Information disclosure | High | **Mitigated**; password rotation open |
| T5 | An application flaw exposes another user's records | Information disclosure | High | **Mitigated** |
| T6 | A scan or expensive request exhausts resources | Denial of service | Medium | **Mitigated** (single host accepted) |
| T7 | An exploit gains host privileges or escapes a workload | Elevation of privilege | Critical | **Mitigated** |
| T8 | A release cannot be traced to its source or workflow run | Repudiation | Medium | **Mitigated** |
| T9 | A compromised third-party tool or base image enters the build | Tampering | High | **Mitigated** (new) |
| T10 | SSRF reaches internal services or instance credentials | Information disclosure / EoP | Critical | **Mitigated** (new) |
| T11 | Stored sensitive data is read from the database or a backup | Information disclosure | High | **Mitigated** (new) |
| T12 | A security control reports success without doing its job | Tampering (of assurance) | High | **Mitigated**, recurring (new) |

### T1: AWS access (Spoofing, High) **Mitigated**
- **Planned:** OIDC trust limited to this repository and the lab environment; deploy from `main` only.
- **Implemented:** role `nodegoat-github-deploy` trusts exactly `repo:RonaldMontgomery@25271540/nodegoat-devsecops@1450775371:environment:production`. Numeric IDs stop a renamed or recreated repository from matching; the `production` environment allows only `main`. The role can only send the `nodegoat-deploy` SSM document, with one parameter matching `^sha256:[a-f0-9]{64}$`, to one instance. No long-lived AWS keys exist in GitHub.
- **Account review (Nov 30 – Dec 2):** `lab7-github-plan` (trusted any branch of another repo, account-wide S3 read) **deleted**; `github-actions-deploy` narrowed to the `my-app` repository; root given MFA; daily work moved to `ronald-admin` (MFA, `aws login`, no stored keys); a forgotten **root access key** found active and **deleted**. CloudTrail showed its only uses were the author's own (aws-cli 2.42.7 on Nov 30; Terraform for Lab 7 on Oct 15).
- **Evidence:** deploy logs print the accepted OIDC subject; IAM policy in `infra/deploy.tf`; shell code in the digest parameter rejected by SSM (`InvalidParameters`); IAM trust listing after the review; root console "Access keys (0)".
- **Residual:** `ronald-admin` has AdministratorAccess (course account, MFA required).

### T2: Source to CI (Tampering, High) **Mitigated**
- **Planned:** required checks before merging; review workflow edits; pin actions to full commit SHAs.
- **Implemented:** ruleset "main protection": pull request required, branch must be up to date, **8 required checks** (build-test, Gitleaks, Enforce Action SHA Pins, Semgrep SAST, sca, container-security, Terraform/Checkov/OPA/Conftest, ZAP baseline), no bypass. Every third-party action pinned to a 40-character SHA; every tool **container image** pinned by digest (`check-image-pins.sh`). The release gate re-checks all eight on the exact commit before publishing. Workflows default to `contents: read`; only publish, deploy and release-evidence jobs get more. Every job has a timeout. Every required workflow has a manual re-run trigger. **Since Dec 6:** no checkout leaves the job token in `.git/config` (`persist-credentials: false`), and the GHCR login receives its token and user name as environment variables instead of template expansion into the script (zizmor, reposcan).
- **Evidence:** blocked release [46001352897](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46001352897); Dec 5 release-244.1 gate log `waiting: ZAP baseline (in_progress)` before releasing; ruleset screenshots (7, then 8 checks); Dec 2: when GitHub stopped delivering pull-request events, merging stayed blocked until the checks really ran (manual run, then a fresh PR); no bypass was used. Dec 6 reposcan: 13 zizmor findings (3 template-injection, 10 artipacked) fixed in #53.
- **Residual:** solo project, so review is self-review; the ruleset was added after PR #34 merged and the 8th check after #51 merged (the release gate already required it).

### T3: Registry to host (Tampering, High) **Mitigated**
- **Planned:** sign and deploy the immutable digest; verify signer and provenance before start.
- **Implemented:** images are referenced only by `sha256` digest from build to deploy. Cosign keyless signature, SLSA build provenance and a signed CycloneDX SBOM on every release; CI verifies all three. **The EC2 host verifies the signature and, since Dec 5, the SLSA provenance itself**, logging the source commit, and then checks that the running container's image ID equals the verified digest. **Kubernetes admission** (Kyverno) refuses any image from our repository without a valid signature from the release workflow on `main`.
- **Evidence:** host log for release-232.1 (Dec 5): `Signature verified: signed by container-security.yml on main`, `Provenance verified: built by container-security.yml on main from commit 0b35d0e…`, `DEPLOYED …@sha256:7ef05133…`. Negative tests: an unsigned digest refused on the host (`no signatures found`); on kind, an unsigned artifact from our own repository refused (`sigstore bundle verification failed: no matching signatures found`) while the signed image was admitted.
- **Residual:** provenance is not checked at Kubernetes admission (signature only). GHCR instead of the planned ECR.

### T4: Source, build files and logs (Information disclosure, High) **Mitigated; password rotation open**
- **Planned:** Gitleaks locally and in CI; secrets from Secrets Manager at startup; keep them out of images and logs.
- **Implemented:** Gitleaks pre-commit hook and the Secret Scan workflow; custom Semgrep rule blocking hard-coded session/crypto secrets, with tested positive and negative cases; the app refuses to start without `SESSION_SECRET` and `CRYPTO_KEY`; the config dump redacts secrets **and, since Dec 6, the password inside `MONGODB_URI`**. In AWS the secrets were generated straight into Secrets Manager; the host role reads only `nodegoat/*`; the deploy script writes them to tmpfs (`/run/nodegoat`). Pull-request jobs receive no secrets. On kind, secrets are generated with the OS random generator and never printed or committed; MongoDB credentials are mounted as files, and the app reads `*_FILE` too.
- **Finding (Dec 6):** the startup config log printed the MongoDB app account's password inside `MONGODB_URI` on every start from #39 (Nov 28). Found while fixing reposcan's CKV_K8S_35; a red unit test proved it; GitHub's log masking had hidden it in CI. A full-history scan (TruffleHog via reposcan) found **0 verified secrets**. See the postmortem.
- **Evidence:** Secret Scan green on every run; custom-rule tests `3/3 ✓` ([46075656360](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46075656360)); host log `Secrets written to /run/nodegoat (tmpfs)`; Dec 6 test `startup config log never prints the database password` red ([47709907528](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/47709907528)), then green ([47710631436](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/47710631436)); masked log live since release-256.1.
- **Residual:** the app password appeared in the EC2 host's container logs from Nov 28 to Dec 6: rotate it (open item).

### T5: Application to MongoDB (Information disclosure, High) **Mitigated**
- **Planned:** fix injection and authorization flaws; validate input; server-side record ownership; regression tests denying cross-user access; scoped DB account and private DB port; authenticated DAST.
- **Implemented:** 11 OWASP flaws fixed, each with an exploit test that failed first: A1 NoSQL injection, A4 BOLA, A7 missing admin check, A2 broken authentication, A3 stored XSS, A8 CSRF (forms and logout), A10 open redirect, SSRF, A6 data at rest, ReDoS. Ownership comes from the session, never the URL. **MongoDB authentication with a least-privilege app user** (`nodegoat_app`, `readWrite` on `nodegoat` only) and `--noscripting` (PR #39). No published port; on Kubernetes a NetworkPolicy admits only the app and seed job to MongoDB. **Authenticated DAST**: ZAP baseline scans the running app logged in as a seeded user on every push and pull request.
- **Evidence:** red/green runs for every fix; smoke test runs the attacks against a real MongoDB on every push; Mongo smoke check that the app user sees only `nodegoat`; ZAP: 11 warnings on the first run, 0 after fixes ([47525958453](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/47525958453)).
- **Residual:** the Express 5 upgrade is deferred because the A1 regression test caught a query-parser change (#33); Express 4 has no open findings.

### T6: Test and runtime environments (Denial of service, Medium) **Mitigated**
- **Planned:** ZAP only against a disposable environment; CI timeouts; container CPU and memory limits.
- **Implemented:** ZAP runs only against a throwaway app and MongoDB inside CI, never against AWS. CPU and memory limits on every container, required by Conftest in CI and by Kyverno at admission. The ReDoS flaw is fixed and regression-tested with 100,000-character input. Every CI job has a timeout. MongoDB's cache is capped to fit its 512 MB limit. Liveness and readiness probes on the Kubernetes workloads; `HEALTHCHECK` in the image.
- **Evidence:** DAST workflow; kind test 7d (no limits) refused by `require-resource-limits`.
- **Residual (accepted):** single EC2 host, no failover.

### T7: Container to host (Elevation of privilege, Critical) **Mitigated**
- **Planned:** nonroot, read-only apps; block metadata and Docker-socket access; Restricted Pod Security and Gatekeeper locally; Falco detection.
- **Implemented:** Chainguard Wolfi app image, user 65532, read-only root filesystem, all capabilities dropped, `no-new-privileges`, no Docker socket. **IMDSv2 hop limit 1** (OPA-enforced). Host with no inbound rules and no SSH key (OPA-enforced). **Falco** on the EC2 host (modern eBPF), events to CloudWatch Logs (KMS, 30 days); an SSM association re-applies it every 30 minutes and **the deploy refuses to run unless Falco is active**. **Kubernetes:** namespace enforces Restricted Pod Security (v1.34); Kyverno (chosen over the planned Gatekeeper because it was already in use since Lab 8; OPA/Rego stays the CI layer) requires approved images by digest, resource limits and a valid signature; MongoDB runs as UID 10001 (Dec 6); default-deny ingress NetworkPolicy; Falco in its own privileged namespace.
- **Evidence:** EC2 detection 2026-11-28T13:21:24.857Z, rule *Terminal shell in container*, `sh -c id; sleep 1`, container `ae667d88815f`, also in `/nodegoat/falco`; kind detection 2026-12-05T20:56:21Z, same rule, mongo pod in namespace `nodegoat`. kind admission tests: privileged pod refused by Pod Security (5 violations); tag, unapproved registry, unpinned local image, unsigned artifact refused by Kyverno. `IMDS from host: 401`.
- **Residual:** the custom Falco rule for unexpected processes in the app container has no safe trigger and has never fired (the image holds only `node`). The Kyverno policies use `ClusterPolicy`, which Kyverno v1.20 no longer runs: pinned to v1.19.2, migration to CEL policies is future work. NetworkPolicy enforcement depends on the cluster's CNI.

### T8: Deployment records (Repudiation, Medium) **Mitigated**
- **Planned:** keep logs, scan reports, commit ID and digest; commit and run ID in signed provenance.
- **Implemented:** signed SLSA provenance (commit, workflow, run) in Rekor; a **signed CycloneDX SBOM of the image** attached as an attestation; a **GitHub Release per release** holding the SBOM, provenance bundle, verification output and scan summary; SBOM artifacts kept 90 days; the host logs the source commit from the provenance; SSM keeps command history; the deploy job writes instance, digest and command ID to the job summary.
- **Evidence:** release-187.1 (CycloneDX 1.7, 142 components, Trivy 0); every later release (196.1, 201.1, 209.1, 232.1, 244.1, 256.1) with the same evidence; host provenance line above.

### T9: Third-party tooling and base images (Tampering, High) **Mitigated**: *new*
- **Why added:** the pipeline downloads scanners, signing tools and base images; any could be swapped (Trivy's release process was compromised in March 2026).
- **Implemented:** base images pinned by digest and verified with Cosign against Chainguard's identity before building; Trivy, Cosign, Terraform and Conftest downloaded by exact version and SHA-256; actions pinned by SHA; **every tool image (Semgrep, Hadolint, Checkov, ZAP) pinned by digest and enforced by `check-image-pins.sh`** (Dec 5); MongoDB pinned by digest everywhere; Terraform provider lock file.
- **Evidence:** base-image check stopped a build on an unverifiable image ([46026407151](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46026407151)); PR #48 red on `semgrep/semgrep` and `hadolint/hadolint` (implicit `latest`) then green; the Checkov action had been SHA-pinned but pulled its scanner by tag.
- **Residual:** tool images are not updated by Dependabot; refreshed by hand. Two actions come from unverified creators (`gitleaks-action`, `setup-opa`; poutine via reposcan, EX-04): SHA-pinned, to be replaced by checksum-verified binaries.

### T10: Server-side request forgery to instance credentials (Critical) **Mitigated**: *new*
- **Why added:** `/research` fetched any URL server-side; on EC2 that reaches the metadata service and the host role's credentials.
- **Implemented:** no server-side fetch (redirect to a fixed host with a validated symbol); `needle` removed; IMDSv2 hop limit 1; host role reads only the app's secrets.
- **Evidence:** exploit [46034232964](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46034232964), fix [46035362785](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46035362785).

### T11: Sensitive data at rest (Information disclosure, High) **Mitigated**: *new*
- **Why added:** SSN, date of birth and bank details were stored in plaintext.
- **Implemented:** AES-256-GCM per field, random IV, pinned 16-byte tag, key from Secrets Manager via HKDF; tampered or truncated values refused; passwords as scrypt hashes; MongoDB authentication. Per-user pages now send `Cache-Control: no-store` (found by DAST), so browsers and proxies do not keep balances or SSNs.
- **Evidence:** exploit [46034232964](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46034232964), fix [46035805974](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/46035805974); Semgrep caught a truncated-tag weakness in the first fix.
- **Residual:** rotating `CRYPTO_KEY` needs a re-encryption step (not built).

### T12: A control reports success without doing its job (High) **Mitigated, recurring**: *new*
- **Why added:** it kept happening. Each case below was found and closed; the pattern is the main lesson of the project.

| Found | What looked fine | What was really happening | Closed by |
|---|---|---|---|
| Nov 27 | Image scan green | Publishing depended only on it; 20 SAST findings would have been signed | Release gate requiring every check |
| Nov 27 | Custom Semgrep rule tests green | `No unit tests found`, and still passed | Test step fails if no tests ran |
| Nov 27 | Deploy "done" | Final check could not identify the container | Deploy reports **failed**; `DEPLOYED …@digest` required |
| Nov 30 | Dependabot #29 (mongo 9.0) green | Nothing tested mongo 9; later stale-green (ruleset not strict) | `check-image-pins.sh`; strict ruleset |
| Nov 30 | "0 vulnerabilities at every severity" | Trivy reads manifests only; jQuery 1.10.2 and Bootstrap 3.0.0 were vendored | retire.js in SCA; vendored JS removed (#44) |
| Dec 2 | PR checks green | GitHub dropped pull-request events; merge state stale | Manual re-run triggers; no bypass used |
| Dec 2 | "Everything pinned" | Semgrep and Hadolint ran `latest`; Checkov pulled by tag | Tool-image pin check (#48) |
| Dec 5 | ZAP rule scoped out | `OUTOFSCOPE` still left a 0-instance WARN; crawl not deterministic | Documented ignores; EX-03 residual risk |
| Dec 5 | Kyverno policies "Ready" | v1.20 refused them; v1.19 could not see cosign v3 signatures | Pinned v1.19.2; `type: SigstoreBundle` (it failed closed) |
| Dec 6 | Test "startup config log never prints secret values" green; CI logs showed `***` | The test never used a URI with a password; the app printed the MongoDB password on every start, and GitHub's masking hid it | URI password masked; red-then-green test with a real password-bearing URI; independent reposcan of the whole repository |
| Dec 13 | "Gitleaks pre-commit hook" listed as a control in the README, threat model and report | Never installed in the working clone (Git does not copy hooks); a fake token was committed locally without complaint. Found by the Week 16 self-attack test; CI (Gitleaks and Semgrep) still blocked the PR | `pre-commit install`; `prepare` script installs the hook on every `npm install` / `npm ci` |
| Dec 13 | "OPA evaluates the Terraform plan on `main`" (README, report §3, SR-8) | The plan job had never run: it was skipped while `AWS_PLAN_ROLE_ARN` was unset, no plan role existed in this account, and its `init` lacked the backend config. The OPA rules were only unit-tested. Found by a review for this pattern | Read-only `nodegoat-github-plan` role in the `infra-plan` environment (main only); job fails if unconfigured; OPA now also checks unchanged (no-op) resources, so a "No changes" plan still verifies the deployed configuration |
| Dec 13 | "Deploy to EC2" skipped or green with nothing deployed | Found by review, never triggered (release-256.1 and 267.1 both logged `DEPLOYED`): the job warned and passed when the host was offline, and was skipped when its repository variables were unset | Both cases now fail the job with an error naming the digest that was not deployed |

- **Method:** every control is written red first (the exploit test, policy test or gate must be seen failing for a real reason before the fix or rule is accepted). Since Dec 6, an independent whole-repository scan with different tools (reposcan) is part of the review.

## 3. Security requirements

| ID | Requirement | Enforced by | Status |
|---|---|---|---|
| SR-1 | Only `main` can deploy to AWS | OIDC trust on `production` (main only); deploy after publish on `main` | Met |
| SR-2 | No secrets in source, images, logs or pull-request jobs | Gitleaks (hook + CI); custom Semgrep rule; Secrets Manager → tmpfs; config log redaction incl. URI password (unit-tested) | Met (log leak found and fixed Dec 6; rotation open) |
| SR-3 | Only scanned, signed application digests may run | Release gate → publish-time scan → sign → verify in CI → verify signature and provenance on host → running-image check; signature at Kubernetes admission | Met |
| SR-4 | Every dependency and image CVE blocks, at every severity | Trivy (npm incl. dev, image) with no severity filter; retire.js for vendored JS | Met (MongoDB image: EX-01) |
| SR-5 | All confirmed vulnerabilities fixed | 11 exploit-tested fixes; SAST 20 → 0; DAST 11 → 0; reposcan defects fixed (EX-04 lists the rest) | Met |
| SR-6 | Auth tests deny anonymous and cross-user access | Unit and smoke tests (BOLA, admin function, CSRF) against a real database; authenticated ZAP | Met |
| SR-7 | App containers nonroot; databases have no public port | Dockerfile `USER 65532`; Conftest; Restricted Pod Security; OPA no-ingress; Kubernetes NetworkPolicy | Met |
| SR-8 | Infrastructure denies public inbound access and privileged containers | Checkov; OPA `terraform.s3`, `terraform.ec2`; Conftest; Pod Security | Met (public IP for egress: EX-02) |
| SR-9 | Release traceable to commit and workflow run | Signed provenance; Rekor; signed SBOM; GitHub Release; host logs source commit | Met |
| SR-10 | Capture at least one working runtime detection | Falco *Terminal shell in container* on EC2 (Nov 28) and kind (Dec 5) | Met |
| SR-11 | Locally reject privileged pods and images without a digest | Restricted Pod Security; Kyverno digest, limits and signature policies | Met (Kyverno instead of Gatekeeper) |

## 4. Accepted risks and exceptions

| Item | Why accepted | Compensating controls |
|---|---|---|
| EX-01: `mongo:8.0` image scan is report-only | Third-party image with unfixed Ubuntu findings | Internal network, no port, auth, nonroot, read-only, synthetic data, pinned digest |
| EX-02: EC2 host has a public IP | Outbound access within the $20/month budget (no NAT gateway) | No inbound rules, no SSH key (OPA-enforced); access only through SSM |
| EX-03: ZAP rules ignored or scoped | Five Informational rules; tutorial pages show vulnerable code on purpose | Fixed findings asserted by the smoke test; injection and access control covered by exploit tests |
| EX-04: reposcan findings accepted or suppressed | False positives (CSRF, cookie, placeholder URIs), deliberate test fixtures, unverified-creator actions, app/seed secrets as env until the k8s digest moves | Each suppression inline with its reason; actions SHA-pinned; listed in `docs/security-exceptions.md` |
| Kyverno pinned to v1.19.2 | v1.20 refuses `ClusterPolicy` | Same rules in CI (Conftest); migration documented as future work |
| Single host, no failover | Course scope | Infrastructure as code; redeploy any signed digest |
| Undiscovered vulnerabilities | No exhaustive testing this semester | Every-severity gates, DAST, independent reposcan, synthetic data, private access, runtime monitoring |

## 5. Changes since the checkpoint

- **Registry:** GHCR instead of ECR (no registry permissions on the host; signatures and attestations stored with the image).
- **Deploy role:** narrower than planned: one SSM document, one validated parameter, one instance.
- **Admission:** Kyverno instead of Gatekeeper; OPA/Rego kept for CI (Conftest).
- **Local cluster:** kind instead of minikube (already used in Lab 8).
- **Added beyond the plan:** provenance check on the host, signature check at admission, tool-image pinning, vendored-JS scanning, retire.js, Kubernetes NetworkPolicy, an independent whole-repository scan (reposcan, Dec 6).
- **New threats:** T9 to T12, found while building.

*AI disclosure: Claude (Anthropic) helped draft this document from the Midterm Checkpoint and the project's CI and live evidence; the author reviewed it.*
