# NodeGoat DevSecOps Pipeline

Final project for CAPS-CS.5023.01 (Ronald Montgomery). [OWASP NodeGoat](https://github.com/OWASP/NodeGoat), an intentionally vulnerable Node.js/Express + MongoDB app, is built, scanned, hardened, signed and policy-checked by GitHub Actions. The goal, from my midterm checkpoint, is to fix every confirmed vulnerability before release, not just to report them.

The controls were first built and validated on a small app in [RonaldMontgomery/my-app](https://github.com/RonaldMontgomery/my-app) (Labs 3–6, 8 and 10) and in my private Lab 7 repository. This repository recreates them for NodeGoat. NodeGoat-specific changes are called out below. The original NodeGoat README is in [docs/NODEGOAT-UPSTREAM-README.md](docs/NODEGOAT-UPSTREAM-README.md).

- **Current gate status and documented exceptions:** [docs/security-exceptions.md](docs/security-exceptions.md)
- **Release evidence, EC2 deployment, runtime monitoring, Kubernetes:** [docs/release-evidence.md](docs/release-evidence.md), [docs/deployment.md](docs/deployment.md), [docs/runtime-monitoring.md](docs/runtime-monitoring.md), [docs/kubernetes.md](docs/kubernetes.md)
- **Early status snapshot (2026-11-09, historical):** [docs/draft-pipeline-review.md](docs/draft-pipeline-review.md). Its gate results and several divergences from the midterm plan (Node 22, `mongo:4.4`, Critical-only gates) have since changed.
- **Upstream base:** OWASP/NodeGoat @ `c5cb68a` (Apache-2.0), imported as the first commit. Each later commit corresponds to one lab.

---

## Pipeline at a glance

| Workflow | Lab | What it enforces | Blocks on |
|---|---|---|---|
| `secret-scan.yml` | 2 | Gitleaks over the pushed commit range (full history checked out) | Any detected secret |
| `ci.yml` | 3 | `npm ci`, ESLint, unit tests, smoke test over HTTPS against an authenticated, seeded MongoDB, packaged artifact | Install, lint, test or smoke-test failure |
| `sast.yml` | 4 | `semgrep --test` on custom rules, then `--config auto` + custom rules with `--error` (four documented false-positive rule exclusions) | Any other Semgrep finding |
| `action-pinning.yml` | 4 | Rejects `@main`, `@master`, `@vN` action references | Any floating reference |
| `sca.yml` | 5 | Trivy CycloneDX SBOM (artifact) + `trivy fs` at every severity, dev dependencies included; retire.js over browser JavaScript | Any dependency CVE at any severity; any known-vulnerable browser library |
| `container-security.yml` | 6, 10 | Verifies the Chainguard base-image signatures, builds and starts the hardened image, Hadolint, Trivy at every severity. On `main`: Release Gate, GHCR push, Cosign keyless signature, build-provenance and SBOM attestations, separate verify job, GitHub Release with evidence, deploy to EC2 over SSM | Base-image signature, container start-up, Hadolint finding, any image CVE (the MongoDB image is report-only, EX-01), failed signature/provenance/SBOM verification, any other required check red |
| `iac-policy.yml` | 7, 8 | MongoDB digest-pin check, Terraform fmt/validate, Checkov, OPA tests (S3, EC2), Conftest on Compose and Kubernetes manifests, known-bad manifests must be rejected; on `main`: Terraform plan + OPA plan evaluation via OIDC | Pin mismatch, Checkov failure, policy deny, failing policy test |
| Dependabot | 5 | Weekly npm, GitHub Actions, Docker base-image and Docker Compose (MongoDB) PRs with a 7-day cooldown | Normal checks apply |

```mermaid
flowchart TD
  Dev["Local commit"] -->|Gitleaks pre-commit| Push["Push / PR"]
  Push --> SS["Secret Scan"]
  Push --> CI["CI: npm ci, ESLint, unit + smoke tests, package"]
  Push --> SAST["Semgrep + custom rules"]
  Push --> PIN["Action Pinning"]
  Push --> SCA["Trivy SBOM + CVE gate"]
  Push --> CS["Container Security: build, Hadolint, Trivy"]
  Push --> IAC["IaC Policy: Terraform, Checkov, OPA, Conftest"]
  CS -->|main only| RG["Release Gate: every other required check green on this commit"]
  RG --> PUB["Rescan + GHCR push"]
  PUB --> SIGN["Cosign sign digest + provenance and SBOM attestations"]
  SIGN --> VER["Verify signer, provenance, SBOM"]
  VER --> REL["GitHub Release with evidence"]
  VER --> DEP["Deploy to EC2 over SSM (production environment, OIDC)"]
  DEP --> HOST["Host re-verifies signature, runs digest, Falco watches"]
  IAC -->|main only| PLAN["Terraform plan + OPA via OIDC"]
```

Every workflow defaults to `permissions: contents: read`. Elevated permissions are granted per job: `id-token: write` only on the main-branch `publish-sign`, `deploy` and Terraform `plan` jobs; `packages: write` and `attestations: write` only on `publish-sign`; `contents: write` only on `release-evidence` (to create the GitHub Release); `checks: read` on `release-gate`. Pull requests never receive cloud credentials or publish anything (threat T1). All third-party actions are pinned to full commit SHAs, and Dependabot proposes updates to the pins.

---

## Lab 2: secrets

Gitleaks 8.30.0 found three secrets in upstream NodeGoat:

| Finding | Location | Action |
|---|---|---|
| `private-key` | `artifacts/cert/server.key` | Deleted; `*.key`/`*.pem` ignored; [regeneration instructions](artifacts/cert/README.md) |
| `generic-api-key` (ZAP API key) | `config/env/development.js`, `config/env/test.js` | Read from `ZAP_API_KEY` |

Gitleaks did not flag the hard-coded `cookieSecret` and `cryptoKey` in `config/env/all.js`, but they were remediated too, and a custom Semgrep rule now catches that pattern:

- `SESSION_SECRET` and `CRYPTO_KEY` come from the environment. In production a missing value **stops startup**. In development and test, each process gets a random value, so no shared default exists.
- The startup config dump (`config/config.js`) now redacts secret values (threat T4: keep secrets out of logs).
- History was rewritten **before first publication** with the Lab 2 method, so the key and the ZAP key literal are absent from every commit. A full-history scan (`gitleaks git . --log-opts="--all"`) reports no leaks.
- `.pre-commit-config.yaml` runs Gitleaks before each commit (`pre-commit install`). `secret-scan.yml` repeats the check in CI in case the hook is skipped.
- `.env.example` documents the variables. `.env` is git-ignored. On the EC2 host, secrets are read from AWS Secrets Manager at deploy time and written only to tmpfs ([docs/deployment.md](docs/deployment.md)).

## Lab 3: CI

`build-test` runs on every push and on PRs to `main`, on Node.js 26 (the same major as the runtime image). Before the Node steps, [scripts/ci-mongo.sh](scripts/ci-mongo.sh) starts a disposable MongoDB the way production runs it: the `mongo:8.0` image pinned by digest, authentication on, a least-privilege app account, no server-side JavaScript, throwaway credentials. (Service containers cannot pass `mongod` flags, hence the script.)

1. `npm ci` (upstream Grunt, Cypress 3, Mocha/Selenium/ZAP and `forever` tooling removed; see the dependency cleanup PR)
2. `npm run lint`: ESLint with [eslint.config.js](eslint.config.js) (replaced upstream jshint and its unpinned `lint.yml`)
3. `npm run test:unit`: Node built-in test runner: Lab 2 secret handling ([config.test.js](test/ci/config.test.js)), MongoDB driver 7 DAO contracts and A1 injection tests ([dao.test.js](test/ci/dao.test.js)), A4 BOLA tests ([authz.test.js](test/ci/authz.test.js)), CSRF token handling ([csrf.test.js](test/ci/csrf.test.js)), Markdown escaping ([markdown.test.js](test/ci/markdown.test.js)) and input validation ([validation.test.js](test/ci/validation.test.js))
4. [scripts/smoke-test.sh](scripts/smoke-test.sh): seeds MongoDB and starts the app in production mode over HTTPS (per-run self-signed certificate, throwaway secrets). It checks that `GET /login` returns 200, plain HTTP is not served, anonymous requests to `/dashboard`, `/profile`, `/contributions` and `/memos` redirect to `/login`, secrets never appear in the app log, the security headers and session-cookie attributes are present, MongoDB refuses anonymous clients, and the removed browser libraries return 404. It then logs in as synthetic users and exercises every DAO plus the regression checks for the fixes listed under [Application fixes](#application-fixes): injection payloads, cross-user and non-admin requests, forged POSTs, XSS payloads, SSRF, open redirect and ReDoS input
5. Package `app.tar.gz` (excludes `.git`, `.github`, `node_modules`, env files, `.npmrc`, `infra/.terraform`) and upload it as `app-<sha>`, retained for 14 days

AWS access is used only by the `Deploy to EC2` job (`container-security.yml`, `production` environment, `main` only) and the optional Terraform plan job; see [docs/deployment.md](docs/deployment.md). The Lab 3 `aws-oidc` identity check was removed once the deploy job exercised the same OIDC path. No long-lived AWS keys exist.

Upstream's `e2e-test.yml` (Cypress on Node 10–14) and `lint.yml` were removed. Both used unpinned `@v1`/`@v2` actions that the pinning check rejects.

## Lab 4: SAST

`semgrep --config auto --config .semgrep/custom-rules.yml --error .` is a blocking gate. Before it, `semgrep --test .semgrep/` checks each custom rule against positive (`ruleid:`) and negative (`ok:`) cases in [.semgrep/custom-rules.js](.semgrep/custom-rules.js).

| Custom rule | Origin | Purpose |
|---|---|---|
| `no-child-process-exec` | my-app | Shell execution with possible command injection |
| `express-session-hardcoded-secret` | Midterm plan (T4) | String-literal `secret`, `cookieSecret`, `sessionSecret`, `cryptoKey` |
| `eval-of-request-input` | New (NodeGoat A1) | Taint rule: `req.body`/`query`/`params` reaching `eval`, `new Function`, `setTimeout(string)` |

`eval-of-request-input` targets the server-side JavaScript injection in `app/routes/contributions.js`. It is fixed: the three `eval(req.body.*)` calls now use `parseInt(value, 10)`. The rule's positive test case keeps it from regressing silently.

`.semgrepignore` restates Semgrep's defaults and excludes the rule fixtures, the intentionally noncompliant admission-test pods in `k8s/tests/`, and the vendored CSS and fonts in `app/assets/vendor/`. All vendored JavaScript was removed (first-party `ui.js`, an SVG chart and `login.js` replace it), and retire.js in the SCA workflow now checks `app/assets/` for known-vulnerable browser libraries, which Trivy cannot see.

**Current state:** the gate passes on `main`. Four Semgrep rules are excluded by rule id as documented false positives, each backed by a test of the real control (cookie `maxAge`, host-only cookie, Nunjucks forms with `_csrf`, `csrf-sync` instead of `csurf`); see [docs/security-exceptions.md](docs/security-exceptions.md). Every other finding blocks, per the midterm policy.

## Lab 5: SCA and SBOM

`sca.yml` follows my-app with three changes. Trivy v0.74.0 is downloaded directly and checked against a pinned SHA-256 (my-app's commit-pinned install script depended on an unauthenticated release lookup that started failing). The gate follows the midterm standard and fails on **any** vulnerability at **any** severity, including UNKNOWN and unfixed findings, in production and dev dependencies. And retire.js 5.7.0 scans `app/assets/` for known-vulnerable browser libraries, because Trivy reads manifests only and had never seen the vendored jQuery 1.10.2, Bootstrap 3.0.0 JavaScript and Morris/Raphael. The CycloneDX SBOM (`sbom.json`, dev dependencies included) is uploaded as an artifact retained for 90 days.

Dependabot proposes weekly updates for npm, GitHub Actions and, new here, Docker base images and the MongoDB image in Compose. `scripts/check-image-pins.sh` (IaC Policy) fails any MongoDB update PR until CI, the container test, Kubernetes and the EX-01 scan all use the same digest, and fails any tool image (Semgrep, Hadolint, Checkov, ZAP) that a workflow or script runs without a digest.

**Current state:** NodeGoat's 2016-era dependency set was upgraded or replaced (`marked` 18, `mongodb` driver 7, Nunjucks for `swig`, Node's built-in scrypt for `bcrypt-nodejs`, `csrf-sync` for `csurf`, helmet), and the gate passes on `main`. Express stays on 4.x: the Express 5 Dependabot PR failed the A1 regression test because of the changed query parser, and is deferred.

## Lab 6: container security

| Upstream | This repo |
|---|---|
| `node:12-alpine` (EOL), copies the entire repo, `npm install` | Chainguard `node:latest-dev` deps stage with `npm ci --omit=dev --ignore-scripts`; Chainguard `node:latest` runtime (Wolfi, Cosign-verified in CI). Earlier: distroless Debian 12 → 13, then off Debian because Debian 13 had 56 OS CVEs with no fix available |
| Named user `node` | Numeric `USER 65532` (avoids Hadolint DL3066, as in my-app) |
| No `CMD`; dev defaults | `NODE_ENV=production`, so missing secrets stop the container |
| Whole build context | Explicit `COPY` of `server.js`, `app/`, `config/`, `artifacts/db-reset.js`; `.dockerignore` drops tests, infra, policy, CI, secrets |

Hadolint reports no findings on this Dockerfile. The `hadolint/hadolint` and `semgrep/semgrep` images are referenced by tag, not digest, as in my-app; pinning them is planned.

The runtime follows the newest Node.js release (Chainguard's free `node:latest`; `node-lts` needs a paid account), and CI tests on the same major (Node.js 26). `setup-node`'s `current` alias is not used because it once resolved to a v27 alpha, so the CI version is bumped together with the base image. Node 22 was used until the 2016-era dependencies were upgraded or replaced; the CI smoke test and the container start-up test check the app on the new runtime.

`docker-compose.yml` is hardened for the EC2 target:

- MongoDB is on an `internal: true` network with no published port. It requires authentication; the app uses its own account limited to `readWrite` on `nodegoat` (created by `mongo-init/` on first start), and server-side JavaScript is off (`--noscripting`).
- The app serves HTTPS only, with the key and certificate mounted read-only, and binds to `127.0.0.1:4000` (reach it over an SSM tunnel).
- App and MongoDB containers: non-root (65532 and 999), `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, CPU/memory limits.
- Distroless has no shell, so upstream's `sh -c "until nc …"` loop is replaced by a MongoDB healthcheck and a one-shot `seed` service.
- Secrets come from `.env`, and Compose refuses to start without them.

`container-security.yml` started as my-app's workflow and has been extended:

- Before building, it verifies the Chainguard base images' Cosign signatures against Chainguard's release workflow identity.
- It starts the built image under the same restrictions as Compose and Kubernetes (non-root, read-only root filesystem, no capabilities, no privilege escalation) and checks that it serves `/login` over HTTPS.
- Trivy blocks at every severity, for the built image and again for the image that is published.
- On `main` (or a manual run), a `release-gate` job first waits for the other required checks on the same commit (`build-test`, `Semgrep SAST`, `sca`, `Gitleaks`, `Enforce Action SHA Pins` and the IaC Policy check) and stops unless all passed.
- `publish-sign` then rebuilds and rescans the image, pushes `ghcr.io/<owner>/<repo>:<sha>`, resolves the immutable digest, signs it with Cosign keyless (GitHub OIDC), and attaches a GitHub build-provenance attestation and a signed CycloneDX SBOM attestation.
- A separate `verify` job checks `gh attestation verify --signer-workflow`, `cosign verify` and `cosign verify-attestation` against the exact workflow identity on `refs/heads/main`.
- `release-evidence` publishes a permanent GitHub Release for each image, and `deploy` sends the verified digest to the EC2 host (see [Release, deployment and runtime monitoring](#release-deployment-and-runtime-monitoring)).

MongoDB runs `mongo:8.0` (4.4 was end-of-life; possible once the driver was ported to 7.x). Its image is scanned on every run but does not block: see exception EX-01 in [docs/security-exceptions.md](docs/security-exceptions.md).

**Current state:** the application image and the published image have no findings at any severity, so images are published, signed, verified and deployed from `main`. The only exception is the third-party MongoDB image (EX-01).

## Lab 7: infrastructure and policy as code

- `infra/`: an S3 bucket for pipeline evidence (scan reports, SBOMs, provenance; threat T8), with the Lab 7 baseline: public access blocked, `BucketOwnerEnforced`, versioning, `aws:kms` with bucket key, lifecycle cleanup, `Project`/`Owner` default tags. The same bucket holds the Terraform state (S3 backend, `backend.hcl`, lockfile locking). It also defines the EC2 deployment target: a dedicated VPC, a host with no inbound rules and no SSH key, IMDSv2, the `nodegoat-deploy` SSM document and the GitHub deploy role (OIDC, `production` environment only), plus Falco and CloudWatch Logs (KMS-encrypted). Every Checkov skip carries its reason inline; the host's public IP is exception EX-02 in [docs/security-exceptions.md](docs/security-exceptions.md).
- `infra/policy.rego`: every S3 bucket create/update needs a nonempty `Project` tag, set directly or through `default_tags`. Covered by 5 OPA unit tests.
- `infra/ec2_policy.rego`: the EC2 host must require IMDSv2 with hop limit 1, encrypt its root volume, have no SSH key pair, and have no inbound security-group rules. Covered by 14 OPA unit tests.
- `policy/compose/compose.rego`: the midterm gate-4 rules for Compose: no privileged containers, no host networking, no published database ports, ports bound to loopback only, no Docker socket mounts, and app services must be read-only, drop ALL capabilities, set `no-new-privileges` and run as non-root. Covered by 6 tests. Upstream's compose file fails 5 of these rules.
- `iac-policy.yml`: `static` job (MongoDB digest-pin check, fmt, validate, Checkov, `opa test`, checksum-verified Conftest, `conftest verify`/`test`, known-bad manifests must fail) on PRs and `main`. The `plan` job (Terraform plan, `terraform show -json`, `opa eval --fail-defined` for the `s3` and `ec2` policies) runs only on `main`, in the `infra-plan` environment, with the read-only `nodegoat-github-plan` role (`infra/plan.tf`); it fails if `AWS_PLAN_ROLE_ARN` is unset. OPA checks every resource in the plan, unchanged ones included.

As in Lab 7, CI never runs `apply` or `destroy`. Provisioning is a manual step from CloudShell as the IAM administrator user ([docs/deployment.md](docs/deployment.md)).

## Lab 8: Kubernetes

Manifests for the local kind cluster, in `k8s/`:

- `namespace.yaml`: Restricted Pod Security (enforce, audit, warn), pinned to v1.34.
- `deployment.yaml`, `seed-job.yaml`, `mongo.yaml`: non-root, seccomp `RuntimeDefault`, `allowPrivilegeEscalation: false`, drop ALL, read-only root filesystem, CPU/memory limits, no service-account token, ClusterIP services only. Images are pinned by digest (the signed release-209.1 image and MongoDB 8.0).
- `policy.yaml`: Kyverno `require-resource-limits` (from my-app), `require-approved-images-by-digest` and `verify-nodegoat-image-signature` (keyless Sigstore signature from the release workflow on `main`), scoped to `nodegoat`.
- `deployment-invalid.yaml` and `tests/`: known-bad manifests (no limits, privileged, tag-only image, unapproved registry). CI asserts Conftest rejects each one; the cluster rejects them at admission.
- `policy/k8s/k8s.rego`: the same rules checked in CI before anything reaches a cluster, including the image rule (10 tests).
- `monitoring/falco/kind-values.yaml`: Falco for the cluster, in its own privileged namespace.

Windows runbook (cluster, Kyverno, cosign check, secrets, deploy, rejection tests, Falco): [docs/kubernetes.md](docs/kubernetes.md).

## Release, deployment and runtime monitoring

- **Release evidence** ([docs/release-evidence.md](docs/release-evidence.md)): every published image carries a signed CycloneDX image SBOM, SLSA build provenance and a Cosign signature. The `release-evidence` job re-verifies all three, then attaches them, the SBOM vulnerability scan and a summary to a permanent GitHub Release named `release-<run>.<attempt>`.
- **EC2 deployment** ([docs/deployment.md](docs/deployment.md)): the `deploy` job (`production` environment, `main` only) assumes a role that can send one SSM document, with one digest parameter, to one instance. The host verifies the Cosign signature again, reads secrets from Secrets Manager into tmpfs, starts Compose by digest and checks that the running image is the verified digest. The host has no SSH key and no inbound rules; the app is reached over an SSM tunnel. The job warns and skips if the host is stopped.
- **Runtime monitoring** ([docs/runtime-monitoring.md](docs/runtime-monitoring.md)): Falco (modern eBPF) on the host with the default rules plus a NodeGoat rule for unexpected processes in the app container, alerts shipped to a KMS-encrypted CloudWatch log group, and a deploy precondition that refuses to deploy while Falco is not running.
- **Security exceptions** ([docs/security-exceptions.md](docs/security-exceptions.md)): EX-01 (third-party MongoDB image scanned but non-blocking) and EX-02 (EC2 public IP), each with compensating controls and a review date.

## Application fixes

Each fix has a regression check that runs in CI (unit tests and [scripts/smoke-test.sh](scripts/smoke-test.sh)).

| Risk | Fix |
|---|---|
| A1 injection | `eval(req.body.*)` replaced by `parseInt` (found by the custom Semgrep rule); `$where` removed and inputs validated; MongoDB runs with `--noscripting`; control characters stripped from logged values |
| A2 broken authentication | Salted scrypt password hashes ([app/password.js](app/password.js)); one login error message for unknown user and wrong password; new session ID at login |
| A3 XSS | Nunjucks with autoescape replaces the abandoned `swig`; Markdown is escaped and unsafe links refused ([app/markdown.js](app/markdown.js)) |
| A4 broken object-level authorization | Other users' allocations return 403 |
| A5 security misconfiguration | helmet headers including a CSP without inline scripts; hardened session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, idle expiry, generic name) |
| A6 sensitive data exposure | HTTPS only (the app will not start without a certificate); SSN, date of birth and bank details encrypted at rest with AES-256-GCM ([app/field-crypto.js](app/field-crypto.js)) |
| A7 missing function-level access control | `/benefits` is admin-only |
| A8 CSRF | `csrf-sync` token on every POST, including login; logout is a POST |
| A9 vulnerable components | Dependencies upgraded or replaced; all vendored browser JavaScript removed |
| A10 unvalidated redirects | `/learn` ignores the `url` parameter |
| Also | SSRF in `/research` (no fetching of user-supplied URLs); ReDoS in a backtracking validation regex |

---

## Running locally

```bash
cp .env.example .env        # fill in SESSION_SECRET, CRYPTO_KEY and the MONGO_* values (see the comments in the file)
scripts/dev-cert.sh         # throwaway self-signed TLS certificate in artifacts/cert (git-ignored)
docker compose up --build   # https://localhost:4000, accept the self-signed certificate warning (seed users: see docs/NODEGOAT-UPSTREAM-README.md)
pre-commit install          # Gitleaks hook (also run by `npm install` via the prepare script; Git does not copy hooks on clone)
```

## Repository settings

1. **Ruleset `main protection`:** pull requests are required and the branch must be up to date before merging. The required status checks are `build-test`, `Semgrep SAST`, `Enforce Action SHA Pins`, `Gitleaks`, `sca`, `container-security` and `Terraform, Checkov, OPA and Conftest`. There are no bypass actors, so administrators are covered, and deleting the branch or force-pushing is blocked. Under the solo-student exception, approvals are not required. The `Release Gate` job repeats the required-check test on the exact commit before anything is published.
2. **Variables** (Settings → Secrets and variables → Actions → Variables): `AWS_DEPLOY_ROLE_ARN` and `DEPLOY_INSTANCE_ID` from `terraform output` (see [docs/deployment.md](docs/deployment.md)); `AWS_PLAN_ROLE_ARN` from `terraform output -raw github_plan_role_arn` (required: the plan job on `main` fails without it). The deploy job prints the OIDC subject it presents; it includes numeric owner and repository IDs.
3. **Environment:** set the `production` environment's deployment branches to `main` (Settings → Environments). The AWS deploy role trusts only that environment.
4. **Packages:** confirm the GHCR package is linked to this repository.

## Evidence

- [evidence/policy-tests-local.txt](evidence/policy-tests-local.txt): OPA and Conftest unit tests, the hardened manifests passing, and the upstream compose file and invalid deployment being rejected (run locally with OPA 1.10.1 / Conftest 0.62.0)
- GitHub Releases (`release-<run>.<attempt>`): signed SBOM, provenance and verification output for each published image
- GitHub Actions run history for everything else
- [docs/threat-model.md](docs/threat-model.md): STRIDE threat model T1–T12, trust boundaries, security requirements SR-1 to SR-11, evidence and residual risk
- [docs/postmortem-2026-12-06-db-password-in-log.md](docs/postmortem-2026-12-06-db-password-in-log.md): blameless postmortem for the MongoDB password found in the startup log (fixed in #53)

## AI use disclosure

I used Claude to port the controls from my-app and Lab 7 to NodeGoat, write the new policies, tests and documentation, and run the locally available checks (Gitleaks, Hadolint, OPA, Conftest, Node unit tests). Semgrep, Trivy, Terraform, Checkov and Docker builds could not run in that environment; their first results come from GitHub Actions.
