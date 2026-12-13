# Postmortem: MongoDB app password written to the startup log

Blameless postmortem | Ronald Montgomery | written 2026-12-13

| | |
|---|---|
| **Severity** | Medium: a credential exposed in logs on a private host; synthetic data only; no evidence of use |
| **Exposure window** | 2026-11-28 (PR #39, MongoDB authentication) to 2026-12-06 (release-256.1) |
| **Detected** | 2026-12-06, while fixing a finding from an independent scan (reposcan, Checkov CKV_K8S_35) |
| **Fixed** | 2026-12-06, PR #53, red run [47709907528](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/47709907528), green run [47710631436](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/47710631436), release-256.1 deployed by run [47711034256](https://github.com/RonaldMontgomery/nodegoat-devsecops/actions/runs/47711034256) |
| **Status** | Fixed; password rotation still open |

## Summary

On every start, the application printed its effective configuration ("Current Config") to
standard output. `config/config.js` replaced `cookieSecret` and `cryptoKey` with `[REDACTED]`,
but printed `db`, the MongoDB connection URI, in full. Since PR #39 (Nov 28) that URI has
contained the least-privilege app account's password (`mongodb://nodegoat_app:<password>@…`).
The password was therefore written to the container log on the EC2 host on every deploy and
restart for eight days.

## Impact

- **Who could read it:** anyone able to read Docker container logs on the EC2 host. The host
  has no inbound ports and no SSH key; access is only through AWS Systems Manager with an
  MFA-protected admin user. Container logs stay on the host in Docker's default log files; the CloudWatch agent ships only Falco's events (`infra/monitoring.tf`).
- **What it unlocks:** `readWrite` on the `nodegoat` database only, which holds synthetic data,
  on a MongoDB that is reachable only from the app's internal Docker network.
- **Evidence of use:** none found. No external party had access to the host's logs.
- **CI:** GitHub Actions masked the value as `***` in CI logs, so it never appeared in public
  run logs.

## Timeline (all 2026)

| When | What |
|---|---|
| Nov 28 06:40 MST | PR #39 merged: MongoDB authentication, app account, password inside `MONGODB_URI` |
| Nov 28 – Dec 6 | Every deploy and restart logs the URI with the password |
| Dec 6 (afternoon) | reposcan (TruffleHog, Semgrep, Checkov, zizmor, poutine, Trivy) run on the whole repository: 70 findings |
| Dec 6 | While adding `*_FILE` secret support for Checkov CKV_K8S_35, a new unit test checks the startup log with a realistic URI: it fails, showing the password in stdout (CI #250, run 47709907528) |
| Dec 6 | Fix pushed in the same PR: the log masks the URI password; all eight required checks green (run 47710631436) |
| Dec 6 | PR #53 merged; release-256.1 built, signed, verified and deployed (run 47711034256); masked log live |

## Root cause

1. **Redaction by allow-list of key names.** The log redacted the keys known to be secrets
   (`cookieSecret`, `cryptoKey`). The `db` key was not a secret when the redaction was written;
   it became one when PR #39 put a password inside it. Nothing tied "this value now contains a
   credential" to "this value is logged".
2. **A test that could not fail.** The existing test "startup config log never prints secret
   values" set `SESSION_SECRET` and `CRYPTO_KEY` but no `MONGODB_URI` with a password, so it
   passed whatever the code did with the URI. This is threat T12: a control reporting success
   without doing its job (the tenth case recorded).
3. **Masking hid the symptom.** GitHub Actions masked the URI in CI logs, so reading the CI
   output never showed the problem. The host's logs have no masking.

## What went well

- A second tool with different assumptions (Checkov on the Kubernetes manifests, via reposcan)
  led to the code path where the test was written.
- The red-then-green method made the defect visible as a failing test before any fix, and the
  normal pipeline shipped the fix the same day with no bypass.
- Least privilege limited the blast radius: the leaked account could not reach other databases,
  and the database could not be reached from outside the host.

## Action items

| # | Action | Status |
|---|---|---|
| 1 | Mask the password in any logged URI (`user:[REDACTED]@host`) | Done (PR #53) |
| 2 | Unit test with a password-bearing URI that fails if the password reaches stdout | Done (PR #53) |
| 3 | Rotate the `nodegoat_app` password in Secrets Manager and MongoDB, then redeploy | Open (after Dec 16, or retired by teardown) |
| 4 | Review rule: when a change adds a credential to an existing value, check everywhere that value is logged or printed | Adopted (recorded here) |
| 5 | Ship container logs to CloudWatch with an alarm on credential patterns, so a recurrence is detected rather than found | Future (SAMM Incident Management) |
