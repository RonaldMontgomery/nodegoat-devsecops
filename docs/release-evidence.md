# SBOM, provenance and release evidence

Threat T8 (a release must be traceable to its source) and the final rubric's "SBOM and
provenance artifacts". Workflow: [container-security.yml](../.github/workflows/container-security.yml).

| Artifact | Produced by | Signed / stored | Verified by |
|---|---|---|---|
| **Image SBOM** (CycloneDX: OS and Node packages in the published image) | `publish-sign`: `trivy image --format cyclonedx` on the pushed digest | Keyless Cosign **in-toto attestation** on the digest (`cosign attest --type cyclonedx`), logged in Rekor, stored in GHCR next to the image | `verify` job (`cosign verify-attestation`); again by `release-evidence` |
| **SLSA build provenance** (commit, workflow, run) | `publish-sign`: `actions/attest-build-provenance` | Sigstore bundle in GHCR and GitHub's attestation store | `verify` job (`gh attestation verify`, and `cosign verify-attestation --type slsaprovenance1` as the host does); again by `release-evidence`; **on the EC2 host before every deploy** |
| **Image signature** | `publish-sign`: `cosign sign` | Rekor + GHCR | `verify` job, and the EC2 host before every deploy |
| **Source SBOM** (CycloneDX, including dev dependencies) | `sca.yml`: `trivy fs --format cyclonedx` | Workflow artifact, 90 days | — |
| **GitHub Release** `release-<run>.<attempt>` | `release-evidence` job after `verify` | Permanent; one per published image | Every attached file was produced by a verification step |

## What each release contains

- `sbom.cdx.json`: the image SBOM, **extracted from its signed attestation** (not regenerated), and `sbom-attestation.json`, the signed envelope.
- `provenance.sigstore.jsonl` and `provenance-verification.json`: the SLSA provenance bundle and its verification result.
- `cosign-signature-verification.json`: signature verification with the signing certificate and Rekor entry.
- `vulnerability-scan.txt` / `.json`: Trivy scan of the SBOM at every severity (the job fails, and no release is created, if anything is found).
- `release.json`: image, digest, commit, workflow run, signer identity, number of SBOM components.

## Verify a release yourself

```bash
IMAGE=ghcr.io/ronaldmontgomery/nodegoat-devsecops@sha256:<digest from release.json>
ID=https://github.com/RonaldMontgomery/nodegoat-devsecops/.github/workflows/container-security.yml@refs/heads/main
cosign verify "$IMAGE" --certificate-identity "$ID" --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation "$IMAGE" --type cyclonedx --certificate-identity "$ID" --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --repo RonaldMontgomery/nodegoat-devsecops
```
