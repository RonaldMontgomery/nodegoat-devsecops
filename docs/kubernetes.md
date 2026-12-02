# Kubernetes: local admission control and runtime detection

This covers the "Local admission" and Kubernetes runtime-monitoring parts of the midterm plan.
It runs on a disposable local **kind** cluster on Windows (Docker Desktop), the same tooling as Lab 8.
AWS EC2 stays the production target ([deployment.md](deployment.md)). This cluster only
demonstrates that the cluster itself refuses unsafe workloads, and that Falco watches them.

## Controls

| Layer | Control | Where | Rejects |
|---|---|---|---|
| CI (before the cluster) | Conftest `policy/k8s` (+ `opa test`) | `iac-policy.yml` | privileged, privilege escalation, capabilities not dropped, root, no limits, host namespaces, NodePort/LoadBalancer, **unapproved or tag-only images** |
| Admission (built in) | Restricted Pod Security, pinned v1.34 | `k8s/namespace.yaml` | privileged, root, added capabilities, host paths and namespaces, no seccomp |
| Admission (webhook) | Kyverno `require-resource-limits` | `k8s/policy.yaml` | containers without CPU and memory limits |
| Admission (webhook) | Kyverno `require-approved-images-by-digest` | `k8s/policy.yaml` | images that are not `ghcr.io/ronaldmontgomery/nodegoat-devsecops@sha256:…` or `mongo:<version>@sha256:…` |
| Admission (webhook) | Kyverno `verify-nodegoat-image-signature` | `k8s/policy.yaml` | images from our repository without a Sigstore signature from `container-security.yml` on `main` |
| Supply chain (manual) | `cosign verify` of the digest before applying | step 4 below | the same, checked by hand before deploying |
| Runtime | Falco (modern eBPF) with the NodeGoat rule | `monitoring/falco/kind-values.yaml` | detects shells and unexpected processes in the app pods |

The Conftest image rule and the Kyverno image policy enforce the same regular expression, so a
manifest that passes CI passes admission. Each test pod in `k8s/tests/` is also checked in CI:
Conftest must reject every one.

**Design decision: Kyverno instead of Gatekeeper.** The midterm plan named OPA Gatekeeper for
admission. The repository already ran Kyverno since Lab 8 (`require-resource-limits`), and two
admission controllers on one cluster would add no control, only overlap. OPA/Rego is still the
CI layer (Conftest), so both engines from the plan are used, each where it already ran.

**Signatures at admission.** `verify-nodegoat-image-signature` makes Kyverno check the keyless
Sigstore signature of every image from our repository, with the same signer identity the EC2
host and CI use. Kyverno contacts GHCR and the public Sigstore services (Rekor, TUF) from inside
the cluster, so the laptop needs internet access. The SLSA provenance is verified in CI and on
the EC2 host, not at admission.

## Runbook (Windows PowerShell)

Time: about 45 minutes the first time. Run every command from the repository root in
**PowerShell**, not Git Bash, unless the step says otherwise. Paste the outputs marked
**[evidence]** into the evidence log.

### 1. Tools

Docker Desktop must be running (WSL 2 backend). Then:

```powershell
winget install --id Kubernetes.kind -e
winget install --id Kubernetes.kubectl -e
winget install --id Helm.Helm -e
winget install --id Sigstore.Cosign -e
# Close and reopen PowerShell so the new PATH applies, then:
kind version; kubectl version --client; helm version --short; cosign version
```

`kind version` must be **v0.30.0 or newer**: its default node is Kubernetes v1.34, the version
the Pod Security labels are pinned to. If it is older: `winget upgrade --id Kubernetes.kind -e`.

### 2. Cluster

A new cluster, separate from the Lab 8 one:

```powershell
kind create cluster --name nodegoat
kubectl cluster-info --context kind-nodegoat
kubectl get nodes -o wide        # [evidence] node VERSION v1.34.x
```

### 3. Kyverno

```powershell
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm search repo kyverno/kyverno --versions | Select-Object -First 3
```

Pick the newest chart in that list (its APP VERSION must be 1.13 or later; the policies use the
per-rule `failureAction` field) and install exactly that version. Write the version down for the report:

```powershell
$KyvernoChart = "<CHART VERSION from the list>"
helm install kyverno kyverno/kyverno -n kyverno --create-namespace --version $KyvernoChart --wait
kubectl -n kyverno get pods      # all Running
```

### 4. Verify the image before using it

The manifests pin release-209.1. Verify the signature and SBOM attestation first:

```powershell
$Image = "ghcr.io/ronaldmontgomery/nodegoat-devsecops@sha256:660e6eac2d4844238bdd11f0b9aab2dbffb0e58a9876d727bba20f022067994b"
$Id = "https://github.com/RonaldMontgomery/nodegoat-devsecops/.github/workflows/container-security.yml@refs/heads/main"
$Issuer = "https://token.actions.githubusercontent.com"
cosign verify $Image --certificate-identity $Id --certificate-oidc-issuer $Issuer | Out-Null; "signature exit: $LASTEXITCODE"
cosign verify-attestation $Image --type cyclonedx --certificate-identity $Id --certificate-oidc-issuer $Issuer | Out-Null; "sbom exit: $LASTEXITCODE"
```

Both must print `exit: 0` **[evidence]**. If a later release replaces 209.1, change the digest in
`k8s/deployment.yaml` and `k8s/seed-job.yaml` only after this check passes.

### 5. Namespace, policies, secrets

```powershell
kubectl apply -f k8s/namespace.yaml -f k8s/policy.yaml
kubectl get clusterpolicy          # [evidence] all three READY True

# Random values: a helper that uses the OS cryptographic generator.
function New-Hex([int]$Bytes = 32) {
  $b = New-Object byte[] $Bytes
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  -join ($b | ForEach-Object { $_.ToString("x2") })
}
$RootPw = New-Hex 24; $AppPw = New-Hex 24

kubectl -n nodegoat create secret generic nodegoat-mongo `
  --from-literal=root-username=root --from-literal=root-password=$RootPw `
  --from-literal=app-username=nodegoat_app --from-literal=app-password=$AppPw
kubectl -n nodegoat create secret generic nodegoat-secrets `
  --from-literal=MONGODB_URI="mongodb://nodegoat_app:$AppPw@mongo.nodegoat.svc.cluster.local:27017/nodegoat" `
  --from-literal=SESSION_SECRET=$(New-Hex 32) --from-literal=CRYPTO_KEY=$(New-Hex 32)
kubectl -n nodegoat create configmap mongo-init --from-file=mongo-init/
Remove-Variable RootPw, AppPw
```

TLS certificate (the one step that uses Git Bash, because the script needs openssl):

```powershell
& "C:\Program Files\Git\bin\bash.exe" scripts/dev-cert.sh
kubectl -n nodegoat create secret tls nodegoat-tls --cert=artifacts/cert/tls.crt --key=artifacts/cert/tls.key
```

None of these values are committed; `artifacts/` is git-ignored.

### 6. Deploy

```powershell
kubectl apply -f k8s/mongo.yaml
kubectl -n nodegoat rollout status deploy/mongo --timeout=180s
kubectl apply -f k8s/seed-job.yaml
kubectl -n nodegoat wait --for=condition=complete job/nodegoat-seed --timeout=180s
kubectl apply -f k8s/deployment.yaml
kubectl -n nodegoat rollout status deploy/nodegoat --timeout=180s
kubectl -n nodegoat get pods -o wide                       # [evidence]
kubectl -n nodegoat get pods -o jsonpath="{range .items[*]}{.metadata.name}{'  '}{.status.containerStatuses[0].imageID}{'\n'}{end}"   # [evidence] running digests
kubectl -n nodegoat port-forward svc/nodegoat 4000:4000
```

Open https://localhost:4000 (accept the self-signed certificate) and log in with a seed user.
Screenshot the dashboard with the portfolio chart **[evidence]**. Stop the port-forward with Ctrl+C.

### 7. Admission rejections [evidence for each]

Each command must **fail**. Copy the full error text.

```powershell
# a) Restricted Pod Security: privileged container
kubectl apply -f k8s/tests/privileged-pod.yaml
#    expected: ... violates PodSecurity "restricted:v1.34": privileged ...

# b) Kyverno: image by tag
kubectl apply -f k8s/tests/tag-only-pod.yaml
#    expected: admission webhook "validate.kyverno.svc-fail" denied the request ...
#              require-approved-images-by-digest ...

# c) Kyverno: unapproved registry (pinned, but not ours)
kubectl apply -f k8s/tests/unapproved-registry-pod.yaml
#    expected: same policy, denied

# d) Kyverno: no limits and an unpinned local image (both policies)
kubectl apply -f k8s/deployment-invalid.yaml
#    expected: denied by require-resource-limits and require-approved-images-by-digest

# e) Kyverno: our repository, pinned by digest, but NOT signed by the release workflow.
#    `cosign tree` lists the artifacts stored next to the image (signature, SBOM and
#    provenance attestations). Each has its own digest in our repository and none is signed,
#    so it passes the registry/digest policy and must fail the signature policy.
cosign tree $Image
$Unsigned = "ghcr.io/ronaldmontgomery/nodegoat-devsecops@<one sha256:... digest listed by cosign tree>"
@"
apiVersion: v1
kind: Pod
metadata:
  name: test-unsigned
  namespace: nodegoat
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: $Unsigned
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "100m"
          memory: "64Mi"
"@ | kubectl apply --dry-run=server -f -
#    expected: denied by verify-nodegoat-image-signature (no matching signatures)

kubectl -n nodegoat get pods       # [evidence] still only mongo and nodegoat (and the finished seed job)
```

Kyverno denies the Deployment in (d) because it auto-generates Deployment/Job rules from Pod rules.
`--dry-run=server` in (e) runs full admission without creating anything.

The signed app pods in step 6 are themselves the positive test for the signature policy: they
were admitted only after Kyverno verified the signature. Show it:

```powershell
kubectl get policyreport -n nodegoat -o wide     # [evidence] verify-nodegoat-image-signature: pass
```

**If the signed app pods are rejected** with "no signatures found" or a bundle error: this
Kyverno version cannot read the signature format cosign v3 writes. Record the error
**[evidence]**, change `failureAction: Enforce` to `Audit` in the third policy, re-apply, and
note it as a known limitation (signatures stay verified by hand in step 4, in CI and on EC2).

Optional, to show the CI layer catches the same files before any cluster sees them
(needs `conftest` on PATH): `conftest test --policy policy/k8s --namespace k8s k8s/tests/tag-only-pod.yaml`.

### 8. Falco

Falco needs host privileges, so it runs in its own namespace, labelled `privileged`. The app
namespace stays Restricted.

```powershell
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm search repo falcosecurity/falco --versions | Select-Object -First 3
$FalcoChart = "<CHART VERSION from the list>"
kubectl create namespace falco
kubectl label namespace falco pod-security.kubernetes.io/enforce=privileged
helm install falco falcosecurity/falco -n falco --version $FalcoChart -f monitoring/falco/kind-values.yaml --wait --timeout 10m
kubectl -n falco get pods                                  # Running, 2/2
kubectl -n falco logs ds/falco -c falco | Select-String "nodegoat_rules|modern|Opening"   # [evidence] driver and rules loaded
```

Detection test (the same trigger as on EC2: a shell in a container). The app image has no shell,
so use the MongoDB pod:

```powershell
kubectl -n nodegoat exec -it deploy/mongo -- sh -c "id; sleep 1"
Start-Sleep 5
kubectl -n falco logs ds/falco -c falco --since=2m | Select-String "Terminal shell"   # [evidence]
```

Expected: a JSON line with `"rule":"Terminal shell in container"`, `k8s.ns.name` nodegoat and the mongo pod name.

The custom rule *Unexpected process in NodeGoat app container* is loaded but has no safe manual
trigger: the app image contains only `node`, so there is nothing else to run. That is the point of
the rule; any other process means code execution.

**If Falco does not start** (`CrashLoopBackOff`, or the logs mention BTF or eBPF): the WSL 2 kernel
lacks what the modern eBPF probe needs. Run `wsl -d docker-desktop uname -r` and record the kernel
version and the error **[evidence]**. Runtime detection is then demonstrated on EC2 only
(evidence already collected 2026-11-28, [runtime-monitoring.md](runtime-monitoring.md)), and this
becomes a documented limitation of the local cluster. Do not switch Falco to a privileged kernel
module on the laptop for a demo.

### 9. Clean up

```powershell
kind delete cluster --name nodegoat
Remove-Item -Recurse artifacts/cert
```

Nothing in this runbook costs money or touches AWS.

## Evidence checklist

- [ ] Node version v1.34.x; Kyverno and Falco chart versions recorded
- [ ] `cosign verify` and `verify-attestation` exit 0 for the pinned digest
- [ ] All three ClusterPolicies Ready
- [ ] Pods running with the expected image digests; dashboard screenshot
- [ ] Rejection text for 7a (PSA), 7b, 7c (Kyverno image policy), 7d (both Kyverno policies), 7e (signature policy); policy report showing the signature check passed for the app
- [ ] Falco "Terminal shell in container" event, or the documented kernel limitation
