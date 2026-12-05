#!/usr/bin/env bash
# Runs on the EC2 host, sent by the nodegoat-deploy SSM document (infra/deploy.tf).
# Deploys exactly one image digest, and only if this host can verify its signature and
# its SLSA build provenance (built by container-security.yml from this repository's main).
#
# Usage: deploy-host.sh sha256:<64 hex>
set -euo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:/snap/bin"

DIGEST="${1:-}"
if [[ ! "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "usage: deploy-host.sh sha256:<64 hex digits>" >&2
  exit 2
fi

REPO="ghcr.io/ronaldmontgomery/nodegoat-devsecops"
REF="${REPO}@${DIGEST}"
IDENTITY="https://github.com/RonaldMontgomery/nodegoat-devsecops/.github/workflows/container-security.yml@refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"
REGION="us-east-1"
APP_DIR="/opt/nodegoat"
RUN_DIR="/run/nodegoat" # tmpfs: secrets are never written to the disk
APP_GID=65532           # the app containers run as 65532:65532

echo "== Runtime monitoring"
# Requirement SR-10: do not run the app on a host whose runtime detection is down.
if ! systemctl is-active --quiet falco-modern-bpf.service; then
  echo "Falco is not running on this host; refusing to deploy (run the nodegoat-falco-setup document)" >&2
  exit 1
fi
echo "Falco active"

echo "== Verifying the signature of ${REF}"
cosign verify "$REF" --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" > /dev/null
echo "Signature verified: signed by container-security.yml on main"

echo "== Verifying the SLSA build provenance of ${REF}"
# Same identity as the signature: the provenance must come from this repository's
# release workflow on main. Token-free (attestation pushed to the registry).
provenance="$(cosign verify-attestation "$REF" --type slsaprovenance1 \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER")"
commit="$(printf '%s\n' "$provenance" | head -n 1 | python3 -c '
import base64, json, sys
env = json.loads(sys.stdin.read())
payload = env.get("payload") or env.get("dsseEnvelope", {}).get("payload", "")
stmt = json.loads(base64.b64decode(payload))
deps = stmt["predicate"]["buildDefinition"]["resolvedDependencies"]
print(next(d["digest"]["gitCommit"] for d in deps if "gitCommit" in d.get("digest", {})))
' 2>/dev/null || echo "unknown")"
echo "Provenance verified: built by container-security.yml on main from commit ${commit}"

echo "== Pulling by digest"
docker pull --quiet "$REF"
# docker-compose.yml runs nodegoat:local; point it at the verified digest.
docker tag "$REF" nodegoat:local

echo "== Reading secrets from Secrets Manager"
secret() {
  aws secretsmanager get-secret-value --region "$REGION" --secret-id "$1" \
    --query SecretString --output text
}
umask 077
install -d -m 0700 "$RUN_DIR"
install -d -m 0750 -g "$APP_GID" "$RUN_DIR/cert"
session_secret="$(secret nodegoat/session-secret)"
crypto_key="$(secret nodegoat/crypto-key)"
tls="$(secret nodegoat/tls)"
mongo="$(secret nodegoat/mongo)"
if ! jq -e '[.root_username, .root_password, .app_username, .app_password]
            | all(type == "string" and length > 0)' <<< "$mongo" > /dev/null; then
  echo "nodegoat/mongo must hold root_username, root_password, app_username, app_password" >&2
  exit 1
fi
{
  printf 'SESSION_SECRET=%s\nCRYPTO_KEY=%s\n' "$session_secret" "$crypto_key"
  jq -r '"MONGO_ROOT_USERNAME=\(.root_username)",
         "MONGO_ROOT_PASSWORD=\(.root_password)",
         "MONGO_APP_USERNAME=\(.app_username)",
         "MONGO_APP_PASSWORD=\(.app_password)"' <<< "$mongo"
} > "$RUN_DIR/app.env"
jq -r .key <<< "$tls" > "$RUN_DIR/cert/tls.key"
jq -r .cert <<< "$tls" > "$RUN_DIR/cert/tls.crt"
unset session_secret crypto_key tls mongo
chgrp "$APP_GID" "$RUN_DIR/cert/tls.key" "$RUN_DIR/cert/tls.crt"
chmod 0440 "$RUN_DIR/cert/tls.key" "$RUN_DIR/cert/tls.crt"
echo "Secrets written to ${RUN_DIR} (tmpfs)"

# docker-compose.yml mounts ./artifacts/cert; keep the real files on tmpfs.
install -d -m 0755 "$APP_DIR/artifacts"
ln -sfn "$RUN_DIR/cert" "$APP_DIR/artifacts/cert"

# Every compose command interpolates the file, so every one needs the secrets env file.
compose() { docker compose --env-file "$RUN_DIR/app.env" "$@"; }

echo "== Starting the stack"
cd "$APP_DIR"
compose up --detach --no-build --remove-orphans

echo "== Health check (HTTPS, trusting only this deployment's certificate)"
healthy=0
for _ in $(seq 1 45); do
  if curl --fail --silent --output /dev/null --max-time 5 \
    --cacert "$RUN_DIR/cert/tls.crt" https://localhost:4000/login; then
    healthy=1
    break
  fi
  sleep 2
done
if [[ "$healthy" != 1 ]]; then
  echo "NodeGoat did not answer on https://localhost:4000/login" >&2
  compose ps --all >&2
  compose logs --tail 40 seed web >&2
  exit 1
fi

want="$(docker image inspect --format '{{.Id}}' "$REF")"
web_id="$(compose ps --quiet web)"
if [[ -z "$web_id" ]]; then
  echo "No running web container" >&2
  exit 1
fi
got="$(docker inspect --format '{{.Image}}' "$web_id")"
if [[ "$want" != "$got" ]]; then
  echo "Running image ${got} is not the verified image ${want}" >&2
  exit 1
fi

docker image prune --force > /dev/null
echo "DEPLOYED ${REF}"
