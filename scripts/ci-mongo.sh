#!/usr/bin/env bash
# Starts MongoDB for CI the way it runs in production (docker-compose.yml): authentication
# on, an application account limited to readWrite on nodegoat, server-side JavaScript off.
# Throwaway credentials per run. Exports MONGODB_URI (application account) to later steps.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="mongo:8.0@sha256:479e85ced54ffb8a40dade1dcde2da2a9ae858515b9415e9cc54bfb8f0575d01"
root_pw="$(openssl rand -hex 24)"
app_pw="$(openssl rand -hex 24)"
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  echo "::add-mask::${root_pw}"
  echo "::add-mask::${app_pw}"
fi

docker run -d --name mongo -p 127.0.0.1:27017:27017 \
  --user 999:999 --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD="${root_pw}" \
  -e MONGO_INITDB_DATABASE=nodegoat \
  -e MONGO_APP_USERNAME=nodegoat_app -e MONGO_APP_PASSWORD="${app_pw}" \
  -v "${PWD}/mongo-init:/docker-entrypoint-initdb.d:ro" \
  "${IMAGE}" mongod --wiredTigerCacheSizeGB 0.25 --noscripting > /dev/null

# The image first runs a temporary mongod for initialisation, then restarts it with
# authentication; wait for the restart and for the application account to log in.
uri="mongodb://nodegoat_app:${app_pw}@127.0.0.1:27017/nodegoat"
for _ in $(seq 1 60); do
  if docker logs mongo 2>&1 | grep -q "MongoDB init process complete" \
     && docker exec mongo mongosh --quiet "${uri}" --eval "db.runCommand({ ping: 1 }).ok" 2>/dev/null | grep -q 1; then
    echo "MongoDB ready: authentication on, server-side JavaScript off, app account nodegoat_app"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      echo "MONGODB_URI=${uri}" >> "$GITHUB_ENV"
    else
      echo "export MONGODB_URI='${uri}'"
    fi
    exit 0
  fi
  sleep 2
done
docker logs mongo | tail -40
echo "MongoDB did not become ready" >&2
exit 1
