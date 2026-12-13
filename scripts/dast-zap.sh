#!/usr/bin/env bash
# DAST: OWASP ZAP baseline scan (spider + passive rules) of the running app, logged in
# as a seeded user, in CI. Expects MONGODB_URI (scripts/ci-mongo.sh) and ZAP_IMAGE
# (pinned by digest). Blocking policy, as for the other scanners: any WARN or FAIL
# fails the job; a rule may only be IGNOREd in .zap/rules.tsv with a written reason,
# listed in docs/security-exceptions.md.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${ZAP_IMAGE:?ZAP_IMAGE must be set (pinned by digest)}"
[[ "$ZAP_IMAGE" =~ @sha256:[0-9a-f]{64}$ ]] || { echo "ZAP_IMAGE must be pinned by digest" >&2; exit 2; }

PORT="${PORT:-4000}"
BASE="https://127.0.0.1:${PORT}"
TMP="${RUNNER_TEMP:-/tmp}"
WRK="${TMP}/zap"
OUT="${DAST_OUT:-${TMP}/dast}"
mkdir -p "$WRK" "$OUT"
chmod 0777 "$WRK" # the ZAP image runs as its own non-root user
cp .zap/rules.tsv "$WRK/rules.tsv"
cp .zap/hooks.py "$WRK/hooks.py"

bash scripts/dev-cert.sh "$TMP/dast-tls" > /dev/null
export TLS_KEY_FILE="$TMP/dast-tls/tls.key" TLS_CERT_FILE="$TMP/dast-tls/tls.crt"
export CURL_CA_BUNDLE="$TLS_CERT_FILE" NODE_ENV=production
SESSION_SECRET="$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')"
CRYPTO_KEY="$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')"
export SESSION_SECRET CRYPTO_KEY

node artifacts/db-reset.js > /dev/null
node server.js > "$OUT/nodegoat.log" 2>&1 &
APP_PID=$!
trap 'kill "$APP_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  curl --silent --output /dev/null "${BASE}/login" && break
  sleep 1
done

# Log in as user1 (CSRF token from the form) and hand the session cookie to ZAP, so the
# scan covers the authenticated pages, not just the login form.
JAR="$TMP/dast-cookies.txt"; BODY="$TMP/dast-body.html"; rm -f "$JAR"
curl --silent --cookie "$JAR" --cookie-jar "$JAR" --output "$BODY" "${BASE}/login"
csrf="$(sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p' "$BODY" | head -n 1)"
code="$(curl --silent --cookie "$JAR" --cookie-jar "$JAR" --output /dev/null --write-out '%{http_code}' \
  --data-urlencode "_csrf=${csrf}" --data-urlencode "userName=user1" --data-urlencode "password=User1_123" \
  "${BASE}/login")"
[ "$code" = "302" ] || { echo "DAST: login as user1 returned ${code}" >&2; exit 1; }
sid="$(awk '$6 == "sessionId" {print $7}' "$JAR" | tail -n 1)"
[ -n "$sid" ] || { echo "DAST: no sessionId cookie after login" >&2; exit 1; }
echo "::add-mask::${sid}"
echo "Logged in as user1; scanning ${BASE} with that session"

set +e
docker run --rm --network host -v "${WRK}:/zap/wrk:rw" \
  -e ZAP_AUTH_HEADER=Cookie -e ZAP_AUTH_HEADER_VALUE="sessionId=${sid}" -e ZAP_AUTH_HEADER_SITE=127.0.0.1 \
  "$ZAP_IMAGE" zap-baseline.py \
    -t "${BASE}/dashboard" \
    -c rules.tsv \
    --hook=/zap/wrk/hooks.py \
    -r zap-report.html -J zap-report.json -w zap-report.md \
    -m 2 \
    -z "-config spider.processform=false -config spider.postform=false"
rc=$?
set -e
cp "$WRK"/zap-report.* "$OUT/" 2>/dev/null || true
# The alert details (URL, parameter, evidence) in the log too, so they can be triaged
# without downloading the artifact.
if [ -f "$WRK/zap-report.md" ]; then
  echo "::group::ZAP alert details"; cat "$WRK/zap-report.md"; echo "::endgroup::"
fi

# Informational, not a gate: whether the session still opens the dashboard after the
# scan (200 = still logged in, 302 = session lost during the scan, so later pages were
# crawled logged out). It does not fail the job; a lost session means less coverage,
# recorded as residual risk in EX-03. The spider is kept away from /logout by
# .zap/hooks.py and never submits forms (spider.processform/postform = false).
after="$(curl --silent --output /dev/null --write-out '%{http_code}' --cookie "sessionId=${sid}" "${BASE}/dashboard")"
if [ "$after" = "200" ]; then
  echo "Session check after scan (informational): GET /dashboard -> 200, still logged in"
else
  echo "::warning::Session check after scan (informational): GET /dashboard -> ${after}; the session was lost during the scan, so coverage of logged-in pages may be partial (EX-03)"
fi
if [ -f "$WRK/zap-report.json" ]; then
  echo "URLs with alerts: $(jq '[.site[].alerts[].instances[].uri] | unique | length' "$WRK/zap-report.json")"
fi

case "$rc" in
  0) echo "ZAP baseline: no WARN or FAIL alerts" ;;
  1) echo "ZAP baseline: FAIL alerts (see report)"; exit 1 ;;
  2) echo "ZAP baseline: WARN alerts; every severity blocks (see report)"; exit 1 ;;
  *) echo "ZAP baseline: scan error (exit ${rc})"; exit 1 ;;
esac
