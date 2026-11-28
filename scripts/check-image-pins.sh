#!/usr/bin/env bash
# Every place that runs or scans MongoDB must use the same digest-pinned image.
#
# Why: Dependabot's docker-compose updater bumps only docker-compose.yml. A PR that
# changed the deployed database (Compose) while CI, the container test, k8s and the
# EX-01 Trivy report kept the old digest passed every check without the new image
# ever being tested or scanned (PR #29, mongo 8.0 -> 9.0). This check fails such a PR.
set -euo pipefail
cd "$(dirname "$0")/.."

files=(
  docker-compose.yml
  k8s/mongo.yaml
  scripts/ci-mongo.sh
  .github/workflows/container-security.yml
  package.json
)

status=0
refs=()
for f in "${files[@]}"; do
  # Image references only: skip connection strings (mongodb://mongo:27017,
  # mongodb://user:password@mongo:27017), where "mongo" is a host name.
  found="$(grep -oP '(?<![/@])\bmongo:[^"\s]+' "$f" || true)"
  if [[ -z "$found" ]]; then
    echo "::error file=$f::no MongoDB image reference found (expected one)"
    status=1
    continue
  fi
  while IFS= read -r ref; do
    if [[ ! "$ref" =~ ^mongo:[0-9][0-9.]*@sha256:[0-9a-f]{64}$ ]]; then
      echo "::error file=$f::MongoDB image is not pinned by digest: $ref"
      status=1
    fi
    refs+=("$ref")
    printf '%-42s %s\n' "$f" "$ref"
  done <<< "$found"
done

unique="$(printf '%s\n' "${refs[@]}" | sort -u)"
if [[ "$(printf '%s\n' "$unique" | wc -l)" -ne 1 ]]; then
  echo "::error::MongoDB image references differ; update every file listed above to the same digest:"
  printf '  %s\n' $unique
  status=1
fi

[[ "$status" -eq 0 ]] && echo "OK: all ${#refs[@]} MongoDB references use $unique"
exit "$status"
