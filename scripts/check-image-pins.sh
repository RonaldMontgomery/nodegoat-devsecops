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
  # mongodb://user:password@mongo:27017), where "mongo" is a host name. trufflehog:ignore (example)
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

# Part 2: every other container image that CI or a script runs (scanners and tools,
# such as Semgrep, Hadolint, Checkov and ZAP) must be pinned by digest too.
# Why: Action Pinning covers `uses:` only, and part 1 covers MongoDB only, so
# `container: image: semgrep/semgrep` and `docker run hadolint/hadolint` ran whatever
# "latest" was that day (threat T9: a compromised tool enters the build).
# Scope: lines with `image:` (any case, so `ZAP_IMAGE:` too), `docker run` or
# `docker pull`, in workflows and scripts; registry references with a `/`. Images we
# build ourselves (nodegoat:<sha>, nodegoat:local) and variables are not matched.
# Convention: put a tool image on the `docker run` line itself or in a *_IMAGE variable
# (e.g. CHECKOV_IMAGE, ZAP_IMAGE); an image on a continuation line is not seen.
# These images get no Dependabot updates: bump them by hand (docker pull, then
# docker inspect --format '{{index .RepoDigests 0}}').
tool_status=0
tool_count=0
while IFS= read -r hit; do
  file="${hit%%:*}"; rest="${hit#*:}"; line="${rest%%:*}"; text="${rest#*:}"
  [[ "$text" =~ ^[[:space:]]*# ]] && continue
  while IFS= read -r ref; do
    [[ -z "$ref" ]] && continue
    tool_count=$((tool_count + 1))
    if [[ ! "$ref" =~ @sha256:[0-9a-f]{64}$ ]]; then
      echo "::error file=${file},line=${line}::container image not pinned by digest: ${ref}"
      tool_status=1
    else
      printf '%-48s %s\n' "${file}:${line}" "$ref"
    fi
  done < <(grep -oP '(?<![\w./:$-])(?:[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*/[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[\w.-]+)?(?:@sha256:[0-9a-f]{64})?' <<< "$text" || true)
done < <(grep -nHiE '(image:|docker[[:space:]]+(run|pull))' .github/workflows/*.yml scripts/*.sh || true)

if [[ "$tool_status" -eq 0 ]]; then
  echo "OK: all ${tool_count} other container image references are pinned by digest"
else
  status=1
fi
exit "$status"
