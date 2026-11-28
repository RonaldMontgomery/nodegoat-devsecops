#!/usr/bin/env bash
# Installs and configures Falco on the NodeGoat EC2 host (Ubuntu 24.04). Run by the
# nodegoat-falco-setup SSM document (infra/monitoring.tf), on creation and every 30
# minutes, so it is idempotent. The config and rules files are written next to this
# script by the document before it runs.
set -euo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export DEBIAN_FRONTEND=noninteractive

# Fingerprint of Falco's public package-signing key since the January 2026 rotation
# (falco.org/blog/gpg-key-rotation-2026). A public identifier, not a secret; Gitleaks'
# generic-api-key rule matches it because of the variable name and hex value.
FALCO_KEY_FPR="478B2FBBC75F4237B731DA4365106822B35B1B1F" # gitleaks:allow
KEYRING=/usr/share/keyrings/falco-archive-keyring.gpg
HERE="$(cd "$(dirname "$0")" && pwd)"
SERVICE=falco-modern-bpf.service

if ! dpkg-query -W -f='${Status}' falco 2>/dev/null | grep -q "install ok installed"; then
  echo "== Installing Falco (signature-checked apt repository)"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  export GNUPGHOME="$tmp/gnupg"
  install -d -m 0700 "$GNUPGHOME"
  curl --fail --silent --show-error --location --retry 5 \
    https://falco.org/repo/falcosecurity-packages.asc --output "$tmp/key.asc"
  gpg --batch --quiet --import "$tmp/key.asc"
  if ! gpg --batch --with-colons --list-keys | grep -q "^fpr:::::::::${FALCO_KEY_FPR}:"; then
    echo "Falco signing key ${FALCO_KEY_FPR} not found in the downloaded bundle" >&2
    exit 1
  fi
  # Trust only the pinned key, not whatever else the bundle contains.
  gpg --batch --export "$FALCO_KEY_FPR" > "$KEYRING"
  chmod 0644 "$KEYRING"
  echo "deb [signed-by=${KEYRING}] https://download.falco.org/packages/deb stable main" \
    > /etc/apt/sources.list.d/falcosecurity.list
  apt-get update -qq
  FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf \
    apt-get install -y -qq --no-install-recommends falco
fi

echo "== Configuring Falco"
install -d -m 0755 /etc/falco/config.d /etc/falco/rules.d /var/log/falco
changed=0
for pair in "nodegoat.yaml:/etc/falco/config.d/nodegoat.yaml" \
            "nodegoat_rules.yaml:/etc/falco/rules.d/nodegoat_rules.yaml"; do
  src="$HERE/${pair%%:*}"
  dst="${pair#*:}"
  if ! cmp -s "$src" "$dst"; then
    install -m 0644 "$src" "$dst"
    changed=1
  fi
done

falco --dry-run > /dev/null    # validates configuration and rules

systemctl enable "$SERVICE" > /dev/null 2>&1
if [[ "$changed" -eq 1 ]] || ! systemctl is-active --quiet "$SERVICE"; then
  systemctl restart "$SERVICE"
fi
sleep 3
systemctl is-active --quiet "$SERVICE"
echo "Falco $(falco --version 2>/dev/null | head -n 1 | awk '{print $NF}') active (${SERVICE}); events -> /var/log/falco/events.json"
