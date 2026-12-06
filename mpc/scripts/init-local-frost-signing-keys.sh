#!/usr/bin/env bash
set -euo pipefail

KEY_DIR="${1:-$HOME/.local/state/pbta/m9-dkg/keys}"
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }

umask 077
mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"

for party in 0 1 2; do
  for suffix in "" ".nonce"; do
    key="$KEY_DIR/party-${party}${suffix}.key"
    if [[ ! -e "$key" ]]; then
      (umask 077; openssl rand -out "$key" 32)
      chmod 600 "$key"
      echo "Created participant-local key: party-${party}${suffix}.key"
    fi
    [[ -f "$key" ]] || { echo "ERROR: not a regular key file: $key" >&2; exit 1; }
    [[ "$(stat -c '%s' "$key")" == "32" ]] || { echo "ERROR: key must be 32 bytes: $key" >&2; exit 1; }
    [[ "$(stat -c '%a' "$key")" == "600" ]] || { echo "ERROR: key must have mode 600: $key" >&2; exit 1; }
  done
  dkg_key="$KEY_DIR/party-${party}.dkg.key"
  [[ -f "$dkg_key" && "$(stat -c '%s' "$dkg_key")" == "32" && "$(stat -c '%a' "$dkg_key")" == "600" ]] || {
    echo "ERROR: missing or improperly protected DKG key: $dkg_key" >&2
    exit 1
  }
done

echo "PBTA local FROST/receipt key provisioning: PASS"
echo "Three receipt keys and three nonce keys are present with mode 600."
echo "Existing DKG encryption keys were checked but not modified."
