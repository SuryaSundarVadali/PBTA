#!/usr/bin/env bash
set -euo pipefail

KEY_DIR="${1:-$HOME/.local/state/pbta/mpc-gate/keys}"
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"

create_key() {
  local key="$1"
  if [[ -e "$key" ]]; then
    echo "Keeping existing key: $key" >&2
    return
  fi
  (umask 077; openssl rand -out "$key" 32)
  chmod 600 "$key"
}

for party in 0 1 2; do
  create_key "$KEY_DIR/party-${party}.key"          # MPC receipt key
  create_key "$KEY_DIR/party-${party}.nonce.key"    # FROST nonce-store key
 done

echo "Created missing M7 local keys in: $KEY_DIR"
echo "Each signer must use its own receipt and nonce keys; never copy them between organizations."
