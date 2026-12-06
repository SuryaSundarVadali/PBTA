#!/usr/bin/env bash
set -euo pipefail
[[ $# -eq 1 && "$1" =~ ^[012]$ ]] || { echo "Usage: $0 PARTY_ID(0|1|2)" >&2; exit 2; }
PARTY_ID="$1"
BASE="${PBTA_M91_STATE_ROOT:-/var/lib/pbta/m9.1/p${PARTY_ID}}"
KEY_DIR="$BASE/keys"
[[ -d "$KEY_DIR" ]] || { echo "ERROR: $KEY_DIR does not exist; run bootstrap first" >&2; exit 1; }
[[ "$(stat -c '%u' "$KEY_DIR")" == "$(id -u)" ]] || { echo "ERROR: $KEY_DIR must be owned by the current operator" >&2; exit 1; }
chmod 700 "$KEY_DIR"
command -v openssl >/dev/null 2>&1 || { echo 'ERROR: openssl missing' >&2; exit 1; }
files=("$KEY_DIR/party-${PARTY_ID}.dkg.key" "$KEY_DIR/party-${PARTY_ID}.key" "$KEY_DIR/party-${PARTY_ID}.nonce.key")
for file in "${files[@]}"; do
  [[ ! -e "$file" ]] || { echo "ERROR: refusing to overwrite existing key: $file" >&2; exit 1; }
done
umask 077
for file in "${files[@]}"; do
  openssl rand -out "$file" 32
  chmod 600 "$file"
  [[ "$(stat -c '%s' "$file")" == 32 ]] || { echo "ERROR: invalid generated key size: $file" >&2; exit 1; }
  echo "Created participant-local 32-byte key: $(basename "$file") (0600)"
done
echo 'PBTA_M91_LOCAL_KEYS: PASS'
echo 'Keep this directory on this participant only. Never copy it to another host or source control.'
