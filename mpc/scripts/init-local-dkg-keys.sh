#!/usr/bin/env bash
set -euo pipefail

KEY_DIR="${1:-$HOME/.local/state/pbta/m9-dkg/keys}"
PARTIES="${2:-3}"
[[ "$PARTIES" =~ ^([2-9]|1[0-6])$ ]] || { echo "ERROR: party count must be 2..16" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }

umask 077
mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR"

for ((party=0; party<PARTIES; party++)); do
  key="$KEY_DIR/party-${party}.dkg.key"
  if [[ -e "$key" ]]; then
    echo "Keeping existing DKG key: $key" >&2
    continue
  fi
  (umask 077; openssl rand -out "$key" 32)
  chmod 600 "$key"
done

echo "Created missing participant-local DKG at-rest keys in: $KEY_DIR"
echo "Each organization must retain only its own party-N.dkg.key."
echo "Never copy a DKG key between participants or into source control."
