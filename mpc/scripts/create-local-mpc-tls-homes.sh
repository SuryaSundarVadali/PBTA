#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: create-local-mpc-tls-homes.sh MP_SPDZ_HOME PKI_ROOT OUTPUT_ROOT [PARTIES]" >&2
  exit 2
}
[[ $# -ge 3 && $# -le 4 ]] || usage
MP_SPDZ_HOME="$(realpath "$1")"
PKI_ROOT="$(realpath "$2")"
OUTPUT_ROOT="$3"
PARTIES="${4:-3}"
[[ "$PARTIES" =~ ^([2-9]|1[0-6])$ ]] || usage
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing" >&2; exit 1; }
[[ -f "$MP_SPDZ_HOME/compile.py" ]] || { echo "ERROR: compile.py missing" >&2; exit 1; }

umask 077
mkdir -p "$OUTPUT_ROOT"
OUTPUT_ROOT="$(realpath "$OUTPUT_ROOT")"
chmod 700 "$OUTPUT_ROOT"
SHARED_LOCK="$OUTPUT_ROOT/pbta-policy-compile.lock"
: > "$SHARED_LOCK"
chmod 600 "$SHARED_LOCK"

shopt -s dotglob nullglob
for ((party = 0; party < PARTIES; party++)); do
  source_bundle="$PKI_ROOT/party-${party}/Player-Data"
  [[ -f "$source_bundle/P${party}.key" ]] || { echo "ERROR: missing P${party}.key in $source_bundle" >&2; exit 1; }
  home="$OUTPUT_ROOT/party-${party}"
  mkdir -p "$home/Player-Data"
  chmod 700 "$home" "$home/Player-Data"

  # Every party gets the same immutable MP-SPDZ build/program tree but a
  # separate Player-Data directory containing only that party's private key.
  for entry in "$MP_SPDZ_HOME"/*; do
    name="${entry##*/}"
    case "$name" in
      Player-Data|.git|.pbta-policy-compile.lock) continue ;;
    esac
    [[ -e "$home/$name" || -L "$home/$name" ]] || ln -s "$entry" "$home/$name"
  done
  [[ -e "$home/.pbta-policy-compile.lock" || -L "$home/.pbta-policy-compile.lock" ]] || ln -s "$SHARED_LOCK" "$home/.pbta-policy-compile.lock"

  install -m 644 "$source_bundle/ca.pem" "$home/Player-Data/ca.pem"
  for cert in "$source_bundle"/P*.pem; do
    [[ -f "$cert" ]] || continue
    install -m 644 "$cert" "$home/Player-Data/$(basename "$cert")"
  done
  install -m 600 "$source_bundle/P${party}.key" "$home/Player-Data/P${party}.key"
  "$(dirname "$0")/validate-mpc-tls.sh" "$party" "$home" "$home/Player-Data" "$PARTIES"
done

printf 'PBTA local encrypted-MASCOT homes created: %s\n' "$OUTPUT_ROOT"
printf 'Each home has its own Player-Data private key; MP-SPDZ build/program files are shared read-only by convention.\n'
printf 'DEVELOPMENT ONLY: all participant private keys remain on this one host.\n'
