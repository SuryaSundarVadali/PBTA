#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: install-mpc-tls-party.sh PARTY_ID PKI_ROOT MP_SPDZ_HOME [SSL_DIR]" >&2
  exit 2
}

[[ $# -ge 3 && $# -le 4 ]] || usage
PARTY_ID="$1"
PKI_ROOT="$2"
MP_SPDZ_HOME="$3"
SSL_DIR="${4:-$MP_SPDZ_HOME/Player-Data}"
[[ "$PARTY_ID" =~ ^(0|[1-9][0-9]*)$ ]] || usage

SOURCE="$PKI_ROOT/party-$PARTY_ID/Player-Data"
[[ -d "$SOURCE" ]] || { echo "ERROR: missing party PKI bundle $SOURCE" >&2; exit 1; }
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing under $MP_SPDZ_HOME" >&2; exit 1; }

mkdir -p "$SSL_DIR"
chmod 700 "$SSL_DIR"
install -m 644 "$SOURCE/ca.pem" "$SSL_DIR/ca.pem"
for cert in "$SOURCE"/P*.pem; do
  [[ -f "$cert" ]] || continue
  install -m 644 "$cert" "$SSL_DIR/$(basename "$cert")"
done

# Remove other participant private keys from this host's MP-SPDZ data dir.
for key in "$SSL_DIR"/P*.key; do
  [[ -e "$key" ]] || continue
  if [[ "$(basename "$key")" != "P${PARTY_ID}.key" ]]; then
    rm -f "$key"
  fi
done
install -m 600 "$SOURCE/P${PARTY_ID}.key" "$SSL_DIR/P${PARTY_ID}.key"

if command -v openssl >/dev/null 2>&1; then
  openssl rehash "$SSL_DIR" >/dev/null
fi

"$(dirname "$0")/validate-mpc-tls.sh" "$PARTY_ID" "$MP_SPDZ_HOME" "$SSL_DIR"
