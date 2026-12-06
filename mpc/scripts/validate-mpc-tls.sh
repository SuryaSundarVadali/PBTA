#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: validate-mpc-tls.sh PARTY_ID MP_SPDZ_HOME [SSL_DIR] [PARTY_COUNT]" >&2
  exit 2
}

[[ $# -ge 2 && $# -le 4 ]] || usage
PARTY_ID="$1"
MP_SPDZ_HOME="$2"
SSL_DIR="${3:-$MP_SPDZ_HOME/Player-Data}"
PARTY_COUNT="${4:-3}"
[[ "$PARTY_ID" =~ ^(0|[1-9][0-9]*)$ ]] || usage
[[ "$PARTY_COUNT" =~ ^([2-9]|1[0-6])$ ]] || usage
(( PARTY_ID < PARTY_COUNT )) || usage

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing" >&2; exit 1; }
[[ -f "$SSL_DIR/ca.pem" ]] || { echo "ERROR: ca.pem missing in $SSL_DIR" >&2; exit 1; }
[[ -f "$SSL_DIR/P${PARTY_ID}.key" ]] || { echo "ERROR: local P${PARTY_ID}.key missing" >&2; exit 1; }

key_mode="$(stat -c '%a' "$SSL_DIR/P${PARTY_ID}.key")"
if (( (8#$key_mode & 077) != 0 )); then
  echo "ERROR: P${PARTY_ID}.key permissions are too broad (mode $key_mode; require 0600 or stricter)" >&2
  exit 1
fi

for key in "$SSL_DIR"/P*.key; do
  [[ -e "$key" ]] || continue
  if [[ "$(basename "$key")" != "P${PARTY_ID}.key" ]]; then
    echo "ERROR: another participant's private key is present on this host: $(basename "$key")" >&2
    exit 1
  fi
done

cert_count=0
for cert in "$SSL_DIR"/P*.pem; do
  [[ -f "$cert" ]] || continue
  name="$(basename "$cert" .pem)"
  [[ "$name" =~ ^P([0-9]+)$ ]] || continue
  index="${BASH_REMATCH[1]}"
  subject="$(openssl x509 -in "$cert" -noout -subject -nameopt RFC2253)"
  [[ "$subject" == *"CN=P${index}"* || "$subject" == *"CN = P${index}"* ]] || {
    echo "ERROR: $cert must have common name P${index}; got $subject" >&2
    exit 1
  }
  openssl verify -CAfile "$SSL_DIR/ca.pem" "$cert" >/dev/null
  cert_count=$((cert_count + 1))
done

(( cert_count == PARTY_COUNT )) || { echo "ERROR: expected $PARTY_COUNT trusted P<i>.pem certificates; found $cert_count" >&2; exit 1; }

cert_pub="$(openssl x509 -in "$SSL_DIR/P${PARTY_ID}.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)"
key_pub="$(openssl pkey -in "$SSL_DIR/P${PARTY_ID}.key" -pubout -outform DER | openssl dgst -sha256)"
[[ "$cert_pub" == "$key_pub" ]] || { echo "ERROR: P${PARTY_ID}.key does not match P${PARTY_ID}.pem" >&2; exit 1; }

openssl rehash "$SSL_DIR" >/dev/null

echo "PBTA MP-SPDZ TLS configuration: PASS"
echo "  local party: P${PARTY_ID}"
echo "  SSL directory: $SSL_DIR"
echo "  trusted participant certificates: $cert_count"
echo "  local private key: mode $key_mode; no other party private key installed"
echo "  use mascot-party.x with -e (MpcGateConfig.encrypted_transport = true)"
