#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 PARTY_ID /path/to/pbta-m9.2-pN-pki.tar.gz [PKI_ROOT]" >&2; exit 2; }
[[ $# -ge 2 && $# -le 3 ]] || usage
PARTY_ID="$1"
ARCHIVE="$(realpath "$2")"
PKI_ROOT="${3:-$HOME/.local/state/pbta/m9.2/pki}"
[[ "$PARTY_ID" =~ ^[0-2]$ ]] || usage
[[ -f "$ARCHIVE" ]] || { echo "ERROR: archive not found: $ARCHIVE" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "ERROR: sha256sum is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "ERROR: tar is required" >&2; exit 1; }

CHECKSUM_FILE="${ARCHIVE}.sha256"
[[ -f "$CHECKSUM_FILE" ]] || { echo "ERROR: checksum sidecar missing: $CHECKSUM_FILE" >&2; exit 1; }
(cd "$(dirname "$ARCHIVE")" && sha256sum --check "$(basename "$CHECKSUM_FILE")")

PREFIX="party-${PARTY_ID}/Player-Data/"
mapfile -t MEMBERS < <(tar -tzf "$ARCHIVE")
if tar -tvzf "$ARCHIVE" | awk '{ kind = substr($1, 1, 1); if (kind != "-" && kind != "d") exit 1 }'; then
  :
else
  echo "ERROR: PKI archive may contain only regular files and directories" >&2
  exit 1
fi
for member in "${MEMBERS[@]}"; do
  [[ "$member" != /* && "$member" != *"../"* && "$member" != ".." ]] || { echo "ERROR: unsafe tar member: $member" >&2; exit 1; }
  case "$member" in
    "party-${PARTY_ID}/"|"$PREFIX"|"${PREFIX}ca.pem"|"${PREFIX}P0.pem"|"${PREFIX}P1.pem"|"${PREFIX}P2.pem"|"${PREFIX}P${PARTY_ID}.key") ;;
    *) echo "ERROR: unexpected archive member: $member" >&2; exit 1 ;;
  esac
done

EXPECTED=("${PREFIX}ca.pem" "${PREFIX}P0.pem" "${PREFIX}P1.pem" "${PREFIX}P2.pem" "${PREFIX}P${PARTY_ID}.key")
for path in "${EXPECTED[@]}"; do
  printf '%s\n' "${MEMBERS[@]}" | grep -Fxq "$path" || { echo "ERROR: archive missing $path" >&2; exit 1; }
done
if printf '%s\n' "${MEMBERS[@]}" | grep -E '\.key$' | grep -Fv "${PREFIX}P${PARTY_ID}.key" >/dev/null; then
  echo "ERROR: archive contains another participant's private key" >&2
  exit 1
fi

mkdir -p "$PKI_ROOT"
chmod 700 "$PKI_ROOT"
DEST="$PKI_ROOT/party-${PARTY_ID}"
[[ ! -e "$DEST" ]] || { echo "ERROR: destination already exists; refusing to overwrite: $DEST" >&2; exit 1; }
TMP="$(mktemp -d "$PKI_ROOT/.pki-install.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT
tar -xzf "$ARCHIVE" -C "$TMP" --no-same-owner --no-same-permissions
PD="$TMP/party-${PARTY_ID}/Player-Data"
[[ -d "$PD" ]] || { echo "ERROR: extracted party PKI directory is missing" >&2; exit 1; }
for peer in 0 1 2; do
  openssl verify -CAfile "$PD/ca.pem" "$PD/P${peer}.pem" >/dev/null
  openssl x509 -in "$PD/P${peer}.pem" -noout -checkend 0 >/dev/null
  openssl x509 -in "$PD/P${peer}.pem" -noout -ext subjectAltName | grep -Fq "DNS:pbta-mpc-p${peer}.local" || {
    echo "ERROR: peer $peer certificate SAN mismatch" >&2
    exit 1
  }
done
cert_pub="$(openssl x509 -in "$PD/P${PARTY_ID}.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')"
key_pub="$(openssl pkey -in "$PD/P${PARTY_ID}.key" -pubout -outform DER | sha256sum | awk '{print $1}')"
[[ "$cert_pub" == "$key_pub" ]] || { echo "ERROR: local private key does not match the local certificate" >&2; exit 1; }

# Only the listed files are copied into the permanent participant bundle.
install -d -m 700 "$DEST/Player-Data"
for peer in 0 1 2; do install -m 644 "$PD/P${peer}.pem" "$DEST/Player-Data/P${peer}.pem"; done
install -m 644 "$PD/ca.pem" "$DEST/Player-Data/ca.pem"
install -m 600 "$PD/P${PARTY_ID}.key" "$DEST/Player-Data/P${PARTY_ID}.key"

printf 'PBTA_M92_PKI_INSTALLED: PASS\nparty=%s\npki_root=%s\nlocal_private_key=%s\n' \
  "$PARTY_ID" "$PKI_ROOT" "$DEST/Player-Data/P${PARTY_ID}.key"
echo 'No other participant private key or CA private key was installed.'
