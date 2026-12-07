#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 /path/to/m9-dev-pki /path/to/new-output-directory" >&2
  exit 2
}
[[ $# -eq 2 ]] || usage
PKI_ROOT="$(realpath "$1")"
OUT_DIR="$2"
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "ERROR: tar is required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "ERROR: sha256sum is required" >&2; exit 1; }
[[ -d "$PKI_ROOT" ]] || { echo "ERROR: PKI root not found: $PKI_ROOT" >&2; exit 1; }
[[ ! -e "$OUT_DIR" ]] || { echo "ERROR: output directory exists; refusing to overwrite: $OUT_DIR" >&2; exit 1; }
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
cleanup() { rm -rf "$OUT_DIR"/.party-*.tmp; }
trap cleanup EXIT INT TERM

for party in 0 1 2; do
  src="$PKI_ROOT/party-${party}/Player-Data"
  [[ -d "$src" ]] || { echo "ERROR: missing PKI directory: $src" >&2; exit 1; }
  [[ -f "$src/ca.pem" && -f "$src/P${party}.pem" && -f "$src/P${party}.key" ]] || {
    echo "ERROR: party $party bundle lacks ca.pem, P${party}.pem, or P${party}.key" >&2
    exit 1
  }
  tmp="$OUT_DIR/.party-${party}.tmp"
  mkdir -p "$tmp/party-${party}/Player-Data"
  pd="$tmp/party-${party}/Player-Data"
  install -m 644 "$src/ca.pem" "$pd/ca.pem"
  for peer in 0 1 2; do
    cert="$src/P${peer}.pem"
    [[ -f "$cert" ]] || { echo "ERROR: missing public certificate: $cert" >&2; exit 1; }
    openssl verify -CAfile "$src/ca.pem" "$cert" >/dev/null
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || { echo "ERROR: P${peer}.pem is expired" >&2; exit 1; }
    san="$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null || true)"
    printf '%s' "$san" | grep -Fq "DNS:pbta-mpc-p${peer}.local" || {
      echo "ERROR: P${peer}.pem must contain DNS:pbta-mpc-p${peer}.local SAN" >&2
      exit 1
    }
    install -m 644 "$cert" "$pd/P${peer}.pem"
  done
  openssl pkey -in "$src/P${party}.key" -noout >/dev/null || { echo "ERROR: invalid private key for party $party" >&2; exit 1; }
  cert_pub="$(openssl x509 -in "$src/P${party}.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')"
  key_pub="$(openssl pkey -in "$src/P${party}.key" -pubout -outform DER | sha256sum | awk '{print $1}')"
  [[ "$cert_pub" == "$key_pub" ]] || { echo "ERROR: P${party}.key does not match P${party}.pem" >&2; exit 1; }
  install -m 600 "$src/P${party}.key" "$pd/P${party}.key"

  # Explicitly ensure the outgoing bundle has one private key and that it is
  # the key belonging to this participant. CA private material is never copied.
  keys="$(find "$tmp" -type f \( -name '*.key' -o -name '*.key.pem' \) -printf '%f\n')"
  [[ "$keys" == "P${party}.key" ]] || { echo "ERROR: bundle contains unexpected private-key files" >&2; exit 1; }
  archive="$OUT_DIR/pbta-m9.2-p${party}-pki.tar.gz"
  tar -czf "$archive" -C "$tmp" "party-${party}/Player-Data"
  (cd "$OUT_DIR" && sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256")
  chmod 600 "$archive" "$archive.sha256"
  rm -rf "$tmp"
  printf 'party=%s archive=%s local_private_key=P%s.key\n' "$party" "$archive" "$party"
done

printf 'PBTA_M92_PKI_BUNDLES_CREATED: PASS\noutput_dir=%s\n' "$OUT_DIR"
echo "Each archive contains the public CA and all three public certificates, plus only that party's private TLS key."
