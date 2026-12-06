#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-$HOME/.local/state/pbta/m9-dev-pki}"
PARTIES="${2:-3}"

[[ "$PARTIES" =~ ^([2-9]|1[0-6])$ ]] || { echo "ERROR: parties must be 2..16" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }

umask 077
mkdir -p "$OUT_DIR/ca-private" "$OUT_DIR/public"
chmod 700 "$OUT_DIR" "$OUT_DIR/ca-private"

if [[ -e "$OUT_DIR/ca-private/ca.key" || -e "$OUT_DIR/ca.pem" ]]; then
  echo "ERROR: refusing to overwrite existing PKI at $OUT_DIR" >&2
  exit 1
fi

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 \
  -subj "/CN=PBTA-M9-DEV-CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$OUT_DIR/ca-private/ca.key" \
  -out "$OUT_DIR/ca.pem"
chmod 600 "$OUT_DIR/ca-private/ca.key"
chmod 644 "$OUT_DIR/ca.pem"

for ((party = 0; party < PARTIES; party++)); do
  work="$OUT_DIR/.work-$party"
  mkdir -m 700 "$work"
  openssl req -new -newkey rsa:3072 -sha256 -nodes \
    -subj "/CN=P${party}" \
    -keyout "$work/P${party}.key" \
    -out "$work/P${party}.csr"
  cat > "$work/extensions.cnf" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:P${party},DNS:pbta-mpc-p${party}.local
EXT
  openssl x509 -req -sha256 -days 825 \
    -in "$work/P${party}.csr" \
    -CA "$OUT_DIR/ca.pem" \
    -CAkey "$OUT_DIR/ca-private/ca.key" \
    -CAcreateserial \
    -extfile "$work/extensions.cnf" \
    -out "$OUT_DIR/public/P${party}.pem"
  install -m 600 "$work/P${party}.key" "$OUT_DIR/.P${party}.key"
  rm -rf "$work"
done

for ((party = 0; party < PARTIES; party++)); do
  target="$OUT_DIR/party-${party}/Player-Data"
  mkdir -p "$target"
  chmod 700 "$OUT_DIR/party-${party}" "$target"
  install -m 644 "$OUT_DIR/ca.pem" "$target/ca.pem"
  for ((peer = 0; peer < PARTIES; peer++)); do
    install -m 644 "$OUT_DIR/public/P${peer}.pem" "$target/P${peer}.pem"
  done
  install -m 600 "$OUT_DIR/.P${party}.key" "$target/P${party}.key"
  if command -v openssl >/dev/null 2>&1; then
    openssl rehash "$target" >/dev/null
  fi
done

rm -f "$OUT_DIR"/.P*.key "$OUT_DIR"/ca.srl

echo "Development-only mTLS PKI created at: $OUT_DIR"
echo "Each party bundle contains all public certificates and only its own P<i>.key."
echo "Keep ca-private/ca.key offline; never install it on a signer host."
echo "These certificates are for development/integration tests only, not production."
