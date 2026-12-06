
#!/usr/bin/env bash
set -euo pipefail

OLD_PKI="${1:-$HOME/.local/state/pbta/m9-dev-pki}"
OUT_DIR="${2:-$HOME/.local/state/pbta/m9-dev-pki-mpspdz}"
PARTIES="${3:-3}"

[[ "$PARTIES" =~ ^([2-9]|1[0-6])$ ]] || {
    echo "ERROR: parties must be 2..16" >&2
    exit 2
}

command -v openssl >/dev/null 2>&1 || {
    echo "ERROR: openssl is required" >&2
    exit 1
}

[[ -f "$OLD_PKI/ca.pem" ]] || {
    echo "ERROR: existing CA certificate not found" >&2
    exit 1
}

[[ -f "$OLD_PKI/ca-private/ca.key" ]] || {
    echo "ERROR: existing CA private key not found" >&2
    exit 1
}

[[ ! -e "$OUT_DIR" ]] || {
    echo "ERROR: refusing to overwrite existing output directory: $OUT_DIR" >&2
    exit 1
}

for ((party = 0; party < PARTIES; party++)); do
    [[ -f "$OLD_PKI/party-${party}/Player-Data/P${party}.key" ]] || {
        echo "ERROR: private key missing for P${party}" >&2
        exit 1
    }
done

umask 077

mkdir -p "$OUT_DIR/public"
chmod 700 "$OUT_DIR" "$OUT_DIR/public"

# Reuse the existing CA certificate; do not copy its private key.
install -m 644 "$OLD_PKI/ca.pem" "$OUT_DIR/ca.pem"

# Initialize a separate serial-number file for this issuance batch.
printf '01%s\n' "$(openssl rand -hex 16)" > "$OUT_DIR/ca.srl"
chmod 600 "$OUT_DIR/ca.srl"

for ((party = 0; party < PARTIES; party++)); do
    NAME="P${party}"
    OLD_KEY="$OLD_PKI/party-${party}/Player-Data/${NAME}.key"

    WORK="$OUT_DIR/.work-${party}"
    mkdir -m 700 "$WORK"

    echo "Issuing corrected certificate for ${NAME}..."

    # Reuse the existing participant TLS private key.
    openssl req -new -sha256 \
        -key "$OLD_KEY" \
        -subj "/CN=${NAME}" \
        -out "$WORK/${NAME}.csr"

    cat > "$WORK/extensions.cnf" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:${NAME},DNS:pbta-mpc-p${party}.local
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT

    # Sign the new certificate using the existing development CA.
    openssl x509 -req -sha256 -days 825 \
        -in "$WORK/${NAME}.csr" \
        -CA "$OUT_DIR/ca.pem" \
        -CAkey "$OLD_PKI/ca-private/ca.key" \
        -CAserial "$OUT_DIR/ca.srl" \
        -extfile "$WORK/extensions.cnf" \
        -out "$OUT_DIR/public/${NAME}.pem"

    rm -rf "$WORK"
done

# Construct the same PKI layout expected by create-local-mpc-tls-homes.sh.
for ((party = 0; party < PARTIES; party++)); do
    TARGET="$OUT_DIR/party-${party}/Player-Data"

    mkdir -p "$TARGET"
    chmod 700 "$OUT_DIR/party-${party}" "$TARGET"

    install -m 644 "$OUT_DIR/ca.pem" "$TARGET/ca.pem"

    for ((peer = 0; peer < PARTIES; peer++)); do
        install -m 644 \
            "$OUT_DIR/public/P${peer}.pem" \
            "$TARGET/P${peer}.pem"
    done

    # Each party receives only its own private TLS key.
    install -m 600 \
        "$OLD_PKI/party-${party}/Player-Data/P${party}.key" \
        "$TARGET/P${party}.key"

    openssl rehash "$TARGET" >/dev/null
done

echo
echo "========== CERTIFICATE VALIDATION =========="

for ((party = 0; party < PARTIES; party++)); do
    NAME="P${party}"
    CERT="$OUT_DIR/public/${NAME}.pem"

    echo
    echo "Validating ${NAME}..."

    openssl verify \
        -CAfile "$OUT_DIR/ca.pem" \
        -purpose sslserver \
        -verify_hostname "$NAME" \
        "$CERT"

    openssl verify \
        -CAfile "$OUT_DIR/ca.pem" \
        -purpose sslclient \
        -verify_hostname "$NAME" \
        "$CERT"

    openssl verify \
        -CAfile "$OUT_DIR/ca.pem" \
        -purpose sslserver \
        -verify_hostname "pbta-mpc-p${party}.local" \
        "$CERT"
done

echo
echo "PBTA_M9_MPSPDZ_TLS_CERTIFICATES_V1: PASS"
echo "New PKI: $OUT_DIR"
echo "Existing CA and participant private keys were preserved."
echo "Each certificate includes DNS:P<i> and the existing Rust peer DNS name."
echo "Development-only certificate material."
