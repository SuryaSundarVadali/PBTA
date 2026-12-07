#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 /path/to/party-N.env" >&2; exit 2; }
[[ $# -eq 1 ]] || usage
ENV_FILE="$(realpath "$1")"
[[ -r "$ENV_FILE" ]] || { echo "ERROR: cannot read config: $ENV_FILE" >&2; exit 1; }
# The party.env is operator-controlled configuration, never accept an untrusted upload here.
# shellcheck disable=SC1090
source "$ENV_FILE"

require() { [[ -n "${!1:-}" ]] || { echo "ERROR: $1 is required in $ENV_FILE" >&2; exit 1; }; }
for name in PBTA_M9_PARTY_ID PBTA_M9_CHAIN_ID PBTA_M9_EXECUTOR PBTA_M9_CEREMONY_ID \
  PBTA_M9_PREVIOUS_GROUP_KEY_ID PBTA_M9_EPOCH PBTA_M9_P0_ADDR PBTA_M9_P1_ADDR PBTA_M9_P2_ADDR \
  PBTA_M9_EXPECTED_IP PBTA_M9_LOCAL_BIND PBTA_M9_HOST_ONLY_IFACE PBTA_M9_PKI_ROOT \
  PBTA_M9_STATE_DIR PBTA_M9_DKG_KEY_FILE PBTA_DKG_ANCHOR_NV_INDEX PBTA_M9_TPM_ENV_FILE PBTA_M9_REPO_ROOT; do
  require "$name"
done

[[ "$PBTA_M9_PARTY_ID" =~ ^[0-2]$ ]] || { echo "ERROR: PBTA_M9_PARTY_ID must be 0, 1, or 2" >&2; exit 1; }
[[ "$PBTA_M9_CHAIN_ID" =~ ^[1-9][0-9]{0,19}$ ]] || { echo "ERROR: invalid PBTA_M9_CHAIN_ID" >&2; exit 1; }
[[ "${PBTA_M9_EXECUTOR,,}" =~ ^0x[0-9a-f]{40}$ && "${PBTA_M9_EXECUTOR,,}" != "0x0000000000000000000000000000000000000000" ]] || { echo "ERROR: invalid or zero executor address" >&2; exit 1; }
[[ "${PBTA_M9_CEREMONY_ID,,}" =~ ^0x[0-9a-f]{64}$ && "${PBTA_M9_CEREMONY_ID,,}" != "0x$(printf '%064d' 0)" ]] || { echo "ERROR: ceremony ID must be nonzero bytes32 hex" >&2; exit 1; }
[[ "${PBTA_M9_PREVIOUS_GROUP_KEY_ID,,}" =~ ^0x[0-9a-f]{64}$ ]] || { echo "ERROR: invalid previous group-key ID" >&2; exit 1; }
[[ "$PBTA_M9_EPOCH" =~ ^[1-9][0-9]{0,19}$ ]] || { echo "ERROR: invalid epoch" >&2; exit 1; }
if [[ "$PBTA_M9_EPOCH" == "1" && "${PBTA_M9_PREVIOUS_GROUP_KEY_ID,,}" != "0x$(printf '%064d' 0)" ]]; then
  echo "ERROR: epoch 1 requires a zero previous group-key ID" >&2; exit 1
fi
if [[ "$PBTA_M9_EPOCH" != "1" && "${PBTA_M9_PREVIOUS_GROUP_KEY_ID,,}" == "0x$(printf '%064d' 0)" ]]; then
  echo "ERROR: rekey epoch requires the previous group-key ID" >&2; exit 1
fi
[[ "$PBTA_M9_DKG_KEY_FILE" != *'__SET_ME__'* && "$PBTA_M9_TPM_ENV_FILE" != *'__SET_ME__'* ]] || {
  echo "ERROR: replace the __SET_ME__ paths in party.env before running" >&2; exit 1;
}

case "$PBTA_M9_PARTY_ID" in
  0) expected_ip=192.168.77.10; expected_bind=192.168.77.10:39210 ;;
  1) expected_ip=192.168.77.11; expected_bind=192.168.77.11:39211 ;;
  2) expected_ip=192.168.77.12; expected_bind=192.168.77.12:39212 ;;
esac
[[ "$PBTA_M9_EXPECTED_IP" == "$expected_ip" && "$PBTA_M9_LOCAL_BIND" == "$expected_bind" ]] || {
  echo "ERROR: party ID, expected private IP, and local bind must match the M9.2 topology" >&2; exit 1;
}
[[ "$PBTA_M9_P0_ADDR" == "192.168.77.10:39210" && "$PBTA_M9_P1_ADDR" == "192.168.77.11:39211" && "$PBTA_M9_P2_ADDR" == "192.168.77.12:39212" ]] || {
  echo "ERROR: the P0/P1/P2 address triplet differs from the configured host-only topology" >&2; exit 1;
}

command -v ip >/dev/null 2>&1 || { echo "ERROR: iproute2 is required" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
command -v tpm2_getcap >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }
command -v tpm2_nvreadpublic >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }

ip -4 -o addr show dev "$PBTA_M9_HOST_ONLY_IFACE" | grep -Fq " $expected_ip/" || {
  echo "ERROR: $PBTA_M9_HOST_ONLY_IFACE does not own $expected_ip" >&2; exit 1;
}
for host in pbta-mpc-p0.local pbta-mpc-p1.local pbta-mpc-p2.local; do
  getent hosts "$host" >/dev/null || { echo "ERROR: missing /etc/hosts or DNS entry for $host; run configure-peer-hosts.sh" >&2; exit 1; }
done

KEY_META="$(stat -c '%a %s %F' "$PBTA_M9_DKG_KEY_FILE" 2>/dev/null)" || { echo "ERROR: DKG at-rest key not found: $PBTA_M9_DKG_KEY_FILE" >&2; exit 1; }
[[ "$KEY_META" == "600 32 regular file" || "$KEY_META" == "400 32 regular file" ]] || {
  echo "ERROR: DKG key must be a regular 32-byte file with mode 0600 or 0400 (found: $KEY_META)" >&2; exit 1;
}
[[ -d "$PBTA_M9_STATE_DIR" ]] || mkdir -p "$PBTA_M9_STATE_DIR"
chmod 700 "$PBTA_M9_STATE_DIR"
[[ -w "$PBTA_M9_STATE_DIR" ]] || { echo "ERROR: DKG state directory is not writable: $PBTA_M9_STATE_DIR" >&2; exit 1; }

PD="$PBTA_M9_PKI_ROOT/party-${PBTA_M9_PARTY_ID}/Player-Data"
[[ -d "$PD" ]] || { echo "ERROR: participant PKI directory missing: $PD" >&2; exit 1; }
[[ -f "$PD/ca.pem" && -f "$PD/P${PBTA_M9_PARTY_ID}.pem" && -f "$PD/P${PBTA_M9_PARTY_ID}.key" ]] || {
  echo "ERROR: local CA/certificate/private key files are incomplete in $PD" >&2; exit 1;
}
ACTUAL_PKI_FILES="$(find "$PD" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)"
EXPECTED_PKI_FILES="$(printf '%s\n' ca.pem P0.pem P1.pem P2.pem "P${PBTA_M9_PARTY_ID}.key" | sort)"
[[ "$ACTUAL_PKI_FILES" == "$EXPECTED_PKI_FILES" ]] || {
  echo "ERROR: PKI directory must contain exactly ca.pem, P0.pem, P1.pem, P2.pem, and the local P${PBTA_M9_PARTY_ID}.key (found: ${ACTUAL_PKI_FILES//$'\n'/, })" >&2; exit 1;
}
for entry in "$PD"/*; do
  [[ -f "$entry" && ! -L "$entry" ]] || { echo "ERROR: PKI entries must be regular files, not symlinks or directories: $entry" >&2; exit 1; }
done
KEY_MODE="$(stat -c '%a' "$PD/P${PBTA_M9_PARTY_ID}.key")"
[[ "$KEY_MODE" == "600" || "$KEY_MODE" == "400" ]] || { echo "ERROR: TLS private key mode must be 0600 or 0400" >&2; exit 1; }
for peer in 0 1 2; do
  cert="$PD/P${peer}.pem"
  [[ -f "$cert" ]] || { echo "ERROR: missing public peer certificate $cert" >&2; exit 1; }
  openssl verify -CAfile "$PD/ca.pem" "$cert" >/dev/null
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null
  openssl x509 -in "$cert" -noout -ext subjectAltName | grep -Fq "DNS:pbta-mpc-p${peer}.local" || {
    echo "ERROR: certificate P${peer}.pem SAN does not contain pbta-mpc-p${peer}.local" >&2; exit 1;
  }
done
cert_pub="$(openssl x509 -in "$PD/P${PBTA_M9_PARTY_ID}.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')"
key_pub="$(openssl pkey -in "$PD/P${PBTA_M9_PARTY_ID}.key" -pubout -outform DER | sha256sum | awk '{print $1}')"
[[ "$cert_pub" == "$key_pub" ]] || { echo "ERROR: local TLS key does not match local certificate" >&2; exit 1; }

[[ -x "$PBTA_M9_REPO_ROOT/mpc/scripts/run-dkg-party.sh" ]] || { echo "ERROR: deployed PBTA source is missing run-dkg-party.sh" >&2; exit 1; }
[[ -f "$PBTA_M9_TPM_ENV_FILE" ]] || { echo "ERROR: TPM environment file missing: $PBTA_M9_TPM_ENV_FILE" >&2; exit 1; }
CONFIGURED_DKG_ANCHOR_NV_INDEX="$PBTA_DKG_ANCHOR_NV_INDEX"
# shellcheck disable=SC1090
source "$PBTA_M9_TPM_ENV_FILE"
PBTA_DKG_ANCHOR_NV_INDEX="$CONFIGURED_DKG_ANCHOR_NV_INDEX"
[[ "${TPM2TOOLS_TCTI:-}" == "swtpm:port=2321" ]] || {
  echo "ERROR: TPM2TOOLS_TCTI must be swtpm:port=2321 for this VM's loopback swtpm" >&2; exit 1;
}
export TPM2TOOLS_TCTI
tpm2_getcap properties-fixed >/dev/null
tpm2_nvreadpublic "$PBTA_DKG_ANCHOR_NV_INDEX" >/dev/null || {
  echo "ERROR: DKG NV index is not readable on this VM: $PBTA_DKG_ANCHOR_NV_INDEX" >&2; exit 1;
}

printf 'PBTA_M92_REMOTE_DKG_PREFLIGHT: PASS\nparty=%s\nprivate_ip=%s\nlocal_bind=%s\n' \
  "$PBTA_M9_PARTY_ID" "$expected_ip" "$PBTA_M9_LOCAL_BIND"
printf 'chain_id=%s\nexecutor=%s\nceremony_id=%s\nepoch=%s\n' \
  "$PBTA_M9_CHAIN_ID" "$PBTA_M9_EXECUTOR" "$PBTA_M9_CEREMONY_ID" "$PBTA_M9_EPOCH"
printf 'pki_root=%s\nstate_dir=%s\ndkg_anchor_nv_index=%s\n' \
  "$PBTA_M9_PKI_ROOT" "$PBTA_M9_STATE_DIR" "$PBTA_DKG_ANCHOR_NV_INDEX"
echo 'TPM NV index is present; verify from tpm2_nvreadpublic output/documentation that it is a 32-byte SHA-256 NV Extend index.'
