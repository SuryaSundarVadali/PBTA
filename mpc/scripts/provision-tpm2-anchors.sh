#!/usr/bin/env bash
set -euo pipefail

PARTY_ID="${1:-0}"
[[ "$PARTY_ID" =~ ^(0|[1-5])$ ]] || { echo "Usage: provision-tpm2-anchors.sh PARTY_ID(0..5)" >&2; exit 2; }
command -v tpm2_nvdefine >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }
command -v tpm2_nvread >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }

# Three independent NV Extend anchors per signer: receipt DB, FROST nonce DB,
# and DKG ceremony DB. For independent hosts, each TPM may use the same three
# default indices; one shared development TPM uses PARTY_ID-specific indices.
BASE=$((0x01500020 + 3 * PARTY_ID))
RECEIPT_INDEX="$(printf '0x%08x' "$BASE")"
NONCE_INDEX="$(printf '0x%08x' "$((BASE + 1))")"
DKG_INDEX="$(printf '0x%08x' "$((BASE + 2))")"

provision_extend() {
  local index="$1"
  if tpm2_nvread -C o -s 32 -o /dev/null "$index" >/dev/null 2>&1; then
    echo "Keeping existing TPM NV Extend anchor: $index" >&2
    return
  fi
  tpm2_nvdefine -C o -s 32 -g sha256 -a "ownerread|ownerwrite|nt=extend" "$index"
  local value
  value="$(tpm2_nvread -C o -s 32 -o - "$index" | od -An -tx1 | tr -d ' \n')"
  [[ "$value" == "0000000000000000000000000000000000000000000000000000000000000000" ]] || { echo "ERROR: newly provisioned anchor $index is not zero" >&2; exit 1; }
}

provision_extend "$RECEIPT_INDEX"
provision_extend "$NONCE_INDEX"
provision_extend "$DKG_INDEX"

echo "PBTA TPM2 NV Extend anchors provisioned/verified"
echo "party_id: $PARTY_ID"
echo "receipt NV index: $RECEIPT_INDEX"
echo "nonce NV index:   $NONCE_INDEX"
echo "DKG NV index:     $DKG_INDEX"
echo "Keep TPM hierarchy authorization and NV provisioning under operator control."
echo "Never undefine/reset an index to make a restored SQLite database pass."
