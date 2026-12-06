#!/usr/bin/env bash
set -euo pipefail

PARTY_ID="${1:-0}"
[[ "$PARTY_ID" =~ ^(0|1|2)$ ]] || {
    echo "Usage: provision-tpm2-anchors.sh PARTY_ID(0..2)" >&2
    exit 2
}

for tool in tpm2_nvdefine tpm2_nvreadpublic; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "ERROR: $tool is required (install tpm2-tools)" >&2
        exit 1
    }
done

BASE=$((0x01500020 + 3 * PARTY_ID))
# Bash indirect expansion is awkward for optional per-party overrides; use explicit cases.
case "$PARTY_ID" in
    0)
        RECEIPT_INDEX="${PBTA_M9_RECEIPT_NV_P0:-$(printf '0x%08x' "$BASE")}"
        NONCE_INDEX="${PBTA_M9_NONCE_NV_P0:-$(printf '0x%08x' "$((BASE + 1))")}"
        DKG_INDEX="${PBTA_M9_DKG_NV_P0:-$(printf '0x%08x' "$((BASE + 2))")}"
        ;;
    1)
        RECEIPT_INDEX="${PBTA_M9_RECEIPT_NV_P1:-$(printf '0x%08x' "$BASE")}"
        NONCE_INDEX="${PBTA_M9_NONCE_NV_P1:-$(printf '0x%08x' "$((BASE + 1))")}"
        DKG_INDEX="${PBTA_M9_DKG_NV_P1:-$(printf '0x%08x' "$((BASE + 2))")}"
        ;;
    2)
        RECEIPT_INDEX="${PBTA_M9_RECEIPT_NV_P2:-$(printf '0x%08x' "$BASE")}"
        NONCE_INDEX="${PBTA_M9_NONCE_NV_P2:-$(printf '0x%08x' "$((BASE + 1))")}"
        DKG_INDEX="${PBTA_M9_DKG_NV_P2:-$(printf '0x%08x' "$((BASE + 2))")}"
        ;;
esac

normalize_index() {
    local index="$1"
    local raw="${index#0x}"
    [[ "$raw" =~ ^[0-9a-fA-F]{8}$ ]] || {
        echo "ERROR: invalid TPM NV index handle: $index" >&2
        exit 2
    }
    local number=$((16#$raw))
    (( number >= 0x01000000 && number <= 0x01ffffff )) || {
        echo "ERROR: TPM NV index is outside the valid range: $index" >&2
        exit 2
    }
    printf '0x%08x' "$number"
}

RECEIPT_INDEX="$(normalize_index "$RECEIPT_INDEX")"
NONCE_INDEX="$(normalize_index "$NONCE_INDEX")"
DKG_INDEX="$(normalize_index "$DKG_INDEX")"
if [[ "$RECEIPT_INDEX" == "$NONCE_INDEX" || "$RECEIPT_INDEX" == "$DKG_INDEX" || "$NONCE_INDEX" == "$DKG_INDEX" ]]; then
    echo "ERROR: receipt, nonce, and DKG NV indices must be distinct on this TPM" >&2
    exit 2
fi

validate_index() {
    local index="$1"
    local public
    public="$(tpm2_nvreadpublic "$index")" || {
        echo "ERROR: cannot read public attributes for NV index $index" >&2
        exit 1
    }
    for required in "sha256" "ownerread" "ownerwrite" "nt=0x1" "size: 32"; do
        if ! grep -Fq "$required" <<<"$public"; then
            echo "ERROR: NV index $index has incompatible attributes; missing '$required'" >&2
            echo "$public" >&2
            exit 1
        fi
    done
}

provision_extend() {
    local index="$1"
    if tpm2_nvreadpublic "$index" >/dev/null 2>&1; then
        echo "Keeping existing TPM NV Extend index: $index"
    else
        echo "Defining TPM NV Extend index: $index"
        tpm2_nvdefine -C o -s 32 -g sha256 \
            -a "ownerread|ownerwrite|nt=extend" "$index"
    fi
    validate_index "$index"
}

provision_extend "$RECEIPT_INDEX"
provision_extend "$NONCE_INDEX"
provision_extend "$DKG_INDEX"

echo
echo "PBTA TPM2 NV Extend anchors provisioned/verified"
echo "party_id: $PARTY_ID"
echo "receipt NV index: $RECEIPT_INDEX"
echo "nonce NV index:   $NONCE_INDEX"
echo "DKG NV index:     $DKG_INDEX"
echo "Provisioning checks public attributes only; it does not read or reset index contents."
echo "Never undefine/reprovision an index to make a restored database pass."
echo "Owner-hierarchy authorization is development-only; restrict it before production."
