#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INDEX="${1:-0x0150003f}"
INDEX_RAW="${INDEX#0x}"

[[ "$INDEX_RAW" =~ ^[0-9a-fA-F]{8}$ ]] || {
    echo "ERROR: NV index must be an eight-digit hexadecimal handle" >&2
    exit 2
}
INDEX_NUMBER=$((16#$INDEX_RAW))
(( INDEX_NUMBER >= 0x01000000 && INDEX_NUMBER <= 0x01ffffff )) || {
    echo "ERROR: index is outside TPM NV range" >&2
    exit 2
}

# Protect the nine default participant receipt/nonce/DKG indices.
for party in 0 1 2; do
    for offset in 0 1 2; do
        reserved=$((0x01500020 + 3 * party + offset))
        if (( INDEX_NUMBER == reserved )); then
            echo "ERROR: refusing to use a participant receipt/nonce/DKG index for the smoke test" >&2
            exit 2
        fi
    done
done

printf -v INDEX '0x%08x' "$INDEX_NUMBER"
command -v tpm2_nvdefine >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }
command -v tpm2_nvreadpublic >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }

validate_index() {
    local public="$1"
    for required in "sha256" "ownerread" "ownerwrite" "nt=0x1" "size: 32"; do
        grep -Fq "$required" <<<"$public" || {
            echo "ERROR: incompatible NV index attributes; missing '$required'" >&2
            echo "$public" >&2
            exit 1
        }
    done
}

if public="$(tpm2_nvreadpublic "$INDEX" 2>/dev/null)"; then
    echo "Using existing dedicated test NV index: $INDEX"
else
    echo "Defining dedicated test NV index: $INDEX"
    tpm2_nvdefine -C o -s 32 -g sha256 \
        -a "ownerread|ownerwrite|nt=extend" "$INDEX"
    public="$(tpm2_nvreadpublic "$INDEX")"
fi
validate_index "$public"

cd "$ROOT"
cargo run -p pbta-signer --example tpm2_nv_extend_smoke -- "$INDEX"
