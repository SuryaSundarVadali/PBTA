#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INDEX="${1:?Usage: test-tpm2-sqlite-rollback.sh FRESH_NV_EXTEND_INDEX}"
INDEX_RAW="${INDEX#0x}"

[[ "$INDEX_RAW" =~ ^[0-9a-fA-F]{8}$ ]] || { echo "ERROR: expected eight hexadecimal digits" >&2; exit 2; }
INDEX_NUMBER=$((16#$INDEX_RAW))
(( INDEX_NUMBER >= 0x01000000 && INDEX_NUMBER <= 0x01ffffff )) || { echo "ERROR: outside TPM NV index range" >&2; exit 2; }
for party in 0 1 2; do
    for offset in 0 1 2; do
        reserved=$((0x01500020 + 3 * party + offset))
        if (( INDEX_NUMBER == reserved )); then
            echo "ERROR: refusing to use a PBTA receipt/nonce/DKG index for the rollback test" >&2
            exit 2
        fi
    done
done
printf -v INDEX '0x%08x' "$INDEX_NUMBER"

command -v tpm2_nvdefine >/dev/null 2>&1 || { echo "ERROR: tpm2-tools required" >&2; exit 1; }
command -v tpm2_nvreadpublic >/dev/null 2>&1 || { echo "ERROR: tpm2-tools required" >&2; exit 1; }
command -v tpm2_nvread >/dev/null 2>&1 || { echo "ERROR: tpm2-tools required" >&2; exit 1; }

if tpm2_nvreadpublic "$INDEX" >/dev/null 2>&1; then
    echo "ERROR: test index already exists. Choose a never-used NV index." >&2
    exit 1
fi

tpm2_nvdefine -C o -s 32 -g sha256 -a "ownerread|ownerwrite|nt=extend" "$INDEX"
PUBLIC="$(tpm2_nvreadpublic "$INDEX")"
for required in "sha256" "ownerread" "ownerwrite" "nt=0x1" "size: 32"; do
    grep -Fq "$required" <<<"$PUBLIC" || { echo "ERROR: new test index has unexpected attributes" >&2; exit 1; }
done

cd "$ROOT"
cargo run -p pbta-signer --example tpm2_sqlite_rollback_smoke -- "$INDEX"
