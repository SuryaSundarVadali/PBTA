#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INDEX="${1:-0x0150003f}"

command -v tpm2_nvdefine >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }
command -v tpm2_nvread >/dev/null 2>&1 || { echo "ERROR: tpm2-tools is required" >&2; exit 1; }

if tpm2_nvread -C o -s 32 -o /dev/null "$INDEX" >/dev/null 2>&1; then
  echo "Using existing dedicated test NV index: $INDEX" >&2
else
  tpm2_nvdefine -C o -s 32 -g sha256 -a "ownerread|ownerwrite|nt=extend" "$INDEX"
fi

cd "$ROOT"
cargo run -p pbta-signer --example tpm2_nv_extend_smoke -- "$INDEX"
