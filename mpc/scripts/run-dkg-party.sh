#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ $# -eq 13 ]] || {
  echo "Usage: run-dkg-party.sh PARTY_ID CHAIN_ID EXECUTOR CEREMONY_ID PREVIOUS_GROUP_KEY_ID EPOCH LOCAL_BIND P0_ADDR P1_ADDR P2_ADDR PKI_ROOT STATE_DIR DKG_KEY_FILE" >&2
  exit 2
}
PARTY_ID="$1"
STATE_DIR="${12}"
DKG_KEY_FILE="${13}"

[[ "$PARTY_ID" =~ ^[0-2]$ ]] || { echo "ERROR: PARTY_ID must be 0, 1, or 2" >&2; exit 2; }
[[ -f "$DKG_KEY_FILE" ]] || { echo "ERROR: participant-local DKG key file is missing" >&2; exit 1; }
[[ -d "$STATE_DIR" ]] || { mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"; }

PBTA_M9_REQUIRE_ANCHORS="${PBTA_M9_REQUIRE_ANCHORS:-1}"
export PBTA_M9_REQUIRE_ANCHORS
if [[ "$PBTA_M9_REQUIRE_ANCHORS" == "1" ]]; then
  [[ -n "${PBTA_DKG_ANCHOR_NV_INDEX:-}" ]] || {
    echo "ERROR: production DKG requires PBTA_DKG_ANCHOR_NV_INDEX" >&2
    exit 1
  }
fi

cd "$ROOT"
exec cargo run --release -p pbta-signer --example distributed_dkg_peer -- "$@"
