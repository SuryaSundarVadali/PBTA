#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKI_ROOT="${1:-$HOME/.local/state/pbta/m9-dev-pki}"
STATE_ROOT="${2:-$HOME/.local/state/pbta/m9-dkg/state}"
KEY_DIR="${3:-$HOME/.local/state/pbta/m9-dkg/keys}"
BASE_PORT="${4:-39110}"
CHAIN_ID="${PBTA_CHAIN_ID:-20261205}"
EXECUTOR="${PBTA_EXECUTOR:-0x1111111111111111111111111111111111111111}"

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
# This single-host harness is explicitly development-only and uses no TPM anchor.
export PBTA_M9_REQUIRE_ANCHORS=0
unset PBTA_DKG_ANCHOR_NV_INDEX
[[ -f "$PKI_ROOT/party-0/Player-Data/P0.key" ]] || { echo "ERROR: P0 PKI bundle is missing" >&2; exit 1; }
[[ -f "$PKI_ROOT/party-1/Player-Data/P1.key" ]] || { echo "ERROR: P1 PKI bundle is missing" >&2; exit 1; }
[[ -f "$PKI_ROOT/party-2/Player-Data/P2.key" ]] || { echo "ERROR: P2 PKI bundle is missing" >&2; exit 1; }

umask 077
mkdir -p "$STATE_ROOT" "$KEY_DIR"
chmod 700 "$STATE_ROOT" "$KEY_DIR"
bash "$ROOT/mpc/scripts/init-local-dkg-keys.sh" "$KEY_DIR" 3

cargo build --manifest-path "$ROOT/Cargo.toml" -p pbta-signer --example distributed_dkg_peer
BIN="$ROOT/target/debug/examples/distributed_dkg_peer"
CEREMONY="0x$(openssl rand -hex 32)"
ZERO_GROUP="0x$(printf '0%.0s' {1..64})"
EPOCH=1
P0="127.0.0.1:${BASE_PORT}"
P1="127.0.0.1:$((BASE_PORT + 1))"
P2="127.0.0.1:$((BASE_PORT + 2))"

mkdir -p "$STATE_ROOT/party-0" "$STATE_ROOT/party-1" "$STATE_ROOT/party-2"
chmod 700 "$STATE_ROOT/party-0" "$STATE_ROOT/party-1" "$STATE_ROOT/party-2"

pids=()
cleanup() {
  for pid in "${pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

# Start the highest-ID listeners first. This development harness uses the
# unanchored DKG ledger; it exercises separate processes, but not separate hosts.
# The runner itself retries outbound connections, but this order makes the local
# smoke test deterministic.
"$BIN" 2 "$CHAIN_ID" "$EXECUTOR" "$CEREMONY" "$ZERO_GROUP" "$EPOCH" \
  "$P2" "$P0" "$P1" "$P2" "$PKI_ROOT" "$STATE_ROOT/party-2" "$KEY_DIR/party-2.dkg.key" \
  >"$STATE_ROOT/party-2.log" 2>&1 &
pids+=("$!")
sleep 0.5

"$BIN" 1 "$CHAIN_ID" "$EXECUTOR" "$CEREMONY" "$ZERO_GROUP" "$EPOCH" \
  "$P1" "$P0" "$P1" "$P2" "$PKI_ROOT" "$STATE_ROOT/party-1" "$KEY_DIR/party-1.dkg.key" \
  >"$STATE_ROOT/party-1.log" 2>&1 &
pids+=("$!")
sleep 0.5

"$BIN" 0 "$CHAIN_ID" "$EXECUTOR" "$CEREMONY" "$ZERO_GROUP" "$EPOCH" \
  "$P0" "$P0" "$P1" "$P2" "$PKI_ROOT" "$STATE_ROOT/party-0" "$KEY_DIR/party-0.dkg.key" \
  >"$STATE_ROOT/party-0.log" 2>&1 &
pids+=("$!")

status=0
for pid in "${pids[@]}"; do
  wait "$pid" || status=1
done
pids=()
trap - EXIT INT TERM

for party in 0 1 2; do
  echo "===== PARTY ${party} ====="
  cat "$STATE_ROOT/party-${party}.log"
done

if (( status != 0 )); then
  echo "ERROR: distributed DKG did not complete; ceremony ID remains reserved. Use a fresh ceremony ID." >&2
  exit 1
fi

for party in 0 1 2; do
  grep -q '^M9_DISTRIBUTED_DKG_V1: PASS$' "$STATE_ROOT/party-${party}.log" || {
    echo "ERROR: party ${party} did not report DKG completion" >&2
    exit 1
  }
done

read_party_value() {
  local party="$1"
  local field="$2"
  grep -m1 "^party=${party} ${field}=" "$STATE_ROOT/party-${party}.log" | sed "s/^party=${party} ${field}=//"
}

GROUP_0="$(read_party_value 0 group_key_id)"
GROUP_1="$(read_party_value 1 group_key_id)"
GROUP_2="$(read_party_value 2 group_key_id)"
TRANSCRIPT_0="$(read_party_value 0 transcript_hash)"
TRANSCRIPT_1="$(read_party_value 1 transcript_hash)"
TRANSCRIPT_2="$(read_party_value 2 transcript_hash)"
VOTE_0="$(read_party_value 0 descriptor_vote)"
VOTE_1="$(read_party_value 1 descriptor_vote)"
VOTE_2="$(read_party_value 2 descriptor_vote)"

[[ -n "$GROUP_0" && "$GROUP_0" == "$GROUP_1" && "$GROUP_1" == "$GROUP_2" ]] || {
  echo "ERROR: participants derived different group_key_id values" >&2
  exit 1
}
[[ -n "$TRANSCRIPT_0" && "$TRANSCRIPT_0" == "$TRANSCRIPT_1" && "$TRANSCRIPT_1" == "$TRANSCRIPT_2" ]] || {
  echo "ERROR: participants derived different DKG transcript hashes" >&2
  exit 1
}
[[ -n "$VOTE_0" && "$VOTE_0" == "$VOTE_1" && "$VOTE_1" == "$VOTE_2" ]] || {
  echo "ERROR: participants approved different group descriptors" >&2
  exit 1
}

echo "PBTA_M9_LOCAL_3PARTY_DKG_V1: PASS"
echo "ceremony_id=$CEREMONY"
echo "group_key_id=$GROUP_0"
echo "transcript_hash=$TRANSCRIPT_0"
echo "descriptor_vote=$VOTE_0"
echo "Development-only: all three processes ran on one host. This is not a multi-host acceptance test."
