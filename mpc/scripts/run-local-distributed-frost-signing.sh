#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKI_ROOT="${PBTA_M9_PKI_ROOT:-$HOME/.local/state/pbta/m9-dev-pki}"
KEY_DIR="${PBTA_M9_KEY_DIR:-$HOME/.local/state/pbta/m9-dkg/keys}"
RUNS_ROOT="${PBTA_M9_DKG_RUNS_ROOT:-$HOME/.local/state/pbta/m9-dkg/runs}"
SIGN_RUNS_ROOT="${PBTA_M9_SIGN_RUNS_ROOT:-$HOME/.local/state/pbta/m9-dkg/signing-runs}"
MP_SPDZ_HOME="${MP_SPDZ_HOME:-$ROOT/mpc/vendor/MP-SPDZ}"
BASE_PORT="${PBTA_M9_FROST_PORT:-39311}"
CHAIN_ID="${PBTA_CHAIN_ID:-20261205}"
EXECUTOR="${PBTA_EXECUTOR:-0x1111111111111111111111111111111111111111}"
TARGET="${PBTA_TARGET:-0x2222222222222222222222222222222222222222}"
REQUESTED_AMOUNT="${PBTA_REQUESTED_AMOUNT:-1000000000}"
MAX_TOTAL_RISK="${PBTA_MAX_TOTAL_RISK:-100}"

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing under $MP_SPDZ_HOME" >&2; exit 1; }

DKG_RUN_ROOT=""
while IFS= read -r candidate; do
  valid=1
  for party in 0 1 2; do
    log="$candidate/party-${party}.log"
    if [[ ! -f "$log" ]] || ! grep -qx 'M9_DISTRIBUTED_DKG_V1: PASS' "$log"; then
      valid=0
      break
    fi
  done
  if [[ "$valid" -eq 1 ]]; then
    DKG_RUN_ROOT="$candidate"
    break
  fi
done < <(find "$RUNS_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -nr | cut -d' ' -f2-)

[[ -n "$DKG_RUN_ROOT" ]] || { echo "ERROR: no completed three-party DKG run found" >&2; exit 1; }

bash "$ROOT/mpc/scripts/init-local-frost-signing-keys.sh" "$KEY_DIR"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
STATE_ROOT="$SIGN_RUNS_ROOT/$RUN_ID"
umask 077
mkdir -p "$STATE_ROOT"
chmod 700 "$SIGN_RUNS_ROOT" "$STATE_ROOT"
for party in 0 1 2; do
  mkdir -p "$STATE_ROOT/party-$party"
  chmod 700 "$STATE_ROOT/party-$party"
done

SESSION_ID="0x$(openssl rand -hex 32)"
EXPIRY="$(( $(date +%s) + 3600 ))"

export PBTA_CHAIN_ID="$CHAIN_ID"
export PBTA_EXECUTOR="$EXECUTOR"
export PBTA_TARGET="$TARGET"
export PBTA_REQUESTED_AMOUNT="$REQUESTED_AMOUNT"
export PBTA_MAX_TOTAL_RISK="$MAX_TOTAL_RISK"
export PBTA_SESSION_ID="$SESSION_ID"
export PBTA_EXPIRY="$EXPIRY"
export PBTA_EXPECTED_STATE_VERSION="${PBTA_EXPECTED_STATE_VERSION:-0}"
export PBTA_INPUT_COMMITMENT_ROOT="${PBTA_INPUT_COMMITMENT_ROOT:-0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
export PBTA_MPC_FIRST_PARTY_HOST="127.0.0.1"
export PBTA_MPC_ENCRYPTED_TRANSPORT="0"
export PBTA_MPC_PORT_BASE="${PBTA_MPC_PORT_BASE:-29500}"
export PBTA_MPC_TIMEOUT_SECONDS="${PBTA_MPC_TIMEOUT_SECONDS:-900}"
export PBTA_M9_REQUIRE_ANCHORS="0"

# Development-only private policy fixtures. All three capacities total 1.2B;
# the requested action is 1B and aggregate risk is 90.
export PBTA_PRIVATE_CAPACITY_0="500000000"
export PBTA_PRIVATE_COMPLIANT_0="1"
export PBTA_PRIVATE_RISK_0="40"
export PBTA_PRIVATE_CAPACITY_1="400000000"
export PBTA_PRIVATE_COMPLIANT_1="1"
export PBTA_PRIVATE_RISK_1="30"
export PBTA_PRIVATE_CAPACITY_2="300000000"
export PBTA_PRIVATE_COMPLIANT_2="1"
export PBTA_PRIVATE_RISK_2="20"

BIN="$ROOT/target/debug/examples/distributed_frost_signer"
cargo build --manifest-path "$ROOT/Cargo.toml" -p pbta-signer --example distributed_frost_signer

pids=()
cleanup() {
  for pid in "${pids[@]:-}"; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

# Start P1 first so it can accept P0's mTLS connection after its local MPC gate.
"$BIN" 1 "$DKG_RUN_ROOT" "$STATE_ROOT" "$KEY_DIR" "$PKI_ROOT" "$MP_SPDZ_HOME" \
  "127.0.0.1:$BASE_PORT" "-" >"$STATE_ROOT/party-1.log" 2>&1 &
pids+=("$!")
sleep 0.5

# P2 participates in MASCOT authorization but does not load a FROST share.
"$BIN" 2 "$DKG_RUN_ROOT" "$STATE_ROOT" "$KEY_DIR" "$PKI_ROOT" "$MP_SPDZ_HOME" \
  "-" "-" >"$STATE_ROOT/party-2.log" 2>&1 &
pids+=("$!")
sleep 0.5

# P0 is the lower FROST identifier and is the sole dialer to P1.
"$BIN" 0 "$DKG_RUN_ROOT" "$STATE_ROOT" "$KEY_DIR" "$PKI_ROOT" "$MP_SPDZ_HOME" \
  "-" "127.0.0.1:$BASE_PORT" >"$STATE_ROOT/party-0.log" 2>&1 &
pids+=("$!")

status=0
for pid in "${pids[@]}"; do
  if wait "$pid"; then :; else status=1; fi
done
pids=()
trap - EXIT INT TERM

for party in 0 1 2; do
  echo "========== PARTY $party =========="
  if [[ -f "$STATE_ROOT/party-$party.log" ]]; then cat "$STATE_ROOT/party-$party.log"; else echo "Missing party log"; status=1; fi
done

if (( status != 0 )); then
  echo "ERROR: independent-process FROST signing run failed. State: $STATE_ROOT" >&2
  exit 1
fi

grep -q '^PBTA_M9_DISTRIBUTED_FROST_SIGNING_V1: PASS party=0$' "$STATE_ROOT/party-0.log"
grep -q '^PBTA_M9_DISTRIBUTED_FROST_SIGNING_V1: PASS party=1$' "$STATE_ROOT/party-1.log"
grep -q '^PBTA_M9_MPC_GATE_PARTY_V1: PASS party=2$' "$STATE_ROOT/party-2.log"

HASH_0="$(sed -n 's/^signature_hash=//p' "$STATE_ROOT/party-0.log" | head -1)"
HASH_1="$(sed -n 's/^signature_hash=//p' "$STATE_ROOT/party-1.log" | head -1)"
[[ -n "$HASH_0" && "$HASH_0" == "$HASH_1" ]] || { echo "ERROR: signers derived different signatures" >&2; exit 1; }

echo "PBTA_M9_LOCAL_DISTRIBUTED_FROST_V1: PASS"
echo "dkg_run=$DKG_RUN_ROOT"
echo "signing_run=$STATE_ROOT"
echo "signature_hash=$HASH_0"
echo "Development-only: three local processes; MP-SPDZ transport is not encrypted and no TPM anchors are enabled."
