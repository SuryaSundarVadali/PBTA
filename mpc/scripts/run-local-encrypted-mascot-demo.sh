#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MP_SPDZ_HOME="${1:-$ROOT/mpc/vendor/MP-SPDZ}"
PKI_ROOT="${2:-$HOME/.local/state/pbta/m9-dev-pki}"
KEY_DIR="${3:-$HOME/.local/state/pbta/mpc-gate/keys}"
STATE_ROOT="${4:-$HOME/.local/state/pbta/m9-encrypted-mascot}"
HOMES_ROOT="${5:-$HOME/.local/state/pbta/m9-mp-spdz-homes}"

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing" >&2; exit 1; }
for party in 0 1 2; do
  [[ -f "$KEY_DIR/party-${party}.key" && -f "$KEY_DIR/party-${party}.nonce.key" ]] || {
    echo "ERROR: M7 gate/nonce keys for party ${party} are missing; run init-local-gate-keys.sh first" >&2
    exit 1
  }
done

umask 077
mkdir -p "$STATE_ROOT"
chmod 700 "$STATE_ROOT"
"$ROOT/mpc/scripts/create-local-mpc-tls-homes.sh" "$MP_SPDZ_HOME" "$PKI_ROOT" "$HOMES_ROOT" 3
cargo build --manifest-path "$ROOT/Cargo.toml" -p pbta-signer --example mpc_gate_local_demo

run_case() {
  local label="$1"
  local limit="$2"
  local expected="$3"
  local session input_root state_dir log_file
  session="0x$(openssl rand -hex 32)"
  input_root="0x$(openssl rand -hex 32)"
  state_dir="$STATE_ROOT/$label"
  log_file="$STATE_ROOT/$label.log"
  mkdir -p "$state_dir"
  chmod 700 "$state_dir"
  echo "Running encrypted-MASCOT $label case (limit=$limit)..."
  PBTA_MPC_PARTY_HOME_ROOT="$HOMES_ROOT" \
  PBTA_MPC_ENCRYPTED_TRANSPORT=1 \
    cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p pbta-signer \
      --example mpc_gate_local_demo -- \
      1000000000 "$limit" "$session" "$input_root" \
      "$state_dir" "$KEY_DIR" "$MP_SPDZ_HOME" 2>&1 | tee "$log_file"
  grep -q "^accepted=${expected}$" "$log_file" || {
    echo "ERROR: $label case did not produce accepted=$expected" >&2
    exit 1
  }
  if [[ "$expected" == "1" ]]; then
    grep -q '^frost_round1_commitment_created=1$' "$log_file" || exit 1
  else
    grep -q '^frost_round1_commitment_created=0$' "$log_file" || exit 1
  fi
}

run_case accepted 100 1
run_case denied 80 0

echo "PBTA_M9_ENCRYPTED_MASCOT_LOCAL_V1: PASS"
echo "All processes used distinct MP-SPDZ Player-Data directories and mascot-party.x -e."
echo "DEVELOPMENT ONLY: the three signer processes share one physical host."
