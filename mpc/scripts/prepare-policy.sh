#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MPC_DIR="$ROOT/mpc"
MP_SPDZ_HOME="${MP_SPDZ_HOME:-$MPC_DIR/vendor/MP-SPDZ}"
PRIME="170141183460469231731687303715884105727"

usage() {
  echo "Usage: prepare-policy.sh PARTIES REQUESTED_AMOUNT MAX_TOTAL_RISK CONTEXT_ID EXPECTED_POLICY_ID" >&2
  exit 2
}

[[ $# -eq 5 ]] || usage
PARTIES="$1"
REQUESTED_AMOUNT="$2"
MAX_TOTAL_RISK="$3"
CONTEXT_ID="$(printf '%s' "$4" | tr '[:upper:]' '[:lower:]')"
EXPECTED_POLICY_ID="$(printf '%s' "$5" | tr '[:upper:]' '[:lower:]')"

[[ "$PARTIES" =~ ^([2-9]|1[0-6])$ ]] || { echo "ERROR: invalid party count" >&2; exit 1; }
[[ "$REQUESTED_AMOUNT" =~ ^[1-9][0-9]{0,10}$ ]] || { echo "ERROR: invalid requested amount" >&2; exit 1; }
[[ "$MAX_TOTAL_RISK" =~ ^(0|[1-9][0-9]{0,5})$ ]] || { echo "ERROR: invalid risk limit" >&2; exit 1; }
(( 10#$REQUESTED_AMOUNT <= 10#$PARTIES * 1000000000 )) || { echo "ERROR: requested amount exceeds the PolicyV1 bound" >&2; exit 1; }
(( 10#$MAX_TOTAL_RISK <= 10#$PARTIES * 10000 )) || { echo "ERROR: risk limit exceeds the PolicyV1 bound" >&2; exit 1; }
[[ "$CONTEXT_ID" =~ ^0x[0-9a-f]{64}$ ]] || { echo "ERROR: invalid context ID" >&2; exit 1; }
[[ "$EXPECTED_POLICY_ID" =~ ^0x[0-9a-f]{64}$ ]] || { echo "ERROR: invalid policy ID" >&2; exit 1; }

[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing" >&2; exit 1; }
[[ -f "$MP_SPDZ_HOME/compile.py" ]] || { echo "ERROR: MP-SPDZ compile.py missing" >&2; exit 1; }
command -v flock >/dev/null 2>&1 || { echo "ERROR: flock is required for concurrent signer compilation" >&2; exit 1; }
command -v cast >/dev/null 2>&1 || { echo "ERROR: Foundry cast is required" >&2; exit 1; }

POLICY_OUTPUT="$(MP_SPDZ_HOME="$MP_SPDZ_HOME" "$MPC_DIR/scripts/derive-policy-id.sh")"
ACTUAL_POLICY_ID="$(printf '%s\n' "$POLICY_OUTPUT" | awk -F= '$1 == "policy_id" {print tolower($2)}')"
[[ "$ACTUAL_POLICY_ID" == "$EXPECTED_POLICY_ID" ]] || {
  echo "ERROR: locally derived policy ID differs from the signer's approved policy ID" >&2
  exit 1
}

# The full context is independently reconstructed from session/digest/policy/root
# by the Rust gate. This helper verifies the policy build and compiles the exact
# context-specific program name for all participants.
PROGRAM_NAME="pbta_policy-${PARTIES}-${REQUESTED_AMOUNT}-${MAX_TOTAL_RISK}-${CONTEXT_ID}"

exec 9>"$MP_SPDZ_HOME/.pbta-policy-compile.lock"
flock -x 9
cp "$MPC_DIR/Program/Source/pbta_policy.mpc" \
  "$MP_SPDZ_HOME/Programs/Source/pbta_policy.mpc"

SCHEDULE="$MP_SPDZ_HOME/Programs/Schedules/${PROGRAM_NAME}.sch"
BYTECODE="$MP_SPDZ_HOME/Programs/Bytecode/${PROGRAM_NAME}-0.bc"
if [[ ! -f "$SCHEDULE" || ! -f "$BYTECODE" ]]; then
  (
    cd "$MP_SPDZ_HOME"
    python3 compile.py -P "$PRIME" -E mascot \
      pbta_policy "$PARTIES" "$REQUESTED_AMOUNT" "$MAX_TOTAL_RISK" "$CONTEXT_ID" >&2
  )
fi
[[ -f "$SCHEDULE" && -f "$BYTECODE" ]] || {
  echo "ERROR: MP-SPDZ compilation did not produce the expected program artifacts" >&2
  exit 1
}

printf 'policy_id=%s\n' "$ACTUAL_POLICY_ID"
printf 'context_id=%s\n' "$CONTEXT_ID"
printf 'program_name=%s\n' "$PROGRAM_NAME"
