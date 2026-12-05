#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MPC_DIR="$ROOT/mpc"
MP_SPDZ_HOME="${MP_SPDZ_HOME:-$MPC_DIR/vendor/MP-SPDZ}"

usage() {
  cat >&2 <<'USAGE'
Usage:
  mpc/scripts/run-local.sh PARTIES REQUESTED_AMOUNT MAX_TOTAL_RISK \
    SESSION_ID AUTHORIZATION_DIGEST INPUT_COMMITMENT_ROOT INPUT_DIR

The local harness runs all parties on one machine for development/testing only.
USAGE
  exit 2
}

[[ $# -eq 7 ]] || usage
PARTIES="$1"
REQUESTED_AMOUNT="$2"
MAX_TOTAL_RISK="$3"
SESSION_ID="${4#0x}"
AUTH_DIGEST="${5#0x}"
INPUT_ROOT="${6#0x}"
INPUT_DIR="$7"

for command_name in cast python3 awk xxd; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: $command_name" >&2
    exit 1
  }
done
[[ -x "$MP_SPDZ_HOME/Scripts/compile-run.py" ]] || {
  echo "ERROR: MP-SPDZ is not installed. Run mpc/scripts/install-mpspdz.sh" >&2
  exit 1
}
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || {
  echo "ERROR: mascot-party.x is missing. Re-run mpc/scripts/install-mpspdz.sh" >&2
  exit 1
}

# Require canonical decimal strings and bound their lengths before Bash arithmetic.
# This avoids octal interpretation of leading-zero values and integer overflow.
if ! [[ "$PARTIES" =~ ^[1-9][0-9]?$ ]] ||
   (( 10#$PARTIES < 2 || 10#$PARTIES > 16 )); then
  echo "ERROR: PARTIES must be a canonical decimal integer between 2 and 16" >&2
  exit 1
fi
if ! [[ "$REQUESTED_AMOUNT" =~ ^[1-9][0-9]{0,10}$ ]] ||
   (( 10#$REQUESTED_AMOUNT > 10#$PARTIES * 1000000000 )); then
  echo "ERROR: REQUESTED_AMOUNT must be between 1 and PARTIES * 1,000,000,000" >&2
  exit 1
fi
if ! [[ "$MAX_TOTAL_RISK" =~ ^(0|[1-9][0-9]{0,5})$ ]] ||
   (( 10#$MAX_TOTAL_RISK > 10#$PARTIES * 10000 )); then
  echo "ERROR: MAX_TOTAL_RISK must be between 0 and PARTIES * 10,000" >&2
  exit 1
fi
for value in "$SESSION_ID" "$AUTH_DIGEST" "$INPUT_ROOT"; do
  [[ "$value" =~ ^[0-9a-fA-F]{64}$ ]] || {
    echo "ERROR: session, authorization digest, and input root must be bytes32 hex values" >&2
    exit 1
  }
done
SESSION_ID="$(printf '%s' "$SESSION_ID" | tr '[:upper:]' '[:lower:]')"
AUTH_DIGEST="$(printf '%s' "$AUTH_DIGEST" | tr '[:upper:]' '[:lower:]')"
INPUT_ROOT="$(printf '%s' "$INPUT_ROOT" | tr '[:upper:]' '[:lower:]')"

POLICY_OUTPUT="$(MP_SPDZ_HOME="$MP_SPDZ_HOME" "$MPC_DIR/scripts/derive-policy-id.sh")"
POLICY_ID="$(printf '%s\n' "$POLICY_OUTPUT" | awk -F= '$1 == "policy_id" {print $2}')"
[[ "$POLICY_ID" =~ ^0x[0-9a-f]{64}$ ]] || {
  echo "ERROR: failed to derive a valid policy_id" >&2
  exit 1
}

CONTEXT_TAG_HEX="$(printf '%s' 'PBTA-MPC-CTX-v1' | xxd -p | tr -d '\n')"
CONTEXT_PREIMAGE="${CONTEXT_TAG_HEX}${SESSION_ID}${AUTH_DIGEST}${POLICY_ID#0x}${INPUT_ROOT}"
CONTEXT_ID="$(cast keccak "0x${CONTEXT_PREIMAGE}" | tr '[:upper:]' '[:lower:]' | tail -n 1)"
[[ "$CONTEXT_ID" =~ ^0x[0-9a-f]{64}$ ]] || {
  echo "ERROR: failed to derive context_id" >&2
  exit 1
}

INPUT_DIR="$(cd "$INPUT_DIR" && pwd)"
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pbta-mpc-v1.XXXXXX")"
OUTPUT_PREFIX="$RUN_DIR/gate"
INPUT_PREFIX="$RUN_DIR/Input"
cleanup() {
  rm -rf "$RUN_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Use a private, run-scoped input prefix rather than MP-SPDZ's shared
# Player-Data directory. This prevents stale-file collisions and unsafe cleanup.
python3 "$MPC_DIR/scripts/stage-inputs.py" "$INPUT_DIR" \
  "$RUN_DIR" "$PARTIES"
cp "$MPC_DIR/Program/Source/pbta_policy.mpc" \
  "$MP_SPDZ_HOME/Programs/Source/pbta_policy.mpc"

PROGRAM_ARGS=(
  "$PARTIES"
  "$REQUESTED_AMOUNT"
  "$MAX_TOTAL_RISK"
  "$CONTEXT_ID"
)
RUNTIME_ARGS=(-- "-N" "$PARTIES" "-S" "40" "-IF" "$INPUT_PREFIX" "-OF" "$OUTPUT_PREFIX")

(
  cd "$MP_SPDZ_HOME"
  python3 Scripts/compile-run.py -P \
    170141183460469231731687303715884105727 \
    -E mascot pbta_policy "${PROGRAM_ARGS[@]}" "${RUNTIME_ARGS[@]}"
)

for ((party=0; party<PARTIES; party++)); do
  output_file="${OUTPUT_PREFIX}-P${party}-0"
  if [[ ! -f "$output_file" ]]; then
    echo "ERROR: no party-local MPC output for party $party" >&2
    exit 1
  fi
  decision="$(awk -v expected_context="$CONTEXT_ID" '
    $1 == "PBTA_MPC_RESULT_V1" {
      total++
      if (NF == 3 && $2 == expected_context && ($3 == "0" || $3 == "1")) {
        valid++
        result = $3
      }
    }
    END {
      if (total != 1 || valid != 1) exit 1
      print result
    }
  ' "$output_file")" || {
    echo "ERROR: missing, malformed, duplicate, or context-mismatched output for party $party" >&2
    exit 1
  }
  if [[ "$decision" != "0" && "$decision" != "1" ]]; then
    echo "ERROR: invalid policy decision from party $party" >&2
    exit 1
  fi
  if (( party == 0 )); then
    COMMON_DECISION="$decision"
  elif [[ "$decision" != "$COMMON_DECISION" ]]; then
    echo "ERROR: computing parties disagree on the decision" >&2
    exit 1
  fi
done

printf '%s\n' "$POLICY_OUTPUT"
echo "context_id=$CONTEXT_ID"
echo "parties=$PARTIES"
echo "MASCOT_POLICY_V1: PASS"
echo "accepted=$COMMON_DECISION"
echo "Note: the result is local-runner output, not an authenticated Milestone 7 signer receipt."
