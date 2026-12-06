
#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MPC_DIR="$ROOT/mpc"

# Party-specific runtime home. Contains the participant's own Player-Data.
MP_SPDZ_HOME="${MP_SPDZ_HOME:-$MPC_DIR/vendor/MP-SPDZ}"

# Canonical MP-SPDZ installation. Contains Git metadata and compiler source.
POLICY_MP_SPDZ_HOME="${PBTA_MP_SPDZ_CANONICAL_HOME:-$MPC_DIR/vendor/MP-SPDZ}"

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

[[ "$PARTIES" =~ ^([2-9]|1[0-6])$ ]] || {
    echo "ERROR: invalid party count" >&2
    exit 1
}

[[ "$REQUESTED_AMOUNT" =~ ^[1-9][0-9]{0,10}$ ]] || {
    echo "ERROR: invalid requested amount" >&2
    exit 1
}

[[ "$MAX_TOTAL_RISK" =~ ^(0|[1-9][0-9]{0,5})$ ]] || {
    echo "ERROR: invalid risk limit" >&2
    exit 1
}

(( 10#$REQUESTED_AMOUNT <= 10#$PARTIES * 1000000000 )) || {
    echo "ERROR: requested amount exceeds the PolicyV1 bound" >&2
    exit 1
}

(( 10#$MAX_TOTAL_RISK <= 10#$PARTIES * 10000 )) || {
    echo "ERROR: risk limit exceeds the PolicyV1 bound" >&2
    exit 1
}

[[ "$CONTEXT_ID" =~ ^0x[0-9a-f]{64}$ ]] || {
    echo "ERROR: invalid context ID" >&2
    exit 1
}

[[ "$EXPECTED_POLICY_ID" =~ ^0x[0-9a-f]{64}$ ]] || {
    echo "ERROR: invalid policy ID" >&2
    exit 1
}

# Validate the participant runtime home.
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || {
    echo "ERROR: mascot-party.x missing or not executable: $MP_SPDZ_HOME" >&2
    exit 1
}

[[ -f "$MP_SPDZ_HOME/compile.py" ]] || {
    echo "ERROR: compile.py missing in runtime home: $MP_SPDZ_HOME" >&2
    exit 1
}

[[ -d "$MP_SPDZ_HOME/Programs/Source" ]] || {
    echo "ERROR: runtime Programs/Source directory is missing" >&2
    exit 1
}

# Validate the canonical installation.
[[ -d "$POLICY_MP_SPDZ_HOME/.git" ]] || {
    echo "ERROR: canonical MP-SPDZ Git metadata missing: $POLICY_MP_SPDZ_HOME" >&2
    exit 1
}

[[ -f "$POLICY_MP_SPDZ_HOME/compile.py" ]] || {
    echo "ERROR: canonical compile.py is missing" >&2
    exit 1
}

command -v flock >/dev/null 2>&1 || {
    echo "ERROR: flock is required" >&2
    exit 1
}

command -v cast >/dev/null 2>&1 || {
    echo "ERROR: Foundry cast is required" >&2
    exit 1
}

# Both homes must share the same Programs tree. This ensures the program
# compiled centrally is visible to the participant's MASCOT runtime.
RUNTIME_PROGRAMS="$(readlink -f "$MP_SPDZ_HOME/Programs")"
CANONICAL_PROGRAMS="$(readlink -f "$POLICY_MP_SPDZ_HOME/Programs")"

[[ -n "$RUNTIME_PROGRAMS" && "$RUNTIME_PROGRAMS" == "$CANONICAL_PROGRAMS" ]] || {
    echo "ERROR: party runtime and canonical installation do not share Programs" >&2
    echo "Runtime Programs:   $RUNTIME_PROGRAMS" >&2
    echo "Canonical Programs: $CANONICAL_PROGRAMS" >&2
    exit 1
}

# Derive the policy identity exclusively from the canonical installation.
POLICY_OUTPUT="$(
    MP_SPDZ_HOME="$POLICY_MP_SPDZ_HOME" \
        bash "$MPC_DIR/scripts/derive-policy-id.sh"
)"

ACTUAL_POLICY_ID="$(
    printf '%s\n' "$POLICY_OUTPUT" |
        awk -F= '$1 == "policy_id" {print tolower($2)}'
)"

[[ "$ACTUAL_POLICY_ID" =~ ^0x[0-9a-f]{64}$ ]] || {
    echo "ERROR: failed to derive a valid policy ID" >&2
    exit 1
}

[[ "$ACTUAL_POLICY_ID" == "$EXPECTED_POLICY_ID" ]] || {
    echo "ERROR: locally derived policy ID differs from approved policy ID" >&2
    echo "Expected: $EXPECTED_POLICY_ID" >&2
    echo "Actual:   $ACTUAL_POLICY_ID" >&2
    exit 1
}

PROGRAM_NAME="pbta_policy-${PARTIES}-${REQUESTED_AMOUNT}-${MAX_TOTAL_RISK}-${CONTEXT_ID}"

# Lock the canonical tree because all parties share this Programs directory.
exec 9>"$POLICY_MP_SPDZ_HOME/.pbta-policy-compile.lock"
flock -x 9

# Stage the approved source into the canonical MP-SPDZ source directory.
cp "$MPC_DIR/Program/Source/pbta_policy.mpc" \
    "$POLICY_MP_SPDZ_HOME/Programs/Source/pbta_policy.mpc"

SCHEDULE="$POLICY_MP_SPDZ_HOME/Programs/Schedules/${PROGRAM_NAME}.sch"
BYTECODE="$POLICY_MP_SPDZ_HOME/Programs/Bytecode/${PROGRAM_NAME}-0.bc"

# Compile from the canonical working directory. Do not invoke compile.py
# with the party-specific symlinked home as the current working directory.
if [[ ! -f "$SCHEDULE" || ! -f "$BYTECODE" ]]; then
    (
        cd "$POLICY_MP_SPDZ_HOME"
        python3 compile.py -P "$PRIME" -E mascot \
            pbta_policy "$PARTIES" "$REQUESTED_AMOUNT" "$MAX_TOTAL_RISK" "$CONTEXT_ID" >&2
    )
fi

[[ -f "$SCHEDULE" && -f "$BYTECODE" ]] || {
    echo "ERROR: MP-SPDZ did not produce the expected schedule and bytecode" >&2
    exit 1
}

# Verify that the runtime home can see the compiled artifacts.
[[ -f "$MP_SPDZ_HOME/Programs/Schedules/${PROGRAM_NAME}.sch" ]] || {
    echo "ERROR: compiled schedule is not visible to the party runtime home" >&2
    exit 1
}

[[ -f "$MP_SPDZ_HOME/Programs/Bytecode/${PROGRAM_NAME}-0.bc" ]] || {
    echo "ERROR: compiled bytecode is not visible to the party runtime home" >&2
    exit 1
}

printf 'policy_id=%s\n' "$ACTUAL_POLICY_ID"
printf 'context_id=%s\n' "$CONTEXT_ID"
printf 'program_name=%s\n' "$PROGRAM_NAME"
printf 'runtime_home=%s\n' "$MP_SPDZ_HOME"
printf 'canonical_home=%s\n' "$POLICY_MP_SPDZ_HOME"
printf 'programs_directory=%s\n' "$CANONICAL_PROGRAMS"
