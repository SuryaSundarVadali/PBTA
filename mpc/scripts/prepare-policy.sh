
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
    echo "Usage: prepare-policy.sh PARTIES REQUESTED_AMOUNT MAX_TOTAL_RISK CONTEXT_ID EXPECTED_POLICY_ID PRECOMMIT_CONTEXT INPUT_ROOT LEAF_HASHES_CSV" >&2
    exit 2
}

[[ $# -eq 8 ]] || usage

PARTIES="$1"
REQUESTED_AMOUNT="$2"
MAX_TOTAL_RISK="$3"
CONTEXT_ID="$(printf '%s' "$4" | tr '[:upper:]' '[:lower:]')"
EXPECTED_POLICY_ID="$(printf '%s' "$5" | tr '[:upper:]' '[:lower:]')"
PRECOMMIT_CONTEXT="$(printf '%s' "$6" | tr '[:upper:]' '[:lower:]')"
INPUT_ROOT="$(printf '%s' "$7" | tr '[:upper:]' '[:lower:]')"
LEAF_HASHES_CSV="$(printf '%s' "$8" | tr '[:upper:]' '[:lower:]')"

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

[[ "$PRECOMMIT_CONTEXT" =~ ^0x[0-9a-f]{64}$ ]] || {
    echo "ERROR: invalid PBTA-in-v1 precommit context" >&2
    exit 1
}

[[ "$INPUT_ROOT" =~ ^0x[0-9a-f]{64}$ ]] || {
    echo "ERROR: invalid PBTA-in-v1 input root" >&2
    exit 1
}

IFS=',' read -r -a LEAF_HASHES <<< "$LEAF_HASHES_CSV"
[[ "${#LEAF_HASHES[@]}" -eq "$PARTIES" ]] || {
    echo "ERROR: PBTA-in-v1 leaf manifest must contain exactly $PARTIES hashes" >&2
    exit 1
}
for leaf_hash in "${LEAF_HASHES[@]}"; do
    [[ "$leaf_hash" =~ ^0x[0-9a-f]{64}$ ]] || {
        echo "ERROR: malformed PBTA-in-v1 leaf hash" >&2
        exit 1
    }
done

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

# Validate the canonical installation. A submodule's .git entry is commonly
# a file pointing into the superproject's modules directory, not a directory.
git -C "$POLICY_MP_SPDZ_HOME" rev-parse --git-dir >/dev/null 2>&1 || {
    echo "ERROR: canonical MP-SPDZ Git metadata missing: $POLICY_MP_SPDZ_HOME" >&2
    exit 1
}

[[ -f "$POLICY_MP_SPDZ_HOME/compile.py" ]] || {
    echo "ERROR: canonical compile.py is missing" >&2
    exit 1
}

for required_command in flock cmp sha256sum readlink; do
    command -v "$required_command" >/dev/null 2>&1 || {
        echo "ERROR: $required_command is required" >&2
        exit 1
    }
done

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

# Canonical public compile configuration. MP-SPDZ includes positional
# arguments in artifact filenames; passing the full leaf list directly would
# exceed common filesystem filename limits. This file contains public values
# only (context, root, and leaf hashes), never private policy inputs or salts.
CONFIG_JSON="$(python3 - "$PARTIES" "$REQUESTED_AMOUNT" "$MAX_TOTAL_RISK" \
    "$CONTEXT_ID" "$PRECOMMIT_CONTEXT" "$INPUT_ROOT" \
    "$EXPECTED_POLICY_ID" "$LEAF_HASHES_CSV" <<'PY'
import json
import sys

parties, amount, risk, context, precommit, root, policy_id, leaves = sys.argv[1:]
value = {
    "party_count": int(parties),
    "requested_amount": int(amount),
    "max_total_risk": int(risk),
    "context_id": context,
    "precommit_context": precommit,
    "input_commitment_root": root,
    "policy_id": policy_id,
    "leaf_hashes": leaves.split(","),
}
print(json.dumps(value, sort_keys=True, separators=(",", ":")), end="")
PY
)"
CONFIG_ID="$(printf '%s' "$CONFIG_JSON" | sha256sum | awk '{print $1}')"
CONFIG_DIR="$POLICY_MP_SPDZ_HOME/Programs/Public-Input"
CONFIG_PATH="$CONFIG_DIR/pbta_policy_config_${CONFIG_ID}.json"
SOURCE_PATH="$MPC_DIR/Program/Source/pbta_policy.mpc"
SOURCE_SHA256="$(sha256sum "$SOURCE_PATH" | awk '{print $1}')"
SOURCE_NAME="pbta_policy_in_v1_${SOURCE_SHA256:0:16}"
PROGRAM_NAME="${SOURCE_NAME}-${CONFIG_ID}"

# Lock the canonical tree because all parties share this Programs directory.
exec 9>"$POLICY_MP_SPDZ_HOME/.pbta-policy-compile.lock"
flock -x 9

mkdir -p "$CONFIG_DIR"
if [[ -e "$CONFIG_PATH" || -L "$CONFIG_PATH" ]]; then
    [[ -f "$CONFIG_PATH" && ! -L "$CONFIG_PATH" ]] || {
        echo "ERROR: refusing non-regular public policy config: $CONFIG_PATH" >&2
        exit 1
    }
    [[ "$(cat "$CONFIG_PATH")" == "$CONFIG_JSON" ]] || {
        echo "ERROR: content-addressed policy config differs from its identifier" >&2
        exit 1
    }
else
    CONFIG_TMP="$CONFIG_PATH.tmp.$$"
    (umask 077; printf '%s' "$CONFIG_JSON" > "$CONFIG_TMP")
    chmod 600 "$CONFIG_TMP"
    mv "$CONFIG_TMP" "$CONFIG_PATH"
fi

# Stage the approved source under a content-derived, versioned basename. Never
# overwrite the existing untracked Programs/Source/pbta_policy.mpc (or any
# other user source). A previously staged file is accepted only byte-for-byte.
STAGED_SOURCE="$POLICY_MP_SPDZ_HOME/Programs/Source/${SOURCE_NAME}.mpc"
if [[ -e "$STAGED_SOURCE" || -L "$STAGED_SOURCE" ]]; then
    [[ -f "$STAGED_SOURCE" && ! -L "$STAGED_SOURCE" ]] || {
        echo "ERROR: refusing non-regular staged PBTA source: $STAGED_SOURCE" >&2
        exit 1
    }
    cmp -s "$SOURCE_PATH" "$STAGED_SOURCE" || {
        echo "ERROR: staged PBTA source does not match its content-derived name" >&2
        exit 1
    }
else
    SOURCE_TMP="$STAGED_SOURCE.tmp.$$"
    cp "$SOURCE_PATH" "$SOURCE_TMP"
    chmod 0644 "$SOURCE_TMP"
    mv "$SOURCE_TMP" "$STAGED_SOURCE"
fi

SCHEDULE="$POLICY_MP_SPDZ_HOME/Programs/Schedules/${PROGRAM_NAME}.sch"
BYTECODE="$POLICY_MP_SPDZ_HOME/Programs/Bytecode/${PROGRAM_NAME}-0.bc"

# Compile from the canonical working directory. Only the short config ID is
# positional, keeping the MP-SPDZ artifact name below NAME_MAX.
if [[ ! -f "$SCHEDULE" || ! -f "$BYTECODE" ]]; then
    (
        cd "$POLICY_MP_SPDZ_HOME"
        python3 compile.py -P "$PRIME" -E mascot -Y "$SOURCE_NAME" "$CONFIG_ID" >&2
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
printf 'config_id=%s\n' "$CONFIG_ID"
printf 'source_name=%s\n' "$SOURCE_NAME"
printf 'program_name=%s\n' "$PROGRAM_NAME"
printf 'runtime_home=%s\n' "$MP_SPDZ_HOME"
printf 'canonical_home=%s\n' "$POLICY_MP_SPDZ_HOME"
printf 'programs_directory=%s\n' "$CANONICAL_PROGRAMS"
