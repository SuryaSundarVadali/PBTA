#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MP_SPDZ_HOME="${1:-$ROOT/mpc/vendor/MP-SPDZ}"
EXPECTED_MP_SPDZ_COMMIT="113c4e47dd94bca9ecab029d2f0abe649bea5c52"
EXPECTED_CIRCUITS_COMMIT="1603ed6aa12348c2ef15ed8395b9b96e4c558b7f"
CASE_SELECTION="${2:-all}"
case "$CASE_SELECTION" in
    all|valid|denied|substituted) ;;
    *) echo "Usage: $0 [MP_SPDZ_HOME] [all|valid|denied|substituted]" >&2; exit 2 ;;
esac
PRIME="170141183460469231731687303715884105727"
PARTY_COUNT=3
SECURITY_PARAMETER=40
REQUESTED_AMOUNT=1000000000
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/pbta-in-v1-policy.XXXXXXXX")"
PIDS=()
CURRENT_SOURCE=""
CURRENT_SCHEDULE=""
CURRENT_BYTECODE=""
CURRENT_CONFIG=""
CURRENT_ARTIFACTS_OWNED=0
SOURCE_OWNED=0

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

cleanup() {
    local pid
    for pid in "${PIDS[@]}"; do
        [[ -n "$pid" ]] || continue
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${PIDS[@]}"; do
        [[ -n "$pid" ]] || continue
        wait "$pid" 2>/dev/null || true
    done
    if [[ "$CURRENT_ARTIFACTS_OWNED" -eq 1 ]]; then
        [[ -z "$CURRENT_SCHEDULE" ]] || rm -f "$CURRENT_SCHEDULE"
        [[ -z "$CURRENT_BYTECODE" ]] || rm -f "$CURRENT_BYTECODE"
        [[ -z "$CURRENT_CONFIG" ]] || rm -f "$CURRENT_CONFIG"
    fi
    if [[ "$SOURCE_OWNED" -eq 1 && -n "$CURRENT_SOURCE" ]]; then
        rm -f "$CURRENT_SOURCE"
    fi
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

command -v git >/dev/null 2>&1 || fail "git is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v timeout >/dev/null 2>&1 || fail "timeout is required"
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || fail "mascot-party.x missing: $MP_SPDZ_HOME"
[[ -f "$MP_SPDZ_HOME/compile.py" ]] || fail "compile.py missing: $MP_SPDZ_HOME"
[[ "$(git -C "$MP_SPDZ_HOME" rev-parse HEAD)" == "$EXPECTED_MP_SPDZ_COMMIT" ]] || fail "MP-SPDZ commit mismatch"
CIRCUITS_DIR="$MP_SPDZ_HOME/Programs/Circuits"
[[ "$(git -C "$CIRCUITS_DIR" rev-parse HEAD)" == "$EXPECTED_CIRCUITS_COMMIT" ]] || fail "Bristol circuit submodule commit mismatch"
[[ -f "$CIRCUITS_DIR/sha256.txt" ]] || fail "pinned sha256.txt circuit missing"

VECTOR="$ROOT/spec/vectors/PBTA-in-v1.json"
SOURCE="$ROOT/mpc/Program/Source/pbta_policy.mpc"
[[ -f "$VECTOR" && -f "$SOURCE" ]] || fail "PBTA-in-v1 vector or integrated policy source is missing"

# Use a content-derived source basename. Never overwrite the existing
# untracked MP-SPDZ Programs/Source/pbta_policy.mpc or any user source.
SOURCE_SHA256="$(sha256sum "$SOURCE" | awk '{print $1}')"
SOURCE_NAME="pbta_policy_in_v1_test_${SOURCE_SHA256:0:16}_$$"
STAGED_SOURCE="$MP_SPDZ_HOME/Programs/Source/${SOURCE_NAME}.mpc"
if [[ -e "$STAGED_SOURCE" || -L "$STAGED_SOURCE" ]]; then
    [[ -f "$STAGED_SOURCE" && ! -L "$STAGED_SOURCE" ]] || fail "refusing non-regular staged test source: $STAGED_SOURCE"
    cmp -s "$SOURCE" "$STAGED_SOURCE" || fail "staged test source does not match its content-derived name"
else
    SOURCE_TMP="$STAGED_SOURCE.tmp.$$"
    cp "$SOURCE" "$SOURCE_TMP"
    chmod 0644 "$SOURCE_TMP"
    mv "$SOURCE_TMP" "$STAGED_SOURCE"
    SOURCE_OWNED=1
    CURRENT_SOURCE="$STAGED_SOURCE"
fi

run_case() {
    local label="$1"
    local max_total_risk="$2"
    local expected="$3"
    local substitute="$4"
    local program_name context_id program_args_file precommit_context input_root leaves_csv
    local config_json config_id config_dir base_port run_dir output marker returned_context actual
    local source_name

    mkdir -m 700 -p "$TMP_ROOT/$label"
    program_args_file="$TMP_ROOT/$label/manifest.txt"
    python3 - "$VECTOR" "$TMP_ROOT/$label" "$substitute" > "$program_args_file" <<'PY'
import json
import os
import sys
from pathlib import Path

vector_path = Path(sys.argv[1])
run_root = Path(sys.argv[2])
substitute = sys.argv[3] == "1"
vector = json.loads(vector_path.read_text(encoding="utf-8"))

print(vector["precommit_context"].lower())
print(vector["input_commitment_root"].lower())
print(",".join(item["leaf_hash"].lower() for item in vector["parties"]))

for item in vector["parties"]:
    party = int(item["party_index"])
    salt = bytes.fromhex(item["salt"][2:])
    limbs = [int.from_bytes(salt[offset:offset + 8], "big") for offset in range(0, 32, 8)]
    capacity = int(item["capacity"])
    if substitute and party == 1:
        # PolicyV1 remains true, but this private input no longer opens to
        # the original public leaf hash. Only the in-MPC check can reject it.
        capacity += 1
    values = [capacity, int(item["compliant"]), int(item["risk"]), *limbs]
    party_dir = run_root / f"party-{party}"
    party_dir.mkdir(mode=0o700)
    path = party_dir / f"Input-P{party}-0"
    path.write_text(" ".join(str(value) for value in values) + "\n", encoding="ascii")
    os.chmod(path, 0o600)
PY

    mapfile -t manifest < "$program_args_file"
    [[ "${#manifest[@]}" -eq 3 ]] || fail "failed to construct test commitment manifest"
    precommit_context="${manifest[0]}"
    input_root="${manifest[1]}"
    leaves_csv="${manifest[2]}"
    context_id="0x$(printf 'PBTA-in-v1-%s-%s' "$label" "$$" | sha256sum | awk '{print $1}')"
    config_json="$(python3 - "$PARTY_COUNT" "$REQUESTED_AMOUNT" "$max_total_risk" \
        "$context_id" "$precommit_context" "$input_root" "$leaves_csv" <<'PY'
import json
import sys
parties, amount, risk, context, precommit, root, leaves = sys.argv[1:]
print(json.dumps({
    "party_count": int(parties),
    "requested_amount": int(amount),
    "max_total_risk": int(risk),
    "context_id": context,
    "precommit_context": precommit,
    "input_commitment_root": root,
    "policy_id": "0x" + "00" * 32,
    "leaf_hashes": leaves.split(","),
}, sort_keys=True, separators=(",", ":")), end="")
PY
)"
    config_id="$(printf '%s' "$config_json" | sha256sum | awk '{print $1}')"
    # Program.name is source basename + the single positional config ID.
    source_name="$SOURCE_NAME"
    program_name="${source_name}-${config_id}"
    CURRENT_SCHEDULE="$MP_SPDZ_HOME/Programs/Schedules/${program_name}.sch"
    CURRENT_BYTECODE="$MP_SPDZ_HOME/Programs/Bytecode/${program_name}-0.bc"
    config_dir="$MP_SPDZ_HOME/Programs/Public-Input"
    mkdir -p "$config_dir"
    CURRENT_CONFIG="$config_dir/pbta_policy_config_${config_id}.json"
    [[ ! -e "$CURRENT_SCHEDULE" && ! -L "$CURRENT_SCHEDULE" \
       && ! -e "$CURRENT_BYTECODE" && ! -L "$CURRENT_BYTECODE" \
       && ! -e "$CURRENT_CONFIG" && ! -L "$CURRENT_CONFIG" ]] || fail "refusing to overwrite existing test artifacts for $program_name"
    CURRENT_ARTIFACTS_OWNED=1
    (umask 077; printf '%s' "$config_json" > "$CURRENT_CONFIG")
    chmod 600 "$CURRENT_CONFIG"

    (
        cd "$MP_SPDZ_HOME"
        python3 compile.py -P "$PRIME" -E mascot -Y "$source_name" "$config_id"
    )

    base_port=$((32000 + ($$ % 20000)))
    PIDS=()
    for party in 0 1 2; do
        run_dir="$TMP_ROOT/$label/party-$party"
        (
            cd "$MP_SPDZ_HOME"
            exec timeout --signal=TERM --kill-after=10s 900s \
                ./mascot-party.x "$party" "$program_name" \
                -N "$PARTY_COUNT" -S "$SECURITY_PARAMETER" \
                -IF "$run_dir/Input" -OF "$run_dir/Output" \
                -pn "$base_port" -h 127.0.0.1
        ) >"$run_dir/mascot.log" 2>&1 &
        PIDS+=("$!")
    done

    for index in "${!PIDS[@]}"; do
        if ! wait "${PIDS[$index]}"; then
            cat "$TMP_ROOT/$label/party-$index/mascot.log" >&2 || true
            fail "$label: MASCOT party $index failed"
        fi
        PIDS[$index]=""
    done

    for party in 0 1 2; do
        output="$TMP_ROOT/$label/party-$party/Output-P${party}-0"
        [[ -f "$output" ]] || fail "$label: party $party output missing"
        read -r marker returned_context actual < "$output"
        [[ "$marker" == "PBTA_MPC_RESULT_V1" ]] || fail "$label: malformed output marker from party $party"
        [[ "$returned_context" == "$context_id" ]] || fail "$label: context mismatch from party $party"
        [[ "$actual" == "$expected" ]] || {
            cat "$TMP_ROOT/$label/party-$party/mascot.log" >&2 || true
            cat "$output" >&2
            fail "$label: expected accepted=$expected, got $actual at party $party"
        }
    done

    echo "PBTA_IN_V1_POLICY_CASE_${label^^}: PASS accepted=$expected"
    rm -f "$CURRENT_SCHEDULE" "$CURRENT_BYTECODE" "$CURRENT_CONFIG"
    CURRENT_ARTIFACTS_OWNED=0
    CURRENT_SCHEDULE=""
    CURRENT_BYTECODE=""
    CURRENT_CONFIG=""
}

case "$CASE_SELECTION" in
    all)
        # Valid committed openings and true PolicyV1 predicate.
        run_case valid 100 1 0
        # Valid openings but a false risk policy (40 + 30 + 20 > 80).
        run_case denied 80 0 0
        # PolicyV1 remains true, but one actual MASCOT input is substituted after
        # the public leaf/root manifest was fixed; the in-MPC check must reject.
        run_case substituted 100 0 1
        echo "PBTA_IN_V1_POLICY_COMMITMENT_MASCOT: PASS"
        ;;
    valid)
        run_case valid 100 1 0
        echo "PBTA_IN_V1_POLICY_CASE_SELECTION: valid-only"
        ;;
    denied)
        run_case denied 80 0 0
        echo "PBTA_IN_V1_POLICY_CASE_SELECTION: denied-only"
        ;;
    substituted)
        run_case substituted 100 0 1
        echo "PBTA_IN_V1_POLICY_CASE_SELECTION: substituted-only"
        ;;
esac
echo "mp_spdz_commit=$EXPECTED_MP_SPDZ_COMMIT"
echo "circuits_commit=$EXPECTED_CIRCUITS_COMMIT"
echo "compiler_flags=-P $PRIME -E mascot -Y"
echo "parties=$PARTY_COUNT security_parameter=$SECURITY_PARAMETER"
echo "scope=synthetic PolicyV1 acceptance, denial, and post-manifest MPC-input substitution"
echo "NOT_VALIDATED=remote three-VM deployment, production secret provisioning, Besu execution"
