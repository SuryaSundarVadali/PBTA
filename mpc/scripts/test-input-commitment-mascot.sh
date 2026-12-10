#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MP_SPDZ_HOME="${1:-${MP_SPDZ_HOME:-$ROOT/mpc/vendor/MP-SPDZ}}"
EXPECTED_MP_SPDZ_COMMIT="113c4e47dd94bca9ecab029d2f0abe649bea5c52"
EXPECTED_CIRCUITS_COMMIT="1603ed6aa12348c2ef15ed8395b9b96e4c558b7f"
PRIME="170141183460469231731687303715884105727"
PARTY_COUNT=3
SECURITY_PARAMETER=40

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

command -v git >/dev/null 2>&1 || fail "git is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || fail "mascot-party.x missing or not executable: $MP_SPDZ_HOME"
[[ -f "$MP_SPDZ_HOME/compile.py" ]] || fail "compile.py missing: $MP_SPDZ_HOME"
[[ -d "$MP_SPDZ_HOME/Programs/Source" ]] || fail "Programs/Source directory missing: $MP_SPDZ_HOME"
git -C "$MP_SPDZ_HOME" rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "MP-SPDZ checkout has no usable Git metadata: $MP_SPDZ_HOME"

ACTUAL_MP_SPDZ_COMMIT="$(git -C "$MP_SPDZ_HOME" rev-parse HEAD)"
[[ "$ACTUAL_MP_SPDZ_COMMIT" == "$EXPECTED_MP_SPDZ_COMMIT" ]] || fail \
    "MP-SPDZ commit mismatch: expected $EXPECTED_MP_SPDZ_COMMIT, got $ACTUAL_MP_SPDZ_COMMIT"

CIRCUITS_DIR="$MP_SPDZ_HOME/Programs/Circuits"
git -C "$CIRCUITS_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail \
    "Programs/Circuits is not initialized. Inspect the pinned gitlink before running: git -C '$MP_SPDZ_HOME' submodule status Programs/Circuits"
ACTUAL_CIRCUITS_COMMIT="$(git -C "$CIRCUITS_DIR" rev-parse HEAD)"
[[ "$ACTUAL_CIRCUITS_COMMIT" == "$EXPECTED_CIRCUITS_COMMIT" ]] || fail \
    "Bristol Circuits commit mismatch: expected $EXPECTED_CIRCUITS_COMMIT, got $ACTUAL_CIRCUITS_COMMIT"
[[ -f "$CIRCUITS_DIR/sha256.txt" ]] || fail \
    "pinned sha256.txt circuit is absent; do not allow Compiler.circuit to auto-clone an unpinned revision"

PROGRAM_NAME="pbta_input_commitment_probe_$$"
PROGRAM_SOURCE="$MP_SPDZ_HOME/Programs/Source/${PROGRAM_NAME}.mpc"
SCHEDULE="$MP_SPDZ_HOME/Programs/Schedules/${PROGRAM_NAME}.sch"
BYTECODE="$MP_SPDZ_HOME/Programs/Bytecode/${PROGRAM_NAME}-0.bc"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/pbta-in-v1-mascot.XXXXXXXX")"
PORT_BASE=$((32000 + ($$ % 20000)))
PIDS=()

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
    rm -f "$PROGRAM_SOURCE" "$SCHEDULE" "$BYTECODE"
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT INT TERM

[[ ! -e "$PROGRAM_SOURCE" ]] || fail "refusing to overwrite existing probe source: $PROGRAM_SOURCE"
[[ ! -e "$SCHEDULE" && ! -e "$BYTECODE" ]] || fail "refusing to overwrite stale probe build artifacts for $PROGRAM_NAME"
umask 077
cp "$ROOT/mpc/Program/Source/pbta_input_commitment_probe.mpc" "$PROGRAM_SOURCE"

# Synthetic public test fixture only; each party retains its own input file.
mkdir -p "$TMP_ROOT/party-0" "$TMP_ROOT/party-1" "$TMP_ROOT/party-2"
printf '%s\n' '500000000 1 40 0 0 0 1' > "$TMP_ROOT/party-0/Input-P0-0"
printf '%s\n' '400000000 1 30 1229782938247303441 1229782938247303441 1229782938247303441 1229782938247303441' > "$TMP_ROOT/party-1/Input-P1-0"
printf '%s\n' '300000000 1 20 2459565876494606882 2459565876494606882 2459565876494606882 2459565876494606882' > "$TMP_ROOT/party-2/Input-P2-0"
chmod 600 "$TMP_ROOT"/party-*/Input-P*-0

(
    cd "$MP_SPDZ_HOME"
    python3 compile.py -P "$PRIME" -E mascot -Y "$PROGRAM_NAME"
)

for party in 0 1 2; do
    run_dir="$TMP_ROOT/party-$party"
    (
        cd "$MP_SPDZ_HOME"
        exec ./mascot-party.x "$party" "$PROGRAM_NAME" \
            -N "$PARTY_COUNT" \
            -S "$SECURITY_PARAMETER" \
            -IF "$run_dir/Input" \
            -OF "$run_dir/Output" \
            -pn "$PORT_BASE" \
            -h 127.0.0.1
    ) >"$run_dir/mascot.log" 2>&1 &
    PIDS+=("$!")
done

for index in "${!PIDS[@]}"; do
    pid="${PIDS[$index]}"
    if ! wait "$pid"; then
        cat "$TMP_ROOT/party-$index/mascot.log" >&2 || true
        fail "MASCOT party $index exited unsuccessfully"
    fi
    PIDS[$index]=""
done

EXPECTED_LEAVES=(
    "048b91c751b4756bce8079fdf5b081a21a5945594ece13e81f88385680b31d9e"
    "8ebae6f7318417cb15f9fe5f821e6ffaacb1db2a3c3051ee919822fa36d87239"
    "e8e04ac924b127dd136b45a47cb74e41327188c8e5928212ca4030a36ec734ba"
)

for party in 0 1 2; do
    log="$TMP_ROOT/party-$party/mascot.log"
    output="$TMP_ROOT/party-$party/Output-P${party}-0"
    evidence="$TMP_ROOT/party-$party/evidence.log"
    cat "$log" > "$evidence"
    [[ -f "$output" ]] && cat "$output" >> "$evidence" || true
    for expected in "${EXPECTED_LEAVES[@]}"; do
        grep -Fqi "$expected" "$evidence" || {
            cat "$evidence" >&2
            fail "party $party did not report expected synthetic SHA-256 leaf $expected"
        }
    done
    grep -Fq "PBTA_INPUT_COMMITMENT_PROBE_COMPLETE" "$evidence" || {
        cat "$evidence" >&2
        fail "party $party did not reach the probe completion marker"
    }
done

echo "PBTA_IN_V1_MASCOT_SHA256_PROBE: PASS"
echo "mp_spdz_commit=$ACTUAL_MP_SPDZ_COMMIT"
echo "circuits_commit=$ACTUAL_CIRCUITS_COMMIT"
echo "compiler_flags=-P $PRIME -E mascot -Y"
echo "parties=$PARTY_COUNT security_parameter=$SECURITY_PARAMETER"
echo "scope=synthetic leaf-hash bit-order and MASCOT execution only"
echo "NOT_VALIDATED=main PolicyV1 integration, authorization-root equality inside MPC, production inputs, distributed VM path"
