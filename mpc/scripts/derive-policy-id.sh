#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MPC_DIR="$ROOT/mpc"
MP_SPDZ_HOME="${MP_SPDZ_HOME:-$MPC_DIR/vendor/MP-SPDZ}"
EXPECTED_TAG="v0.4.4"
EXPECTED_SHORT="113c4e4"
EXPECTED_CIRCUITS_COMMIT="1603ed6aa12348c2ef15ed8395b9b96e4c558b7f"

for command_name in cast xxd git python3 sha256sum; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: $command_name" >&2
    exit 1
  }
done

[[ -f "$ROOT/spec/policy.md" ]] || { echo "ERROR: spec/policy.md missing" >&2; exit 1; }
[[ -f "$MPC_DIR/Program/Source/pbta_policy.mpc" ]] || {
  echo "ERROR: PBTA MPC program source missing" >&2; exit 1;
}
git -C "$MP_SPDZ_HOME" rev-parse --git-dir >/dev/null 2>&1 || {
  echo "ERROR: MP-SPDZ Git checkout not available: $MP_SPDZ_HOME" >&2
  exit 1
}

ACTUAL_TAG="$(git -C "$MP_SPDZ_HOME" describe --tags --exact-match HEAD 2>/dev/null || true)"
MP_SPDZ_COMMIT="$(git -C "$MP_SPDZ_HOME" rev-parse HEAD)"
ACTUAL_SHORT="$(git -C "$MP_SPDZ_HOME" rev-parse --short=7 HEAD)"
CIRCUITS_DIR="$MP_SPDZ_HOME/Programs/Circuits"
[[ -d "$CIRCUITS_DIR/.git" || -f "$CIRCUITS_DIR/.git" ]] || {
  echo "ERROR: pinned MP-SPDZ Programs/Circuits submodule is not initialized" >&2
  exit 1
}
CIRCUITS_COMMIT="$(git -C "$CIRCUITS_DIR" rev-parse HEAD)"
if [[ "$CIRCUITS_COMMIT" != "$EXPECTED_CIRCUITS_COMMIT" ]]; then
  echo "ERROR: Bristol circuit revision is not the pinned $EXPECTED_CIRCUITS_COMMIT" >&2
  exit 1
fi
[[ -f "$CIRCUITS_DIR/sha256.txt" ]] || {
  echo "ERROR: pinned SHA-256 Bristol circuit is missing" >&2
  exit 1
}
if [[ "$ACTUAL_TAG" != "$EXPECTED_TAG" || "$ACTUAL_SHORT" != "$EXPECTED_SHORT" ]]; then
  echo "ERROR: MP-SPDZ revision is not the pinned $EXPECTED_TAG ($EXPECTED_SHORT)." >&2
  exit 1
fi

keccak_hex() {
  local hex="$1"
  cast keccak "0x${hex}" | tr '[:upper:]' '[:lower:]' | tail -n 1
}

hash_file() {
  local hex
  hex="$(xxd -p "$1" | tr -d '\n')"
  keccak_hex "$hex"
}

hash_text() {
  local hex
  hex="$(printf '%s' "$1" | xxd -p | tr -d '\n')"
  keccak_hex "$hex"
}

SPEC_HASH="$(hash_file "$ROOT/spec/policy.md")"
ENCODING_HASH="$(hash_file "$ROOT/spec/encoding.md")"
PROGRAM_HASH="$(hash_file "$MPC_DIR/Program/Source/pbta_policy.mpc")"
ENGINE_HASH="$(hash_text "data61/MP-SPDZ@${MP_SPDZ_COMMIT}")"
CIRCUITS_HASH="$(hash_text "mkskeller/bristol-fashion@${CIRCUITS_COMMIT}")"
CXX_ID="$("${CXX:-c++}" --version 2>&1 | sed -n '1p' | tr -d '\r')"
PYTHON_ID="$(python3 --version 2>&1 | tr -d '\r')"
BUILD_CONFIG="protocol=MASCOT
field=prime
prime=170141183460469231731687303715884105727
comparison_bits=64
full_field_decomposition_bits=127
statistical_security=40
compile_flags=-P 170141183460469231731687303715884105727 -E mascot -Y
private_input_format=capacity_i128 compliance_i128 risk_i128 salt_uint64_be_limb0..3
commitment_format=PBTA-in-v1 precommit_context32 leaf_manifest_roster_ordered
commitment_enforcement=secret_sha256_leaf_recomputation_and_private_equality_inside_MASCOT
commitment_encoding_spec=spec/encoding.md
runtime_flags=-N <party-count> -S 40 -IF <input-prefix> -OF <output-prefix>
output=party-local-print_ln_to-with-OF
mp_spdz_commit=${MP_SPDZ_COMMIT}
bristol_circuits_commit=${CIRCUITS_COMMIT}
cxx=${CXX_ID}
python=${PYTHON_ID}"
BUILD_HASH="$(hash_text "$BUILD_CONFIG")"

TAG_HEX="$(printf '%s' 'PBTA-policy-v1' | xxd -p | tr -d '\n')"
PREIMAGE="${TAG_HEX}${SPEC_HASH#0x}${ENCODING_HASH#0x}${PROGRAM_HASH#0x}${ENGINE_HASH#0x}${CIRCUITS_HASH#0x}${BUILD_HASH#0x}"
POLICY_ID="$(keccak_hex "$PREIMAGE")"

printf 'policy_spec_hash=%s\n' "$SPEC_HASH"
printf 'encoding_spec_hash=%s\n' "$ENCODING_HASH"
printf 'program_source_hash=%s\n' "$PROGRAM_HASH"
printf 'mpspdz_commit=%s\n' "$MP_SPDZ_COMMIT"
printf 'bristol_circuits_commit=%s\n' "$CIRCUITS_COMMIT"
printf 'engine_hash=%s\n' "$ENGINE_HASH"
printf 'circuits_hash=%s\n' "$CIRCUITS_HASH"
printf 'build_config_hash=%s\n' "$BUILD_HASH"
printf 'policy_id=%s\n' "$POLICY_ID"
