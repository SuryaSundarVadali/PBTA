#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MPC_DIR="$ROOT/mpc"
VENDOR_DIR="$MPC_DIR/vendor"
MP_SPDZ_HOME="${MP_SPDZ_HOME:-$VENDOR_DIR/MP-SPDZ}"
TAG="v0.4.4"
EXPECTED_SHORT="113c4e4"

if [[ -e "$MP_SPDZ_HOME" && ! -d "$MP_SPDZ_HOME/.git" ]]; then
  echo "ERROR: $MP_SPDZ_HOME exists but is not an MP-SPDZ Git checkout." >&2
  exit 1
fi

if [[ ! -d "$MP_SPDZ_HOME/.git" ]]; then
  mkdir -p "$(dirname "$MP_SPDZ_HOME")"
  git clone --depth 1 --branch "$TAG" \
    https://github.com/data61/MP-SPDZ.git "$MP_SPDZ_HOME"
fi

ACTUAL_TAG="$(git -C "$MP_SPDZ_HOME" describe --tags --exact-match HEAD 2>/dev/null || true)"
ACTUAL_SHORT="$(git -C "$MP_SPDZ_HOME" rev-parse --short=7 HEAD)"
if [[ "$ACTUAL_TAG" != "$TAG" || "$ACTUAL_SHORT" != "$EXPECTED_SHORT" ]]; then
  echo "ERROR: wrong MP-SPDZ revision." >&2
  echo "Expected: $TAG ($EXPECTED_SHORT)" >&2
  echo "Actual:   ${ACTUAL_TAG:-untagged} ($ACTUAL_SHORT)" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required." >&2
  exit 1
fi

JOBS="${JOBS:-}"

if [[ -z "$JOBS" ]]; then
  if command -v nproc >/dev/null 2>&1; then
    JOBS="$(nproc 2>/dev/null || true)"
  fi

  if [[ -z "$JOBS" ]] && command -v getconf >/dev/null 2>&1; then
    JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
  fi

  if [[ -z "$JOBS" ]] && command -v sysctl >/dev/null 2>&1; then
    JOBS="$(sysctl -n hw.ncpu 2>/dev/null || true)"
  fi
fi

# Validate the result and limit parallel compilation to 8 jobs.
if ! [[ "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
  JOBS=4
fi

if (( JOBS > 8 )); then
  JOBS=8
fi

cp "$MPC_DIR/Program/Source/pbta_policy.mpc" \
  "$MP_SPDZ_HOME/Programs/Source/pbta_policy.mpc"

(
  cd "$MP_SPDZ_HOME"
  make setup
  make -j"$JOBS" mascot-party.x
)

echo "MP-SPDZ ready: $ACTUAL_TAG ($ACTUAL_SHORT)"
echo "MP-SPDZ home: $MP_SPDZ_HOME"
echo "Next: run mpc/scripts/run-local.sh from the PBTA repository root."
