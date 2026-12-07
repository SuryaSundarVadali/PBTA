#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 /path/to/pbta-source-<revision>.tar.gz [install-base]" >&2; exit 2; }
[[ $# -ge 1 && $# -le 2 ]] || usage
ARCHIVE="$(realpath "$1")"
BASE="${2:-$HOME/pbta}"

if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi

[[ -f "$ARCHIVE" ]] || { echo "ERROR: source archive not found: $ARCHIVE" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "ERROR: sha256sum is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "ERROR: tar is required" >&2; exit 1; }
command -v cargo >/dev/null 2>&1 || { echo "ERROR: cargo is required; source ~/.cargo/env first" >&2; exit 1; }

CHECKSUM_FILE="${ARCHIVE}.sha256"
if [[ -f "$CHECKSUM_FILE" ]]; then
  (cd "$(dirname "$ARCHIVE")" && sha256sum --check "$(basename "$CHECKSUM_FILE")")
else
  echo "ERROR: checksum sidecar missing: $CHECKSUM_FILE" >&2
  exit 1
fi

# Read the archive listing once. Avoid grep -q closing the tar pipe early
# under Bash pipefail, which can produce a false missing-file result.
ARCHIVE_LIST="$(tar -tzf "$ARCHIVE")"
if grep -Eq '(^/|(^|/)\.\.(\/|$))' <<<"$ARCHIVE_LIST"; then
  echo "ERROR: archive contains an unsafe path" >&2
  exit 1
fi
if ! grep -Fxq 'pbta/Cargo.toml' <<<"$ARCHIVE_LIST"; then
  echo "ERROR: archive does not contain pbta/Cargo.toml" >&2
  exit 1
fi

REV="$(basename "$ARCHIVE" | sed -nE 's/^pbta-source-([0-9a-f]{40})\.tar\.gz$/\1/p')"
[[ -n "$REV" ]] || { echo "ERROR: archive name must include a 40-character Git revision" >&2; exit 1; }
mkdir -p "$BASE/releases"
chmod 700 "$BASE" "$BASE/releases"
RELEASE_DIR="$BASE/releases/$REV"
[[ ! -e "$RELEASE_DIR" ]] || { echo "ERROR: release already exists: $RELEASE_DIR" >&2; exit 1; }
TMP="$(mktemp -d "$BASE/.m9.2-install.XXXXXX")"
LINK_TMP="$BASE/.current.$$"
RELEASE_CREATED=0
SWITCHED=0
cleanup() {
  rm -rf "$TMP"
  rm -f "$LINK_TMP"
  if [[ "$RELEASE_CREATED" == "1" && "$SWITCHED" == "0" ]]; then
    rm -rf "$RELEASE_DIR"
  fi
}
trap cleanup EXIT

tar -xzf "$ARCHIVE" -C "$TMP" --no-same-owner --no-same-permissions
[[ -f "$TMP/pbta/Cargo.toml" && -f "$TMP/pbta/mpc/scripts/run-dkg-party.sh" ]] || {
  echo "ERROR: source bundle is missing the workspace or run-dkg-party.sh" >&2
  exit 1
}
mkdir -p "$RELEASE_DIR"
RELEASE_CREATED=1
cp -a "$TMP/pbta/." "$RELEASE_DIR/"
printf '%s\n' "$REV" > "$RELEASE_DIR/.pbta-source-revision"
chmod 600 "$RELEASE_DIR/.pbta-source-revision"

# Compile the candidate release before changing the active pointer. A failed
# build must not leave $BASE/current pointing at an unusable source tree.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
cd "$RELEASE_DIR"
cargo build --locked --release -j "$CARGO_BUILD_JOBS" \
  -p pbta-signer \
  --example distributed_dkg_peer \
  --example verify_dkg_artifacts

# Atomically switch the current source pointer only after a successful build.
ln -s "$RELEASE_DIR" "$LINK_TMP"
mv -Tf "$LINK_TMP" "$BASE/current"
SWITCHED=1

printf 'PBTA_M92_SOURCE_INSTALLED: PASS\nrevision=%s\nrelease=%s\ncurrent=%s\n' \
  "$REV" "$RELEASE_DIR" "$BASE/current"
