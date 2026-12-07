#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 /path/to/pbta-repository [output-directory]" >&2; exit 2; }
[[ $# -ge 1 && $# -le 2 ]] || usage
REPO_ROOT="$(cd "$1" && pwd)"
OUT_DIR="${2:-$PWD/pbta-m9.2-source}"

[[ -d "$REPO_ROOT/.git" || -f "$REPO_ROOT/.git" ]] || { echo "ERROR: not a Git worktree: $REPO_ROOT" >&2; exit 1; }
command -v git >/dev/null 2>&1 || { echo "ERROR: git is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "ERROR: tar is required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "ERROR: sha256sum is required" >&2; exit 1; }

# The independent guests must all compile the same committed DKG implementation.
# Refuse dirty changes in the Rust workspace and the DKG launcher; unrelated
# untracked host files and an unrelated contracts submodule are not archived.
if ! git -C "$REPO_ROOT" diff --quiet HEAD -- Cargo.toml Cargo.lock crates/pbta-signer mpc/scripts/run-dkg-party.sh; then
  echo "ERROR: tracked Rust/DKG source differs from HEAD. Commit the intended source first." >&2
  exit 1
fi

# A Git archive contains tracked files only. Reject tracked private material before
# packaging so a mistakenly committed key/database cannot silently propagate.
BAD_TRACKED="$(git -C "$REPO_ROOT" ls-tree -r --name-only HEAD | grep -Ei '(^|/)(ca-private|secrets?|private-keys)(/|$)|(^|/)\.env$|(^|/)\.env\.(local|production|development|test)(\.|$)|\.(key|keypkg|nonce|sqlite|sqlite3|db|pem|p12|pfx|jks)$|(^|/)id_(rsa|ed25519)$' || true)"
if [[ -n "$BAD_TRACKED" ]]; then
  printf 'ERROR: refusing to archive paths that look like private runtime material:\n%s\n' "$BAD_TRACKED" >&2
  exit 1
fi

REV="$(git -C "$REPO_ROOT" rev-parse --verify HEAD)"
[[ "$REV" =~ ^[0-9a-f]{40}$ ]] || { echo "ERROR: invalid Git revision" >&2; exit 1; }
[[ ! -e "$OUT_DIR" ]] || { echo "ERROR: output directory exists; refusing to overwrite: $OUT_DIR" >&2; exit 1; }
mkdir -p "$OUT_DIR"
ARCHIVE="$OUT_DIR/pbta-source-${REV}.tar.gz"
git -C "$REPO_ROOT" archive --format=tar.gz --prefix=pbta/ "$REV" -o "$ARCHIVE"
(
  cd "$OUT_DIR"
  sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256"
  printf '%s\n' "$REV" > SOURCE_REVISION
)
chmod 600 "$ARCHIVE" "$ARCHIVE.sha256" "$OUT_DIR/SOURCE_REVISION"
printf 'PBTA_M92_SOURCE_BUNDLE_CREATED: PASS\nrevision=%s\narchive=%s\n' "$REV" "$ARCHIVE"
echo 'This archive includes committed, tracked source only; it does not contain Git credentials or untracked runtime data.'
