#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 /path/to/party-N.env /path/to/local.keypkg /path/to/public.pubpkg /path/to/descriptor.bin" >&2; exit 2; }
[[ $# -eq 4 ]] || usage
ENV_FILE="$(realpath "$1")"
KEY_PACKAGE="$(realpath "$2")"
PUBLIC_PACKAGE="$(realpath "$3")"
DESCRIPTOR="$(realpath "$4")"
# shellcheck disable=SC1090
source "$ENV_FILE"
: "${PBTA_M9_PARTY_ID:?missing PBTA_M9_PARTY_ID}"
: "${PBTA_M9_DKG_KEY_FILE:?missing PBTA_M9_DKG_KEY_FILE}"
: "${PBTA_M9_REPO_ROOT:?missing PBTA_M9_REPO_ROOT}"
[[ -f "$PBTA_M9_DKG_KEY_FILE" && -f "$KEY_PACKAGE" && -f "$PUBLIC_PACKAGE" && -f "$DESCRIPTOR" ]] || {
  echo "ERROR: one or more local DKG artifact paths do not exist" >&2; exit 1;
}

cd "$PBTA_M9_REPO_ROOT"
if [[ -x target/release/examples/verify_dkg_artifacts ]]; then
  exec target/release/examples/verify_dkg_artifacts \
    "$PBTA_M9_DKG_KEY_FILE" "$KEY_PACKAGE" "$PUBLIC_PACKAGE" "$DESCRIPTOR"
fi
if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi
exec cargo run --locked --release -p pbta-signer --example verify_dkg_artifacts -- \
  "$PBTA_M9_DKG_KEY_FILE" "$KEY_PACKAGE" "$PUBLIC_PACKAGE" "$DESCRIPTOR"
