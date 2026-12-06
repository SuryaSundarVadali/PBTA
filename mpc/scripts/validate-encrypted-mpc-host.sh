#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: validate-encrypted-mpc-host.sh PARTY_ID MP_SPDZ_HOME [SSL_DIR] [PARTY_COUNT]" >&2
  exit 2
}
[[ $# -ge 2 && $# -le 4 ]] || usage
PARTY_ID="$1"
MP_SPDZ_HOME="$2"
SSL_DIR="${3:-$MP_SPDZ_HOME/Player-Data}"
PARTY_COUNT="${4:-3}"

"$(dirname "$0")/validate-mpc-tls.sh" "$PARTY_ID" "$MP_SPDZ_HOME" "$SSL_DIR" "$PARTY_COUNT"
[[ -x "$MP_SPDZ_HOME/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing" >&2; exit 1; }
[[ -f "$MP_SPDZ_HOME/compile.py" ]] || { echo "ERROR: MP-SPDZ compile.py missing" >&2; exit 1; }

printf 'PBTA encrypted MASCOT host preflight: PASS\n'
printf 'party_id=%s\n' "$PARTY_ID"
printf 'SSL_DIR=%s\n' "$SSL_DIR"
printf 'runtime requirement: MpcGateConfig.encrypted_transport = true\n'
printf 'runtime command requirement: mascot-party.x ... -e\n'
