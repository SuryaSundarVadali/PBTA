#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 /path/to/party-N.env" >&2; exit 2; }
[[ $# -eq 1 ]] || usage
ENV_FILE="$(realpath "$1")"
[[ -r "$ENV_FILE" ]] || { echo "ERROR: config not readable: $ENV_FILE" >&2; exit 1; }
# shellcheck disable=SC1090
source "$ENV_FILE"

: "${PBTA_M9_PARTY_ID:?missing PBTA_M9_PARTY_ID}"
: "${PBTA_M9_CHAIN_ID:?missing PBTA_M9_CHAIN_ID}"
: "${PBTA_M9_EXECUTOR:?missing PBTA_M9_EXECUTOR}"
: "${PBTA_M9_CEREMONY_ID:?missing PBTA_M9_CEREMONY_ID}"
: "${PBTA_M9_PREVIOUS_GROUP_KEY_ID:?missing PBTA_M9_PREVIOUS_GROUP_KEY_ID}"
: "${PBTA_M9_EPOCH:?missing PBTA_M9_EPOCH}"
: "${PBTA_M9_LOCAL_BIND:?missing PBTA_M9_LOCAL_BIND}"
: "${PBTA_M9_P0_ADDR:?missing PBTA_M9_P0_ADDR}"
: "${PBTA_M9_P1_ADDR:?missing PBTA_M9_P1_ADDR}"
: "${PBTA_M9_P2_ADDR:?missing PBTA_M9_P2_ADDR}"
: "${PBTA_M9_PKI_ROOT:?missing PBTA_M9_PKI_ROOT}"
: "${PBTA_M9_STATE_DIR:?missing PBTA_M9_STATE_DIR}"
: "${PBTA_M9_DKG_KEY_FILE:?missing PBTA_M9_DKG_KEY_FILE}"
: "${PBTA_DKG_ANCHOR_NV_INDEX:?missing PBTA_DKG_ANCHOR_NV_INDEX}"
: "${PBTA_M9_TPM_ENV_FILE:?missing PBTA_M9_TPM_ENV_FILE}"
: "${PBTA_M9_REPO_ROOT:?missing PBTA_M9_REPO_ROOT}"

# TPM routing is private to each VM. Load the exact local swtpm TCTI created by M9.1.
[[ -f "$PBTA_M9_TPM_ENV_FILE" ]] || { echo "ERROR: TPM environment file missing: $PBTA_M9_TPM_ENV_FILE" >&2; exit 1; }
CONFIGURED_DKG_ANCHOR_NV_INDEX="$PBTA_DKG_ANCHOR_NV_INDEX"
# shellcheck disable=SC1090
source "$PBTA_M9_TPM_ENV_FILE"
PBTA_DKG_ANCHOR_NV_INDEX="$CONFIGURED_DKG_ANCHOR_NV_INDEX"
[[ "${TPM2TOOLS_TCTI:-}" == "swtpm:port=2321" ]] || { echo "ERROR: expected TPM2TOOLS_TCTI=swtpm:port=2321" >&2; exit 1; }
export TPM2TOOLS_TCTI
export PBTA_DKG_ANCHOR_NV_INDEX
export PBTA_M9_REQUIRE_ANCHORS=1
if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$SCRIPT_DIR/validate-remote-dkg-node.sh" "$ENV_FILE"

RUNNER="$PBTA_M9_REPO_ROOT/mpc/scripts/run-dkg-party.sh"
LOG_DIR="${PBTA_M9_LOG_DIR:-$PBTA_M9_STATE_DIR/run-logs}"
mkdir -p "$LOG_DIR"
chmod 700 "$LOG_DIR"
LOG_FILE="$LOG_DIR/dkg-${PBTA_M9_CEREMONY_ID}.log"
SUMMARY_FILE="$PBTA_M9_STATE_DIR/remote-dkg-summary-${PBTA_M9_CEREMONY_ID}.env"
[[ ! -e "$LOG_FILE" && ! -e "$SUMMARY_FILE" ]] || {
  echo "ERROR: a log or summary already exists for this ceremony on this host. Preserve it and use a new ceremony ID after an interrupted attempt." >&2
  exit 1
}

umask 077
printf 'Starting M9.2 remote DKG for P%s\n' "$PBTA_M9_PARTY_ID"
printf 'Context: chain=%s executor=%s ceremony=%s epoch=%s\n' \
  "$PBTA_M9_CHAIN_ID" "$PBTA_M9_EXECUTOR" "$PBTA_M9_CEREMONY_ID" "$PBTA_M9_EPOCH"
printf 'Log file: %s\n' "$LOG_FILE"

set +e
"$RUNNER" \
  "$PBTA_M9_PARTY_ID" \
  "$PBTA_M9_CHAIN_ID" \
  "$PBTA_M9_EXECUTOR" \
  "$PBTA_M9_CEREMONY_ID" \
  "$PBTA_M9_PREVIOUS_GROUP_KEY_ID" \
  "$PBTA_M9_EPOCH" \
  "$PBTA_M9_LOCAL_BIND" \
  "$PBTA_M9_P0_ADDR" "$PBTA_M9_P1_ADDR" "$PBTA_M9_P2_ADDR" \
  "$PBTA_M9_PKI_ROOT" "$PBTA_M9_STATE_DIR" "$PBTA_M9_DKG_KEY_FILE" 2>&1 | tee "$LOG_FILE"
RUN_STATUS=${PIPESTATUS[0]}
set -e
if [[ "$RUN_STATUS" -ne 0 ]]; then
  echo "PBTA_M92_REMOTE_DKG: FAIL (exit=$RUN_STATUS); preserve log, TPM indices, DKG ledger, and state directory." >&2
  exit "$RUN_STATUS"
fi

extract_one() {
  local pattern="$1" label="$2" value
  local count
  count="$(grep -Ec "$pattern" "$LOG_FILE" || true)"
  [[ "$count" == "1" ]] || { echo "ERROR: expected exactly one $label in DKG log, found $count" >&2; exit 1; }
  value="$(grep -E "$pattern" "$LOG_FILE" | sed -E 's/.*(0x[0-9a-fA-F]{64}).*/\1/')"
  [[ "$value" =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "ERROR: malformed $label in DKG log" >&2; exit 1; }
  printf '%s' "${value,,}"
}

CONTEXT_HASH="$(extract_one '^dkg_context_hash=0x[0-9a-fA-F]{64}$' context_hash)"
CEREMONY="$(extract_one '^ceremony_id=0x[0-9a-fA-F]{64}$' ceremony_id)"
GROUP_KEY_ID="$(extract_one "^party=${PBTA_M9_PARTY_ID} group_key_id=0x[0-9a-fA-F]{64}$" group_key_id)"
TRANSCRIPT_HASH="$(extract_one "^party=${PBTA_M9_PARTY_ID} transcript_hash=0x[0-9a-fA-F]{64}$" transcript_hash)"
DESCRIPTOR_VOTE="$(extract_one "^party=${PBTA_M9_PARTY_ID} descriptor_vote=0x[0-9a-fA-F]{64}$" descriptor_vote)"
[[ "$CEREMONY" == "${PBTA_M9_CEREMONY_ID,,}" ]] || { echo "ERROR: runner output ceremony ID differs from local config" >&2; exit 1; }
grep -Fxq 'M9_DISTRIBUTED_DKG_V1: PASS' "$LOG_FILE" || { echo "ERROR: DKG success marker missing" >&2; exit 1; }

TMP_SUMMARY="${SUMMARY_FILE}.tmp.$$"
cat > "$TMP_SUMMARY" <<SUMMARY
party_id=${PBTA_M9_PARTY_ID}
ceremony_id=${CEREMONY}
context_hash=${CONTEXT_HASH}
group_key_id=${GROUP_KEY_ID}
transcript_hash=${TRANSCRIPT_HASH}
descriptor_vote=${DESCRIPTOR_VOTE}
status=PASS
SUMMARY
chmod 600 "$TMP_SUMMARY"
ln "$TMP_SUMMARY" "$SUMMARY_FILE" 2>/dev/null || { rm -f "$TMP_SUMMARY"; echo "ERROR: summary already exists" >&2; exit 1; }
rm -f "$TMP_SUMMARY"
printf 'PBTA_M92_REMOTE_DKG: PASS\nsummary=%s\nlog=%s\n' "$SUMMARY_FILE" "$LOG_FILE"
echo 'The summary contains public ceremony metadata only; the encrypted FROST key package remains on this participant host.'
