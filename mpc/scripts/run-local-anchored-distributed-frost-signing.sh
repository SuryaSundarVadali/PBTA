#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DKG_RUN_ROOT="${1:?Usage: run-local-anchored-distributed-frost-signing.sh DKG_RUN_ROOT [PKI_ROOT] [KEY_DIR] [MP_SPDZ_ROOT] [HOMES_ROOT] [SIGN_RUNS_ROOT]}"
PKI_ROOT="${2:-$HOME/.local/state/pbta/m9-dev-pki-mpspdz}"
KEY_DIR="${3:-$HOME/.local/state/pbta/m9-dkg/keys}"
MP_SPDZ_ROOT="${4:-$ROOT/mpc/vendor/MP-SPDZ}"
HOMES_ROOT="${5:-$HOME/.local/state/pbta/m9-mp-spdz-homes-mpspdz}"
SIGN_RUNS_ROOT="${6:-$HOME/.local/state/pbta/m9-dkg/anchored-signing-runs}"
BASE_PORT="${PBTA_M9_FROST_PORT:-39321}"

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl required" >&2; exit 1; }
command -v tpm2_nvread >/dev/null 2>&1 || { echo "ERROR: tpm2-tools required" >&2; exit 1; }
command -v tpm2_nvreadpublic >/dev/null 2>&1 || { echo "ERROR: tpm2-tools required" >&2; exit 1; }
[[ -x "$MP_SPDZ_ROOT/mascot-party.x" ]] || { echo "ERROR: mascot-party.x missing under $MP_SPDZ_ROOT" >&2; exit 1; }
[[ -f "$DKG_RUN_ROOT/anchored-dkg-summary.txt" ]] || { echo "ERROR: anchored DKG summary is missing: $DKG_RUN_ROOT" >&2; exit 1; }
grep -qx 'PBTA_M9_LOCAL_3PARTY_DKG_TPM_ANCHORED_V1: PASS' "$DKG_RUN_ROOT/anchored-dkg-summary.txt" || {
    echo "ERROR: DKG run is not marked TPM-anchored" >&2; exit 1;
}

for party in 0 1 2; do
    grep -qx 'M9_DISTRIBUTED_DKG_V1: PASS' "$DKG_RUN_ROOT/party-$party.log" || {
        echo "ERROR: anchored DKG party $party has no PASS marker" >&2; exit 1;
    }
    [[ -d "$DKG_RUN_ROOT/party-$party/key-packages" ]] || {
        echo "ERROR: DKG key package directory missing for P$party" >&2; exit 1;
    }
    [[ -f "$PKI_ROOT/party-$party/Player-Data/P$party.key" ]] || {
        echo "ERROR: TLS private key missing for P$party" >&2; exit 1;
    }
done

# Require the canonical policy-identity path and shared Programs tree fix.
grep -q 'PBTA_MP_SPDZ_CANONICAL_HOME' "$ROOT/mpc/scripts/prepare-policy.sh" || {
    echo "ERROR: prepare-policy.sh must support PBTA_MP_SPDZ_CANONICAL_HOME" >&2
    exit 1
}

index_receipt() {
    case "$1" in
        0) printf '%s' "${PBTA_M9_RECEIPT_NV_P0:-0x01500020}" ;;
        1) printf '%s' "${PBTA_M9_RECEIPT_NV_P1:-0x01500023}" ;;
        2) printf '%s' "${PBTA_M9_RECEIPT_NV_P2:-0x01500026}" ;;
    esac
}
index_nonce() {
    case "$1" in
        0) printf '%s' "${PBTA_M9_NONCE_NV_P0:-0x01500021}" ;;
        1) printf '%s' "${PBTA_M9_NONCE_NV_P1:-0x01500024}" ;;
        2) printf '%s' "${PBTA_M9_NONCE_NV_P2:-0x01500027}" ;;
    esac
}

validate_fresh_extend_index() {
    local index="$1" public tmp
    public="$(tpm2_nvreadpublic "$index")" || {
        echo "ERROR: NV index $index is not provisioned" >&2; exit 1;
    }
    for required in "sha256" "ownerread" "ownerwrite" "nt=0x1" "size: 32"; do
        grep -Fq "$required" <<<"$public" || {
            echo "ERROR: NV index $index has incompatible attributes (missing $required)" >&2
            exit 1
        }
    done
    tmp="$(mktemp)"
    if tpm2_nvread -C o -s 32 -o /dev/null "$index" >/dev/null 2>"$tmp"; then
        rm -f "$tmp"
        echo "ERROR: NV index $index is already initialized; do not pair it with a fresh signing DB" >&2
        exit 1
    fi
    if ! grep -Eqi '0x0000014a|0x14a|used before being initialized|TPM_RC_NV_UNINITIALIZED' "$tmp"; then
        echo "ERROR: cannot establish that NV index $index is freshly defined:" >&2
        cat "$tmp" >&2
        rm -f "$tmp"
        exit 1
    fi
    rm -f "$tmp"
}

# P2 runs only the authorization gate; its nonce index is reserved but unused.
for party in 0 1 2; do validate_fresh_extend_index "$(index_receipt "$party")"; done
for party in 0 1; do validate_fresh_extend_index "$(index_nonce "$party")"; done

bash "$ROOT/mpc/scripts/init-local-frost-signing-keys.sh" "$KEY_DIR"
bash "$ROOT/mpc/scripts/create-local-mpc-tls-homes.sh" \
    "$MP_SPDZ_ROOT" "$PKI_ROOT" "$HOMES_ROOT" 3

RUN_ID="$(date -u +%Y%m%dT%H%M%S%NZ)"
STATE_ROOT="$SIGN_RUNS_ROOT/$RUN_ID"
umask 077
mkdir -p "$STATE_ROOT"
chmod 700 "$SIGN_RUNS_ROOT" "$STATE_ROOT"
for party in 0 1 2; do
    mkdir -p "$STATE_ROOT/party-$party"
    chmod 700 "$STATE_ROOT/party-$party"
done

SESSION_ID="0x$(openssl rand -hex 32)"
EXPIRY="$(( $(date +%s) + 3600 ))"

export PBTA_CHAIN_ID="${PBTA_CHAIN_ID:-20261205}"
export PBTA_EXECUTOR="${PBTA_EXECUTOR:-0x1111111111111111111111111111111111111111}"
export PBTA_TARGET="${PBTA_TARGET:-0x2222222222222222222222222222222222222222}"
export PBTA_REQUESTED_AMOUNT="${PBTA_REQUESTED_AMOUNT:-1000000000}"
export PBTA_MAX_TOTAL_RISK="${PBTA_MAX_TOTAL_RISK:-100}"
export PBTA_SESSION_ID="$SESSION_ID"
export PBTA_EXPIRY="$EXPIRY"
export PBTA_EXPECTED_STATE_VERSION="${PBTA_EXPECTED_STATE_VERSION:-0}"
export PBTA_INPUT_COMMITMENT_ROOT="${PBTA_INPUT_COMMITMENT_ROOT:-0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
export PBTA_MPC_FIRST_PARTY_HOST="127.0.0.1"
export PBTA_MPC_ENCRYPTED_TRANSPORT=1
export PBTA_MPC_PORT_BASE="${PBTA_MPC_PORT_BASE:-29500}"
export PBTA_MPC_TIMEOUT_SECONDS="${PBTA_MPC_TIMEOUT_SECONDS:-900}"
export PBTA_M9_REQUIRE_ANCHORS=1
export PBTA_MP_SPDZ_CANONICAL_HOME="$MP_SPDZ_ROOT"

# Development-only private policy fixtures. Keep the same policy on each party.
export PBTA_PRIVATE_CAPACITY_0=500000000 PBTA_PRIVATE_COMPLIANT_0=1 PBTA_PRIVATE_RISK_0=40
export PBTA_PRIVATE_CAPACITY_1=400000000 PBTA_PRIVATE_COMPLIANT_1=1 PBTA_PRIVATE_RISK_1=30
export PBTA_PRIVATE_CAPACITY_2=300000000 PBTA_PRIVATE_COMPLIANT_2=1 PBTA_PRIVATE_RISK_2=20

cargo build --manifest-path "$ROOT/Cargo.toml" -p pbta-signer --example distributed_frost_signer
BIN="$ROOT/target/debug/examples/distributed_frost_signer"

pids=()
cleanup() { for pid in "${pids[@]:-}"; do kill "$pid" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM

start_party() {
    local party="$1" local_bind="$2" peer="$3" runtime_home="$4"
    PBTA_M9_REQUIRE_ANCHORS=1 \
    PBTA_MPC_ENCRYPTED_TRANSPORT=1 \
    PBTA_MP_SPDZ_CANONICAL_HOME="$MP_SPDZ_ROOT" \
    PBTA_MPC_RECEIPT_ANCHOR_NV_INDEX="$(index_receipt "$party")" \
    PBTA_FROST_NONCE_ANCHOR_NV_INDEX="$(index_nonce "$party")" \
        "$BIN" "$party" "$DKG_RUN_ROOT" "$STATE_ROOT" "$KEY_DIR" "$PKI_ROOT" \
        "$runtime_home" "$local_bind" "$peer" \
        >"$STATE_ROOT/party-$party.log" 2>&1 &
    pids+=("$!")
}

# P1 accepts P0's FROST mTLS channel; P2 runs the third anchored MASCOT gate.
start_party 1 "127.0.0.1:$BASE_PORT" "-" "$HOMES_ROOT/party-1"
sleep 0.5
start_party 2 "-" "-" "$HOMES_ROOT/party-2"
sleep 0.5
start_party 0 "-" "127.0.0.1:$BASE_PORT" "$HOMES_ROOT/party-0"

status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
pids=()
trap - EXIT INT TERM

for party in 0 1 2; do
    echo "========== ANCHORED FROST PARTY $party =========="
    [[ -f "$STATE_ROOT/party-$party.log" ]] && cat "$STATE_ROOT/party-$party.log" || status=1
done

if (( status != 0 )); then
    echo "ERROR: anchored distributed signing failed. Preserve $STATE_ROOT and all NV indices." >&2
    echo "If any index was extended, do not retry with a new empty DB and the same NV index." >&2
    exit 1
fi

grep -qx 'PBTA_M9_DISTRIBUTED_FROST_SIGNING_V1: PASS party=0' "$STATE_ROOT/party-0.log"
grep -qx 'PBTA_M9_DISTRIBUTED_FROST_SIGNING_V1: PASS party=1' "$STATE_ROOT/party-1.log"
grep -qx 'PBTA_M9_MPC_GATE_PARTY_V1: PASS party=2' "$STATE_ROOT/party-2.log"
HASH_0="$(sed -n 's/^signature_hash=//p' "$STATE_ROOT/party-0.log" | head -1)"
HASH_1="$(sed -n 's/^signature_hash=//p' "$STATE_ROOT/party-1.log" | head -1)"
[[ -n "$HASH_0" && "$HASH_0" == "$HASH_1" ]] || {
    echo "ERROR: FROST signers derived different aggregate signatures" >&2; exit 1;
}

cat > "$STATE_ROOT/anchored-signing-summary.txt" <<SUMMARY
PBTA_M9_LOCAL_ANCHORED_MPC_FROST_V1: PASS
signing_run_root=$STATE_ROOT
session_id=$SESSION_ID
signature_hash=$HASH_0
P0_RECEIPT_NV=$(index_receipt 0)
P0_NONCE_NV=$(index_nonce 0)
P1_RECEIPT_NV=$(index_receipt 1)
P1_NONCE_NV=$(index_nonce 1)
P2_RECEIPT_NV=$(index_receipt 2)
SUMMARY
chmod 600 "$STATE_ROOT/anchored-signing-summary.txt"
cat "$STATE_ROOT/anchored-signing-summary.txt"
echo "Development-only: 3 signer processes and 1 swtpm instance on one host; no Besu transaction is produced by this example."
