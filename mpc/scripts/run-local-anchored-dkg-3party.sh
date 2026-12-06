#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKI_ROOT="${1:-$HOME/.local/state/pbta/m9-dev-pki-mpspdz}"
KEY_DIR="${2:-$HOME/.local/state/pbta/m9-dkg/keys}"
BASE_PORT="${3:-39210}"
RUN_ID="$(date -u +%Y%m%dT%H%M%S%NZ)"
STATE_ROOT="${4:-$HOME/.local/state/pbta/m9-dkg/anchored-runs/$RUN_ID}"
CHAIN_ID="${PBTA_CHAIN_ID:-20261205}"
EXECUTOR="${PBTA_EXECUTOR:-0x1111111111111111111111111111111111111111}"

for tool in openssl tpm2_nvread tpm2_nvreadpublic cargo; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool is required" >&2; exit 1; }
done

[[ "${PBTA_M9_REQUIRE_ANCHORS:-1}" == "1" ]] || {
    echo "ERROR: anchored DKG runner requires PBTA_M9_REQUIRE_ANCHORS=1" >&2
    exit 1
}

for party in 0 1 2; do
    [[ -f "$PKI_ROOT/party-$party/Player-Data/P$party.key" ]] || {
        echo "ERROR: participant TLS key missing for P$party under $PKI_ROOT" >&2
        exit 1
    }
    dkg_key="$KEY_DIR/party-$party.dkg.key"
    [[ -f "$dkg_key" && "$(stat -c '%s' "$dkg_key")" == "32" && "$(stat -c '%a' "$dkg_key")" == "600" ]] || {
        echo "ERROR: participant DKG at-rest key missing or not mode 600: $dkg_key" >&2
        exit 1
    }
done

index_for_party() {
    case "$1" in
        0) printf '%s' "${PBTA_M9_DKG_NV_P0:-0x01500022}" ;;
        1) printf '%s' "${PBTA_M9_DKG_NV_P1:-0x01500025}" ;;
        2) printf '%s' "${PBTA_M9_DKG_NV_P2:-0x01500028}" ;;
    esac
}

validate_fresh_extend_index() {
    local index="$1" public tmp
    public="$(tpm2_nvreadpublic "$index")" || {
        echo "ERROR: DKG NV index $index is not provisioned" >&2
        exit 1
    }
    for required in "sha256" "ownerread" "ownerwrite" "nt=0x1" "size: 32"; do
        grep -Fq "$required" <<<"$public" || {
            echo "ERROR: DKG NV index $index has incompatible attributes (missing $required)" >&2
            exit 1
        }
    done
    tmp="$(mktemp)"
    if tpm2_nvread -C o -s 32 -o /dev/null "$index" >/dev/null 2>"$tmp"; then
        rm -f "$tmp"
        echo "ERROR: DKG NV index $index is already initialized; do not pair it with a new empty DB" >&2
        exit 1
    fi
    if ! grep -Eqi '0x0000014a|0x14a|used before being initialized|TPM_RC_NV_UNINITIALIZED' "$tmp"; then
        echo "ERROR: cannot establish that DKG NV index $index is fresh:" >&2
        cat "$tmp" >&2
        rm -f "$tmp"
        exit 1
    fi
    rm -f "$tmp"
}

for party in 0 1 2; do
    index="$(index_for_party "$party")"
    validate_fresh_extend_index "$index"
done

if [[ -e "$STATE_ROOT" ]] && find "$STATE_ROOT" -mindepth 1 -print -quit | grep -q .; then
    echo "ERROR: DKG state root is not empty: $STATE_ROOT" >&2
    echo "Use a new state directory with fresh unused DKG NV indices after a failed/partial run." >&2
    exit 1
fi

umask 077
mkdir -p "$STATE_ROOT"
chmod 700 "$STATE_ROOT"
for party in 0 1 2; do
    mkdir -p "$STATE_ROOT/party-$party"
    chmod 700 "$STATE_ROOT/party-$party"
done

CEREMONY="0x$(openssl rand -hex 32)"
ZERO_GROUP="0x$(printf '0%.0s' {1..64})"
EPOCH=1
P0="127.0.0.1:${BASE_PORT}"
P1="127.0.0.1:$((BASE_PORT + 1))"
P2="127.0.0.1:$((BASE_PORT + 2))"

cargo build --manifest-path "$ROOT/Cargo.toml" -p pbta-signer --example distributed_dkg_peer
BIN="$ROOT/target/debug/examples/distributed_dkg_peer"

pids=()
cleanup() {
    for pid in "${pids[@]:-}"; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

start_party() {
    local party="$1" local_bind="$2" state_dir="$3" dkg_key="$4" index="$5"
    PBTA_M9_REQUIRE_ANCHORS=1 \
    PBTA_DKG_ANCHOR_NV_INDEX="$index" \
        "$BIN" "$party" "$CHAIN_ID" "$EXECUTOR" "$CEREMONY" "$ZERO_GROUP" "$EPOCH" \
        "$local_bind" "$P0" "$P1" "$P2" "$PKI_ROOT" "$state_dir" "$dkg_key" \
        >"$STATE_ROOT/party-$party.log" 2>&1 &
    local child_pid=$!
    pids+=("$child_pid")
    LAST_PID="$child_pid"
}

wait_for_listener() {
    local party="$1"
    local port="$2"
    local pid="$3"
    local log="$STATE_ROOT/party-$party.log"
    local marker="party=$party listener_ready=127.0.0.1:$port"
    local deadline=$((SECONDS + 30))

    echo "Waiting for P$party listener at 127.0.0.1:$port..."

    while (( SECONDS < deadline )); do
        if [[ -f "$log" ]] && grep -Fqx "$marker" "$log" 2>/dev/null; then
            echo "P$party listener READY: 127.0.0.1:$port"
            return 0
        fi

        if ! kill -0 "$pid" 2>/dev/null; then
            echo "ERROR: P$party exited before listener became ready" >&2
            [[ -f "$log" ]] && cat "$log" >&2
            return 1
        fi

        sleep 0.05
    done

    echo "ERROR: Timed out waiting for P$party listener" >&2
    [[ -f "$log" ]] && cat "$log" >&2
    return 1
}

# Start P2 and wait for its actual listener readiness.
start_party 2 "$P2" "$STATE_ROOT/party-2" \
    "$KEY_DIR/party-2.dkg.key" "$(index_for_party 2)"

P2_PID="$LAST_PID"
wait_for_listener 2 "$((BASE_PORT + 2))" "$P2_PID"

# Start P1 and wait for its actual listener readiness.
start_party 1 "$P1" "$STATE_ROOT/party-1" \
    "$KEY_DIR/party-1.dkg.key" "$(index_for_party 1)"

P1_PID="$LAST_PID"
wait_for_listener 1 "$((BASE_PORT + 1))" "$P1_PID"

# P0 is the initiator and does not open a listener.
start_party 0 "$P0" "$STATE_ROOT/party-0" \
    "$KEY_DIR/party-0.dkg.key" "$(index_for_party 0)"

status=0
for pid in "${pids[@]}"; do
    wait "$pid" || status=1
done
pids=()
trap - EXIT INT TERM

for party in 0 1 2; do
    echo "========== ANCHORED DKG PARTY $party =========="
    [[ -f "$STATE_ROOT/party-$party.log" ]] && cat "$STATE_ROOT/party-$party.log" || status=1
done

if (( status != 0 )); then
    echo "ERROR: anchored DKG failed. Preserve $STATE_ROOT and all TPM indices." >&2
    echo "If any participant extended its NV index, do not pair that index with a new empty DB." >&2
    exit 1
fi

for party in 0 1 2; do
    grep -qx 'M9_DISTRIBUTED_DKG_V1: PASS' "$STATE_ROOT/party-$party.log" || {
        echo "ERROR: P$party did not complete DKG" >&2
        exit 1
    }
done

read_value() {
    local party="$1" field="$2"
    grep -m1 "^party=${party} ${field}=" "$STATE_ROOT/party-${party}.log" |
        sed "s/^party=${party} ${field}=//"
}

GROUP_0="$(read_value 0 group_key_id)"
GROUP_1="$(read_value 1 group_key_id)"
GROUP_2="$(read_value 2 group_key_id)"
TRANSCRIPT_0="$(read_value 0 transcript_hash)"
TRANSCRIPT_1="$(read_value 1 transcript_hash)"
TRANSCRIPT_2="$(read_value 2 transcript_hash)"
VOTE_0="$(read_value 0 descriptor_vote)"
VOTE_1="$(read_value 1 descriptor_vote)"
VOTE_2="$(read_value 2 descriptor_vote)"

[[ -n "$GROUP_0" && "$GROUP_0" == "$GROUP_1" && "$GROUP_1" == "$GROUP_2" ]] || {
    echo "ERROR: group_key_id differs across DKG participants" >&2; exit 1;
}
[[ -n "$TRANSCRIPT_0" && "$TRANSCRIPT_0" == "$TRANSCRIPT_1" && "$TRANSCRIPT_1" == "$TRANSCRIPT_2" ]] || {
    echo "ERROR: DKG transcript hash differs across participants" >&2; exit 1;
}
[[ -n "$VOTE_0" && "$VOTE_0" == "$VOTE_1" && "$VOTE_1" == "$VOTE_2" ]] || {
    echo "ERROR: descriptor vote differs across participants" >&2; exit 1;
}

cat > "$STATE_ROOT/anchored-dkg-summary.txt" <<SUMMARY
PBTA_M9_LOCAL_3PARTY_DKG_TPM_ANCHORED_V1: PASS
state_root=$STATE_ROOT
ceremony_id=$CEREMONY
group_key_id=$GROUP_0
transcript_hash=$TRANSCRIPT_0
descriptor_vote=$VOTE_0
P0_DKG_NV=$(index_for_party 0)
P1_DKG_NV=$(index_for_party 1)
P2_DKG_NV=$(index_for_party 2)
SUMMARY
chmod 600 "$STATE_ROOT/anchored-dkg-summary.txt"
cat "$STATE_ROOT/anchored-dkg-summary.txt"
echo "Same-host development test: each DKG process used a separate NV index on one swtpm instance."
