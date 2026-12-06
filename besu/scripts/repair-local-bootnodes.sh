#!/usr/bin/env bash
set -euo pipefail

BESU_DIR="${PBTA_BESU_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
ENV_FILE="${BESU_ENV_FILE:-$BESU_DIR/.env}"

[[ -f "$ENV_FILE" ]] || {
    echo "ERROR: Besu environment file not found: $ENV_FILE" >&2
    exit 1
}

read_env_value() {
    local key="$1" value
    value="$(awk -F= -v key="$key" '$1 == key {sub(/^[^=]*=/, ""); print; exit}' "$ENV_FILE")"
    value="${value%$'\r'}"
    if [[ "$value" == \\"*\\" ]]; then value="${value:1:${#value}-2}"; fi
    if [[ "$value" == \'*\' ]]; then value="${value:1:${#value}-2}"; fi
    printf '%s' "$value"
}

V1_KEY_DIR="$(read_env_value V1_KEY_DIR)"
[[ -n "$V1_KEY_DIR" ]] || {
    echo "ERROR: V1_KEY_DIR is missing from $ENV_FILE" >&2
    exit 1
}

if [[ "$V1_KEY_DIR" != /* ]]; then
    V1_KEY_DIR="$BESU_DIR/$V1_KEY_DIR"
fi

PUB_FILE="$V1_KEY_DIR/key.pub"
if [[ ! -f "$PUB_FILE" ]]; then
    echo "ERROR: validator-1 public key not found at: $PUB_FILE" >&2
    echo "Available key.pub files under networkFiles:" >&2
    find "$BESU_DIR/networkFiles" -type f -name key.pub -print 2>/dev/null || true
    exit 1
fi

NODE_ID="$(tr -d '[:space:]' < "$PUB_FILE")"
NODE_ID="${NODE_ID#0x}"
[[ "$NODE_ID" =~ ^[0-9a-fA-F]{128}$ ]] || {
    echo "ERROR: expected a 128-hex-character secp256k1 node ID in $PUB_FILE" >&2
    exit 1
}

# The reviewed local PBTA compose topology uses the static Docker IP below.
# Besu's enode parser requires an IP literal here; Docker service hostnames are
# not accepted by the pinned Besu version for --bootnodes.
BOOTNODES="enode://${NODE_ID,,}@172.30.0.11:30303"

COMPOSE_FILE=""
for candidate in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
    if [[ -f "$BESU_DIR/$candidate" ]]; then
        COMPOSE_FILE="$BESU_DIR/$candidate"
        break
    fi
done
[[ -n "$COMPOSE_FILE" ]] || {
    echo "ERROR: no docker-compose.yml / compose.yaml found in $BESU_DIR" >&2
    exit 1
}

for expected in \
    '--p2p-host=172.30.0.11' \
    '--p2p-host=172.30.0.12' \
    '--p2p-host=172.30.0.13' \
    '--p2p-host=172.30.0.14' \
    'ipv4_address: 172.30.0.11' \
    'ipv4_address: 172.30.0.12' \
    'ipv4_address: 172.30.0.13' \
    'ipv4_address: 172.30.0.14'; do
    grep -Fq -- "$expected" "$COMPOSE_FILE" || {
        echo "ERROR: compose file is not the reviewed static-IP topology; missing: $expected" >&2
        echo "Compose file: $COMPOSE_FILE" >&2
        exit 1
    }
done

backup="$ENV_FILE.backup.$(date -u +%Y%m%dT%H%M%SZ)"
cp -p "$ENV_FILE" "$backup"
chmod 600 "$backup"
tmp="$ENV_FILE.tmp.$$"
awk -v value="$BOOTNODES" '
    BEGIN { replaced = 0 }
    /^BOOTNODES=/ {
        if (!replaced) print "BOOTNODES=" value
        replaced = 1
        next
    }
    { print }
    END {
        if (!replaced) print "BOOTNODES=" value
    }
' "$ENV_FILE" > "$tmp"
chmod 600 "$tmp"
mv "$tmp" "$ENV_FILE"

if ! docker compose --project-directory "$BESU_DIR" -f "$COMPOSE_FILE" --env-file "$ENV_FILE" config -q; then
    cp -p "$backup" "$ENV_FILE"
    echo "ERROR: docker compose config validation failed; restored previous .env" >&2
    exit 1
fi

RENDERED="$(docker compose --project-directory "$BESU_DIR" -f "$COMPOSE_FILE" --env-file "$ENV_FILE" config)"
grep -Fq -- "$BOOTNODES" <<< "$RENDERED" || {
    cp -p "$backup" "$ENV_FILE"
    echo "ERROR: rendered compose config does not contain the expected IP-based bootnode; restored .env" >&2
    exit 1
}
if grep -Fq '@validator-1:30303' <<< "$RENDERED"; then
    cp -p "$backup" "$ENV_FILE"
    echo "ERROR: hostname-based validator-1 bootnode remains in rendered config; restored .env" >&2
    exit 1
fi

echo "PBTA_BESU_BOOTNODES_IP_REPAIR_V1: PASS"
echo "Besu compose file: $COMPOSE_FILE"
echo "Updated BOOTNODES: enode://<validator-1-node-id>@172.30.0.11:30303"
echo "Previous environment backed up to: $backup"
echo "No containers, chain data, validator keys, or genesis files were modified."
echo
echo "Next: from besu/, run: docker compose up -d --force-recreate"
