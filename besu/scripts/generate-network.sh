#!/usr/bin/env bash
set -euo pipefail

BESU_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$BESU_DIR"

BESU_IMAGE="${BESU_IMAGE:-hyperledger/besu:26.11.3}"
CHAIN_ID="${CHAIN_ID:-20261205}"

if [[ ! -f networkFiles/genesis.json ]]; then
  echo "Generating four QBFT validator keys and genesis with ${BESU_IMAGE} ..."
  mkdir -p networkFiles
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "${BESU_DIR}:/work" \
    "${BESU_IMAGE}" \
    operator generate-blockchain-config \
      --config-file=/work/qbftConfigFile.json \
      --to=/work/networkFiles \
      --private-key-file-name=key
else
  echo "Using existing Besu networkFiles/genesis.json and validator keys."
fi

mapfile -t KEY_DIRS < <(find networkFiles/keys -mindepth 1 -maxdepth 1 -type d -print | sort)
if [[ "${#KEY_DIRS[@]}" -ne 4 ]]; then
  echo "Expected exactly four generated validator key directories; found ${#KEY_DIRS[@]}." >&2
  exit 1
fi

ENODES=()
for i in 0 1 2 3; do
  key_dir="${KEY_DIRS[$i]}"
  public_key="$(tr -d '\r\n[:space:]' < "${key_dir}/key.pub")"
  public_key="${public_key#0x}"
  if [[ "${#public_key}" -eq 130 && "${public_key}" == 04* ]]; then
    public_key="${public_key:2}"
  fi
  if [[ "${#public_key}" -ne 128 ]]; then
    echo "Unexpected public-key encoding in ${key_dir}/key.pub." >&2
    exit 1
  fi
  node_number=$((i + 1))
  p2p_ip="172.30.0.$((10 + node_number))"
  ENODES+=("enode://${public_key}@${p2p_ip}:30303")
done

BOOTNODES="$(IFS=,; echo "${ENODES[*]}")"
cat > .env <<EOF
BESU_IMAGE=${BESU_IMAGE}
CHAIN_ID=${CHAIN_ID}
BESU_USER=$(id -u):$(id -g)
BOOTNODES=${BOOTNODES}
V1_KEY_DIR=./${KEY_DIRS[0]}
V2_KEY_DIR=./${KEY_DIRS[1]}
V3_KEY_DIR=./${KEY_DIRS[2]}
V4_KEY_DIR=./${KEY_DIRS[3]}
EOF

chmod 600 .env

# Create host-owned data directories before Compose mounts them into containers.
# This lets the Besu process run as the invoking UID/GID rather than root.
mkdir -p data/validator-1 data/validator-2 data/validator-3 data/validator-4

printf 'Besu image: %s\nChain ID: %s\n' "$BESU_IMAGE" "$CHAIN_ID"
printf 'Validator key directories:\n'
printf '  %s\n' "${KEY_DIRS[@]}"
echo "Generated local-only .env. Do not commit networkFiles/ or .env."
