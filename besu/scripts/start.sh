#!/usr/bin/env bash
set -euo pipefail

BESU_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$BESU_DIR"

echo "Starting PBTA Besu QBFT network..."

# Ensure the local genesis, validator keys and .env exist.
if [[ ! -f .env || ! -f networkFiles/genesis.json ]]; then
    echo "Generating or validating Besu network configuration..."
    "${BESU_DIR}/scripts/generate-network.sh"
fi

# Verify Docker is available.
if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker is not running. Start Docker Desktop first." >&2
    exit 1
fi

# Validate the Compose configuration before starting anything.
docker compose config --quiet

echo "Starting four Besu validators..."
docker compose up -d

echo "Waiting for the four-validator QBFT network..."

response_file="$(mktemp "${TMPDIR:-/tmp}/pbta-besu-validators.XXXXXX")"
trap 'rm -f "$response_file"' EXIT

for attempt in $(seq 1 90); do
    if curl --silent --show-error --fail \
        --connect-timeout 1 \
        --max-time 3 \
        -H 'Content-Type: application/json' \
        --data '{"jsonrpc":"2.0","method":"qbft_getValidatorsByBlockNumber","params":["latest"],"id":1}' \
        http://127.0.0.1:8545/ \
        --output "$response_file" 2>/dev/null; then

        if node -e '
            const fs = require("node:fs");
            try {
                const response = JSON.parse(
                    fs.readFileSync(process.argv[1], "utf8")
                );
                process.exit(
                    Array.isArray(response.result) &&
                    response.result.length === 4 ? 0 : 1
                );
            } catch {
                process.exit(1);
            }
        ' "$response_file"; then
            echo "Besu QBFT is ready with four validators."
            "${BESU_DIR}/scripts/status.sh"
            exit 0
        fi
    fi

    sleep 2
done

echo "ERROR: Besu did not report four validators within 180 seconds." >&2
echo "Inspect validator logs using:" >&2
echo "docker compose logs --tail=200" >&2
exit 1