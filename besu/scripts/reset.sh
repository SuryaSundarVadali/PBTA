#!/usr/bin/env bash
set -euo pipefail
BESU_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$BESU_DIR"
cat <<'EOF'
WARNING: this deletes the local QBFT chain data, generated validator keys,
genesis output and generated .env file. It does not affect any external chain.
EOF
read -r -p 'Type RESET to continue: ' answer
if [[ "$answer" != "RESET" ]]; then
  echo "Reset cancelled."
  exit 0
fi
docker compose down -v || true
rm -rf data networkFiles .env
printf 'Local Besu state removed. Run scripts/start.sh to generate a fresh chain.\n'
