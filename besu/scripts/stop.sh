#!/usr/bin/env bash
set -euo pipefail
BESU_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$BESU_DIR"
docker compose down
