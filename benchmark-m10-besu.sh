#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BESU_DIR="$REPO_ROOT/besu"
RPC_URL="${BESU_RPC_URL:-http://127.0.0.1:8545}"
CHAIN_ID="${BESU_CHAIN_ID:-20261205}"
RUNS="${PBTA_M10_BESU_RUNS:-5}"

if ! [[ "$RUNS" =~ ^[1-9][0-9]*$ ]] || (( RUNS > 25 )); then
  echo "ERROR: PBTA_M10_BESU_RUNS must be an integer from 1 to 25" >&2
  exit 2
fi

case "$RPC_URL" in
  http://127.0.0.1:*|http://localhost:*|http://\[::1\]:*|https://127.0.0.1:*|https://localhost:*|https://\[::1\]:*) ;;
  *)
    if [[ "${PBTA_M10_ALLOW_NONLOCAL:-0}" != "1" ]]; then
      echo "ERROR: this runner uses a public development private key." >&2
      echo "Use a loopback Besu RPC, or explicitly set PBTA_M10_ALLOW_NONLOCAL=1 only for an isolated test network." >&2
      exit 2
    fi
    ;;
esac

command -v node >/dev/null 2>&1 || { echo "ERROR: node is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }
command -v /usr/bin/time >/dev/null 2>&1 || { echo "ERROR: GNU time is required" >&2; exit 1; }
[[ -f "$BESU_DIR/scripts/deploy-and-test-mpc.mjs" ]] || {
  echo "ERROR: missing besu/scripts/deploy-and-test-mpc.mjs" >&2
  exit 1
}

cd "$BESU_DIR"
export BESU_RPC_URL="$RPC_URL"
export BESU_CHAIN_ID="$CHAIN_ID"

ACTUAL_CHAIN_ID="$(node --input-type=module - <<'NODE'
import { JsonRpcProvider } from 'ethers';
const provider = new JsonRpcProvider(process.env.BESU_RPC_URL);
try {
  const network = await provider.getNetwork();
  process.stdout.write(network.chainId.toString());
} finally {
  await provider.destroy();
}
NODE
)"
if [[ "$ACTUAL_CHAIN_ID" != "$CHAIN_ID" ]]; then
  echo "ERROR: connected chain ID $ACTUAL_CHAIN_ID; expected $CHAIN_ID" >&2
  exit 1
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$HOME/.local/state/pbta/m10-besu-eval/$STAMP"
mkdir -p "$OUT"
chmod 700 "$OUT"
printf 'run,status,exit_code,tx_hash,block_number,gas_used,wall_seconds,user_seconds,system_seconds,max_rss_kb\n' > "$OUT/metrics.csv"

printf 'M10_BESU_OUTPUT_DIR=%s\n' "$OUT"
printf 'RPC=%s\nCHAIN_ID=%s\nRUNS=%s\n' "$RPC_URL" "$CHAIN_ID" "$RUNS" | tee "$OUT/environment.txt"
printf 'NOTE=Each iteration runs local simulated DKG, local three-party MASCOT gate evaluation, 2-of-3 FROST signing, fresh contract deployments, and one Besu authorization transaction. It is not remote DKG/MPC.\n' | tee -a "$OUT/environment.txt"

for ((i=1; i<=RUNS; i++)); do
  LOG="$OUT/run-$i.log"
  TIME_LOG="$OUT/run-$i.time.txt"
  echo
  echo "========== M10 BESU RUN $i/$RUNS =========="

  set +e
  /usr/bin/time -f 'wall_seconds=%e\nuser_seconds=%U\nsystem_seconds=%S\nmax_rss_kb=%M' \
    -o "$TIME_LOG" \
    node ./scripts/deploy-and-test-mpc.mjs > "$LOG" 2>&1
  RC=$?
  set -e

  cat "$LOG"
  WALL="$(awk -F= '$1=="wall_seconds"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  USER="$(awk -F= '$1=="user_seconds"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  SYSTEM="$(awk -F= '$1=="system_seconds"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  RSS="$(awk -F= '$1=="max_rss_kb"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  TX_HASH="$(sed -nE 's/.*tx hash:[[:space:]]*(0x[0-9a-fA-F]{64}).*/\1/p' "$LOG" | tail -n 1)"
  PASS_MARKER=0
  grep -q 'BESU PBTA END-TO-END: PASS' "$LOG" && PASS_MARKER=1

  BLOCK=""
  GAS=""
  STATUS="FAIL"
  if (( RC == 0 && PASS_MARKER == 1 )) && [[ "$TX_HASH" =~ ^0x[0-9a-fA-F]{64}$ ]]; then
    RECEIPT="$(node --input-type=module - "$TX_HASH" <<'NODE'
import { JsonRpcProvider } from 'ethers';
const [txHash] = process.argv.slice(2);
const provider = new JsonRpcProvider(process.env.BESU_RPC_URL);
try {
  const receipt = await provider.getTransactionReceipt(txHash);
  if (!receipt) throw new Error(`receipt not found for ${txHash}`);
  const block = await provider.getBlock(receipt.blockNumber);
  console.log(JSON.stringify({
    status: receipt.status,
    blockNumber: receipt.blockNumber,
    gasUsed: receipt.gasUsed.toString(),
    blockTimestamp: block?.timestamp ?? null,
    transactionHash: receipt.hash
  }));
} finally {
  await provider.destroy();
}
NODE
)"
    read -r BLOCK GAS RECEIPT_STATUS < <(python3 - "$RECEIPT" <<'PY'
import json, sys
x = json.loads(sys.argv[1])
print(x["blockNumber"], x["gasUsed"], x["status"])
PY
)
    if [[ "$RECEIPT_STATUS" == "1" ]]; then STATUS="PASS"; else STATUS="FAIL"; fi
  fi

  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$i" "$STATUS" "$RC" "$TX_HASH" "$BLOCK" "$GAS" "$WALL" "$USER" "$SYSTEM" "$RSS" \
    >> "$OUT/metrics.csv"

  if [[ "$STATUS" != "PASS" ]]; then
    echo "M10 Besu run $i failed. See $LOG" >&2
    break
  fi
  echo "M10 Besu run $i: PASS; gas_used=$GAS; block=$BLOCK; full_pipeline_wall_seconds=$WALL"
done

echo
cat "$OUT/metrics.csv"
python3 - "$OUT/metrics.csv" <<'PY'
import csv, statistics, sys
with open(sys.argv[1], newline="", encoding="utf-8") as f:
    rows = [r for r in csv.DictReader(f) if r["status"] == "PASS"]
if not rows:
    print("No successful Besu execution samples to summarize.")
    raise SystemExit(0)
for field, label in (("gas_used", "receipt gas used"), ("wall_seconds", "full pipeline wall time (s)")):
    values = [float(r[field]) for r in rows if r[field]]
    if not values:
        continue
    print(f"{label}: n={len(values)}, mean={statistics.mean(values):.3f}, median={statistics.median(values):.3f}, min={min(values):.3f}, max={max(values):.3f}")
    if len(values) > 1:
        print(f"{label}: sample_sd={statistics.stdev(values):.3f}")
print(f"Successful executions: {len(rows)}")
PY

echo "M10_BESU_OUTPUT_DIR=$OUT"
