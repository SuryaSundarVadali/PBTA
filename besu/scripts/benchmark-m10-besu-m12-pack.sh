#!/usr/bin/env bash
set -Eeuo pipefail

# PBTA M12: local Besu regression benchmark.
# This is the existing local simulated-DKG/MASCOT/FROST pipeline, not the
# remote three-VM M10 signing session.

# Foundry is installed for this user but may be absent from non-interactive
# WSL login shells. Export it here so derive-policy-id.sh can find `cast`.
export PATH="$HOME/.foundry/bin:$PATH"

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

for tool in node python3 /usr/bin/time git xxd cast; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "ERROR: required command not found: $tool" >&2
    echo "PATH=$PATH" >&2
    exit 1
  }
done
if [[ ! -x "$HOME/.foundry/bin/cast" ]]; then
  echo "ERROR: expected Foundry cast at $HOME/.foundry/bin/cast" >&2
  exit 1
fi
# Exercise cast before beginning any benchmark iteration.
cast keccak 0x00 >/dev/null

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
OUT="$HOME/.local/state/pbta/m12-besu-eval/$STAMP"
mkdir -p "$OUT"
chmod 700 "$OUT"
printf 'run,status,exit_code,tx_hash,block_number,gas_used,wall_seconds,user_seconds,system_seconds,max_rss_kb\n' > "$OUT/metrics.csv"

printf 'M12_BESU_OUTPUT_DIR=%s\n' "$OUT"
printf 'RPC=%s\nCHAIN_ID=%s\nRUNS=%s\n' "$RPC_URL" "$CHAIN_ID" "$RUNS" | tee "$OUT/environment.txt"
printf 'CAST=%s\n' "$(command -v cast)" | tee -a "$OUT/environment.txt"
printf 'NOTE=Each iteration runs local simulated DKG, local three-party MASCOT gate evaluation, 2-of-3 FROST signing, fresh contract deployments, and one Besu authorization transaction. It is not remote DKG/MPC.\n' | tee -a "$OUT/environment.txt"

for ((i=1; i<=RUNS; i++)); do
  LOG="$OUT/run-$i.log"
  TIME_LOG="$OUT/run-$i.time.txt"
  echo
  echo "========== M12 BESU RUN $i/$RUNS =========="

  set +e
  /usr/bin/time -f 'wall_seconds=%e\nuser_seconds=%U\nsystem_seconds=%S\nmax_rss_kb=%M' \
    -o "$TIME_LOG" \
    node ./scripts/deploy-and-test-mpc.mjs > "$LOG" 2>&1
  RC=$?
  set -e

  cat "$LOG"
  WALL="$(awk -F= '$1=="wall_seconds"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  USER_TIME="$(awk -F= '$1=="user_seconds"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  SYSTEM_TIME="$(awk -F= '$1=="system_seconds"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  RSS="$(awk -F= '$1=="max_rss_kb"{print $2}' "$TIME_LOG" 2>/dev/null || true)"
  TX_HASH="$(sed -nE 's/.*tx hash:[[:space:]]*(0x[0-9a-fA-F]{64}).*/\1/p' "$LOG" | tail -n 1)"
  PASS_MARKER=0
  grep -q 'BESU PBTA END-TO-END: PASS' "$LOG" && PASS_MARKER=1

  BLOCK=""
  GAS=""
  STATUS="FAIL"
  if (( RC == 0 && PASS_MARKER == 1 )) && [[ "$TX_HASH" =~ ^0x[0-9a-fA-F]{64}$ ]]; then
    if RECEIPT="$(node --input-type=module - "$TX_HASH" <<'NODE'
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
)"; then
      read -r BLOCK GAS RECEIPT_STATUS < <(python3 - "$RECEIPT" <<'PY'
import json, sys
x = json.loads(sys.argv[1])
print(x["blockNumber"], x["gasUsed"], x["status"])
PY
)
      if [[ "$RECEIPT_STATUS" == "1" ]]; then STATUS="PASS"; fi
    else
      echo "ERROR: could not retrieve transaction receipt for $TX_HASH" >&2
    fi
  fi

  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$i" "$STATUS" "$RC" "$TX_HASH" "$BLOCK" "$GAS" "$WALL" "$USER_TIME" "$SYSTEM_TIME" "$RSS" \
    >> "$OUT/metrics.csv"

  if [[ "$STATUS" != "PASS" ]]; then
    echo "M12 Besu run $i failed. See $LOG" >&2
    break
  fi
  echo "M12 Besu run $i: PASS; gas_used=$GAS; block=$BLOCK; full_pipeline_wall_seconds=$WALL"
done

echo
cat "$OUT/metrics.csv"
python3 - "$OUT/metrics.csv" <<'PY'
import csv, statistics, sys
with open(sys.argv[1], newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
passed = [r for r in rows if r["status"] == "PASS"]
for field, label in (("gas_used", "receipt gas used"), ("wall_seconds", "full pipeline wall time (s)")):
    values = [float(r[field]) for r in passed if r[field]]
    if not values:
        continue
    print(f"{label}: n={len(values)}, mean={statistics.mean(values):.3f}, median={statistics.median(values):.3f}, min={min(values):.3f}, max={max(values):.3f}")
    if len(values) > 1:
        print(f"{label}: sample_sd={statistics.stdev(values):.3f}")
print(f"Successful executions: {len(passed)}")
print(f"Failed executions: {len(rows) - len(passed)}")
PY

SUCCESS_COUNT="$(awk -F, 'NR>1 && $2=="PASS" { n++ } END { print n+0 }' "$OUT/metrics.csv")"
if (( SUCCESS_COUNT != RUNS )); then
  echo "M12_BESU_LOCAL_REGRESSION: FAIL (successful=$SUCCESS_COUNT, required=$RUNS)" >&2
  echo "M12_BESU_OUTPUT_DIR=$OUT" >&2
  exit 1
fi

echo "M12_BESU_LOCAL_REGRESSION: PASS (successful=$SUCCESS_COUNT/$RUNS)"
echo "M12_BESU_OUTPUT_DIR=$OUT"
