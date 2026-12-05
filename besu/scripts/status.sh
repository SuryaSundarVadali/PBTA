#!/usr/bin/env bash
set -euo pipefail
BESU_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$BESU_DIR"
RPC_URL="${BESU_RPC_URL:-http://127.0.0.1:8545}"

rpc() {
  curl --silent --show-error --fail \
    -H 'Content-Type: application/json' \
    --data "$1" "$RPC_URL/"
}
json_field() {
  node -e 'const fs=require("node:fs"); const x=JSON.parse(fs.readFileSync(0,"utf8")); const v=Function("x", "return ("+process.argv[1]+")")(x); console.log(typeof v === "bigint" ? v.toString() : v)' "$1"
}

echo "Client: $(rpc '{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}' | json_field 'x.result')"
echo "Chain ID: $(rpc '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' | json_field 'BigInt(x.result)')"
echo "Block: $(rpc '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' | json_field 'BigInt(x.result)')"
echo "Peer count: $(rpc '{"jsonrpc":"2.0","method":"net_peerCount","params":[],"id":1}' | json_field 'BigInt(x.result)')"
echo "Validators: $(rpc '{"jsonrpc":"2.0","method":"qbft_getValidatorsByBlockNumber","params":["latest"],"id":1}' | json_field 'x.result.join(", ")')"
