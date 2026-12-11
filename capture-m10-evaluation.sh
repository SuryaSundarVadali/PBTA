#!/usr/bin/env bash
# PBTA M10 reproducible regression/resource capture.
# Run from the PBTA repository root: bash capture-m10-evaluation.sh
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
if [[ -z "$ROOT" ]]; then
  echo "ERROR: place this script in the PBTA repository root (or a directory inside it)." >&2
  exit 2
fi
cd "$ROOT" || exit 2

if [[ ! -x /usr/bin/time ]]; then
  echo "ERROR: GNU /usr/bin/time is required for resource measurements." >&2
  exit 2
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${M10_OUTPUT_DIR:-$HOME/.local/state/pbta/m10-eval/$STAMP}"
mkdir -p "$OUT" || exit 2
chmod 700 "$OUT" 2>/dev/null || true
: > "$OUT/status.tsv"
printf 'suite\texit_code\n' > "$OUT/status.tsv"

run_timed() {
  local name="$1" cwd="$2" rc
  shift 2
  echo "[M10] Running $name ..."
  if (
    cd "$cwd" || exit 125
    /usr/bin/time -v -o "$OUT/$name.resources.txt" "$@"
  ) > "$OUT/$name.log" 2>&1; then
    rc=0
  else
    rc=$?
  fi
  printf '%s\t%s\n' "$name" "$rc" >> "$OUT/status.tsv"
  echo "[M10] $name exit_code=$rc"
}

# Record build/runtime identity and resource allocation context. No environment
# variables, private keys, or .env file contents are collected.
{
  echo "UTC=$STAMP"
  echo "COMMIT=$(git rev-parse HEAD)"
  echo "BRANCH=$(git branch --show-current 2>/dev/null || true)"
  echo "--- git status --short ---"
  git status --short
  echo "--- OS ---"
  uname -a
  [[ -r /etc/os-release ]] && cat /etc/os-release
  echo "--- CPU ---"
  command -v lscpu >/dev/null 2>&1 && lscpu
  echo "--- memory ---"
  free -h 2>&1 || true
  echo "--- disk ---"
  df -h "$ROOT" 2>&1 || true
  echo "--- toolchain ---"
  rustc --version 2>&1 || true
  cargo --version 2>&1 || true
  python3 --version 2>&1 || true
  forge --version 2>&1 || true
  node --version 2>&1 || true
  echo "--- MP-SPDZ ---"
  MPC_HOME="${MP_SPDZ_HOME:-$ROOT/mpc/vendor/MP-SPDZ}"
  if [[ -d "$MPC_HOME/.git" ]]; then
    git -C "$MPC_HOME" rev-parse HEAD 2>&1 || true
  else
    echo "MP_SPDZ_HOME not found as a Git checkout: $MPC_HOME"
  fi
} > "$OUT/environment.txt" 2>&1

run_timed "rust-workspace" "$ROOT" cargo test --workspace --locked
run_timed "mpc-reference" "$ROOT" python3 -m unittest discover -s mpc/tests -p 'test_*.py' -v
run_timed "foundry-gas-report" "$ROOT/contracts" forge test -vv --gas-report

# Optional MASCOT local-harness repetitions. This is explicitly a single-host
# synthetic benchmark; it is NOT remote/distributed MASCOT performance.
MPC_HOME="${MP_SPDZ_HOME:-$ROOT/mpc/vendor/MP-SPDZ}"
if [[ -x "$MPC_HOME/Scripts/compile-run.py" && -x "$MPC_HOME/mascot-party.x" ]]; then
  MASCOT_RUNS="${M10_MASCOT_RUNS:-10}"
  if ! [[ "$MASCOT_RUNS" =~ ^[1-9][0-9]?$ ]] || (( MASCOT_RUNS > 100 )); then
    echo "ERROR: M10_MASCOT_RUNS must be an integer from 1 to 100" >&2
    exit 2
  fi
  printf 'run\tstatus\texit_code\n' > "$OUT/mascot-local-status.tsv"
  for run in $(seq 1 "$MASCOT_RUNS"); do
    session="0x$(openssl rand -hex 32)"
    digest="0x$(openssl rand -hex 32)"
    root="0x$(openssl rand -hex 32)"
    log="$OUT/mascot-local-$run.log"
    resource="$OUT/mascot-local-$run.resources.txt"
    echo "[M10] Local MASCOT repetition $run/$MASCOT_RUNS ..."
    if MP_SPDZ_HOME="$MPC_HOME" /usr/bin/time -v -o "$resource" \
      "$ROOT/mpc/scripts/run-local.sh" \
      3 1000000000 100 "$session" "$digest" "$root" \
      "$ROOT/mpc/examples/inputs" > "$log" 2>&1; then
      rc=0
    else
      rc=$?
    fi
    if [[ "$rc" -eq 0 ]] && grep -q '^MASCOT_POLICY_V1: PASS$' "$log" && grep -q '^accepted=1$' "$log"; then
      state=PASS
    else
      state=FAIL
    fi
    printf '%s\t%s\t%s\n' "$run" "$state" "$rc" >> "$OUT/mascot-local-status.tsv"
    echo "[M10] Local MASCOT repetition $run/$MASCOT_RUNS: $state (exit_code=$rc)"
  done
else
  echo "SKIPPED: local MASCOT repetitions; MP-SPDZ not found at $MPC_HOME" | tee "$OUT/mascot-local-skipped.txt"
fi

# Convert GNU time records and test summaries into a machine-readable CSV.
python3 - "$OUT" <<'PY'
import csv
import pathlib
import re
import sys

out = pathlib.Path(sys.argv[1])
rows = []

def read_text(path):
    return path.read_text(errors="replace") if path.exists() else ""

def elapsed_seconds(value):
    parts = value.strip().split(":")
    try:
        if len(parts) == 3:
            return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
        if len(parts) == 2:
            return int(parts[0]) * 60 + float(parts[1])
        return float(parts[0])
    except (ValueError, IndexError):
        return ""

def time_fields(path):
    text = read_text(path)
    m_elapsed = re.search(r"Elapsed \(wall clock\) time .*?:\s*([0-9:.]+)", text)
    m_user = re.search(r"User time \(seconds\):\s*([0-9.]+)", text)
    m_sys = re.search(r"System time \(seconds\):\s*([0-9.]+)", text)
    m_rss = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", text)
    return (
        elapsed_seconds(m_elapsed.group(1)) if m_elapsed else "",
        float(m_user.group(1)) if m_user else "",
        float(m_sys.group(1)) if m_sys else "",
        int(m_rss.group(1)) if m_rss else "",
    )

def test_counts(name, log):
    passed = failed = skipped = 0
    if name == "rust-workspace":
        matches = re.findall(r"test result: (?:ok|FAILED)\.\s*(\d+) passed;\s*(\d+) failed;\s*(\d+) ignored", log)
        passed = sum(int(x[0]) for x in matches)
        failed = sum(int(x[1]) for x in matches)
        skipped = sum(int(x[2]) for x in matches)
    elif name == "mpc-reference":
        m = re.search(r"Ran (\d+) tests? in", log)
        passed = int(m.group(1)) if m and re.search(r"\nOK\s*$", log) else 0
        failed = 0 if passed else (int(m.group(1)) if m else 0)
    elif name == "foundry-gas-report":
        m = re.search(r"(\d+) tests passed,\s*(\d+) failed,\s*(\d+) skipped", log)
        if m:
            passed, failed, skipped = map(int, m.groups())
    return passed, failed, skipped

status = {}
for line in read_text(out / "status.tsv").splitlines()[1:]:
    parts = line.split("\t")
    if len(parts) == 2:
        status[parts[0]] = parts[1]

for name in ("rust-workspace", "mpc-reference", "foundry-gas-report"):
    log = read_text(out / f"{name}.log")
    passed, failed, skipped = test_counts(name, log)
    wall, user, system, rss = time_fields(out / f"{name}.resources.txt")
    rows.append({
        "suite": name,
        "run_status": "PASS" if status.get(name) == "0" else "FAIL",
        "exit_code": status.get(name, ""),
        "tests_passed": passed,
        "tests_failed": failed,
        "tests_skipped": skipped,
        "wall_seconds": wall,
        "user_seconds": user,
        "system_seconds": system,
        "max_rss_kb": rss,
    })

for line in read_text(out / "mascot-local-status.tsv").splitlines()[1:]:
    run, state, rc = line.split("\t")
    wall, user, system, rss = time_fields(out / f"mascot-local-{run}.resources.txt")
    rows.append({
        "suite": f"mascot-local-run-{run}",
        "run_status": state,
        "exit_code": rc,
        "tests_passed": "",
        "tests_failed": "",
        "tests_skipped": "",
        "wall_seconds": wall,
        "user_seconds": user,
        "system_seconds": system,
        "max_rss_kb": rss,
    })

with (out / "metrics.csv").open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=[
        "suite", "run_status", "exit_code", "tests_passed", "tests_failed", "tests_skipped",
        "wall_seconds", "user_seconds", "system_seconds", "max_rss_kb",
    ])
    writer.writeheader()
    writer.writerows(rows)

print(f"Wrote {out / 'metrics.csv'}")
PY

printf '\nM10_OUTPUT_DIR=%s\n' "$OUT"
echo "Review status.tsv, metrics.csv, environment.txt, and the per-suite logs before using any values in the paper."
