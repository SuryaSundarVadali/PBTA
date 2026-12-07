#!/usr/bin/env bash
set -euo pipefail

# Configure the DNS names presented in the peer certificate SANs. The DKG
# transport connects to the explicit IP:port triplet, but uses these DNS names
# for TLS server-name verification.
[[ $# -eq 0 ]] || { echo "Usage: $0" >&2; exit 2; }
[[ "${EUID}" -eq 0 ]] || { echo "ERROR: run with sudo: sudo $0" >&2; exit 1; }

HOSTS_FILE="/etc/hosts"
BEGIN="# BEGIN PBTA M9.2 DKG PEERS"
END="# END PBTA M9.2 DKG PEERS"
TMP="$(mktemp /etc/hosts.pbta-m92.XXXXXX)"
cleanup() { rm -f "$TMP"; }
trap cleanup EXIT

awk -v begin="$BEGIN" -v end="$END" '
  $0 == begin { skip = 1; next }
  $0 == end { skip = 0; next }
  !skip { print }
' "$HOSTS_FILE" > "$TMP"
cat >> "$TMP" <<'HOSTS'
# BEGIN PBTA M9.2 DKG PEERS
192.168.77.10 pbta-mpc-p0.local
192.168.77.11 pbta-mpc-p1.local
192.168.77.12 pbta-mpc-p2.local
# END PBTA M9.2 DKG PEERS
HOSTS
install -m 644 "$TMP" "$HOSTS_FILE"
getent hosts pbta-mpc-p0.local >/dev/null
getent hosts pbta-mpc-p1.local >/dev/null
getent hosts pbta-mpc-p2.local >/dev/null
printf 'PBTA_M92_PEER_HOSTS: PASS\n'
