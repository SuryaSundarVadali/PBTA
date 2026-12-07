#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 PARTY_ID [HOST_ONLY_INTERFACE]" >&2; exit 2; }
[[ $# -ge 1 && $# -le 2 ]] || usage
PARTY_ID="$1"
IFACE="${2:-enp0s8}"
[[ "$PARTY_ID" =~ ^[0-2]$ ]] || usage
[[ "${EUID}" -eq 0 ]] || { echo "ERROR: run with sudo: sudo $0 $*" >&2; exit 1; }
case "$PARTY_ID" in 0) PORT=39210 ;; 1) PORT=39211 ;; 2) PORT=39212 ;; esac

command -v ufw >/dev/null 2>&1 || { echo "ERROR: ufw is not installed; configure an equivalent interface-scoped firewall rule" >&2; exit 1; }
STATUS="$(ufw status 2>&1 || true)"
if ! grep -q '^Status: active' <<< "$STATUS"; then
  echo "PBTA_M92_FIREWALL: NOT_CHANGED"
  echo "UFW is not active. This script deliberately does not enable it or risk interrupting the existing SSH session."
  echo "Before DKG, permit inbound TCP/${PORT} only on ${IFACE} from 192.168.77.0/24 using the host firewall policy."
  exit 0
fi

ufw allow in on "$IFACE" from 192.168.77.0/24 to any port "$PORT" proto tcp \
  comment "PBTA M9.2 DKG party ${PARTY_ID}"
ufw status numbered | grep -F "${PORT}/tcp" >/dev/null
printf 'PBTA_M92_FIREWALL: PASS\ninterface=%s\nparty=%s\nport=%s\nsource=192.168.77.0/24\n' \
  "$IFACE" "$PARTY_ID" "$PORT"
