#!/usr/bin/env bash
set -euo pipefail
[[ $# -eq 1 && "$1" =~ ^[012]$ ]] || { echo "Usage: $0 PARTY_ID(0|1|2)" >&2; exit 2; }
PARTY_ID="$1"
IPS=(192.168.77.10 192.168.77.11 192.168.77.12)
LOCAL_IP="${IPS[$PARTY_ID]}"
LOCAL_IFACE="$(ip -o -4 addr show | awk -v target="$LOCAL_IP/24" '$4==target {print $2; exit}')"
[[ -n "$LOCAL_IFACE" ]] || { echo "ERROR: expected local IP $LOCAL_IP/24 is absent" >&2; exit 1; }
DEFAULT_IFACE="$(ip -o route show default | awk 'NR==1 {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
[[ "$LOCAL_IFACE" != "$DEFAULT_IFACE" ]] || { echo 'ERROR: private interface became the default route' >&2; exit 1; }
status=0
for index in 0 1 2; do
  [[ "$index" == "$PARTY_ID" ]] && continue
  peer_ip="${IPS[$index]}"
  if ping -c 2 -W 2 "$peer_ip" >/dev/null 2>&1; then
    echo "PASS: ICMP reachability to P${index} ($peer_ip)"
  else
    echo "FAIL: ICMP reachability to P${index} ($peer_ip)"
    status=1
  fi
  if nc -z -w 2 "$peer_ip" 22 >/dev/null 2>&1; then
    echo "PASS: SSH TCP/22 reachable on P${index}"
  else
    echo "WARN: SSH TCP/22 is not reachable on P${index}; confirm sshd and firewall before DKG"
  fi
done
printf 'local_party=%s\nlocal_ip=%s\nprivate_iface=%s\nnat_default_iface=%s\n' "$PARTY_ID" "$LOCAL_IP" "$LOCAL_IFACE" "$DEFAULT_IFACE"
(( status == 0 )) || exit 1
echo 'PBTA_M91_PRIVATE_MESH_REACHABILITY: PASS'
echo 'This checks IP reachability only; authenticated DKG and MASCOT have not been exercised.'
