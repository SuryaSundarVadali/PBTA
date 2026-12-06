#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: sudo $0 PARTY_ID HOST_ONLY_INTERFACE" >&2; exit 2; }
[[ $# -eq 2 ]] || usage
[[ $EUID -eq 0 ]] || { echo 'ERROR: run with sudo/root' >&2; exit 1; }
PARTY_ID="$1"
IFACE="$2"
[[ "$PARTY_ID" =~ ^[012]$ ]] || usage
[[ "$IFACE" =~ ^[A-Za-z0-9_.:-]+$ ]] || { echo 'ERROR: invalid interface name' >&2; exit 2; }
ip link show dev "$IFACE" >/dev/null 2>&1 || { echo "ERROR: interface $IFACE does not exist" >&2; exit 1; }
DEFAULT_IFACE="$(ip -o route show default | awk 'NR==1 {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
[[ -n "$DEFAULT_IFACE" ]] || { echo 'ERROR: could not identify NAT/default-route interface' >&2; exit 1; }
[[ "$IFACE" != "$DEFAULT_IFACE" ]] || { echo 'ERROR: selected interface is the default-route/NAT interface; select the other VM NIC' >&2; exit 1; }

case "$PARTY_ID" in
  0) ADDRESS='192.168.77.10/24' ;;
  1) ADDRESS='192.168.77.11/24' ;;
  2) ADDRESS='192.168.77.12/24' ;;
esac
NETPLAN_FILE='/etc/netplan/99-pbta-m91-private.yaml'
[[ ! -e "$NETPLAN_FILE" ]] || { echo "ERROR: $NETPLAN_FILE already exists; refusing to overwrite it" >&2; exit 1; }
install -d -m 0755 /etc/netplan
cat > "$NETPLAN_FILE" <<YAML
network:
  version: 2
  ethernets:
    ${IFACE}:
      dhcp4: false
      dhcp6: false
      addresses:
        - ${ADDRESS}
      optional: true
YAML
chmod 600 "$NETPLAN_FILE"
if ! netplan generate; then
  rm -f "$NETPLAN_FILE"
  echo 'ERROR: netplan generate failed; generated file removed.' >&2
  exit 1
fi
netplan apply
printf 'PBTA_M91_PRIVATE_NETWORK: PASS\nparty_id=%s\ninterface=%s\naddress=%s\nnat_default_interface=%s\n' "$PARTY_ID" "$IFACE" "$ADDRESS" "$DEFAULT_IFACE"
ip -br address show dev "$IFACE"
echo 'No gateway was added to the private interface; NAT remains the default route.'
