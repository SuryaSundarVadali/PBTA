#!/usr/bin/env bash
set -euo pipefail
[[ $# -eq 1 && "$1" =~ ^[012]$ ]] || { echo "Usage: $0 PARTY_ID(0|1|2)" >&2; exit 2; }
PARTY_ID="$1"
BASE="${PBTA_M91_STATE_ROOT:-/var/lib/pbta/m9.1/p${PARTY_ID}}"
EXPECTED_IPS=(192.168.77.10 192.168.77.11 192.168.77.12)
EXPECTED_IP="${EXPECTED_IPS[$PARTY_ID]}"
fail() { echo "FAIL: $*" >&2; exit 1; }

. /etc/os-release
[[ "${ID:-}" == ubuntu ]] || fail "expected Ubuntu; got ${PRETTY_NAME:-unknown}"
for tool in cargo rustc git openssl swtpm tpm2_getcap tpm2_startup ss ip; do command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool"; done
systemctl is-active --quiet pbta-m91-swtpm.service || fail 'software TPM service is not active'
TPM_ENV='/etc/pbta/m9.1/tpm.env'
[[ -r "$TPM_ENV" ]] || fail "missing $TPM_ENV"
# shellcheck disable=SC1091
source "$TPM_ENV"
export TPM2TOOLS_TCTI
tpm2_getcap properties-fixed >/dev/null 2>&1 || fail 'software TPM read-only probe failed'

ip -o -4 addr show | grep -F "inet ${EXPECTED_IP}/24" >/dev/null || fail "expected private address ${EXPECTED_IP}/24 not found"
DEFAULT_IFACE="$(ip -o route show default | awk 'NR==1 {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
PRIVATE_IFACE="$(ip -o -4 addr show | awk -v target="$EXPECTED_IP/24" '$4==target {print $2; exit}')"
[[ -n "$PRIVATE_IFACE" && "$PRIVATE_IFACE" != "$DEFAULT_IFACE" ]] || fail 'private interface is missing or owns the default route'

[[ -d "$BASE/keys" && "$(stat -c '%a' "$BASE/keys")" == 700 ]] || fail 'keys directory must exist with mode 0700'
for suffix in dkg.key key nonce.key; do
  file="$BASE/keys/party-${PARTY_ID}.${suffix}"
  [[ -f "$file" && ! -L "$file" ]] || fail "missing regular key file $file"
  [[ "$(stat -c '%a' "$file")" == 600 ]] || fail "key permissions are not 0600: $file"
  [[ "$(stat -c '%s' "$file")" == 32 ]] || fail "key must be exactly 32 bytes: $file"
done

printf 'PBTA_M91_HOST_VALIDATION: PASS\nparty_id=%s\nprivate_ip=%s\nprivate_iface=%s\nnat_iface=%s\n' "$PARTY_ID" "$EXPECTED_IP" "$PRIVATE_IFACE" "$DEFAULT_IFACE"
rustc --version
cargo --version
tpm2_getcap properties-fixed | grep -E 'TPM2_PT_MANUFACTURER|value:' | head -4
echo 'NOTICE: swtpm is software emulation and does not qualify as physical TPM acceptance.'
