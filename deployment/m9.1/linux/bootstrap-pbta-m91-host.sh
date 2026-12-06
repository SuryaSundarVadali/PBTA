#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: sudo $0 PARTY_ID(0|1|2)" >&2; exit 2; }
[[ $# -eq 1 ]] || usage
[[ $EUID -eq 0 ]] || { echo 'ERROR: run with sudo/root' >&2; exit 1; }
PARTY_ID="$1"
[[ "$PARTY_ID" =~ ^[012]$ ]] || usage
OPERATOR="${SUDO_USER:-}"
[[ -n "$OPERATOR" && "$OPERATOR" != root ]] || { echo 'ERROR: invoke with sudo from the normal PBTA operator account, not a root login' >&2; exit 1; }
OPERATOR_HOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
[[ -d "$OPERATOR_HOME" ]] || { echo "ERROR: home directory for $OPERATOR not found" >&2; exit 1; }

. /etc/os-release
[[ "${ID:-}" == ubuntu ]] || { echo "ERROR: supported guest is Ubuntu; found ${PRETTY_NAME:-unknown}" >&2; exit 1; }
case "${VERSION_ID:-}" in 22.04|24.04) ;; *) echo "WARNING: expected Ubuntu 22.04 or 24.04 LTS; found ${VERSION_ID:-unknown}. Continue only after reviewing dependencies." >&2 ;; esac

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential clang cmake pkg-config git curl ca-certificates \
  libssl-dev libgmp-dev libntl-dev libgf2x-dev libboost-all-dev libsodium-dev \
  python3 python3-venv python3-pip openssl jq tmux sqlite3 \
  swtpm swtpm-tools tpm2-tools iproute2 iputils-ping netcat-openbsd \
  openssh-server ufw

if ! command -v rustup >/dev/null 2>&1; then
  su - "$OPERATOR" -c 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal'
fi
if [[ -f "$OPERATOR_HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1090
  source "$OPERATOR_HOME/.cargo/env"
fi

BASE="/var/lib/pbta/m9.1/p${PARTY_ID}"
install -d -m 0700 -o "$OPERATOR" -g "$OPERATOR" \
  "$BASE" "$BASE/keys" "$BASE/pki" "$BASE/state" "$BASE/mp-spdz" "$BASE/logs" "$BASE/swtpm"
install -d -m 0755 /etc/pbta/m9.1

UNIT='/etc/systemd/system/pbta-m91-swtpm.service'
[[ ! -e "$UNIT" ]] || { echo "ERROR: $UNIT already exists; refusing to overwrite service configuration" >&2; exit 1; }
cat > "$UNIT" <<UNITFILE
[Unit]
Description=PBTA M9.1 participant ${PARTY_ID} software TPM (development only)
After=network.target

[Service]
Type=simple
User=${OPERATOR}
Group=$(id -gn "$OPERATOR")
ExecStart=/usr/bin/swtpm socket --tpm2 --tpmstate dir=${BASE}/swtpm --server type=tcp,bindaddr=127.0.0.1,port=2321 --ctrl type=tcp,bindaddr=127.0.0.1,port=2322 --flags not-need-init
Restart=on-failure
RestartSec=2
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${BASE}/swtpm

[Install]
WantedBy=multi-user.target
UNITFILE
chmod 644 "$UNIT"

TPM_ENV='/etc/pbta/m9.1/tpm.env'
[[ ! -e "$TPM_ENV" ]] || { echo "ERROR: $TPM_ENV already exists; refusing to overwrite it" >&2; exit 1; }
printf 'TPM2TOOLS_TCTI=swtpm:port=2321\nPBTA_M91_PARTY_ID=%s\nPBTA_M91_STATE_ROOT=%s\n' "$PARTY_ID" "$BASE" > "$TPM_ENV"
chmod 644 "$TPM_ENV"

systemctl enable --now ssh
systemctl daemon-reload
systemctl enable --now pbta-m91-swtpm.service
printf 'PBTA_M91_GUEST_BOOTSTRAP: PASS\nparty_id=%s\noperator=%s\nstate_root=%s\n' "$PARTY_ID" "$OPERATOR" "$BASE"
if command -v rustc >/dev/null 2>&1; then rustc --version; fi
if command -v cargo >/dev/null 2>&1; then cargo --version; fi
cat <<NEXT
Next on this VM:
  sudo bash linux/initialize-pbta-m91-swtpm.sh
  bash linux/generate-m91-local-keys.sh ${PARTY_ID}
  bash linux/validate-pbta-m91-host.sh ${PARTY_ID}
The TPM is software-emulated. No NV indices were defined or extended.
NEXT
