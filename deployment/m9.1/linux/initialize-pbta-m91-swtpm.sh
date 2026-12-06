#!/usr/bin/env bash
set -euo pipefail
ENV_FILE='/etc/pbta/m9.1/tpm.env'
[[ -r "$ENV_FILE" ]] || { echo "ERROR: missing $ENV_FILE; run bootstrap first" >&2; exit 1; }
# shellcheck disable=SC1091
source "$ENV_FILE"
export TPM2TOOLS_TCTI
systemctl is-active --quiet pbta-m91-swtpm.service || { echo 'ERROR: pbta-m91-swtpm.service is not active' >&2; exit 1; }
if tpm2_startup -c >/dev/null 2>&1; then
  echo 'TPM2_Startup(CLEAR): initialized this software TPM state.'
else
  # A previously-started TPM may reject a second Startup; accept only if a read-only probe succeeds.
  tpm2_getcap properties-fixed >/dev/null 2>&1 || { echo 'ERROR: TPM startup and read-only probe both failed' >&2; exit 1; }
  echo 'TPM already started; read-only properties probe succeeded.'
fi
tpm2_getcap properties-fixed | sed -n '1,16p'
echo 'PBTA_M91_SWTPM_INITIALIZED: PASS (development only; not hardware-backed).'
echo 'No NV indices were defined, reset, or extended.'
