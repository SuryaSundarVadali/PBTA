#!/usr/bin/env bash
set -euo pipefail

KIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS="$KIT_ROOT/scripts"
TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

for script in "$SCRIPTS"/*.sh; do bash -n "$script"; done

echo '[1/7] shell syntax: PASS'

# Generate a single shared ceremony context and three fixed-topology party configs.
CONFIGS="$TMP/configs"
"$SCRIPTS/new-remote-dkg-configs.sh" 20261205 \
  0x2279B7A0a67DB372996a5FaB50D91eAA73d2eBe6 1 \
  0x0000000000000000000000000000000000000000000000000000000000000000 "$CONFIGS" >/dev/null
C0="$(sed -n 's/^PBTA_M9_CEREMONY_ID="\(.*\)"$/\1/p' "$CONFIGS/party-0.env")"
C1="$(sed -n 's/^PBTA_M9_CEREMONY_ID="\(.*\)"$/\1/p' "$CONFIGS/party-1.env")"
C2="$(sed -n 's/^PBTA_M9_CEREMONY_ID="\(.*\)"$/\1/p' "$CONFIGS/party-2.env")"
[[ -n "$C0" && "$C0" == "$C1" && "$C1" == "$C2" ]]
grep -q '^PBTA_M9_LOCAL_BIND="192.168.77.10:39210"$' "$CONFIGS/party-0.env"
grep -q '^PBTA_M9_LOCAL_BIND="192.168.77.11:39211"$' "$CONFIGS/party-1.env"
grep -q '^PBTA_M9_LOCAL_BIND="192.168.77.12:39212"$' "$CONFIGS/party-2.env"
echo '[2/7] shared ceremony config generation: PASS'

# Test source bundle creation and per-node installation with a fake Cargo binary.
REPO="$TMP/repo"
mkdir -p "$REPO/crates/pbta-signer" "$REPO/mpc/scripts"
printf '[workspace]\n' > "$REPO/Cargo.toml"
printf 'name = "fixture"\n' > "$REPO/crates/pbta-signer/Cargo.toml"
cat > "$REPO/mpc/scripts/run-dkg-party.sh" <<'RUNNER'
#!/usr/bin/env bash
exit 0
RUNNER
chmod 755 "$REPO/mpc/scripts/run-dkg-party.sh"
git -C "$REPO" init -q
git -C "$REPO" config user.email test@example.invalid
git -C "$REPO" config user.name 'PBTA M9.2 test'
git -C "$REPO" add .
git -C "$REPO" commit -qm 'fixture source'
mkdir -p "$TMP/bin" "$TMP/home"
cat > "$TMP/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
[[ "$1" == build ]]
echo fake-cargo-build-ok >> "$HOME/cargo-called"
if [[ "${CARGO_FAIL:-0}" == "1" ]]; then exit 42; fi
CARGO
chmod 755 "$TMP/bin/cargo"
"$SCRIPTS/create-source-bundle.sh" "$REPO" "$TMP/source"
ARCHIVE="$(find "$TMP/source" -name 'pbta-source-*.tar.gz' -print -quit)"
HOME="$TMP/home" PATH="$TMP/bin:$PATH" "$SCRIPTS/install-source-bundle.sh" "$ARCHIVE" "$TMP/install"
REV="$(git -C "$REPO" rev-parse HEAD)"
[[ -f "$TMP/install/current/.pbta-source-revision" ]]
[[ "$(cat "$TMP/install/current/.pbta-source-revision")" == "$REV" ]]
[[ -f "$TMP/home/cargo-called" ]]
PREVIOUS_CURRENT="$(readlink -f "$TMP/install/current")"
# A candidate that fails to compile must not replace the active source pointer.
printf 'build-failure-fixture\n' > "$REPO/build-failure-fixture.txt"
git -C "$REPO" add build-failure-fixture.txt
git -C "$REPO" commit -qm 'second fixture revision'
"$SCRIPTS/create-source-bundle.sh" "$REPO" "$TMP/source-failed-build" >/dev/null
FAILED_ARCHIVE="$(find "$TMP/source-failed-build" -name 'pbta-source-*.tar.gz' -print -quit)"
if HOME="$TMP/home" PATH="$TMP/bin:$PATH" CARGO_FAIL=1 \
  "$SCRIPTS/install-source-bundle.sh" "$FAILED_ARCHIVE" "$TMP/install" >/dev/null 2>&1; then
  echo 'ERROR: installer accepted a failed source build' >&2; exit 1
fi
[[ "$(readlink -f "$TMP/install/current")" == "$PREVIOUS_CURRENT" ]]
FAILED_REV="$(basename "$FAILED_ARCHIVE" | sed -E 's/^pbta-source-([0-9a-f]{40})\.tar\.gz$/\1/')"
[[ ! -e "$TMP/install/releases/$FAILED_REV" ]]
echo '[3/7] source archive/install and failed-build rollback: PASS'

# Create a miniature dev CA and three leaf certificates with the SAN names used by M9.
PKI="$TMP/dev-pki"
mkdir -p "$PKI/ca-private"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$PKI/ca-private/ca.key" -out "$PKI/ca.pem" \
  -subj '/CN=PBTA-M9.2-TEST-CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
for i in 0 1 2; do
  mkdir -p "$PKI/party-$i/Player-Data"
  pd="$PKI/party-$i/Player-Data"
  cp "$PKI/ca.pem" "$pd/ca.pem"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$pd/P$i.key" >/dev/null 2>&1
  chmod 600 "$pd/P$i.key"
  openssl req -new -key "$pd/P$i.key" -out "$TMP/P$i.csr" -subj "/CN=P$i" \
    -addext "subjectAltName=DNS:pbta-mpc-p$i.local" >/dev/null 2>&1
  openssl x509 -req -in "$TMP/P$i.csr" -CA "$PKI/ca.pem" -CAkey "$PKI/ca-private/ca.key" \
    -CAcreateserial -out "$TMP/P$i.pem" -days 300 -sha256 -copy_extensions copy >/dev/null 2>&1
  for j in 0 1 2; do
    [[ -f "$TMP/P$j.pem" ]] && cp "$TMP/P$j.pem" "$pd/P$j.pem"
  done
  cp "$TMP/P$i.pem" "$pd/P$i.pem"
done
# Complete all public certificate sets after issuing all three certificates.
for i in 0 1 2; do
  pd="$PKI/party-$i/Player-Data"
  for j in 0 1 2; do cp "$TMP/P$j.pem" "$pd/P$j.pem"; done
done
"$SCRIPTS/export-peer-pki-bundles.sh" "$PKI" "$TMP/bundles"
for i in 0 1 2; do
  archive="$TMP/bundles/pbta-m9.2-p$i-pki.tar.gz"
  if tar -tzf "$archive" | grep -E '\.key$' | grep -Fv "P$i.key" >/dev/null; then
    echo "unexpected private key in P$i bundle" >&2; exit 1
  fi
  install_home="$TMP/guest-$i"
  mkdir -p "$install_home"
  HOME="$install_home" "$SCRIPTS/install-peer-pki-bundle.sh" "$i" "$archive"
  [[ -f "$install_home/.local/state/pbta/m9.2/pki/party-$i/Player-Data/P$i.key" ]]
  [[ "$(find "$install_home/.local/state/pbta/m9.2/pki/party-$i/Player-Data" -maxdepth 1 -name '*.key' | wc -l)" -eq 1 ]]
done
echo '[4/7] participant-separated PKI export/install: PASS'

# Stub only the VM-specific commands while retaining OpenSSL/stat/find from the host.
FAKEBIN="$TMP/fakebin"
mkdir -p "$FAKEBIN"
cat > "$FAKEBIN/ip" <<'IP'
#!/usr/bin/env bash
printf '2: enp0s8 inet %s/24 scope global enp0s8\n' "$FAKE_IP"
IP
cat > "$FAKEBIN/getent" <<'GETENT'
#!/usr/bin/env bash
exit 0
GETENT
cat > "$FAKEBIN/tpm2_getcap" <<'TPMGET'
#!/usr/bin/env bash
exit 0
TPMGET
cat > "$FAKEBIN/tpm2_nvreadpublic" <<'TPMNV'
#!/usr/bin/env bash
echo 'NV index metadata: SHA256, type=extend, size=32'
TPMNV
chmod 755 "$FAKEBIN"/*

# Fake the existing M9 DKG launcher. This is only a wrapper test, not a DKG/network test.
FAKE_REPO="$TMP/fake-pbta"
mkdir -p "$FAKE_REPO/mpc/scripts"
cat > "$FAKE_REPO/mpc/scripts/run-dkg-party.sh" <<'FAKERUN'
#!/usr/bin/env bash
set -euo pipefail
party="$1"
ceremony="$4"
echo "party=$party frost_identifier=fixture"
echo "ceremony_id=$ceremony"
echo 'dkg_context_hash=0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
echo "party=$party group_key_id=0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
echo "party=$party transcript_hash=0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
echo "party=$party descriptor_vote=0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
echo "fixture_anchor=$PBTA_DKG_ANCHOR_NV_INDEX"
echo "party=$party ceremony_state=COMPLETE"
echo 'M9_DISTRIBUTED_DKG_V1: PASS'
FAKERUN
chmod 755 "$FAKE_REPO/mpc/scripts/run-dkg-party.sh"

CEREMONY="0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
ZERO="0x0000000000000000000000000000000000000000000000000000000000000000"
for i in 0 1 2; do
  case "$i" in 0) ip=192.168.77.10; bind=192.168.77.10:39210; nv=0x01500022;; 1) ip=192.168.77.11; bind=192.168.77.11:39211; nv=0x01500025;; 2) ip=192.168.77.12; bind=192.168.77.12:39212; nv=0x01500028;; esac
  home="$TMP/guest-$i"
  mkdir -p "$home/.config/pbta/m9.2" "$home/tpm" "$home/state"
  # Deliberately put a conflicting value in tpm.env; party.env must remain authoritative.
  printf 'TPM2TOOLS_TCTI=swtpm:port=2321\nPBTA_DKG_ANCHOR_NV_INDEX=0x0150003f\n' > "$home/tpm/tpm.env"
  printf '01234567890123456789012345678901' > "$home/dkg.key"
  chmod 600 "$home/dkg.key"
  cat > "$home/party.env" <<ENV
PBTA_M9_PARTY_ID="$i"
PBTA_M9_CHAIN_ID="20261205"
PBTA_M9_EXECUTOR="0x2279b7a0a67db372996a5fab50d91eaa73d2ebe6"
PBTA_M9_CEREMONY_ID="$CEREMONY"
PBTA_M9_PREVIOUS_GROUP_KEY_ID="$ZERO"
PBTA_M9_EPOCH="1"
PBTA_M9_P0_ADDR="192.168.77.10:39210"
PBTA_M9_P1_ADDR="192.168.77.11:39211"
PBTA_M9_P2_ADDR="192.168.77.12:39212"
PBTA_M9_EXPECTED_IP="$ip"
PBTA_M9_LOCAL_BIND="$bind"
PBTA_M9_HOST_ONLY_IFACE="enp0s8"
PBTA_M9_PKI_ROOT="$home/.local/state/pbta/m9.2/pki"
PBTA_M9_STATE_DIR="$home/state"
PBTA_M9_DKG_KEY_FILE="$home/dkg.key"
PBTA_DKG_ANCHOR_NV_INDEX="$nv"
PBTA_M9_TPM_ENV_FILE="$home/tpm/tpm.env"
PBTA_M9_REPO_ROOT="$FAKE_REPO"
PBTA_M9_LOG_DIR="$home/logs"
ENV
  chmod 600 "$home/party.env"
  export FAKE_IP="$ip"
  PATH="$FAKEBIN:$PATH" HOME="$home" "$SCRIPTS/run-remote-dkg-party.sh" "$home/party.env" > "$TMP/party-$i.out"
  grep -q 'PBTA_M92_REMOTE_DKG: PASS' "$TMP/party-$i.out"
  grep -Fq "fixture_anchor=$nv" "$TMP/party-$i.out"
done
# The preflight must reject any extra key or unrecognized file in the local PKI directory.
P0_PKI="$TMP/guest-0/.local/state/pbta/m9.2/pki/party-0/Player-Data"
printf 'rogue-private-key-fixture\n' > "$P0_PKI/P1.key"
if FAKE_IP=192.168.77.10 PATH="$FAKEBIN:$PATH" HOME="$TMP/guest-0" \
  "$SCRIPTS/validate-remote-dkg-node.sh" "$TMP/guest-0/party.env" >/dev/null 2>&1; then
  echo 'ERROR: preflight accepted another participant private key' >&2; exit 1
fi
rm -f "$P0_PKI/P1.key"
echo '[5/7] remote party runner, public summaries, and strict PKI preflight: PASS'

"$SCRIPTS/compare-dkg-summaries.sh" \
  "$TMP/guest-0/state/remote-dkg-summary-$CEREMONY.env" \
  "$TMP/guest-1/state/remote-dkg-summary-$CEREMONY.env" \
  "$TMP/guest-2/state/remote-dkg-summary-$CEREMONY.env" > "$TMP/compare.out"
grep -q 'PBTA_M92_THREE_PARTY_DKG_CONSISTENCY: PASS' "$TMP/compare.out"
echo '[6/7] three-party consistency check: PASS'

# A changed transcript must be rejected.
sed -i 's/^transcript_hash=.*/transcript_hash=0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/' \
  "$TMP/guest-2/state/remote-dkg-summary-$CEREMONY.env"
if "$SCRIPTS/compare-dkg-summaries.sh" \
  "$TMP/guest-0/state/remote-dkg-summary-$CEREMONY.env" \
  "$TMP/guest-1/state/remote-dkg-summary-$CEREMONY.env" \
  "$TMP/guest-2/state/remote-dkg-summary-$CEREMONY.env" >/dev/null 2>&1; then
  echo 'ERROR: checker accepted a mismatched transcript' >&2
  exit 1
fi
echo '[7/7] mismatched-transcript rejection: PASS'

echo 'PBTA_M92_DEPLOYMENT_KIT_TESTS: PASS'
