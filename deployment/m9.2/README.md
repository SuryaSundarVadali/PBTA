# PBTA M9.2 — remote three-VM DKG deployment

**Purpose:** run the existing PBTA M9 distributed FROST DKG as three independently launched processes on P0, P1, and P2, connected over the VirtualBox host-only network. M9.2 adds deployment, local PKI packaging, preflight, launch, and result-consistency tooling. It does not change the DKG algorithm, FROST ciphersuite, DKG context encoding, or peer-transport protocol.

**Acceptance state:** kit implementation only. Do not mark remote DKG accepted until the three VM processes have actually completed and the public result summaries and each participant's local artifacts have been verified.

## 1. M9.2 lab topology

| Participant | Host-only IP | DKG listener | DNS name in certificate | TPM TCTI |
|---|---:|---:|---|---|
| P0 | `192.168.77.10` | `192.168.77.10:39210` | `pbta-mpc-p0.local` | `swtpm:port=2321` |
| P1 | `192.168.77.11` | `192.168.77.11:39211` | `pbta-mpc-p1.local` | `swtpm:port=2321` |
| P2 | `192.168.77.12` | `192.168.77.12:39212` | `pbta-mpc-p2.local` | `swtpm:port=2321` |

Use the host-only NIC (`enp0s8`) for signer-to-signer traffic. Do not bind DKG to the NAT address (`enp0s3`, normally `10.0.2.15`). The TCP listener port is participant-specific. Permit inbound TCP only from `192.168.77.0/24` on the host-only interface. The existing peer protocol chooses the lower FROST identifier to dial the higher identifier; the operator launch order is therefore P2, P1, then P0.

All three VMs remain on one physical workstation and use software `swtpm`. This establishes separate processes, guest filesystems, and TPM simulator state, not independently administered trust domains or hardware-backed anti-rollback.

## 2. What this kit adds

- **Source release packaging:** a Git-revision-pinned, tracked-source-only archive; an installer builds the DKG and artifact-verifier examples on each VM with one Cargo build job.
- **Participant-specific TLS bundles:** each exported archive contains the CA certificate, all three public peer certificates, and exactly one private TLS key — the key for that archive's participant. The CA private key is never packaged.
- **Node configuration:** one shared ceremony context and three party-specific env files with the correct bind endpoint, state path, and TPM DKG anchor mapping.
- **Host/firewall setup:** installs the certificate DNS names in `/etc/hosts` and adds a scoped UFW allow rule only when UFW is already active. It does not enable UFW or risk interrupting the current SSH session.
- **Preflight and execution:** verifies local IP, host aliases, TLS certificate chains/SANs, local-only key possession, state directory, source runner, TPM TCTI, and DKG NV index presence before starting the party runner.
- **Evidence collection:** writes a public-only summary after a successful local run and compares the same ceremony/context/group/transcript/descriptor-vote values across the three participants.

## 3. Preconditions

The following must already be true:

1. The M9.1 VMs are up and reachable over the host-only subnet. SSH and ICMP mesh tests passed previously; this does not yet prove DKG TCP/39210–39212 or TLS.
2. Each VM has its own `pbtaops` account, Rust/Cargo, `swtpm` service, and local state root `/var/lib/pbta/m9.1/pN`.
3. Each VM has its own DKG-at-rest key, generated locally. Do not copy the WSL DKG key or another VM's key.
4. The WSL development CA and P0/P1/P2 public certificates exist at `$HOME/.local/state/pbta/m9-dev-pki`, under `party-N/Player-Data/`. The CA private key stays offline on WSL and is never uploaded.
5. A PBTAExecutor deployment is selected. The DKG context binds the chain ID and executor address. Use the actual chain ID and actual expected executor contract address for the target Besu network; do not use the `0x1111…` local-DKG sample placeholder.
6. DKG NV-Extend anchors are provisioned on each VM's own `swtpm`. If the anchor indices are not yet provisioned, provision them as described below and record the exact DKG index emitted by the script.

The last same-host Besu acceptance run previously reported chain ID `20261205` and PBTAExecutor `0x2279B7A0a67DB372996a5FaB50D91eAA73d2eBe6`. Re-query the target Besu instance before using those values; a redeployed network or executor changes the DKG context.

## 4. Install this kit into the PBTA repository

Copy `deployment/m9.2` into the repository root, preserving the paths. If the directory already exists, compare before replacing; do not blindly overwrite operator changes.

```bash
cd ~/Code/pbta
mkdir -p deployment
cp -a /path/to/pbta-m9.2-remote-dkg/deployment/m9.2 deployment/m9.2
find deployment/m9.2/scripts -type f -name '*.sh' -exec chmod 755 {} +
git add deployment/m9.2
git diff --cached --check
git diff --cached --stat
git commit -m "feat(deployment): add M9.2 remote DKG kit"
```

Do not stage runtime keys, TPM state, databases, local `.env` files, logs, or the local Besu backup. This work is separate from the existing `contracts/lib/forge-std` submodule modification.

## 5. Generate one shared DKG context and party configs on WSL

First query the target Besu network and confirm the PBTAExecutor address. For example:

```bash
cast chain-id --rpc-url "$PBTA_RPC_URL"
```

Then generate the three configs once on WSL. This creates one unpredictable ceremony ID and repeats the exact same DKG context in all three files:

```bash
cd ~/Code/pbta
./deployment/m9.2/scripts/new-remote-dkg-configs.sh \
  20261205 \
  0x2279B7A0a67DB372996a5FaB50D91eAA73d2eBe6 \
  1 \
  0x0000000000000000000000000000000000000000000000000000000000000000 \
  "$HOME/pbta-m9.2-configs"
```

The values above are the last-seen successful local Besu deployment, not a guarantee that the deployment is still active. Replace them with the values confirmed from the Besu instance you intend to use. For an initial DKG, use epoch `1` and a zero previous group-key ID. For a later rekey, use the correct previous group-key ID and a higher epoch.

Open each generated `party-N.env` and set:

- `PBTA_M9_DKG_KEY_FILE` to that VM's already-generated `party-N.dkg.key` file. Locate only the path, not the contents. For example, on each VM:
  ```bash
  sudo find /var/lib/pbta/m9.1/pN "$HOME/.local/state/pbta" -type f -name 'party-N.dkg.key' -print 2>/dev/null
  ```
- `PBTA_M9_TPM_ENV_FILE` to the actual `tpm.env` path created by M9.1. Locate it on that VM:
  ```bash
  sudo find /etc/pbta /var/lib/pbta "$HOME/.config/pbta" -type f -name 'tpm.env' -print 2>/dev/null
  ```

The generated defaults use the existing per-VM state roots `/var/lib/pbta/m9.1/pN/dkg`, the host-only addresses above, and DKG NV indices `0x01500022`, `0x01500025`, and `0x01500028` respectively. Confirm each index against that VM's actual `provision-tpm2-anchors.sh` output. Do not substitute a receipt or nonce index.

The ceremony ID and context values must be identical on all three hosts. Never generate a separate ceremony ID independently on each VM.

## 6. Build and deploy the same source revision to the three VMs

Create a source archive from the committed PBTA revision on WSL:

```bash
cd ~/Code/pbta
./deployment/m9.2/scripts/create-source-bundle.sh \
  "$PWD" "$HOME/pbta-m9.2-source"
```

The command refuses tracked changes in the Rust workspace and DKG launcher, and refuses tracked files that look like private runtime material. It archives Git-tracked files only. Record the revision it prints.

Copy the archive, checksum sidecar, and installer script to each VM (the VMs are already SSH-accessible):

```bash
ARCHIVE="$(find "$HOME/pbta-m9.2-source" -maxdepth 1 -name 'pbta-source-*.tar.gz' -print -quit)"
for IP in 192.168.77.10 192.168.77.11 192.168.77.12; do
  scp "$ARCHIVE" "$ARCHIVE.sha256" \
    deployment/m9.2/scripts/install-source-bundle.sh \
    "pbtaops@${IP}:~/"
done
```

On each VM, install and compile:

```bash
source "$HOME/.cargo/env"
bash ~/install-source-bundle.sh "$(find "$HOME" -maxdepth 1 -name 'pbta-source-*.tar.gz' -print -quit)"
```

Expected marker:

```text
PBTA_M92_SOURCE_INSTALLED: PASS
```

The release is installed under `$HOME/pbta/releases/<git-revision>` and `$HOME/pbta/current` points to that release. The installer compiles the candidate release before changing the `current` symlink, so a failed build does not displace a previously working release. It uses `CARGO_BUILD_JOBS=1` to avoid simultaneous compiler memory pressure inside the small VMs. All participants must show the same revision.

## 7. Export and install one TLS bundle per participant

On WSL, export three different bundles from the existing development PKI:

```bash
cd ~/Code/pbta
./deployment/m9.2/scripts/export-peer-pki-bundles.sh \
  "$HOME/.local/state/pbta/m9-dev-pki" \
  "$HOME/pbta-m9.2-pki-bundles"
```

Each bundle includes `ca.pem`, `P0.pem`, `P1.pem`, `P2.pem`, and only its own `P<i>.key`. It validates CA signatures, expiry, required DNS SANs, and the local certificate/private-key match. It deliberately never copies `ca-private/ca.key`.

Copy each bundle only to its matching VM:

```bash
scp "$HOME/pbta-m9.2-pki-bundles/pbta-m9.2-p0-pki.tar.gz" \
    "$HOME/pbta-m9.2-pki-bundles/pbta-m9.2-p0-pki.tar.gz.sha256" \
    deployment/m9.2/scripts/install-peer-pki-bundle.sh pbtaops@192.168.77.10:~/
scp "$HOME/pbta-m9.2-pki-bundles/pbta-m9.2-p1-pki.tar.gz" \
    "$HOME/pbta-m9.2-pki-bundles/pbta-m9.2-p1-pki.tar.gz.sha256" \
    deployment/m9.2/scripts/install-peer-pki-bundle.sh pbtaops@192.168.77.11:~/
scp "$HOME/pbta-m9.2-pki-bundles/pbta-m9.2-p2-pki.tar.gz" \
    "$HOME/pbta-m9.2-pki-bundles/pbta-m9.2-p2-pki.tar.gz.sha256" \
    deployment/m9.2/scripts/install-peer-pki-bundle.sh pbtaops@192.168.77.12:~/
```

Run on the respective VM:

```bash
bash ~/install-peer-pki-bundle.sh 0 ~/pbta-m9.2-p0-pki.tar.gz
bash ~/install-peer-pki-bundle.sh 1 ~/pbta-m9.2-p1-pki.tar.gz
bash ~/install-peer-pki-bundle.sh 2 ~/pbta-m9.2-p2-pki.tar.gz
```

Run only the command matching that VM. Expected marker: `PBTA_M92_PKI_INSTALLED: PASS`. The resulting structure is `$HOME/.local/state/pbta/m9.2/pki/party-N/Player-Data/`. The Rust DKG runner receives the common PKI root; its local party's directory contains all public certificates and exactly one private key.

## 8. Provision the local DKG anchor and configure the private interface

On each VM, use its own local software TPM and the M9.1 environment file. Example for P0 (change the party ID on P1/P2):

```bash
source /path/to/actual/tpm.env
cd "$HOME/pbta/current"
sudo env TPM2TOOLS_TCTI=swtpm:port=2321 bash mpc/scripts/provision-tpm2-anchors.sh 0
```

The provisioner is non-destructive for already-defined indices. Record the **DKG** index printed for this party. Never undefine or reset an index to make a restored database pass. In this three-VM setup each VM has a separate `swtpm`; do not confuse these with the WSL-local TPM indices.

Configure peer SAN name resolution and (when UFW is already active) the narrow inbound rule:

```bash
sudo "$HOME/pbta/current/deployment/m9.2/scripts/configure-peer-hosts.sh"
sudo "$HOME/pbta/current/deployment/m9.2/scripts/configure-peer-firewall.sh" 0 enp0s8
```

Use party IDs `1` and `2` on P1 and P2. The firewall helper does not enable UFW. If it reports `NOT_CHANGED`, retain the current firewall policy and explicitly ensure inbound TCP/39210–39212 is restricted to `192.168.77.0/24` on `enp0s8` before proceeding.

## 9. Install each party configuration

Copy `party-0.env` only to P0, `party-1.env` only to P1, and `party-2.env` only to P2. On each VM:

```bash
mkdir -p "$HOME/.config/pbta/m9.2"
install -m 600 ~/party-N.env "$HOME/.config/pbta/m9.2/party.env"
```

Replace `N` with the local party number. Verify the local paths and values before executing:

```bash
bash "$HOME/pbta/current/deployment/m9.2/scripts/validate-remote-dkg-node.sh" \
  "$HOME/.config/pbta/m9.2/party.env"
```

Expected marker: `PBTA_M92_REMOTE_DKG_PREFLIGHT: PASS`. The validator checks that the configured party matches the guest IP and bind address, all peer addresses match the M9.2 topology, peer TLS certificates validate and contain the expected SANs, the local PKI directory contains exactly the four public PEM files plus that party's private key (no extra files, keys, or symlinks), the DKG key is a local 32-byte mode-0600/0400 file, the source runner exists, the local TPM TCTI is `swtpm:port=2321`, and the configured DKG NV index exists. The operator must still verify that the NV index is a 32-byte SHA-256 **NV Extend** index from `tpm2_nvreadpublic` metadata; the script does not infer the NV type from a tool-specific output format.

## 10. Launch the three participants

Keep the three existing SSH sessions open. Start the processes in this order, one command in each VM session:

**P2 first:**

```bash
bash "$HOME/pbta/current/deployment/m9.2/scripts/run-remote-dkg-party.sh" \
  "$HOME/.config/pbta/m9.2/party.env"
```

**P1 second:** run the same command in P1's session.

**P0 last:** run the same command in P0's session.

Do not run `run-local-dkg-3party.sh` or `run-local-anchored-dkg-3party.sh` for this milestone. They bind loopback addresses and assume one local TPM, so they are not a remote VM launcher.

Each node writes a private local log under its configured log directory and, only after the process exits successfully and prints `M9_DISTRIBUTED_DKG_V1: PASS`, a public metadata summary under its DKG state directory. A failed/uncertain run leaves the DKG ceremony reserved. Preserve the log, database, TPM NV state, and all artifacts. Generate a **new ceremony ID** for the next attempt; never clear the DKG database or reset the NV index to retry the old ID.

## 11. Compare the three public summaries

After all three processes report success, copy only the three `remote-dkg-summary-<ceremony-id>.env` files to the WSL coordinator. These summaries contain party ID, ceremony ID, context hash, group-key ID, transcript hash, descriptor vote, and pass status only; they do not contain a private key package or signing share.

Run on WSL, passing files in P0, P1, P2 order:

```bash
./deployment/m9.2/scripts/compare-dkg-summaries.sh \
  ./p0-remote-dkg-summary.env \
  ./p1-remote-dkg-summary.env \
  ./p2-remote-dkg-summary.env
```

Expected marker:

```text
PBTA_M92_THREE_PARTY_DKG_CONSISTENCY: PASS
```

The checker requires three distinct party IDs and equality of the ceremony ID, DKG context hash, group-key ID, transcript hash, and descriptor vote. It does not receive `.keypkg` files.

## 12. Verify each participant's own artifacts locally

On each participant host, use that host's own DKG-at-rest key and the exact four paths printed in its local DKG log. Example:

```bash
bash "$HOME/pbta/current/deployment/m9.2/scripts/verify-dkg-artifacts-on-node.sh" \
  "$HOME/.config/pbta/m9.2/party.env" \
  /path/to/this-party.keypkg \
  /path/to/this-party.pubpkg \
  /path/to/this-party.descriptor.bin
```

The verifier must run on the owner VM. Do not copy any `.keypkg` file to WSL, the coordinator, another party, or Git. The verifier prints public descriptor/participant information and does not print the decrypted FROST share.

## 13. M9.2 acceptance criteria

M9.2 is accepted only when all of the following have been observed, not merely configured:

- P0, P1, and P2 each ran on their own VM and emitted `M9_DISTRIBUTED_DKG_V1: PASS`.
- Each node used its own TLS private key, DKG-at-rest key, state directory, DKG ledger, and VM-local TPM NV Extend anchor.
- All three public summaries pass the cross-party consistency checker.
- Each participant verifies its own encrypted key package against the common descriptor/public package on its owner host.
- Logs and public summaries are retained; no private key, private package, database, or TPM state is copied off its owner VM.
- The report explicitly identifies the lab as three VMs on one physical workstation with software TPM emulation.

M9.2 does **not** include remote MASCOT, FROST signing, or Besu execution. Those remain the subsequent M9.3–M9.5 milestones.
