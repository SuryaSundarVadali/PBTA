# PBTA M9.1 - independent signer host lab kit

This kit prepares **three separate Ubuntu Server VMs** on one Windows 11 Home workstation so PBTA can be exercised over real VM-to-VM networking rather than three processes sharing one WSL network namespace.

It is a development and deployment-rehearsal environment only. Three VMs on one physical workstation are not three independent physical trust domains. Each VM uses its own `swtpm` state, but `swtpm` is software TPM emulation and does not provide hardware-backed anti-rollback guarantees. Production acceptance still requires separately administered physical/cloud hosts and approved hardware-backed monotonic anchors.

## What this kit does

- Checks Windows edition/build, hypervisor availability, CPU/RAM/disk capacity, WSL2, TPM status, and VirtualBox availability.
- Creates three non-destructive VirtualBox VMs with NAT for package access and a dedicated host-only network for signer-to-signer traffic.
- Gives each VM a fixed private address: P0 `192.168.77.10`, P1 `192.168.77.11`, P2 `192.168.77.12`; the Windows host-only adapter is `192.168.77.1`.
- Installs the Linux build/runtime prerequisites, creates participant-specific protected directories, and configures one loopback-only `swtpm` service per VM.
- Configures each VM's host-only interface and generates distinct local DKG/receipt/nonce at-rest keys.
- Provides host validation and an acceptance checklist.

## What this kit deliberately does not do

- It does not install or enable Windows features, change BIOS/TPM settings, clear a TPM, or expose the Windows physical TPM to WSL or VMs.
- It does not provision, undefine, reset, or extend any TPM NV index.
- It does not copy private keys or TPM state between participants.
- It does not overwrite existing VMs, VM disks, PBTA databases, PKI, or prior M9 run directories.
- It does not claim independent-host or production acceptance.
- It does not yet orchestrate the complete remote DKG/MASCOT/FROST/Besu workflow. First bring up and validate the three VMs; then wire the existing PBTA participant executable into a remote launcher against the actual checked-out source tree.

## Host prerequisites

- Windows 11 Home, WSL2 already installed (your current host meets the reported edition/WSL2 conditions).
- Oracle VirtualBox 7.1 or later installed. Obtain it from the official Oracle VirtualBox downloads page: <https://www.virtualbox.org/wiki/Downloads>.
- Ubuntu Server 24.04 LTS ISO downloaded from Ubuntu: <https://ubuntu.com/download/server>.
- Recommended host capacity: 16 GB RAM, at least 4 logical processors, and at least 80 GB free on the VM storage volume. Each VM is configured with 2 GB RAM, 1 vCPU, and a dynamically allocated 25 GB disk. Heavy concurrent MP-SPDZ compilation may need more memory; compile/build serially or increase memory only when host capacity allows.

VirtualBox host-only networking is created with `VBoxManage hostonlyif`; each VM uses NAT plus a host-only adapter. See Oracle's VBoxManage and networking documentation:
- <https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/vboxmanage.html>
- <https://docs.oracle.com/en/virtualization/virtualbox/7.1/user/networkingdetails.html>

## Step 1 - Windows preflight

Open **Windows PowerShell** (not WSL) and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\windows\Test-PbtaM91Host.ps1
```

If this reports that `VBoxManage.exe` is missing, install VirtualBox first. This kit does not silently install host software.

## Step 2 - Create the three VMs

```powershell
.\windows\New-PbtaM91Lab.ps1 `
  -UbuntuIsoPath "$HOME\Downloads\ubuntu-24.04-live-server-amd64.iso" `
  -VmRoot "$HOME\VirtualBox VMs\PBTA-M91" 
```

The script refuses to overwrite VMs with the target names and refuses to create VMs if host resource checks fail. It creates the VMs but does not automatically boot all three.

Start one VM at a time while installing Ubuntu Server:

```powershell
.\windows\Start-PbtaM91Vm.ps1 -PartyId 0
.\windows\Start-PbtaM91Vm.ps1 -PartyId 1
.\windows\Start-PbtaM91Vm.ps1 -PartyId 2
```

Install Ubuntu Server 24.04 LTS in each VM. Use the NAT adapter for the installation network. Create a normal administrative user (for example `pbtaops`) and enable OpenSSH Server. Do not clone an installed VM after generating host keys or TPM state; install each participant separately.

After all three installations, verify VM state:

```powershell
.\windows\Get-PbtaM91LabStatus.ps1
```

## Step 3 - Configure each VM's private interface

Log into each guest console or SSH over NAT. Identify the host-only interface name:

```bash
ip -br link
ip route show default
```

The NAT interface has the default route. The other Ethernet interface is the host-only interface. On each VM, copy this kit to the guest or transfer the `linux/` directory, then run as root (replace `enp0s8` with the actual host-only interface name):

```bash
sudo bash linux/configure-m91-private-network.sh 0 enp0s8  # P0
sudo bash linux/configure-m91-private-network.sh 1 enp0s8  # P1
sudo bash linux/configure-m91-private-network.sh 2 enp0s8  # P2
```

Run the matching command on each VM only. The script writes a dedicated Netplan file and does not replace existing files. The static interface has no default route; internet/package traffic stays on NAT.

## Step 4 - Bootstrap each participant host

On P0:

```bash
sudo bash linux/bootstrap-pbta-m91-host.sh 0
sudo bash linux/initialize-pbta-m91-swtpm.sh
bash linux/generate-m91-local-keys.sh 0
bash linux/validate-pbta-m91-host.sh 0
```

On P1, replace `0` with `1`; on P2, replace it with `2`.

The bootstrap installs compilers, MP-SPDZ build dependencies, Rust via rustup if absent, networking utilities, `swtpm`, and `tpm2-tools`. It creates a systemd service bound only to `127.0.0.1`, then creates protected local PBTA directories.

The first `initialize-pbta-m91-swtpm.sh` run initializes the software TPM's startup state. It does **not** define any NV indices. NV provisioning must be a separate, explicitly reviewed operation after the deployment mapping is confirmed.

Key generation fails rather than overwriting any existing key files. Each VM must generate and retain only its own keys. Never copy these private keys to another VM or into source control.

## Step 5 - Validate networking from WSL

From WSL, first check whether the host-only network is reachable:

```bash
for ip in 192.168.77.10 192.168.77.11 192.168.77.12; do
  ping -c 2 -W 2 "$ip" || true
done
```

WSL2 NAT routing to a Windows host-only adapter can vary by WSL networking mode and host firewall configuration. If WSL cannot reach the VMs, run the orchestration from a Linux VM or configure an explicit supported route; do not expose signer ports to the public network as a workaround.

From each VM, verify the other two private addresses and expected interfaces. Ensure the DKG and MP-SPDZ ports are only allowed from the private signer subnet. Apply the firewall only after confirming the actual ports in the checked-out PBTA configuration.

## Step 6 - PBTA integration (next code work after VM bring-up)

Once all hosts pass the local checks, the following integration must be implemented and tested against the actual PBTA checkout:

1. A remote participant launcher that builds or installs the same pinned signer binary and MP-SPDZ program artifacts on each VM.
2. A per-host environment contract for the participant ID, local `PBTA_DKG_ANCHOR_NV_INDEX`, local PKI bundle, local key paths, and local database paths.
3. A coordinator that launches one participant process per VM, waits for authenticated application-level readiness, collects only public DKG/commitment data, and preserves all local secret state.
4. Distributed MASCOT execution with TLS/encrypted transport and signer-local receipts.
5. 2-of-3 FROST signing and Besu execution with replay rejection.
6. Failure-injection and recovery tests, with all TPM/NV state changes recorded.

Do not reuse same-host NV indices with new databases. Each VM has a distinct TPM emulator state, but the numeric NV handles may be the same on separate TPMs. Keep a per-host index manifest and never clear/undefine an index to recover from rollback detection.

## Safety and evidence

- Preserve the successful M9 run directory, previous failed run directories, WSL `swtpm` state, and all consumed NV indices.
- Do not point a new SQLite database at an already-advanced NV anchor.
- Do not take/restore VM snapshots after participant TPM or nonce state is initialized; snapshot restore can roll back software TPM state along with guest disks. This lab cannot prove hardware anti-rollback.
- Do not enable bridged networking or public port forwarding for signer services.
- Record each VM's OS build, PBTA Git commit, Rust version, MP-SPDZ commit/build hash, certificate fingerprints, and validation outputs.

See `docs/acceptance-matrix.md` for the M9.1 evidence checklist.

## Copy into the PBTA Git worktree

From WSL, after extracting this kit into `/mnt/c/...` or another shared path:

```bash
bash scripts/install-into-pbta-repo.sh ~/Code/pbta
```

This creates `deployment/m9.1/` and refuses to overwrite an existing destination. It does not modify PBTA protocol source files.

After configuring and bootstrapping all guests, run on each VM:

```bash
bash linux/validate-m91-private-mesh.sh PARTY_ID
```

For example P0 uses `0`, P1 uses `1`, and P2 uses `2`. This confirms ICMP reachability and reports whether peer SSH/TCP 22 is reachable. It is not a substitute for the authenticated DKG/TLS test.
