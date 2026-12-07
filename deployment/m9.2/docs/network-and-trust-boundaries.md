# M9.2 network and trust boundaries

## TCP connectivity

The application processes bind to the fixed host-only endpoints:

- P0: `192.168.77.10:39210`
- P1: `192.168.77.11:39211`
- P2: `192.168.77.12:39212`

The DKG mesh establishes one authenticated connection per pair. Lower FROST identifiers initiate connections to higher identifiers. All nodes still need to run and listen before the relevant dialer can complete its connection. Launch P2, then P1, then P0.

Allow only inbound TCP from `192.168.77.0/24` on `enp0s8`; do not expose these ports on the NAT interface. If UFW is inactive, the supplied script reports that it did not change firewall state. Apply an equivalent interface- and source-restricted rule in the active host firewall before running DKG.

## TLS identities

The certificate SAN names are `pbta-mpc-p0.local`, `pbta-mpc-p1.local`, and `pbta-mpc-p2.local`. The host aliases resolve these names to the host-only IPs; the transport still receives explicit socket addresses. The DKG transport performs CA validation and pins the expected leaf certificate fingerprints. All three nodes receive the same public certificates and CA certificate, but each node receives only its own TLS private key.

The export helper constructs three distinct tarballs. A P0 bundle cannot contain `P1.key` or `P2.key`; similarly for P1 and P2. The CA signing key is not included in any bundle. Store and transfer each tarball only to its intended VM, then remove temporary transfer copies according to the local key-handling policy.

## TPM anchors

Each guest talks to its own loopback-only software `swtpm` at `swtpm:port=2321`. The DKG ledger uses that VM's DKG NV index. Receipt, nonce, and DKG anchors are distinct indices. The development provisioning helper uses the TPM owner hierarchy and is not hardened production authorization.

An NV Extend may succeed before the matching SQLite transaction commits. A crash at that point can leave the database and TPM hash chain inconsistent. The correct behavior is fail-closed quarantine; do not delete or restore the SQLite database and do not undefine/recreate the index to force it to match.

## What the lab can establish

This setup can establish independent OS processes, separate VM storage, separately installed participant keys, networked TLS sessions, and successful distributed DKG execution. Since all VMs run on one workstation and each TPM is a software emulator, it cannot establish physical host independence, protection from the workstation administrator/hypervisor, hardware-backed monotonicity, or independent organizational control.
