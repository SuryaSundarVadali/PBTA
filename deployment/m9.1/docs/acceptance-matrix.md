# PBTA M9.1 - acceptance matrix

## Environment evidence

| Check | Evidence | Status |
|---|---|---|
| Windows host preflight | `Test-PbtaM91Host.ps1` output | Pending |
| Three VMs created without overwriting existing VMs | `VBoxManage list vms` | Pending |
| P0/P1/P2 installed independently | VM names + `/etc/machine-id` recorded | Pending |
| Private network | P0 `.10`, P1 `.11`, P2 `.12`; no private default route | Pending |
| Per-VM state | Distinct VM disk + `swtpm` state directory | Pending |
| Per-VM identity | Unique SSH host key and TLS identity | Pending |
| Local software TPM | `tpm2_getcap` read-only probe | Pending |
| Local key isolation | three 32-byte files, mode 0600, present only on owner VM | Pending |
| Source reproducibility | exact PBTA commit + Rust and MP-SPDZ versions recorded | Pending |

## Protocol acceptance (not covered by host bootstrap)

| Test | Expected result | Status |
|---|---|---|
| Distributed DKG across three VM addresses | Matching group key ID, transcript hash, and descriptor vote | Not run |
| Unauthenticated peer | TLS rejection | Not run |
| Wrong peer fingerprint/identity | Fail closed before DKG package acceptance | Not run |
| Peer unavailable before reservation | No DKG ceremony reservation on any participant | Not run; confirm implementation ordering in actual source |
| Interrupted after reservation | Pending ceremony remains non-reusable; TPM/DB pairing preserved | Not run |
| Encrypted MASCOT | All parties complete with encrypted transport enabled | Not run |
| MPC denial | No FROST nonce/commitment/share released | Not run |
| 2-of-3 FROST | Signature verifies against DKG group key | Not run |
| Modified authorization | Rejected locally and by contract | Not run |
| Replay | Besu rejects repeated authorization/workflow step | Not run |
| SQLite rollback | Hardware-backed monotonic anchor rejects restored DB | Not run on physical TPM |
| Host/VM outage | No unsafe continuation; recovery is documented | Not run |

## Trust-domain qualification

Three VMs on one physical Windows machine are useful for exercising independent guest operating systems, IP addresses, network policies, certificates, and per-VM software state. They are not independent physical hosts. A host compromise, power loss, hypervisor compromise, or snapshot rollback can affect all participants. `swtpm` is test-only and does not establish hardware-backed monotonicity.

Final independent-host acceptance must use three separately administered hosts and a supported physical TPM 2.0 or an explicitly approved external monotonic service per signer. Record the hardware/firmware identity and validate anchor read/extend semantics on each host. Never clear NV indices to make a rollback test pass.
