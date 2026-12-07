# M9.2 remote DKG acceptance matrix

| ID | Test | Where | Passing evidence | Failure handling |
|---|---|---|---|---|
| M92-01 | Same source revision on all VMs | P0/P1/P2 | Identical `.pbta-source-revision`; Rust DKG/verifier examples compile | Stop; deploy the same committed revision everywhere |
| M92-02 | Guest private-interface identity | Each VM | Expected `192.168.77.10/.11/.12` on `enp0s8` | Do not bind to NAT; fix host-only configuration first |
| M92-03 | Peer TLS trust | Each VM | CA verifies all three certificates; expected DNS SANs; only local `P<i>.key` exists | Do not weaken certificate validation; regenerate/reinstall correct bundle |
| M92-04 | Local state/key separation | Each VM | Local DKG key is 32 bytes, mode 0600/0400; DKG state dir mode 0700 | Stop; do not copy a key from another participant |
| M92-05 | Local TPM anchor | Each VM | `tpm2_nvreadpublic` succeeds; operator confirms 32-byte SHA-256 NV Extend attributes | Do not use receipt/nonce index; do not reset an index |
| M92-06 | TCP mesh | All peers | DKG process reports two authenticated peers per party | Check host-only routing, scoped firewall rule, listener order, and address triplet |
| M92-07 | Context agreement | P0/P1/P2 | Equal ceremony ID and DKG context hash in public summaries | Abort; use one common context and a fresh ceremony ID |
| M92-08 | Round-one transcript agreement | P0/P1/P2 | Each process reaches transcript unanimous state and finishes successfully | Preserve pending DB/TPM state; new ceremony ID for retry |
| M92-09 | Descriptor agreement | P0/P1/P2 | Equal descriptor vote and group-key ID | Abort; do not activate or distribute any local key package |
| M92-10 | Local package verification | Each owner VM | `verify_dkg_artifacts` accepts local `.keypkg`, `.pubpkg`, descriptor | Keep package local; inspect local log and ledger; do not copy secret material |
| M92-11 | Public result comparison | WSL coordinator | `PBTA_M92_THREE_PARTY_DKG_CONSISTENCY: PASS` | Do not progress to M9.3 |

## Evidence to retain

Retain the Git source revision, each party's public summary, DKG success logs, per-party verifier output, VM IP/party mapping, public certificate fingerprints, and NV index metadata (public attributes only). Keep the logs and summaries in a restricted project evidence folder.

Never collect private TLS keys, DKG-at-rest keys, `.keypkg` files, SQLite databases, TPM state, TPM authorization material, or CA private key into a shared folder.
