# PBTA M9 — Distributed Deployment and Security Hardening Specification

**Version:** 1.0  
**Status:** Implementation prepared; production acceptance pending  
**Scope:** Authenticated signer transport, distributed FROST DKG, encrypted MASCOT channels, participant-local key custody, and rollback detection.

## 1. Invariants

M9 preserves M1–M8 wire encodings and execution semantics. The coordinator is untrusted. Each honest signer independently validates its peer identities, DKG context, complete participant roster, DKG transcript, local policy result, and nonce state. No private participant key or state-encryption key is copied to another signer.

## 2. Authenticated peer identity

Each participant's trusted deployment configuration binds:

```text
FROST Identifier <-> pinned leaf certificate fingerprint <-> organization <-> MP-SPDZ party ID
```

The TLS peer must chain to the configured CA and match the locally pinned leaf certificate fingerprint. The client additionally verifies the expected DNS SAN. The server maps the authenticated client fingerprint to a participant ID. A sender ID in an application message is never used as authentication.

For each pair, the lower FROST identifier initiates the single TLS connection. Both sides must derive the DKG pairwise key from that exact connection using the common exporter label `EXPORTER-PBTA-DKG-R2-v1`, DKG context hash, and sorted participant identifiers. Reconnecting creates a new TLS exporter key.

## 3. Peer message format

The application frame is bounded and versioned:

```text
magic(8) | version(2) | kind(1) | sender(32) | recipient(32)
| context_hash(32) | sequence(8) | payload_length(4) | payload
```

The accepted message kinds are DKG round-one broadcast, transcript vote, encrypted round-two envelope, and final descriptor vote. The receiver enforces the expected sender and recipient, context hash, exact next per-session sequence, expected message kind, frame length, and payload bound. Any deviation aborts the connection/ceremony.

## 4. Distributed FROST DKG choreography

1. Each process reserves the unique ceremony ID in its local DKG ledger before networking.
2. Each participant runs the existing M4 `DkgRound1State::start()` locally. Secret round-one state never leaves its owning process.
3. Public round-one broadcasts are sent over mutually authenticated TLS connections. Every participant requires exactly one broadcast from every roster member and verifies authenticated sender identity and DKG context.
4. Each participant independently calls the existing M4 `complete_round1()` using the same canonical roster view and pairwise keys derived from its TLS sessions.
5. Every participant broadcasts the resulting canonical transcript hash. `TranscriptAgreement` accepts only one vote from every roster member, bound to the TLS-authenticated peer ID, with the same context and transcript hash.
6. Only after unanimous round-one transcript agreement may a participant send the existing XChaCha20-Poly1305 round-two envelope to its intended recipient. The envelope binds sender, recipient, context hash, and transcript hash as AEAD associated data.
7. Each recipient validates its full set of round-two envelopes and calls the existing M4 `complete_round2()` locally.
8. Every participant compares the final public group descriptor and exchanges a unanimous descriptor vote before persisting/activating the group.
9. Each participant encrypts its own long-lived FROST `KeyPackage` under its own DKG-at-rest key. The key package, public FROST package, and canonical descriptor are written with restrictive permissions and create-new semantics.
10. Only after the package artifacts are durable does the local DKG ledger mark the ceremony `COMPLETE`.

This is a synchronous all-roster fail-closed agreement rule. It detects divergent views when honest participants exchange their votes, but it is not specified as a formally proven Byzantine reliable-broadcast protocol. It sacrifices liveness on missing/partitioned participants; the threshold or roster is never silently reduced.

## 5. DKG artifact encoding

`PBTA-M9-GROUP-DESCRIPTOR-V1` stores the public chain/executor binding, ceremony ID, previous group key ID, epoch, threshold, roster hash, transcript hash, group key ID, group public key coordinates, canonical participant identifiers, and compressed group public key. Decoder validation recomputes the group-key ID and validates the curve point, roster, and participant identifiers.

The encrypted participant `KeyPackage` is a separate file. Decryption requires the participant's own 32-byte DKG-at-rest key and a trusted expected descriptor. A mismatched group ID, participant identity, threshold, or public key fails closed.

## 6. Encrypted MP-SPDZ transport

Each signer launches only its own MP-SPDZ party. `MpcGateConfig.encrypted_transport = true` causes the M7 process runner to pass `-e` to `mascot-party.x`. Each host holds the same public participant certificates and CA trust material but only its own `P<i>.key`. MP-SPDZ's SSL directory must be populated and rehashed. Party ports must be restricted to authenticated private routing and peer firewall rules.

## 7. Rollback detection

The signer-local nonce, MPC receipt, and DKG ceremony databases each use a separate monotonic anchor. The TPM adapter uses a 32-byte SHA-256 NV Extend index (`nt=extend`). For a state event digest `E_i`, the expected anchor chain is:

```text
A_0 = 0^256
A_i = SHA256(A_(i-1) || E_i)
```

Each SQLite database contains a durable append-only event journal with a sequence number, protected-table digest, and expected anchor value. Before use, the signer replays the journal, recomputes the protected table digest, and compares the result with the TPM. Mutation extends the TPM before committing the SQLite transaction. An older SQLite snapshot cannot recreate the current TPM hash chain without a cryptographic preimage/collision.

A crash after the TPM extends but before SQLite commits leaves the two states inconsistent. The implementation quarantines and fails closed; it does not reset the TPM index or silently repair the database. Recovery must be operator-controlled and burn uncertain FROST nonces / abort pending DKG ceremonies.

The included tpm2-tools adapter uses the owner hierarchy to access the NV index. This is a development baseline, not a production authorization policy. Production must restrict NV define/undefine and extend authority using a policy-protected TPM index or use an external HSM/KMS monotonic service. The threat model excludes an attacker with authority to undefine/reprovision the index or freely issue unauthorized extends.

## 8. Failure handling

- Certificate chain, SAN, fingerprint, ALPN, unknown peer, or identity mismatch: abort TLS session.
- Context mismatch, malformed/oversized frame, wrong message kind, duplicate/out-of-order sequence: abort ceremony.
- Missing/conflicting transcript votes: abort; never choose a majority transcript implicitly.
- Missing, duplicate, wrong-recipient, context-mismatched, or AEAD-invalid round-two envelope: abort.
- MASCOT timeout, nonzero exit, failed MAC/integrity, malformed or missing local output: persist pending/denied state as M7 defines; do not sign.
- Receipt/nonce/DKG anchor mismatch: quarantine local signer state; do not reset or recreate anchor values.
- Interrupted DKG: the ceremony ID remains reserved; use a new unpredictable ceremony ID.

## 9. Validation

The package adds unit tests for peer frames, transcript agreement, descriptor decoding, DKG-ledger monotonicity, and rollback-journal tampering. The operator must additionally run:

1. three-process local DKG using separate TLS channels and TLS-exporter keys;
2. encrypted MASCOT acceptance and rejection using separate `Player-Data` directories;
3. the TPM NV-Extend adapter smoke test on a dedicated test index;
4. artifact decryption and descriptor verification on each participant;
5. the M8 threshold-signing and Besu execution flow using DKG-produced keys instead of dealer-generated demo keys;
6. the same tests on three independent hosts with production PKI, separate key material, real private routing, and protected monotonic anchors;
7. restart, timeout, partition, duplicate/replayed message, missing peer, certificate rotation/revocation, and compromised/malicious participant scenarios.

A same-host multi-process test is not a substitute for item 6.

## 10. Explicit exclusions

M9 does not prove the truth of external private inputs or prove that private values open to `input_commitment_root`; that remains a separate commitment-opening/proof requirement. SQLite AEAD/WAL/FULL alone is not rollback resistance. A signer-local MASCOT receipt is not a portable proof for another organization. TPM owner-hierarchy access must be hardened before production. The all-roster transcript vote is not a formally analyzed reliable-broadcast protocol.
