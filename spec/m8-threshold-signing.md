# PBTA M8 — MPC-Gated Threshold Signing and On-Chain Execution

## 1. Scope

M8 composes the already implemented protocol boundaries into one local end-to-end request path:

- M4 DKG-generated FROST key packages and group metadata;
- M5 canonical `AuthorizationV1` verification, FROST signature verification, replay-safe workflow execution, and Besu QBFT deployment;
- M6 PolicyV1 evaluation using MP-SPDZ/MASCOT;
- M7 signer-local MPC execution, identity-to-party binding, encrypted durable receipts, and persistent FROST nonces.

M8 does not change the authorization digest encoding, the `PBTAExecutor` contract, the MASCOT policy, or the existing M7 receipt state machine.

## 2. End-to-end request binding

The Rust fixture creates the action calldata for:

```solidity
PBTAAmountTarget.execute(uint64 amount)
```

The same `requested_amount` is encoded into that calldata and supplied to each signer-local `MpcGateConfig`. The existing action hash is:

```text
keccak256(abi.encode(
    target,
    uint256(0),
    keccak256(action_calldata)
))
```

Therefore the amount evaluated by PolicyV1 is represented in the signed action bytes and the action hash. The local signer still has to derive the amount from validated action data in a real service; the CLI fixture is test-only and receives the amount from its local operator environment.

The fixture derives `policy_id` from the repository's M6 policy-ID script. The M7 gate computes the context ID from session ID, authorization digest, policy ID, and input root, then checks the local policy and deployment/group/action bindings before launching MASCOT.

## 3. Party topology and signing quorum

The demo has three MP-SPDZ parties and a 2-of-3 FROST DKG group. MP-SPDZ parties 0, 1, and 2 are mapped to serialized FROST identifiers 1, 2, and 3, respectively.

All three MASCOT parties run concurrently because PolicyV1 consumes one private input from each party. Every party independently checks its local FROST identifier against the MpcGateConfig mapping and stores its local result in the durable M7 receipt database.

If any party denies, all FROST signing is stopped. In particular, no persistent FROST nonce session is started and no signature share is released.

When all three local MASCOT checks accept, the fixture selects participants 1 and 2 as the 2-of-3 FROST quorum. The third MPC party has approved its local policy computation but does not create a FROST nonce or sign this request.

## 4. Persistent FROST round one

For each selected signer, M8 opens the party's own M7 receipt database and FROST nonce store, then calls:

```rust
begin_persistent_authorized_signing(
    &authorization,
    &mpc_gate,
    &key_package,
    &mut nonce_store,
    &mut rng,
)
```

The M7 accepted receipt is rechecked; MASCOT is not re-executed. The persistent signer creates fresh FROST nonces, durably stores their encrypted form, and only then returns the public round-one commitments.

The coordinator constructs `SigningPackage` using the exact authorization digest as the message and the two participants' original commitments.

## 5. Persistent FROST round two

Each selected signer calls `complete_persistent_authorized_signing()` with the same authorization, its local MpcLocalAuthorizationGate, the returned signing session, the coordinator's signing package, its own DKG KeyPackage, and its own nonce store.

Before nonce consumption, the signer:

1. checks that the authorization binding is unchanged;
2. checks the FROST participant identifier is unchanged;
3. rechecks the local M7 accepted receipt and party-to-FROST identity mapping;
4. checks that the signing-package message is the exact PBTA authorization digest;
5. checks that the signing package includes this participant's original round-one commitment.

The nonce store atomically consumes the pending nonce before FROST round two returns a signature share. A crash or failure after consumption burns the nonce; the same nonce must not be retried.

The coordinator aggregates exactly the two selected shares using the DKG public key package. The Rust fixture verifies the aggregate signature locally before writing the fixture file.

## 6. Besu execution

The M8 Node runner reuses the M5 local Besu setup and deployment path. It:

1. confirms the configured QBFT chain and MODEXP precompile;
2. deploys `PBTAAmountTarget`;
3. predicts the next `PBTAExecutor` CREATE address;
4. runs the M8 Rust fixture using the real chain ID, predicted executor address, target, M6 policy ID, M7 gate, DKG, and persistent FROST flow;
5. deploys `PBTAExecutor` using the DKG group ID and public key and allowlists only `PBTAAmountTarget.execute(uint64)`;
6. cross-checks the DKG roster hash and group-key ID against the on-chain derivation;
7. calls `validateAuthorizationWithSignature` as a read-only preflight;
8. submits `executeAuthorization`;
9. checks that the amount target recorded the exact signed amount and that the caller is `PBTAExecutor`;
10. checks the authorization and workflow-step replay markers, workflow step index, state version, and a rejected second execution.

No changes to `PBTAExecutor` are needed for this integration. The new amount target is used only to ensure the value evaluated by M6/M7 is part of the signed action calldata.

## 7. Receipt and nonce persistence

M7 receipt databases and FROST nonce databases remain separate. Each participant uses its own receipt key and nonce encryption key. The selected signers re-open the same accepted receipts during `begin` and `complete`; they do not accept coordinator-supplied booleans or output files as proof of MPC acceptance.

A denied receipt remains denied for its session. An interrupted `PENDING` receipt remains non-retryable for that session. Every new attempt requires a new authorization session ID. M8 derives a fresh random session ID for each local fixture attempt.

## 8. Required M8 invariants

- No FROST signer session starts unless all three local MASCOT parties accept.
- Only the two selected FROST participants create nonce commitments and signature shares.
- Both participants sign the exact 32-byte PBTA authorization digest.
- Each signer verifies its own original commitment is in the signing package.
- Each signer rechecks its own accepted M7 receipt before nonce creation and before nonce consumption.
- Both nonces are consumed once; no share is produced from a denied or mismatched session.
- The aggregated signature verifies against the public key output by the DKG.
- The on-chain contract verifies that signature against the same canonical authorization digest.
- Successful execution consumes the authorization and workflow step; replay fails.
- The `requested_amount` evaluated by PolicyV1 is the same amount encoded in the action calldata and covered by `actionHash`.

## 9. Security boundaries

This milestone's integration harness is local-only:

- DKG participants are simulated inside one process. Its deterministic pairwise test-key derivation is not secure key agreement or authenticated multi-host DKG transport.
- MASCOT parties run on `localhost` with transport encryption disabled. Real organizations require authenticated, integrity-protected channels and an explicit party-to-organization certificate mapping.
- Demo keys and the funded local Besu development transaction key are not production secrets.
- The current source adds PBTA-in-v1 manifest validation, exact DKG-roster position checks, and MASCOT-side SHA-256 leaf recomputation from the same secret values consumed by PolicyV1. The isolated SHA-256 probe passed, but integrated policy/substitution and signer-adversarial validation remain pending; do not yet claim the committed-input property as experimentally validated.
- Encrypted SQLite durability does not prevent restoring an older database snapshot. Receipt/nonce databases and keys require rollback-resistant operational storage in production.
- The local target is a test contract. Successful target execution does not prove application-specific business correctness.
- No relayer, multi-host coordinator, key-management service, hardware-backed key custody, production TLS provisioning, or independent cryptographic audit is included.

M8 demonstrates the software path from local MPC decisions through persistent 2-of-3 FROST signing to replay-safe Besu workflow execution. It is not a production deployment certification.
