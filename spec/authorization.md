# PBTA Authorization Specification

**Protocol:** Policy-Bound Threshold Authorization (PBTA)  
**Specification:** AuthorizationV1  
**Version:** 1.0  
**Status:** Draft — pending implementation review and protocol freeze  
**Last updated:** 28 November 2026

---

## 1. Purpose and Scope

The PBTA authorization mechanism binds a workflow request, its associated action, the MPC policy-evaluation context, the FROST threshold-signing process, and the final Besu smart-contract execution.

The primary objective is to ensure that every honest signer that releases a signature share has locally accepted the exact authorization digest being signed. The executor must then verify the threshold signature and enforce the workflow, configuration, action, state, expiration, and replay conditions before executing the action.

The coordinator is untrusted. It may propose requests, distribute public protocol messages, collect signature shares, aggregate signatures, and submit transactions. It must not be trusted to decide whether an MPC policy evaluation succeeded, to supply a trusted `accepted = true` result, or to change the request after evaluation.

An authorization is bound to the following context:

- Blockchain network and executor contract.
- FROST group configuration and epoch.
- Workflow and workflow step.
- Exact requested action.
- Policy specification and implementation.
- Private-input commitment context.
- Authorization session.
- Expected workflow state version.
- Expiration time.

This specification defines the initial contract-mode authorization format. It does not, by itself, specify the complete MPC protocol, Merkle commitment construction, DKG protocol, FROST ciphersuite internals, or the Solidity implementation of the Schnorr verifier. Those are separate implementation and proof obligations listed in Section 10.

## 2. AuthorizationV1 Structure

`AuthorizationV1` contains 13 fields. The field order below is canonical and must be identical in every implementation.

| No. | Field | Type | Description |
|---:|---|---|---|
| 1 | `protocol_version` | `uint16` | PBTA protocol version. The initial implementation uses version 1. |
| 2 | `chain_id` | `uint256` | Identifier of the blockchain network on which the authorization is valid. |
| 3 | `executor_contract` | `address` | Address of the PBTA executor permitted to process the authorization. |
| 4 | `group_key_id` | `bytes32` | Identifier of the FROST group configuration. |
| 5 | `epoch` | `uint64` | Epoch of the active signing configuration. |
| 6 | `workflow_root` | `bytes32` | Commitment to the workflow and its ordered steps. |
| 7 | `step_index` | `uint32` | Zero-based index of the workflow step being authorized. |
| 8 | `action_hash` | `bytes32` | Commitment to the exact requested action. |
| 9 | `policy_id` | `bytes32` | Identifier of the policy specification and implementation used for evaluation. |
| 10 | `input_commitment_root` | `bytes32` | Root identifying the private-input commitments associated with the evaluation. |
| 11 | `session_id` | `bytes32` | Unique identifier for this authorization attempt. |
| 12 | `expected_state_version` | `uint64` | Workflow state version against which the request and policy were evaluated. |
| 13 | `expiry` | `uint64` | Authorization expiration time, expressed as Unix time in seconds. |

### 2.1 Field Requirements

**`protocol_version`**  
Identifies the authorization protocol version. The initial implementation supports version 1. Signers and the executor must reject unsupported versions.

**`chain_id`**  
Identifies the blockchain network on which the authorization is valid. The executor must compare it with the chain ID of the current deployment.

**`executor_contract`**  
Identifies the smart contract permitted to execute the action. The executor must compare it with its own address.

**`group_key_id`**  
Identifies the FROST signing-group configuration associated with the authorization. It must correspond to a locally recognized and currently active configuration. It must not be treated as trustworthy merely because the coordinator supplied the value.

**`epoch`**  
Identifies the active signing-configuration epoch. Signers and the executor must reject an authorization for an inactive or outdated epoch. Incrementing an epoch is not sufficient to revoke an old key unless the verification rules stop accepting that old configuration.

**`workflow_root`**  
Commits to the workflow and its ordered steps. The executor must verify the supplied workflow-membership proof against this root. The exact workflow-leaf encoding and proof format are implementation details that must be specified before the workflow verifier is finalized.

**`step_index`**  
Identifies the specific workflow step being authorized. Step indexing starts at zero. The initial prototype uses strict sequential execution: only the currently expected step may execute.

**`action_hash`**  
Commits to the exact action requested by the coordinator. The executor must independently reconstruct the action hash from the submitted action and compare it with this field.

**`policy_id`**  
Identifies the policy specification and implementation used during MPC evaluation. The identifier must be deterministically derived from canonical policy metadata and the approved implementation. Each signer must check that the policy is locally approved.

**`input_commitment_root`**  
Identifies the collection of private-input commitments associated with the policy evaluation. Including this field in the authorization binds the digest to the claimed root; it does not, by itself, prove that MPC evaluated inputs that open to those commitments. When the protocol claims precommitted-input consistency, the MPC execution must verify the relevant commitment openings, or the construction must use another explicitly specified sound consistency proof.

**`session_id`**  
Identifies one authorization attempt. It must be generated using a cryptographically secure random number generator. A session identifier must not be deliberately reused for a different attempt. Session uniqueness is not a substitute for workflow-level replay protection.

**`expected_state_version`**  
Identifies the workflow state version against which the authorization was evaluated. The executor must compare it with the current state version and reject stale authorizations.

**`expiry`**  
Defines the latest time at which the authorization may be executed. It uses Unix time in seconds. The executor compares it with the chain's current timestamp.

### 2.2 Identifier-Derivation Requirements

The following identifiers must be deterministic, domain-appropriate, and independently reproducible by the parties that rely on them. A coordinator-provided identifier must never be accepted without checking the underlying locally approved configuration or metadata.

**`group_key_id`**  
The identifier must bind the relevant FROST group configuration, including at least the ciphersuite identifier, group public key, threshold, canonical participant-set mapping, and DKG transcript/configuration identifier where one exists. Participant identifiers must have a canonical ordering before they are hashed. The exact serialization and derivation formula must be frozen together with the selected FROST library, ciphersuite, and DKG implementation. A dealer-generated development key used for a verifier compatibility test must not be described as a DKG-generated key.

**`policy_id`**  
The identifier must bind the policy version and specification to the actual MPC program and its relevant build configuration. The derivation must use canonical metadata and must be reproducible by every signer. At minimum, the policy specification hash, MPC program or compiled-artifact hash, and relevant compiler/build-configuration identifier must be recorded. The exact byte-level formula will be defined in `spec/policy.md` before policy integration.

**`input_commitment_root`**  
The root must be built from canonical per-party input commitments. Party identifiers, input types, commitment encoding, leaf ordering, leaf and internal-node domain separation, and tree-padding rules must be specified in `spec/encoding.md`. The paper's `PBTA-in-v1` tag is reserved for the input-commitment purpose; its exact placement in the leaf construction must be specified before implementation. The MPC must check openings against the committed values whenever the security claim depends on precommitted inputs.

These derivation details are explicit open specifications, not assumptions that may be filled in differently by individual implementations.

## 3. Action Representation

The initial PBTA implementation represents an executable action using the following fields:

| Field | Solidity type | Description |
|---|---|---|
| `target` | `address` | Destination contract. |
| `value` | `uint256` | Native currency value transferred with the call. |
| `data` | `bytes` | Encoded function call data, including the function selector and arguments. |

### 3.1 Action Hash

The action hash is calculated using Solidity standard ABI encoding:

```solidity
bytes32 actionHash = keccak256(
    abi.encode(
        action.target,
        action.value,
        keccak256(action.data)
    )
);
```

The inner `keccak256` converts the variable-length call data into a fixed-length value. The outer `abi.encode` unambiguously binds the target, value, and call-data hash.

### 3.2 Action-Binding Requirements

The action hash commits to:

1. The destination contract address.
2. The native currency value transferred.
3. The exact function call data.

The executor must independently reconstruct the action hash from the submitted action. It must reject the request if the reconstructed value does not equal `AuthorizationV1.action_hash`.

Changing the target, value, or call data and recalculating the action hash must result in a different hash except in the event of a Keccak-256 collision. An existing MPC acceptance record and threshold signature for the original authorization must not authorize the modified request.

The initial executor must restrict executable targets and function selectors to an approved allowlist. It must reject malformed call data and any action type not explicitly supported by the prototype.

## 4. Canonical Encoding and Authorization Digest

PBTA uses Solidity-compatible standard ABI encoding for the fixed `AuthorizationV1` body. Rust and Solidity must implement the exact same byte-level construction.

### 4.1 Encoding Rules

The following rules apply:

1. The 13 authorization fields must appear in exactly the order defined in Section 2.
2. Integer fields are unsigned and use their declared widths in the protocol type definition.
3. For standard ABI encoding, each static field occupies one 32-byte ABI word.
4. Integer values are represented in big-endian order and left-padded with zero bytes to 32 bytes.
5. An address is left-padded with 12 zero bytes to form a 32-byte ABI word.
6. A `bytes32` value occupies exactly 32 bytes without additional padding.
7. No dynamic-length field is permitted directly in `AuthorizationV1`.
8. The authorization body must use standard ABI encoding (`abi.encode`), not packed encoding (`abi.encodePacked`).
9. Rust must reproduce the same 32-byte words and field ordering as Solidity.
10. Rust must use Ethereum-compatible Keccak-256, not NIST SHA3-256.

### 4.2 Authorization Body

The authorization body is constructed using:

```solidity
bytes memory authorizationBody = abi.encode(
    auth.protocol_version,
    auth.chain_id,
    auth.executor_contract,
    auth.group_key_id,
    auth.epoch,
    auth.workflow_root,
    auth.step_index,
    auth.action_hash,
    auth.policy_id,
    auth.input_commitment_root,
    auth.session_id,
    auth.expected_state_version,
    auth.expiry
);
```

The body contains 13 static ABI words:

```text
13 * 32 bytes = 416 bytes
```

### 4.3 Authorization Domain Separation

The authorization-message domain-separation tag specified by the research design is:

```text
PBTA-v1
```

The tag is the exact seven-byte ASCII sequence. It is included as raw bytes; it is not first hashed, ABI-padded, or encoded as a Solidity `bytes32` constant.

The complete authorization preimage is:

```text
authorization_preimage =
    ASCII("PBTA-v1") || authorizationBody
```

The domain tag appears immediately before the 416-byte authorization body. The complete preimage is therefore 423 bytes:

```text
7 bytes + 416 bytes = 423 bytes
```

A Solidity implementation may construct the preimage as follows:

```solidity
bytes memory authorizationPreimage = bytes.concat(
    bytes("PBTA-v1"),
    authorizationBody
);
```

The corresponding Rust implementation must concatenate the same seven ASCII bytes and the same 416-byte body.

### 4.4 Authorization Digest

The authorization digest is:

```text
authorization_digest =
    keccak256(authorization_preimage)
```

The digest is exactly 32 bytes.

The FROST signing API receives these 32 digest bytes as its message. The selected FROST ciphersuite must perform its prescribed internal hashing and challenge computation without modification. PBTA must not change the FROST challenge function merely to simplify Solidity verification.

### 4.5 Cross-Language Compatibility

Rust and Solidity must agree on:

- The exact `PBTA-v1` ASCII prefix.
- The canonical order of all 13 fields.
- The declared integer widths and values.
- Integer and address word representation.
- The 416-byte authorization body.
- The 423-byte authorization preimage.
- Ethereum Keccak-256 hashing.

For every valid shared test vector:

```text
Rust authorization digest == Solidity authorization digest
```

The test suite must compare the encoded body and preimage as well as the final digest. Comparing only the final digest would make it harder to identify an encoding mismatch.

## 5. Authorization Validation

Authorization is checked at two distinct enforcement boundaries: locally by each signer before releasing a signature share, and by the executor before executing the action. These checks have different responsibilities.

### 5.1 Local Signer Validation

Every honest signer must independently perform the following checks before releasing a signature share:

1. The protocol version is supported.
2. The authorization fields are well-formed and the digest is reconstructed using the canonical encoding.
3. The group key identifier matches the signer's active local FROST configuration.
4. The epoch matches the signer's active signing configuration.
5. The policy identifier is locally approved and identifies the expected policy implementation.
6. The local MPC execution completed successfully, including all required protocol integrity checks.
7. The local MPC result indicates acceptance.
8. The local MPC result is bound to the exact authorization digest, policy identifier, input-commitment root, and session identifier.
9. The workflow and action match the locally validated request.
10. The FROST signing package is valid and identifies the expected group, message, participant set, and nonce commitments.
11. The nonce is available for this signing package and has not previously been consumed.
12. The authorization has not expired and its locally required context remains acceptable.

A coordinator-provided `accepted = true` flag is not sufficient evidence of successful MPC evaluation. Each signer must rely on its own local MPC execution and a locally authenticated result path. The result must only become available after the MPC process has completed successfully and all required checks, including MAC checks, have completed.

The local gate-result structure is an integration object, not by itself a cryptographic certificate. At minimum, it must bind:

```text
session_id
authorization_digest
policy_id
input_commitment_root
accepted
completed_successfully
```

A missing, malformed, incomplete, duplicate, or context-mismatched result must cause the signer to abort without releasing a share.

### 5.2 Executor Validation

The Besu executor must independently verify:

1. The protocol version is supported.
2. The chain ID equals the current deployment's chain ID.
3. The executor-contract address equals the executing contract's address.
4. The authorization has not expired.
5. The group key identifier and epoch match the active signing configuration.
6. The workflow root is accepted by the configured workflow mechanism.
7. The supplied workflow-membership proof is valid.
8. The step index is the currently expected step in the initial sequential workflow.
9. The expected state version equals the current workflow state version.
10. The submitted action's reconstructed hash equals `action_hash`.
11. The action target and function selector satisfy the executor's allowlist.
12. The authorization digest is reconstructed using the canonical preimage construction.
13. The threshold signature is valid under the active FROST group public key and the exact selected ciphersuite.
14. The authorization digest has not already been executed.
15. The workflow step has not already been executed.

The executor must not rely on coordinator-reported policy acceptance. The threshold signature is the authorization presented to the executor; the local signer implementations enforce the MPC-to-signing rule before shares can be released.

### 5.3 Verification Boundary and Limitations

The executor does not independently establish the correctness of the off-chain MPC computation or the truth of private organizational inputs. It verifies the threshold signature over the authorization digest and enforces the configured deployment, signing-configuration, workflow, action, expiration, state, and replay checks.

The `input_commitment_root` in the signed authorization identifies the claimed input-commitment context. Its presence does not prove that the corresponding MPC computation was performed or that private inputs are true. The MPC-to-signing guarantee is enforced by the local signer implementations, subject to the stated trust assumptions and the MPC security model.

A sound commitment-opening check can establish that evaluated values match committed values; it cannot establish that a participant's externally reported value is true. Truth of external inputs requires an additional trusted source, authenticated evidence, or an explicitly stated input-truth assumption.

### 5.4 Failure Handling

The following conditions must prevent signature-share release or contract execution, as applicable:

- Unsupported protocol version.
- Malformed or non-canonical authorization encoding.
- Wrong chain ID or executor address.
- Inactive group key or outdated epoch.
- Unapproved policy identifier.
- Failed, incomplete, or timed-out MPC execution.
- Failed MPC integrity check.
- Missing or context-mismatched local gate result.
- Input commitment inconsistency when commitment binding is claimed.
- Authorization digest mismatch.
- Invalid workflow membership proof or unexpected workflow step.
- Changed action or disallowed target/function selector.
- Stale workflow state version.
- Expired authorization.
- Invalid threshold signature or signature package.
- Consumed or uncertain signing nonce.
- Previously executed authorization or workflow step.

The implementation must fail closed: missing, malformed, incomplete, or uncertain data must never be interpreted as permission to sign or execute.

## 6. Security Invariants

The implementation and its tests must preserve the following invariants.

### Invariant 1: Exact Request Binding

Every honest signer that releases a share must authorize the exact digest representing the workflow request, action, policy context, input-commitment context, session, and expected state. A signature for one authorization must not authorize a different authorization.

### Invariant 2: MPC-to-Signing Binding

An honest signer must not release a signature share unless its own local MPC execution has successfully accepted the exact authorization digest being signed. A coordinator-provided acceptance flag is never sufficient.

### Invariant 3: Domain Separation

The `PBTA-v1` authorization-message prefix separates authorization messages from other protocol purposes. Other protocol messages, including epoch certificates, session identifiers, input commitments, and gate transcripts, must use their separately specified domain-separation mechanisms. The research design identifies the tags `PBTA-epoch-v1`, `PBTA-sid-v1`, `PBTA-in-v1`, and `PBTA-gate-v1` for those respective purposes.

### Invariant 4: Authorization-Level and Workflow-Level Replay Protection

Replay protection operates at two levels:

1. **Authorization-level protection:** an authorization digest must not be successfully executed more than once.
2. **Workflow-level protection:** a workflow step must not be successfully executed more than once, even if a coordinator creates a new session identifier and obtains a different authorization digest for the same step.

The executor must track both the executed authorization digest and the executed workflow step. For the initial sequential workflow, the workflow-step key is the pair `(workflow_root, step_index)`.

### Invariant 5: State Consistency and Ordering

The executor must reject an authorization if its expected state version does not equal the current workflow state version or if its step index is not the currently expected step. A successful execution advances the workflow state and step atomically with the action.

### Invariant 6: Input-Commitment Consistency

If the protocol or paper claims that MPC evaluated precommitted inputs, the MPC execution must verify that the evaluated values match the corresponding committed openings, or use another specified sound consistency proof. Merely including the commitment root in the authorization digest is insufficient.

### Invariant 7: Fail-Closed Authorization

Missing, malformed, incomplete, failed, or uncertain authorization and MPC results must never permit signature-share release. An uncertain nonce state must never lead to nonce reuse.

### Invariant 8: Atomic Execution

The executor must not permanently advance workflow state or consume the workflow step when the authorized action fails. State changes and the external action must occur in one EVM transaction so that a revert rolls back the executor's state changes as well. The implementation must protect against reentrancy while preserving these atomic semantics.

### 6.1 Claim Boundary

These invariants describe the intended implementation behavior. They do not, by themselves, constitute a completed formal proof. In particular, threshold-signature unforgeability alone does not prove that a particular quorum approved the same MPC transcript, that private inputs are truthful, or that the contract's state-transition logic is correct. Those claims require their own assumptions, proof obligations, and tests.

## 7. Initial Implementation Scope

The first prototype uses the following scope:

| Component | Initial selection |
|---|---|
| Execution mode | Contract mode |
| Blockchain | Private Besu network |
| Threshold signature | FROST secp256k1 |
| Signature message | 32-byte `AuthorizationV1` digest |
| MPC framework | MP-SPDZ |
| MPC protocol | MASCOT (dishonest-majority, malicious security with abort, subject to configured protocol parameters) |
| Policy evaluation | Private arithmetic policy with explicitly bounded integer inputs |
| Authorization encoding | Solidity standard ABI encoding |
| Authorization hash | Ethereum Keccak-256 |
| Workflow execution | Strict sequential execution |
| Group lifecycle | Fixed initial membership and group key |
| Corruption model | Static corruption, with the threshold/corruption relationship stated explicitly in the system model |
| Abort behavior | Security with abort; no guaranteed completion against malicious participants |

The initial prototype excludes:

- Dynamic group membership.
- Proactive key refresh.
- Native transaction-signing mode.
- Multi-ledger atomic settlement.
- Guaranteed completion against malicious participants.
- Identifiable-abort MPC extensions.
- Claims of protection against rollback of signer storage unless a rollback-resistant mechanism is implemented and evaluated.

### 7.1 On-Chain Signature-Verification Dependency

The initial signature scheme is FROST secp256k1. The exact Solidity-compatible verification construction remains an unresolved compatibility dependency and must be tested using signatures generated by the exact selected Rust FROST library, release, and ciphersuite.

Ethereum's `ecrecover` operation is an ECDSA recovery mechanism; it must not be assumed to provide generic Schnorr verification. Any recovery-based construction must be reviewed for the exact FROST challenge computation, point and scalar validation, exceptional cases, and the exact acceptance relation it checks. The verifier must preserve the selected FROST ciphersuite's prescribed semantics.

An off-chain signature check followed by a coordinator attestation is not equivalent to contract-side threshold-signature verification. The prototype must not claim on-chain FROST verification unless the contract actually verifies the signature under the documented construction. This dependency is a go/no-go item for the intended contract-mode claim.

## 8. Test Requirements

Tests must be developed alongside the implementation. A test must identify which component rejects an invalid request and why.

### 8.1 Encoding and Digest Tests

| Test | Expected result |
|---|---|
| Valid authorization fixture | Rust and Solidity produce identical body, preimage, and digest. |
| Field-order change in a negative fixture | Digest differs from the canonical fixture. |
| Modified action amount followed by action-hash recomputation | Reconstructed authorization digest differs from the original. |
| Modified target followed by action-hash recomputation | Reconstructed authorization digest differs from the original. |
| Modified calldata followed by action-hash recomputation | Reconstructed authorization digest differs from the original. |
| Modified policy ID | Recomputed digest differs; the original gate record and signature do not authorize the modified request. |
| Modified epoch | Recomputed digest differs; active-configuration validation rejects an inactive epoch. |
| Modified workflow root or step | Recomputed digest differs; workflow validation rejects a non-current or non-member step. |
| Modified session ID | Recomputed digest differs; the original gate result does not match the new session. |
| Modified state version | Recomputed digest differs; executor rejects a stale state version. |
| Modified chain ID | Recomputed digest differs; deployment validation rejects the wrong chain. |
| Modified executor address | Recomputed digest differs; executor-address validation rejects the wrong contract. |
| Wrong domain tag | Preimage and digest differ from the canonical PBTA authorization. |
| Wrong Keccak/SHA3 implementation | Test vector fails; NIST SHA3-256 must not be accepted as a substitute. |

A changed field followed by digest recomputation is expected to produce a different digest, subject to the collision-resistance assumption for Keccak-256. Digest inequality alone is not the complete security test: the modified request must also fail to reuse the original MPC acceptance record and threshold signature.

### 8.2 Signer and MPC-Binding Tests

| Test | Expected result |
|---|---|
| Valid policy and authorization | Local gate accepts; eligible signer can proceed to FROST signing. |
| Policy evaluates to false | No honest signer releases a share. |
| MPC process fails or times out | No share is released. |
| MPC integrity/MAC check fails | No gate acceptance is recorded and no share is released. |
| Coordinator supplies forged `accepted = true` | Signer rejects it without a matching local MPC result. |
| Gate result has a different authorization digest | Signer rejects it. |
| Gate result has a different session, policy, or input root | Signer rejects it. |
| Evaluated input does not match its committed opening | MPC commitment check rejects the evaluation when precommitted-input binding is enabled. |
| Non-Boolean or out-of-range compliance input | Input validation or MPC policy rejects it. |
| Invalid, negative, or oversized policy amount | Range/input validation rejects it before an unsafe arithmetic result can be accepted. |
| Coordinator equivocates on the signing package | Signers reject a package that does not match their validated request and nonce commitments. |
| Invalid signature share | Aggregator rejects the share according to the selected FROST library. |

### 8.3 Executor and Replay Tests

| Test | Expected result |
|---|---|
| Valid signature and current workflow step | Action executes once and workflow state advances. |
| Invalid workflow proof | Contract reverts. |
| Invalid threshold signature | Contract reverts. |
| Expired authorization | Contract reverts. |
| Wrong group key or epoch | Contract reverts. |
| Wrong chain or executor domain | Contract reverts. |
| Re-submit the same authorization digest | Contract rejects the replay. |
| New session ID for an already executed workflow step | Contract rejects the duplicate step. |
| Delayed authorization after state change | State-version or step-order check rejects it. |
| Changed target, value, or calldata | Action-hash check rejects it. |
| Disallowed target or function selector | Allowlist check rejects it. |
| Reentrant action target | Reentrancy protection prevents unauthorized repeated execution. |
| Target action reverts | Entire transaction reverts; executor state and step are not permanently advanced. |

### 8.4 Nonce and Recovery Tests

| Test | Expected result |
|---|---|
| Fresh nonce reservation | Nonce is durably reserved for one signing package. |
| Reuse of consumed nonce | Signer refuses to sign. |
| Signer restart before share release | Recovery never makes an uncertain nonce available again. |
| Signer restart after share generation | Only the already-persisted share for the identical authenticated request may be returned; a new share must not be generated from the same nonce. |
| Different package presented for a reserved nonce | Signer rejects it. |
| Storage state is missing or inconsistent | Signer aborts rather than reconstructing an unsafe reusable nonce state. |

### 8.5 Cross-Language Acceptance Criterion

For every valid shared test vector:

```text
Rust authorization body      == Solidity authorization body
Rust authorization preimage  == Solidity authorization preimage
Rust authorization digest    == Solidity authorization digest
```

Negative test vectors must confirm both digest changes and the relevant signer or executor rejection. Tests must not describe a process crash or output-file tampering as proof of security against arbitrary malicious MPC deviations; those are integration-boundary tests.

## 9. Related Specification Files

The following documents will define details that are intentionally not fully specified here:

- `spec/encoding.md` — canonical identifiers, commitment leaf and internal-node encoding, Merkle-tree ordering and padding, workflow-leaf encoding, and shared test-vector format.
- `spec/policy.md` — policy semantics, integer bounds, policy identifier derivation, MPC program identity, private-input format, and commitment-opening checks.
- `spec/threat-model.md` — parties, corruption model, network and channel assumptions, trust boundaries, adversarial coordinator capabilities, and security goals.

The implementation must not silently choose different formats for these items in different modules. Each format must be specified, implemented, and covered by shared tests.

## 10. Open Decisions and Implementation Dependencies

The following items must be resolved before the corresponding implementation or security claim is considered complete:

1. **FROST verifier:** select and validate the exact Solidity-compatible verifier for the chosen Rust FROST secp256k1 ciphersuite. The contract-mode end-to-end claim depends on this result.
2. **FROST library and DKG:** pin the exact library release, commit, ciphersuite, and DKG method. Map the implemented scheme to the precise security result used by the paper; do not assume that a library's DKG automatically inherits a theorem proved for another key-generation setting.
3. **Group key identifier:** freeze the canonical participant mapping and exact deterministic derivation of `group_key_id`.
4. **Policy identifier:** freeze the policy metadata and exact deterministic derivation of `policy_id` in `spec/policy.md`.
5. **Input commitments:** the canonical `PBTA-in-v1` byte encoding and Merkle construction are specified in `spec/encoding.md`. The source now includes signer-side manifest/local-opening checks and MASCOT leaf recomputation over the same secret variables consumed by PolicyV1. Integrated MASCOT substitution testing and signer/receipt adversarial validation remain required before claiming the property is established.
6. **Workflow commitment:** define workflow-leaf encoding, membership proof format, ordering, and padding.
7. **Workflow state:** define the executor's current-step and state-version storage model, including how it is initialized and advanced.
8. **Signer persistence:** define the durable nonce and state store, crash-recovery behavior, and rollback limitations.
9. **MPC output delivery:** define how each organization obtains its own validated local result after successful protocol completion and integrity checks. Coordinator-readable terminal output alone is not an acceptable authorization interface.
10. **Deployment assumptions:** define authenticated communication, party identity mapping, key custody, and whether parties share a host in experiments. A single-host container harness is not evidence of independently administered organizations.

These are tracked dependencies. They must not be represented as completed implementation features until the corresponding code and tests exist.

## 11. Current Implementation Status

| Component | Status |
|---|---|
| AuthorizationV1 field list and order | Drafted |
| Action representation and action hash | Drafted |
| `PBTA-v1` domain-separation construction | Drafted |
| Standard ABI body encoding | Drafted |
| Signer validation requirements | Drafted |
| Executor validation requirements | Drafted |
| Authorization-level replay requirements | Drafted |
| Workflow-level replay requirements | Drafted |
| Group key ID derivation | Open — to be frozen with FROST/DKG configuration |
| Policy ID derivation | Specified in `spec/policy.md`; the derived value is source/build-configuration dependent |
| PBTA-in-v1 input commitment and Merkle format | Specified in `spec/encoding.md`; in-MPC enforcement is implemented in source, with integrated validation pending |
| Workflow commitment and proof format | Open — to be specified |
| Rust implementation | Not started |
| Solidity implementation | Not started |
| Shared test vectors | Not started |
| On-chain FROST verifier | Unresolved compatibility dependency |
| FROST/DKG integration | Not started |
| MPC-to-signer integration | Not started |

### 11.1 Freeze Condition

`AuthorizationV1` may be frozen for implementation once the field order, action-hash construction, `PBTA-v1` preimage format, ABI encoding, and remaining identifier interfaces have been reviewed and agreed. The private-input commitment encoding is specified separately in `spec/encoding.md`. A specification freeze does not mean that the implementation, on-chain FROST verifier, MPC commitment binding, or security proof is complete.
