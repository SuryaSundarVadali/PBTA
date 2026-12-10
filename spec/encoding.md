
# PBTA Encoding Specification

**Protocol:** Policy-Bound Threshold Authorization (PBTA)  
**Specification:** WorkflowEncodingV1 and PBTA-in-v1
**Version:** 1.1
**Status:** Draft — pending implementation review

---

## 1. Scope

This document specifies the workflow commitment and membership-proof encoding used by the PBTA executor, and the canonical `PBTA-in-v1` private-input commitment format.

It defines:

- Workflow-step leaf encoding, Merkle nodes, padding, root construction, and membership-proof verification.
- Initial sequential workflow-state semantics.
- Root-independent authorization context for private-input commitments.
- Private-input leaf encoding, party ordering, Merkle nodes, padding, and final root construction.

All implementations must use identical byte-level encodings. The Rust and Python reference implementations and shared synthetic vector pass. The MASCOT PolicyV1 source now recomputes each private leaf from the same secret values consumed by the policy, but integrated pinned-runtime and signer-adversarial validation remain pending. Encoding conformance and enforcement validation are separate obligations.

This document does not freeze group-key identifier derivation or policy identifier derivation. Those remain separate protocol dependencies.

## 2. Encoding Conventions

The workflow encoding uses:

- Ethereum Keccak-256.
- Solidity standard ABI encoding for structured fixed-width values.
- Raw ASCII domain-separation tags.
- Positional Merkle-tree construction.
- Big-endian integer representation as provided by standard ABI encoding.

Domain-separation tags are concatenated as raw ASCII bytes. They are not hashed, ABI-padded, or encoded as `bytes32` values before concatenation.

The following tags are introduced for workflow encoding:

| Purpose | Exact domain-separation tag |
|---|---|
| Workflow leaf | `PBTA-workflow-leaf-v1` |
| Workflow internal node | `PBTA-workflow-node-v1` |
| Padding leaf | `PBTA-workflow-padding-v1` |
| Workflow root | `PBTA-workflow-root-v1` |

## 3. Workflow Representation

A workflow consists of:

- `workflow_instance_id`: `bytes32`
- `step_count`: `uint32`
- An ordered sequence of workflow steps.

Each workflow step contains:

| Field | Type | Description |
|---|---|---|
| `step_index` | `uint32` | Zero-based position of the step |
| `action_hash` | `bytes32` | Commitment to the executable action |

The action hash is defined in `spec/authorization.md`:

```solidity
bytes32 actionHash = keccak256(
    abi.encode(
        action.target,
        action.value,
        keccak256(action.data)
    )
);
```

A workflow must contain at least one step.

The step indices must be contiguous and begin at zero.

## 4. Workflow Leaf Construction

For step index `i`, calculate:

```solidity
bytes32 leaf = keccak256(
    abi.encodePacked(
        bytes("PBTA-workflow-leaf-v1"),
        abi.encode(
            uint32(i),
            actionHash
        )
    )
);
```

The ABI-encoded leaf body contains exactly two 32-byte words:

- Step index.
- Action hash.

The step index is included in the leaf to prevent a valid action commitment from being moved to another workflow position.

## 5. Merkle Tree Construction

### 5.1 Tree Size

Let `N` be the workflow's step count.

The padded tree size is the smallest power of two greater than or equal to `N`:

```text
P = smallest power of two >= N
```

The maximum proof depth is 32 because `step_count` is a `uint32`.

### 5.2 Padding Leaves

When `N` is not a power of two, additional leaves are created.

For each padding index `i`, where:

```text
N <= i < P
```

calculate:

```solidity
bytes32 paddingLeaf = keccak256(
    abi.encodePacked(
        bytes("PBTA-workflow-padding-v1"),
        abi.encode(uint32(i))
    )
);
```

Padding leaves are domain-separated from actual workflow steps.

The implementation must not duplicate the last actual leaf to fill the tree.

### 5.3 Internal Nodes

For each pair of adjacent nodes, calculate:

```solidity
bytes32 parent = keccak256(
    abi.encodePacked(
        bytes("PBTA-workflow-node-v1"),
        leftChild,
        rightChild
    )
);
```

The left and right children must remain in their original order.

The implementation must not sort sibling hashes before combining them.

Continue until one Merkle tree root remains.

For a workflow containing exactly one step, the tree root is the single workflow leaf.

## 6. Workflow Root Construction

The final workflow root binds the workflow instance, step count, and Merkle tree root.

```solidity
bytes32 workflowRoot = keccak256(
    abi.encodePacked(
        bytes("PBTA-workflow-root-v1"),
        abi.encode(
            workflowInstanceId,
            stepCount,
            merkleTreeRoot
        )
    )
);
```

The workflow instance ID must be unique for each workflow execution instance.

It should be generated using a cryptographically secure random source or another explicitly specified unique identifier mechanism.

Including it in the root allows identical workflow structures to represent separate workflow instances.

The `workflowRoot` is the value stored in `AuthorizationV1.workflow_root`.

## 7. Membership Proof Format

A workflow membership proof consists of:

```solidity
bytes32[] workflowProof;
```

The proof contains sibling hashes ordered from the leaf level toward the root.

The proof must contain exactly:

```text
log2(P)
```

sibling hashes, where `P` is the padded tree size.

No sibling direction flags are supplied. The verifier derives the direction from the bits of `step_index`.

### 7.1 Verification Procedure

Inputs:

- `workflowInstanceId`
- `stepCount`
- `stepIndex`
- `actionHash`
- `workflowProof`
- `expectedWorkflowRoot`

Verification:

1. Reject if `stepCount == 0`.
2. Reject if `stepIndex >= stepCount`.
3. Calculate the padded tree size.
4. Calculate the expected proof length.
5. Reject if the supplied proof length differs.
6. Construct the workflow leaf.
7. Combine each sibling using the current index bit.
8. Shift the index right by one after each level.
9. Wrap the resulting tree root with the workflow-instance ID and step count.
10. Compare the calculated workflow root with the authorization's `workflow_root`.

Pseudocode:

```text
current = workflow_leaf(step_index, action_hash)
position = step_index

for sibling in workflow_proof:

    if position is even:
        current = hash_node(current, sibling)
    else:
        current = hash_node(sibling, current)

    position = position >> 1

calculated_root = wrap_workflow_root(
    workflow_instance_id,
    step_count,
    current
)

accept only if calculated_root == expected_workflow_root
```

## 8. Authorization-to-Workflow Binding

The executor must verify that:

```text
proof.step_index == authorization.step_index

proof.action_hash == authorization.action_hash

calculated_workflow_root == authorization.workflow_root
```

These checks ensure that the action being submitted corresponds to the authorized workflow position.

A valid proof for another step must not authorize the current step.

A valid proof for another action must not authorize the submitted action.

## 9. Initial Sequential Workflow State

The initial executor uses strict sequential execution.

For each workflow root, the executor stores:

```solidity
struct WorkflowState {
    uint32 stepCount;
    uint32 nextStepIndex;
    uint64 stateVersion;
    bool initialized;
}
```

The state is initialized lazily on the first valid execution.

The first execution must satisfy:

```text
step_index == 0
expected_state_version == 0
```

The executor records the workflow's step count.

For every subsequent execution:

```text
step_count == stored step count

step_index == nextStepIndex

expected_state_version == stateVersion
```

After a successful action:

```text
nextStepIndex = nextStepIndex + 1

stateVersion = stateVersion + 1
```

The workflow is complete when:

```text
nextStepIndex == stepCount
```

No additional step may execute after workflow completion.

If the external action reverts, the entire EVM transaction must revert. The workflow state must not advance.

## 10. Replay Protection

The executor must maintain two separate replay-protection mechanisms.

### Authorization-level replay protection

Track previously executed authorization digests:

```solidity
mapping(bytes32 => bool) executedAuthorization;
```

An authorization digest must not execute more than once.

### Workflow-level replay protection

Track previously executed steps:

```solidity
mapping(bytes32 => mapping(uint32 => bool)) executedWorkflowStep;
```

The key is:

```text
(workflow_root, step_index)
```

This prevents a different session ID or authorization digest from executing the same workflow step again.

Both replay checks must be performed before the action is executed.

## 11. Failure Conditions

The workflow verifier and executor must reject:

- Zero workflow step count.
- Step index outside the workflow.
- Invalid workflow membership proof.
- Incorrect proof length.
- Incorrect workflow-instance ID.
- Incorrect workflow root.
- Modified action hash.
- Incorrect workflow step order.
- Incorrect workflow state version.
- Previously executed authorization digest.
- Previously executed workflow step.
- Execution after workflow completion.

All failures must be handled by reverting the transaction.

Missing, malformed, or incomplete proof data must never be interpreted as valid authorization.

## 12. Shared Test Vectors

The implementation must eventually provide shared Rust and Solidity test vectors containing:

- Workflow instance ID.
- Step count.
- Ordered action hashes.
- Every workflow leaf.
- Padding leaves where applicable.
- Internal node hashes.
- Merkle tree root.
- Final workflow root.
- Step index.
- Membership proof.
- Expected proof-verification result.

Rust and Solidity must produce identical values for every shared vector.

Negative vectors must include modified step indices, action hashes, siblings, workflow-instance IDs, and proof ordering.

## 13. PBTA-in-v1 Private-Input Commitment

This section defines the canonical commitment encoding for the private values consumed by PolicyV1. The implementation source now includes the signer-side manifest check and an in-MPC leaf-recomputation boundary; the integrated production-path tests are still required before claiming the opening relation has been validated.

### 13.1 Party order and supported size

Let `N` be the number of MPC participants, with `2 <= N <= 16`. Party index `i` is the zero-based position of the participant in the canonical, ascending sequence of participant identifiers from the active DKG group descriptor. It is not message-arrival order or a coordinator-selected permutation.

The signer must verify that its configured MP-SPDZ player ID maps to its own FROST identifier at that exact roster position before it accepts an MPC result or releases a signing share. The active `group_key_id` is included in the context below and binds the group configuration under the existing group-key derivation assumptions. A group configuration without a verifiable canonical participant ordering cannot use `PBTA-in-v1`.

### 13.2 Root-independent precommit context

The context is constructed before `input_commitment_root` is inserted into the authorization:

1. Copy the complete `AuthorizationV1`.
2. Set `input_commitment_root` to 32 zero bytes.
3. Encode all 13 fields using the canonical 416-byte ABI body from `spec/authorization.md`.
4. Compute:

```text
precommit_context = keccak256(
    ASCII("PBTA-in-context-v1")
    || ABI_ENCODED_AUTHORIZATION_BODY_WITH_ZERO_INPUT_ROOT
)
```

The precommit context therefore binds the protocol version, chain ID, executor, group key ID, epoch, workflow root and step, action hash, policy ID, session ID, expected state version, and expiry. It deliberately excludes the input root and does not use the complete authorization digest, avoiding a circular definition.

### 13.3 Party leaf encoding

Each participant independently chooses a fresh, uniformly random 32-byte salt and keeps it private. Its leaf is:

```text
leaf_i = SHA256(
    ASCII("PBTA-in-v1/leaf")
    || precommit_context[32]
    || uint16_be(i)
    || uint64_be(capacity_i)
    || uint8(compliant_i)
    || uint64_be(risk_i)
    || salt_i[32]
)
```

The byte sequence is concatenated exactly as shown; integer encodings are fixed-width unsigned big-endian, with no ABI word padding. `compliant_i` is encoded as a byte so that malformed byte values can still be committed and then rejected by the PolicyV1 Boolean range check. Capacity, compliance, and risk remain subject to the tighter PolicyV1 ranges. A value that cannot be represented in its specified leaf width cannot produce a valid PBTA-in-v1 opening.

The leaf commits to the exact private values and salt used for that party's MPC input. A fresh salt is required for each commitment; salts must not be reused across sessions.

### 13.4 Padding leaves

Let `P` be the smallest power of two greater than or equal to `N`. For each padding index `i` where `N <= i < P`, compute:

```text
padding_leaf_i = SHA256(
    ASCII("PBTA-in-v1/pad")
    || precommit_context[32]
    || uint16_be(i)
)
```

Padding leaves are deterministic and are not participant inputs.

### 13.5 Internal nodes and final root

For each adjacent pair, preserve positional order and compute:

```text
parent = SHA256(
    ASCII("PBTA-in-v1/node")
    || left_child[32]
    || right_child[32]
)
```

Do not sort children. Continue until one `tree_root` remains. Then bind the exact participant count:

```text
input_commitment_root = SHA256(
    ASCII("PBTA-in-v1/root")
    || precommit_context[32]
    || uint16_be(N)
    || tree_root[32]
)
```

The resulting 32-byte value is placed in `AuthorizationV1.input_commitment_root` before calculating the ordinary PBTA authorization digest and signing it.

### 13.6 Public manifest and independent root validation

The public commitment manifest contains the ordered `N` leaf hashes. Each signer independently reconstructs the padded tree and final root from this complete list and compares it with the root in the exact authorization. The manifest contains no salts or private input values.

The complete ordered list is used rather than a coordinator-supplied inclusion path so that each signer can validate the same party-to-leaf mapping. The group descriptor's canonical participant ordering determines which participant owns each leaf index.

### 13.7 Shared test vector

`spec/vectors/PBTA-in-v1.json` contains a synthetic three-party known-answer vector with the precommit context, private test openings, leaf hashes, padding leaf, internal nodes, tree root, and final root. Its salts are public test material and must never be reused as operational salts.

### 13.8 Required MPC enforcement boundary

A host-side opening check is not sufficient. Before a gate can claim precommitted-input consistency:

1. Every signer must validate the public ordered leaf manifest against the signed input root and its locally verified roster mapping.
2. The MASCOT computation must recompute each leaf from the same secret arithmetic variables that PolicyV1 later uses for its capacity, compliance, and risk decision, plus that party's secret salt.
3. Inside the MPC computation, each recomputed 256-bit digest must equal the corresponding public leaf hash. All party comparisons must succeed for the gate to accept.
4. No private value, salt, or recomputed leaf digest is revealed. Only the final policy Boolean is revealed separately to each party.
5. A substituted actual MPC input following a valid host-side opening must therefore fail inside MPC, before signer-local receipt acceptance or nonce reservation.

The selected implementation path is MASCOT SHA-256 leaf recomputation and equality against the public leaf list. The pinned MP-SPDZ SHA-256 circuit and arithmetic-to-binary conversion passed the isolated synthetic feasibility probe at MP-SPDZ commit `113c4e47dd94bca9ecab029d2f0abe649bea5c52` and Bristol-circuit commit `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`, using `-P 170141183460469231731687303715884105727 -E mascot -Y`. The production PolicyV1 source, signer gate, roster-position mapping, and local seven-value input writer have since been wired to recompute the leaves from the exact secret values consumed by the policy. The public compile configuration is content-addressed by SHA-256 and checked by the MPC source; the source and circuit revisions are included in policy identity. This source integration is not yet a validated security property: the three-case integrated MASCOT test (valid, policy-denied, and post-manifest MPC-input substitution), compiled/reference comparisons, and signer/receipt adversarial tests must pass in the pinned runtime before claiming `PBTA-in-v1` opening consistency.

## 14. Explicitly Open Encoding Decisions

The following remain outside this document's scope:

- `group_key_id` derivation.
- `policy_id` derivation.
- DKG transcript identifier encoding.

MPC enforcement of the `PBTA-in-v1` opening relation remains an implementation and validation obligation, not an open byte-encoding decision.
