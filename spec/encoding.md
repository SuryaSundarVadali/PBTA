
# PBTA Encoding Specification

**Protocol:** Policy-Bound Threshold Authorization (PBTA)  
**Specification:** WorkflowEncodingV1  
**Version:** 1.0  
**Status:** Draft — pending implementation review

---

## 1. Scope

This document specifies the initial workflow commitment and membership-proof encoding used by the PBTA executor.

It defines:

- Workflow-step leaf encoding.
- Merkle internal-node encoding.
- Deterministic padding.
- Workflow-root construction.
- Workflow-membership proof verification.
- Initial sequential workflow-state semantics.

All implementations must use identical byte-level encodings.

This document does not yet freeze group-key identifier derivation, policy identifier derivation, or private-input commitment construction. Those remain separate protocol dependencies.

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

## 13. Explicitly Open Encoding Decisions

The following remain outside the scope of this workflow milestone:

- `group_key_id` derivation.
- `policy_id` derivation.
- Private-input commitment leaf format.
- Private-input Merkle tree structure.
- DKG transcript identifier encoding.

These formats must be specified before their respective integrations.
