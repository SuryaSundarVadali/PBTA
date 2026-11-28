
# PBTA Authorization Specification

Version: 1
Status: Draft

## 1. Purpose

The authorization structure binds the workflow request, policy
evaluation context, FROST signing request and Besu execution.

Every honest signer must authorize exactly the same request
that was evaluated by the local MPC execution.

## 2. AuthorizationV1

Fields, in canonical order:

| Field | Type |
|---|---|
| protocol_version | uint16 |
| chain_id | uint256 |
| executor_contract | address |
| group_key_id | bytes32 |
| epoch | uint64 |
| workflow_root | bytes32 |
| step_index | uint32 |
| action_hash | bytes32 |
| policy_id | bytes32 |
| input_commitment_root | bytes32 |
| session_id | bytes32 |
| expected_state_version | uint64 |
| expiry | uint64 |

No dynamic-length fields are permitted.

## 3. Domain Separation

Domain:

    keccak256("PBTA-AUTHORIZATION-V1")

## 4. Action Commitment

Action:

    target: address
    value: uint256
    data: bytes

Action hash:

    keccak256(
        abi.encode(
            target,
            value,
            keccak256(data)
        )
    )

## 5. Authorization Digest

    authorization_digest = keccak256(
        abi.encode(
            AUTHORIZATION_DOMAIN,
            protocol_version,
            chain_id,
            executor_contract,
            group_key_id,
            epoch,
            workflow_root,
            step_index,
            action_hash,
            policy_id,
            input_commitment_root,
            session_id,
            expected_state_version,
            expiry
        )
    )

The FROST signing API receives the resulting 32-byte digest
as its message. Its ciphersuite must remain unmodified.

## 6. Validation Requirements

- Protocol version must be supported.
- Chain ID must match the deployment.
- Executor address must match the executing contract.
- Group key and epoch must match the active configuration.
- Workflow root and step must match the expected workflow position.
- Action hash must match the submitted action.
- Policy ID must be locally accepted.
- Input commitment root must be consistent with the MPC evaluation.
- Session ID must be unique.
- State version must match current workflow state.
- Expiry must not have passed.

Missing, malformed, incomplete or context-mismatched values
must result in rejection.

## 7. Encoding Requirements

- Use Solidity-compatible standard ABI encoding.
- Use fixed field ordering.
- Use unsigned integer types.
- Use 32-byte ABI words.
- Do not use ambiguous packed concatenation.
- Generate shared Rust and Solidity test vectors.

## 8. Core Security Invariant

Every honest signer that releases a signature share must
have locally accepted the exact authorization digest being signed.
