# M17 — adversarial threshold and stale-state regression coverage

## Scope

This change adds regression tests for the three gaps recorded in the 2026-12-12
PBTA adversarial-evidence checkpoint. It does not add new protocol features,
change the authorization encoding, alter the MPC policy, or change deployed
contract storage layout.

## Added tests

| Gap | Regression test | What it asserts |
|---|---|---|
| Stale workflow state after progress | `testRejectsStaleWorkflowState` | A valid step-1 membership proof paired with expected state version 0 is rejected with `StaleWorkflowState(0, 1)` after the production state-consumption routine has advanced step 0 to next-step 1 / version 1. It also checks that step 1 is not marked executed. |
| Invalid individual FROST share | `invalid_signature_share_rejection` | A valid two-share DKG-derived 2-of-3 signing package aggregates before mutation. Replacing one serialized scalar share with a canonical zero scalar causes the FROST aggregator to return `InvalidSignatureShare` and identify the offending participant. |
| Fewer than threshold signers | `single_signer_only_rejection` | A one-commitment signing package is rejected by FROST round two with `IncorrectNumberOfCommitments`. The aggregator independently rejects a one-share aggregate with `IncorrectNumberOfShares`. |

The stale-state test calls the same internal `_consumeAuthorization` routine
used by `executeAuthorization`, through a test-only harness wrapper. The
existing `testExecuteValidAuthorizationAndAdvancesWorkflow` separately covers
the normal signature-verified execution path and its state advancement. This
separates the stale-version guard from the need for a second hard-coded
two-step FROST signature fixture.

## Validation commands

Run from the repository root in WSL:

```bash
cargo test -p pbta-signer invalid_signature_share_rejection -- --nocapture
cargo test -p pbta-signer single_signer_only_rejection -- --nocapture
cargo test --workspace --locked

cd contracts
forge fmt --check
forge test --match-test testRejectsStaleWorkflowState -vvv
forge test -vvv
```

**Execution status for this source change: pending.** These tests must be run
on the user's checkout before the new evidence can be described as passing.
The previous 2026-12-12 archive predates these tests and must remain unchanged;
generate a new evidence run for this source change.

## Interpretation and limitations

- The Rust DKG tests execute the repository's in-process three-party DKG test
  harness. They establish FROST library aggregation behavior with DKG-derived
  packages; they do not establish independent-host or remote-network behavior.
- The one-signer test verifies both the signer-side minimum-commitment check
  and the aggregator's minimum-share check. It does not change the separate
  availability requirement that all three MPC participants finish the
  configured MASCOT gate.
- The stale-state test exercises the actual consumption helper and the
  validation guard, but does not submit a second, statically signed workflow
  action after an on-chain first-step transaction in one integrated test.
- None of these tests establishes physical host independence: the current VM
  experiment remains three guests on one physical workstation with software
  TPMs.
- No test result is claimed by this document. Only fresh local execution logs
  can close the evidence status.
