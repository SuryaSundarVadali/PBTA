# M18 — PBTA final research claims and evidence reconciliation

**Evidence cutoff:** 2026-12-12 (UTC)  
**M17 source checkpoint:** `1026d639c5c5660f69ee242afdd167393995f530`  
**M17 branch:** `research/m17-adversarial-coverage-closure`  
**M18 purpose:** reconcile implementation, experiments, adversarial results, and the claims that may safely appear in a research paper.

## 1. Executive finding

The PBTA prototype has a substantial implemented path comprising canonical authorization encoding, signer-local policy gating, PBTA-in-v1 input commitments, three-party MP-SPDZ/MASCOT evaluation, 2-of-3 FROST signing, persistent nonce/receipt handling, DKG context agreement, and an EVM workflow executor. The December 12 M17 change closes three previously identified regression-test gaps. The December 11 integrated MASCOT run also establishes the three synthetic PBTA-in-v1 cases recorded below.

This is **not** evidence of a production-certified deployment or a complete distributed end-to-end system evaluation. Comparative B0–B3 measurements are blocked. The M16 fresh remote repeat attempt is incomplete. The three VMs share one physical workstation and use software TPM emulators. Several operational fault and hardware-independence experiments remain unperformed. The paper must state these boundaries explicitly.

M18 is a documentation/evidence reconciliation milestone. It does not claim to complete the blocked B0–B3 or M16 experiments, does not add protocol functionality, and does not re-run remote signers, VM/TPM operations, or Besu transactions.

## 2. Evidence provenance and status

| Area | Recorded result | Evidence and interpretation |
|---|---|---|
| PBTA-in-v1 integrated MASCOT (M13) | **PASS — synthetic local three-party experiment** | The valid committed opening returned `accepted=1`; the policy-denied case returned `accepted=0`; and the post-manifest substituted-input case returned `accepted=0`. The December 11 completion run recorded all three expected markers. This validates the tested synthetic input/commitment relation in the pinned local MASCOT configuration, not the truth of real-world inputs and not a remote Besu transaction. |
| MASCOT build provenance | **Pinned for the recorded M13 run** | PBTA source `ed0ef636c4130e69c40a3831d70a113dad526e8f`; tree `10f52217a052eb22bd02208e8f1f3f96ab05e194`; MP-SPDZ `113c4e47dd94bca9ecab029d2f0abe649bea5c52`; Bristol circuits `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`; PolicyV1 ID `0x2d27d5e20351aa00b3a035026a252e18c5f6d7ccb50f5fe01acce8ac0e76f960`. These pins identify that experiment and must not be silently attributed to the later M17 source commit. |
| M15 controlled B0–B3 evaluation | **BLOCKED — no measurements** | Definitions, harness, and analysis assets were installed. The recorded runner found no executable reviewed variant adapter. The previous five-run M12 result is a local simulated DKG/MASCOT/FROST/Besu pipeline and is not a B0–B3 comparison. Do not claim comparative overhead, performance advantage, or privacy-equivalent baselines. |
| M16 fresh remote repeats | **INCOMPLETE — 0/2 passed** | The December 11 attempt created a fresh session, then the launcher returned exit code 1. The runner preserved generated state and stopped without retry. No two successful fresh remote repeats were recorded. Do not reuse, reset, or clean up that session merely to obtain a PASS. |
| Historical M10 remote execution | **Historical single-run evidence only** | A previous three-VM M10 run was recorded as completing remote MASCOT and 2-of-3 FROST activity, but it used a development placeholder input-commitment root. It is not evidence for the later PBTA-in-v1 commitment-opening property and is not the M16 repeated experiment. |
| M17 focused adversarial regression | **PASS — December 12 local run** | Commit `1026d639c5c5660f69ee242afdd167393995f530`; evidence archive SHA-256 `daa15f73105fbea1f28142de55880f71671665cb3534681b445e7082f5aab7e1`. All seven runner checks passed: Cargo format, invalid individual signature-share rejection, one-signer-only threshold rejection, full Rust workspace, Foundry format, stale workflow-state rejection, and full Foundry suite. `FAILED_CHECKS=0`. |
| Earlier isolated DKG fault lab | **Mixed repeatability evidence** | One December 11 local run recorded an honest three-party DKG control and a P2-unavailable fail-closed case as PASS. A later attempt recorded the DKG fault-lab step as FAIL. Treat the demonstration as observed once, not as a repeatable availability result. Both runs used isolated local lab state on one host, not independent machines. |
| Remaining M17 operational faults | **NOT RUN / NOT PERFORMED** | Live TLS identity faults, bounded remote mid-protocol interruption, signer/nonce concurrency under deployed VM settings, nonce/share delivery crash boundaries, and actual anchor/database crash divergence were not demonstrated. Independent physical hosts and hardware TPMs were not used. |

### Evidence archive references

- M13 integrated research-completion archive: `~/.local/state/pbta/research-completion/20261211T205038Z/public/pbta-research-final-evidence.tar.gz`; recorded SHA-256 `049923ad78592279a9e1ab16ebd5d3341e9cc4b059bf36718a1a07b44d92a188`.
- M15/M16 closeout archive: `~/.local/state/pbta/m15-m18/20261211T211417Z/public/pbta-m15-m18-public-evidence.tar.gz`; recorded SHA-256 `6aaf719108eed0b28eb995f313f727e1664096e980e6f7ee4e617eb8cf3d506b`. Its status records M15 BLOCKED and M16 INCOMPLETE (0/2).
- M17 focused adversarial archive: `~/.local/state/pbta/m17-adversarial-closure/20261212T084129Z/pbta-m17-adversarial-closure-public.tar.gz`; recorded SHA-256 `daa15f73105fbea1f28142de55880f71671665cb3534681b445e7082f5aab7e1`.

The M13 and M15/M16 archives predate the M17 commit. Keep each archive tied to its own source revision and test run; do not combine them into one fictitious all-at-once test result.

## 3. M17 regression details and scope

### 3.1 Stale workflow state

`testRejectsStaleWorkflowState` advances workflow state through the production `_consumeAuthorization` helper using a test-only harness wrapper, then checks that a following authorization carrying the stale expected state version is rejected with `StaleWorkflowState(0, 1)`. It verifies the workflow remains at the advanced state and the next step is not marked executed. This is a regression test of the production state-consumption helper and stale-version guard. It is **not** a full second signed transaction submitted after an actual on-chain first-step transaction.

### 3.2 Invalid individual FROST signature share

`invalid_signature_share_rejection` constructs a valid DKG-derived 2-of-3 signing package, verifies that the unmodified two-share aggregate succeeds, mutates one participant's serialized share to a canonical zero scalar, and checks that aggregation returns `InvalidSignatureShare` identifying the offending participant. This establishes library-level rejection of the tested invalid share; it does not establish remote transport, malicious signer-host, or deployed distributed fault behavior.

### 3.3 One-signer-only rejection

`single_signer_only_rejection` checks that round two rejects a one-commitment signing package and aggregation rejects one share for the 2-of-3 group. This is FROST threshold behavior. It does not alter the separate fact that all three configured MASCOT parties are required before FROST signing begins.

## 4. Claim register — permitted and prohibited wording

| Claim area | Evidence-backed wording | Do not claim |
|---|---|---|
| Authorization binding | Canonical AuthorizationV1 fields are encoded and regression-tested across the Rust/Solidity implementation. | Formal proof of cross-language equivalence or a complete verification of all encodings. |
| PolicyV1 | The source implements the documented policy predicate; the reference tests and tested synthetic MASCOT cases passed in their recorded runs. | That MPC establishes the truth, freshness, or provenance of external facts supplied as private inputs. |
| PBTA-in-v1 | The tested local synthetic MASCOT run accepted the valid opening and rejected denied and post-manifest substituted-input cases. | Production-input assurance, a real-world truth oracle, or a remotely deployed end-to-end commitment-backed transaction. |
| Signer-local gate | The signer gate checks its local MPC result, authorization context, receipt state, and nonce lifecycle; the recorded regression tests cover named rejection/recheck cases. | A portable, independently authenticated receipt proof unless a separate proof format and verifier are implemented. |
| FROST | The implementation supports 2-of-3 FROST signing, and the M17 tests reject an invalid individual share and a one-share attempt. | End-to-end 2-of-3 availability. The configured three-party MASCOT gate still requires all three participants. |
| DKG agreement | The implementation uses synchronous all-roster, fail-closed transcript/descriptor agreement under the configured authenticated transport. | A formally proven Byzantine reliable-broadcast protocol or guaranteed DKG liveness. |
| Nonce/receipt persistence | Unit and integration tests cover persistence, duplicate prevention, rejection behavior, and database snapshot rollback detection under the tested anchor model. | Hardware-backed anti-rollback guarantees on the current single-host software-TPM deployment. |
| Solidity FROST verifier | Deterministic Rust reference and Foundry vectors pass in the recorded suite; the verifier uses the implemented `ecrecover` construction. | A formal proof or direct full-coordinate point-equality comparison. The implementation compares Keccak-derived 160-bit addresses and has a restricted public-key X-coordinate domain. |
| Workflow/replay | Foundry regression tests, including M17 stale-state coverage, exercise rejection and state-consumption guards. | A fresh deployed Besu transaction, durable target effect, or remote authorization-to-Besu linkage not backed by its own manifest/receipt. |
| Performance | The five-run M12 local simulated pipeline has descriptive measurements: mean wall time 38.36 s (sample SD 8.425 s) and mean gas 268,869.4 (sample SD 273.388). | B0–B3 comparative overhead, per-party cost, or a performance advantage. |

## 5. Threat model and trust assumptions

### Adversary capabilities considered

The coordinator and transaction submitter may be malicious: they may alter, replay, reorder, duplicate, delay, or drop public protocol messages and proposed authorization requests; substitute a chain, executor, action, workflow step/version, policy identifier, group/epoch, session, or expiry; and submit stale or previously consumed authorizations. A network attacker may observe, delay, drop, truncate, or corrupt traffic but is not assumed to possess an enrolled participant's TLS private key. A participant may be unavailable or may send malformed, stale, conflicting, or context-mismatched messages, or abort.

The prototype is designed to fail closed on the tested invalid or missing inputs. Fail-closed behavior does not guarantee liveness when a participant or network path is unavailable.

### Assets and boundaries

Assets include FROST shares and nonces; DKG material and group descriptors; TLS private keys and peer identities; private PolicyV1 inputs and salts; public input manifests and their root; signer-local receipts and nonce state; authorization digests; workflow state and replay mappings; executor allowlists; and target-contract state. Trust boundaries exist between the coordinator and signers, among signer processes, between each signer and its local storage/anchor, and between off-chain authorization and the on-chain executor.

### Required assumptions

1. Signer hosts, operating systems, signer binaries/configuration, local secret custody, database access controls, and enrolled TLS identities behave as configured.
2. The pinned MP-SPDZ/MASCOT implementation and runtime provide the assumed malicious-security-with-abort behavior. The experiment does not prove the implementation or runtime free of defects.
3. The FROST 2-of-3 security threshold assumes fewer than two signing shares are compromised and that participants follow the protocol's nonce requirements.
4. The Besu chain, executor address/code, policy identity, and deployment configuration match the authorization context being verified.
5. Rollback detection depends on the integrity and custody of the monotonic anchor and its host administration. Fake-anchor and software-TPM tests do not establish independent hardware-rooted monotonicity.
6. The policy evaluates supplied values. The commitment-opening check binds values to the committed manifest; it does not prove their real-world truth.

### Explicitly outside the demonstrated model

- Independent physical hosts, separate administrative domains, and hardware TPMs.
- Compromised hypervisors/host operating systems, stolen participant credentials, side-channel analysis, and supply-chain compromise.
- Liveness under malicious abort, network partition, or unavailable MPC parties.
- Formal Byzantine reliable broadcast for DKG transcript agreement.
- Formal verification of the Rust, Solidity, MP-SPDZ, or transport implementations.
- A complete remote MASCOT → FROST → durable Besu transaction/state-transition experiment using the PBTA-in-v1 root.
- Controlled B0–B3 comparative benchmarking.

## 6. Architecture limitations that must remain visible

- **MPC/FROST threshold split:** MASCOT is configured for three parties and requires all three to finish. FROST uses a 2-of-3 signing threshold only after the gate accepts. The overall service is not 2-of-3 available.
- **Single physical host:** P0/P1/P2 are three virtual machines on one physical Windows workstation. The TPMs are software emulators. The setup demonstrates separate guest processes and local state boundaries, not independent physical, hypervisor, or administrative trust domains.
- **DKG agreement:** transcript/descriptor acceptance is synchronous all-roster unanimity and fail-closed. It is not a formally proven Byzantine reliable-broadcast protocol.
- **MASCOT liveness:** the security model is with abort; a malicious or unavailable participant can stop completion.
- **FROST verifier:** the Solidity verifier uses `ecrecover`-based point arithmetic and compares Keccak-derived 160-bit addresses rather than directly comparing full curve-point coordinates. The public-key X-coordinate domain is restricted by the construction (`x != 0` and `x < group order`). Keep the collision-resistance/domain assumption explicit and obtain independent cryptographic review before production use.
- **Local receipts:** signer receipts and nonce state are participant-local persistence controls, not automatically portable cryptographic attestations.

## 7. Publication-safe summary

> PBTA is a prototype that binds workflow authorization context to a threshold signature and combines signer-local policy enforcement with a three-party MPC gate and an on-chain workflow executor. The implementation supports 2-of-3 FROST signing, while the configured MASCOT policy gate requires all three parties. A synthetic local MASCOT experiment accepted a valid PBTA-in-v1 commitment opening and rejected a policy-denied input and a post-manifest substituted input. The M17 Rust and Foundry regression suites passed, including tests for stale workflow state, invalid individual FROST share rejection, and one-signer-only rejection. The evaluated virtual machines share one physical workstation and use software TPMs; this does not establish independent host or hardware-rooted trust. Comparative B0–B3 benchmarks and repeated remote authorization-to-Besu experiments remain incomplete, and the DKG agreement mechanism is synchronous all-roster fail-closed unanimity rather than a formally proven Byzantine reliable-broadcast protocol.

## 8. Final milestone disposition

M18 is complete when the repository records this reconciliation, the referenced evidence archives and their checksums have been checked locally, and the M18 documentation diff passes `git diff --check`. M18 completion does **not** convert M15 or M16 into PASS and does not close the remaining operational threat-model gaps. Keep the M13, M15/M16, and M17 evidence archives unchanged and separately attributable.

**Recommended M18 commit:** `docs(research): reconcile final PBTA claims and evidence`
