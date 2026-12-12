# PBTA Claims and Evidence Register

**Evidence basis:** source inspection of snapshot `0a6856638b968b386dd0450f1ae805aeffd51202`, captured 2026-12-10 08:20:32 UTC, plus user-supplied live-checkout results at the same revision recorded in `IMPLEMENTATION-STATUS.md`. The live command output is reported by the repository operator and was not independently executed by this assistant.

This register distinguishes code presence from a test run and from an empirical result. A source file or test definition is not evidence that the test passed in the current deployment.

## Claim register

| Claim | Assumptions | Implementing component | Test / experiment present in source | Evidence available in this audit | Limitation / allowed wording |
|---|---|---|---|---|---|
| AuthorizationV1 fields are bound into the canonical digest | Canonical byte encoding and Keccak implementation are correct; Rust and Solidity use the same field order | `crates/pbta-types/src/{authorization,encoding,hash}.rs`; `contracts/src/PBTAAuthorization.sol`; executor reconstruction | Rust vectors and Solidity authorization/executor tests | User-supplied live run at the captured revision: Rust workspace passed; Foundry authorization/executor suites passed | Say the canonical digest implementation and regression suites pass at the recorded revision; this is not a formal proof of implementation equivalence. |
| The MPC program implements PolicyV1 range checks and decision semantics | MP-SPDZ/MASCOT executes the compiled program correctly; runtime/compiler match the approved policy ID | `mpc/Program/Source/pbta_policy.mpc`; `spec/policy.md`; `mpc/scripts/prepare-policy.sh` | Python reference truth-table tests; integrated three-party MASCOT acceptance/denial/substitution runner | User-supplied live Phase 1 Python reference suite passed 11/11; Phase 2 integrated MASCOT runner is prepared but has not yet been run | Claim reference-model semantics and source-level circuit implementation only until the integrated run passes. |
| MASCOT evaluates inputs privately and reveals only a per-party Boolean | Correct MP-SPDZ MASCOT protocol/configuration, party identity, transport, and local input custody | `pbta_policy.mpc`; `mpc_gate.rs`; `spec/m9-distributed-deployment.md` | Isolated synthetic SHA-256 feasibility probe; integrated policy test pending | User-supplied WSL output: pinned three-party MASCOT SHA-256 probe passed at MP-SPDZ `113c4e47dd94bca9ecab029d2f0abe649bea5c52` and Bristol circuit `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`, with `-Y`; the isolated probe reveals synthetic leaf hashes only | This verifies the isolated hash bit ordering/runtime path, not the complete policy circuit or distributed execution. Security/availability are with abort; do not claim guaranteed completion. |
| `PBTA-in-v1` byte encoding is specified and independently checked against the synthetic vector in Python and Rust | Keccak-256 context derivation and SHA-256 leaf/tree encoding follow the published fixed-width construction | `spec/encoding.md`; `spec/vectors/PBTA-in-v1.json`; `crates/pbta-types/src/input_commitment.rs`; `mpc/tests/test_input_commitment_vectors.py` | Shared Rust and Python known-answer tests | User-supplied live Phase 1 WSL results: 6 Rust commitment tests passed within the 68-test Rust workspace; 6 Python vector tests passed within the 17-test Python suite | Claim encoding/vector conformance at the recorded source revision. This does not establish the MPC security relation. |
| Evaluated private values open to `input_commitment_root` | Every signer validates the public ordered leaf manifest; MASCOT recomputes each leaf from the same secret values used by PolicyV1 and compares inside MPC; signer checks map player IDs to the canonical DKG roster | Phase 2 source candidate: PolicyV1 secret leaf recomputation, signer manifest/root and local-opening checks, canonical roster binding, receipt-context binding, and a three-case integrated test script | User-supplied isolated SHA-256 MASCOT probe passed; Phase 2 Rust and integrated MASCOT test have not yet run in the live checkout | **Do not claim yet.** Source-level implementation is prepared, but the valid/denied/substituted-input MASCOT outcomes and signer/receipt adversarial tests must pass before claiming the property. |
| A signer releases a FROST share only after local authorization acceptance | Signer process, gate configuration, receipt key/database, MPC execution, and private input are controlled by the signer | `authorization_gate.rs`; `mpc_gate.rs`; persistent signing functions | Receipt reuse, denied/pending state, wrong party, context substitution, and round-two recheck tests | User-supplied live Rust run: signer unit and authorization-gate integration tests passed as part of 62 Rust tests | Describe the intended signer-local enforcement and tested cases. Avoid claiming an authenticated portable proof: receipt is local state. |
| FROST signing is 2-of-3 | DKG group descriptor is a genuine 2-of-3 group; both shares correspond to correct participants and same digest | `distributed_frost_signer.rs`; `nonce_store.rs`; FROST crate integration | DKG two-of-three unit test, FROST roundtrip integration test, persistent signing tests | User-supplied live Rust run: relevant DKG, FROST, and persistent-signing tests passed within the 62-test workspace result | Say the implementation supports 2-of-3 signing. Do not say the entire service is available with any two parties: all three MPC parties must finish. |
| DKG participants agree on a common transcript/descriptor | Authenticated TLS identities and all-roster synchronous execution; static corruption assumptions | `dkg.rs`; `peer_transport.rs`; `spec/m9-distributed-deployment.md` | Frame validation, transcript unanimity/equivocation, descriptor checks | User-supplied live Rust run: DKG and peer-transport tests passed within the 62-test workspace result | The mechanism is fail-closed all-roster unanimity, not a formally analyzed Byzantine reliable-broadcast protocol. |
| Nonces are persisted and not intentionally reused | SQLite integrity, local encryption key custody, anchor integrity, correct crash handling | `nonce_store.rs`; persistent signing functions | Reopen, duplicate session, pending/consumed state, and rollback tests | User-supplied live Rust run: nonce persistence/uniqueness and fake-anchor rollback tests passed within the 62-test workspace result | State the implemented persistence/consumption policy and its tested cases. Never restore nonce state after uncertainty. |
| SQLite rollback is detected by a monotonic anchor | Anchor cannot be reset/rewritten by the attacker; host/TPM administration and local key custody are trusted | `tpm_anchor.rs`; receipt/nonce/DKG anchor adapters | Fake-anchor rollback/tamper tests; software TPM smoke examples | User-supplied live Rust run: fake-anchor and restored-database rollback tests passed; no physical TPM or live VM TPM test was included | Limit claim to detection under anchor assumptions. Current described deployment uses software TPMs on one workstation. |
| Contract rejects invalid/replayed execution and advances workflow exactly once | Correct chain/executor deployment and FROST verifier; action/workflow proof matches signed authorization | `PBTAExecutor.sol`; `PBTAWorkflow.sol`; local Besu scripts | Foundry executor/workflow tests plus `deploy-and-test-anchored-m9.mjs` assertions | User-supplied live Foundry run: 54 executor and 14 workflow tests passed. The live Besu integration script itself was not run in the supplied output. | Say contract-level regression tests pass at the recorded revision; do not report a fresh deployed transaction without its raw receipt and manifest. |
| Remote three-VM authorization is continuously linked to Besu | Three separate guest processes, encrypted/authenticated MASCOT transport, common digest, signer-local acceptance, FROST shares, exact fixture, and Besu state validation | Distributed signer example + remote M9.2 deployment pieces + Besu integration | Remote signer example can emit fixture; local anchored Besu script uses local runners | No continuous remote run artifact in supplied bundle | **Not established.** Do not conflate remote signer code with local anchored Besu execution. |
| The Solidity verifier is compatible with Rust FROST(secp256k1, SHA-256) | Exact RFC 9591 ciphersuite, RFC 9380 XMD, canonical point/scalar serialization, and `ecrecover` constraints | `contracts/src/FROSTVerifier.sol`; Rust FROST crate | Rust reference vector, RFC XMD/challenge vectors, point arithmetic tests, malformed point/scalar tests | User-supplied live Foundry run: all 16 FROSTVerifier test functions passed; Rust FROST integration test also passed | State deterministic-vector coverage passes at the recorded revision, not a complete differential or formal equivalence proof. |
| The `ecrecover` Schnorr equation check is exact | `ecrecover` returns the intended point for restricted `PK.x`, scalar ranges are correct, and address-hash equality is sufficient | `FROSTVerifier._ecmulmuladd`, `_pointAddress`, `_verifyPointEquation` | Arithmetic vectors for independent points and `2G`; zero challenge cases | Source/tests inspected | It compares 160-bit Keccak-derived Ethereum addresses, not full point coordinates. Document the induced hash-collision assumption and restricted X-coordinate domain. |
| PBTA has measured lower overhead than baselines | Same semantics, signing/execution path, network/hardware, setup treatment, and adequate controlled repetitions | No B0–B3 harness identified | Current Besu benchmarks repeat one local pipeline and capture full-process wall/CPU/RSS plus gas | Script source inspected; no raw CSV included | **Do not claim comparative overhead or performance advantage.** Existing metrics are not per-stage/per-party and include setup. |
| PBTA has end-to-end 2-of-3 availability | A request can complete policy evaluation and authorization with any threshold-sized subset | Current design requires all MPC participants for MASCOT | No two-party MPC completion experiment | Source/config requires party_count=3 and each local gate | **Do not claim.** FROST threshold does not lower the MPC participant requirement. |

## Live-checkout regression and MASCOT feasibility evidence (user-supplied)

At source revision `0a6856638b968b386dd0450f1ae805aeffd51202`, the pre-Phase1
baseline reported 62 Rust tests, 11 Python PolicyV1 reference tests, and 102
Foundry tests passing (175 total; zero failures). This is a historical baseline,
not the same suite/revision as the Phase1 evidence below.

After applying the corrected Phase1 patch in WSL, the operator reported:

- Rust workspace: 68 passed, 0 failed.
- Python suite: 17 passed, 0 failed (6 PBTA-in-v1 vector tests plus 11
  PolicyV1 reference tests).
- Rust formatting and `cargo fmt --all -- --check`: passed after formatting the
  new public exports.
- Shell/Node syntax checks from the earlier baseline remained passed; the Phase1
  MASCOT probe script syntax check passed.
- Exact MP-SPDZ commit:
  `113c4e47dd94bca9ecab029d2f0abe649bea5c52`.
- Exact `Programs/Circuits` commit:
  `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`.
- Isolated synthetic three-party MASCOT SHA-256 probe: **PASS**, with
  `-P 170141183460469231731687303715884105727 -E mascot -Y` and security
  parameter 40. The compiler reported 148,500 bit triples, 9,723 VM rounds,
  0.07545 MB online communication, and 45.187 MB offline communication.

This MASCOT result is only an isolated leaf-hash bit-order/runtime feasibility
experiment. It did not run the integrated PolicyV1 authorization-root equality,
private-input substitution, signer receipt tests, or remote VM path.

The Phase2 integration patch is a source candidate prepared against the Phase1
working tree. It has not yet been applied to or tested in the operator's live
checkout. Assistant-side checks on the Phase 2 source copy report 23 Python unit tests
passed, shell syntax checks passed, Python compilation passed, and static
parsing of the `.mpc` source and shared JSON vector passed. Rust compiler
and live MP-SPDZ execution are not available in that local packaging
environment; the operator must run both after applying the patch.

## Specific verifier caveats

1. `FROSTVerifier.verify` checks that public key and commitment points are on secp256k1 and that `z < GROUP_ORDER`.
2. It rejects a public key with `x == 0` or `x >= GROUP_ORDER`, because the `ecrecover` construction uses the public-key X coordinate as the ECDSA `r` argument.
3. `_ecmulmuladd` computes the point expression through `ecrecover`; `_pointAddress` hashes the point coordinates and truncates to 160 bits. Equality therefore depends on equality of the derived addresses, not a direct 256-bit coordinate comparison.
4. The tests cover one Rust reference signature and selected RFC/point edge cases. The broader invalid encodings, truncated input, wrong group, exceptional recovery, and cross-language randomized differential matrix remains to be added.

## DKG / availability wording

The DKG spec explicitly describes transcript/descriptor agreement as synchronous all-roster fail-closed unanimity. This is not a proof of Byzantine reliable broadcast. Likewise, three-party MASCOT requires all configured computing parties to finish. The two-of-three FROST threshold applies only to signature-share generation after the local authorization gate has accepted.

## Proposed manuscript language for the current implementation scope

The following is the strongest safe wording supported by source inspection. It describes the implementation boundary; it is not a claim that the remote experiment was completed in this audit.

> Each participant runs its assigned MP-SPDZ/MASCOT party over that participant's private PolicyV1 inputs. The authorization includes an `input_commitment_root`; each signer validates the ordered public leaf manifest and its local DKG-roster position, while the PolicyV1 circuit recomputes each leaf from the same secret variables used for policy evaluation and compares it with the public manifest. This source-level opening check has been exercised only by an isolated SHA-256 feasibility probe so far; precommitted-input consistency is not claimed until the integrated valid/denied/substitution experiment and signer/receipt adversarial tests pass. A signer releases its FROST share only after its local MPC process exits successfully, the local output is bound to the expected authorization context, and signer-local receipt and nonce-state checks succeed. The policy decision applies to the values supplied by the parties and does not establish the truth of external facts. All three MPC parties are required for the configured gate, although FROST signing uses a two-of-three threshold.

For deployment limitations:

> The evaluated deployment uses three Ubuntu virtual machines hosted on one physical workstation and software TPM emulators. It demonstrates separate guest processes and local state/key separation under the tested configuration, but does not establish independent physical hosts, independent administrative domains, hypervisor isolation, or hardware-backed monotonicity. The DKG's all-participant transcript agreement is fail-closed unanimity rather than a formally proven Byzantine reliable-broadcast protocol. MASCOT provides security with abort and does not guarantee liveness against a malicious or unavailable participant.

Do not include an experimental performance comparison, a remotely linked Besu success claim, or a PBTA-in-v1 consistency claim until their respective artifacts exist and the required experiments have been run.

## Evidence still required before paper-facing claims

- Fresh compiled MP-SPDZ/MASCOT regression output tied to the recorded source and MP-SPDZ revisions. The Rust, Foundry, and Python test suites and syntax checks have now been reported passing at the recorded repository revision; no compiled MPC run was included.
- Integrated three-party MASCOT valid/denied/substituted-input outcomes, compiled/reference fixture comparisons, and signer/receipt adversarial outcomes for the Phase2 source candidate.
- A single remote P0/P1/P2 run manifest linking one authorization digest from MPC request through local gate receipts, signing package, aggregate verification, Besu transaction/receipt, exact target effect, workflow-state update, and replay rejection.
- B0/B1/B2/B3 controlled baseline configs and raw per-run/per-stage/per-party observations, including failures and warmups.
- Adversarial/recovery experiment ledger with attacker capability, modified object/fault, rejecting component, state effect, and recovery classification.
- Rust/Solidity FROST differential vectors for malformed/truncated signatures, wrong group/message, scalar and point edge cases, and challenge-calculation consistency.
- Sanitized experiment results and manuscript cross-references. No manuscript or raw results file was present in the supplied ZIP.


## Phase 2 live validation checkpoint — 2026-12-10

The operator's first integrated MASCOT run compiled and executed the valid
fixture but returned `accepted=0` instead of `accepted=1`. The valid, denied,
and substituted-input acceptance criteria therefore remain unmet. The Rust
workspace reported 47 passed and one failed due to a unit test that modified
both copies of the content ID consistently; the test is corrected to alter
one field at a time. Python reported 23 passed. The one MASCOT run reported
40.8176 seconds, 2,721.19 MB sent by party 0 and 8,152.38 MB globally. These
are a single observed run and must not be presented as comparative results.
A SHA-256 bit-order correction has been prepared but not yet validated by a
fresh integrated MASCOT execution. Consequently, the central
precommitted-input consistency claim remains **not established**.

<!-- PBTA-M15-M18-RECONCILIATION -->

## M15–M18 evidence checkpoint

Detailed, sanitized run-level results and limitations are retained in the M15–M18 public evidence archive.

```text
check	status	detail
m15-benchmark-definitions	PASS	identical file already present: /home/surya/Code/pbta/research/benchmarks/B0-B3-BENCHMARK-DEFINITIONS.md
m15-benchmark-harness	PASS	identical file already present: /home/surya/Code/pbta/research/benchmarks/run-b0-b3-controlled.py
m15-benchmark-analysis	PASS	identical file already present: /home/surya/Code/pbta/research/benchmarks/analyze-b0-b3.py
package-static-validation	PASS	all bundled shell and Python files passed syntax/compile checks
m15-b0-b3	BLOCKED	definitions and harness installed; actual measurement disabled; set PBTA_M15_RUN_BENCHMARKS=YES after reviewing and implementing the variant adapter
m16-remote-repeats	INCOMPLETE	0/2 passed; exit=1; preserve all launched session state; do not retry failed sessions
m17-local-dkg-fault	FAIL	isolated DKG fault tests incomplete; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-local-dkg-fault.log; preserve private lab state
m17-rust-peer_transport	PASS	5 matching tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-peer_transport.log
m17-rust-nonce	PASS	15 matching tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-nonce.log
m17-rust-receipt	PASS	7 matching tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-receipt.log
m17-rust-authorization_gate	SKIP	no matching tests found; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-authorization_gate.log
m17-rust-dkg	PASS	12 matching tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-dkg.log
m17-rust-anchor	PASS	7 matching tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-anchor.log
m17-rust-frost	PASS	2 matching tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-cargo-frost.log
m17-forge-FROSTVerifier	PASS	16 tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-forge-FROSTVerifier.log
m17-forge-PBTAExecutor	PASS	54 tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-forge-PBTAExecutor.log
m17-forge-PBTAWorkflow	PASS	14 tests; log=/home/surya/.local/state/pbta/m15-m18/20261211T211417Z/public/logs/m17-forge-PBTAWorkflow.log
m17-live-tls-identity	NOT_RUN	no disposable remote TLS identity-fault fixture provided; existing VM identity files were not modified
m17-remote-interruption	NOT_RUN	no controlled mid-protocol remote interruption fixture; signers were not stopped or restarted
m17-concurrent-nonce-consumption	NOT_RUN	requires a dedicated isolated signer/nonce database concurrency harness; operational nonce databases were not opened
m17-nonce-share-crash-boundaries	NOT_RUN	requires instrumented disposable signer storage; live receipt/nonce state was not modified
m17-anchor-db-crash-boundary	NOT_RUN	requires a disposable TPM/anchor plus DB crash-injection fixture; live VM TPM indexes/databases were not touched
```

Research claim boundaries: B0 is an overhead reference, not security-equivalent; B1 discloses participant policy values to a designated evaluator; B2 runs three-party MASCOT without the in-circuit opening relation; B3 adds PBTA-in-v1 in-MPC opening verification. M16 read-only executor calls do not prove durable Besu state advancement. The system still requires all three MPC parties, uses 2-of-3 only for FROST, and the three current VMs share one physical host with software TPMs. DKG unanimity is not formal Byzantine reliable broadcast. Do not claim physical-host independence, hardware-backed rollback protection, or end-to-end 2-of-3 availability.

<!-- PBTA-M18-FINAL-RECONCILIATION-20261212 -->

## M18 final reconciliation — 2026-12-12

This section is the latest claim/evidence checkpoint and supersedes earlier pending statements where later dated evidence is recorded. Historical entries remain in place to preserve their original audit history.

- **PBTA-in-v1 / MASCOT:** the December 11 local synthetic three-party run passed all three cases: valid committed opening `accepted=1`, denied policy `accepted=0`, and post-manifest substituted input `accepted=0`. This binds the tested synthetic inputs to the commitment construction; it does not prove external input truth or a remote Besu execution.
- **M15:** B0–B3 comparative measurements remain BLOCKED because no reviewed executable variant adapter was available. The five-run M12 local simulated pipeline is descriptive only and is not a B0–B3 comparison.
- **M16:** fresh remote repeats remain INCOMPLETE (0/2 passed); the December 11 launcher failed after creating a fresh session and preserved state. No session reuse or reset is authorized by this evidence record.
- **M17:** commit `1026d639c5c5660f69ee242afdd167393995f530` passed all seven recorded validation checks on December 12, including stale workflow-state, invalid individual FROST share, and one-signer-only rejection tests, the full Rust workspace, and full Foundry suite.
- **Availability and trust:** the configured MASCOT gate requires all three parties; the 2-of-3 threshold applies only to FROST. The three VMs share one physical workstation and use software TPMs. DKG agreement is synchronous all-roster fail-closed unanimity, not formally proven Byzantine reliable broadcast.
- **Remaining operational gaps:** live TLS identity faults, remote mid-protocol interruption, deployed multi-VM signer concurrency, nonce/share crash boundaries, anchor/database crash divergence, independent physical hosts, and hardware TPM evaluation remain unperformed or not established. One isolated DKG fault-lab run passed and a later attempt failed; treat repeatability as unresolved.

See `research/M18-RESEARCH-CLOSEOUT.md` and `research/M18-EVIDENCE-LEDGER.tsv` for the complete claim matrix, threat model, artifact hashes, and publication-safe wording.
