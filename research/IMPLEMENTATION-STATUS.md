# PBTA Implementation Status

**Audit type:** targeted continuation audit plus user-supplied live-checkout regression results
**Snapshot captured:** 2026-12-10 08:20:32 UTC
**Captured repository:** `/home/surya/Code/pbta`
**Captured branch:** `master`
**Captured HEAD:** `0a6856638b968b386dd0450f1ae805aeffd51202`
**Last captured commit:** `0a68566 fix(mpc): mark DKG party runner executable`

> This record describes the supplied ZIP snapshot. The ZIP does not contain `.git`, the MP-SPDZ vendor checkout, VM state, the live Besu network, research result artifacts, or a manuscript. Its captured Git status is historical metadata, not a statement about the live working tree after 2026-12-10 08:20 UTC.


## Verified continuation checkpoint — 2026-12-10

The repository operator subsequently applied the corrected PBTA-in-v1 Phase 1
patch in the live WSL checkout. The source revision remained
`0a6856638b968b386dd0450f1ae805aeffd51202`; the work is uncommitted and the
previous unrelated working-tree entries remain preserved.

### User-supplied WSL validation

- Rust workspace after Phase 1: **68 passed, 0 failed** (43 signer library,
  8 authorization-gate integration, 1 FROST roundtrip, 16 types tests).
- Python after Phase 1: **17 passed, 0 failed** (6 PBTA-in-v1 vector tests and
  11 PolicyV1 reference tests).
- `rustfmt` on the Phase 1 type module and `cargo fmt --all -- --check` passed
  after the operator corrected the one formatting diff.
- The pinned MP-SPDZ circuit submodule was initialized at
  `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`; the MP-SPDZ checkout is
  `113c4e47dd94bca9ecab029d2f0abe649bea5c52`.
- The isolated, synthetic-only three-party MASCOT SHA-256 probe **passed**.
  It used `-P 170141183460469231731687303715884105727 -E mascot -Y`,
  with security parameter 40. The reported compiler estimate was 148,500 bit
  triples, 9,723 VM rounds, 0.07545 MB online communication, and 45.187 MB
  offline communication. This verifies the probe's SHA-256 bit ordering and
  execution path only; it does not validate the integrated PolicyV1 relation.

The initial pre-Phase1 baseline was separately reported as 175 passing tests:
62 Rust, 11 Python, and 102 Foundry. Do not combine that result with the
Phase1 Rust/Python totals as if one identical test suite ran at one revision.

### Phase 2 source integration candidate

The applied Phase 2 source contains the commitment-opening integration; its
first live MASCOT run rejected the valid fixture, so it remains a candidate
until the bit-order correction passes all three cases. The integration does:

- PolicyV1 consumes the original three private policy values plus four
  big-endian `uint64` salt limbs.
- The same secret arithmetic variables used by PolicyV1 are converted to
  secret bits, serialized according to `PBTA-in-v1`, SHA-256 hashed in MASCOT,
  and compared with the public ordered leaf manifest without revealing the
  digest.
- Each signer validates the manifest root, local leaf opening, and local
  FROST-identifier-to-roster-position mapping before durable receipt
  reservation. The receipt context binds the local values, salt hash, roster,
  and complete ordered manifest.
- The public compile configuration is content-addressed by SHA-256. A short
  configuration ID is passed to MP-SPDZ rather than the full leaf list, because
  MP-SPDZ appends positional arguments to compiled program filenames.
- The policy identity binds the policy/encoding specs, MPC source, exact
  MP-SPDZ commit, exact Bristol circuit submodule commit, and compiler/build
  configuration.
- Operational signer input is read from a mode-0600 file in a mode-0700
  directory; child compiler/MASCOT processes do not inherit the private input
  file path or legacy secret-value environment variables.

The Phase 2 patch **has been applied to the operator's live WSL checkout**.
The operator reported `cargo fmt --all -- --check` passing, the Rust workspace
at 47 passed / 1 failed, and the Python suite at 23 passed. The Rust failure
was isolated to a test that coherently renamed both the `config_id` line and
the matching `program_name` suffix; the correction now changes one field at a
time. The integrated MASCOT valid case compiled and ran but returned
`accepted=0` instead of `accepted=1`. Static inspection identifies a likely
SHA-256 digest bit-order mismatch in the secret comparison helper; a correction
reverses the expected digest bit list. The correction still requires a fresh
MASCOT run. The full three-case test and signer adversarial tests remain
mandatory; committed-input consistency is **not validated**.

### Current unresolved items

1. Run the integrated MASCOT policy test (valid, policy denied, and actual
   post-manifest private-input substitution) on the pinned WSL build.
2. Run the Phase 2 Rust workspace tests, formatting, and signer gate tests.
3. Compare representative compiled MASCOT outcomes with the reference model.
4. Extend the remote signer orchestration so a single authorization digest is
   linked through all three remote local gates, FROST aggregation, Besu target
   effect, workflow advancement, and replay rejection.
5. Implement B0–B3 controlled comparisons, per-stage/per-party measurements,
   recovery experiments, and paper-facing claim alignment.

### Next exact command batch (after applying the Phase 2 corrections)

```bash
cd ~/Code/pbta
set -euo pipefail
rustfmt --edition 2021 \
  crates/pbta-signer/src/authorization_gate.rs \
  crates/pbta-signer/src/mpc_gate.rs \
  crates/pbta-signer/examples/distributed_frost_signer.rs \
  crates/pbta-signer/examples/mpc_gate_local_demo.rs \
  crates/pbta-signer/examples/mpc_besu_e2e_fixture.rs
cargo fmt --all -- --check
cargo test --workspace --locked
python3 -m unittest discover -s mpc/tests -p 'test_*.py' -v
bash -n mpc/scripts/derive-policy-id.sh
bash -n mpc/scripts/prepare-policy.sh
bash -n mpc/scripts/test-input-commitment-policy.sh
bash mpc/scripts/test-input-commitment-policy.sh \
  "$PWD/mpc/vendor/MP-SPDZ"
```

Do not stage or commit until the new diff and all test outputs have been
reviewed. Do not clear TPM, receipt, nonce, or participant state.

## 1. Current assessment

The project has a substantial authorization, MPC, signer, DKG, FROST, rollback-state, and local Besu implementation. It is not yet supported as a complete PBTA research evaluation. The Phase 2 source candidate now includes the intended committed-input relation: each signer checks the public manifest against the signed root and its own opening, while the PolicyV1 MASCOT source recomputes every leaf from the same secret variables consumed by the policy and compares it to the public manifest. However, the integrated circuit, signer receipt path, and adversarial substitution behavior have not yet been compiled and exercised in the operator's live WSL checkout. The security property therefore remains **unvalidated**; source presence is not evidence that a malicious substitution is rejected in the deployed execution path.

## 2. Implemented components found in source

- `AuthorizationV1`, Rust encoding/hash code, and Solidity authorization reconstruction are present.
- `mpc/Program/Source/pbta_policy.mpc` implements bounded capacity, compliance, and risk evaluation with full-field input decomposition and local Boolean output.
- `mpc/scripts/prepare-policy.sh` derives/checks the policy identity and compiles a context-specific program.
- `crates/pbta-signer/src/mpc_gate.rs` implements a signer-local MP-SPDZ process gate, per-party output/context validation, durable local receipts, and optional monotonic-anchor integration.
- `crates/pbta-signer/src/authorization_gate.rs`, `nonce_store.rs`, and the persistent signing functions bind the FROST signing session to the authorization digest and persist nonce state before share release.
- Distributed DKG, participant-local encrypted key packages, TLS peer transport, transcript/descriptor agreement, and a remote signer example are present.
- `crates/pbta-signer/examples/distributed_frost_signer.rs` supports independent participant processes, signer-local MASCOT gates, a 2-of-3 FROST signing flow, and optional public fixture output.
- Solidity executor/workflow code and FROST verification code are present.
- `besu/scripts/deploy-and-test-anchored-m9.mjs` contains a local anchored DKG/MPC/FROST-to-Besu integration path with target-effect, caller, workflow-state, and replay assertions.
- M9.2 deployment documentation describes remote three-VM DKG and explicitly excludes remote MASCOT, FROST signing, and Besu execution from that milestone.

## 3. Missing or incomplete requirements

### A. Committed-input consistency

**Specified and implemented as a source-level candidate; integrated validation remains open.** `spec/encoding.md`, the Rust reference implementation, and `spec/vectors/PBTA-in-v1.json` define the canonical leaf, padding, positional Merkle-node, and final-root encodings. The Phase 2 source candidate extends the MASCOT private input from three policy values to those same values plus four salt limbs. Inside the PolicyV1 circuit it recomputes each party leaf from the same secret values subsequently used by the policy and compares the secret digest with the public ordered manifest leaf.

Each signer in the Phase 2 source candidate independently reconstructs the public manifest root against the root in AuthorizationV1, checks that its local private input/salt opens the leaf at its locally verified DKG roster position, and binds the roster, values, salt hash, and full manifest into its durable receipt context before invoking MASCOT. The host-side check is defense in depth; only the in-MPC equality check can reject a substitution after local preflight.

The operator's isolated synthetic MASCOT SHA-256 probe subsequently passed on the exact MP-SPDZ and Bristol circuit revisions recorded above. This does **not** validate the complete PolicyV1 circuit, actual-input substitution rejection, signer receipt behavior, or production inputs. The Phase 2 source integration is supplied as a patch but has not yet been applied to or compiled in the user's live checkout. The integrated three-case MASCOT experiment and Rust adversarial tests remain mandatory before claiming precommitted-input consistency.

### B. Remote distributed authorization-to-Besu linkage

**Implementation pieces exist; the required continuous remote experiment is not established.** The remote signer example and the local anchored Besu script are separate paths. The anchored Besu script invokes local DKG/signing runners; it is not evidence that P0/P1/P2 on the three VM guests completed remote MASCOT and FROST before the same signature was submitted to Besu.

The remote signer example writes a public signature fixture, but the supplied `deploy-and-test-anchored-m9.mjs` does not consume a fixture created by an independently run remote three-VM session; it creates its own local run. A continuous experiment must link one digest through all three local gate outcomes, signer requests, aggregate verification, Besu submission, contract reconstruction, and replay rejection.

The remote signer example also uses a development placeholder input root unless `PBTA_INPUT_COMMITMENT_ROOT` is set. The local MPC/Besu fixture contains its own placeholder root. These are not valid precommitted-input experiments.

### C. Comparative evaluation

**Not implemented in the supplied benchmark scripts.** The available M10/M12 scripts repeatedly run the local simulated-DKG, local three-party MASCOT, 2-of-3 FROST, fresh-contract-deployment, and Besu transaction pipeline. They collect overall process wall time, user/system CPU time, max RSS reported by GNU time for the invoked runner command (not per-party), and receipt gas. They do not implement B0–B3, controlled equivalent baselines, per-party resource measurement, or isolated stage timings.

### D. Per-stage instrumentation

**Incomplete.** Current benchmark rows do not separately capture DKG, deployment, preprocessing, MPC gate, FROST round one, FROST round two, aggregation, submission-to-receipt, application-state update, and recovery. Host process CPU/RSS is not per-party CPU/memory, and full-pipeline wall time must not be relabeled as authorization latency.

### E. Security and recovery experiments

**Partial unit-test coverage is present; the requested experiment matrix is not complete or freshly validated here.** Existing tests cover signer identity mismatch, receipt reuse/substitution, interrupted and denied MPC attempts, policy/domain/action/group/epoch mismatches, FROST message and commitment substitution, nonce persistence/uniqueness, rollback-journal tampering, peer-frame validation, and unanimous transcript voting. The supplied files do not establish all requested adversarial cases, notably actual MPC-input versus commitment substitution, malicious coordinator approval injection across the deployed path, live network certificate/peer failures, bounded remote participant interruption, concurrent nonce-consumption under the intended deployed configuration, and failure between anchor advancement and database commit on the actual VM TPM instances.

### F. FROST verifier/protocol review

**Partial implementation and deterministic tests exist.** `FROSTVerifier.t.sol` contains a Rust reference signature vector, challenge/XMD vectors, malformed point/scalar cases, modified-message rejection, ecrecover arithmetic checks, and special challenge-zero cases. The requested broader differential suite is not present in the supplied tests. The verifier compares addresses derived from point coordinates (the low 160 bits of Keccak-256), rather than comparing full point coordinates; the exact collision-resistance assumption and the restricted public-key X-coordinate domain must be documented.

The DKG specification explicitly characterizes unanimous transcript/descriptor agreement as fail-closed unanimity, not a formally analyzed Byzantine reliable-broadcast protocol. The system requires all three MPC participants to finish the gate even though only two FROST signers are needed. Therefore 2-of-3 signing must not be described as 2-of-3 end-to-end availability.

## 4. Validation performed during the initial snapshot audit

These checks were performed against the extracted source snapshot, not the user's live Git checkout.

| Command | Result |
|---|---|
| `python3 -m unittest discover -s mpc/tests -p 'test_*.py' -v` | PASS, 11 tests |
| `bash -n` on all 31 supplied `.sh` files | PASS, 0 syntax failures |
| `node --check` on all 3 supplied `.mjs` files | PASS, 0 syntax failures |
| `python3 -m py_compile mpc/scripts/stage-inputs.py mpc/tests/test_policy_vectors.py` | PASS |
| `cargo test --workspace --locked --offline` | NOT RUN: `cargo` is unavailable in this execution environment (`command not found`) |
| Foundry tests | NOT RUN: `forge` is unavailable |
| MP-SPDZ compiled MASCOT integration | NOT RUN: vendor checkout/binaries are not included in the ZIP |
| Three-VM remote DKG/MPC/FROST/Besu experiment | NOT RUN: live VMs, keys, TPM state, and network are not accessible from this audit |

At the time of the initial snapshot audit, the previously reported total of 175 tests was not reproduced from that extracted copy. The live-checkout result supplied subsequently is recorded below. No raw experiment result document or manuscript was included in the supplied ZIP.

## 4A. PBTA-in-v1 specification and feasibility-probe package (2026-12-10)

The latest user-supplied live inventory confirms the source revision remains `0a6856638b968b386dd0450f1ae805aeffd51202` and preserves the previously reported modified `contracts/lib/forge-std` submodule and untracked benchmark/backup files. It also confirms the pinned MP-SPDZ checkout commit `113c4e47dd94bca9ecab029d2f0abe649bea5c52`; the local vendor checkout contains untracked `.pbta-policy-compile.lock` and `Programs/Source/pbta_policy.mpc`, which must be preserved.

The selected construction is deliberately split at the security boundary:

1. Each signer independently hashes the public, canonical ordered leaf-hash manifest into `input_commitment_root` and compares it with the root in the authorization.
2. The actual MPC circuit must recompute each leaf from the exact secret `capacity`, `compliant`, `risk`, and salt values subsequently used in PolicyV1, then compare that digest with the corresponding public leaf hash inside MASCOT.

This avoids spending MPC work on public Merkle internal nodes while still preventing a valid host-side opening followed by substitution of the actual MPC input. The Phase 2 source candidate now implements the in-MPC equality check; it remains to be compiled and exercised against the pinned MASCOT runtime.

The operator subsequently ran the isolated three-party MASCOT SHA-256 probe on the exact pinned MP-SPDZ and Bristol commits; it passed. This confirms the leaf-hash bit ordering and runtime path only. Assistant-side validation of the later Phase 2 source copy reports 23 Python tests passing, shell syntax checks passing, Python compilation passing, and static parsing of the `.mpc` source and shared JSON vector passing. Rust compilation/formatting are not available in this execution environment because `cargo`, `rustc`, and `rustfmt` are not installed. The integrated PolicyV1 MASCOT execution, signer receipt tests, and actual-input-substitution test remain unverified. The policy specification is included in the repository's policy-ID hash input; do not reuse an earlier derived `policy_id`. Derive the approved policy identity from the final circuit and build flags after source review.

## 5. Captured working-tree state to preserve

The snapshot's `metadata/git-state.txt` reports:

- Modified submodule path: `contracts/lib/forge-std` (submodule commit `f3dae6e6ee381f25eb6a246f7da9b85c91a68219`).
- Untracked root-level `benchmark-m10-besu.sh` and `capture-m10-evaluation.sh`.
- Untracked `besu/scripts/benchmark-m10-besu.sh` and `besu/scripts/benchmark-m10-besu-m12-pack.sh`.
- Untracked `besu/.env.backup.20261206T114700Z`.

The ZIP includes the two `besu/scripts/benchmark-*` files but does not include the two root-level scripts or the environment backup. Preserve all of these in the live repository; do not stage broadly or overwrite them.

## 6. Security assumptions and known limitations

- All three MPC parties are required for the MASCOT gate to finish; MASCOT security is with abort, not guaranteed completion.
- The signer examples use trusted local configuration and local private inputs. The full remote deployment must prove that these are not coordinator-controlled.
- The remote signer sample constructs public action/authorization fields from environment variables. Before signing in the research deployment, active chain ID, executor, group/epoch, action, expiry, and current workflow/state version must be independently checked against trusted local configuration and the target chain.
- DKG transcript agreement is synchronous all-roster fail-closed agreement, not formally proven Byzantine reliable broadcast.
- The supplied deployment topology uses three VMs on one physical workstation. Separate guest filesystems and software TPM instances do not establish physical host, hypervisor, or administrative independence.
- TPM owner-hierarchy access and software TPM state are development controls, not production hardware-rooted rollback guarantees.
- MPC evaluates supplied private values; it does not prove their real-world truth.
- MP-SPDZ is treated as a research/benchmarking framework requiring independent review before critical production use.
- The FROST Solidity verifier is a research prototype and contains an ecrecover-based point arithmetic construction with address-hash equality.

## 7. Files changed in this continuation package

- `crates/pbta-types/src/input_commitment.rs` — canonical Rust reference encoding, root construction, and known-answer tests.
- `crates/pbta-types/src/lib.rs`, `crates/pbta-types/Cargo.toml`, and `Cargo.lock` — module export and pinned SHA-256 dependency.
- `spec/encoding.md` — canonical PBTA-in-v1 byte-level format and required MPC boundary.
- `spec/policy.md` — updated limitation; format is specified but opening enforcement remains incomplete.
- `spec/vectors/PBTA-in-v1.json` — shared synthetic vector.
- `mpc/tests/test_input_commitment_vectors.py` — independent Python vector tests.
- `mpc/Program/Source/pbta_input_commitment_probe.mpc` — isolated SHA-256/MPC conversion probe.
- `mpc/scripts/test-input-commitment-mascot.sh` — pinned-engine probe runner.
- `mpc/MP-SPDZ.lock` — exact Bristol Circuits submodule gitlink metadata.
- `mpc/README.md` — probe instructions and limitations.
- Updated research continuation records.

No production PolicyV1 source, signer gate, receipt/nonce code, Solidity, Besu, participant state, VM/TPM state, or operational secrets were modified. No commit or push was made. Changes exist only in this extracted working copy and the supplied patch/ZIP artifact.
## 8. Next exact command batch (WSL)

From the live checkout, first inspect/apply the supplied phase-one patch. The patch is based on HEAD `0a6856638b968b386dd0450f1ae805aeffd51202`; do not apply if the current HEAD has changed without reviewing the intervening diff. Do not stage broadly, and preserve the modified submodule and all untracked files listed above.

```bash
cd ~/Code/pbta

git rev-parse HEAD
git status --short

PATCH="/mnt/c/Users/vadal/Downloads/pbta-in-v1-phase1.patch"
git apply --check "$PATCH"
git apply "$PATCH"

git diff --check
rustfmt --edition 2021 crates/pbta-types/src/input_commitment.rs crates/pbta-types/src/lib.rs
cargo fmt --all -- --check
cargo test --workspace --locked
python3 -m unittest mpc.tests.test_input_commitment_vectors -v
python3 -m unittest discover -s mpc/tests -p 'test_*.py' -v
bash -n mpc/scripts/test-input-commitment-mascot.sh

printf '
=== PINNED MPC SUBMODULE STATE ===
'
git -C mpc/vendor/MP-SPDZ rev-parse HEAD
git -C mpc/vendor/MP-SPDZ submodule status Programs/Circuits

printf '
=== ISOLATED SYNTHETIC MASCOT HASH PROBE ===
'
bash mpc/scripts/test-input-commitment-mascot.sh "$PWD/mpc/vendor/MP-SPDZ"
```

If the script reports that `Programs/Circuits` is uninitialized, inspect the parent submodule status and initialize only the exact gitlink already pinned by MP-SPDZ v0.4.4:

```bash
git -C mpc/vendor/MP-SPDZ submodule update --init Programs/Circuits
```

Do not run the main PolicyV1 gate with precommitted-input claims yet. If the probe passes, the next work package is to add a public leaf-manifest input and secret-salt limbs to `pbta_policy.mpc`, recompute/equality-check each leaf inside MASCOT, extend signer-local manifest validation and private input staging, add substitution/adversarial tests, update `derive-policy-id.sh` with the final `-Y`/hybrid build configuration, and rerun the exact regression suite. If the probe fails, retain the failure evidence and evaluate a sound alternative without weakening the claim silently.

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

## M18 final implementation/evidence status — 2026-12-12

- M13 PBTA-in-v1 synthetic local MASCOT valid/denied/substituted cases: PASS, tied to the December 11 pinned source/runtime run.
- M15 B0–B3 comparative benchmark: BLOCKED; no reviewed executable adapter and no comparable measurements.
- M16 repeated remote MASCOT/FROST execution: INCOMPLETE, 0/2 passes; a fresh session was created before launcher failure and its state was preserved.
- M17 regression closure: PASS at commit `1026d639c5c5660f69ee242afdd167393995f530`; all seven checks in the December 12 runner passed, including both new Rust FROST tests, the stale-workflow Foundry regression, and full Rust/Foundry suites.
- Deployment scope: three guests on one physical workstation with software TPM emulators. Three MASCOT participants are required even though FROST signing is 2-of-3. DKG agreement is synchronous unanimous fail-closed acceptance.
- Not established: B0–B3 performance claims; M16 repeatability; independent-host or hardware-TPM trust; live TLS/remote interruption/crash-boundary faults; and a single PBTA-in-v1 remote authorization-to-durable-Besu transaction trace.

M18 is a documentation and evidence reconciliation closeout. It records blockers rather than converting them into completed experiments. See `research/M18-RESEARCH-CLOSEOUT.md` and `research/M18-EVIDENCE-LEDGER.tsv`.
