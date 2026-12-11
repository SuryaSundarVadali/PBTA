# PBTA Phase 2 validation checkpoint — 2026-12-10

## Scope

This record covers the operator-supplied WSL run of the Phase 2 integration
candidate at source revision `0a6856638b968b386dd0450f1ae805aeffd51202`,
with Phase 1 and Phase 2 changes uncommitted.

## Results observed

- `cargo fmt --all -- --check`: passed.
- Rust workspace: 47 passed, 1 failed. The sole failure was
  `mpc_gate::tests::prepared_program_name_must_bind_policy_context_and_content_ids`.
  The test changed both `config_id` and the matching `program_name` suffix in
  one global replacement, so it tested a self-consistent rename rather than a
  mismatch. The parser behavior was internally consistent; the test fixture
  was defective. The corrected test now mutates each field independently.
- Python suite: 23 passed, 0 failed.
- MPC shell syntax and `git diff --check`: passed.
- Integrated MASCOT valid case: compiled and executed, but returned
  `accepted=0` when `accepted=1` was expected. Therefore the integrated
  commitment relation is **not validated**.
- The run reported `Time = 40.8176 seconds`, `Data sent = 2721.19 MB`
  (party 0), and `Global data sent = 8152.38 MB` across all parties. The
  compiler's estimate was 0.242818 MB online and 120.425 MB offline. Preserve
  these as one observed run, not as a general benchmark or expected cost.
- The message `Wrong number of parties in compiler's expectation: 2` is an
  MP-SPDZ communication-estimate diagnostic: `Processor/BaseMachine.cpp`
  compares the party count embedded in the compiler's expected-communication
  text with the runtime's `P.num_players()`. It is not, by itself, proof that
  the three runtime players failed to launch.

## Corrective analysis

The isolated Phase 1 probe revealed the synthetic leaf hashes in the
conventional hexadecimal representation and matched all three Rust vectors.
MP-SPDZ's `Compiler.circuit.sha256()` returns its internal digest state in
reverse bit order, however. The Phase 2 equality helper initially compared
that internal vector directly with a conventional big-endian digest bit list,
which made valid equality evaluate false. The corrective source patch reverses
the expected bit list before the secret equality check. This is a source-level
correction; it still requires a fresh MASCOT valid-case run.

## Current security status

Do not claim committed-input consistency yet. The required next evidence is:

1. valid commitment case returns `accepted=1`;
2. valid commitment with false policy returns `accepted=0`;
3. input changed after manifest/root construction returns `accepted=0`;
4. corrected Rust workspace tests pass;
5. signer adversarial tests and production provisioning remain separately
   required.

The case selector added to `test-input-commitment-policy.sh` allows each
synthetic case to be run separately. A single-case PASS is not the full
three-case acceptance result.
