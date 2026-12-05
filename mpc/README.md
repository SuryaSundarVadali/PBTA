# PBTA Milestone 6 — MP-SPDZ/MASCOT

This directory adds a standalone MPC subsystem. It intentionally does not
modify the existing Rust or Solidity implementation; Milestone 7 will connect
the party-local output to each signer's `LocalAuthorizationGate`.

## 1. Install the pinned engine

From the PBTA repository root:

```bash
chmod +x mpc/scripts/*.sh
./mpc/scripts/install-mpspdz.sh
```

The installer checks out MP-SPDZ `v0.4.4` (commit prefix `113c4e4`), runs its
macOS/Linux setup, builds `mascot-party.x`, and copies the PBTA program into
`Programs/Source`. Override the installation path with `MP_SPDZ_HOME` if needed.

## 2. Run the three-party synthetic integration vector

This is a local single-host harness, not a multi-organization deployment.

```bash
./mpc/scripts/run-local.sh \
  3 \
  1000000000 \
  100 \
  0x1111111111111111111111111111111111111111111111111111111111111111 \
  0x2222222222222222222222222222222222222222222222222222222222222222 \
  0x3333333333333333333333333333333333333333333333333333333333333333 \
  mpc/examples/inputs
```

Expected final lines include:

```text
MASCOT_POLICY_V1: PASS
accepted=1
```

The harness sets MASCOT's statistical security parameter to 40 and uses a
unique temporary `-IF`/`-OF` prefix for every run. The session, authorization
digest, policy ID, and input-commitment root in this example are placeholders for exercising the MPC runtime. They are not a valid
PBTA authorization and must not be signed or submitted to Besu.

## 3. Reference-model tests

These verify the PolicyV1 truth table without requiring MP-SPDZ:

```bash
python3 -m unittest discover -s mpc/tests -p 'test_*.py' -v
```

They are not a substitute for the MASCOT integration run above.

## 4. Per-party input format

Each party supplies exactly one JSON file named `party-<id>.json` with integer
fields `capacity`, `compliant`, and `risk`. The staging utility converts this
to MP-SPDZ's whitespace-separated, run-scoped `Input-P<party>-0` file. It rejects missing,
extra, Boolean, or non-integer JSON fields, but deliberately leaves numeric
range enforcement to the MPC circuit. Staged files use mode `0600` and are
removed by the runner on exit.

Use separate party-owned ingress and storage in a distributed deployment.
Never give the coordinator write access to another party's private input.

## 5. Policy and context identities

`spec/policy.md` freezes PolicyV1 semantics and policy-ID derivation.
`mpc/scripts/derive-policy-id.sh` prints the independent component hashes and
`policy_id`. The `context_id` binds the session ID, AuthorizationV1 digest,
policy ID, and input commitment root. The MPC output is context-tagged, and the
runner verifies one output per party with the expected context.

The output is **not** an authenticated signer receipt. Milestone 7 must add
party-local authentication, freshness/consumption semantics, and the Rust gate
adapter before this result can release a FROST share.

## 6. Security boundary

- MASCOT is the malicious-secure, dishonest-majority protocol selected for the
  first prototype. It provides security with abort, not guaranteed completion.
- Only the Boolean result is revealed, and it is revealed separately to each
  computing party.
- The runner checks successful process exit and per-party output. It must not
  manufacture an acceptance result on timeout, failed process, missing output,
  malformed output, or context mismatch.
- The local harness runs every party on one machine. It does not provide
  independent administration, authenticated party identity, secure pairwise
  channels, or authenticated broadcast.
- The current milestone binds `input_commitment_root` into `context_id`, but
  does **not** verify private-input openings against that root. Do not claim
  `PBTA-in-v1` consistency until `spec/encoding.md` and the in-MPC opening check
  (or a separate sound consistency proof) are implemented.
- MP-SPDZ itself notes that it is a research/benchmarking framework and has
  not undergone the security review required for critical production code.

See `spec/policy.md` for precise field bounds, ID formulas, and exclusions.
