# PBTA Milestone 6 — MP-SPDZ/MASCOT

This directory contains the PolicyV1 MP-SPDZ/MASCOT subsystem and its signer-local
Rust gate integration. The source now includes PBTA-in-v1 commitment-opening
checks inside the policy computation. The isolated SHA-256 feasibility probe has
passed; integrated MASCOT and signer-adversarial validation remain pending.

## 1. Pinned engine prerequisite

This checkout expects an existing MP-SPDZ `v0.4.4` build at
`mpc/vendor/MP-SPDZ` (or an explicitly configured `MP_SPDZ_HOME`). It does not
contain an installer script. Before running the experiments, verify the exact
engine and Bristol-circuit revisions and the `mascot-party.x` executable:

```bash
MP="$PWD/mpc/vendor/MP-SPDZ"
test "$(git -C "$MP" rev-parse HEAD)" = \
  113c4e47dd94bca9ecab029d2f0abe649bea5c52
test "$(git -C "$MP/Programs/Circuits" rev-parse HEAD)" = \
  1603ed6aa12348c2ef15ed8395b9b96e4c558b7f
test -x "$MP/mascot-party.x"
```

Do not let `Compiler.circuit` fetch a floating Bristol-circuit revision. If the
pinned submodule is absent, initialize only the gitlink already recorded by the
MP-SPDZ checkout.

## 2. Run the integrated synthetic commitment test

After initializing the exact pinned `Programs/Circuits` submodule and building
`mascot-party.x`, run:

```bash
bash mpc/scripts/test-input-commitment-policy.sh "$PWD/mpc/vendor/MP-SPDZ"
```

This starts three local synthetic MASCOT parties for three cases: a valid
opening with a true PolicyV1 predicate, a valid opening with a false risk
predicate, and an actual private MPC input substituted after the public leaf
manifest/root were fixed. The third case must be rejected by the in-MPC leaf
comparison. The script uses a content-derived source basename, short
content-addressed public configuration IDs, refuses to overwrite existing
artifacts, and bounds each party runtime to 900 seconds. It never uses
operational salts or inputs. A passing result is still local single-host evidence,
not a remote three-VM run or production deployment.

## 3. Reference-model tests

These verify the PolicyV1 truth table without requiring MP-SPDZ:

```bash
python3 -m unittest discover -s mpc/tests -p 'test_*.py' -v
```

They are not a substitute for the MASCOT integration run above.

## 4. Per-party input format

Each party supplies exactly one JSON file named `party-<id>.json` with integer
fields `capacity`, `compliant`, and `risk`, plus a `salt` field containing a
`0x`-prefixed 32-byte hex string. The staging utility converts this to seven
MP-SPDZ decimal inputs: the three policy values followed by four big-endian
`uint64` salt limbs. It rejects missing/extra fields, Boolean/non-integer policy
values, malformed salts, and attempts to overwrite an existing player input.
Numeric policy ranges and canonical 64-bit salt-limb ranges are enforced in
MPC. Staged files use mode `0600`. The signer-local process runner writes its own
per-execution input file inside a mode-0700 run directory and removes that
run directory on normal cleanup; the standalone staging helper does not claim
secure erasure of files it stages.

Use separate party-owned ingress and storage in a distributed deployment. The
distributed signer reads its own staged seven-integer file through
`PBTA_PRIVATE_INPUT_FILE`, which is a path only; raw capacity/compliance/risk
values and salts must not be placed in environment variables. The file must be a
regular, mode-0600 file in a mode-0700 party-owned directory. Remove private
input path variables from child compiler/MASCOT processes. Never give the
coordinator write access to another party's private input. Stage a fresh file and
fresh salt for each session; the staging helper refuses to overwrite an existing
player input.

## 5. Policy and context identities

`spec/policy.md` freezes PolicyV1 semantics and policy-ID derivation.
`mpc/scripts/derive-policy-id.sh` prints the independent component hashes and
`policy_id`, including both MP-SPDZ and the pinned Bristol SHA-256 circuit
submodule commits. The `context_id` binds the session ID, AuthorizationV1 digest,
policy ID, and input commitment root. MP-SPDZ appends all positional arguments
to program filenames, so the runner passes only a SHA-256 content identifier for
a public JSON request config; the MPC source verifies that the config bytes hash
to that identifier. The MPC output is context-tagged, and the runner verifies
one output per party with the expected context.

The output is not a portable proof or an authenticated certificate. The current
Rust gate checks it only after successful local process completion and then
records a durable signer-local receipt bound to the authorization, local input,
salt, manifest, and roster identity. This local receipt is not portable to another
organization or host.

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
- The source now checks the public leaf manifest against the signed root at
  each signer and recomputes every private leaf inside the PolicyV1 MASCOT
  computation from the same secret values used by the policy. The receipt
  context binds the local salt and complete ordered manifest. This integration
  remains a source-level implementation until the integrated MASCOT and
  signer-adversarial tests pass in the pinned environment; do not claim the
  property from source inspection or the isolated hash probe alone.
- MP-SPDZ itself notes that it is a research/benchmarking framework and has
  not undergone the security review required for critical production code.

See `spec/policy.md` for precise field bounds, ID formulas, and exclusions.


## 7. PBTA-in-v1 encoding and isolated MASCOT feasibility probe

`spec/encoding.md` now defines the canonical `PBTA-in-v1` commitment encoding,
including the root-independent authorization context, party leaf encoding,
canonical participant ordering, positional tree nodes, padding, and root
wrapper. `spec/vectors/PBTA-in-v1.json` is the shared synthetic vector.

To reproduce the isolated SHA-256 feasibility result, run the probe against
the exact pinned MP-SPDZ and Bristol-circuit submodule revisions:

```bash
bash mpc/scripts/test-input-commitment-mascot.sh "$PWD/mpc/vendor/MP-SPDZ"
```

The probe uses only the published synthetic vector, compiles with `-Y` to
exercise MASCOT arithmetic-to-binary conversion, and checks the three resulting
leaf hashes. It does not change `pbta_policy.mpc`, the production input format,
the policy ID, signer receipts, nonce state, or Besu execution. It reveals only
the synthetic vector's leaf hashes. It is not evidence of the complete
commitment check, and it must not be used with operational inputs or salts.

The script refuses to initialize or update submodules. MP-SPDZ must be at
`113c4e47dd94bca9ecab029d2f0abe649bea5c52`, and
`Programs/Circuits` must be at the pinned gitlink
`1603ed6aa12348c2ef15ed8395b9b96e4c558b7f` with `sha256.txt` present. If the
circuit submodule is absent, inspect `git submodule status` and initialize only
the already pinned gitlink explicitly; do not let `Compiler.circuit` fetch an
unpinned branch.

The integrated PolicyV1 source and signer gate now use the seven-value
private input format. After reproducing the isolated probe, run the integrated
accept/deny/substitution test:

```bash
bash mpc/scripts/test-input-commitment-policy.sh "$PWD/mpc/vendor/MP-SPDZ"
```

The integrated test uses only synthetic vector inputs. It checks (1) a valid
opening and true policy, (2) valid openings with a false risk predicate, and
(3) a substituted actual MPC capacity after the signed manifest/root are fixed.
Only when the third case is rejected inside MASCOT, all parties agree on the
expected outcomes, and Rust/signer tests pass can the opening relation be
reported as validated for this implementation scope. No remote VM or Besu
path is exercised by this test.
