# PBTA PolicyV1 — MASCOT Reference Policy

**Protocol:** Policy-Bound Threshold Authorization (PBTA)  
**Policy version:** 1  
**MPC engine:** MP-SPDZ v0.4.4  
**Protocol:** MASCOT  
**Status:** PBTA-in-v1 opening enforcement integrated in source; pinned integrated MASCOT and signer adversarial validation pending

## 1. Purpose and scope

PolicyV1 is the first concrete arithmetic policy for the PBTA prototype. It is deliberately narrow: it computes one Boolean decision from bounded private integer inputs supplied by a fixed set of MPC parties. It is not a general-purpose policy language and it does not disclose the aggregate inputs.

For `n` parties (`2 <= n <= 16`), party `i` privately supplies:

| Field | Range | Meaning |
|---|---:|---|
| `capacity_i` | `0..=1,000,000,000` | Private capacity available to satisfy the request |
| `compliant_i` | `{0,1}` | Whether this party satisfies the required compliance predicate |
| `risk_i` | `0..=10,000` | Private risk score |

The request supplies two public policy parameters:

- `requested_amount`: `1..=(n * 1,000,000,000)`
- `max_total_risk`: `0..=(n * 10,000)`

The policy accepts exactly when every private input is in range, every compliance flag is `1`, the sum of capacities is at least `requested_amount`, and the sum of risk scores does not exceed `max_total_risk`.

```text
accept = all_inputs_in_range
      AND every(compliant_i == 1)
      AND sum(capacity_i) >= requested_amount
      AND sum(risk_i) <= max_total_risk
```

Only the Boolean decision is revealed, and it is revealed separately to each computing party. Individual values and aggregate capacity/risk are not opened.

## 2. Integer-domain and range enforcement

The MPC program uses MASCOT over the prime field

```text
p = 2^127 - 1
  = 170141183460469231731687303715884105727
```

It uses a 64-bit comparison length for the bounded aggregate arithmetic. Before applying those comparisons, each raw field input is bit-decomposed across the full 127-bit field representation. The circuit checks that all bits above the policy field's permitted width are zero, then applies the tighter policy bound to the reconstructed low bits. This prevents a party from relying on a 64-bit comparison outside its documented input range.

- Capacity: bits `30..126` must be zero; low 30 bits must be `<= 1,000,000,000`.
- Compliance flag: bits `1..126` must be zero; bit `0` is the flag.
- Risk: bits `14..126` must be zero; low 14 bits must be `<= 10,000`.

Invalid values produce `accepted = 0`; malformed/missing input files or an MPC protocol/integrity failure abort the run. Aggregate bounds are at most `16,000,000,000` capacity and `160,000` risk, safely below the 64-bit signed comparison range.

## 3. Private input file format

MP-SPDZ defaults to `Player-Data/Input-P<i>-0`. The PBTA local runner overrides the input prefix with `-IF <run-directory>/Input`, so party `i` is read from the unique run-scoped file `<run-directory>/Input-P<i>-0`. Each file contains exactly seven whitespace-separated base-10 integers in this order:

```text
capacity_i compliant_i risk_i salt_limb_0 salt_limb_1 salt_limb_2 salt_limb_3
```

The four salt limbs are the four consecutive eight-byte chunks of the 32-byte salt, each interpreted as an unsigned big-endian `uint64`. Each limb is supplied as a decimal integer and is checked inside MPC to have no nonzero bits above bit 63. The optional `mpc/scripts/stage-inputs.py` ingress helper validates per-party JSON and writes the seven integers to `Player-Data/Input-P<i>-0` with mode `0600`; it refuses to overwrite an existing file. The signer-local production gate reads its party-owned private input, then writes a fresh mode-`0600` copy inside a unique mode-`0700` run directory and passes that directory as the `-IF` prefix. The run directory is removed during normal cleanup; failure diagnostics may be retained for investigation. The JSON `salt` field is a `0x`-prefixed 32-byte hex string. A real deployment must deliver each party's input and salt through that party's own controlled ingress; a coordinator must not be allowed to overwrite another party's input file.

## 4. Policy identifier derivation

The `policy_id` is Ethereum Keccak-256 over the following byte string:

```text
ASCII("PBTA-policy-v1")
|| keccak256(exact bytes of spec/policy.md)
|| keccak256(exact bytes of spec/encoding.md)
|| keccak256(exact bytes of mpc/Program/Source/pbta_policy.mpc)
|| keccak256(UTF8("data61/MP-SPDZ@" || full MP-SPDZ git commit))
|| keccak256(UTF8("mkskeller/bristol-fashion@" || full Programs/Circuits git commit))
|| keccak256(UTF8(canonical build-configuration string))
```

All six component hashes are exactly 32 bytes. The canonical build-configuration string is emitted by `mpc/scripts/derive-policy-id.sh` and includes the protocol, field prime, comparison length, full-field decomposition length, statistical security parameter, the PBTA-in-v1 commitment encoding and seven-value private-input format, compiler/runtime flags, Python version, C++ compiler identity, MP-SPDZ commit, and Bristol SHA-256 circuit submodule commit. The script outputs the component hashes as well as the final `policy_id` so another signer can independently reproduce it.

Any change to this specification, the MPC source, MP-SPDZ commit, Bristol circuit commit, or build configuration changes `policy_id` (except for a Keccak-256 collision). The MPC program's source hash is used rather than a compiler-produced bytecode hash; the engine and circuit commits and compiler/build configuration are bound separately.

## 5. Per-run context binding

The MPC program is compiled with a `context_id` derived as:

```text
keccak256(
    ASCII("PBTA-MPC-CTX-v1")
    || session_id
    || authorization_digest
    || policy_id
    || input_commitment_root
)
```

Each value after the tag is exactly 32 bytes. The context ID is part of a canonical public compile-configuration JSON object. The exact UTF-8 JSON bytes are SHA-256 hashed to a short `config_id`; only that 64-hex-character identifier is passed as an MP-SPDZ positional program argument. This avoids MP-SPDZ appending a long manifest to the compiled program filename. The MPC source re-hashes the config file and rejects a mismatch. The generated MP-SPDZ program name includes the content-derived source basename and `config_id`; the context ID is also included in each party's private output line. Each signer checks the preparation output and its own output line against its expected authorization.

The signer-local runner verifies successful process exit and the party-specific output. The output is not a portable proof or authenticated certificate; it is accepted only through the local gate's durable, signer-controlled receipt and subsequent nonce-state checks.

## 6. Gate output format

After a successful run, each party receives only:

```text
PBTA_MPC_RESULT_V1 <context_id> <accepted>
```

`accepted` is exactly `0` or `1`. The program does not reveal any private input or aggregate. A result is usable only after the local process has exited with status zero and the MASCOT run's integrity/MAC checks have completed. Timeout, non-zero exit, absent/malformed output, context mismatch, or disagreement in the expected run parameters is fail-closed.

## 7. PBTA-in-v1 input-commitment enforcement (validation status)

`spec/encoding.md` specifies the `PBTA-in-v1` precommit context, party leaf encoding, canonical DKG-roster ordering, SHA-256 Merkle nodes, padding, public leaf manifest, and final root wrapper. `spec/vectors/PBTA-in-v1.json` provides a synthetic known-answer vector. Rust and Python reference implementations now reproduce the shared vector.

The current source integrates the opening check at two boundaries. Each signer validates that its local FROST identifier occupies the exact position assigned by the complete, strictly sorted DKG roster; reconstructs the root from the ordered public manifest; and checks its own local opening before reserving a receipt. The PolicyV1 MASCOT program receives the four private salt limbs in addition to the three policy values, recomputes each SHA-256 leaf from the exact secret variables consumed by the policy, and compares each secret digest with the public manifest leaf. It combines those comparisons with the input-range and policy predicates; only the final Boolean is revealed to each party. The same roster mapping, manifest, local values, and salt are bound into the signer-local receipt context.

The pinned MP-SPDZ SHA-256 leaf feasibility probe passed with synthetic inputs at MP-SPDZ commit `113c4e47dd94bca9ecab029d2f0abe649bea5c52` and Bristol-circuit commit `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`, compiled using `-P 170141183460469231731687303715884105727 -E mascot -Y`. The integrated three-case PolicyV1/MASCOT test (valid, valid-opening/policy-denied, and post-manifest actual-input substitution) and signer configuration checks have been added but have not yet been run in the user's pinned environment. Therefore the source integration is present, but **the committed-input security property remains unvalidated**. Do not claim precommitted-input consistency until the integrated test, reference-versus-compiled comparison, signer gate rejection tests, and production-path validation pass.

## 8. Security and deployment assumptions

- MASCOT provides malicious security with abort in the dishonest-majority setting, subject to MP-SPDZ's security model and deployment assumptions. It does not guarantee completion against malicious parties.
- The corruption model for this prototype is static. Dynamic membership, proactive refresh, identifiable abort, and guaranteed liveness are out of scope.
- `mpc/scripts/test-input-commitment-policy.sh` is a single-host synthetic developer harness. It is not evidence of separate organizational administration, authenticated broadcast, independently authenticated party identities, or geographically distributed secure channels.
- MP-SPDZ describes itself as a research/benchmarking framework and states that it has not undergone the security review required for critical production code. Independent review is required.
- This policy evaluates the private values supplied by the parties. It does not prove the real-world truth of those values.
