# PBTA PolicyV1 — MASCOT Reference Policy

**Protocol:** Policy-Bound Threshold Authorization (PBTA)  
**Policy version:** 1  
**MPC engine:** MP-SPDZ v0.4.4  
**Protocol:** MASCOT  
**Status:** Milestone 6 reference implementation; input-commitment opening remains open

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

MP-SPDZ defaults to `Player-Data/Input-P<i>-0`. The PBTA local runner overrides the input prefix with `-IF <run-directory>/Input`, so party `i` is read from the unique run-scoped file `<run-directory>/Input-P<i>-0`. Each file contains exactly three whitespace-separated base-10 integers in this order:

```text
capacity_i compliant_i risk_i
```

The runner stages each party's JSON input into this MP-SPDZ format with file permissions `0600` inside a fresh temporary run directory, passes that directory as the `-IF` prefix, and removes the entire run directory after the run. A real deployment must deliver each party's input through that party's own controlled ingress; a coordinator must not be allowed to overwrite another party's input file.

## 4. Policy identifier derivation

The `policy_id` is Ethereum Keccak-256 over the following byte string:

```text
ASCII("PBTA-policy-v1")
|| keccak256(exact bytes of spec/policy.md)
|| keccak256(exact bytes of mpc/Program/Source/pbta_policy.mpc)
|| keccak256(UTF8("data61/MP-SPDZ@" || full MP-SPDZ git commit))
|| keccak256(UTF8(canonical build-configuration string))
```

All four component hashes are exactly 32 bytes. The canonical build-configuration string is emitted by `mpc/scripts/derive-policy-id.sh` and includes the protocol, field prime, comparison length, full-field decomposition length, statistical security parameter, compiler/runtime flags, Python version, C++ compiler identity, and MP-SPDZ commit. The script outputs the component hashes as well as the final `policy_id` so another signer can independently reproduce it.

Any change to this specification, the MPC source, MP-SPDZ commit, or build configuration changes `policy_id` (except for a Keccak-256 collision). The MPC program's source hash is used rather than a compiler-produced bytecode hash; the engine commit and compiler/build configuration are bound separately.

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

Each value after the tag is exactly 32 bytes. The context ID is part of the compiled program name and of each party's private output line. Each party must independently validate that the output line contains the context ID it expected for its own authorization attempt.

The local runner verifies that every party produced exactly one matching local output line and that the MPC process exited successfully. An output line by itself is not a portable proof or an authenticated certificate; Milestone 7 must add the party-local authenticated result handling before it is used by `LocalAuthorizationGate`.

## 6. Gate output format

After a successful run, each party receives only:

```text
PBTA_MPC_RESULT_V1 <context_id> <accepted>
```

`accepted` is exactly `0` or `1`. The program does not reveal any private input or aggregate. A result is usable only after the local process has exited with status zero and the MASCOT run's integrity/MAC checks have completed. Timeout, non-zero exit, absent/malformed output, context mismatch, or disagreement in the expected run parameters is fail-closed.

## 7. Input-commitment limitation (important)

This milestone binds the supplied `input_commitment_root` into the public per-run `context_id`, but **does not verify openings of a `PBTA-in-v1` commitment tree inside MPC**. The canonical input-commitment leaf encoding, party-identifier mapping, Merkle node encoding, leaf ordering, and padding rules remain to be frozen in `spec/encoding.md`. Consequently, this milestone does not claim that the private values evaluated by PolicyV1 open to the supplied root.

Do not use this reference implementation to claim precommitted-input consistency. Milestone 7 must not treat this omission as satisfied: signer integration must remain blocked for any security statement that requires precommitted-input binding until an in-MPC opening check or a separately specified sound consistency proof is added and tested.

## 8. Security and deployment assumptions

- MASCOT provides malicious security with abort in the dishonest-majority setting, subject to MP-SPDZ's security model and deployment assumptions. It does not guarantee completion against malicious parties.
- The corruption model for this prototype is static. Dynamic membership, proactive refresh, identifiable abort, and guaranteed liveness are out of scope.
- The included `run-local.sh` is a single-host developer harness. It is not evidence of separate organizational administration, authenticated broadcast, authenticated party identity, or secure remote channels.
- MP-SPDZ describes itself as a research/benchmarking framework and states that it has not undergone the security review required for critical production code. Independent review is required.
- This policy evaluates the private values supplied by the parties. It does not prove the real-world truth of those values.
