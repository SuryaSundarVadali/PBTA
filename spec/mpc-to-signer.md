# PBTA Milestone 7 — MPC-to-Signer Integration

**Protocol:** Policy-Bound Threshold Authorization (PBTA)  
**Input policy:** PolicyV1 / MP-SPDZ v0.4.4 / MASCOT  
**Signer:** `pbta-signer` / `frost-secp256k1 = 3.0.0`  
**Status:** Implementation package for local integration and multi-process validation

## 1. Goal

Milestone 7 connects each FROST signer to its own MASCOT party process. A signer may create or release a FROST share only after its local MASCOT process:

1. ran as the configured MP-SPDZ party;
2. completed successfully (exit status zero);
3. passed MP-SPDZ's protocol completion and MAC/integrity checks;
4. produced exactly one party-local `PBTA_MPC_RESULT_V1` line;
5. returned the expected PBTA M6 context ID; and
6. returned `accepted = 1`.

A coordinator-provided Boolean, output file, transcript excerpt, or claim that another party accepted is never sufficient.

## 2. Participant-local execution

Every organization runs one local `mascot-party.x` process. The local Rust signer launches that process directly; it does not invoke M6's `run-local.sh`, because `run-local.sh` is the single-host harness that launches all parties.

Each local gate owns:

- one configured MP-SPDZ `party_id` and `party_count`;
- the mapping from that MP-SPDZ party ID to its local FROST `Identifier`;
- its own private PolicyV1 values;
- the locally approved `policy_id`;
- its locally configured public policy parameters;
- its own private run directory;
- a separate persistent M7 receipt database and receipt key.

All parties must use the same compiled program arguments, engine revision, field prime, security parameter, party count, and network configuration. Party `i` alone writes its `Input-P<i>-0` file. The program's `reveal_to(i)` and `print_ln_to(i, ...)` output is read only from that local party's `Output-P<i>-0` file.

MP-SPDZ runtime arguments follow the documented direct-party form:

```text
mascot-party.x -N <party-count> -S 40 -IF <input-prefix> -OF <output-prefix> -pn <port-base> -h <party-0-host> <party-id> <program-name>
```

The process is launched with a bounded timeout. Its stdout and stderr are redirected to mode-0600 files in a mode-0700 run directory. Private input values are never placed in command-line arguments or environment variables.

## 3. Authorization and context binding

The local Rust signer reconstructs `AuthorizationBinding` from the full `AuthorizationV1`; it does not accept an externally supplied digest.

The M6 MPC context remains exactly as defined by `spec/policy.md`:

```text
context_id = keccak256(
    ASCII("PBTA-MPC-CTX-v1")
    || session_id
    || authorization_digest
    || policy_id
    || input_commitment_root
)
```

The local signer additionally derives a private receipt-context identifier that binds local execution settings to the same M6 context:

```text
receipt_context_id = keccak256(
    ASCII("PBTA-MPC-RECEIPT-CTX-v1")
    || context_id
    || uint16_be(party_count)
    || uint64_be(requested_amount)
    || uint64_be(max_total_risk)
    || expected_action_hash
    || expected_group_key_id
    || uint64_be(expected_epoch)
    || uint16_be(party_id)
    || uint8(encrypted_transport)
    || serialized_frost_identifier
    || keccak256(
         ASCII("PBTA-MPC-DKG-ROSTER-v1")
         || for each serialized roster identifier:
              uint16_be(identifier_length) || identifier
       )
    || int128_be(local_capacity)
    || int128_be(local_compliance_flag)
    || int128_be(local_risk)
    || keccak256(local_salt[32])
    || keccak256(
         ASCII("PBTA-MPC-INPUT-MANIFEST-v1")
         || leaf_0 || ... || leaf_(party_count-1)
       )
)
```

The additional private-input bytes and their hashes are included only in the local receipt context, not in the public M6 `context_id`. The receipt prevents a signer from silently reusing an accepted receipt after its local input, salt, DKG roster, or public manifest changes for the same session. This receipt binding is defense in depth; it does not replace the MASCOT opening check, which must compare the digest recomputed from the actual MPC inputs with the public leaf.

The M6 context ID is the value emitted by the MPC program. The receipt-context ID is local to the signer and is used only for receipt storage and associated-data authentication. It also binds the local `encrypted_transport` setting, preventing a cached receipt from being silently reused after changing the configured channel-security mode. The local policy configuration must be trusted: `requested_amount` must be independently extracted from and checked against the authorized action, and `max_total_risk` must come from the signer's locally approved policy configuration, not from an untrusted coordinator. The gate also checks the authorization's chain ID, executor address, action hash, group key ID, and epoch against explicit local expected values before it starts MASCOT. The application must populate these values from its validated request and active group configuration. In particular, it must compute the expected action hash from the actual target/value/calldata and derive `requested_amount` from that same action; setting both independently from coordinator input would defeat this check.

## 4. Party-to-FROST identity mapping

The gate checks the serialized FROST `Identifier` passed by the persistent signing entry point against the locally configured identifier for its MP-SPDZ party ID.

The mapping is part of each signer's trusted deployment configuration and must match the canonical participant mapping bound into the active `group_key_id`. In the three-party demo only, MP-SPDZ parties 0, 1, and 2 are mapped to FROST identifiers 1, 2, and 3, respectively. Do not assume this mapping for a real DKG roster without verifying the actual identifier list.

## 5. Durable receipt state machine

A signer-local SQLite database stores one encrypted receipt per `session_id`. The receipt is protected by XChaCha20-Poly1305 under a separately provisioned per-signer key. The associated data binds:

```text
session_id
authorization_digest
policy_id
input_commitment_root
receipt_context_id
```

The state machine is:

```text
ABSENT -> PENDING -> ACCEPTED
                  -> DENIED
```

- The `PENDING` row is committed using SQLite WAL and `synchronous=FULL` before starting MP-SPDZ.
- After a successful child-process exit and strict local-output validation, the row becomes `ACCEPTED` or `DENIED`.
- An `ACCEPTED` receipt can be rechecked during FROST round two and after a signer restart without rerunning MASCOT.
- A `DENIED` receipt remains denied for the same session.
- A `PENDING` receipt means the MPC run was interrupted or could not be finalized. It fails closed and must not be rerun under the same session.
- Reuse of a session ID with another digest, policy, input root, party mapping, or public policy parameter fails closed.

The receipt database and its key must be stored separately from the FROST nonce database and nonce encryption key. Each signer has its own DB and key.

## 6. Hook into persistent FROST signing

The existing APIs remain the signing boundary:

```rust
let session = begin_persistent_authorized_signing(
    &authorization,
    &mpc_gate,
    &key_package,
    &mut nonce_store,
    &mut rng,
)?;
```

This call waits for local MASCOT completion. If the gate returns denied, unavailable, or integrity failure, no FROST nonce is generated or persisted and no round-one commitment is returned.

When a valid FROST signing package has been assembled, the signer calls:

```rust
let signature_share = complete_persistent_authorized_signing(
    &authorization,
    &mpc_gate,
    session,
    &signing_package,
    &key_package,
    &mut nonce_store,
)?;
```

The gate re-checks the durable accepted receipt, verifies the MP-SPDZ-to-FROST identity mapping, and then the existing signer checks the authorization digest and this participant's original commitment. Only after those checks does the nonce store atomically consume the nonce and produce the signature share.

`resume_persistent_authorized_signing()` uses the same gate check. It reuses the persisted accepted receipt; it does not rerun MASCOT for the same session.

## 7. Local three-party test harness

The `mpc_gate_local_demo` example creates a **dealer-generated test-only FROST key set** and starts three signer-local gates as separate threads on one host. Each thread launches only one MASCOT participant process, and on acceptance calls `begin_persistent_authorized_signing()` so its FROST round-one nonce and commitment are persisted. A rejection does not create a nonce commitment. This exercises the actual MASCOT-to-signer-to-persistent-FROST-round-one path, but it is not evidence of independently administered hosts, DKG-generated key custody, or secure production networking. The demo does not construct a threshold signing package or produce a round-two share.

Initialize distinct test receipt keys:

```bash
./mpc/scripts/init-local-gate-keys.sh
```

Run the acceptance case (aggregate risk 90, limit 100):

```bash
cargo run -p pbta-signer --example mpc_gate_local_demo -- \
  1000000000 100 \
  0x1111111111111111111111111111111111111111111111111111111111111111 \
  0x2222222222222222222222222222222222222222222222222222222222222222 \
  "$HOME/.local/state/pbta/mpc-gate/state" \
  "$HOME/.local/state/pbta/mpc-gate/keys" \
  "$PWD/mpc/vendor/MP-SPDZ"
```

Use a new session ID and a new input root for the rejection case (aggregate risk 90, limit 80):

```bash
cargo run -p pbta-signer --example mpc_gate_local_demo -- \
  1000000000 80 \
  0x3333333333333333333333333333333333333333333333333333333333333333 \
  0x4444444444444444444444444444444444444444444444444444444444444444 \
  "$HOME/.local/state/pbta/mpc-gate/state" \
  "$HOME/.local/state/pbta/mpc-gate/keys" \
  "$PWD/mpc/vendor/MP-SPDZ"
```

The helper creates separate `party-N.key` (MPC receipt) and `party-N.nonce.key` (FROST nonce-store) keys. The two keys are not interchangeable. Each signer in a real deployment must receive independent keys rather than copying this demo directory.

Expected results are three consistent local party decisions followed by:

```text
PBTA_MPC_SIGNER_GATE_V1: PASS
accepted=1
```

or, for the rejection case:

```text
PBTA_MPC_SIGNER_GATE_V1: PASS
accepted=0
frost_round1_commitment_created=0
```

The example uses a synthetic AuthorizationV1 context fixture and dealer-generated test FROST key packages. It does not create a DKG-backed production key package, build a signing package, produce a round-two signature share, or submit a transaction to Besu.

## 8. Security boundaries and exclusions

1. **Input commitments:** The current source validates the complete ordered leaf manifest and the local DKG-roster position before receipt reservation. The PolicyV1 MASCOT source recomputes every leaf from the same secret values consumed by the policy, including the local salt limbs, and compares it with the public manifest. A separate local host preflight is not treated as sufficient. The isolated pinned SHA-256 probe passed, but the integrated MASCOT acceptance/denial/substitution experiment and signer/receipt adversarial suite remain unrun; therefore precommitted-input consistency is not yet a validated property.
2. **Authenticated MPC networking:** the local demo uses `localhost` with `encrypted_transport = false`. MP-SPDZ's dishonest-majority protocols default to unencrypted TCP transport; the MASCOT MAC checks protect the MPC computation but do not encrypt or authenticate the network channel. For a multi-host deployment, set `MpcGateConfig.encrypted_transport = true` to pass MP-SPDZ `-e`, and provision MP-SPDZ TLS certificates/private keys for the party identities on every host, or protect all party channels with an independently authenticated and integrity-protected network tunnel. Do not expose raw MP-SPDZ ports to an untrusted network. Certificate private keys must be generated and kept under each party's control; distribute only the required public certificates and configure the party identity/CA mapping correctly.
3. **Local process trust:** the receipt attests that the trusted local signer process observed a successful local MASCOT process and matching local output. It is not a portable proof of execution for another machine, and it does not protect against compromise of the signer host or privileged local process.
4. **Rollback:** encrypted receipts and SQLite durability do not prevent restoration of an old database snapshot. The M7 receipt DB and M4/M8 nonce DB must be protected from rollback together with the signer host's storage controls. A rollback-resistant monotonic store remains a deployment dependency.
5. **Truth of inputs:** MASCOT evaluates the values supplied by parties. It does not establish that those values are truthful external facts.
6. **Security with abort:** MASCOT does not guarantee completion against malicious participants. A timeout or failed integrity check never creates an accepted receipt.
7. **Policy parameters:** each signer must derive `requested_amount` from the authorized action and load the risk cap from local approved policy configuration. The coordinator must not be able to choose either independently of the signed authorization and local policy.
8. **Group configuration:** the MP-SPDZ party-to-FROST identifier mapping must match the active DKG roster and `group_key_id`; the demo's dealer-generated test mapping is illustrative only. Populate `expected_frost_identifier` from the exact local `KeyPackage::identifier()` and the other expected fields from trusted local group/deployment configuration.

M7 connects a party-local MASCOT decision to the existing FROST authorization gate. The PBTA-in-v1 opening check is present in the current source, but remains unvalidated until the integrated pinned-MASCOT acceptance/denial/substitution experiment and signer/receipt adversarial tests pass. This does not establish a production network deployment, independent host trust domains, hardware-backed rollback protection, or an independent cryptographic audit.
