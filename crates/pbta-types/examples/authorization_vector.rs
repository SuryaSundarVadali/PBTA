
use std::fmt::Write;

use alloy_primitives::{Address, B256, U256};

use pbta_types::{
    authorization_digest,
    encode_authorization_body,
    encode_authorization_preimage,
    AuthorizationV1,
};

/// Converts bytes into lowercase hexadecimal without a prefix.
fn to_hex(data: &[u8]) -> String {
    let mut output = String::with_capacity(data.len() * 2);

    for byte in data {
        write!(&mut output, "{byte:02x}")
            .expect("writing to String cannot fail");
    }

    output
}

fn main() {
    // This fixture must match the fixture in:
    // contracts/test/PBTAAuthorization.t.sol

    let auth = AuthorizationV1 {
        protocol_version: 1,
        chain_id: U256::from(31337_u64),

        executor_contract:
            Address::from([0x11; 20]),

        group_key_id:
            B256::from([0x22; 32]),

        epoch: 2,

        workflow_root:
            B256::from([0x33; 32]),

        step_index: 3,

        action_hash:
            B256::from([0x44; 32]),

        policy_id:
            B256::from([0x55; 32]),

        input_commitment_root:
            B256::from([0x66; 32]),

        session_id:
            B256::from([0x77; 32]),

        expected_state_version: 4,
        expiry: 1_800_000_000,
    };

    // Generate the three protocol outputs.

    let body = encode_authorization_body(&auth);

    let preimage = encode_authorization_preimage(&auth);

    let digest = authorization_digest(&auth);

    // Print reference values.

    println!("AuthorizationV1 Rust Reference Vector");
    println!("=====================================");

    println!("Body length: {}", body.len());
    println!("Body: 0x{}", to_hex(&body));

    println!();

    println!("Preimage length: {}", preimage.len());
    println!("Preimage: 0x{}", to_hex(&preimage));

    println!();

    println!("Digest length: {}", digest.len());
    println!("Digest: 0x{}", to_hex(digest.as_slice()));
}
