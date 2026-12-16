// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkVM library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::*;

use crate::program::{
    FALCON512_CONTEXT_SIZE_IN_BYTES,
    FALCON512_MESSAGE_SIZE_IN_BYTES,
    FALCON512_PUBLIC_KEY_SIZE_IN_BYTES,
    FALCON512_SIGNATURE_SIZE_IN_BYTES,
};
use fn_dsa::{
    DomainContext,
    FN_DSA_LOGN_512,
    HASH_ID_RAW,
    KeyPairGenerator,
    KeyPairGenerator512,
    SHAKE256,
    SigningKey,
    SigningKey512,
    sign_key_size,
};

/// A deterministic random source for the `fn-dsa` key generator and signer.
struct ShakeRng(SHAKE256);

impl ShakeRng {
    fn new(seed: &[u8]) -> Self {
        let mut shake = SHAKE256::new();
        shake.inject(seed);
        shake.flip();
        Self(shake)
    }
}

impl fn_dsa::CryptoRng for ShakeRng {}

impl fn_dsa::RngCore for ShakeRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Returns a Falcon-512 public key derived from `seed`, and its signature on `message` with `context`.
fn sign_falcon512(seed: &[u8], message: &[u8], context: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let rng = &mut ShakeRng::new(seed);
    let mut signing_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut public_key = vec![0u8; FALCON512_PUBLIC_KEY_SIZE_IN_BYTES];
    KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, rng, &mut signing_key, &mut public_key);
    let mut signature = vec![0u8; FALCON512_SIGNATURE_SIZE_IN_BYTES];
    SigningKey512::decode(&signing_key)
        .expect("the generated signing key decodes")
        .sign(rng, &DomainContext(context), &HASH_ID_RAW, message, &mut signature)
        .expect("a valid signing key signs");
    (public_key, signature)
}

/// Returns a one-dimensional array of the given bytes.
fn byte_array(bytes: &[u8]) -> Value<CurrentNetwork> {
    Value::Plaintext(Plaintext::Array(
        bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
        Default::default(),
    ))
}

/// Returns a minimal program that uses `falcon512.verify` in a finalize scope.
fn falcon512_verify_program() -> Program<CurrentNetwork> {
    let inputs = [
        FALCON512_SIGNATURE_SIZE_IN_BYTES,
        FALCON512_PUBLIC_KEY_SIZE_IN_BYTES,
        FALCON512_MESSAGE_SIZE_IN_BYTES,
        FALCON512_CONTEXT_SIZE_IN_BYTES,
    ]
    .iter()
    .enumerate()
    .map(|(index, length)| format!("    input r{index} as [u8; {length}u32].public;\n"))
    .collect::<String>();
    Program::from_str(&format!(
        r"
program falcon512_verify_test.aleo;

function verify:
{inputs}    async verify r0 r1 r2 r3 into r4;
    output r4 as falcon512_verify_test.aleo/verify.future;

finalize verify:
{inputs}    falcon512.verify r0 r1 r2 r3 into r4;
    assert.eq r4 true;

constructor:
    assert.eq true true;
"
    ))
    .unwrap()
}

// Tests that deploying a program with `falcon512.verify` is rejected before `ConsensusVersion::V25` and accepted at
// `V25`, and that its finalize scope accepts a valid signature and rejects an invalid one.
#[test]
#[ignore = "slow"]
fn test_falcon512_verify_before_and_at_v25() {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();

    // Start one block before V25 so that after adding an empty block we are exactly at V25.
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 1, rng);

    let program = falcon512_verify_program();

    // Deployment before V25 should be rejected by verification.
    let deployment = vm.deploy(&caller_private_key, &program, None, 0, None, rng).unwrap();
    let error = vm.check_transaction(&deployment, None, rng).unwrap_err();
    assert!(error.to_string().contains("not allowed before `ConsensusVersion::V25`"), "{error}");

    // Advance to V25 by adding an empty block.
    let block = sample_next_block(&vm, &caller_private_key, &[], rng).unwrap();
    vm.add_next_block(&block).unwrap();
    assert_eq!(vm.block_store().current_block_height(), v25_height);

    // Deployment at V25 should succeed.
    let deployment = vm.deploy(&caller_private_key, &program, None, 0, None, rng).unwrap();
    let block = sample_next_block(&vm, &caller_private_key, &[deployment], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1, "Deployment at V25 should be accepted");
    assert_eq!(block.transactions().num_rejected(), 0);
    assert_eq!(block.aborted_transaction_ids().len(), 0);
    vm.add_next_block(&block).unwrap();

    // An execution with a valid signature is accepted, and one with a different message is rejected in finalize.
    let message = [7u8; FALCON512_MESSAGE_SIZE_IN_BYTES];
    let context = [9u8; FALCON512_CONTEXT_SIZE_IN_BYTES];
    let (public_key, signature) = sign_falcon512(b"falcon512_verify_test.aleo", &message, &context);
    let mut other_message = message;
    other_message[0] ^= 1;
    for (message, is_valid) in [(message, true), (other_message, false)] {
        let inputs = [byte_array(&signature), byte_array(&public_key), byte_array(&message), byte_array(&context)];
        let execution = vm
            .execute(&caller_private_key, ("falcon512_verify_test.aleo", "verify"), inputs.iter(), None, 0, None, rng)
            .unwrap();
        let block = sample_next_block(&vm, &caller_private_key, &[execution], rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), usize::from(is_valid));
        assert_eq!(block.transactions().num_rejected(), usize::from(!is_valid));
        assert_eq!(block.aborted_transaction_ids().len(), 0);
        vm.add_next_block(&block).unwrap();
    }
}
