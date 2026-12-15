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

use console::types::U8;

/// A program whose `verify` finalize scope stores the result of `mldsa65.verify` in `results[r3]`.
const PROGRAM: &str = r"
program mldsa65_verify.aleo;

mapping results:
    key as u8.public;
    value as boolean.public;

function verify:
    input r0 as [[u8; 1103u32]; 3u32].public;
    input r1 as [u8; 1952u32].public;
    input r2 as [[u8; 662u32]; 5u32].public;
    input r3 as u8.public;
    async verify r0 r1 r2 r3 into r4;
    output r4 as mldsa65_verify.aleo/verify.future;

finalize verify:
    input r0 as [[u8; 1103u32]; 3u32].public;
    input r1 as [u8; 1952u32].public;
    input r2 as [[u8; 662u32]; 5u32].public;
    input r3 as u8.public;
    mldsa65.verify r0 r1 r2 into r4;
    set r4 into results[r3];

constructor:
    assert.eq true true;
";

/// Returns the hex-decoded NIST ACVP vector called `name`.
fn vector(name: &str) -> Vec<u8> {
    let vectors = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../console/algorithms/src/mldsa65/resources/acvp_vectors.txt"
    ));
    let line = vectors
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing test vector '{name}'"));
    hex::decode(line).unwrap()
}

/// Returns `bytes` as a `[[u8; bytes.len() / parts]; parts]` value.
fn nested_byte_array(bytes: &[u8], parts: usize) -> Value<CurrentNetwork> {
    let byte_array = |bytes: &[u8]| {
        Plaintext::Array(
            bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
            Default::default(),
        )
    };
    let plaintext = match parts {
        1 => byte_array(bytes),
        _ => Plaintext::Array(bytes.chunks(bytes.len() / parts).map(byte_array).collect(), Default::default()),
    };
    Value::Plaintext(plaintext)
}

// A program that uses `mldsa65.verify` is rejected before V25 and accepted from V25. Its finalize scope stores `true`
// for a NIST ACVP signature and `false` once a bit of the message is flipped.
#[test]
#[ignore = "slow"]
fn test_mldsa65_verify_across_v25() -> Result<()> {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();
    let program = Program::from_str(PROGRAM)?;

    // Transactions are checked at the consensus version of the latest block, which is one before V25.
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let vm = sample_vm_at_height(v25_height - 1, rng);

    let deployment = vm.deploy(&caller_private_key, &program, None, 0, None, rng)?;
    let block = sample_next_block(&vm, &caller_private_key, &[deployment], rng)?;
    assert_eq!(block.transactions().num_accepted(), 0);
    assert_eq!(block.aborted_transaction_ids().len(), 1);
    vm.add_next_block(&block)?;
    assert_eq!(vm.block_store().current_block_height(), v25_height);

    let deployment = vm.deploy(&caller_private_key, &program, None, 0, None, rng)?;
    let block = sample_next_block(&vm, &caller_private_key, &[deployment], rng)?;
    assert_eq!(block.transactions().num_accepted(), 1);
    vm.add_next_block(&block)?;

    let signature = nested_byte_array(&vector("valid_signature"), 3);
    let public_key = nested_byte_array(&vector("valid_public_key"), 1);
    let message = vector("valid_message");
    let mut flipped_message = message.clone();
    flipped_message[0] ^= 1;

    for (key, message, expected) in [(0u8, &message, true), (1u8, &flipped_message, false)] {
        let inputs = [
            signature.clone(),
            public_key.clone(),
            nested_byte_array(message, 5),
            Value::from_str(&format!("{key}u8"))?,
        ];
        let execution =
            vm.execute(&caller_private_key, ("mldsa65_verify.aleo", "verify"), inputs.into_iter(), None, 0, None, rng)?;
        let block = sample_next_block(&vm, &caller_private_key, &[execution], rng)?;
        assert_eq!(block.transactions().num_accepted(), 1);
        vm.add_next_block(&block)?;

        let stored = vm.finalize_store().get_value_confirmed(
            ProgramID::from_str("mldsa65_verify.aleo")?,
            Identifier::from_str("results")?,
            &Plaintext::from_str(&format!("{key}u8"))?,
        )?;
        assert_eq!(stored, Some(Value::from_str(&expected.to_string())?), "results[{key}u8]");
    }
    Ok(())
}

// `mldsa65.verify` costs a base of 115,000 plus 30 per byte of the message. The key and signature are not priced by
// size.
#[test]
#[ignore = "slow"]
fn test_mldsa65_verify_cost() -> Result<()> {
    use snarkvm_synthesizer_process::{ConsensusFeeVersion, cost_per_command};

    // These two values mirror their counterparts in cost.rs within synthesizer/process.
    const MLDSA65_VERIFY_BASE_COST: u64 = 115_000;
    const HASH_PER_BYTE_COST: u64 = 30;

    let program = Program::<CurrentNetwork>::from_str(PROGRAM)?;
    let process = Process::<CurrentNetwork>::load()?;
    process.lock().add_program(&program)?;
    let stack = process.get_stack(program.id())?;

    let finalize = program.get_function_ref(&Identifier::from_str("verify")?)?.finalize_logic().unwrap().clone();
    let finalize_types = stack.get_finalize_types(finalize.name())?;
    let command = finalize
        .commands()
        .iter()
        .find(|command| matches!(command, Command::Instruction(crate::Instruction::MLDSA65Verify(_))))
        .unwrap();
    let cost =
        cost_per_command(&stack, &finalize_types, command, ConsensusFeeVersion::V3, Some(ConsensusVersion::V25))?;
    // The message is a `[[u8; 662u32]; 5u32]`.
    assert_eq!(cost, MLDSA65_VERIFY_BASE_COST + HASH_PER_BYTE_COST * 3310);
    Ok(())
}
