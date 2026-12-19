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

use console::program::{Ciphertext, Entry, Future};
use snarkvm_ledger_block::{Input, Output, Transition};

const ERROR: &str = "program contains an array that exceeds the maximum allowed size of 2048 elements";
const EXECUTION_ERROR: &str = "carries an array that exceeds the maximum allowed size of 2048 elements";

// This test verifies that:
// - a program with an array of 8192 elements cannot be deployed before `V25`, and can be deployed at `V25`.
// - a transaction can pass the array as a public input, and finalize can store it in a mapping.
#[test]
#[ignore = "slow"]
fn test_array_of_8192_elements() {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();
    let program = Program::from_str(
        r"
program array_size.aleo;

mapping data:
    key as u8.public;
    value as [u8; 8192u32].public;

function store:
    input r0 as [u8; 8192u32].public;
    async store r0 into r1;
    output r1 as array_size.aleo/store.future;

finalize store:
    input r0 as [u8; 8192u32].public;
    set r0 into data[0u8];

constructor:
    assert.eq true true;
",
    )
    .unwrap();
    let vm = deploy_across_v25(&program, ERROR, rng);

    // Store an array in the mapping.
    let elements = (0..8192).map(|_| Plaintext::from(Literal::U8(U8::rand(rng)))).collect();
    let input = Value::Plaintext(Plaintext::Array(elements, Default::default()));
    let execution = vm
        .execute(&caller_private_key, ("array_size.aleo", "store"), [input.clone()].into_iter(), None, 0, None, rng)
        .unwrap();
    let block = sample_next_block(&vm, &caller_private_key, &[execution], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    vm.add_next_block(&block).unwrap();
    let stored = vm
        .finalize_store()
        .get_value_confirmed(
            ProgramID::from_str("array_size.aleo").unwrap(),
            Identifier::from_str("data").unwrap(),
            &Plaintext::from_str("0u8").unwrap(),
        )
        .unwrap();
    assert_eq!(stored, Some(input));
}

// This test verifies that a program cannot be deployed before `V25` if only a command or an instruction in finalize
// declares an array of more than 2048 elements.
#[test]
#[ignore = "slow"]
fn test_array_declared_in_finalize_is_rejected_before_v25() {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();
    let vm = sample_vm_at_height(CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap() - 1, rng);

    for (index, command) in [
        "get.dynamic r0 r0 r0[r0] into r1 as [u8; 2049u32];",
        "hash.keccak256.native.raw 0u8 into r1 as [boolean; 2049u32];",
    ]
    .into_iter()
    .enumerate()
    {
        let program = Program::from_str(&format!(
            r"
program array_size_{index}.aleo;

function foo:
    input r0 as field.public;
    async foo r0 into r1;
    output r1 as array_size_{index}.aleo/foo.future;

finalize foo:
    input r0 as field.public;
    {command}

constructor:
    assert.eq true true;
"
        ))
        .unwrap();
        let deployment = vm.deploy(&caller_private_key, &program, None, 0, None, rng).unwrap();
        let error = vm.check_transaction(&deployment, None, rng).unwrap_err();
        assert!(error.to_string().contains(ERROR), "Unexpected error for '{command}': {error}");
    }
}

// This test verifies that a program cannot declare an array of more than 8192 elements.
#[test]
fn test_array_of_8193_elements_is_rejected() {
    let program =
        |length: u32| format!("program array_size.aleo;\nfunction foo:\n    input r0 as [u8; {length}u32].public;");
    assert!(Program::<CurrentNetwork>::from_str(&program(8192)).is_ok());
    assert!(Program::<CurrentNetwork>::from_str(&program(8193)).is_err());
}

// This test verifies that before `V25`, speculation aborts a deployment that declares an array of more than 2048
// elements where only `Stack::new` would otherwise see it, frozen or not. Each program fails `Stack::new` for
// another reason, so it is deployed with the verifying keys of a valid program.
#[test]
#[ignore = "slow"]
fn test_array_unseen_by_stack_is_aborted_before_v25() {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 1, rng);

    let program = |body: &str| {
        Program::<CurrentNetwork>::from_str(&format!(
            r"
program array_size_unseen.aleo;

function foo:
    input r0 as u8.public;
    {body}

constructor:
    assert.eq true true;
"
        ))
        .unwrap()
    };
    let valid = vm.deploy(&caller_private_key, &program("add r0 r0 into r1;"), None, 0, None, rng).unwrap();
    let valid = valid.deployment().unwrap();

    let previous_hash = vm.block_store().get_block_hash(v25_height - 1).unwrap().unwrap();
    let previous_block = vm.block_store().get_block(&previous_hash).unwrap().unwrap();
    let timestamp = previous_block.timestamp().saturating_add(CurrentNetwork::BLOCK_TIME as i64);
    let state = FinalizeGlobalState::from(v25_height as u64, v25_height, Some(timestamp), [0u8; 32], None, None);

    let cast_operands = vec!["r0"; 2049].join(" ");
    for body in [
        "serialize.bits.raw r0 ([u8; 2049u32]) into r1 ([boolean; 8u32]);".to_string(),
        "deserialize.bits.raw r0 ([boolean; 8u32]) into r1 ([u8; 2049u32]);".to_string(),
        "hash.bhp256 r0 into r1 as [u8; 2049u32];".to_string(),
        format!("cast {cast_operands} into r1 as [u8; 2u32];"),
    ] {
        let program = program(&body);
        let deployment = Deployment::new(
            0,
            program.clone(),
            valid.verifying_keys().clone(),
            valid.program_checksum().map(|_| program.to_checksum()),
            valid.program_owner(),
        )
        .unwrap();
        let deployment_id = deployment.to_deployment_id().unwrap();
        let owner = ProgramOwner::new(&caller_private_key, deployment_id, rng).unwrap();
        let authorization = vm.authorize_fee_public(&caller_private_key, 1_000_000, 0, deployment_id, rng).unwrap();
        let fee = vm.execute_fee_authorization(authorization, None, rng).unwrap();
        let transaction = Transaction::from_deployment(owner, deployment, fee).unwrap();

        for deployments_frozen in [false, true] {
            let (_, confirmed, aborted, _) = vm
                .atomic_speculate(
                    state,
                    CurrentNetwork::BLOCK_TIME as i64,
                    None,
                    vec![],
                    None.into(),
                    vec![transaction.clone()],
                    deployments_frozen,
                )
                .unwrap();
            assert!(confirmed.is_empty(), "'{body}', deployments_frozen: {deployments_frozen}");
            assert_eq!(aborted.len(), 1, "'{body}', deployments_frozen: {deployments_frozen}");
            assert!(aborted[0].1.contains(ERROR), "'{body}': {}", aborted[0].1);
        }
    }
}

// This test verifies that before `V25`, speculation aborts an execution that carries an array of more than 2048
// elements, frozen or not: in a public input, in a future argument, in a future nested in a future argument, or in
// a public record entry. The array replaces a value of the proven execution. A value is not part of the transition
// ID, so the fee stays valid.
#[test]
#[ignore = "slow"]
fn test_execution_array_is_aborted_before_v25() {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 2, rng);

    let program = Program::from_str(
        r"
program array_execution.aleo;

record token:
    owner as address.private;
    data as [u8; 4u32].public;

function run:
    input r0 as [u8; 4u32].public;
    cast self.caller r0 into r1 as token.record;
    async run r0 into r2;
    output r1 as token.record;
    output r2 as array_execution.aleo/run.future;

finalize run:
    input r0 as [u8; 4u32].public;
    assert.eq true true;

constructor:
    assert.eq true true;
",
    )
    .unwrap();
    let deployment = vm.deploy(&caller_private_key, &program, None, 0, None, rng).unwrap();
    let block = sample_next_block(&vm, &caller_private_key, &[deployment], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    vm.add_next_block(&block).unwrap();
    assert_eq!(vm.block_store().current_block_height(), v25_height - 1);

    let input = Value::from_str("[0u8, 1u8, 2u8, 3u8]").unwrap();
    let transaction = vm
        .execute(&caller_private_key, ("array_execution.aleo", "run"), [input].into_iter(), None, 0, None, rng)
        .unwrap();
    let execution = transaction.execution().unwrap();
    let transition = execution.peek().unwrap();
    let with_values = |inputs: Vec<Input<CurrentNetwork>>, outputs: Vec<Output<CurrentNetwork>>| {
        let transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            inputs,
            outputs,
            *transition.tpk(),
            *transition.tcm(),
            *transition.scm(),
        )
        .unwrap();
        let execution =
            Execution::from([transition].into_iter(), execution.global_state_root(), execution.proof().cloned())
                .unwrap();
        Transaction::from_execution(execution, transaction.fee_transition()).unwrap()
    };

    let array = Plaintext::Array(vec![Plaintext::from(Literal::U8(U8::new(0))); 2049], Default::default());
    let future = |arguments| Future::new(*transition.program_id(), *transition.function_name(), arguments);
    let Input::Public(input_hash, _) = &transition.inputs()[0] else { panic!("Expected a public input") };
    let Output::Record(commitment, checksum, Some(record), sender) = &transition.outputs()[0] else {
        panic!("Expected a record output")
    };
    let Output::Future(future_hash, _) = &transition.outputs()[1] else { panic!("Expected a future output") };
    let record = Record::<CurrentNetwork, Ciphertext<CurrentNetwork>>::from_ciphertext(
        record.owner().clone(),
        [(Identifier::from_str("data").unwrap(), Entry::Public(array.clone()))].into_iter().collect(),
        *record.nonce(),
        *record.version(),
    )
    .unwrap();
    let outputs_with_future =
        |future| vec![transition.outputs()[0].clone(), Output::Future(*future_hash, Some(future))];

    for (case, transaction) in [
        (
            "public input",
            with_values(vec![Input::Public(*input_hash, Some(array.clone()))], transition.outputs().to_vec()),
        ),
        (
            "future argument",
            with_values(
                transition.inputs().to_vec(),
                outputs_with_future(future(vec![Argument::Plaintext(array.clone())])),
            ),
        ),
        (
            "nested future argument",
            with_values(
                transition.inputs().to_vec(),
                outputs_with_future(future(vec![Argument::Future(future(vec![Argument::Plaintext(array.clone())]))])),
            ),
        ),
        (
            "public record entry",
            with_values(transition.inputs().to_vec(), vec![
                Output::Record(*commitment, *checksum, Some(record), *sender),
                transition.outputs()[1].clone(),
            ]),
        ),
    ] {
        let previous_hash = vm.block_store().get_block_hash(v25_height - 1).unwrap().unwrap();
        let previous_block = vm.block_store().get_block(&previous_hash).unwrap().unwrap();
        let timestamp = previous_block.timestamp().saturating_add(CurrentNetwork::BLOCK_TIME as i64);
        let state = FinalizeGlobalState::from(v25_height as u64, v25_height, Some(timestamp), [0u8; 32], None, None);
        for deployments_frozen in [false, true] {
            let (_, confirmed, aborted, _) = vm
                .atomic_speculate(
                    state,
                    CurrentNetwork::BLOCK_TIME as i64,
                    None,
                    vec![],
                    None.into(),
                    vec![transaction.clone()],
                    deployments_frozen,
                )
                .unwrap();
            assert!(confirmed.is_empty(), "{case}, deployments_frozen: {deployments_frozen}");
            assert_eq!(aborted.len(), 1, "{case}, deployments_frozen: {deployments_frozen}");
            assert!(aborted[0].1.contains(EXECUTION_ERROR), "{case}: {}", aborted[0].1);
        }
    }
}
