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

/// The error of a deployment from V25 that uses `snark.verify` or `snark.verify.batch`.
const DEPLOYMENT_ERROR: &str =
    "program uses `snark.verify` or `snark.verify.batch`, which are not allowed from `ConsensusVersion::V25`";

/// Returns a program `{name}.aleo` whose `verify` finalize scope runs `opcode`.
fn program(name: &str, opcode: &str) -> Program<CurrentNetwork> {
    let (key_type, input_type) = match opcode {
        "snark.verify" => ("[u8; 8u32]", "[field; 1u32]"),
        "snark.verify.batch" => ("[[u8; 8u32]; 1u32]", "[[[field; 1u32]; 1u32]; 1u32]"),
        _ => panic!("Unexpected opcode '{opcode}'"),
    };
    Program::from_str(&format!(
        r"
program {name}.aleo;

function verify:
    input r0 as {key_type}.public;
    input r1 as {input_type}.public;
    input r2 as [u8; 8u32].public;
    async verify r0 r1 r2 into r3;
    output r3 as {name}.aleo/verify.future;

finalize verify:
    input r0 as {key_type}.public;
    input r1 as {input_type}.public;
    input r2 as [u8; 8u32].public;
    {opcode} r0 3u8 r1 r2 into r3;

constructor:
    assert.eq true true;
"
    ))
    .unwrap()
}

/// Checks that a deployment of a program that uses `opcode` is accepted while the tip is before V25, and that a
/// deployment that passed `check_transaction` then is aborted once the tip is at V25, frozen or not.
fn check_deployment_across_v25(opcode: &str) {
    let rng = &mut TestRng::default();
    let caller_private_key = sample_genesis_private_key();

    // Initialize the VM at one less than the V25 height.
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 1, rng);

    // While the tip is before V25, both deployments pass `check_transaction`.
    let accepted =
        vm.deploy(&caller_private_key, &program("snark_verify_accepted", opcode), None, 0, None, rng).unwrap();
    let held = vm.deploy(&caller_private_key, &program("snark_verify_held", opcode), None, 0, None, rng).unwrap();
    vm.check_transaction(&accepted, None, rng).unwrap();
    vm.check_transaction(&held, None, rng).unwrap();

    // The block at the V25 height is built on a V24 tip, and accepts the first deployment.
    let block = sample_next_block(&vm, &caller_private_key, &[accepted], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().num_rejected(), 0);
    assert_eq!(block.aborted_transaction_ids().len(), 0);
    vm.add_next_block(&block).unwrap();
    assert_eq!(vm.block_store().current_block_height(), v25_height);

    // Once the tip is at V25, `check_transaction` rejects the second deployment.
    let error = vm.check_transaction(&held, None, rng).unwrap_err();
    assert!(error.to_string().contains(DEPLOYMENT_ERROR), "Unexpected error: {error}");
    // Speculation without `check_transaction`, as `check_speculate` runs it, aborts it too.
    let previous_hash = vm.block_store().get_block_hash(v25_height).unwrap().unwrap();
    let previous_block = vm.block_store().get_block(&previous_hash).unwrap().unwrap();
    let timestamp = previous_block.timestamp().saturating_add(CurrentNetwork::BLOCK_TIME as i64);
    let state =
        FinalizeGlobalState::from(v25_height as u64 + 1, v25_height + 1, Some(timestamp), [0u8; 32], None, None);
    for deployments_frozen in [false, true] {
        let (_, confirmed, aborted, _) = vm
            .atomic_speculate(
                state,
                CurrentNetwork::BLOCK_TIME as i64,
                None,
                vec![],
                None.into(),
                vec![held.clone()],
                deployments_frozen,
            )
            .unwrap();
        assert!(confirmed.is_empty(), "deployments_frozen: {deployments_frozen}");
        assert_eq!(aborted.len(), 1, "deployments_frozen: {deployments_frozen}");
        assert!(aborted[0].1.contains(DEPLOYMENT_ERROR), "{}", aborted[0].1);
    }
    let block = sample_next_block(&vm, &caller_private_key, &[held], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 0);
    assert_eq!(block.transactions().num_rejected(), 0);
    assert_eq!(block.aborted_transaction_ids().len(), 1);
    vm.add_next_block(&block).unwrap();

    // A new deployment of the same program is rejected too.
    let deployment = vm.deploy(&caller_private_key, &program("snark_verify_held", opcode), None, 0, None, rng).unwrap();
    let error = vm.check_transaction(&deployment, None, rng).unwrap_err();
    assert!(error.to_string().contains(DEPLOYMENT_ERROR), "Unexpected error: {error}");
}

#[test]
#[ignore = "slow"]
fn test_snark_verify_deployment_across_v25() {
    check_deployment_across_v25("snark.verify");
}

#[test]
#[ignore = "slow"]
fn test_snark_verify_batch_deployment_across_v25() {
    check_deployment_across_v25("snark.verify.batch");
}
