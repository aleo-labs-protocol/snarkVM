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

// Tests on the maximum number of array elements.
mod array_size;
// Tests on the `ecdsa.verify.p521.sha512` opcode.
mod ecdsa_p521_sha512;
mod finalize_register_cap;

// Tests on the `mldsa65.verify` opcode.
mod mldsa65_verify;
// Tests on the `snark.verify` and `snark.verify.batch` opcodes.
mod snark_verify;

use super::*;

/// The error of a deployment before V25 that uses an opcode that V25 introduces.
const V25_SYNTAX_ERROR: &str = "not allowed before `ConsensusVersion::V25`";

/// Returns an array of `u8` that holds `bytes`.
fn byte_array(bytes: &[u8]) -> Value<CurrentNetwork> {
    let elements = bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect();
    Value::Plaintext(Plaintext::Array(elements, Default::default()))
}

/// Checks that speculation of the first V25 block aborts `transaction`, frozen or not, with an error that contains
/// `expected_error`. The tip of `vm` is the block before V25.
fn assert_speculation_aborts_at_v25(
    vm: &VM<CurrentNetwork, LedgerType>,
    transaction: &Transaction<CurrentNetwork>,
    expected_error: &str,
    case: &str,
) {
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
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
        assert!(aborted[0].1.contains(expected_error), "{case}: {}", aborted[0].1);
    }
}

/// Returns a VM at the V25 height in which `program` is deployed.
///
/// Checks that the deployment is aborted with an error that contains `expected_error` in the first block of V25,
/// and accepted in the next block. Speculation aborts it in that block too, frozen or not, so a block that lists
/// it as rejected, with its program, does not match speculation.
fn deploy_across_v25(
    program: &Program<CurrentNetwork>,
    expected_error: &str,
    rng: &mut TestRng,
) -> VM<CurrentNetwork, LedgerType> {
    let caller_private_key = sample_genesis_private_key();

    // Initialize the VM at one less than the V25 height.
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 1, rng);

    // The deployment is aborted while the tip is before V25.
    let deployment = vm.deploy(&caller_private_key, program, None, 0, None, rng).unwrap();
    let error = vm.check_transaction(&deployment, None, rng).unwrap_err();
    assert!(error.to_string().contains(expected_error), "Unexpected error: {error}");
    // Speculation without `check_transaction`, as `check_speculate` runs it, aborts it too.
    assert_speculation_aborts_at_v25(&vm, &deployment, expected_error, "deployment");
    let block = sample_next_block(&vm, &caller_private_key, &[deployment], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 0);
    assert_eq!(block.transactions().num_rejected(), 0);
    assert_eq!(block.aborted_transaction_ids().len(), 1);
    vm.add_next_block(&block).unwrap();
    assert_eq!(vm.block_store().current_block_height(), v25_height);

    // The deployment is accepted at V25.
    let deployment = vm.deploy(&caller_private_key, program, None, 0, None, rng).unwrap();
    let block = sample_next_block(&vm, &caller_private_key, &[deployment], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().num_rejected(), 0);
    assert_eq!(block.aborted_transaction_ids().len(), 0);
    vm.add_next_block(&block).unwrap();
    vm
}
