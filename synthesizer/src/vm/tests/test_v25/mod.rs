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

// Tests on the `mldsa65.verify` opcode.
mod mldsa65_verify;

use super::*;

/// The error of a deployment before V25 that uses an opcode that V25 introduces.
const V25_SYNTAX_ERROR: &str = "not allowed before `ConsensusVersion::V25`";

/// Returns a VM at the V25 height in which `program` is deployed.
///
/// Checks that the deployment is aborted with an error that contains `expected_error` in the block before V25,
/// and accepted in the first block of V25. Also checks that before V25, a frozen deployment fails the
/// fee-only checks with the same error, so it is aborted rather than rejected with its program in the block.
fn deploy_across_v25(
    program: &Program<CurrentNetwork>,
    expected_error: &str,
    rng: &mut TestRng,
) -> VM<CurrentNetwork, LedgerType> {
    let caller_private_key = sample_genesis_private_key();

    // Initialize the VM at one less than the V25 height.
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 1, rng);

    // The deployment is aborted before V25.
    let deployment = vm.deploy(&caller_private_key, program, None, 0, None, rng).unwrap();
    let error = vm.check_transaction(&deployment, None, rng).unwrap_err();
    assert!(error.to_string().contains(expected_error), "Unexpected error: {error}");
    let error = vm.check_frozen_deployment_cheap(&deployment, ConsensusVersion::V24).unwrap_err();
    assert!(error.to_string().contains(expected_error), "Unexpected frozen error: {error}");
    vm.check_frozen_deployment_cheap(&deployment, ConsensusVersion::V25).unwrap();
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
