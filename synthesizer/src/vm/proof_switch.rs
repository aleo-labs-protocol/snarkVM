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

//! The VM side of the proof switch. See `snarkvm_synthesizer_process::aleo_protocol_controls`.
//!
//! Each proof system has a switch. `varuna` is the only proof system, so every deployment and every
//! execution rests on it, and "proofs are disabled" means that `varuna` is disabled.
//!
//! While proofs are disabled in a block, every deployment is frozen (see `deployment_freeze.rs`)
//! and every execution is rejected with its fee charged, without its proof being verified. An
//! execution is charged only through a signed `fee_public`; one with a `fee_private`, or no fee, is
//! aborted. The vote that flips a switch is a built-in transaction, tallied in `builtin.rs`.

use super::*;

use snarkvm_synthesizer_process::aleo_protocol_controls::{FreezeWindow, ProofSystem, read_proof_switch};

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Returns the committed switch window of `system` that applies to the block at `block_height`,
    /// or `None` if the switch is not enforced at that height or no vote on the system has passed.
    ///
    /// The value is read from committed finalize state, so it ignores writes made earlier in the
    /// block being built or checked. Callers read it once per block and pass it on.
    pub(super) fn proof_switch(&self, system: ProofSystem, block_height: u32) -> Result<Option<FreezeWindow>> {
        read_proof_switch(self.finalize_store(), block_height, system)
    }

    /// Returns `true` if proofs are disabled in the block at `block_height` (the consensus rule): the
    /// `varuna` system is disabled. Every deployment and every execution rests on `varuna`, because it
    /// is the only proof system.
    pub fn are_proofs_disabled_at(&self, block_height: u32) -> Result<bool> {
        Ok(self
            .proof_switch(ProofSystem::Varuna, block_height)?
            .is_some_and(|window| window.is_frozen_at(block_height)))
    }

    /// Returns the controls in force in the block at `block_height`, from committed state. While
    /// proofs are disabled, every deployment is frozen.
    pub(super) fn block_controls_at(&self, block_height: u32) -> Result<BlockControls> {
        let proofs_disabled = self.are_proofs_disabled_at(block_height)?;
        let deployments_frozen = proofs_disabled || self.is_deployment_frozen_at(block_height)?;
        Ok(BlockControls { deployments_frozen, proofs_disabled })
    }

    /// Returns the switch window of `system` if node policy should turn the transactions that rest
    /// on it away for the block at `next_height`, the block after a tip the caller has already
    /// read. A vote writes a window that starts in the block after it, so for such a window this is
    /// `Some` exactly when `system` is disabled in the block at `next_height`.
    pub fn proof_switch_policy_at(&self, system: ProofSystem, next_height: u32) -> Result<Option<FreezeWindow>> {
        Ok(self.proof_switch(system, next_height)?.filter(|window| window.is_policy_active_at(next_height)))
    }

    /// Checks the confirmed transactions of a block at `block_height` in which proofs are disabled:
    /// none is an accepted deployment or execution, and every rejected deployment or execution
    /// carries a signed fee. So no transaction of the block rests on a proof.
    pub(super) fn ensure_no_proof_is_confirmed(block_height: u32, transactions: &Transactions<N>) -> Result<()> {
        for transaction in transactions.iter() {
            match transaction {
                ConfirmedTransaction::AcceptedDeploy(..) => {
                    bail!("Block {block_height} accepts deployment '{}' while proofs are disabled", transaction.id())
                }
                ConfirmedTransaction::AcceptedExecute(..) => {
                    bail!("Block {block_height} accepts execution '{}' while proofs are disabled", transaction.id())
                }
                ConfirmedTransaction::RejectedDeploy(_, Transaction::Fee(_, fee), ..)
                | ConfirmedTransaction::RejectedExecute(_, Transaction::Fee(_, fee), ..) => ensure!(
                    fee.signature().is_some(),
                    "Block {block_height} rejects '{}' with a fee that is not a signature while proofs are disabled",
                    transaction.id()
                ),
                _ => (),
            }
        }
        Ok(())
    }

    /// Performs the cheap checks on an execution while proofs are disabled, none of which touch a
    /// proof. On failure, the execution is aborted; on success, it is rejected with its fee charged.
    ///
    /// This runs from `should_abort_transaction`, so the block builder and the block checker run
    /// the same checks. The fee signature is checked separately: in `prepare_for_speculate` when
    /// building, and in `check_transactions` (as the fee of a rejected execution) when checking.
    pub(crate) fn check_disabled_execution_cheap(
        &self,
        transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<()> {
        let Transaction::Execute(id, execution_id, execution, fee) = transaction else {
            bail!("Transaction '{}' is not an execution", transaction.id());
        };

        // The fee: present, a signature, and bound to this execution. Only a signed fee can be charged
        // without a proof.
        let Some(fee) = fee else {
            bail!("Execution '{id}' has no fee to charge while proofs are disabled");
        };
        ensure!(fee.signature().is_some(), "The fee of execution '{id}' is not a signature while proofs are disabled");
        ensure!(
            fee.deployment_or_execution_id()? == *execution_id,
            "The fee of execution '{id}' is not bound to its execution ID"
        );

        // Size: the transaction is within `MAX_TRANSACTION_SIZE`.
        let max_transaction_size = consensus_config_value_by_version!(N, MAX_TRANSACTION_SIZE, consensus_version)
            .ok_or(anyhow!("Failed to fetch maximum transaction size"))?;
        Self::ensure_transaction_size(transaction, max_transaction_size)?;

        // The fee amount and the compute spend, as `check_fee` computes them. `execution_cost` walks
        // the programs' stacks and finalize scopes; it never touches a proof.
        let (minimum_cost, cost_details) = execution_cost(&self.process, execution, consensus_version)?;
        let compute_spend = execute_compute_cost_in_microcredits(cost_details, consensus_version);
        Self::ensure_within_transaction_spend_limit("Execution", id, compute_spend, consensus_version)?;
        let base_fee = *fee.base_amount()?;
        ensure!(
            base_fee >= minimum_cost,
            "Execution '{id}' has an insufficient base fee - has {base_fee}, requires {minimum_cost} microcredits"
        );

        // Restricted transitions, as `check_transaction` checks them: at the height of the tip.
        let block_height = self.block_store().current_block_height();
        ensure!(
            !self.restrictions.contains_restricted_transitions(execution, block_height),
            "Execution '{id}' contains a restricted transition"
        );
        Ok(())
    }

    /// Verifies the fee of a transaction that is rejected without being verified (see
    /// `BlockControls`), and the transaction's uniqueness in the ledger. Unlike `check_transaction`,
    /// this never builds a deployment's stack and never verifies the deployment or the execution.
    ///
    /// The uniqueness of the transaction's transition elements against the ledger and the block is
    /// checked in `should_abort_transaction`.
    pub(crate) fn check_unverified_fee(&self, transaction: &Transaction<N>) -> Result<()> {
        let (id, deployment_or_execution_id, fee) = match transaction {
            Transaction::Deploy(id, deployment_id, _, _, fee) => (id, deployment_id, fee),
            Transaction::Execute(id, execution_id, _, Some(fee)) => (id, execution_id, fee),
            Transaction::Execute(id, _, _, None) => {
                bail!("Execution '{id}' has no fee to charge while proofs are disabled")
            }
            _ => bail!("Transaction '{}' is not a deployment or an execution", transaction.id()),
        };
        // Ensure the transaction ID is unique.
        if self.block_store().contains_transaction_id(id)? {
            bail!("Transaction '{id}' already exists in the ledger")
        }
        // Verify the fee, bound to the deployment or execution ID. This is the same check as for any fee.
        self.check_fee_internal(fee, *deployment_or_execution_id, false)
    }

    /// Returns the rejected reason stored for an execution rejected while proofs are disabled: the
    /// program and function of its root transition, as a failed finalize of that call is recorded.
    pub(super) fn disabled_execution_rejection_reason(&self, execution: &Execution<N>) -> Result<RejectedReason<N>> {
        let root = execution.peek()?;
        let program_id = *root.program_id();
        let edition = self.process().get_latest_edition_for_program(&program_id);
        Ok(RejectedReason::VM(Some((program_id, edition)), Some(*root.function_name())))
    }
}
