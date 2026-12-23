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

//! The VM side of proof-less executions: the checks a proof-less execution must pass to enter a
//! block, and its finalization. A proof-less execution runs the finalize scope of the program
//! function that it calls.

use super::*;

use snarkvm_ledger_block::{ProoflessBody, ProoflessCall, ProoflessExecution, ProoflessFunction};
use snarkvm_synthesizer_process::ProcessExclusiveGuard;

/// The outcome of finalizing a proof-less execution in the block's speculative state.
pub(super) enum IntentOutcome<N: Network> {
    /// The fee is debited and the call is applied. The operations start with the fee debit.
    Accepted(Vec<FinalizeOperation<N>>),
    /// The fee is debited and the call is refused. The operation is the fee debit.
    Rejected(FinalizeOperation<N>),
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Returns `true` if the block at `block_height` may contain a proof-less execution of `function`.
    fn is_proofless_function_active_at(function: ProoflessFunction, block_height: u32) -> bool {
        N::CONSENSUS_VERSION(block_height).is_ok_and(|version| version >= function.consensus_version())
    }

    /// Checks the proof-less executions of a block at `height` against the ledger, before the block
    /// enters block storage. After insertion, a proof-less execution's own ID is in the ledger, so the
    /// uniqueness check here would fail.
    pub(super) fn check_proofless_executions_for_finalize(
        &self,
        height: u32,
        transactions: &Transactions<N>,
    ) -> Result<()> {
        for transaction in transactions.iter() {
            let transaction = transaction.transaction();
            if let Transaction::ProoflessExecution(id, signed) = transaction {
                ensure!(
                    !self.block_store().contains_transaction_id(id)?,
                    "Proof-less execution '{id}' already exists in the ledger"
                );
                self.check_proofless_execution_at(transaction, signed, height)?;
            }
        }
        Ok(())
    }

    /// Checks the signed proof-less execution for the block after the tip at `current_height`. A
    /// proof-less execution has no rejected ID.
    pub(super) fn check_proofless_execution_for_next_block(
        &self,
        transaction: &Transaction<N>,
        signed: &ProoflessExecution<N>,
        rejected_id: Option<Field<N>>,
        current_height: u32,
    ) -> Result<()> {
        ensure!(
            rejected_id.is_none(),
            "Transaction '{}' should not have a rejected ID (proof-less execution)",
            transaction.id()
        );
        let height = current_height.checked_add(1).ok_or_else(|| anyhow!("Block height overflow"))?;
        self.check_proofless_execution_at(transaction, signed, height)
    }

    /// Checks that the signed proof-less execution may be included in the block at `height`, and that
    /// the signer can pay its fee from the confirmed state.
    ///
    /// The transaction ID is unique in the ledger and the transaction is within the size limit;
    /// the callers check both.
    fn check_proofless_execution_at(
        &self,
        transaction: &Transaction<N>,
        signed: &ProoflessExecution<N>,
        height: u32,
    ) -> Result<()> {
        let body = &signed.body;
        let call = &body.call;
        // A proof-less execution may call the function, from the consensus version of the function.
        let function = call.function()?;
        ensure!(
            Self::is_proofless_function_active_at(function, height),
            "Proof-less executions are inactive at height {height}"
        );
        // The restrictions list applies to the call as it applies to the transitions of an execution: at the
        // height of the tip that the block at `height` extends.
        let (program_id, function_name) = (&call.program_id, &call.function_name);
        let tip_height = height.checked_sub(1).ok_or_else(|| anyhow!("Proof-less executions are not in genesis"))?;
        ensure!(
            !self.restrictions.is_call_restricted(program_id, function_name, &call.inputs, tip_height),
            "Proof-less execution calls '{program_id}/{function_name}' with a restriction at height {tip_height}"
        );
        self.ensure_proofless_call_edition(call)?;
        ensure!(
            self.block_store().get_block_hash(0)? == Some(body.genesis),
            "Proof-less execution is for genesis block '{}'",
            body.genesis
        );
        ensure!(height < body.expires_at, "Proof-less execution expired at height {}", body.expires_at);
        ensure!(
            self.block_store().find_block_height_from_state_root(body.state_root)?.is_some_and(|h| h < height),
            "Proof-less execution references the unknown state root '{}'",
            body.state_root
        );
        ensure!(*transaction.id() == transaction.to_root()?, "Incorrect proof-less execution ID");
        let total_fee = Self::proofless_execution_fee(signed)?;
        // The confirmed public balance of the signer covers the fee, as `check_fee` requires of the payer of a
        // public fee. Speculation aborts the transaction if the speculative balance falls short of the fee, and
        // otherwise finalize debits the fee from it.
        let Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) =
            self.finalize_store().get_value_confirmed(
                ProgramID::credits(),
                Identifier::from_str("account")?,
                &Plaintext::from(Literal::Address(body.signer)),
            )?
        else {
            bail!("Proof-less execution signer '{}' has no public balance", body.signer)
        };
        ensure!(
            *balance >= total_fee,
            "The signer has an insufficient public balance for the fee - has {}, requires {total_fee} microcredits",
            *balance
        );
        // The compute spend is within the transaction spend limit, as `check_fee` checks for an execution.
        let consensus_version = N::CONSENSUS_VERSION(height)?;
        let compute_spend = proofless_execution_compute_spend_in_microcredits(function);
        Self::ensure_within_transaction_spend_limit(
            "Transaction",
            &transaction.id(),
            compute_spend,
            consensus_version,
        )?;
        // `ProoflessExecution::verify` checks the network, the nonzero expiry height, the fee sum, the inputs of
        // the call and the signature.
        signed.verify()
    }

    /// Ensures that the call is for the edition of its program that the process holds, which is the
    /// edition whose finalize scope the VM runs.
    pub(super) fn ensure_proofless_call_edition(&self, call: &ProoflessCall<N>) -> Result<()> {
        let edition = *self.process().get_stack(call.program_id)?.program_edition();
        ensure!(
            call.edition == edition,
            "Proof-less execution calls '{}' at edition {}, but the program is at edition {edition}",
            call.program_id,
            call.edition
        );
        Ok(())
    }

    /// Returns the total fee of the signed proof-less execution, after checking its base fee
    /// covers the minimum.
    pub(super) fn proofless_execution_fee(signed: &ProoflessExecution<N>) -> Result<u64> {
        let body = &signed.body;
        let minimum = body.minimum_base_fee()?;
        ensure!(
            body.base_fee >= minimum,
            "Proof-less execution has an insufficient base fee - has {}, requires {minimum} microcredits",
            body.base_fee
        );
        body.total_fee()
    }

    /// Returns the rejected reason stored for a rejected proof-less execution: the program of the call,
    /// at its latest edition, and the function.
    pub(super) fn proofless_execution_rejection_reason(&self, signed: &ProoflessExecution<N>) -> RejectedReason<N> {
        let call = &signed.body.call;
        let edition = self.process().get_latest_edition_for_program(&call.program_id);
        RejectedReason::VM(Some((call.program_id, edition)), Some(call.function_name))
    }

    /// Returns the speculative `credits.aleo/account` balance of the address, or zero if it has none.
    fn proofless_execution_balance(&self, key: &Plaintext<N>) -> Result<u64> {
        let account = Identifier::from_str("account")?;
        match self.finalize_store().get_value_speculative(ProgramID::credits(), account, key)? {
            None => Ok(0),
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
            Some(_) => bail!("Invalid balance in 'credits.aleo/account' for key '{key}'"),
        }
    }

    /// Returns the speculative public balance of the signer after the fee of the signed proof-less
    /// execution, or `None` if the balance cannot pay the fee.
    pub(super) fn proofless_execution_balance_after_fee(&self, signed: &ProoflessExecution<N>) -> Result<Option<u64>> {
        let signer_key = Plaintext::from(Literal::Address(signed.body.signer));
        let signer_balance = self.proofless_execution_balance(&signer_key)?;
        Ok(signer_balance.checked_sub(Self::proofless_execution_fee(signed)?))
    }

    /// Debits the fee from the signer, then applies the call in a nested checkpoint of the block's
    /// atomic scope. A refused call rewinds to the fee debit. A call that is accepted without a
    /// write is an error, and so is a signer that cannot pay the fee: `atomic_speculate_inner` aborts
    /// such a transaction before it counts its compute spend, and does not call this for it.
    ///
    /// The fee debit is in the store before the call runs. The finalize scope of the call reads the
    /// signer's balance from the store, so it sees the balance after the fee.
    pub(super) fn finalize_proofless_execution(
        &self,
        process: &ProcessExclusiveGuard<'_, N>,
        signed: &ProoflessExecution<N>,
        state: FinalizeGlobalState,
    ) -> Result<IntentOutcome<N>> {
        let height = state.block_height();
        let body = &signed.body;
        let (program_id, function_name) = (&body.call.program_id, &body.call.function_name);
        let function = body.call.function()?;
        ensure!(
            Self::is_proofless_function_active_at(function, height),
            "Proof-less executions are inactive at height {height}"
        );
        self.ensure_proofless_call_edition(&body.call)?;

        let Some(balance_after_fee) = self.proofless_execution_balance_after_fee(signed)? else {
            bail!("The signer of the proof-less execution of '{program_id}/{function_name}' cannot pay the fee")
        };
        let account = Identifier::from_str("account")?;
        let signer_key = Plaintext::from(Literal::Address(body.signer));

        let store = self.finalize_store();
        ensure!(store.is_atomic_in_progress(), "Proof-less execution finalization requires an atomic block scope");
        let fee_operation =
            store.update_key_value(ProgramID::credits(), account, signer_key, amount_value(balance_after_fee))?;

        store.atomic_checkpoint();
        match self.finalize_proofless_call(process, state, body, function) {
            // An accepted call must write. An accepted and a rejected proof-less execution keep the same ID, so
            // only their finalize operations tell them apart.
            Ok(Some(call_operations)) if call_operations.is_empty() => {
                store.atomic_rewind();
                bail!("The proof-less execution of '{program_id}/{function_name}' was accepted without a write")
            }
            Ok(Some(call_operations)) => {
                store.clear_latest_checkpoint();
                let mut operations = Vec::with_capacity(1 + call_operations.len());
                operations.push(fee_operation);
                operations.extend(call_operations);
                Ok(IntentOutcome::Accepted(operations))
            }
            Ok(None) => {
                store.atomic_rewind();
                Ok(IntentOutcome::Rejected(fee_operation))
            }
            Err(error) => {
                store.atomic_rewind();
                Err(error)
            }
        }
    }

    /// Runs the finalize scope of the `credits.aleo` function that the body calls, for a call by the
    /// signer of the body. Returns `None` if the scope fails; the scope then leaves no write.
    ///
    /// The body of the function does not run. `ProoflessExecution::verify` checks its assertions.
    /// A `bond_validator` that would grow the committee past its maximum size also returns `None`, as
    /// `prepare_for_execution` rejects its execution.
    fn finalize_proofless_call(
        &self,
        process: &ProcessExclusiveGuard<'_, N>,
        state: FinalizeGlobalState,
        body: &ProoflessBody<N>,
        function: ProoflessFunction,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let (program_id, function_name) = (&body.call.program_id, &body.call.function_name);
        if function == ProoflessFunction::BondValidator
            && let Err(error) =
                self.ensure_committee_size_after_bonds(state, self.finalize_store(), HashSet::from([body.signer]))
        {
            trace!("Failed to finalize the proof-less execution of '{program_id}/{function_name}' - {error}");
            return Ok(None);
        }
        // The arguments are the operands of the `async` instruction in the body of the function: the signer,
        // then the inputs of the function. `claim_unbond_public` does not pass its signer.
        let signer = match function {
            ProoflessFunction::ClaimUnbondPublic => None,
            _ => Some(Value::from(Literal::Address(body.signer))),
        };
        let arguments: Vec<_> =
            signer.into_iter().chain(body.call.inputs.iter().cloned().map(Value::Plaintext)).collect();
        match process.finalize_credits_function(state, self.finalize_store(), function_name, arguments) {
            Ok(operations) => Ok(Some(operations)),
            Err(error) => {
                trace!("Failed to finalize the proof-less execution of '{program_id}/{function_name}' - {error}");
                Ok(None)
            }
        }
    }
}

/// Returns the `u64` mapping value for `amount`.
fn amount_value<N: Network>(amount: u64) -> Value<N> {
    Value::from(Literal::U64(U64::new(amount)))
}
