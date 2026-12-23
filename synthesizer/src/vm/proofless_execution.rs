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
//! block, and its finalization. The VM evaluates the body of the program function that a proof-less
//! execution calls, as the program defines it, and then runs the finalize scope of the function on the
//! arguments that the body passes to it.
//!
//! A proof-less execution is a proof-less transaction: an account signature authorizes it in place of a
//! proof. The checks of the header of its body, its fee and the frame of its finalization are the same
//! for every proof-less transaction. They are in the methods named for the intent, which take the header
//! and the minimum base fee, and not the payload.

use super::*;

use console::program::Future;
use snarkvm_ledger_block::{IntentHeader, ProoflessBody, ProoflessExecution, ProoflessFunction};
use snarkvm_synthesizer_process::ProcessExclusiveGuard;

/// The outcome of finalizing a proof-less transaction in the block's speculative state.
pub(super) enum IntentOutcome<N: Network> {
    /// The fee is debited and the payload is applied. The operations start with the fee debit.
    Accepted(Vec<FinalizeOperation<N>>),
    /// The fee is debited and the payload is refused. The operation is the fee debit.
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
        // The body of the function accepts the call. No proof shows it, so the VM evaluates the body.
        self.evaluate_proofless_call(body)?;
        let compute_spend = proofless_execution_compute_spend_in_microcredits(function);
        self.check_intent_at(transaction, &body.header, signed.minimum_base_fee()?, compute_spend, height)?;
        // `ProoflessExecution::verify` checks the network, the nonzero expiry height, the fee sum and the signature.
        signed.verify()
    }

    /// Checks what every proof-less transaction must pass to be included in the block at `height`, beside
    /// the rules of its payload and its signature: the chain, the expiry height, the state root, the ID,
    /// the fee, and that the signer can pay the fee from the confirmed state.
    ///
    /// `header` is the header of the body of `transaction`. `minimum_base_fee` and `compute_spend` are
    /// those of its payload.
    pub(super) fn check_intent_at(
        &self,
        transaction: &Transaction<N>,
        header: &IntentHeader<N>,
        minimum_base_fee: u64,
        compute_spend: u64,
        height: u32,
    ) -> Result<()> {
        ensure!(
            self.block_store().get_block_hash(0)? == Some(header.genesis),
            "Proof-less transaction is for genesis block '{}'",
            header.genesis
        );
        ensure!(height < header.expires_at, "Proof-less transaction expired at height {}", header.expires_at);
        ensure!(
            self.block_store().find_block_height_from_state_root(header.state_root)?.is_some_and(|h| h < height),
            "Proof-less transaction references the unknown state root '{}'",
            header.state_root
        );
        ensure!(*transaction.id() == transaction.to_root()?, "Incorrect proof-less transaction ID");
        let total_fee = Self::intent_fee(header, minimum_base_fee)?;
        // The confirmed public balance of the signer covers the fee, as `check_fee` requires of the payer of a
        // public fee. Speculation aborts the transaction if the speculative balance falls short of the fee, and
        // otherwise finalize debits the fee from it.
        let Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) = self
            .finalize_store()
            .get_value_confirmed(ProgramID::credits(), Identifier::from_str("account")?, &header.signer.plaintext())?
        else {
            bail!("Proof-less transaction signer '{}' has no public balance", header.signer)
        };
        ensure!(
            *balance >= total_fee,
            "The signer has an insufficient public balance for the fee - has {}, requires {total_fee} microcredits",
            *balance
        );
        // The compute spend is within the transaction spend limit, as `check_fee` checks for an execution.
        let consensus_version = N::CONSENSUS_VERSION(height)?;
        Self::ensure_within_transaction_spend_limit("Transaction", &transaction.id(), compute_spend, consensus_version)
    }

    /// Evaluates the body of the function that the body calls, for a call by the signer of the body, and
    /// returns the arguments that the function passes to its finalize scope.
    ///
    /// This is what a proof shows for an execution: the inputs match the inputs of the function, and the
    /// body accepts them. So every path that admits a proof-less execution or finalizes it calls this:
    /// `check_transaction`, `should_abort_transaction` and `finalize_proofless_execution`.
    ///
    /// It refuses a call that a proof-less execution may not make, a call for another edition of the program
    /// than the one in the process, whose finalize scope the VM runs, and a call that
    /// `Stack::evaluate_function_without_request` refuses.
    pub(super) fn evaluate_proofless_call(&self, body: &ProoflessBody<N>) -> Result<Vec<Value<N>>> {
        let call = &body.call;
        if call.function()? != ProoflessFunction::TransferPublic {
            body.header.signer.legacy()?;
            ensure!(!call.inputs.iter().any(Plaintext::contains_identity), "Staking requires legacy addresses");
        }

        macro_rules! logic {
            ($process:expr, $network:path, $aleo:path) => {{
                let program_id = cast_ref!((call.program_id) as ProgramID<$network>);
                let function_name = cast_ref!((call.function_name) as Identifier<$network>);
                let signer = body.header.signer.plaintext();
                let signer = cast_ref!(signer as Plaintext<$network>);
                let inputs = cast_ref!((call.inputs) as Vec<Plaintext<$network>>);

                let stack = $process.get_stack(program_id)?;
                let edition = *stack.program_edition();
                ensure!(
                    call.edition == edition,
                    "Proof-less execution calls '{program_id}' at edition {}, but the program is at edition {edition}",
                    call.edition
                );
                let future =
                    stack.evaluate_function_without_request::<$aleo>(function_name, signer.clone(), inputs).map_err(
                        |error| anyhow!("Proof-less execution of '{program_id}/{function_name}' failed - {error}"),
                    )?;
                let future = cast_ref!(future as Future<N>);
                Ok(future.arguments().iter().map(Value::from).collect())
            }};
        }
        process!(self, logic)
    }

    /// Returns the total fee of a proof-less transaction with the given header, after checking its base
    /// fee covers `minimum_base_fee`, the minimum for its payload.
    pub(super) fn intent_fee(header: &IntentHeader<N>, minimum_base_fee: u64) -> Result<u64> {
        ensure!(
            header.base_fee >= minimum_base_fee,
            "Proof-less transaction has an insufficient base fee - has {}, requires {minimum_base_fee} microcredits",
            header.base_fee
        );
        header.total_fee()
    }

    /// Returns the rejected reason stored for a rejected proof-less execution: the program of the call,
    /// at its latest edition, and the function.
    pub(super) fn proofless_execution_rejection_reason(&self, signed: &ProoflessExecution<N>) -> RejectedReason<N> {
        let call = &signed.body.call;
        let edition = self.process().get_latest_edition_for_program(&call.program_id);
        RejectedReason::VM(Some((call.program_id, edition)), Some(call.function_name))
    }

    /// Returns the speculative `credits.aleo/account` balance of the address, or zero if it has none.
    fn intent_balance(&self, key: &Plaintext<N>) -> Result<u64> {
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
        self.intent_balance_after_fee(&signed.body.header, signed.minimum_base_fee()?)
    }

    /// Returns the speculative public balance of the signer of `header` after the fee of its proof-less
    /// transaction, or `None` if the balance cannot pay the fee. `minimum_base_fee` is the minimum for
    /// the payload.
    pub(super) fn intent_balance_after_fee(
        &self,
        header: &IntentHeader<N>,
        minimum_base_fee: u64,
    ) -> Result<Option<u64>> {
        let signer_key = header.signer.plaintext();
        let signer_balance = self.intent_balance(&signer_key)?;
        Ok(signer_balance.checked_sub(Self::intent_fee(header, minimum_base_fee)?))
    }

    /// Evaluates the body of the function that the proof-less execution calls, then debits the fee from
    /// the signer and runs the finalize scope of the function, as `finalize_intent` describes. A call that
    /// its body refuses is an error, and pays no fee.
    ///
    /// `balance_after_fee` is the result of `proofless_execution_balance_after_fee` for `signed`, if the
    /// caller read it with no write to the finalize store since. `None` reads it here.
    pub(super) fn finalize_proofless_execution(
        &self,
        process: &ProcessExclusiveGuard<'_, N>,
        signed: &ProoflessExecution<N>,
        state: FinalizeGlobalState,
        balance_after_fee: Option<u64>,
    ) -> Result<IntentOutcome<N>> {
        let height = state.block_height();
        let body = &signed.body;
        let (program_id, function_name) = (&body.call.program_id, &body.call.function_name);
        let function = body.call.function()?;
        ensure!(
            Self::is_proofless_function_active_at(function, height),
            "Proof-less executions are inactive at height {height}"
        );
        // Evaluate the body of the function before the fee debit: a call that its body refuses pays no fee.
        let arguments = self.evaluate_proofless_call(body)?;

        let description = format!("proof-less execution of '{program_id}/{function_name}'");
        self.finalize_intent(&body.header, signed.minimum_base_fee()?, &description, balance_after_fee, || {
            self.finalize_proofless_call(process, state, body, function, arguments)
        })
    }

    /// Debits the fee of a proof-less transaction from the signer of `header`, then applies its payload
    /// with `apply`, in a nested checkpoint of the block's atomic scope. `apply` returns the operations of
    /// the payload, or `None` if it refuses the payload; it then leaves no write. A refused payload
    /// rewinds to the fee debit. A payload that is accepted without a write is an error, and so is a
    /// signer that cannot pay the fee: `atomic_speculate_inner` aborts such a transaction before it
    /// counts its compute spend, and does not finalize it.
    ///
    /// The fee debit is in the store before `apply` runs. A finalize scope that `apply` runs reads the
    /// signer's balance from the store, so it sees the balance after the fee.
    ///
    /// `minimum_base_fee` is the minimum for the payload. `description` names the transaction in an
    /// error. `balance_after_fee` is the result of `intent_balance_after_fee` for `header` and
    /// `minimum_base_fee`, if the caller read it with no write to the finalize store since. `None` reads
    /// it here.
    pub(super) fn finalize_intent(
        &self,
        header: &IntentHeader<N>,
        minimum_base_fee: u64,
        description: &str,
        balance_after_fee: Option<u64>,
        apply: impl FnOnce() -> Result<Option<Vec<FinalizeOperation<N>>>>,
    ) -> Result<IntentOutcome<N>> {
        let balance_after_fee = match balance_after_fee {
            Some(balance_after_fee) => balance_after_fee,
            None => match self.intent_balance_after_fee(header, minimum_base_fee)? {
                Some(balance_after_fee) => balance_after_fee,
                None => bail!("The signer of the {description} cannot pay the fee"),
            },
        };
        let account = Identifier::from_str("account")?;
        let signer_key = header.signer.plaintext();

        let store = self.finalize_store();
        ensure!(store.is_atomic_in_progress(), "The finalization of the {description} requires an atomic block scope");
        let fee_operation =
            store.update_key_value(ProgramID::credits(), account, signer_key, amount_value(balance_after_fee))?;

        store.atomic_checkpoint();
        match apply() {
            // An accepted payload must write. An accepted and a rejected proof-less transaction keep the same
            // ID, so only their finalize operations tell them apart.
            Ok(Some(payload_operations)) if payload_operations.is_empty() => {
                store.atomic_rewind();
                bail!("The {description} was accepted without a write")
            }
            Ok(Some(payload_operations)) => {
                store.clear_latest_checkpoint();
                let mut operations = Vec::with_capacity(1 + payload_operations.len());
                operations.push(fee_operation);
                operations.extend(payload_operations);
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

    /// Runs the finalize scope of the function that the body calls on `arguments`, which are the
    /// arguments that the body of the function passes to it (see `evaluate_proofless_call`). Returns
    /// `None` if the scope fails; the scope then leaves no write.
    ///
    /// A `bond_validator` that would grow the committee past its maximum size also returns `None`, as
    /// `prepare_for_execution` rejects its execution.
    fn finalize_proofless_call(
        &self,
        process: &ProcessExclusiveGuard<'_, N>,
        state: FinalizeGlobalState,
        body: &ProoflessBody<N>,
        function: ProoflessFunction,
        arguments: Vec<Value<N>>,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let (program_id, function_name) = (&body.call.program_id, &body.call.function_name);
        if function == ProoflessFunction::BondValidator
            && let Err(error) = self.ensure_committee_size_after_bonds(
                state,
                self.finalize_store(),
                HashSet::from([body.header.signer.legacy()?]),
            )
        {
            trace!("Failed to finalize the proof-less execution of '{program_id}/{function_name}' - {error}");
            return Ok(None);
        }
        let store = self.finalize_store();
        match process.finalize_function_without_transition(state, store, program_id, function_name, arguments) {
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
