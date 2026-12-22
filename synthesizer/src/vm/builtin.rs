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

//! The VM side of built-in transactions: the checks a signed built-in call must pass to enter a
//! block, and its finalization. A transfer settles against `credits.aleo/account`. A staking
//! action runs the finalize scope of the `credits.aleo` function of the same name.

use super::*;

use console::types::Boolean;
use snarkvm_ledger_block::{BuiltinAction, SignedBuiltin};
use snarkvm_synthesizer_process::ProcessExclusiveGuard;

/// The outcome of finalizing a built-in transaction in the block's speculative state.
pub(super) enum BuiltinOutcome<N: Network> {
    /// The signer cannot pay the fee, and nothing is written. `atomic_speculate_inner` aborts such a
    /// transaction before it counts its compute spend, so it does not call `finalize_builtin` for it.
    UnpayableFee,
    /// The fee is debited and the action is applied. The operations start with the fee debit.
    Accepted(Vec<FinalizeOperation<N>>),
    /// The fee is debited and the action is refused. The operation is the fee debit.
    Rejected(FinalizeOperation<N>),
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Returns `true` if the block at `block_height` may contain a built-in transaction with `action`.
    fn is_builtin_action_active_at(action: &BuiltinAction<N>, block_height: u32) -> bool {
        N::CONSENSUS_VERSION(block_height).is_ok_and(|version| version >= action.consensus_version())
    }

    /// Checks the built-in transactions of a block at `height` against the ledger, before the block
    /// enters block storage. After insertion, a built-in's own ID is in the ledger, so the
    /// uniqueness check here would fail.
    pub(super) fn check_builtins_for_finalize(&self, height: u32, transactions: &Transactions<N>) -> Result<()> {
        for transaction in transactions.iter() {
            let transaction = transaction.transaction();
            if let Transaction::Builtin(id, signed) = transaction {
                ensure!(
                    !self.block_store().contains_transaction_id(id)?,
                    "Built-in transaction '{id}' already exists in the ledger"
                );
                self.check_builtin_at(transaction, signed, height)?;
            }
        }
        Ok(())
    }

    /// Checks the signed built-in transaction for the block after the tip at `current_height`. A
    /// built-in transaction has no rejected ID.
    pub(super) fn check_builtin_for_next_block(
        &self,
        transaction: &Transaction<N>,
        signed: &SignedBuiltin<N>,
        rejected_id: Option<Field<N>>,
        current_height: u32,
    ) -> Result<()> {
        ensure!(rejected_id.is_none(), "Transaction '{}' should not have a rejected ID (built-in)", transaction.id());
        let height = current_height.checked_add(1).ok_or_else(|| anyhow!("Block height overflow"))?;
        self.check_builtin_at(transaction, signed, height)
    }

    /// Checks that the signed built-in transaction may be included in the block at `height`, and that
    /// the signer can pay its fee from the confirmed state.
    ///
    /// The transaction ID is unique in the ledger and the transaction is within the size limit;
    /// the callers check both.
    pub(crate) fn check_builtin_at(
        &self,
        transaction: &Transaction<N>,
        signed: &SignedBuiltin<N>,
        height: u32,
    ) -> Result<()> {
        let body = &signed.body;
        ensure!(
            Self::is_builtin_action_active_at(&body.action, height),
            "Built-in transactions are inactive at height {height}"
        );
        // The restrictions list applies to the call that the action mirrors, as it applies to the transitions
        // of an execution: at the height of the tip that the block at `height` extends.
        let (program_id, function_name) = (ProgramID::credits(), Identifier::from_str(body.function_name())?);
        let tip_height = height.checked_sub(1).ok_or_else(|| anyhow!("Built-in transactions are not in genesis"))?;
        ensure!(
            !self.restrictions.is_call_restricted(
                &program_id,
                &function_name,
                &builtin_inputs(&body.action),
                tip_height
            ),
            "Built-in transaction calls '{program_id}/{function_name}' with a restriction at height {tip_height}"
        );
        ensure!(
            self.block_store().get_block_hash(0)? == Some(body.genesis),
            "Built-in transaction is for genesis block '{}'",
            body.genesis
        );
        ensure!(height < body.expires_at, "Built-in transaction expired at height {}", body.expires_at);
        ensure!(
            self.block_store().find_block_height_from_state_root(body.state_root)?.is_some_and(|h| h < height),
            "Built-in transaction references the unknown state root '{}'",
            body.state_root
        );
        ensure!(*transaction.id() == transaction.to_root()?, "Incorrect built-in transaction ID");
        let total_fee = Self::builtin_fee(signed)?;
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
            bail!("Built-in transaction signer '{}' has no public balance", body.signer)
        };
        ensure!(
            *balance >= total_fee,
            "Built-in transaction signer has an insufficient public balance - has {}, requires {total_fee} microcredits",
            *balance
        );
        // The compute spend is within the transaction spend limit, as `check_fee` checks for an execution.
        let consensus_version = N::CONSENSUS_VERSION(height)?;
        let compute_spend = builtin_compute_spend_in_microcredits(self.process(), &body.action, consensus_version)?;
        Self::ensure_within_transaction_spend_limit(
            "Transaction",
            &transaction.id(),
            compute_spend,
            consensus_version,
        )?;
        // `SignedBuiltin::verify` checks the network, the nonzero expiry height, the fee sum and the signature.
        signed.verify()
    }

    /// Returns the total fee of the signed built-in transaction, after checking its base fee
    /// covers the minimum.
    pub(super) fn builtin_fee(signed: &SignedBuiltin<N>) -> Result<u64> {
        let body = &signed.body;
        let minimum = body.minimum_base_fee()?;
        ensure!(
            body.base_fee >= minimum,
            "Built-in transaction has an insufficient base fee - has {}, requires {minimum} microcredits",
            body.base_fee
        );
        body.total_fee()
    }

    /// Returns the rejected reason stored for a rejected built-in transaction.
    pub(super) fn builtin_rejection_reason(&self, signed: &SignedBuiltin<N>) -> Result<RejectedReason<N>> {
        let program_id = ProgramID::credits();
        let edition = self.process().get_latest_edition_for_program(&program_id);
        Ok(RejectedReason::VM(Some((program_id, edition)), Some(signed.body.function_name().parse()?)))
    }

    /// Returns the speculative `credits.aleo/account` balance of the address, or zero if it has none.
    fn builtin_balance(&self, account: Identifier<N>, key: &Plaintext<N>) -> Result<u64> {
        match self.finalize_store().get_value_speculative(ProgramID::credits(), account, key)? {
            None => Ok(0),
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
            Some(_) => bail!("Invalid balance in 'credits.aleo/account' for key '{key}'"),
        }
    }

    /// Returns the speculative public balance of the signer after the fee of the signed built-in
    /// transaction, or `None` if the balance cannot pay the fee.
    pub(super) fn builtin_balance_after_fee(&self, signed: &SignedBuiltin<N>) -> Result<Option<u64>> {
        let signer_key = Plaintext::from(Literal::Address(signed.body.signer));
        let signer_balance = self.builtin_balance(Identifier::from_str("account")?, &signer_key)?;
        Ok(signer_balance.checked_sub(Self::builtin_fee(signed)?))
    }

    /// Debits the fee from the signer, then applies the action in a nested checkpoint of the
    /// block's atomic scope. A refused action rewinds to the fee debit. An action that is accepted
    /// without a write is an error.
    ///
    /// The fee debit is in the store before the action runs. The finalize scope of a staking action
    /// reads the signer's balance from the store, so it sees the balance after the fee.
    pub(super) fn finalize_builtin(
        &self,
        process: &ProcessExclusiveGuard<'_, N>,
        signed: &SignedBuiltin<N>,
        state: FinalizeGlobalState,
    ) -> Result<BuiltinOutcome<N>> {
        let height = state.block_height();
        let body = &signed.body;
        ensure!(
            Self::is_builtin_action_active_at(&body.action, height),
            "Built-in transactions are inactive at height {height}"
        );

        let Some(balance_after_fee) = self.builtin_balance_after_fee(signed)? else {
            return Ok(BuiltinOutcome::UnpayableFee);
        };
        let account = Identifier::from_str("account")?;
        let signer_key = Plaintext::from(Literal::Address(body.signer));

        let store = self.finalize_store();
        ensure!(store.is_atomic_in_progress(), "Built-in finalization requires an atomic block scope");
        let fee_operation = store.update_key_value(
            ProgramID::credits(),
            account,
            signer_key.clone(),
            amount_value(balance_after_fee),
        )?;

        store.atomic_checkpoint();
        let action = match &body.action {
            BuiltinAction::TransferPublic { recipient, amount } => {
                self.finalize_builtin_transfer_public(account, signer_key, *recipient, balance_after_fee, *amount)
            }
            staking => self.finalize_builtin_staking(process, state, body.signer, staking),
        };
        match action {
            // An accepted action must write. An accepted and a rejected built-in keep the same ID, so only
            // their finalize operations tell them apart.
            Ok(Some(action_operations)) if action_operations.is_empty() => {
                store.atomic_rewind();
                bail!("Built-in '{}' was accepted without a write", body.function_name())
            }
            Ok(Some(action_operations)) => {
                store.clear_latest_checkpoint();
                let mut operations = Vec::with_capacity(1 + action_operations.len());
                operations.push(fee_operation);
                operations.extend(action_operations);
                Ok(BuiltinOutcome::Accepted(operations))
            }
            Ok(None) => {
                store.atomic_rewind();
                Ok(BuiltinOutcome::Rejected(fee_operation))
            }
            Err(error) => {
                store.atomic_rewind();
                Err(error)
            }
        }
    }

    /// Runs the finalize scope of the `credits.aleo` function that the staking action mirrors, for a
    /// call by `signer`. Returns `None` if the scope fails; the scope then leaves no write.
    ///
    /// The body of the function does not run. `SignedBuiltin::verify` checks its assertions.
    /// A `bond_validator` that would grow the committee past its maximum size also returns `None`, as
    /// `prepare_for_execution` rejects its execution.
    fn finalize_builtin_staking(
        &self,
        process: &ProcessExclusiveGuard<'_, N>,
        state: FinalizeGlobalState,
        signer: Address<N>,
        action: &BuiltinAction<N>,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        if let BuiltinAction::BondValidator { .. } = action
            && let Err(error) =
                self.ensure_committee_size_after_bonds(state, self.finalize_store(), HashSet::from([signer]))
        {
            trace!("Failed to finalize the built-in 'credits.aleo/bond_validator' - {error}");
            return Ok(None);
        }
        // The arguments are the operands of the `async` instruction in the body of the function.
        let signer = address_value(signer);
        let arguments = match action {
            BuiltinAction::BondValidator { withdrawal, amount, commission } => {
                let commission = Value::from(Literal::U8(U8::new(*commission)));
                vec![signer, address_value(*withdrawal), amount_value(*amount), commission]
            }
            BuiltinAction::BondPublic { validator, withdrawal, amount } => {
                vec![signer, address_value(*validator), address_value(*withdrawal), amount_value(*amount)]
            }
            BuiltinAction::UnbondPublic { staker, amount } => {
                vec![signer, address_value(*staker), amount_value(*amount)]
            }
            BuiltinAction::ClaimUnbondPublic { staker } => vec![address_value(*staker)],
            BuiltinAction::SetValidatorState { is_open } => {
                vec![signer, Value::from(Literal::Boolean(Boolean::new(*is_open)))]
            }
            BuiltinAction::TransferPublic { .. } => {
                bail!("Built-in '{}' is not a staking action", action.function_name())
            }
        };
        let function_name = Identifier::from_str(action.function_name())?;
        match process.finalize_credits_function(state, self.finalize_store(), &function_name, arguments) {
            Ok(operations) => Ok(Some(operations)),
            Err(error) => {
                trace!("Failed to finalize the built-in 'credits.aleo/{function_name}' - {error}");
                Ok(None)
            }
        }
    }

    /// Moves `amount` from the signer, whose balance after the fee is `balance_after_fee`, to the
    /// recipient. Returns `None` if the signer cannot cover the amount or the recipient's balance
    /// would overflow.
    ///
    /// It writes as the finalize scope of `credits.aleo/transfer_public` does: the debit of the
    /// signer, then the credit of the recipient, on the recipient's balance after the debit. A
    /// transfer to the signer writes both. A refused transfer may leave the debit in the store, and
    /// `finalize_builtin` rewinds it.
    fn finalize_builtin_transfer_public(
        &self,
        account: Identifier<N>,
        signer_key: Plaintext<N>,
        recipient: Address<N>,
        balance_after_fee: u64,
        amount: u64,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let Some(debit) = balance_after_fee.checked_sub(amount) else {
            return Ok(None);
        };
        let store = self.finalize_store();
        let program_id = ProgramID::credits();
        let debit_operation = store.update_key_value(program_id, account, signer_key, amount_value(debit))?;
        let recipient_key = Plaintext::from(Literal::Address(recipient));
        let recipient_balance = self.builtin_balance(account, &recipient_key)?;
        let Some(credit) = recipient_balance.checked_add(amount) else {
            return Ok(None);
        };
        let credit_operation = store.update_key_value(program_id, account, recipient_key, amount_value(credit))?;
        Ok(Some(vec![debit_operation, credit_operation]))
    }
}

/// Returns the inputs of the `credits.aleo` function that `action` mirrors, in order. The signer is the
/// caller of the function, and no input.
fn builtin_inputs<N: Network>(action: &BuiltinAction<N>) -> Vec<Literal<N>> {
    let amount = |amount: &u64| Literal::U64(U64::new(*amount));
    match action {
        BuiltinAction::BondValidator { withdrawal, amount: microcredits, commission } => {
            vec![Literal::Address(*withdrawal), amount(microcredits), Literal::U8(U8::new(*commission))]
        }
        BuiltinAction::BondPublic { validator, withdrawal, amount: microcredits } => {
            vec![Literal::Address(*validator), Literal::Address(*withdrawal), amount(microcredits)]
        }
        BuiltinAction::UnbondPublic { staker, amount: microcredits } => {
            vec![Literal::Address(*staker), amount(microcredits)]
        }
        BuiltinAction::ClaimUnbondPublic { staker } => vec![Literal::Address(*staker)],
        BuiltinAction::SetValidatorState { is_open } => vec![Literal::Boolean(Boolean::new(*is_open))],
        BuiltinAction::TransferPublic { recipient, amount: microcredits } => {
            vec![Literal::Address(*recipient), amount(microcredits)]
        }
    }
}

/// Returns the value for `address`.
fn address_value<N: Network>(address: Address<N>) -> Value<N> {
    Value::from(Literal::Address(address))
}

/// Returns the `u64` mapping value for `amount`.
fn amount_value<N: Network>(amount: u64) -> Value<N> {
    Value::from(Plaintext::from(Literal::U64(U64::new(amount))))
}
