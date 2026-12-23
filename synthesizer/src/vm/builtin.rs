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

//! The VM side of built-in transactions: the checks a signed built-in transaction must pass to enter a
//! block, and its finalization. The node runs the action of a built-in transaction in its own code. A
//! protocol vote, the only action, is tallied against the committee and settles into
//! `aleo_protocol_controls.aleo/freeze[k]` and `nonce[k]`, where `k` is the key of the control that the
//! vote is on: the deployment freeze, or the switch of the proof system that the vote names.
//!
//! A built-in transaction is a proof-less transaction. The checks of the header of its body, its fee
//! and the frame of its finalization are those of every proof-less transaction (see the methods named
//! for the intent in `proofless_execution.rs`).

use super::{proofless_execution::IntentOutcome, *};

use snarkvm_ledger_block::{BuiltinAction, ProtocolVote, SignedBuiltin};
use snarkvm_synthesizer_process::aleo_protocol_controls::{
    DEPLOYMENT_FREEZE_KEY,
    FREEZE_MAPPING,
    FreezeVote,
    FreezeWindow,
    NONCE_MAPPING,
    ProofSwitchVote,
    ProtocolVoteMessage,
    apply_freeze_vote,
    control_key,
    protocol_controls_program_id,
};

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    pub(super) fn check_identity_deployment(transaction: &Transaction<N>, height: u32) -> Result<()> {
        if let Transaction::Deploy(_, _, _, deployment, _) = transaction {
            deployment.program().check_identity_literals(N::identities_active(height))?;
        }
        Ok(())
    }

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
            Self::check_identity_deployment(transaction, height)?;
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
    /// the callers check both. The restrictions list names program functions, so it does not apply to
    /// an action.
    fn check_builtin_at(&self, transaction: &Transaction<N>, signed: &SignedBuiltin<N>, height: u32) -> Result<()> {
        let body = &signed.body;
        ensure!(
            Self::is_builtin_action_active_at(&body.action, height),
            "Built-in '{}' transactions are inactive at height {height}",
            body.function_name()
        );
        let compute_spend = builtin_compute_spend_in_microcredits(&body.action);
        self.check_intent_at(transaction, &body.header, signed.minimum_base_fee()?, compute_spend, height)?;
        // `SignedBuiltin::verify` checks the network, the nonzero expiry height, the fee sum, the action and the
        // signature.
        signed.verify()
    }

    /// Returns the rejected reason stored for a rejected built-in transaction: the program that holds
    /// the state of the action, at its latest edition, and the name of the action.
    pub(super) fn builtin_rejection_reason(&self, signed: &SignedBuiltin<N>) -> Result<RejectedReason<N>> {
        let program_id = match &signed.body.action {
            BuiltinAction::ProtocolVote(..) => protocol_controls_program_id(),
        };
        let edition = self.process().get_latest_edition_for_program(&program_id);
        Ok(RejectedReason::VM(Some((program_id, edition)), Some(signed.body.function_name().parse()?)))
    }

    /// Returns the speculative public balance of the signer after the fee of the signed built-in
    /// transaction, or `None` if the balance cannot pay the fee.
    pub(super) fn builtin_balance_after_fee(&self, signed: &SignedBuiltin<N>) -> Result<Option<u64>> {
        self.intent_balance_after_fee(&signed.body.header, signed.minimum_base_fee()?)
    }

    /// Debits the fee from the signer, then applies the action, as `finalize_intent` describes.
    ///
    /// `committee` holds the committee that the tally of a protocol vote builds (see
    /// `tally_protocol_vote`). The caller passes `None` for the first built-in of a block, and the
    /// same value for every later built-in of that block.
    pub(super) fn finalize_builtin(
        &self,
        signed: &SignedBuiltin<N>,
        state: FinalizeGlobalState,
        committee: &mut Option<Committee<N>>,
        balance_after_fee: Option<u64>,
    ) -> Result<IntentOutcome<N>> {
        let height = state.block_height();
        let body = &signed.body;
        ensure!(
            Self::is_builtin_action_active_at(&body.action, height),
            "Built-in '{}' transactions are inactive at height {height}",
            body.function_name()
        );
        let description = format!("built-in '{}'", body.function_name());
        self.finalize_intent(&body.header, signed.minimum_base_fee()?, &description, balance_after_fee, || match &body
            .action
        {
            BuiltinAction::ProtocolVote(vote) => self.finalize_builtin_protocol_vote(vote, state, committee),
        })
    }
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Returns `true` if the protocol vote would pass in the block at `height`, given the committed
    /// state at the tip. It writes nothing.
    ///
    /// The rule is the one finalize applies (see `tally_protocol_vote`), on the committed nonce and
    /// window of the control that the vote is on. Finalize reads those from the block's speculative
    /// state, so the answers differ for a vote that follows a passing vote in the same block. Before
    /// the consensus version of its message, no vote passes.
    ///
    /// This checks the vote only. `check_transaction` checks the built-in transaction that carries it.
    pub fn check_protocol_vote(&self, vote: &ProtocolVote<N>, height: u32) -> Result<bool> {
        if !N::CONSENSUS_VERSION(height).is_ok_and(|version| version >= vote.vote.consensus_version()) {
            return Ok(false);
        }
        // The tally uses only stakes and membership. Round zero is reserved for the legacy genesis committee.
        Ok(self.tally_protocol_vote(vote, height, 1, false, &mut None)?.is_some())
    }

    /// Tallies a protocol vote in the block at `state`, and applies it if it passes. Returns `None`
    /// if the vote fails (see `tally_protocol_vote`, which builds `committee` or reads it).
    ///
    /// The nonce and the window are read from the block's speculative state, so two votes in one
    /// block are tallied in order.
    ///
    /// A passing vote writes `freeze[k]` and increments `nonce[k]`, where `k` is the key of the
    /// control that the vote is on. It reads and writes no other key.
    fn finalize_builtin_protocol_vote(
        &self,
        vote: &ProtocolVote<N>,
        state: FinalizeGlobalState,
        committee: &mut Option<Committee<N>>,
    ) -> Result<Option<Vec<FinalizeOperation<N>>>> {
        let height = state.block_height();
        let Some((window, next_nonce)) =
            self.tally_protocol_vote(vote, height, state.block_round(), true, committee)?
        else {
            return Ok(None);
        };

        // Apply the vote.
        let store = self.finalize_store();
        let program_id = protocol_controls_program_id::<N>();
        let key = control_key::<N>(vote.vote.control_key());
        Ok(Some(vec![
            store.update_key_value(
                program_id,
                Identifier::from_str(FREEZE_MAPPING)?,
                key.clone(),
                window.to_value()?,
            )?,
            store.update_key_value(
                program_id,
                Identifier::from_str(NONCE_MAPPING)?,
                key,
                control_amount_value(next_nonce),
            )?,
        ]))
    }

    /// Tallies a protocol vote for the block at `height`. Returns the window and the nonce that it
    /// writes, or `None` if the vote fails: its message fails the rules of its control
    /// (see `check_proof_switch_vote` and `check_freeze_vote`); the vote has no entries; an entry is
    /// listed twice, is not a committee member, or its signature does not verify; or the signers'
    /// stake is short of the quorum threshold. It writes nothing.
    ///
    /// The nonce and the window are those of the control that the vote is on. They are read from the
    /// speculative state of the block in progress if `speculative` is set, and from the committed
    /// state otherwise. The committee is always the one in the committed state after the previous
    /// block, as the block rewards read it, so bonds earlier in the block do not count. `round` is
    /// its starting round.
    ///
    /// The committee is needed only by a vote that passes every check on the message, the state and
    /// the list of signers. The tally reads it from `committee`, or builds it into `committee` if
    /// that is `None`. The committed state does not change during a block, so the votes of a block
    /// can share one build.
    fn tally_protocol_vote(
        &self,
        vote: &ProtocolVote<N>,
        height: u32,
        round: u64,
        speculative: bool,
        committee: &mut Option<Committee<N>>,
    ) -> Result<Option<(FreezeWindow, u64)>> {
        // Check the message against the nonce and the window of its control.
        let writes = match &vote.vote {
            ProtocolVoteMessage::DeploymentFreeze(message) => self.check_freeze_vote(message, height, speculative)?,
            ProtocolVoteMessage::ProofSwitch(message) => self.check_proof_switch_vote(message, height, speculative)?,
        };
        let Some(writes) = writes else {
            return Ok(None);
        };

        // The vote lists at least one signer, and each signer once.
        let mut signers = HashSet::with_capacity(vote.entries.len());
        if vote.entries.is_empty() || !vote.entries.iter().all(|(address, _)| signers.insert(*address)) {
            return Ok(None);
        }

        // Tally the stake: every signer is a member. The signatures are verified only if the listed
        // stake reaches the threshold, so a list short of it costs no verification.
        let committee = match committee {
            Some(committee) => committee,
            None => committee.insert(self.committed_committee(round)?),
        };
        if !signers.iter().all(|address| committee.is_committee_member(*address))
            || !committee.is_quorum_threshold_reached(&signers)
        {
            return Ok(None);
        }
        if !vote.verify_signatures()? {
            return Ok(None);
        }
        Ok(Some(writes))
    }

    /// Checks the message of a proof switch vote for the block at `height`. Returns the window and
    /// the nonce that it writes, or `None` if the message fails: it is for another network,
    /// carries a reserved action, has expired, is on a stale nonce, or does not change the state.
    ///
    /// A disable is in force from the next block until an enable. A message that passes while the
    /// stored nonce is `u64::MAX` is an error, not a failed vote.
    fn check_proof_switch_vote(
        &self,
        message: &ProofSwitchVote,
        height: u32,
        speculative: bool,
    ) -> Result<Option<(FreezeWindow, u64)>> {
        if message.validate().is_err() || message.network_id != N::ID || height >= message.expires {
            return Ok(None);
        }
        let key = message.system.control_key();
        let nonce = self.protocol_control_nonce(key, speculative)?;
        if message.nonce != nonce {
            return Ok(None);
        }
        // A disable is a change while no disable is in force or pending; an enable while one is.
        if message.disables() == self.protocol_control_window(key, speculative)?.is_policy_active_at(height) {
            return Ok(None);
        }
        let window = match message.disables() {
            true => FreezeWindow { start: height.saturating_add(1), end: u32::MAX },
            false => FreezeWindow { start: 0, end: 0 },
        };
        let next_nonce = nonce.checked_add(1).ok_or_else(|| anyhow!("Protocol vote nonce overflow"))?;
        Ok(Some((window, next_nonce)))
    }

    /// Checks the message of a deployment freeze vote for the block at `height`. Returns the window
    /// and the nonce that it writes, or `None` if the message fails `apply_freeze_vote`, which
    /// holds the rules of the finalize scope of `aleo_protocol_controls.aleo/submit_votes`.
    fn check_freeze_vote(
        &self,
        message: &FreezeVote,
        height: u32,
        speculative: bool,
    ) -> Result<Option<(FreezeWindow, u64)>> {
        let key = DEPLOYMENT_FREEZE_KEY;
        let nonce = self.protocol_control_nonce(key, speculative)?;
        let window = self.protocol_control_window(key, speculative)?;
        Ok(apply_freeze_vote::<N>(message, height, nonce, window))
    }

    /// Returns `aleo_protocol_controls.aleo/nonce[key]`, or zero if it is absent. The value is read
    /// from the speculative state of the block in progress if `speculative` is set, and from the
    /// committed state otherwise.
    fn protocol_control_nonce(&self, key: u8, speculative: bool) -> Result<u64> {
        let nonce_mapping = Identifier::from_str(NONCE_MAPPING)?;
        match self.protocol_control_value(nonce_mapping, key, speculative)? {
            None => Ok(0),
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _))) => Ok(*nonce),
            Some(value) => bail!(
                "Invalid value in '{}/{nonce_mapping}' for key '{key}u8': {value}",
                protocol_controls_program_id::<N>()
            ),
        }
    }

    /// Returns `aleo_protocol_controls.aleo/freeze[key]`, or the window that is never in force if it
    /// is absent. The value is read as `protocol_control_nonce` reads the nonce.
    fn protocol_control_window(&self, key: u8, speculative: bool) -> Result<FreezeWindow> {
        match self.protocol_control_value(Identifier::from_str(FREEZE_MAPPING)?, key, speculative)? {
            None => Ok(FreezeWindow::default()),
            Some(value) => FreezeWindow::from_value(&value),
        }
    }

    /// Returns the value of `aleo_protocol_controls.aleo/{mapping}[key]`, from the speculative state
    /// of the block in progress if `speculative` is set, and from the committed state otherwise.
    fn protocol_control_value(&self, mapping: Identifier<N>, key: u8, speculative: bool) -> Result<Option<Value<N>>> {
        let store = self.finalize_store();
        let program_id = protocol_controls_program_id::<N>();
        let key = control_key::<N>(key);
        match speculative {
            true => store.get_value_speculative(program_id, mapping, &key),
            false => store.get_value_confirmed(program_id, mapping, &key),
        }
    }

    /// Returns the committee with starting round `round`, built from the committed
    /// `credits.aleo/committee` and `delegated` mappings.
    fn committed_committee(&self, round: u64) -> Result<Committee<N>> {
        let store = self.finalize_store();
        let credits = ProgramID::credits();
        let committee_map = store.get_mapping_confirmed(credits, Identifier::from_str("committee")?)?;
        let delegated_map = store.get_mapping_confirmed(credits, Identifier::from_str("delegated")?)?;
        let committee = committee_and_delegated_maps_into_committee(round, committee_map, delegated_map)?;
        #[cfg(test)]
        self.protocol_vote_committee_builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(committee)
    }
}

/// Returns the `u64` mapping value for `amount`.
fn control_amount_value<N: Network>(amount: u64) -> Value<N> {
    Value::from(Literal::U64(U64::new(amount)))
}

#[cfg(test)]
mod fixtures {
    use super::*;
    #[cfg(test)]
    use console::types::Boolean;
    #[cfg(test)]
    use console::{account::TAddress, types::U32};
    use snarkvm_ledger_block::{BuiltinAddress, IntentAction, ProoflessCall, SignedIntent};
    #[cfg(test)]
    use snarkvm_ledger_committee::{
        MAX_DELEGATORS,
        MIN_DELEGATOR_STAKE,
        MIN_VALIDATOR_SELF_STAKE,
        MIN_VALIDATOR_STAKE,
    };
    use snarkvm_ledger_store::FinalizeStorage;
    /// The outcome of applying an authorized native transaction in the block's speculative state.
    pub(super) enum BuiltinOutcome<N: Network> {
        UnpayableFee,
        Accepted(Vec<FinalizeOperation<N>>),
        Rejected(FinalizeOperation<N>),
    }

    impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
        fn builtin_balance(&self, program: ProgramID<N>, account: Identifier<N>, key: &Plaintext<N>) -> Result<u64> {
            match self.finalize_store().get_value_speculative(program, account, key)? {
                None => Ok(0),
                Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
                Some(_) => bail!("Invalid built-in balance in '{program}/{account}'"),
            }
        }

        fn finalize_wallet_intent(
            &self,
            signed: &SignedIntent<N>,
            state: FinalizeGlobalState,
            committee: &mut Option<Committee<N>>,
        ) -> Result<BuiltinOutcome<N>> {
            let tx = Transaction::from_intent(signed.clone())?;
            let result = match &tx {
                Transaction::Builtin(_, vote) => {
                    let Some(balance) = self.builtin_balance_after_fee(vote)? else {
                        return Ok(BuiltinOutcome::UnpayableFee);
                    };
                    self.finalize_builtin(vote, state, committee, Some(balance))?
                }
                Transaction::ProoflessExecution(_, call) => {
                    let Some(balance) = self.proofless_execution_balance_after_fee(call)? else {
                        return Ok(BuiltinOutcome::UnpayableFee);
                    };
                    self.finalize_proofless_execution(&self.process.lock(), call, state, Some(balance))?
                }
                _ => bail!("Expected signed transaction"),
            };
            Ok(match result {
                IntentOutcome::Accepted(ops) => BuiltinOutcome::Accepted(ops),
                IntentOutcome::Rejected(op) => BuiltinOutcome::Rejected(op),
            })
        }
    }
    fn builtin_account<N: Network>(address: &BuiltinAddress<N>) -> Result<(ProgramID<N>, Plaintext<N>)> {
        Ok((ProgramID::credits(), mixed_staker_key(*address)?))
    }

    #[cfg(test)]
    fn t_key<N: Network>(address: &TAddress) -> Plaintext<N> {
        transparent_staker_key(*address)
    }

    fn amount_value<N: Network>(amount: u64) -> Plaintext<N> {
        Plaintext::from(Literal::U64(U64::new(amount)))
    }

    #[cfg(test)]
    fn read_address<N: Network>(value: Plaintext<N>) -> Result<TAddress> {
        let Plaintext::Literal(Literal::Transparent(address), _) = value else {
            bail!("Expected a transparent identity")
        };
        Ok(address)
    }

    #[cfg(test)]
    const MIN_BOND_CALL: u64 = 1_000_000;
    #[cfg(test)]
    const UNBONDING_DELAY: u32 = 360;

    #[cfg(test)]
    #[derive(Clone, Copy)]
    struct NativeBond {
        validator: TAddress,
        amount: u64,
    }

    #[cfg(test)]
    #[derive(Clone, Copy)]
    struct NativeUnbond {
        amount: u64,
        maturity: u32,
    }

    #[cfg(test)]
    #[derive(Clone, Copy)]
    struct NativeValidator {
        is_open: bool,
        commission: u8,
    }

    /// Reads speculative credits state during native staking checks.
    struct CreditsFinalize<'a, N: Network, F: FinalizeStorage<N>> {
        store: &'a FinalizeStore<N, F>,
        program: ProgramID<N>,
    }

    impl<'a, N: Network, F: FinalizeStorage<N>> CreditsFinalize<'a, N, F> {
        fn new(store: &'a FinalizeStore<N, F>) -> Result<Self> {
            let program = ProgramID::credits();
            Ok(Self { store, program })
        }

        fn plaintext(&self, program: ProgramID<N>, mapping: &str, key: &Plaintext<N>) -> Result<Option<Plaintext<N>>> {
            match self.store.get_value_speculative(program, mapping.parse()?, key)? {
                None => Ok(None),
                Some(Value::Plaintext(value)) => Ok(Some(value)),
                Some(_) => bail!("Invalid plaintext value in '{program}/{mapping}'"),
            }
        }

        #[cfg(test)]
        fn amount(&self, mapping: &str, key: &Plaintext<N>) -> Result<Option<u64>> {
            self.amount_at(self.program, mapping, key)
        }

        #[cfg(test)]
        fn amount_at(&self, program: ProgramID<N>, mapping: &str, key: &Plaintext<N>) -> Result<Option<u64>> {
            match self.plaintext(program, mapping, key)? {
                None => Ok(None),
                Some(Plaintext::Literal(Literal::U64(amount), _)) => Ok(Some(*amount)),
                Some(_) => bail!("Invalid staking amount in '{program}/{mapping}'"),
            }
        }

        fn staking_count(&self, key: &str) -> Result<u32> {
            match self.plaintext(self.program, "metadata", &key.parse()?)? {
                None => Ok(0),
                Some(Plaintext::Literal(Literal::U32(count), _)) => Ok(*count),
                Some(_) => bail!("Invalid staking count in '{}/metadata'", self.program),
            }
        }

        #[cfg(test)]
        fn withdrawal(&self, key: &Plaintext<N>) -> Result<Option<TAddress>> {
            self.plaintext(self.program, "withdraw", key)?.map(read_address).transpose()
        }

        #[cfg(test)]
        fn withdrawal_for_staker(
            &self,
            key: &Plaintext<N>,
            staker: BuiltinAddress<N>,
        ) -> Result<Option<BuiltinAddress<N>>> {
            match staker {
                BuiltinAddress::Legacy(_) => {
                    self.plaintext(self.program, "withdraw", key)?.as_ref().map(mixed_staker_address).transpose()
                }
                BuiltinAddress::Transparent(_) => Ok(self.withdrawal(key)?.map(BuiltinAddress::Transparent)),
            }
        }

        #[cfg(test)]
        fn pair(
            &self,
            mapping: &str,
            key: &Plaintext<N>,
            [first, second]: [&str; 2],
        ) -> Result<Option<(Plaintext<N>, Plaintext<N>)>> {
            let fields = match self.plaintext(self.program, mapping, key)? {
                None => return Ok(None),
                Some(Plaintext::Struct(fields, _)) => fields,
                Some(_) => bail!("Invalid staking struct in '{}/{mapping}'", self.program),
            };
            ensure!(fields.len() == 2, "Invalid staking struct fields in '{}/{mapping}'", self.program);
            let mut fields = fields.into_iter();
            let lower = fields.next().context("Missing first staking field")?;
            let upper = fields.next().context("Missing second staking field")?;
            ensure!(
                lower.0 == first.parse::<Identifier<N>>()? && upper.0 == second.parse::<Identifier<N>>()?,
                "Invalid staking struct layout in '{}/{mapping}'",
                self.program
            );
            Ok(Some((lower.1, upper.1)))
        }

        #[cfg(test)]
        fn bond(&self, key: &Plaintext<N>) -> Result<Option<NativeBond>> {
            match self.pair("bonded", key, ["validator", "microcredits"])? {
                None => Ok(None),
                Some((validator, Plaintext::Literal(Literal::U64(amount), _))) => {
                    Ok(Some(NativeBond { validator: read_address(validator)?, amount: *amount }))
                }
                Some(_) => bail!("Invalid transparent bond state"),
            }
        }

        #[cfg(test)]
        fn unbond(&self, key: &Plaintext<N>) -> Result<Option<NativeUnbond>> {
            match self.pair("unbonding", key, ["microcredits", "height"])? {
                None => Ok(None),
                Some((Plaintext::Literal(Literal::U64(amount), _), Plaintext::Literal(Literal::U32(height), _))) => {
                    Ok(Some(NativeUnbond { amount: *amount, maturity: *height }))
                }
                Some(_) => bail!("Invalid transparent unbonding state"),
            }
        }

        #[cfg(test)]
        fn validator(&self, key: &Plaintext<N>) -> Result<Option<NativeValidator>> {
            match self.pair("committee", key, ["is_open", "commission"])? {
                None => Ok(None),
                Some((
                    Plaintext::Literal(Literal::Boolean(open), _),
                    Plaintext::Literal(Literal::U8(commission), _),
                )) => Ok(Some(NativeValidator { is_open: *open, commission: *commission })),
                Some(_) => bail!("Invalid transparent committee state"),
            }
        }

        #[cfg(test)]
        fn write(&mut self, mapping: &str, key: &Plaintext<N>, value: Plaintext<N>) -> Result<()> {
            self.store.update_key_value(self.program, mapping.parse()?, key.clone(), Value::from(value))?;
            Ok(())
        }

        #[cfg(test)]
        fn write_pair(&mut self, mapping: &str, key: &Plaintext<N>, fields: [(&str, Plaintext<N>); 2]) -> Result<()> {
            let fields = fields.into_iter().map(|(name, value)| Ok((name.parse()?, value))).collect::<Result<_>>()?;
            self.write(mapping, key, Plaintext::Struct(fields, OnceLock::new()))
        }

        #[cfg(test)]
        fn write_unbond(&mut self, key: &Plaintext<N>, unbond: NativeUnbond) -> Result<()> {
            self.write_pair("unbonding", key, [
                ("microcredits", amount_value(unbond.amount)),
                ("height", Plaintext::from(Literal::U32(U32::new(unbond.maturity)))),
            ])
        }

        #[cfg(test)]
        fn write_validator(&mut self, key: &Plaintext<N>, state: NativeValidator) -> Result<()> {
            self.write_pair("committee", key, [
                ("is_open", Plaintext::from(Literal::Boolean(Boolean::new(state.is_open)))),
                ("commission", Plaintext::from(Literal::U8(U8::new(state.commission)))),
            ])
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::vm::test_helpers::CurrentNetwork;
        use console::account::{MlDsa65SigningKey, P521SigningKey, p521_builtin_public_key};
        use snarkvm_ledger_block::IntentBody;
        use snarkvm_ledger_store::{StorageMode, atomic_batch_scope, helpers::memory::ConsensusMemory};

        type TestVm = VM<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;
        type TestStake<'a> = CreditsFinalize<
            'a,
            CurrentNetwork,
            <ConsensusMemory<CurrentNetwork> as ConsensusStorage<CurrentNetwork>>::FinalizeStorage,
        >;

        enum TestSigner {
            MlDsa(Box<MlDsa65SigningKey>),
            P521(Box<P521SigningKey>),
            Legacy(PrivateKey<CurrentNetwork>),
        }

        impl TestSigner {
            fn ml_dsa(seed: u8) -> Self {
                Self::MlDsa(Box::new(MlDsa65SigningKey::from_seed(&[seed; 32])))
            }

            fn p521(scalar: u8) -> Result<Self> {
                let mut key = [0; 66];
                key[65] = scalar;
                Ok(Self::P521(Box::new(P521SigningKey::from_slice(&key)?)))
            }

            fn legacy(seed: u64) -> Result<Self> {
                Ok(Self::Legacy(PrivateKey::new(&mut TestRng::fixed(seed))?))
            }

            fn address(&self) -> Result<TAddress> {
                match self {
                    Self::MlDsa(key) => TAddress::from_ml_dsa_65_public_key(&key.public_key()),
                    Self::P521(key) => TAddress::from_p521_public_key(&p521_builtin_public_key(key)),
                    Self::Legacy(_) => bail!("Expected a transparent test signer"),
                }
            }

            fn legacy_address(&self) -> Result<Address<CurrentNetwork>> {
                match self {
                    Self::Legacy(key) => Address::try_from(key),
                    _ => bail!("Expected a legacy test signer"),
                }
            }

            fn builtin_address(&self) -> Result<BuiltinAddress<CurrentNetwork>> {
                match self {
                    Self::Legacy(_) => Ok(BuiltinAddress::Legacy(self.legacy_address()?)),
                    _ => Ok(BuiltinAddress::Transparent(self.address()?)),
                }
            }

            fn sign(&self, height: u32, action: IntentAction<CurrentNetwork>) -> Result<SignedIntent<CurrentNetwork>> {
                let mut body = IntentBody {
                    network: CurrentNetwork::ID,
                    genesis: Default::default(),
                    state_root: Default::default(),
                    expires_at: height + 1,
                    base_fee: 0,
                    priority_fee: 7,
                    salt: [0; 32],
                    signer: self.builtin_address()?,
                    action,
                };
                body.base_fee = body.minimum_base_fee()?;
                match self {
                    Self::MlDsa(key) => SignedIntent::sign_ml_dsa_65(body, key),
                    Self::P521(key) => SignedIntent::sign_p521(body, key),
                    Self::Legacy(key) => SignedIntent::sign_legacy(body, key, &mut TestRng::fixed(height.into())),
                }
            }
        }

        #[test]
        #[ignore = "requires FREEZE_LIST_SOURCE with the issuer programs and the hash-ordered verifier"]
        fn test_issuer_freeze_list_hash_order() -> Result<()> {
            use crate::vm::test_helpers::CurrentAleo;
            let source = std::path::PathBuf::from(std::env::var("FREEZE_LIST_SOURCE")?);
            let (vm, _) = staking_vm()?;
            for name in [
                "merkle_hash_v2",
                "usdcx_multisig_core",
                "usad_multisig_core",
                "usdcx_freezelist",
                "usad_freezelist",
                "usdcx_stablecoin",
                "usad_stablecoin",
                "jusd_token_production",
            ] {
                let text = std::fs::read_to_string(source.join(format!("{name}.aleo")))?;
                let program = Program::from_str(&text)?;
                assert_eq!(program.id().to_string(), format!("{name}.aleo"));
                vm.process().lock().add_program(&program)?;
                for mapping in program.mappings().keys() {
                    vm.finalize_store().initialize_mapping(*program.id(), *mapping)?;
                }
            }

            let mut rng = TestRng::fixed(4055);
            let key = PrivateKey::<CurrentNetwork>::new(&mut rng)?;
            let mut leaves = (0..3)
                .map(|_| {
                    let owner = PrivateKey::new(&mut rng)?;
                    let value = Value::from(Literal::Address(Address::try_from(&owner)?));
                    Ok((CurrentNetwork::hash_psd2(&value.to_fields()?)?, value, owner))
                })
                .collect::<Result<Vec<_>>>()?;
            leaves.sort_by_key(|(hash, _, _)| *hash);
            let (lo, hi) = (leaves[0].0, leaves[2].0);
            let pair = format!("[1field, {lo}, {hi}]").parse::<Value<CurrentNetwork>>()?;
            let root = Value::from(Literal::Field(CurrentNetwork::hash_psd4(&pair.to_fields()?)?));
            let proof = |a, b, index| {
                format!("{{ siblings: [{a}, {b}, {}], leaf_index: {index}u32 }}", ["0field"; 14].join(", "))
            };
            let left = proof(lo, hi, 0);
            let right = proof(hi, lo, 1);
            let bounds = format!("[{left}, {right}]");
            let mut verify = |function: &str, index: usize, path: &str| -> Result<()> {
                let inputs = [leaves[index].1.clone(), path.parse::<Value<CurrentNetwork>>()?];
                let auth = vm.process().authorize::<CurrentAleo, _>(
                    &key,
                    "merkle_hash_v2.aleo",
                    function,
                    inputs.into_iter(),
                    &mut rng,
                )?;
                let response = vm.process().evaluate::<CurrentAleo>(auth)?;
                ensure!(response.outputs() == std::slice::from_ref(&root), "Unexpected freeze-list root");
                Ok(())
            };
            verify("verify_inclusion", 0, &left)?;
            verify("verify_inclusion", 2, &right)?;
            verify("verify_non_inclusion", 1, &bounds)?;
            assert!(verify("verify_non_inclusion", 0, &bounds).is_err());
            assert!(verify("verify_non_inclusion", 2, &bounds).is_err());
            assert!(verify("verify_non_inclusion", 1, &format!("[{right}, {left}]")).is_err());

            // Each inline check must pass the same root to finalize as the standalone verifier.
            let Value::Plaintext(expected) = root else { bail!("Expected a field root") };
            let destination = Value::from(Literal::Address(Address::try_from(&key)?));
            for program in ["usdcx_stablecoin.aleo", "usad_stablecoin.aleo", "jusd_token_production.aleo"] {
                for function in ["get_credentials", "transfer_private", "transfer_private_to_public"] {
                    if program == "jusd_token_production.aleo" && function == "get_credentials" {
                        continue;
                    }
                    for (index, (_, owner, signer)) in leaves.iter().take(2).enumerate() {
                        let mut inputs = vec![];
                        if function != "get_credentials" {
                            let record = format!(
                                "{{ owner: {owner}.private, amount: 10u128.private, _nonce: 0group.public, _version: 1u8.public }}"
                            );
                            inputs.extend([destination.clone(), "3u128".parse()?, record.parse()?]);
                        }
                        inputs.push(bounds.parse()?);
                        let response = (|| -> Result<_> {
                            let auth = vm.process().authorize::<CurrentAleo, _>(
                                signer,
                                program,
                                function,
                                inputs.into_iter(),
                                &mut rng,
                            )?;
                            Ok(vm.process().evaluate::<CurrentAleo>(auth)?)
                        })();
                        if index == 0 {
                            assert!(response.is_err(), "{program}/{function} allowed a frozen signer");
                            continue;
                        }
                        let response =
                            response.with_context(|| format!("{program}/{function} rejected a valid gap"))?;
                        let Some(Value::Future(future)) = response.outputs().last() else {
                            bail!("Missing issuer future")
                        };
                        let position = usize::from(
                            program == "jusd_token_production.aleo" && function == "transfer_private_to_public",
                        );
                        let console::program::Argument::Plaintext(actual) = &future.arguments()[position] else {
                            bail!("Missing issuer root")
                        };
                        assert_eq!(actual, &expected);
                    }
                }
            }
            Ok(())
        }

        #[test]
        fn test_identity_instructions() -> Result<()> {
            use crate::vm::test_helpers::{CurrentAleo, sample_finalize_state};
            use console::{
                account::{KemBinding, ZSigningKey},
                program::LiteralType,
            };
            use snarkvm_synthesizer_program::StackTrait;

            let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
            let (vm, _) = staking_vm()?;
            for op in ["lt", "lte", "gt", "gte"] {
                let invalid = Program::from_str(&format!(
                    "program unordered.aleo;
                function echo:
                    input r0 as address.public;
                    output r0 as address.public;
                view compare:
                    input r0 as address.public;
                    input r1 as address.public;
                    {op} r0 r1 into r2;
                    output r2 as boolean.public;
                constructor:
                    assert.eq edition 0u16;"
                ))?;
                assert!(vm.process().lock().add_program(&invalid).is_err());
            }
            let program = Program::from_str(
                r"
            program recipients.aleo;

            mapping balances:
                key as address.public;
                value as u64.public;

            function echo:
                input r0 as address.public;
                output r0 as address.public;

            view inspect:
                input r0 as address.public;
                input r1 as address.public;
                is.eq r0 r1 into r2;
                get.or_use balances[r1] 0u64 into r3;
                output r2 as boolean.public;
                output r3 as u64.public;

            view as_address:
                input r0 as address.public;
                cast r0 into r1 as address;
                output r1 as address.public;

            view as_field:
                input r0 as address.public;
                cast r0 into r1 as field;
                output r1 as field.public;

            view hash_owner:
                input r0 as address.public;
                hash.psd2 r0 into r1 as field;
                output r1 as field.public;

            view hash_list:
                input r0 as [address; 2u32].public;
                hash.bhp256 r0 into r1 as field;
                output r1 as field.public;

            view commit_list:
                input r0 as [address; 2u32].public;
                commit.bhp256 r0 1scalar into r1 as field;
                output r1 as field.public;

            constructor:
                assert.eq edition 0u16;
        ",
            )?;
            vm.process().lock().add_program(&program)?;
            let stack = vm.process().get_stack(program.id())?;
            vm.finalize_store().initialize_mapping(*program.id(), "balances".parse()?)?;
            let old = TestSigner::legacy(42)?.legacy_address()?;
            let legacy = Literal::<CurrentNetwork>::Address(old);
            assert_eq!(legacy.to_bytes_le()?, [vec![0, 0], old.to_bytes_le()?].concat());
            let mut rng = TestRng::fixed(109);
            let caller = PrivateKey::new(&mut rng)?;
            let message = Value::from(amount_value(37));
            for signer in [TestSigner::p521(4)?, TestSigner::ml_dsa(108)] {
                let key = match &signer {
                    TestSigner::P521(key) => ZSigningKey::P521(key),
                    TestSigner::MlDsa(key) => ZSigningKey::MlDsa65(key),
                    _ => unreachable!(),
                };
                let kem = KemBinding::ml_kem_768([3; 64]);
                let short = TAddress::from_signer(key, kem);
                let identity = Literal::Transparent(short);
                assert_eq!(identity.to_type(), LiteralType::Address);
                assert!(Address::<CurrentNetwork>::from_str(&short.to_string()).is_err());
                for (owner, valid) in [(old.to_string(), true), (short.to_string(), false)] {
                    let record = format!("{{ owner: {owner}.private, amount: 1u64.private, _nonce: 0group.public }}");
                    assert_eq!(
                        record.parse::<console::program::Record<CurrentNetwork, Plaintext<CurrentNetwork>>>().is_ok(),
                        valid
                    );
                }
                for statement in [format!("assert.eq {short} {short};"), format!("output {short} as address.constant;")]
                {
                    let invalid = Program::from_str(&format!(
                        "program proof_constant.aleo;
                     function echo:
                         input r0 as address.public;
                         {statement}"
                    ))?;
                    assert!(invalid.check_identity_literals(true).is_err());
                    assert!(invalid.check_identity_literals(false).is_err());
                    assert!(vm.process().lock().add_program(&invalid).is_err());
                }
                assert!(identity.cast(LiteralType::Field).is_err());
                assert!(identity.cast_lossy(LiteralType::Group).is_err());
                assert!(Literal::<CurrentNetwork>::from_bytes_le(&[19, 0]).is_err());
                {
                    let literal = &identity;
                    assert_eq!(&Literal::from_str(&literal.to_string())?, literal);
                    assert!(Literal::<CurrentNetwork>::from_str(&literal.to_string().to_uppercase()).is_err());
                    assert!(
                        Literal::<CurrentNetwork>::from_str(&literal.to_string().replacen("aleo1", "aleo1_", 1))
                            .is_err()
                    );
                    assert_eq!(&literal.to_bytes_le()?[..2], &[18, 0]);
                    assert_eq!(&Literal::from_bytes_le(&literal.to_bytes_le()?)?, literal);
                    assert_eq!(&Literal::from_bits_le(literal.variant(), &literal.to_bits_le())?, literal);
                    assert_eq!(&Literal::from_bits_be(literal.variant(), &literal.to_bits_be())?, literal);
                }
                let plaintext = Plaintext::from(&identity);
                let bits = plaintext.to_bits_le();
                assert_eq!(&bits[2..10], &[false; 8]);
                assert_eq!(&bits[10..26], &520u16.to_bits_le());
                assert_eq!(&bits[26..], &short.as_bytes().to_bits_le());
                assert_eq!(Plaintext::from_bits_le(&bits)?, plaintext);
                let big = plaintext.to_bits_be();
                let decoded = Plaintext::from_bits_be(&big)?;
                assert_eq!(decoded, plaintext);
                assert_eq!(decoded.to_bits_le(), bits);
                let pair = Plaintext::Array(vec![plaintext.clone(), amount_value(23)], Default::default());
                let little = pair.to_bits_le();
                let big = pair.to_bits_be();
                assert_eq!(Plaintext::<CurrentNetwork>::from_bits_be(&big)?.to_bits_le(), little);
                assert_eq!(Plaintext::<CurrentNetwork>::from_bits_le(&little)?.to_bits_be(), big);
                let mut invalid = bits;
                invalid[2..10].copy_from_slice(&18u8.to_bits_le());
                assert!(Plaintext::<CurrentNetwork>::from_bits_le(&invalid).is_err());
                let user = Value::from(&identity);
                assert!(
                    vm.process()
                        .authorize::<CurrentAleo, _>(
                            &caller,
                            program.id(),
                            "echo",
                            [user.clone()].into_iter(),
                            &mut rng
                        )
                        .is_err()
                );
                vm.finalize_store().update_key_value(
                    *program.id(),
                    "balances".parse()?,
                    Plaintext::from(&identity),
                    message.clone(),
                )?;
                let check = |at, name: &str, args| {
                    stack.evaluate_view(
                        sample_finalize_state(at),
                        vm.finalize_store(),
                        &name.parse()?,
                        args,
                        &Default::default(),
                    )
                };
                let old = Value::from(&legacy);
                let yes = Value::from(Literal::Boolean(Boolean::new(true)));
                let no = Value::from(Literal::Boolean(Boolean::new(false)));
                assert!(check(height - 1, "inspect", vec![old.clone(), user.clone()]).is_err());
                assert_eq!(check(height, "inspect", vec![old.clone(), user.clone()])?, vec![no, message.clone()]);
                assert_eq!(check(height, "inspect", vec![user.clone(), user.clone()])?, vec![yes, message.clone()]);
                assert_eq!(check(height, "as_address", vec![user.clone()])?, vec![user.clone()]);
                assert!(check(height, "as_field", vec![user.clone()]).is_err());
                assert!(check(height, "as_field", vec![old.clone()]).is_ok());
                let hashed = check(height, "hash_owner", vec![user.clone()])?;
                assert_eq!(hashed, vec![Value::from(Literal::Field(CurrentNetwork::hash_psd2(&user.to_fields()?)?))]);
                assert_ne!(hashed, check(height, "hash_owner", vec![old.clone()])?);
                for op in ["hash_list", "commit_list"] {
                    let original = check(height, op, vec![format!("[{old}, {old}]").parse()?])?;
                    let mixed = check(height, op, vec![format!("[{old}, {user}]").parse()?])?;
                    assert_ne!(original, mixed);
                    assert_ne!(mixed, check(height, op, vec![format!("[{user}, {old}]").parse()?])?);
                }
            }
            Ok(())
        }

        fn staking_vm() -> Result<(TestVm, u32)> {
            let vm = TestVm::from(ConsensusStore::open(StorageMode::new_test(None))?)?;
            let staking = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
            Ok((vm, staking))
        }

        fn fund(vm: &TestVm, signer: &TestSigner) -> Result<()> {
            set_balance(vm, signer.builtin_address()?, 2 * MIN_VALIDATOR_STAKE)
        }

        fn set_balance(vm: &TestVm, address: BuiltinAddress<CurrentNetwork>, amount: u64) -> Result<()> {
            let (program, key) = builtin_account(&address)?;
            vm.finalize_store().update_key_value(
                program,
                "account".parse()?,
                key,
                Value::from(amount_value(amount)),
            )?;
            Ok(())
        }

        fn balance(vm: &TestVm, address: BuiltinAddress<CurrentNetwork>) -> Result<u64> {
            let (program, key) = builtin_account(&address)?;
            vm.builtin_balance(program, "account".parse()?, &key)
        }

        fn execute(
            vm: &TestVm,
            height: u32,
            signer: &TestSigner,
            action: IntentAction<CurrentNetwork>,
        ) -> Result<(u64, BuiltinOutcome<CurrentNetwork>)> {
            let signed = signer.sign(height, action)?;
            signed.verify()?;
            let outcome = atomic_batch_scope!(vm.finalize_store(), {
                let outcome = vm.finalize_wallet_intent(
                    &signed,
                    crate::vm::test_helpers::sample_finalize_state(height),
                    &mut None,
                )?;
                match &outcome {
                    BuiltinOutcome::UnpayableFee => (),
                    BuiltinOutcome::Accepted(operations) => {
                        let transaction = Transaction::from_intent(signed.clone())?;
                        let confirm = if transaction.is_builtin() {
                            ConfirmedTransaction::accepted_builtin
                        } else {
                            ConfirmedTransaction::accepted_proofless_execution
                        };
                        confirm(0, transaction, operations.clone())?;
                    }
                    BuiltinOutcome::Rejected(operation) => {
                        let transaction = Transaction::from_intent(signed.clone())?;
                        let confirm = if transaction.is_builtin() {
                            ConfirmedTransaction::rejected_builtin
                        } else {
                            ConfirmedTransaction::rejected_proofless_execution
                        };
                        confirm(0, transaction, vec![*operation])?;
                    }
                }
                Ok(outcome)
            })?;
            Ok((signed.body.total_fee()?, outcome))
        }

        fn accept(
            vm: &TestVm,
            height: u32,
            signer: &TestSigner,
            action: IntentAction<CurrentNetwork>,
        ) -> Result<Vec<FinalizeOperation<CurrentNetwork>>> {
            match execute(vm, height, signer, action)?.1 {
                BuiltinOutcome::Accepted(operations) => Ok(operations),
                _ => bail!("Expected accepted public staking call"),
            }
        }

        fn decline(vm: &TestVm, height: u32, signer: &TestSigner, action: IntentAction<CurrentNetwork>) -> Result<()> {
            let payer = signer.builtin_address()?;
            let old = balance(vm, payer)?;
            let (fee, outcome) = execute(vm, height, signer, action)?;
            assert!(matches!(outcome, BuiltinOutcome::Rejected(FinalizeOperation::UpdateKeyValue(..))));
            assert_eq!(balance(vm, payer)?, old - fee);
            Ok(())
        }

        fn legacy_delegation_vm() -> Result<(TestVm, u32, TestSigner, TestSigner)> {
            let (vm, _) = staking_vm()?;
            let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
            let validator = TestSigner::p521(41)?;
            let validator_withdrawal = TestSigner::ml_dsa(41);
            for signer in [&validator, &validator_withdrawal] {
                fund(&vm, signer)?;
            }
            Ok((vm, height, validator, validator_withdrawal))
        }

        fn register(
            vm: &TestVm,
            height: u32,
            validator: &TestSigner,
            withdrawal: &TestSigner,
            amount: u64,
        ) -> Result<()> {
            accept(
                vm,
                height,
                validator,
                IntentAction::bond_validator(BuiltinAddress::Transparent(withdrawal.address()?), amount, 12),
            )?;
            Ok(())
        }

        #[test]
        fn test_identity_delegates_to_legacy_validator() -> Result<()> {
            let (vm, height) = staking_vm()?;
            let validator = TestSigner::legacy(71)?;
            let owner = TestSigner::ml_dsa(72);
            let payout = TestSigner::legacy(73)?;
            let authority = TestSigner::p521(74)?;
            for signer in [&owner, &payout, &authority] {
                fund(&vm, signer)?;
            }
            let withdrawal = authority.builtin_address()?;
            for member in [&validator, &TestSigner::legacy(75)?, &TestSigner::legacy(76)?] {
                fund(&vm, member)?;
                accept(&vm, height, member, IntentAction::bond_validator(withdrawal, MIN_VALIDATOR_STAKE, 0))?;
            }
            let staker = owner.builtin_address()?;
            let recipient = payout.builtin_address()?;
            accept(
                &vm,
                height,
                &owner,
                IntentAction::bond_public(validator.builtin_address()?, recipient, MIN_DELEGATOR_STAKE),
            )?;
            accept(&vm, height, &validator, IntentAction::set_validator_state(false))?;
            let mapping = |name: &str| vm.finalize_store().get_mapping_speculative(ProgramID::credits(), name.parse()?);
            let raw = StakingMappings {
                committee: mapping("committee")?,
                bonded: mapping("bonded")?,
                delegated: mapping("delegated")?,
            };
            let (committee, positions) = raw.into_stakes(10, true)?;
            ensure_stakers_matches(&committee, &positions)?;
            assert_eq!(committee.get_stake(validator.legacy_address()?), MIN_VALIDATOR_STAKE + MIN_DELEGATOR_STAKE);
            accept(&vm, height, &payout, IntentAction::unbond_public(staker, MIN_DELEGATOR_STAKE))?;
            let before = balance(&vm, recipient)?;
            accept(&vm, height + UNBONDING_DELAY, &validator, IntentAction::claim_unbond_public(staker))?;
            assert_eq!(balance(&vm, recipient)?, before + MIN_DELEGATOR_STAKE);
            Ok(())
        }

        #[test]
        fn test_legacy_delegation_activation_and_registration() -> Result<()> {
            let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
            let staker = TestSigner::legacy(401)?;
            fund(&vm, &staker)?;
            let owner = staker.builtin_address()?;
            let staker_key = mixed_staker_key(owner)?;
            let validator_address = validator.address()?;
            let validator_key = t_key(&validator_address);
            let state = TestStake::new(vm.finalize_store())?;
            let deposit =
                IntentAction::bond_public(BuiltinAddress::Transparent(validator_address), owner, MIN_DELEGATOR_STAKE);

            assert_eq!(height, CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?);
            let opening_balance = balance(&vm, owner)?;
            assert!(execute(&vm, height - 1, &staker, deposit.clone()).is_err());
            assert_eq!(balance(&vm, owner)?, opening_balance);
            assert_eq!(accept(&vm, height, &staker, deposit.clone())?.len(), 6);
            assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(owner));
            assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_DELEGATOR_STAKE));
            assert!(state.validator(&validator_key)?.is_none());

            register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
            let opening_balance = balance(&vm, owner)?;
            let (fee, outcome) = execute(&vm, height, &staker, deposit)?;
            assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
            assert_eq!(balance(&vm, owner)?, opening_balance - fee - MIN_DELEGATOR_STAKE);
            assert!(vm.finalize_store().contains_mapping_confirmed(&state.program, &"account".parse()?)?);
            assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.validator, validator_address);
            assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.amount, 2 * MIN_DELEGATOR_STAKE);
            assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_VALIDATOR_STAKE + 2 * MIN_DELEGATOR_STAKE));
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);
            assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(owner));
            Ok(())
        }

        #[test]
        fn test_legacy_delegation_ordinary_exits_and_legacy_payout() -> Result<()> {
            let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
            register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
            let staker = TestSigner::legacy(402)?;
            let recipient = TestSigner::legacy(403)?;
            let claimer = TestSigner::p521(42)?;
            for signer in [&staker, &recipient, &claimer] {
                fund(&vm, signer)?;
            }
            let owner = staker.builtin_address()?;
            let destination = recipient.builtin_address()?;
            let staker_key = mixed_staker_key(owner)?;
            let staker_address = staker.legacy_address()?;
            let state = TestStake::new(vm.finalize_store())?;
            let deposit = IntentAction::bond_public(
                BuiltinAddress::Transparent(validator.address()?),
                destination,
                2 * MIN_DELEGATOR_STAKE,
            );
            accept(&vm, height, &staker, deposit)?;

            let partial = IntentAction::unbond_public(BuiltinAddress::Legacy(staker_address), MIN_DELEGATOR_STAKE);
            decline(&vm, height, &staker, partial.clone())?;
            decline(
                &vm,
                height,
                &recipient,
                IntentAction::unbond_public(BuiltinAddress::Legacy(staker_address), u64::MAX),
            )?;
            assert!(state.unbond(&staker_key)?.is_none());
            accept(&vm, height, &recipient, partial)?;
            assert_eq!(state.bond(&staker_key)?.context("Missing residual bond")?.amount, MIN_DELEGATOR_STAKE);
            let claim = IntentAction::claim_unbond_public(BuiltinAddress::Legacy(staker_address));
            let payout_height = height + UNBONDING_DELAY;
            decline(&vm, payout_height - 1, &claimer, claim.clone())?;
            let opening = balance(&vm, destination)?;
            let staker_balance = balance(&vm, owner)?;
            accept(&vm, payout_height, &claimer, claim.clone())?;
            assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);
            assert_eq!(balance(&vm, owner)?, staker_balance);
            assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(destination));
            decline(&vm, payout_height, &claimer, claim.clone())?;
            assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);

            accept(
                &vm,
                payout_height,
                &recipient,
                IntentAction::unbond_public(BuiltinAddress::Legacy(staker_address), 1),
            )?;
            assert!(state.bond(&staker_key)?.is_none());
            assert_eq!(state.unbond(&staker_key)?.context("Missing final unbond")?.amount, MIN_DELEGATOR_STAKE);
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 0);
            decline(
                &vm,
                payout_height,
                &staker,
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator.address()?),
                    claimer.builtin_address()?,
                    MIN_DELEGATOR_STAKE,
                ),
            )?;
            let opening = balance(&vm, destination)?;
            accept(&vm, payout_height + UNBONDING_DELAY, &claimer, claim)?;
            assert_eq!(balance(&vm, destination)?, opening + MIN_DELEGATOR_STAKE);
            assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
            Ok(())
        }

        #[test]
        fn test_legacy_delegation_forced_exit_and_transparent_payout() -> Result<()> {
            let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
            let staker = TestSigner::legacy(404)?;
            let transparent_staker = TestSigner::p521(43)?;
            let recipient = TestSigner::ml_dsa(42).builtin_address()?;
            let validator_address = validator.address()?;
            for signer in [&staker, &transparent_staker] {
                fund(&vm, signer)?;
            }
            accept(
                &vm,
                height,
                &transparent_staker,
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator_address),
                    BuiltinAddress::Transparent(transparent_staker.address()?),
                    2 * MIN_DELEGATOR_STAKE,
                ),
            )?;
            let self_bond = MIN_VALIDATOR_STAKE - 2 * MIN_DELEGATOR_STAKE;
            register(&vm, height, &validator, &validator_withdrawal, self_bond)?;
            accept(
                &vm,
                height,
                &staker,
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator_address),
                    recipient,
                    MIN_DELEGATOR_STAKE,
                ),
            )?;
            accept(
                &vm,
                height,
                &validator_withdrawal,
                IntentAction::unbond_public(BuiltinAddress::Transparent(validator_address), MIN_BOND_CALL),
            )?;

            let mut state = TestStake::new(vm.finalize_store())?;
            let owner = staker.builtin_address()?;
            let staker_key = mixed_staker_key(owner)?;
            let validator_key = t_key(&validator_address);
            assert!(state.validator(&validator_key)?.is_some());
            let exit = IntentAction::unbond_public(BuiltinAddress::Legacy(staker.legacy_address()?), 0);
            decline(&vm, height, &validator, exit.clone())?;
            let validator_pending = state.unbond(&validator_key)?.context("Missing partial validator unbond")?;
            state.write_unbond(&validator_key, NativeUnbond { amount: u64::MAX, ..validator_pending })?;
            decline(&vm, height + 1, &validator_withdrawal, exit.clone())?;
            assert!(state.validator(&validator_key)?.is_some());
            assert_eq!(state.bond(&staker_key)?.context("Missing legacy bond")?.amount, MIN_DELEGATOR_STAKE);
            assert!(state.unbond(&staker_key)?.is_none());
            assert_eq!(
                state.amount("delegated", &validator_key)?,
                Some(MIN_VALIDATOR_STAKE + MIN_DELEGATOR_STAKE - MIN_BOND_CALL)
            );
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 2);
            assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 1);
            state.write_unbond(&validator_key, validator_pending)?;
            assert_eq!(accept(&vm, height + 1, &validator_withdrawal, exit)?.len(), 10);
            assert!(state.bond(&staker_key)?.is_none());
            assert!(state.validator(&validator_key)?.is_none());
            assert_eq!(state.amount("delegated", &validator_key)?, Some(2 * MIN_DELEGATOR_STAKE));
            assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 0);
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);
            let pending = state.unbond(&validator_key)?.context("Missing validator exit")?;
            assert_eq!(pending.amount, self_bond);
            assert_eq!(pending.maturity, height + 1 + UNBONDING_DELAY);
            let claim = IntentAction::claim_unbond_public(BuiltinAddress::Legacy(staker.legacy_address()?));
            let payer_balance = balance(&vm, owner)?;
            let (fee, outcome) = execute(&vm, pending.maturity, &staker, claim.clone())?;
            assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
            assert_eq!(balance(&vm, recipient)?, MIN_DELEGATOR_STAKE);
            assert_eq!(balance(&vm, owner)?, payer_balance - fee);
            decline(&vm, pending.maturity + 1, &staker, claim)?;
            assert_eq!(balance(&vm, recipient)?, MIN_DELEGATOR_STAKE);
            Ok(())
        }

        #[test]
        fn test_legacy_delegation_conflicting_positions() -> Result<()> {
            let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
            register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
            let staker = TestSigner::legacy(405)?;
            fund(&vm, &staker)?;
            let owner = staker.builtin_address()?;
            let key = mixed_staker_key(owner)?;
            let old_key = Plaintext::from(Literal::Address(staker.legacy_address()?));
            let mut state = TestStake::new(vm.finalize_store())?;
            let validator_address = validator.address()?;
            let deposit =
                IntentAction::bond_public(BuiltinAddress::Transparent(validator_address), owner, MIN_DELEGATOR_STAKE);
            let credits = ProgramID::credits();
            let store = vm.finalize_store();
            assert_eq!(key, old_key);
            state.write_pair("bonded", &key, [
                ("validator", old_key.clone()),
                ("microcredits", amount_value(MIN_VALIDATOR_STAKE)),
            ])?;
            decline(&vm, height, &staker, deposit.clone())?;
            assert!(matches!(
                state.pair("bonded", &key, ["validator", "microcredits"])?,
                Some((Plaintext::Literal(Literal::Address(_), _), _))
            ));
            store.remove_key_value(credits, "bonded".parse()?, &key)?;
            state.write_unbond(&key, NativeUnbond { amount: MIN_BOND_CALL, maturity: height + 1 })?;
            state.write("withdraw", &key, old_key.clone())?;
            accept(&vm, height, &staker, deposit.clone())?;
            assert_eq!(state.bond(&key)?.context("Missing new position")?.amount, MIN_DELEGATOR_STAKE);
            assert!(state.unbond(&key)?.is_some());
            accept(
                &vm,
                height + 1,
                &staker,
                IntentAction::claim_unbond_public(BuiltinAddress::Legacy(staker.legacy_address()?)),
            )?;
            assert!(state.unbond(&key)?.is_none());
            assert_eq!(state.withdrawal_for_staker(&key, owner)?, Some(owner));
            accept(&vm, height + 1, &staker, deposit)?;
            assert_eq!(state.bond(&key)?.context("Missing top-up")?.amount, 2 * MIN_DELEGATOR_STAKE);
            Ok(())
        }

        #[test]
        fn test_legacy_delegation_minimums_and_shared_cap() -> Result<()> {
            let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
            register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
            let staker = TestSigner::legacy(406)?;
            let newcomer = TestSigner::legacy(407)?;
            for signer in [&staker, &newcomer] {
                fund(&vm, signer)?;
            }
            let owner = staker.builtin_address()?;
            let key = mixed_staker_key(owner)?;
            let state = TestStake::new(vm.finalize_store())?;
            let validator_address = validator.address()?;
            let deposit = |withdrawal, amount| {
                IntentAction::bond_public(BuiltinAddress::Transparent(validator_address), withdrawal, amount)
            };
            decline(&vm, height, &staker, deposit(owner, MIN_DELEGATOR_STAKE - 1))?;
            decline(&vm, height, &staker, deposit(owner, 2 * MIN_VALIDATOR_STAKE))?;
            assert!(state.withdrawal_for_staker(&key, owner)?.is_none());

            vm.finalize_store().update_key_value(
                ProgramID::credits(),
                "metadata".parse()?,
                DELEGATOR_COUNT_KEY.parse()?,
                Value::from(Literal::U32(U32::new(MAX_DELEGATORS - 1))),
            )?;
            accept(&vm, height, &staker, deposit(owner, MIN_DELEGATOR_STAKE))?;
            let newcomer_address = newcomer.builtin_address()?;
            decline(&vm, height, &newcomer, deposit(newcomer_address, MIN_DELEGATOR_STAKE))?;
            accept(&vm, height, &validator, IntentAction::set_validator_state(false))?;
            let before = balance(&vm, owner)?;
            assert!(execute(&vm, height, &staker, deposit(owner, MIN_BOND_CALL - 1)).is_err());
            assert_eq!(balance(&vm, owner)?, before);
            decline(&vm, height, &staker, deposit(newcomer_address, MIN_BOND_CALL))?;
            accept(&vm, height, &staker, deposit(owner, MIN_BOND_CALL))?;
            assert_eq!(
                state.bond(&key)?.context("Missing topped-up bond")?.amount,
                MIN_DELEGATOR_STAKE + MIN_BOND_CALL
            );
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, MAX_DELEGATORS);

            accept(
                &vm,
                height,
                &staker,
                IntentAction::unbond_public(
                    BuiltinAddress::Legacy(staker.legacy_address()?),
                    MIN_DELEGATOR_STAKE + MIN_BOND_CALL,
                ),
            )?;
            decline(&vm, height, &newcomer, deposit(newcomer_address, MIN_DELEGATOR_STAKE))?;
            assert!(state.withdrawal_for_staker(&mixed_staker_key(newcomer_address)?, newcomer_address)?.is_none());
            Ok(())
        }

        #[test]
        fn test_legacy_delegation_fee_checkpoint_and_claim_overflow() -> Result<()> {
            let (vm, height, validator, validator_withdrawal) = legacy_delegation_vm()?;
            register(&vm, height, &validator, &validator_withdrawal, MIN_VALIDATOR_STAKE)?;
            let staker = TestSigner::legacy(408)?;
            let claimer = TestSigner::legacy(409)?;
            let owner = staker.builtin_address()?;
            let destination = claimer.builtin_address()?;
            let staker_key = mixed_staker_key(owner)?;
            let state = TestStake::new(vm.finalize_store())?;
            let staker_address = staker.legacy_address()?;
            let deposit = IntentAction::bond_public(
                BuiltinAddress::Transparent(validator.address()?),
                destination,
                MIN_DELEGATOR_STAKE,
            );
            assert!(matches!(execute(&vm, height, &staker, deposit.clone())?.1, BuiltinOutcome::UnpayableFee));
            assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
            fund(&vm, &staker)?;
            fund(&vm, &claimer)?;
            accept(&vm, height, &staker, deposit)?;
            accept(
                &vm,
                height,
                &claimer,
                IntentAction::unbond_public(BuiltinAddress::Legacy(staker_address), MIN_DELEGATOR_STAKE),
            )?;

            let claim = IntentAction::claim_unbond_public(BuiltinAddress::Legacy(staker_address));
            let maturity = height + UNBONDING_DELAY;
            set_balance(&vm, destination, u64::MAX)?;
            decline(&vm, maturity, &claimer, claim.clone())?;
            assert_eq!(state.unbond(&staker_key)?.context("Missing pending withdrawal")?.amount, MIN_DELEGATOR_STAKE);
            assert_eq!(state.withdrawal_for_staker(&staker_key, owner)?, Some(destination));
            let payer_opening = 2 * MIN_VALIDATOR_STAKE;
            set_balance(&vm, destination, payer_opening)?;
            let (fee, outcome) = execute(&vm, maturity, &claimer, claim)?;
            assert!(matches!(outcome, BuiltinOutcome::Accepted(operations) if operations.len() == 4));
            assert_eq!(balance(&vm, destination)?, payer_opening - fee + MIN_DELEGATOR_STAKE);
            assert!(state.unbond(&staker_key)?.is_none());
            assert!(state.withdrawal_for_staker(&staker_key, owner)?.is_none());
            Ok(())
        }

        #[test]
        fn test_shared_credits_schema() -> Result<()> {
            let program = Program::<CurrentNetwork>::credits()?;
            for name in ["account", "bonded", "unbonding", "committee", "delegated", "withdraw", "metadata"] {
                let mapping = program.get_mapping(&name.parse()?)?;
                assert_eq!(mapping.key().plaintext_type(), &"address".parse()?);
            }
            for name in ["z_notes", "z_frontier", "z_roots", "z_spent", "z_metadata"] {
                assert!(!program.mappings().contains_key(&name.parse::<Identifier<CurrentNetwork>>()?));
            }
            assert_eq!(program, Program::from_str(&program.to_string())?);
            Ok(())
        }

        #[test]
        fn test_native_staking_bond_and_withdrawal() -> Result<()> {
            let (vm, height) = staking_vm()?;
            let validator = TestSigner::ml_dsa(1);
            let validator_withdrawal = TestSigner::p521(1)?;
            let staker = TestSigner::p521(2)?;
            let staker_withdrawal = TestSigner::ml_dsa(2);
            let newcomer = TestSigner::p521(3)?;
            let validator_address = validator.address()?;
            let staker_address = staker.address()?;
            let validator_key = t_key(&validator_address);
            let staker_key = t_key(&staker_address);
            let newcomer_key = t_key(&newcomer.address()?);
            for signer in [&validator, &validator_withdrawal, &staker, &newcomer] {
                fund(&vm, signer)?;
            }
            let state = TestStake::new(vm.finalize_store())?;

            let deposit = IntentAction::bond_public(
                BuiltinAddress::Transparent(validator_address),
                BuiltinAddress::Transparent(staker_withdrawal.address()?),
                MIN_VALIDATOR_STAKE - MIN_VALIDATOR_SELF_STAKE,
            );
            let transfer = IntentAction::transfer_public(BuiltinAddress::Transparent(staker_address), 0);
            assert!(execute(&vm, height - 1, &staker, transfer).is_err());
            let staker_balance = state.amount_at(ProgramID::credits(), "account", &staker_key)?;
            assert!(execute(&vm, height - 1, &staker, deposit.clone()).is_err());
            assert_eq!(state.amount_at(ProgramID::credits(), "account", &staker_key)?, staker_balance);
            decline(
                &vm,
                height,
                &staker,
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator_address),
                    BuiltinAddress::Transparent(staker_withdrawal.address()?),
                    MIN_BOND_CALL,
                ),
            )?;
            assert!(state.withdrawal(&staker_key)?.is_none());
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 0);
            assert_eq!(accept(&vm, height, &staker, deposit)?.len(), 6);
            assert!(state.validator(&validator_key)?.is_none());
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);

            let register = IntentAction::bond_validator(
                BuiltinAddress::Transparent(validator_withdrawal.address()?),
                MIN_VALIDATOR_SELF_STAKE,
                12,
            );
            decline(&vm, height, &staker, register.clone())?;
            assert!(
                execute(
                    &vm,
                    height,
                    &validator,
                    IntentAction::bond_validator(
                        BuiltinAddress::Transparent(validator_address),
                        MIN_VALIDATOR_SELF_STAKE,
                        12
                    )
                )
                .is_err()
            );
            assert_eq!(accept(&vm, height, &validator, register)?.len(), 7);
            assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 1);
            assert_eq!(state.amount("delegated", &validator_key)?, Some(MIN_VALIDATOR_STAKE));
            decline(
                &vm,
                height,
                &validator,
                IntentAction::bond_validator(
                    BuiltinAddress::Transparent(validator_withdrawal.address()?),
                    MIN_BOND_CALL,
                    13,
                ),
            )?;
            assert_eq!(state.validator(&validator_key)?.context("Missing validator")?.commission, 12);

            accept(&vm, height, &validator, IntentAction::set_validator_state(false))?;
            decline(
                &vm,
                height,
                &newcomer,
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator_address),
                    BuiltinAddress::Transparent(newcomer.address()?),
                    MIN_DELEGATOR_STAKE,
                ),
            )?;
            assert!(state.withdrawal(&newcomer_key)?.is_none());
            accept(
                &vm,
                height,
                &staker,
                IntentAction::bond_public(
                    BuiltinAddress::Transparent(validator_address),
                    BuiltinAddress::Transparent(staker_withdrawal.address()?),
                    MIN_BOND_CALL,
                ),
            )?;
            assert!(!state.validator(&validator_key)?.context("Missing validator")?.is_open);
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 1);

            let exit = IntentAction::unbond_public(BuiltinAddress::Transparent(staker_address), 0);
            decline(&vm, height, &staker, exit.clone())?;
            decline(
                &vm,
                height,
                &validator_withdrawal,
                IntentAction::unbond_public(BuiltinAddress::Transparent(staker_address), u64::MAX),
            )?;
            assert!(state.unbond(&staker_key)?.is_none());
            let operations = accept(&vm, height, &validator_withdrawal, exit)?;
            assert_eq!(operations.len(), 10);
            assert!(state.bond(&staker_key)?.is_none());
            assert!(state.validator(&validator_key)?.is_none());
            assert_eq!(state.amount("delegated", &validator_key)?, Some(0));
            assert_eq!(state.staking_count(COMMITTEE_COUNT_KEY)?, 0);
            assert_eq!(state.staking_count(DELEGATOR_COUNT_KEY)?, 0);
            let unstaked = state.unbond(&staker_key)?.context("Missing delegator unbond")?;
            assert_eq!(unstaked.amount, MIN_VALIDATOR_STAKE - MIN_VALIDATOR_SELF_STAKE + MIN_BOND_CALL);
            assert_eq!(unstaked.maturity, height + UNBONDING_DELAY);
            assert_eq!(
                state.unbond(&validator_key)?.context("Missing validator unbond")?.amount,
                MIN_VALIDATOR_SELF_STAKE
            );

            let claim = IntentAction::claim_unbond_public(BuiltinAddress::Transparent(staker_address));
            decline(&vm, unstaked.maturity - 1, &newcomer, claim.clone())?;
            accept(&vm, unstaked.maturity, &newcomer, claim)?;
            let withdrawal_key = t_key(&staker_withdrawal.address()?);
            assert_eq!(state.amount_at(ProgramID::credits(), "account", &withdrawal_key)?, Some(unstaked.amount));
            assert!(state.withdrawal(&staker_key)?.is_none());
            assert!(state.unbond(&staker_key)?.is_none());
            Ok(())
        }

        #[test]
        fn test_native_staking_partial_unbond_and_combined_caps() -> Result<()> {
            let (vm, height) = staking_vm()?;
            let validator = TestSigner::p521(4)?;
            let staker = TestSigner::ml_dsa(3);
            let third_party = TestSigner::p521(5)?;
            let validator_address = validator.address()?;
            let staker_address = staker.address()?;
            let state = TestStake::new(vm.finalize_store())?;
            for signer in [&validator, &staker, &third_party] {
                fund(&vm, signer)?;
            }
            let store = vm.finalize_store();
            let legacy = ProgramID::credits();
            let max_size = consensus_config_value!(CurrentNetwork, MAX_CERTIFICATES, height)
                .context("Missing committee size limit")?;
            let rng = &mut TestRng::fixed(240);
            let legacy_keys = (0..max_size)
                .map(|_| {
                    Ok(Plaintext::from(Literal::Address(Address::try_from(&PrivateKey::<CurrentNetwork>::new(rng)?)?)))
                })
                .collect::<Result<Vec<Plaintext<CurrentNetwork>>>>()?;
            let legacy_member = Value::from("{ is_open: true, commission: 0u8 }".parse::<Plaintext<CurrentNetwork>>()?);
            for key in &legacy_keys {
                store.update_key_value(legacy, "committee".parse()?, key.clone(), legacy_member.clone())?;
            }
            let initial_bond = MIN_VALIDATOR_STAKE + 4 * MIN_DELEGATOR_STAKE;
            let register =
                IntentAction::bond_validator(BuiltinAddress::Transparent(third_party.address()?), initial_bond, 4);
            assert!(execute(&vm, height - 1, &validator, register.clone()).is_err());
            assert_eq!(
                state.amount_at(ProgramID::credits(), "account", &t_key(&validator_address))?,
                Some(2 * MIN_VALIDATOR_STAKE)
            );
            decline(&vm, height, &validator, register.clone())?;
            store.remove_key_value(legacy, "committee".parse()?, &legacy_keys[0])?;
            accept(&vm, height, &validator, register)?;

            let legacy_count_key = DELEGATOR_COUNT_KEY.parse::<Plaintext<CurrentNetwork>>()?;
            let legacy_metadata = "metadata".parse()?;
            store.update_key_value(
                legacy,
                legacy_metadata,
                legacy_count_key.clone(),
                Value::from(Plaintext::from(Literal::U32(U32::new(MAX_DELEGATORS)))),
            )?;
            let deposit = IntentAction::bond_public(
                BuiltinAddress::Transparent(validator_address),
                BuiltinAddress::Transparent(staker_address),
                2 * MIN_DELEGATOR_STAKE,
            );
            decline(&vm, height, &staker, deposit.clone())?;
            assert!(state.withdrawal(&t_key(&staker_address))?.is_none());
            store.remove_key_value(legacy, legacy_metadata, &legacy_count_key)?;
            accept(&vm, height, &staker, deposit)?;

            accept(
                &vm,
                height,
                &staker,
                IntentAction::unbond_public(BuiltinAddress::Transparent(staker_address), MIN_DELEGATOR_STAKE),
            )?;
            let staker_key = t_key(&staker_address);
            assert_eq!(state.bond(&staker_key)?.context("Missing residual delegation")?.amount, MIN_DELEGATOR_STAKE);
            let pending = state.unbond(&staker_key)?.context("Missing partial unbond")?;
            assert_eq!(pending.amount, MIN_DELEGATOR_STAKE);
            let balance_before_claim =
                state.amount_at(ProgramID::credits(), "account", &staker_key)?.context("Missing staker balance")?;
            accept(
                &vm,
                pending.maturity,
                &third_party,
                IntentAction::claim_unbond_public(BuiltinAddress::Transparent(staker_address)),
            )?;
            assert_eq!(
                state.amount_at(ProgramID::credits(), "account", &staker_key)?,
                Some(balance_before_claim + pending.amount)
            );
            assert_eq!(state.withdrawal(&staker_key)?, Some(staker_address));
            assert!(state.unbond(&staker_key)?.is_none());

            let validator_key = t_key(&validator_address);
            let validator_exit_height = pending.maturity + 1;
            accept(
                &vm,
                validator_exit_height,
                &third_party,
                IntentAction::unbond_public(BuiltinAddress::Transparent(validator_address), MIN_BOND_CALL),
            )?;
            assert!(state.validator(&validator_key)?.is_some());
            assert_eq!(
                state.bond(&validator_key)?.context("Missing residual self-bond")?.amount,
                initial_bond - MIN_BOND_CALL
            );
            assert_eq!(
                state.unbond(&validator_key)?.context("Missing validator unbond")?.maturity,
                validator_exit_height + UNBONDING_DELAY
            );
            Ok(())
        }

        #[test]
        fn test_native_staking_malformed_position_rejects_only_claim() -> Result<()> {
            let (vm, height) = staking_vm()?;
            let payer = TestSigner::p521(6)?;
            let staker = TestSigner::ml_dsa(4).address()?;
            fund(&vm, &payer)?;
            let state = TestStake::new(vm.finalize_store())?;
            let payer_key = t_key(&payer.address()?);
            let initial = state.amount_at(ProgramID::credits(), "account", &payer_key)?;
            vm.finalize_store().update_key_value(
                ProgramID::credits(),
                "unbonding".parse()?,
                t_key(&staker),
                Value::from(amount_value(1)),
            )?;
            decline(&vm, height, &payer, IntentAction::claim_unbond_public(BuiltinAddress::Transparent(staker)))?;
            assert!(state.amount_at(ProgramID::credits(), "account", &payer_key)? < initial);
            Ok(())
        }

        #[test]
        fn test_protocol_vote_mixed_committee() -> Result<()> {
            use console::account::{IdentitySignature, KemBinding, ValidatorIdentity, ValidatorSignature, ZSigningKey};
            use snarkvm_ledger_block::{ProofSwitchVote, ProofSystem};
            let (vm, height) = staking_vm()?;
            let store = vm.finalize_store();
            for name in [FREEZE_MAPPING, NONCE_MAPPING] {
                store.initialize_mapping(protocol_controls_program_id(), name.parse()?)?;
            }
            let validators =
                [TestSigner::legacy(54)?, TestSigner::ml_dsa(55), TestSigner::p521(56)?, TestSigner::legacy(57)?];
            let mut state = TestStake::new(store)?;
            for voter in &validators {
                fund(&vm, voter)?;
                let key = mixed_staker_key(voter.builtin_address()?)?;
                state.write_validator(&key, NativeValidator { commission: 10, is_open: true })?;
                state.write("delegated", &key, amount_value(MIN_VALIDATOR_STAKE))?;
            }
            let build = |action, nonce| -> Result<ProtocolVote<CurrentNetwork>> {
                let vote = if action == 3 || action == 4 {
                    ProtocolVoteMessage::DeploymentFreeze(snarkvm_ledger_block::FreezeVote {
                        network_id: CurrentNetwork::ID,
                        action: action - 2,
                        duration: if action == 3 { 150 } else { 0 },
                        nonce,
                        expires: height + 10,
                    })
                } else {
                    ProtocolVoteMessage::ProofSwitch(ProofSwitchVote {
                        network_id: CurrentNetwork::ID,
                        system: ProofSystem::Varuna,
                        action,
                        nonce,
                        expires: height + 10,
                    })
                };
                let fields = vote.to_fields::<CurrentNetwork>()?;
                let bytes = vote.signing_bytes()?;
                let mut entries = Vec::new();
                for voter in &validators[..3] {
                    let sig = match voter {
                        TestSigner::Legacy(k) => ValidatorSignature::Legacy(k.sign(&fields, &mut TestRng::fixed(534))?),
                        TestSigner::P521(k) => ValidatorSignature::Transparent(IdentitySignature::sign_vote(
                            ZSigningKey::P521(k),
                            KemBinding::NONE,
                            &bytes,
                        )?),
                        TestSigner::MlDsa(k) => ValidatorSignature::Transparent(IdentitySignature::sign_vote(
                            ZSigningKey::MlDsa65(k),
                            KemBinding::NONE,
                            &bytes,
                        )?),
                    };
                    entries.push((sig.identity()?, sig));
                }
                ProtocolVote::new(vote, entries)
            };
            let disable = build(1, 0)?;
            let enable = build(2, 1)?;
            let payer = &validators[3];
            assert!(vm.check_protocol_vote(&disable, height)?);
            assert!(!vm.check_protocol_vote(&disable, height + 10)?);
            assert!(!vm.check_protocol_vote(&enable, height)?);
            for mutation in 0..6 {
                let mut bad = disable.clone();
                let ProtocolVoteMessage::ProofSwitch(vote) = &mut bad.vote else { bail!("Expected proof switch") };
                match mutation {
                    0 => {
                        bad.entries.pop();
                    }
                    1 => bad.entries.push(bad.entries[0].clone()),
                    2 => bad.entries[0].0 = ValidatorIdentity::Legacy(payer.legacy_address()?),
                    3 => vote.network_id += 1,
                    4 => vote.action = 3,
                    _ => vote.expires += 1,
                }
                assert!(!vm.check_protocol_vote(&bad, height)?);
                decline(&vm, height, payer, IntentAction::ProtocolVote(Box::new(bad)))?;
            }
            let before = balance(&vm, payer.builtin_address()?)?;
            let execute_vote = |at, vote: ProtocolVote<CurrentNetwork>| {
                accept(&vm, at, payer, IntentAction::ProtocolVote(Box::new(vote)))
            };
            let freeze = build(3, 0)?;
            let thaw = build(4, 1)?;
            assert!(!vm.check_protocol_vote(&thaw, height)?);
            execute_vote(height, freeze.clone())?;
            assert!(!vm.check_protocol_vote(&freeze, height)?);
            assert!(!vm.is_deployment_frozen_at(height + 59)?);
            assert!(vm.is_deployment_frozen_at(height + 60)?);
            assert!(!vm.is_deployment_frozen_at(height + 150)?);
            assert!(!vm.are_proofs_disabled_at(height + 60)?);
            execute_vote(height, disable.clone())?;
            assert!(vm.check_protocol_vote(&thaw, height + 1)?);
            execute_vote(height + 1, thaw)?;
            assert!(!vm.is_deployment_frozen_at(height + 60)?);
            assert!(balance(&vm, payer.builtin_address()?)? < before);
            assert!(!vm.are_proofs_disabled_at(height)?);
            assert!(vm.are_proofs_disabled_at(height + 1)?);
            assert!(!vm.check_protocol_vote(&disable, height + 1)?);
            assert!(vm.check_protocol_vote(&enable, height + 1)?);
            execute_vote(height + 1, enable)?;
            assert!(!vm.are_proofs_disabled_at(height + 2)?);
            let height = height + 2;
            assert!(vm.check_protocol_vote(&build(1, 2)?, height)?);
            let builds = || vm.protocol_vote_committee_builds.load(std::sync::atomic::Ordering::Relaxed);
            let before = builds();
            atomic_batch_scope!(store, {
                let state = crate::vm::test_helpers::sample_finalize_state(height);
                let mut committee = None;
                for (action, nonce, expected) in [(1, 2, true), (1, 2, false), (2, 3, true)] {
                    let signed = payer.sign(height, IntentAction::ProtocolVote(Box::new(build(action, nonce)?)))?;
                    signed.verify()?;
                    let outcome = vm.finalize_wallet_intent(&signed, state, &mut committee)?;
                    assert_eq!(matches!(outcome, BuiltinOutcome::Accepted(_)), expected);
                }
                Ok(())
            })?;
            assert_eq!(builds(), before + 1);
            assert!(!vm.are_proofs_disabled_at(height + 1)?);
            assert!(vm.check_protocol_vote(&build(1, 4)?, height + 1)?);
            Ok(())
        }

        #[test]
        fn test_staking_admission() -> Result<()> {
            let (vm, _) = staking_vm()?;
            let signer = TestSigner::ml_dsa(119).builtin_address()?;
            let IntentAction::Call(call) = IntentAction::transfer_public(signer, 1) else {
                bail!("Expected a transfer")
            };
            let evaluate = |signer, call: &ProoflessCall<CurrentNetwork>| {
                vm.evaluate_proofless_call(&snarkvm_ledger_block::ProoflessBody {
                    header: snarkvm_ledger_block::IntentHeader::new(
                        Default::default(),
                        Default::default(),
                        1,
                        0,
                        [0; 32],
                        signer,
                    ),
                    call: call.clone(),
                })
            };
            let mut reversed = call.inputs.clone();
            reversed.reverse();
            for bad in [
                ProoflessCall { program_id: "other.aleo".parse()?, ..call.clone() },
                ProoflessCall { edition: 1, ..call.clone() },
                ProoflessCall { function_name: "fee_public".parse()?, ..call.clone() },
                ProoflessCall { inputs: vec![], ..call.clone() },
                ProoflessCall { inputs: reversed, ..call.clone() },
            ] {
                assert!(evaluate(signer, &bad).is_err());
            }
            let check_credits_inputs = |signer, action: &IntentAction<CurrentNetwork>| -> Result<()> {
                let IntentAction::Call(call) = action else { bail!("Expected a call") };
                evaluate(signer, call).map(drop)
            };
            let legacy = TestSigner::legacy(117)?.builtin_address()?;
            let new = TestSigner::ml_dsa(119).builtin_address()?;
            for (signer, other) in [(legacy, new), (new, legacy)] {
                for (withdrawal, amount, commission, valid) in [
                    (signer, MIN_BOND_CALL, 1, false),
                    (other, MIN_BOND_CALL - 1, 0, false),
                    (other, MIN_BOND_CALL, 101, false),
                    (other, MIN_BOND_CALL, 100, true),
                ] {
                    assert_eq!(
                        check_credits_inputs(signer, &IntentAction::bond_validator(withdrawal, amount, commission))
                            .is_ok(),
                        valid
                    );
                }
                for (validator, amount, valid) in
                    [(signer, MIN_BOND_CALL, false), (other, MIN_BOND_CALL - 1, false), (other, MIN_BOND_CALL, true)]
                {
                    assert_eq!(
                        check_credits_inputs(signer, &IntentAction::bond_public(validator, signer, amount)).is_ok(),
                        valid
                    );
                }
            }
            Ok(())
        }

        #[test]
        fn test_v25_all_transfer_directions() -> Result<()> {
            let (vm, _, validator, other) = legacy_delegation_vm()?;
            let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
            let legacy = TestSigner::legacy(45)?;
            fund(&vm, &legacy)?;
            let recipient = legacy.builtin_address()?;
            let destination = TestSigner::legacy(46)?.builtin_address()?;
            accept(&vm, height, &legacy, IntentAction::transfer_public(destination, MIN_BOND_CALL))?;
            assert_eq!(balance(&vm, destination)?, MIN_BOND_CALL);
            for signer in [&validator, &other] {
                let reverse = IntentAction::transfer_public(recipient, MIN_BOND_CALL);
                assert!(execute(&vm, height - 1, signer, reverse.clone()).is_err());
                let before = balance(&vm, recipient)?;
                accept(&vm, height, signer, reverse)?;
                assert_eq!(balance(&vm, recipient)?, before + MIN_BOND_CALL);
                accept(&vm, height, &legacy, IntentAction::transfer_public(signer.builtin_address()?, MIN_BOND_CALL))?;
            }
            accept(&vm, height, &validator, IntentAction::transfer_public(other.builtin_address()?, MIN_BOND_CALL))?;
            Ok(())
        }

        #[test]
        fn test_native_staking_preserves_m1_transfer_finalization() -> Result<()> {
            let (vm, _) = staking_vm()?;
            let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
            let rng = &mut TestRng::fixed(120);
            let legacy_key = PrivateKey::<CurrentNetwork>::new(rng)?;
            let legacy = Address::try_from(&legacy_key)?;
            let p521 = TestSigner::p521(7)?;
            let ml_dsa = TestSigner::ml_dsa(5);
            let store = vm.finalize_store();
            let account = "account".parse()?;
            let legacy_account = Plaintext::from(Literal::Address(legacy));
            let payer = BuiltinAddress::Legacy(legacy);
            let mut deposit = IntentBody {
                network: CurrentNetwork::ID,
                genesis: Default::default(),
                state_root: Default::default(),
                expires_at: height + 1,
                base_fee: 0,
                priority_fee: 7,
                salt: [0; 32],
                signer: payer,
                action: IntentAction::transfer_public(
                    BuiltinAddress::Transparent(p521.address()?),
                    100 * MIN_BOND_CALL,
                ),
            };
            deposit.base_fee = deposit.minimum_base_fee()?;
            let deposit = SignedIntent::sign_legacy(deposit, &legacy_key, rng)?;
            let legacy_opening = 200 * MIN_BOND_CALL;
            store.update_key_value(
                ProgramID::credits(),
                account,
                legacy_account.clone(),
                Value::from(amount_value(legacy_opening)),
            )?;
            assert!(matches!(
                atomic_batch_scope!(store, { vm.finalize_wallet_intent(&deposit, crate::vm::test_helpers::sample_finalize_state(height), &mut None) })?,
                BuiltinOutcome::Accepted(operations) if operations.len() == 3
            ));
            let (transfer_fee, transfer) = execute(
                &vm,
                height,
                &p521,
                IntentAction::transfer_public(BuiltinAddress::Transparent(ml_dsa.address()?), 10 * MIN_BOND_CALL),
            )?;
            assert!(matches!(transfer, BuiltinOutcome::Accepted(operations) if operations.len() == 3));
            let (withdraw_fee, withdrawal) =
                execute(&vm, height, &ml_dsa, IntentAction::transfer_public(payer, MIN_BOND_CALL))?;
            assert!(matches!(withdrawal, BuiltinOutcome::Accepted(operations) if operations.len() == 3));
            let (self_fee, self_transfer) = execute(
                &vm,
                height,
                &p521,
                IntentAction::transfer_public(BuiltinAddress::Transparent(p521.address()?), MIN_BOND_CALL),
            )?;
            assert!(matches!(self_transfer, BuiltinOutcome::Accepted(operations) if operations.len() == 3));
            let state = TestStake::new(store)?;
            assert_eq!(
                state.amount_at(ProgramID::credits(), "account", &t_key(&p521.address()?))?,
                Some(90 * MIN_BOND_CALL - transfer_fee - self_fee)
            );
            assert_eq!(
                state.amount_at(ProgramID::credits(), "account", &t_key(&ml_dsa.address()?))?,
                Some(9 * MIN_BOND_CALL - withdraw_fee)
            );
            assert_eq!(
                vm.builtin_balance(ProgramID::credits(), account, &legacy_account)?,
                legacy_opening - 99 * MIN_BOND_CALL - deposit.body.total_fee()?
            );
            Ok(())
        }
    }
}
