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
//! A built-in transaction is a signed transaction. The checks of the header of its body, its fee
//! and the frame of its finalization are those of every signed transaction (see the methods named
//! for the intent in `signed_execution.rs`).

use super::{signed_execution::IntentOutcome, *};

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
        Self::ensure_signed_identities_are_active(body.contains_identity(), height)?;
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
    ///
    /// `balance_after_fee` is the result of `builtin_balance_after_fee` for `signed`, if the caller read
    /// it with no write to the finalize store since. `None` reads it here.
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
        Self::ensure_signed_identities_are_active(body.contains_identity(), height)?;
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
        Ok(self.tally_protocol_vote(vote, height, false, &mut None)?.is_some())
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
        let Some((window, next_nonce)) = self.tally_protocol_vote(vote, height, true, committee)? else {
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
                Value::from(Literal::U64(U64::new(next_nonce))),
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
    /// block, as the block rewards read it, so bonds earlier in the block do not count.
    ///
    /// The committee is needed only by a vote that passes every check on the message, the state and
    /// the list of signers. The tally reads it from `committee`, or builds it into `committee` if
    /// that is `None`. The committed state does not change during a block, so the votes of a block
    /// can share one build.
    fn tally_protocol_vote(
        &self,
        vote: &ProtocolVote<N>,
        height: u32,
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
            None => committee.insert(self.committed_committee()?),
        };
        let Some(signers) = signers.into_iter().map(|id| id.legacy().ok()).collect::<Option<HashSet<_>>>() else {
            return Ok(None);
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

    /// Returns the committee built from the committed `credits.aleo/committee` and `delegated`
    /// mappings. Its starting round is 0, whatever the round of the block: the tally reads only the
    /// members and their stake. Do not read the starting round or the ID of this value.
    fn committed_committee(&self) -> Result<Committee<N>> {
        let store = self.finalize_store();
        let credits = ProgramID::credits();
        let committee_map = store.get_mapping_confirmed(credits, Identifier::from_str("committee")?)?;
        let delegated_map = store.get_mapping_confirmed(credits, Identifier::from_str("delegated")?)?;
        let committee = committee_and_delegated_maps_into_committee(0, committee_map, delegated_map)?;
        #[cfg(test)]
        self.protocol_vote_committee_builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(committee)
    }
}
