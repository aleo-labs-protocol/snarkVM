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

//! Tests for the deployment freeze (`aleo_protocol_controls.aleo` and the consensus rule from
//! `DEPLOYMENT_FREEZE_CONSENSUS_VERSION`), and for its vote, which a `protocol_vote` built-in
//! transaction carries from `DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`.
//!
//! The freeze version starts at height 27 and the version of the built-in vote at height 28. A
//! transaction is checked against the version at the tip, so a `submit_votes` execution is accepted
//! in block 28 only, which extends the one tip of the freeze version before the built-in vote. The
//! tests of `submit_votes` put their submissions in that block. A built-in vote is accepted from
//! block 28.
//!
//! The test network has four validators with stakes `M+1, M+1, 2M+1, 2M` (where `M` is
//! `MIN_VALIDATOR_STAKE`), so the total is `6M+3` and the threshold `total * 2 / 3 + 1` is `4M+3`.
//! Validators 0, 1 and 3 together hold `4M+2`, one microcredit below it. Validators 0, 1 and 2
//! together hold exactly `4M+3`. Blocks carry no reward ratifications, so stakes change only where a
//! test bonds or unbonds.

use super::*;

use console::account::{ShortIdentity, Signature, ViewKey};
use snarkvm_ledger_block::{
    BuiltinAction,
    BuiltinBody,
    Header,
    Metadata,
    ProofSwitchVote,
    ProofSystem,
    ProtocolVote,
    ProtocolVoteMessage,
    SignedBuiltin,
    Transactions,
};
use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};
use snarkvm_synthesizer_process::{
    aleo_protocol_controls::{
        ACTION_FREEZE,
        ACTION_THAW,
        DEPLOYMENT_FREEZE_CONSENSUS_VERSION,
        DEPLOYMENT_FREEZE_KEY,
        DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
        FREEZE_DELAY,
        FREEZE_MAPPING,
        FreezeVote,
        FreezeWindow,
        MAX_FREEZE_BLOCKS,
        NONCE_MAPPING,
        PROTOCOL_CONTROLS_PROGRAM_ID,
        SUBMIT_VOTES_FUNCTION,
        committee_list,
        control_key,
        protocol_controls_program,
        protocol_controls_program_id,
        signed_slots,
        submit_votes_inputs,
        submit_votes_verifying_key,
    },
    frozen_deployment_minimum_cost,
};
use snarkvm_synthesizer_snark::VerifyingKey;

use std::sync::OnceLock;

/// The stakes of the four test validators.
fn stakes() -> [u64; 4] {
    let m = MIN_VALIDATOR_STAKE;
    [m + 1, m + 1, 2 * m + 1, 2 * m]
}

/// Returns the validator keys and the genesis block of the test network, shared across tests.
fn quorum_genesis(rng: &mut TestRng) -> (Vec<PrivateKey<CurrentNetwork>>, Block<CurrentNetwork>) {
    static INSTANCE: OnceLock<(Vec<PrivateKey<CurrentNetwork>>, Block<CurrentNetwork>)> = OnceLock::new();
    INSTANCE.get_or_init(|| genesis_with_stakes(&stakes(), rng)).clone()
}

/// Returns the keys of new validators with the given stakes, and a genesis block whose committee is
/// those validators. Each validator bonds to itself, and they share the rest of the supply.
fn genesis_with_stakes(stakes: &[u64], rng: &mut TestRng) -> (Vec<PrivateKey<CurrentNetwork>>, Block<CurrentNetwork>) {
    let keys: Vec<_> = stakes.iter().map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
    let addresses: Vec<_> = keys.iter().map(|key| Address::try_from(key).unwrap()).collect();
    let members: IndexMap<_, _> =
        addresses.iter().zip_eq(stakes).map(|(address, stake)| (*address, (*stake, true, 0u8))).collect();
    let committee = Committee::<CurrentNetwork>::new_genesis(members).unwrap();
    let bonded_balances: IndexMap<_, _> =
        addresses.iter().zip_eq(stakes).map(|(address, stake)| (*address, (*address, *address, *stake))).collect();
    let remaining = CurrentNetwork::STARTING_SUPPLY - stakes.iter().sum::<u64>();
    let share = remaining / stakes.len() as u64;
    let mut public_balances: IndexMap<_, _> = addresses.iter().map(|address| (*address, share)).collect();
    // Give the remainder to the first validator, so that the total supply matches.
    *public_balances.get_mut(&addresses[0]).unwrap() += remaining % stakes.len() as u64;
    let genesis = sample_vm().genesis_quorum(&keys[0], committee, public_balances, bonded_balances, rng).unwrap();
    (keys, genesis)
}

/// A test network: a VM on the quorum genesis, and the validator keys.
pub(super) struct Env {
    pub(super) vm: VM<CurrentNetwork, LedgerType>,
    pub(super) keys: Vec<PrivateKey<CurrentNetwork>>,
}

impl Env {
    pub(super) fn new(rng: &mut TestRng) -> Self {
        let (keys, genesis) = quorum_genesis(rng);
        Self::from_genesis(keys, &genesis)
    }

    fn from_genesis(keys: Vec<PrivateKey<CurrentNetwork>>, genesis: &Block<CurrentNetwork>) -> Self {
        let vm = sample_vm();
        vm.add_next_block(genesis).unwrap();
        Self { vm, keys }
    }

    pub(super) fn address(&self, index: usize) -> Address<CurrentNetwork> {
        Address::try_from(&self.keys[index]).unwrap()
    }

    pub(super) fn height(&self) -> u32 {
        self.vm.block_store().current_block_height()
    }

    /// Builds the next block, without reward ratifications, and returns it with its finalize state.
    pub(super) fn next_block(
        &self,
        transactions: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, FinalizeGlobalState) {
        self.build_block(transactions, true, rng)
    }

    /// Builds the next block like `next_block`, but without the builder's `check_transaction` on each
    /// transaction, so a transaction whose execution has no proof reaches finalize. `check_speculate`
    /// verifies only the fee of a rejected execution, so such a block passes it if finalize rejects them.
    pub(super) fn next_block_unverified(
        &self,
        transactions: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, FinalizeGlobalState) {
        self.build_block(transactions, false, rng)
    }

    fn build_block(
        &self,
        transactions: &[Transaction<CurrentNetwork>],
        verify: bool,
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, FinalizeGlobalState) {
        let vm = &self.vm;
        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        let state = self.next_state();
        let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = if verify {
            vm.speculate(state, time_since_last_block, None, vec![], &None.into(), transactions.iter(), rng).unwrap()
        } else {
            let controls = vm.block_controls_at(state.block_height()).unwrap();
            let (ratifications, confirmed, aborted, operations) = vm
                .atomic_speculate(
                    state,
                    time_since_last_block,
                    None,
                    vec![],
                    None.into(),
                    transactions.to_vec(),
                    controls,
                )
                .unwrap();
            let aborted = aborted.iter().map(|(transaction, _)| transaction.id()).collect();
            (ratifications, confirmed.into_iter().collect(), aborted, operations)
        };
        self.block_from_parts(ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations, rng)
    }

    /// Returns the finalize state of the next block.
    pub(super) fn next_state(&self) -> FinalizeGlobalState {
        let previous_block = self.previous_block();
        let height = previous_block.height() + 1;
        let timestamp = previous_block.timestamp().saturating_add(CurrentNetwork::BLOCK_TIME as i64);
        FinalizeGlobalState::from(height as u64, height, Some(timestamp), [0u8; 32], None, None)
    }

    fn previous_block(&self) -> Block<CurrentNetwork> {
        let vm = &self.vm;
        let block_hash = vm.block_store().get_block_hash(vm.block_store().max_height().unwrap()).unwrap().unwrap();
        vm.block_store().get_block(&block_hash).unwrap().unwrap()
    }

    /// Assembles the next block from the given parts, which a caller may have tampered with.
    pub(super) fn block_from_parts(
        &self,
        ratifications: Ratifications<CurrentNetwork>,
        transactions: Transactions<CurrentNetwork>,
        aborted_transaction_ids: Vec<<CurrentNetwork as Network>::TransactionID>,
        ratified_finalize_operations: Vec<FinalizeOperation<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, FinalizeGlobalState) {
        let vm = &self.vm;
        let previous_block = self.previous_block();
        let state = self.next_state();
        let height = state.block_height();
        let timestamp = state.block_timestamp().unwrap();
        let metadata = Metadata::new(
            CurrentNetwork::ID,
            previous_block.round() + 1,
            height,
            0,
            0,
            CurrentNetwork::GENESIS_COINBASE_TARGET,
            CurrentNetwork::GENESIS_PROOF_TARGET,
            previous_block.last_coinbase_target(),
            previous_block.last_coinbase_timestamp(),
            timestamp,
        )
        .unwrap();
        let header = Header::from(
            vm.block_store().current_state_root(),
            transactions.to_transactions_root().unwrap(),
            transactions.to_finalize_root(ratified_finalize_operations).unwrap(),
            ratifications.to_ratifications_root().unwrap(),
            Field::zero(),
            Field::zero(),
            None,
            metadata,
        )
        .unwrap();
        let block = Block::new_beacon(
            &self.keys[0],
            previous_block.hash(),
            header,
            ratifications,
            None.into(),
            vec![],
            transactions,
            aborted_transaction_ids,
            rng,
        )
        .unwrap();
        (block, state)
    }

    /// Builds the next block, checks it with `check_speculate`, adds it, and returns it.
    pub(super) fn add_block(
        &self,
        transactions: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        self.add_built_block(self.next_block(transactions, rng), rng)
    }

    /// Returns an env on a new VM that holds the blocks of this env, added in order.
    pub(super) fn copy(&self, rng: &mut TestRng) -> Self {
        let copy = Self::new(rng);
        let block_store = self.vm.block_store();
        for height in 1..=self.height() {
            let hash = block_store.get_block_hash(height).unwrap().unwrap();
            copy.vm.add_next_block(&block_store.get_block(&hash).unwrap().unwrap()).unwrap();
        }
        assert_eq!(copy.vm.block_store().current_state_root(), block_store.current_state_root());
        copy
    }

    /// Builds the next block from `candidates` and adds it, as `add_block` does. A copy of this env at
    /// the previous block then checks the block with `check_speculate`, computes the finalize root
    /// of its header, adds it, and holds the same finalize state and state root.
    pub(super) fn add_block_and_replay(
        &self,
        candidates: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        let replica = self.copy(rng);
        let block = self.add_block(candidates, rng);
        let operations = replica
            .vm
            .check_speculate(
                replica.next_state(),
                CurrentNetwork::BLOCK_TIME as i64,
                block.ratifications(),
                block.solutions(),
                block.transactions(),
                rng,
            )
            .unwrap();
        assert_eq!(block.transactions().to_finalize_root(operations).unwrap(), block.header().finalize_root());
        replica.vm.add_next_block(&block).unwrap();
        assert_eq!(
            replica.vm.finalize_store().get_checksum_confirmed().unwrap(),
            self.vm.finalize_store().get_checksum_confirmed().unwrap()
        );
        assert_eq!(replica.vm.block_store().current_state_root(), self.vm.block_store().current_state_root());
        block
    }

    /// Builds the next block with `next_block_unverified` and adds it without `check_speculate`, which
    /// verifies the proof of every accepted execution. This serves for blocks that accept unproven
    /// submissions: those tests check what finalize does, and the proven path and the block checker
    /// are covered by the activation and threshold tests.
    pub(super) fn add_block_unchecked(
        &self,
        transactions: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        let (block, _) = self.next_block_unverified(transactions, rng);
        self.vm.add_next_block(&block).unwrap();
        block
    }

    /// Like `add_block`, but builds the block with `next_block_unverified`.
    fn add_block_unverified(
        &self,
        transactions: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        self.add_built_block(self.next_block_unverified(transactions, rng), rng)
    }

    pub(super) fn add_built_block(
        &self,
        (block, state): (Block<CurrentNetwork>, FinalizeGlobalState),
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        self.vm
            .check_speculate(
                state,
                CurrentNetwork::BLOCK_TIME as i64,
                block.ratifications(),
                block.solutions(),
                block.transactions(),
                rng,
            )
            .unwrap();
        self.vm.add_next_block(&block).unwrap();
        block
    }

    /// Adds empty blocks until the tip is at `height`.
    pub(super) fn advance_to(&self, height: u32, rng: &mut TestRng) {
        while self.height() < height {
            self.add_block(&[], rng);
        }
    }

    /// Returns the committed value of `{program}/{name}[key]`.
    pub(super) fn mapping(
        &self,
        program: &str,
        name: &str,
        key: Plaintext<CurrentNetwork>,
    ) -> Option<Value<CurrentNetwork>> {
        self.vm
            .finalize_store()
            .get_value_confirmed(ProgramID::from_str(program).unwrap(), Identifier::from_str(name).unwrap(), &key)
            .unwrap()
    }

    pub(super) fn public_balance(&self, address: Address<CurrentNetwork>) -> u64 {
        match self.mapping("credits.aleo", "account", Plaintext::from(Literal::from(address))) {
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => *balance,
            value => panic!("Unexpected balance {value:?}"),
        }
    }

    /// Returns the raw committed value of `freeze[0u8]`.
    pub(super) fn freeze_value(&self) -> Option<FreezeWindow> {
        self.mapping(PROTOCOL_CONTROLS_PROGRAM_ID, FREEZE_MAPPING, key_0u8())
            .map(|value| FreezeWindow::from_value(&value).unwrap())
    }

    /// Returns `nonce[0u8]`, which is 0 until a vote passes.
    pub(super) fn nonce(&self) -> u64 {
        match self.mapping(PROTOCOL_CONTROLS_PROGRAM_ID, NONCE_MAPPING, key_0u8()) {
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _))) => *nonce,
            None => 0,
            value => panic!("Unexpected nonce {value:?}"),
        }
    }

    /// Writes `freeze[0u8]` directly into committed state, bypassing the program. The mapping exists
    /// from the activation block.
    pub(super) fn write_freeze(&self, start: u32, end: u32) {
        let value = Value::from_str(&format!("{{ start: {start}u32, end: {end}u32 }}")).unwrap();
        self.vm
            .finalize_store()
            .insert_key_value(
                protocol_controls_program_id::<CurrentNetwork>(),
                Identifier::from_str(FREEZE_MAPPING).unwrap(),
                key_0u8(),
                value,
            )
            .unwrap();
    }

    /// The genesis committee members, sorted by field cast, without the padding.
    fn committee_list(&self) -> Vec<Address<CurrentNetwork>> {
        self.list_of(&(0..self.keys.len()).collect::<Vec<_>>())
    }

    /// The given validators, sorted by field cast, without the padding.
    fn list_of(&self, members: &[usize]) -> Vec<Address<CurrentNetwork>> {
        let (mut list, count) = committee_list(members.iter().map(|index| self.address(*index))).unwrap();
        list.truncate(count as usize);
        list
    }

    /// Returns whether `address` is in the committee.
    fn in_committee(&self, address: Address<CurrentNetwork>) -> bool {
        self.mapping("credits.aleo", "committee", Plaintext::from(Literal::from(address))).is_some()
    }

    /// Builds a `credits.aleo/{function}` transaction signed by `key`.
    pub(super) fn credits(
        &self,
        key: &PrivateKey<CurrentNetwork>,
        function: &str,
        inputs: &[String],
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let inputs = inputs.iter().map(|input| Value::<CurrentNetwork>::from_str(input).unwrap());
        self.vm.execute(key, ("credits.aleo", function), inputs, None, 0, None, rng).unwrap()
    }

    /// A vote on the current nonce that expires in 1,000 blocks. `action` is `Some(duration)` for a
    /// freeze and `None` for a thaw.
    fn freeze_vote(&self, action: Option<u32>) -> FreezeVote {
        let (action, duration) = match action {
            Some(duration) => (ACTION_FREEZE, duration),
            None => (ACTION_THAW, 0),
        };
        FreezeVote {
            network_id: CurrentNetwork::ID,
            action,
            duration,
            nonce: self.nonce(),
            expires: self.height() + 1_000,
        }
    }

    /// The payload of `freeze_vote`.
    fn vote_literal(&self, action: Option<u32>) -> String {
        self.freeze_vote(action).literal()
    }

    /// Signs `literal` as `snarkos account sign` does, for each of the given validators.
    pub(super) fn vote_entries(
        &self,
        signers: &[usize],
        literal: &str,
        rng: &mut TestRng,
    ) -> Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)> {
        signers.iter().map(|index| (self.address(*index), sign_literal(&self.keys[*index], literal, rng))).collect()
    }

    /// Returns an unsigned `protocol_vote` body from `submitter`, valid for ten blocks.
    pub(super) fn vote_body(
        &self,
        submitter: Address<CurrentNetwork>,
        vote: ProtocolVote<CurrentNetwork>,
        salt: u8,
    ) -> BuiltinBody<CurrentNetwork> {
        let block_store = self.vm.block_store();
        BuiltinBody::new(
            block_store.get_block_hash(0).unwrap().unwrap(),
            block_store.current_state_root(),
            self.height() + 11,
            0,
            [salt; 32],
            submitter,
            BuiltinAction::ProtocolVote(Box::new(vote)),
        )
        .unwrap()
    }

    /// Returns a signed `protocol_vote` built-in from `submitter`, valid for ten blocks, that carries
    /// `entries` over `vote`.
    pub(super) fn builtin_vote_with(
        &self,
        submitter: &PrivateKey<CurrentNetwork>,
        vote: impl Into<ProtocolVoteMessage>,
        entries: Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)>,
        salt: u8,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let vote = ProtocolVote::new_legacy(vote, entries).unwrap();
        let body = self.vote_body(Address::try_from(submitter).unwrap(), vote, salt);
        Transaction::from_builtin(SignedBuiltin::sign_legacy(body, submitter, rng).unwrap()).unwrap()
    }

    /// Returns a signed `protocol_vote` built-in from validator 0 that carries the signatures of
    /// `signers` over `vote`.
    pub(super) fn builtin_vote(
        &self,
        signers: &[usize],
        vote: impl Into<ProtocolVoteMessage>,
        salt: u8,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let vote = vote.into();
        let entries = self.vote_entries(signers, &vote.literal(), rng);
        self.builtin_vote_with(&self.keys[0], vote, entries, salt, rng)
    }

    /// Returns the answer of `check_protocol_vote` on the vote of `transaction` for the next block.
    pub(super) fn would_pass(&self, transaction: &Transaction<CurrentNetwork>) -> bool {
        self.vm.check_protocol_vote(transaction.protocol_vote().unwrap(), self.height() + 1).unwrap()
    }

    /// Writes `freeze[key]` and `nonce[key]` directly into committed state, bypassing every vote.
    pub(super) fn write_control(&self, key: u8, window: FreezeWindow, nonce: u64) {
        let store = self.vm.finalize_store();
        let program_id = protocol_controls_program_id::<CurrentNetwork>();
        let nonce = Value::from(Literal::U64(U64::new(nonce)));
        store
            .update_key_value(
                program_id,
                Identifier::from_str(FREEZE_MAPPING).unwrap(),
                control_key(key),
                window.to_value().unwrap(),
            )
            .unwrap();
        store
            .update_key_value(program_id, Identifier::from_str(NONCE_MAPPING).unwrap(), control_key(key), nonce)
            .unwrap();
    }

    /// Reads the committed `freeze[key]` and `nonce[key]`.
    pub(super) fn read_control(&self, key: u8) -> (Option<Value<CurrentNetwork>>, Option<Value<CurrentNetwork>>) {
        let read = |mapping: &str| self.mapping(PROTOCOL_CONTROLS_PROGRAM_ID, mapping, control_key(key));
        (read(FREEZE_MAPPING), read(NONCE_MAPPING))
    }

    /// Returns the mask and the signature array for `literal` signed by the given validators, laid
    /// out against `list`. Slots not signed carry the dummy signature.
    fn sign_list(
        &self,
        list: &[Address<CurrentNetwork>],
        signers: &[usize],
        literal: &str,
        rng: &mut TestRng,
    ) -> (u64, Vec<Signature<CurrentNetwork>>) {
        signed_slots(list, |member| {
            let index = signers.iter().find(|index| self.address(**index) == *member)?;
            Some(sign_literal(&self.keys[*index], literal, rng))
        })
        .unwrap()
    }

    /// Builds a `submit_votes` transaction paid by `submitter`. The list is padded to the full length
    /// with the zero address, and the signatures with the dummy signature. Fails if the function
    /// fails, as it does for a bad signature in a set slot.
    #[allow(clippy::too_many_arguments)]
    fn try_submit_raw(
        &self,
        submitter: &PrivateKey<CurrentNetwork>,
        members: &[Address<CurrentNetwork>],
        count: u32,
        mask: u64,
        signatures: &[Signature<CurrentNetwork>],
        literal: &str,
        rng: &mut TestRng,
    ) -> Result<Transaction<CurrentNetwork>> {
        let inputs = submit_votes_inputs(members, count, mask, signatures, literal)?;
        self.vm
            .execute(submitter, (PROTOCOL_CONTROLS_PROGRAM_ID, "submit_votes"), inputs.into_iter(), None, 0, None, rng)
            .map_err(|error| anyhow!("{error}"))
    }

    /// Builds a `submit_votes` transaction like `try_submit_raw`, but without proving the execution;
    /// the fee is proven. It serves for submissions that finalize rejects, in blocks built with
    /// `next_block_unverified`, and for those that `check_transaction` refuses before it verifies the
    /// proof. It saves a proof of a 693K-constraint circuit, about 20 seconds, each.
    #[allow(clippy::too_many_arguments)]
    fn try_submit_unproven_raw(
        &self,
        submitter: &PrivateKey<CurrentNetwork>,
        members: &[Address<CurrentNetwork>],
        count: u32,
        mask: u64,
        signatures: &[Signature<CurrentNetwork>],
        literal: &str,
        rng: &mut TestRng,
    ) -> Result<Transaction<CurrentNetwork>> {
        let inputs = submit_votes_inputs(members, count, mask, signatures, literal)?;
        let authorization =
            self.vm.authorize(submitter, PROTOCOL_CONTROLS_PROGRAM_ID, SUBMIT_VOTES_FUNCTION, inputs.iter(), rng)?;
        let execution = Execution::from(
            authorization.transitions().into_values(),
            InclusionRoot::State(self.vm.block_store().current_state_root()),
            None,
        )?;
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(self.height())?;
        let (cost, _) = execution_cost(self.vm.process(), &execution, consensus_version)?;
        let fee = self.vm.authorize_fee_public(submitter, cost, 0, execution.to_execution_id()?, rng)?;
        let fee = self.vm.execute_fee_authorization(fee, None, rng)?;
        Transaction::from_execution(execution, Some(fee))
    }

    /// Like `submit_with`, without proving the execution. See `try_submit_unproven_raw`.
    fn submit_unproven_with(
        &self,
        list: &[Address<CurrentNetwork>],
        count: u32,
        signers: &[usize],
        literal: &str,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let (mask, signatures) = self.sign_list(list, signers, literal, rng);
        self.try_submit_unproven_raw(&self.keys[0].clone(), list, count, mask, &signatures, literal, rng).unwrap()
    }

    /// Builds a submission of `literal` signed by `signers` against `list`, paid by validator 0.
    fn submit_with(
        &self,
        list: &[Address<CurrentNetwork>],
        count: u32,
        signers: &[usize],
        literal: &str,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let (mask, signatures) = self.sign_list(list, signers, literal, rng);
        self.try_submit_raw(&self.keys[0].clone(), list, count, mask, &signatures, literal, rng).unwrap()
    }

    /// Builds an honest submission of a vote on the current nonce, signed by `signers`, paid by validator 0.
    fn submit(&self, signers: &[usize], action: Option<u32>, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        let literal = self.vote_literal(action);
        self.submit_with(&self.committee_list(), 4, signers, &literal, rng)
    }

    /// Builds a deployment of a small program from validator `index`.
    pub(super) fn deploy(&self, index: usize, name: &str, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        self.vm.deploy(&self.keys[index], &small_program(name), None, 0, None, rng).unwrap()
    }

    /// Builds a deploy transaction for `deployment` as it is signed, paying `base_fee` publicly from
    /// validator `index`. The fee is authorized for `fee_id`, which is normally the deployment ID.
    fn deploy_transaction(
        &self,
        index: usize,
        deployment: Deployment<CurrentNetwork>,
        base_fee: u64,
        fee_id: Field<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let key = &self.keys[index];
        let owner = ProgramOwner::new(key, deployment.to_deployment_id().unwrap(), rng).unwrap();
        let authorization = self.vm.authorize_fee_public(key, base_fee, 0, fee_id, rng).unwrap();
        let fee = self.vm.execute_fee_authorization(authorization, None, rng).unwrap();
        Transaction::from_deployment(owner, deployment, fee).unwrap()
    }

    /// Builds a deploy transaction for `deployment`, signed as version 2 by validator `index`, which
    /// pays the frozen minimum privately from `credits`.
    fn deploy_private(
        &self,
        index: usize,
        deployment: Deployment<CurrentNetwork>,
        credits: Record<CurrentNetwork, Plaintext<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let key = &self.keys[index];
        let deployment = as_version_2(deployment, self.address(index));
        let base_fee = frozen_deployment_minimum_cost(&deployment).unwrap();
        let deployment_id = deployment.to_deployment_id().unwrap();
        let owner = ProgramOwner::new(key, deployment_id, rng).unwrap();
        let authorization = self.vm.authorize_fee_private(key, credits, base_fee, 0, deployment_id, rng).unwrap();
        let fee = self.vm.execute_fee_authorization(authorization, None, rng).unwrap();
        Transaction::from_deployment(owner, deployment, fee).unwrap()
    }

    /// Builds a `transfer_public_to_private` of 1,000 credits from validator `index` to itself.
    pub(super) fn transfer_to_private(&self, index: usize, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        let inputs = [
            Value::<CurrentNetwork>::from_str(&self.address(index).to_string()).unwrap(),
            Value::from_str("1000000000u64").unwrap(),
        ];
        self.vm
            .execute(
                &self.keys[index],
                ("credits.aleo", "transfer_public_to_private"),
                inputs.iter(),
                None,
                0,
                None,
                rng,
            )
            .unwrap()
    }

    /// Returns the record that `transfer_to_private` from validator `index` created.
    pub(super) fn private_credits(
        &self,
        index: usize,
        transfer: &Transaction<CurrentNetwork>,
    ) -> Record<CurrentNetwork, Plaintext<CurrentNetwork>> {
        let view_key = ViewKey::try_from(&self.keys[index]).unwrap();
        transfer.records().next().unwrap().1.decrypt(&view_key).unwrap()
    }

    /// Builds a deploy transaction for `deployment`, signed as version 2 by validator `index`, which
    /// pays `fee(frozen_min)` publicly, where `frozen_min` is the frozen minimum of the signed deployment.
    fn deploy_with(
        &self,
        index: usize,
        deployment: Deployment<CurrentNetwork>,
        fee: impl FnOnce(u64) -> u64,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let deployment = as_version_2(deployment, self.address(index));
        let base_fee = fee(frozen_deployment_minimum_cost(&deployment).unwrap());
        let deployment_id = deployment.to_deployment_id().unwrap();
        self.deploy_transaction(index, deployment, base_fee, deployment_id, rng)
    }
}

/// Signs `literal` as `snarkos account sign --message '<literal>'` does.
pub(super) fn sign_literal(
    key: &PrivateKey<CurrentNetwork>,
    literal: &str,
    rng: &mut TestRng,
) -> Signature<CurrentNetwork> {
    let fields = Value::<CurrentNetwork>::from_str(literal).unwrap().to_fields().unwrap();
    key.sign(&fields, rng).unwrap()
}

/// The key of the single entry in `freeze` and `nonce`.
fn key_0u8() -> Plaintext<CurrentNetwork> {
    Plaintext::from(Literal::U8(U8::new(0)))
}

/// Signs the deployment as deployment version 2 for `owner`: it records the program checksum and owner.
fn as_version_2(
    mut deployment: Deployment<CurrentNetwork>,
    owner: Address<CurrentNetwork>,
) -> Deployment<CurrentNetwork> {
    deployment.set_program_checksum_raw(Some(deployment.program().to_checksum()));
    deployment.set_program_owner_raw(Some(owner));
    deployment
}

/// The source of a small, valid program.
fn small_program_source(name: &str) -> String {
    format!(
        r"
program {name}.aleo;

function first:
    input r0 as u8.public;
    add r0 1u8 into r1;
    output r1 as u8.public;

function second:
    input r0 as u16.public;
    add r0 1u16 into r1;
    output r1 as u16.public;

constructor:
    assert.eq true true;
"
    )
}

/// A small, valid program.
pub(super) fn small_program(name: &str) -> Program<CurrentNetwork> {
    Program::from_str(&small_program_source(name)).unwrap()
}

/// Returns a deployment of the freeze program at `edition`, with its committed verifying key and a
/// certificate borrowed from another program. It is well formed, so it reaches the VM's checks.
fn freeze_program_deployment(edition: u16, rng: &mut TestRng) -> Deployment<CurrentNetwork> {
    let other = sample_vm().process().deploy::<CurrentAleo, _>(&small_program("freeze_test_borrowed"), rng).unwrap();
    let certificate = other.verifying_keys()[0].1.1.clone();
    let program = protocol_controls_program::<CurrentNetwork>().unwrap();
    let verifying_key = submit_votes_verifying_key::<CurrentNetwork>().unwrap();
    let name = Identifier::from_str(SUBMIT_VOTES_FUNCTION).unwrap();
    Deployment::new(edition, program, vec![(name, (verifying_key, certificate))], None, None).unwrap()
}

/// The source of a small program that imports the freeze program.
fn importing_program(name: &str) -> Program<CurrentNetwork> {
    Program::from_str(&format!(
        r"
import {PROTOCOL_CONTROLS_PROGRAM_ID};

program {name}.aleo;

function noop:
    input r0 as u8.public;
    output r0 as u8.public;

constructor:
    assert.eq edition 0u16;
"
    ))
    .unwrap()
}

/// Returns an env whose tip is the activation block of the freeze version (height 27), in which the
/// VM initialized the freeze program's mappings.
fn env_at_activation(rng: &mut TestRng) -> Env {
    let env = Env::new(rng);
    env.advance_to(CurrentNetwork::CONSENSUS_HEIGHT(DEPLOYMENT_FREEZE_CONSENSUS_VERSION).unwrap(), rng);
    env
}

/// Returns the confirmed form of `transaction` in `block`.
pub(super) fn confirmed<'a>(
    block: &'a Block<CurrentNetwork>,
    transaction: &Transaction<CurrentNetwork>,
) -> &'a ConfirmedTransaction<CurrentNetwork> {
    block
        .transactions()
        .iter()
        .find(|confirmed| confirmed.to_unconfirmed_transaction_id().unwrap() == transaction.id())
        .unwrap_or_else(|| panic!("Transaction {} is not confirmed in block {}", transaction.id(), block.height()))
}

/// Returns `(accepted, rejected deploys, aborted)` for the given transaction in the block.
pub(super) fn outcome(block: &Block<CurrentNetwork>, transaction: &Transaction<CurrentNetwork>) -> &'static str {
    if block.aborted_transaction_ids().contains(&transaction.id()) {
        return "aborted";
    }
    for confirmed in block.transactions().iter() {
        if confirmed.to_unconfirmed_transaction_id().unwrap() == transaction.id() {
            return if confirmed.is_accepted() { "accepted" } else { "rejected" };
        }
    }
    panic!("Transaction {} is not in block {}", transaction.id(), block.height());
}

/// Returns a program whose functions match `small_program`, but which imports a program that does
/// not exist, so its stack cannot be built.
fn unbuildable_program(name: &str) -> Program<CurrentNetwork> {
    Program::from_str(&format!("import missing_program.aleo;\n{}", small_program_source(name))).unwrap()
}

/// A deployment that fails `verify_deployment`: the two functions' certificates are swapped.
fn deployment_with_swapped_certificates(name: &str, rng: &mut TestRng) -> Deployment<CurrentNetwork> {
    let deployment = sample_vm().process().deploy::<CurrentAleo, _>(&small_program(name), rng).unwrap();
    let mut keys = deployment.verifying_keys().clone();
    let first_certificate = keys[0].1.1.clone();
    keys[0].1.1 = keys[1].1.1.clone();
    keys[1].1.1 = first_certificate;
    Deployment::new(0, deployment.program().clone(), keys, None, None).unwrap()
}

/// A deployment whose stack cannot be built (it imports a missing program), with verifying keys
/// borrowed from a valid program with the same functions.
fn deployment_without_stack(name: &str, rng: &mut TestRng) -> Deployment<CurrentNetwork> {
    let deployment = sample_vm().process().deploy::<CurrentAleo, _>(&small_program(name), rng).unwrap();
    Deployment::new(0, unbuildable_program(name), deployment.verifying_keys().clone(), None, None).unwrap()
}

#[test]
fn test_freeze_version_is_test_height_27() {
    // The test heights below assume V24 at 27.
    assert_eq!(DEPLOYMENT_FREEZE_CONSENSUS_VERSION, ConsensusVersion::V24);
    assert_eq!(CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V24).unwrap(), 27);
    // The built-in vote starts one block later, so block 28 is the one block that extends a tip of
    // the freeze version before the built-in vote.
    assert_eq!(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION, ConsensusVersion::V25);
    assert_eq!(CurrentNetwork::CONSENSUS_HEIGHT(DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION).unwrap(), 28);
}

/// The rule end to end, with a real signed vote in a built-in transaction: the vote, FREEZE_DELAY,
/// rejection without verification, fee-only aborts, and the block checker. Renewal, expiry and thaw
/// are in `test_deployment_freeze_renewal_expiry_and_thaw`.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_consensus() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    assert_eq!(env.height(), 27);
    let duration = FREEZE_DELAY + 20;

    // Block 28: a deploy, a built-in vote that passes a freeze, and another deploy. The rule reads
    // committed state, so both deploys are processed as usual, whatever their position.
    let deploy_before = env.deploy(3, "freeze_test_before", rng);
    let vote = env.builtin_vote(&QUORUM, env.freeze_vote(Some(duration)), 1, rng);
    let deploy_after = env.deploy(1, "freeze_test_after", rng);
    let transactions = [deploy_before.clone(), vote.clone(), deploy_after.clone()];
    let block = env.add_block(&transactions, rng);
    assert_eq!(outcome(&block, &deploy_before), "accepted");
    assert_eq!(outcome(&block, &deploy_after), "accepted");
    assert_eq!(outcome(&block, &vote), "accepted");
    let freeze = FreezeWindow { start: 28 + FREEZE_DELAY, end: 28 + duration };
    let start = freeze.start;
    assert_eq!(env.freeze_value(), Some(freeze));
    assert_eq!(env.nonce(), 1);
    // Node policy applies from the next block, though consensus freezes only from `start`.
    assert_eq!(env.vm.deployment_freeze_policy_at(env.height() + 1).unwrap(), Some(freeze));
    assert!(!env.vm.is_deployment_frozen_at(29).unwrap());
    assert!(!env.vm.is_deployment_frozen_at(start - 1).unwrap());
    assert!(env.vm.is_deployment_frozen_at(start).unwrap());

    // Block 29 (not frozen): the deployments that cannot be verified are aborted, as usual.
    let unverifiable = deployment_with_swapped_certificates("freeze_test_badcert_a", rng);
    let unbuildable = deployment_without_stack("freeze_test_nostack_a", rng);
    let bad_certificate = env.deploy_with(0, unverifiable, |frozen_min| frozen_min * 2, rng);
    let no_stack = env.deploy_with(1, unbuildable, |frozen_min| frozen_min * 2, rng);
    let block = env.add_block(&[bad_certificate.clone(), no_stack.clone()], rng);
    assert_eq!(outcome(&block, &bad_certificate), "aborted");
    assert_eq!(outcome(&block, &no_stack), "aborted");

    // Block `start - 1`, the last block of FREEZE_DELAY: deployments are processed as usual, though
    // node policy already turns them away.
    env.advance_to(start - 2, rng);
    assert_eq!(env.vm.deployment_freeze_policy_at(env.height() + 1).unwrap(), Some(freeze));
    let in_delay = env.deploy(2, "freeze_test_delay", rng);
    let block = env.add_block(std::slice::from_ref(&in_delay), rng);
    assert_eq!(block.height(), start - 1);
    assert_eq!(outcome(&block, &in_delay), "accepted");

    // Block `start`: a valid deployment is rejected, and its full fee is charged.
    let frozen = env.deploy(3, "freeze_test_frozen", rng);
    let fee = *frozen.fee_amount().unwrap();
    let balance_before = env.public_balance(env.address(3));
    let (block, state) = env.next_block(std::slice::from_ref(&frozen), rng);
    assert_eq!(block.height(), start);
    assert_eq!(outcome(&block, &frozen), "rejected");
    // The block checker accepts the frozen `RejectedDeploy`.
    env.vm
        .check_speculate(
            state,
            CurrentNetwork::BLOCK_TIME as i64,
            block.ratifications(),
            block.solutions(),
            block.transactions(),
            rng,
        )
        .unwrap();
    // A block that lists the frozen deployment as accepted fails `check_speculate`.
    let finalize = block.transactions().iter().next().unwrap().finalize_operations().clone();
    let forged = Transactions::from(&[ConfirmedTransaction::accepted_deploy(0, frozen.clone(), finalize).unwrap()]);
    let error = env
        .vm
        .check_speculate(
            state,
            CurrentNetwork::BLOCK_TIME as i64,
            block.ratifications(),
            block.solutions(),
            &forged,
            rng,
        )
        .unwrap_err();
    assert!(error.to_string().contains("while deployments are frozen"), "{error}");
    env.vm.add_next_block(&block).unwrap();
    assert_eq!(env.public_balance(env.address(3)), balance_before - fee);
    assert!(!env.vm.contains_program(&ProgramID::from_str("freeze_test_frozen.aleo").unwrap()));

    // The next block: deployments that would fail verification, or whose stack cannot be built, are
    // rejected with their fee charged. They are never verified, and their stack is never built.
    let unverifiable = deployment_with_swapped_certificates("freeze_test_badcert_b", rng);
    let unbuildable = deployment_without_stack("freeze_test_nostack_b", rng);
    let bad_certificate = env.deploy_with(0, unverifiable, |frozen_min| frozen_min, rng);
    let no_stack = env.deploy_with(1, unbuildable, |frozen_min| frozen_min, rng);
    let balance_before = env.public_balance(env.address(1));
    let block = env.add_block(&[bad_certificate.clone(), no_stack.clone()], rng);
    assert_eq!(outcome(&block, &bad_certificate), "rejected");
    assert_eq!(outcome(&block, &no_stack), "rejected");
    assert_eq!(env.public_balance(env.address(1)), balance_before - *no_stack.fee_amount().unwrap());

    // The next block: the fee-only checks. A fee below the frozen minimum, a fee bound to another
    // deployment, and a version 1 deployment are aborted. A fee of exactly the minimum is rejected.
    let mut make = |name: &str| sample_vm().process().deploy::<CurrentAleo, _>(&small_program(name), rng).unwrap();
    let (d0, d1, d2, d3) = (
        make("freeze_test_lowfee"),
        make("freeze_test_wrongid"),
        make("freeze_test_version1"),
        make("freeze_test_exactfee"),
    );
    let low_fee = env.deploy_with(0, d0, |frozen_min| frozen_min - 1, rng);
    let d1 = as_version_2(d1, env.address(1));
    let frozen_min = frozen_deployment_minimum_cost(&d1).unwrap();
    let wrong_id = env.deploy_transaction(1, d1, frozen_min, Field::rand(rng), rng);
    let mut d2 = d2;
    d2.set_program_checksum_raw(None);
    d2.set_program_owner_raw(None);
    let d2_id = d2.to_deployment_id().unwrap();
    let version_1 = env.deploy_transaction(2, d2, 10_000_000_000, d2_id, rng);
    let exact_fee = env.deploy_with(3, d3, |frozen_min| frozen_min, rng);
    let block = env.add_block(&[low_fee.clone(), wrong_id.clone(), version_1.clone(), exact_fee.clone()], rng);
    assert_eq!(outcome(&block, &low_fee), "aborted");
    assert_eq!(outcome(&block, &wrong_id), "aborted");
    assert_eq!(outcome(&block, &version_1), "aborted");
    assert_eq!(outcome(&block, &exact_fee), "rejected");
}

/// Renewal, expiry, a new freeze after expiry, and a thaw, with real signed votes in built-in
/// transactions. The first freeze is written directly into committed state, in force from block 28.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_renewal_expiry_and_thaw() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let start = 28;
    env.write_freeze(start, 1_000);

    // A renewal during the freeze keeps `start`.
    let vote = env.builtin_vote(&QUORUM, env.freeze_vote(Some(FREEZE_DELAY + 40)), 1, rng);
    let block = env.add_block(&[vote], rng);
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start, end: block.height() + FREEZE_DELAY + 40 }));
    // A renewal can shorten the freeze.
    let vote = env.builtin_vote(&QUORUM, env.freeze_vote(Some(FREEZE_DELAY + 2)), 2, rng);
    let block = env.add_block(&[vote], rng);
    let end = block.height() + FREEZE_DELAY + 2;
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start, end }));

    // Block `end - 1` is the last frozen block; the freeze expires at `end`.
    env.advance_to(end - 2, rng);
    let last_frozen = env.deploy(0, "freeze_test_lastfrozen", rng);
    let block = env.add_block(std::slice::from_ref(&last_frozen), rng);
    assert_eq!(outcome(&block, &last_frozen), "rejected");
    assert_eq!(env.vm.deployment_freeze_policy_at(env.height() + 1).unwrap(), None);
    let expired = env.deploy(0, "freeze_test_expired", rng);
    let block = env.add_block(std::slice::from_ref(&expired), rng);
    assert_eq!(block.height(), end);
    assert_eq!(outcome(&block, &expired), "accepted");

    // A new freeze, after the old one expired, starts after FREEZE_DELAY.
    let vote = env.builtin_vote(&QUORUM, env.freeze_vote(Some(FREEZE_DELAY + 20)), 3, rng);
    let block = env.add_block(&[vote], rng);
    let start = block.height() + FREEZE_DELAY;
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start, end: block.height() + FREEZE_DELAY + 20 }));

    // Block `start`: a thaw passes. A deploy in the same block is still frozen; one in the next block is not.
    env.advance_to(start - 1, rng);
    let thaw = env.builtin_vote(&QUORUM, env.freeze_vote(None), 4, rng);
    let same_block = env.deploy(3, "freeze_test_thawblock", rng);
    let block = env.add_block(&[thaw, same_block.clone()], rng);
    assert_eq!(block.height(), start);
    assert_eq!(outcome(&block, &same_block), "rejected");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 0, end: 0 }));
    let after_thaw = env.deploy(3, "freeze_test_afterthaw", rng);
    let block = env.add_block(std::slice::from_ref(&after_thaw), rng);
    assert_eq!(outcome(&block, &after_thaw), "accepted");
}

/// The per-block rules for frozen deployments. A frozen deployment does not count as a deployment of
/// its program, so an execution of that program in the same block is accepted. A block rejects every
/// frozen deployment it carries, with public and private fees, and the block checker accepts it. A
/// second frozen deployment from the same public fee payer is aborted. A frozen deployment whose
/// verifying keys claim circuit sizes that overflow the frozen minimum is aborted. The freeze value
/// is written directly into committed state.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_per_block_rules() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);

    // Deploy the program, and give validators 1 and 2 a credits record each.
    let deploy = env.deploy(0, "freeze_test_existing", rng);
    let transfers = [env.transfer_to_private(1, rng), env.transfer_to_private(2, rng)];
    let mut transactions = vec![deploy];
    transactions.extend(transfers.iter().cloned());
    let block = env.add_block(&transactions, rng);
    transactions.iter().for_each(|transaction| assert_eq!(outcome(&block, transaction), "accepted"));
    let credits_1 = env.private_credits(1, &transfers[0]);
    let credits_2 = env.private_credits(2, &transfers[1]);

    // Freeze deployments from the next block.
    env.write_freeze(29, 1_000);

    // A frozen deployment of the existing program, and an execution of it in the same block.
    let redeployment =
        sample_vm().process().deploy::<CurrentAleo, _>(&small_program("freeze_test_existing"), rng).unwrap();
    let frozen = env.deploy_with(3, redeployment, |frozen_min| frozen_min, rng);
    let input = Value::<CurrentNetwork>::from_str("1u8").unwrap();
    let execution = env
        .vm
        .execute(&env.keys[0], ("freeze_test_existing.aleo", "first"), [input].iter(), None, 0, None, rng)
        .unwrap();
    let block = env.add_block(&[frozen.clone(), execution.clone()], rng);
    assert_eq!(block.height(), 29);
    assert_eq!(outcome(&block, &frozen), "rejected");
    assert_eq!(outcome(&block, &execution), "accepted");

    // Four frozen deployments in one block: two paid with private fees, from validators 1 and 2, and
    // two paid publicly by validator 3. All but the second from validator 3 are rejected, with their
    // fees charged; that one is aborted by the one-deployment-per-public-payer rule.
    let mut make = |name: &str| sample_vm().process().deploy::<CurrentAleo, _>(&small_program(name), rng).unwrap();
    let (d0, d1, d2, d3) = (
        make("freeze_test_private_a"),
        make("freeze_test_private_b"),
        make("freeze_test_public_a"),
        make("freeze_test_public_b"),
    );
    let private_a = env.deploy_private(1, d0, credits_1, rng);
    let private_b = env.deploy_private(2, d1, credits_2, rng);
    let public_a = env.deploy_with(3, d2, |frozen_min| frozen_min, rng);
    let public_b = env.deploy_with(3, d3, |frozen_min| frozen_min, rng);
    let balance_before = env.public_balance(env.address(3));
    let rejected = [private_a, private_b, public_a.clone()];
    let mut transactions = rejected.to_vec();
    transactions.push(public_b.clone());
    let block = env.add_block(&transactions, rng);
    assert_eq!(block.transactions().num_rejected(), 3);
    for transaction in &rejected {
        assert_eq!(outcome(&block, transaction), "rejected");
        let program_id = *transaction.deployment().unwrap().program_id();
        assert!(!env.vm.contains_program(&program_id));
    }
    assert_eq!(outcome(&block, &public_b), "aborted");
    // The public fee is charged, and each private fee spends its record.
    assert_eq!(env.public_balance(env.address(3)), balance_before - *public_a.fee_amount().unwrap());
    for transaction in &rejected[..2] {
        for serial_number in transaction.serial_numbers() {
            assert!(env.vm.transition_store().contains_serial_number(serial_number).unwrap());
        }
    }

    // A frozen deployment whose verifying key claims `u64::MAX / 25` variables and constraints: the
    // frozen minimum overflows, and the deployment is aborted.
    let deployment =
        sample_vm().process().deploy::<CurrentAleo, _>(&small_program("freeze_test_overflow"), rng).unwrap();
    let mut keys = deployment.verifying_keys().clone();
    let mut circuit_key = (*keys[0].1.0).clone();
    circuit_key.circuit_info.num_constraints = usize::try_from(u64::MAX / 25).unwrap();
    keys[0].1.0 = VerifyingKey::new(Arc::new(circuit_key), u64::MAX / 25);
    let deployment =
        as_version_2(Deployment::new(0, deployment.program().clone(), keys, None, None).unwrap(), env.address(0));
    let deployment_id = deployment.to_deployment_id().unwrap();
    let overflowing = env.deploy_transaction(0, deployment, 10_000_000_000, deployment_id, rng);
    let error = env.vm.check_frozen_deployment_cheap(&overflowing, ConsensusVersion::latest(), false).unwrap_err();
    assert!(error.to_string().contains("synthesis cost computation overflowed"), "{error}");
    let block = env.add_block(std::slice::from_ref(&overflowing), rng);
    assert_eq!(outcome(&block, &overflowing), "aborted");
}

/// The built-in program before and at activation. Every process loads it, but before the freeze version a
/// node behaves as one without it: a transaction that executes it, or a deployment that imports it, is
/// refused and aborted, and its mappings do not exist. The activation block initializes the mappings, and the
/// program is usable in the next block. It can never be deployed, upgraded or amended.
///
/// That next block is the first of the version of the built-in vote. Once it is the tip, a transaction
/// that executes the program is refused and aborted again, a deployment that imports the program is
/// still accepted, and a built-in vote settles the freeze.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_activation() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    let program_id = protocol_controls_program_id::<CurrentNetwork>();
    let mappings = [FREEZE_MAPPING, NONCE_MAPPING].map(|name| Identifier::<CurrentNetwork>::from_str(name).unwrap());
    let mappings_exist = |env: &Env| {
        mappings
            .iter()
            .map(|name| env.vm.finalize_store().contains_mapping_confirmed(&program_id, name).unwrap())
            .collect::<Vec<_>>()
    };
    assert!(env.vm.contains_program(&program_id));

    // The program can never be deployed, upgraded or amended. The fee check builds the deployment's
    // stack first, and `Stack::new` refuses to replace a built-in program, as for `credits.aleo`.
    let lock = |env: &Env, rng: &mut TestRng| {
        for edition in [0, 1] {
            let deployment = freeze_program_deployment(edition, rng);
            let deployment_id = deployment.to_deployment_id().unwrap();
            let transaction = env.deploy_transaction(0, deployment, 1_000_000_000, deployment_id, rng);
            let error = env.vm.check_transaction(&transaction, None, rng).unwrap_err();
            assert!(error.to_string().contains(PROTOCOL_CONTROLS_PROGRAM_ID), "{error}");
        }
    };
    lock(&env, rng);

    // Before the freeze version: the mappings do not exist, so no freeze is read, and a submission or
    // a deployment that imports the program is refused.
    env.advance_to(25, rng);
    assert_eq!(mappings_exist(&env), [false, false]);
    // The gate comes before proof verification, so the submission needs no proof.
    let literal = env.vote_literal(Some(FREEZE_DELAY + 20));
    let submission = env.submit_unproven_with(&env.committee_list(), 4, &[0, 1, 2], &literal, rng);
    let error = env.vm.check_transaction(&submission, None, rng).unwrap_err();
    assert!(error.to_string().contains("before it is active"), "{error}");
    let importer = env.vm.deploy(&env.keys[1], &importing_program("freeze_test_importer"), None, 0, None, rng).unwrap();
    let error = env.vm.check_transaction(&importer, None, rng).unwrap_err();
    assert!(error.to_string().contains("cannot be imported before it is active"), "{error}");
    // Speculation aborts them too, as a node without the program would. `check_speculate` re-runs
    // speculation without `check_transaction`, as `next_block_unverified` does, so a block that lists
    // either as rejected or accepted does not match it.
    let aborted_before_activation = |env: &Env, rng: &mut TestRng| {
        let (block, _) = env.next_block_unverified(&[submission.clone(), importer.clone()], rng);
        assert_eq!(outcome(&block, &submission), "aborted");
        assert_eq!(outcome(&block, &importer), "aborted");
    };
    aborted_before_activation(&env, rng);

    // Block 26, the last block before the freeze version, and block 27, the activation block: the
    // transaction checks use the version at the previous tip, so a submission is refused until the
    // tip is at 27. The activation block initializes the mappings.
    env.advance_to(26, rng);
    assert_eq!(mappings_exist(&env), [false, false]);
    assert!(env.vm.check_transaction(&submission, None, rng).is_err());
    aborted_before_activation(&env, rng);
    assert_eq!(env.vm.deployment_freeze(27).unwrap(), None);
    // The activation block is before the version of the built-in vote, so it refuses and aborts one.
    let early = env.builtin_vote(&QUORUM, env.freeze_vote(Some(FREEZE_DELAY + 20)), 1, rng);
    let error = env.vm.check_transaction(&early, None, rng).unwrap_err();
    assert!(error.to_string().contains("Built-in 'protocol_vote' transactions are inactive"), "{error}");
    assert!(!env.would_pass(&early));
    let block = env.add_block(std::slice::from_ref(&early), rng);
    assert_eq!(block.height(), 27);
    assert_eq!(outcome(&block, &early), "aborted");
    assert_eq!(mappings_exist(&env), [true, true]);
    assert_eq!(env.freeze_value(), None);
    assert_eq!(env.nonce(), 0);

    // A VM restarted on the same storage keeps the mappings and does not initialize them again.
    let restarted = VM::from(env.vm.store.clone()).unwrap();
    assert!(restarted.finalize_store().contains_mapping_confirmed(&program_id, &mappings[0]).unwrap());

    // From the next block, the program is usable and can be imported, and it is still locked.
    let submission = env.submit(&[0, 1, 2], Some(FREEZE_DELAY + 20), rng);
    let importer = env.vm.deploy(&env.keys[1], &importing_program("freeze_test_importer"), None, 0, None, rng).unwrap();
    let block = env.add_block(&[submission.clone(), importer.clone()], rng);
    assert_eq!(block.height(), 28);
    assert_eq!(outcome(&block, &submission), "accepted");
    assert_eq!(outcome(&block, &importer), "accepted");
    let freeze = FreezeWindow { start: 28 + FREEZE_DELAY, end: 28 + FREEZE_DELAY + 20 };
    assert_eq!(env.freeze_value(), Some(freeze));
    assert_eq!(env.nonce(), 1);
    lock(&env, rng);

    // The tip is now in the version of the built-in vote. A submission is refused, before its proof is
    // verified, and speculation aborts it. A deployment that imports the program is accepted.
    let literal = env.vote_literal(None);
    let late = env.submit_unproven_with(&env.committee_list(), 4, &QUORUM, &literal, rng);
    let error = env.vm.check_transaction(&late, None, rng).unwrap_err();
    assert!(error.to_string().contains("whose votes are 'protocol_vote' built-in transactions"), "{error}");
    let importer =
        env.vm.deploy(&env.keys[2], &importing_program("freeze_test_late_importer"), None, 0, None, rng).unwrap();
    env.vm.check_transaction(&importer, None, rng).unwrap();
    let (block, _) = env.next_block_unverified(&[late.clone(), importer.clone()], rng);
    assert_eq!(outcome(&block, &late), "aborted");
    assert_eq!(outcome(&block, &importer), "accepted");
    assert_eq!(env.freeze_value(), Some(freeze));

    // The same thaw in a built-in vote passes, beside the aborted submission.
    let thaw = env.builtin_vote(&QUORUM, env.freeze_vote(None), 2, rng);
    assert!(env.would_pass(&thaw));
    let block = env.add_block(&[late.clone(), thaw.clone(), importer.clone()], rng);
    assert_eq!(block.height(), 29);
    assert_eq!(outcome(&block, &late), "aborted");
    assert_eq!(outcome(&block, &thaw), "accepted");
    assert_eq!(outcome(&block, &importer), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(env.nonce(), 2);
    // The submission stays refused at every later tip.
    env.advance_to(31, rng);
    assert!(env.vm.check_transaction(&late, None, rng).is_err());
    lock(&env, rng);
}

/// The validators whose stake reaches the threshold exactly.
pub(super) const QUORUM: [usize; 3] = [0, 1, 2];
/// The validators that hold one microcredit below the quorum threshold.
pub(super) const SHORT: [usize; 3] = [0, 1, 3];

/// The setup the `submit_votes` tests share. Each proof of `submit_votes` takes tens of seconds, so the
/// program's checks are split across tests that each prove a few submissions, to stay well under CI's
/// per-test time limit.
///
/// The tip is the activation block, at height 27. Block 28 is the only block that accepts a
/// submission, so each test puts its submissions there.
struct SubmitVotes {
    env: Env,
    /// The committee members, sorted by field cast.
    list: Vec<Address<CurrentNetwork>>,
    /// The height of the activation block, which is the tip.
    height: u32,
}

impl SubmitVotes {
    fn new(rng: &mut TestRng) -> Self {
        Self::from_env(env_at_activation(rng))
    }

    /// The setup on an env whose tip is the activation block.
    fn from_env(env: Env) -> Self {
        assert_eq!(env.height(), CurrentNetwork::CONSENSUS_HEIGHT(DEPLOYMENT_FREEZE_CONSENSUS_VERSION).unwrap());
        assert_eq!(env.nonce(), 0);
        let list = env.committee_list();
        let height = env.height();
        Self { env, list, height }
    }

    /// The payload for this network.
    fn literal(&self, action: u8, duration: u32, nonce: u64, expires: u32) -> String {
        FreezeVote { network_id: CurrentNetwork::ID, action, duration, nonce, expires }.literal()
    }

    /// A valid freeze vote on nonce 0.
    fn good_vote(&self) -> FreezeVote {
        FreezeVote {
            network_id: CurrentNetwork::ID,
            action: ACTION_FREEZE,
            duration: 200,
            nonce: 0,
            expires: self.height + 1_000,
        }
    }

    /// The payload of `good_vote`.
    fn good(&self) -> String {
        self.good_vote().literal()
    }

    /// Adds the submissions, which may be unproven, in one block, and checks that each is rejected and
    /// nothing changed.
    fn assert_rejected(&self, submissions: &[Transaction<CurrentNetwork>], rng: &mut TestRng) -> Block<CurrentNetwork> {
        let block = self.env.add_block_unverified(submissions, rng);
        for (index, submission) in submissions.iter().enumerate() {
            assert_eq!(outcome(&block, submission), "rejected", "submission {index} was not rejected");
        }
        assert_eq!(self.env.freeze_value(), None);
        assert_eq!(self.env.nonce(), 0);
        block
    }
}

/// Returns the entries of a built-in vote that carry the signatures of a submission: the members
/// of `list` whose slot is set in `mask`, each with its signature.
fn signed_entries(
    list: &[Address<CurrentNetwork>],
    mask: u64,
    signatures: &[Signature<CurrentNetwork>],
) -> Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)> {
    list.iter()
        .zip_eq(&signatures[..list.len()])
        .enumerate()
        .filter(|(slot, _)| mask & (1 << slot) != 0)
        .map(|(_, (member, signature))| (*member, *signature))
        .collect()
}

/// The circuit and its cost; one microcredit below the threshold fails; at the threshold, anyone can
/// submit. Once the nonce has moved, the same signatures cannot be used again: a submission of them
/// is aborted, as the tip is in the version of the built-in vote, and a built-in vote that carries
/// them is rejected. A built-in thaw on the new nonce passes.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_submit_votes_threshold_and_replay() {
    let rng = &mut TestRng::default();
    // An outsider is funded before the activation block, so that it can submit in block 28.
    let env = Env::new(rng);
    env.advance_to(25, rng);
    let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let outsider_address = Address::try_from(&outsider).unwrap();
    let funding = env.credits(
        &env.keys[0],
        "transfer_public",
        &[outsider_address.to_string(), "10000000000u64".to_string()],
        rng,
    );
    let block = env.add_block(std::slice::from_ref(&funding), rng);
    assert_eq!(outcome(&block, &funding), "accepted");
    env.advance_to(27, rng);
    let setup = SubmitVotes::from_env(env);
    let (env, list, good) = (&setup.env, &setup.list, setup.good());

    // The circuit and its cost.
    let verifying_key = submit_votes_verifying_key::<CurrentNetwork>().unwrap();
    println!(
        "submit_votes circuit: {} constraints, {} variables (deployment limit {})",
        verifying_key.circuit_info.num_constraints,
        verifying_key.num_variables(),
        CurrentNetwork::MAX_DEPLOYMENT_CONSTRAINTS_V2
    );
    // Validators 0, 1 and 3 hold 4M+2, one microcredit below the threshold.
    let short = env.submit_unproven_with(list, 4, &SHORT, &good, rng);
    let spend =
        transaction_compute_spend_in_microcredits(env.vm.process(), &short, ConsensusVersion::latest()).unwrap();
    let limit = consensus_config_value_by_version!(CurrentNetwork, TRANSACTION_SPEND_LIMIT, ConsensusVersion::latest())
        .unwrap();
    println!(
        "submit_votes: compute spend {spend} microcredits (limit {limit}), fee {} microcredits",
        *short.fee_amount().unwrap()
    );
    assert!(spend <= limit);

    // Validators 0, 1 and 2 hold exactly the threshold, and the outsider submits their votes.
    // This is the first proof, so it also synthesizes the proving key. `check_speculate` verifies it.
    let (mask, signatures) = env.sign_list(list, &QUORUM, &good, rng);
    let passing = env.try_submit_raw(&outsider, list, 4, mask, &signatures, &good, rng).unwrap();
    println!("submit_votes transaction: {} bytes", passing.to_bytes_le().unwrap().len());
    let block = env.add_block_unverified(&[short.clone(), passing.clone()], rng);
    assert_eq!(block.height(), 28);
    assert_eq!(outcome(&block, &short), "rejected");
    assert_eq!(outcome(&block, &passing), "accepted");
    let freeze = FreezeWindow { start: 28 + FREEZE_DELAY, end: 28 + 200 };
    assert_eq!(env.freeze_value(), Some(freeze));
    assert_eq!(env.nonce(), 1);

    // The same signatures cannot be used again. A submission is aborted. A built-in vote reaches the
    // tally, and is rejected there: the nonce moved on.
    let replay = env.try_submit_unproven_raw(&env.keys[0], list, 4, mask, &signatures, &good, rng).unwrap();
    let entries = signed_entries(list, mask, &signatures);
    assert_eq!(entries.len(), QUORUM.len());
    let builtin_replay = env.builtin_vote_with(&env.keys[0], setup.good_vote(), entries, 1, rng);
    assert!(!env.would_pass(&builtin_replay));
    let block = env.add_block_unverified(&[replay.clone(), builtin_replay.clone()], rng);
    assert_eq!(outcome(&block, &replay), "aborted");
    assert_eq!(outcome(&block, &builtin_replay), "rejected");
    assert_eq!(env.freeze_value(), Some(freeze));
    assert_eq!(env.nonce(), 1);

    // A built-in thaw on the new nonce passes.
    let thaw = env.builtin_vote(&QUORUM, env.freeze_vote(None), 2, rng);
    let block = env.add_block(std::slice::from_ref(&thaw), rng);
    assert_eq!(outcome(&block, &thaw), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(env.nonce(), 2);
}

/// A bad signature in a set slot, or a payload that is not a freeze vote, fails in the function, so
/// no transaction can be built. The wrong nonce, the wrong network, or an expired vote fails in finalize.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_submit_votes_signatures_and_vote() {
    let rng = &mut TestRng::default();
    let setup = SubmitVotes::new(rng);
    let (env, list, good, height) = (&setup.env, &setup.list, setup.good(), setup.height);

    let (mask, mut signatures) = env.sign_list(list, &QUORUM, &good, rng);
    let slot = list.iter().position(|address| *address == env.address(2)).unwrap();
    signatures[slot] = sign_literal(&env.keys[3], &good, rng);
    assert!(env.try_submit_raw(&env.keys[0], list, 4, mask, &signatures, &good, rng).is_err());
    let other_payload = setup.literal(ACTION_FREEZE, 201, 0, height + 1_000);
    signatures[slot] = sign_literal(&env.keys[2], &other_payload, rng);
    assert!(env.try_submit_raw(&env.keys[0], list, 4, mask, &signatures, &good, rng).is_err());
    let untagged = good.replace("aleo_protocol_controls: true", "aleo_protocol_controls: false");
    let (mask, signatures) = env.sign_list(list, &QUORUM, &untagged, rng);
    assert!(env.try_submit_raw(&env.keys[0], list, 4, mask, &signatures, &untagged, rng).is_err());

    // A control: the same builders, for a valid vote at the threshold, are accepted, so the unproven
    // submissions below reach finalize, and are rejected there. The control is not added.
    let control = env.submit_unproven_with(list, 4, &QUORUM, &good, rng);
    let (block, _) = env.next_block_unverified(std::slice::from_ref(&control), rng);
    assert_eq!(outcome(&block, &control), "accepted");

    // The wrong nonce, the wrong network, and a vote that expires at the block it is in.
    let next = height + 1;
    let wrong_network = FreezeVote {
        network_id: CurrentNetwork::ID + 1,
        action: ACTION_FREEZE,
        duration: 200,
        nonce: 0,
        expires: height + 1_000,
    };
    let failing = [
        env.submit_unproven_with(list, 4, &QUORUM, &setup.literal(ACTION_FREEZE, 200, 1, height + 1_000), rng),
        env.submit_unproven_with(list, 4, &QUORUM, &wrong_network.literal(), rng),
        env.submit_unproven_with(list, 4, &QUORUM, &setup.literal(ACTION_FREEZE, 200, 0, next), rng),
    ];
    let block = setup.assert_rejected(&failing, rng);
    assert_eq!(block.height(), next);
}

/// An invalid action, a freeze no longer than FREEZE_DELAY or longer than MAX_FREEZE_BLOCKS, and a
/// thaw with a duration, each fail in finalize.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_submit_votes_action_and_duration() {
    let rng = &mut TestRng::default();
    let setup = SubmitVotes::new(rng);
    let (env, list, expires) = (&setup.env, &setup.list, setup.height + 1_000);
    let failing = [
        env.submit_unproven_with(list, 4, &QUORUM, &setup.literal(3, 200, 0, expires), rng),
        env.submit_unproven_with(list, 4, &QUORUM, &setup.literal(ACTION_FREEZE, FREEZE_DELAY, 0, expires), rng),
        env.submit_unproven_with(
            list,
            4,
            &QUORUM,
            &setup.literal(ACTION_FREEZE, MAX_FREEZE_BLOCKS + 1, 0, expires),
            rng,
        ),
        env.submit_unproven_with(list, 4, &QUORUM, &setup.literal(ACTION_THAW, 1, 0, expires), rng),
    ];
    setup.assert_rejected(&failing, rng);
}

/// Forged committee lists, each signed by a quorum of its members, fail in finalize: a missing member
/// (with either count), a duplicate, and an unsorted list.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_submit_votes_forged_lists() {
    let rng = &mut TestRng::default();
    let setup = SubmitVotes::new(rng);
    let (env, list, good) = (&setup.env, &setup.list, setup.good());
    let mut missing = list.clone();
    missing.retain(|address| *address != env.address(3));
    let mut duplicate = list.clone();
    let slot_2 = duplicate.iter().position(|address| *address == env.address(2)).unwrap();
    duplicate.insert(slot_2, env.address(2));
    duplicate.retain(|address| *address != env.address(3));
    let mut unsorted = list.clone();
    unsorted.swap(0, 1);
    let failing = [(&missing, 3), (&missing, 4), (&duplicate, 4), (&unsorted, 4)]
        .map(|(members, count)| env.submit_unproven_with(members, count, &QUORUM, &good, rng));
    setup.assert_rejected(&failing, rng);
}

/// A wrong count, a non-member in the list, and a set mask bit at or above `count` each fail in
/// finalize. Counting a validator twice by setting its bit twice is impossible: the list is strictly
/// increasing, so each validator has one slot and one bit.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_submit_votes_count_and_members() {
    let rng = &mut TestRng::default();
    let setup = SubmitVotes::new(rng);
    let (env, list, good) = (&setup.env, &setup.list, setup.good());
    let mut failing = vec![
        env.submit_unproven_with(list, 3, &QUORUM, &good, rng),
        env.submit_unproven_with(list, 5, &QUORUM, &good, rng),
    ];
    // A non-member in the list. The outsider's own signature is valid, but it is not in the committee.
    let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let outsider_address = Address::try_from(&outsider).unwrap();
    let mut non_member = list.clone();
    non_member.retain(|address| *address != env.address(3));
    non_member.push(outsider_address);
    non_member.sort_by_key(|address| address.to_field().unwrap());
    let (mut mask, mut signatures) = env.sign_list(&non_member, &QUORUM, &good, rng);
    let outsider_slot = non_member.iter().position(|address| *address == outsider_address).unwrap();
    mask |= 1 << outsider_slot;
    signatures[outsider_slot] = sign_literal(&outsider, &good, rng);
    failing.push(env.try_submit_unproven_raw(&env.keys[0], &non_member, 4, mask, &signatures, &good, rng).unwrap());
    // A set mask bit at or above `count`: validator 2 again, in padding slot 4, would count twice.
    let mut padded = list.clone();
    padded.push(env.address(2));
    let (mask, signatures) = env.sign_list(&padded, &QUORUM, &good, rng);
    assert_ne!(mask & (1 << 4), 0);
    failing.push(env.try_submit_unproven_raw(&env.keys[0], &padded, 4, mask, &signatures, &good, rng).unwrap());
    setup.assert_rejected(&failing, rng);
}

/// Finalize tallies stake when the submission runs, not when the votes were signed. Two votes are
/// signed: validators 0, 1 and 2, exactly at the threshold, and 0, 1 and 3, one microcredit below it.
/// Then a delegator bonds to validator 3. The first now falls short of the higher threshold, and the
/// second, which counts validator 3's new stake, passes.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_submit_votes_stake_changes() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(24, rng);
    let list = env.committee_list();
    let literal =
        FreezeVote { network_id: CurrentNetwork::ID, action: ACTION_FREEZE, duration: 200, nonce: 0, expires: 1_000 }
            .literal();
    let at_threshold = env.sign_list(&list, &QUORUM, &literal, rng);
    let below_threshold = env.sign_list(&list, &SHORT, &literal, rng);

    // A delegator bonds the minimum delegation to validator 3, before the activation block.
    bond_delegator(&env, 3, rng);
    env.advance_to(27, rng);

    // The votes signed before the delegation are tallied against the stake after it.
    let [at_threshold, below_threshold] = [at_threshold, below_threshold].map(|(mask, signatures)| {
        env.try_submit_unproven_raw(&env.keys[0], &list, 4, mask, &signatures, &literal, rng).unwrap()
    });
    let block = env.add_block_unchecked(&[at_threshold.clone(), below_threshold.clone()], rng);
    assert_eq!(block.height(), 28);
    assert_eq!(outcome(&block, &at_threshold), "rejected");
    assert_eq!(outcome(&block, &below_threshold), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 28 + FREEZE_DELAY, end: 28 + 200 }));
    assert_eq!(env.nonce(), 1);
}

/// Adds a block in which a new delegator is funded, and returns the delegator's bond of the minimum
/// delegation to validator `index`.
fn delegator_bond(env: &Env, index: usize, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
    let delegator = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let delegator_address = Address::try_from(&delegator).unwrap();
    let amount = MIN_DELEGATOR_STAKE;
    let fund = env.credits(
        &env.keys[0],
        "transfer_public",
        &[delegator_address.to_string(), format!("{}u64", amount + 10_000_000)],
        rng,
    );
    let block = env.add_block(std::slice::from_ref(&fund), rng);
    assert_eq!(outcome(&block, &fund), "accepted");
    env.credits(
        &delegator,
        "bond_public",
        &[env.address(index).to_string(), delegator_address.to_string(), format!("{amount}u64")],
        rng,
    )
}

/// Adds two blocks in which a new delegator is funded, and bonds the minimum delegation to validator `index`.
fn bond_delegator(env: &Env, index: usize, rng: &mut TestRng) {
    let bond = delegator_bond(env, index, rng);
    let block = env.add_block(std::slice::from_ref(&bond), rng);
    assert_eq!(outcome(&block, &bond), "accepted");
}

/// The payload does not name the committee, so votes signed before a validator joins or leaves still
/// count, against the committee at submission. In a submission, a list from before the change fails
/// in finalize; the list of the new committee, with the same votes, passes. In a built-in vote, the
/// entry of a validator that has left fails the vote; the other entries, without it, pass.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_votes_committee_joins_and_leaves() {
    let rng = &mut TestRng::default();
    let mut env = Env::new(rng);
    env.advance_to(24, rng);
    let old_members = [0, 1, 2, 3];
    let freeze =
        FreezeVote { network_id: CurrentNetwork::ID, action: ACTION_FREEZE, duration: 200, nonce: 0, expires: 1_000 }
            .literal();

    // Validator 4 joins with the minimum stake, before the activation block. The total is then 7M+3,
    // and validators 0 to 3, with 6M+3, still reach the threshold.
    env.keys.push(PrivateKey::new(rng).unwrap());
    let newcomer = env.address(4);
    let fund = env.credits(
        &env.keys[1],
        "transfer_public",
        &[newcomer.to_string(), format!("{}u64", MIN_VALIDATOR_STAKE + 10_000_000)],
        rng,
    );
    env.add_block(std::slice::from_ref(&fund), rng);
    let withdrawal = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
    let join = env.credits(
        &env.keys[4].clone(),
        "bond_validator",
        &[withdrawal.to_string(), format!("{MIN_VALIDATOR_STAKE}u64"), "0u8".to_string()],
        rng,
    );
    let block = env.add_block(std::slice::from_ref(&join), rng);
    assert_eq!(outcome(&block, &join), "accepted");
    assert!(env.in_committee(newcomer));
    env.advance_to(27, rng);

    // Block 28, submissions: the old list fails with either count; the new one passes with the same votes.
    let stale = env.list_of(&old_members);
    let fresh = env.list_of(&[0, 1, 2, 3, 4]);
    let stale_count = env.submit_unproven_with(&stale, 4, &old_members, &freeze, rng);
    let missing_member = env.submit_unproven_with(&stale, 5, &old_members, &freeze, rng);
    let current = env.submit_unproven_with(&fresh, 5, &old_members, &freeze, rng);
    let block = env.add_block_unchecked(&[stale_count.clone(), missing_member.clone(), current.clone()], rng);
    assert_eq!(block.height(), 28);
    assert_eq!(outcome(&block, &stale_count), "rejected");
    assert_eq!(outcome(&block, &missing_member), "rejected");
    assert_eq!(outcome(&block, &current), "accepted");
    assert_eq!(env.nonce(), 1);

    // A thaw is signed by every validator. Then validator 3 unbonds its whole stake and leaves, so
    // validators 0, 1, 2 and 4 hold all of the stake.
    let thaw = env.freeze_vote(None);
    let signed_by_all = env.vote_entries(&[0, 1, 2, 3, 4], &thaw.literal(), rng);
    let leave = env.credits(
        &env.keys[3].clone(),
        "unbond_public",
        &[env.address(3).to_string(), format!("{}u64", stakes()[3])],
        rng,
    );
    let block = env.add_block(std::slice::from_ref(&leave), rng);
    assert_eq!(outcome(&block, &leave), "accepted");
    assert!(!env.in_committee(env.address(3)));

    // Built-in votes: with the entry of validator 3, the vote fails. Without it, the same signatures pass.
    let mut signed_by_members = signed_by_all.clone();
    signed_by_members.remove(3);
    let stale = env.builtin_vote_with(&env.keys[0], thaw, signed_by_all, 1, rng);
    let current = env.builtin_vote_with(&env.keys[0], thaw, signed_by_members, 2, rng);
    assert!(!env.would_pass(&stale));
    assert!(env.would_pass(&current));
    let block = env.add_block(&[stale.clone(), current.clone()], rng);
    assert_eq!(outcome(&block, &stale), "rejected");
    assert_eq!(outcome(&block, &current), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(env.nonce(), 2);
}

/// A committee of the largest size the network allows, so the slots past the four of the other tests
/// are active in finalize. Genesis allows a smaller committee, so validators join until it is full.
/// The signers sit at the end of the list, so the tally depends on the late slots: one signer short
/// of the threshold fails, and the threshold passes, in a submission and in a built-in vote.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_votes_full_committee() {
    let rng = &mut TestRng::default();
    let genesis_size = CurrentNetwork::MAX_CERTIFICATES.first().unwrap().1 as usize;
    let size = Committee::<CurrentNetwork>::max_committee_size() as usize;
    let (keys, genesis) = genesis_with_stakes(&vec![MIN_VALIDATOR_STAKE; genesis_size], rng);
    let mut env = Env::from_genesis(keys, &genesis);
    env.advance_to(24, rng);

    // Validators join, with the minimum stake, until the committee is full, before the activation block.
    let joiners: Vec<_> = (genesis_size..size).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
    let withdrawal = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
    let funds: Vec<_> = joiners
        .iter()
        .enumerate()
        .map(|(index, joiner)| {
            let amount = format!("{}u64", MIN_VALIDATOR_STAKE + 10_000_000);
            let address = Address::try_from(joiner).unwrap().to_string();
            env.credits(&env.keys[index % genesis_size], "transfer_public", &[address, amount], rng)
        })
        .collect();
    let block = env.add_block(&funds, rng);
    assert!(funds.iter().all(|fund| outcome(&block, fund) == "accepted"));
    let bonds: Vec<_> = joiners
        .iter()
        .map(|joiner| {
            let inputs = [withdrawal.to_string(), format!("{MIN_VALIDATOR_STAKE}u64"), "0u8".to_string()];
            env.credits(joiner, "bond_validator", &inputs, rng)
        })
        .collect();
    let block = env.add_block(&bonds, rng);
    assert!(bonds.iter().all(|bond| outcome(&block, bond) == "accepted"));
    env.keys.extend(joiners);
    assert!((0..size).all(|index| env.in_committee(env.address(index))));
    env.advance_to(27, rng);

    // With equal stakes, the threshold is `size * 2 / 3 + 1` validators.
    let list = env.committee_list();
    let threshold = size * 2 / 3 + 1;
    let at_slots = |slots: std::ops::Range<usize>| -> Vec<usize> {
        slots.map(|slot| (0..size).find(|index| env.address(*index) == list[slot]).unwrap()).collect()
    };
    let (short_signers, enough_signers) = (at_slots(size - threshold + 1..size), at_slots(size - threshold..size));
    let literal = env.vote_literal(Some(200));
    let count = u32::try_from(size).unwrap();
    let short = env.submit_unproven_with(&list, count, &short_signers, &literal, rng);
    let enough = env.submit_unproven_with(&list, count, &enough_signers, &literal, rng);
    let block = env.add_block_unchecked(&[short.clone(), enough.clone()], rng);
    assert_eq!(block.height(), 28);
    assert_eq!(outcome(&block, &short), "rejected");
    assert_eq!(outcome(&block, &enough), "accepted");
    assert_eq!(env.nonce(), 1);

    // The same signers in built-in votes, on the new nonce.
    let thaw = env.freeze_vote(None);
    let short = env.builtin_vote(&short_signers, thaw, 1, rng);
    let enough = env.builtin_vote(&enough_signers, thaw, 2, rng);
    let block = env.add_block(&[short.clone(), enough.clone()], rng);
    assert_eq!(outcome(&block, &short), "rejected");
    assert_eq!(outcome(&block, &enough), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(env.nonce(), 2);
}

/// Reads the committed `freeze[1u8]` and `nonce[1u8]`, the switch of `varuna`.
fn varuna_switch(env: &Env) -> (Option<Value<CurrentNetwork>>, Option<Value<CurrentNetwork>>) {
    env.read_control(ProofSystem::Varuna.control_key())
}

/// The built-in vote: a freeze passes at the threshold and fails one microcredit below. A stale
/// nonce, a non-member, a duplicate member, a bad signature, signatures over another message and a
/// vote without entries are rejected with the fee charged. The same signatures cannot pass again,
/// and a renewal passes. `test_apply_freeze_vote_matches_submit_votes_finalize` in the process crate
/// holds every failure on the message.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_vote_threshold_and_failures() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    assert_eq!(env.freeze_value(), None);
    assert_eq!(env.nonce(), 0);
    let submitter = env.address(0);

    // The failing votes, in one block. Every one is rejected and charged, and nothing changes.
    let good = env.freeze_vote(Some(200));
    let literal = good.literal();
    let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let mut with_outsider = env.vote_entries(&QUORUM, &literal, rng);
    with_outsider.push((Address::try_from(&outsider).unwrap(), sign_literal(&outsider, &literal, rng)));
    let mut duplicate = env.vote_entries(&[0, 1, 2, 0], &literal, rng);
    duplicate.truncate(4);
    let mut bad_signature = env.vote_entries(&QUORUM, &literal, rng);
    bad_signature[2].1 = sign_literal(&env.keys[3], &literal, rng);
    let mut other_message = env.vote_entries(&QUORUM, &literal, rng);
    other_message[2].1 = sign_literal(&env.keys[2], &FreezeVote { nonce: 1, ..good }.literal(), rng);
    // A proof switch vote with the same network, action, nonce and expiry, signed by the quorum.
    let switch = ProofSwitchVote {
        network_id: good.network_id,
        system: ProofSystem::Varuna,
        action: good.action,
        nonce: good.nonce,
        expires: good.expires,
    };
    let switch_signatures = env.vote_entries(&QUORUM, &switch.literal(), rng);
    let failing = [
        env.builtin_vote(&SHORT, good, 1, rng),
        env.builtin_vote(&QUORUM, FreezeVote { nonce: 1, ..good }, 2, rng),
        env.builtin_vote_with(&env.keys[0], good, with_outsider, 3, rng),
        env.builtin_vote_with(&env.keys[0], good, duplicate, 4, rng),
        env.builtin_vote_with(&env.keys[0], good, bad_signature, 5, rng),
        env.builtin_vote_with(&env.keys[0], good, other_message, 6, rng),
        env.builtin_vote_with(&env.keys[0], good, switch_signatures, 7, rng),
        env.builtin_vote(&[], good, 8, rng),
    ];
    let fees: u64 = failing.iter().map(|transaction| *transaction.fee_amount().unwrap()).sum();
    let balance_before = env.public_balance(submitter);
    // The read-only tally refuses each of them, as finalize does.
    for (index, transaction) in failing.iter().enumerate() {
        assert!(!env.would_pass(transaction), "vote {index}");
    }
    let block = env.add_block(&failing, rng);
    assert_eq!(block.height(), 28);
    for (index, transaction) in failing.iter().enumerate() {
        assert_eq!(outcome(&block, transaction), "rejected", "vote {index}");
        let confirmed = confirmed(&block, transaction);
        assert!(matches!(confirmed, ConfirmedTransaction::RejectedBuiltin(..)));
        assert_eq!(confirmed.num_finalize(), 1);
        assert_eq!(
            env.vm.finalize_store().get_rejected_reason(&transaction.id()).unwrap(),
            Some(RejectedReason::VM(
                Some((protocol_controls_program_id(), 0)),
                Some(Identifier::from_str("protocol_vote").unwrap())
            )),
            "vote {index}"
        );
    }
    assert_eq!(env.public_balance(submitter), balance_before - fees);
    assert_eq!(env.freeze_value(), None);
    assert_eq!(env.nonce(), 0);

    // The quorum passes, submitted by a validator who did not sign. The vote is in its last valid
    // block: it expires at the height after this one.
    let good = FreezeVote { expires: env.height() + 2, ..good };
    let entries = env.vote_entries(&QUORUM, &good.literal(), rng);
    let passing = env.builtin_vote_with(&env.keys[3], good, entries.clone(), 15, rng);
    let fee = *passing.fee_amount().unwrap();
    let balance_before = env.public_balance(env.address(3));
    assert!(env.would_pass(&passing));
    let block = env.add_block(std::slice::from_ref(&passing), rng);
    assert_eq!(outcome(&block, &passing), "accepted");
    assert!(!env.would_pass(&passing));
    let accepted = confirmed(&block, &passing);
    assert!(matches!(accepted, ConfirmedTransaction::AcceptedBuiltin(0, _, _)));
    assert_eq!(accepted.num_finalize(), 3);
    assert_eq!(env.public_balance(env.address(3)), balance_before - fee);
    let passed_at = block.height();
    let freeze = FreezeWindow { start: passed_at + FREEZE_DELAY, end: passed_at + 200 };
    assert_eq!(env.freeze_value(), Some(freeze));
    assert_eq!(env.nonce(), 1);
    assert_eq!(env.vm.deployment_freeze_policy_at(passed_at + 1).unwrap(), Some(freeze));
    assert!(!env.vm.is_deployment_frozen_at(freeze.start - 1).unwrap());
    assert!(env.vm.is_deployment_frozen_at(freeze.start).unwrap());
    // The vote touches no key of the proof switch.
    assert_eq!(varuna_switch(&env), (None, None));
    assert!(!env.vm.are_proofs_disabled_at(passed_at + 1).unwrap());

    // The same signatures cannot pass again. A renewal on the new nonce passes, and keeps the start.
    let good = FreezeVote { expires: env.height() + 1_000, ..good };
    let replay = env.builtin_vote(&QUORUM, good, 16, rng);
    let renewal = env.builtin_vote(&QUORUM, env.freeze_vote(Some(300)), 17, rng);
    assert!(!env.would_pass(&replay));
    assert!(env.would_pass(&renewal));
    let block = env.add_block(&[replay.clone(), renewal.clone()], rng);
    assert_eq!(outcome(&block, &replay), "rejected");
    assert_eq!(outcome(&block, &renewal), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: freeze.start, end: block.height() + 300 }));
    assert_eq!(env.nonce(), 2);
}

/// The built-in vote tallies the stake in the committed state when it runs, not when the votes were
/// signed. Two votes are signed: validators 0, 1 and 2, exactly at the threshold, and 0, 1 and 3,
/// one microcredit below it. Then a delegator bonds to validator 3. The first now falls short of the
/// higher threshold, and the second, which counts validator 3's new stake, passes.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_vote_stake_changes() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let vote = env.freeze_vote(Some(200));
    let at_threshold = env.vote_entries(&QUORUM, &vote.literal(), rng);
    let below_threshold = env.vote_entries(&SHORT, &vote.literal(), rng);
    bond_delegator(&env, 3, rng);

    let at_threshold = env.builtin_vote_with(&env.keys[0], vote, at_threshold, 1, rng);
    let below_threshold = env.builtin_vote_with(&env.keys[0], vote, below_threshold, 2, rng);
    let block = env.add_block(&[at_threshold.clone(), below_threshold.clone()], rng);
    assert_eq!(outcome(&block, &at_threshold), "rejected");
    assert_eq!(outcome(&block, &below_threshold), "accepted");
    let start = block.height() + FREEZE_DELAY;
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start, end: block.height() + 200 }));
    assert_eq!(env.nonce(), 1);
}

/// The built-in vote tallies the committee and the stake of the committed state after the previous
/// block, so a bond earlier in the same block does not count. One block holds a delegator's bond to
/// validator 3, then a vote signed by validators 0, 1 and 3, who are one microcredit below the
/// threshold without the bond, then a vote signed by validators 0, 1 and 2, who are exactly at the
/// threshold of the committed total. The first vote is rejected and the second passes. In the next
/// block the bond is committed: validators 0, 1 and 2 fall short of the higher threshold, and
/// validators 0, 1 and 3 pass.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_vote_ignores_stake_changes_in_its_block() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let bond = delegator_bond(&env, 3, rng);
    let vote = env.freeze_vote(Some(200));
    let below_threshold = env.builtin_vote(&SHORT, vote, 1, rng);
    let at_threshold = env.builtin_vote(&QUORUM, vote, 2, rng);

    // The bond comes first in the block, and both votes follow it.
    let block = env.add_block(&[bond.clone(), below_threshold.clone(), at_threshold.clone()], rng);
    let index = |transaction: &Transaction<CurrentNetwork>| confirmed(&block, transaction).index();
    assert!(index(&bond) < index(&below_threshold) && index(&below_threshold) < index(&at_threshold));
    assert_eq!(outcome(&block, &bond), "accepted");
    assert_eq!(outcome(&block, &below_threshold), "rejected");
    assert_eq!(outcome(&block, &at_threshold), "accepted");
    let start = block.height() + FREEZE_DELAY;
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start, end: block.height() + 200 }));
    assert_eq!(env.nonce(), 1);

    // The bond is now in the committed state, so the next block counts it.
    let renewal = env.freeze_vote(Some(300));
    let at_threshold = env.builtin_vote(&QUORUM, renewal, 3, rng);
    let below_threshold = env.builtin_vote(&SHORT, renewal, 4, rng);
    let block = env.add_block(&[at_threshold.clone(), below_threshold.clone()], rng);
    assert_eq!(outcome(&block, &at_threshold), "rejected");
    assert_eq!(outcome(&block, &below_threshold), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start, end: block.height() + 300 }));
    assert_eq!(env.nonce(), 2);
}

/// The deployment freeze vote and the proof switch vote are two controls of one built-in. Both pass
/// in one block, and each reads and writes its own key only. While `varuna` is disabled, a
/// deployment freeze vote still passes: it carries no proof.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_vote_beside_proof_switch_vote() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let freeze = env.freeze_vote(Some(200));
    let disable = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: ProofSwitchVote::ACTION_DISABLE,
        nonce: 0,
        expires: freeze.expires,
    };
    let freeze_vote = env.builtin_vote(&QUORUM, freeze, 1, rng);
    let disable_vote = env.builtin_vote(&QUORUM, disable, 2, rng);
    let block = env.add_block(&[freeze_vote.clone(), disable_vote.clone()], rng);
    assert_eq!(block.height(), 28);
    assert_eq!(outcome(&block, &freeze_vote), "accepted");
    assert_eq!(outcome(&block, &disable_vote), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 28 + FREEZE_DELAY, end: 28 + 200 }));
    assert_eq!(env.nonce(), 1);
    let disabled = FreezeWindow { start: 29, end: u32::MAX };
    assert_eq!(varuna_switch(&env), (Some(disabled.to_value().unwrap()), Some(Value::from_str("1u64").unwrap())));
    assert!(env.vm.are_proofs_disabled_at(29).unwrap());

    // Proofs are disabled. A thaw and a second disable are tallied: the thaw passes on `nonce[0u8]`, and
    // the disable changes nothing, so it is rejected.
    let thaw_vote = env.builtin_vote(&QUORUM, env.freeze_vote(None), 3, rng);
    let again = env.builtin_vote(&QUORUM, ProofSwitchVote { nonce: 1, ..disable }, 4, rng);
    let block = env.add_block(&[thaw_vote.clone(), again.clone()], rng);
    assert_eq!(block.height(), 29);
    assert_eq!(outcome(&block, &thaw_vote), "accepted");
    assert_eq!(outcome(&block, &again), "rejected");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(env.nonce(), 2);
    assert_eq!(varuna_switch(&env), (Some(disabled.to_value().unwrap()), Some(Value::from_str("1u64").unwrap())));
}

/// The built-in vote is a faithful port of `submit_votes`. A submission and a built-in vote carry
/// the same vote message, signed by the same validators, into block 28, the one block that accepts
/// both, on the same committed `freeze[0u8]` and `nonce[0u8]`. Both are accepted or both are
/// rejected, and when they are accepted they write the same finalize operations: the window, then
/// the nonce. The cases are a new freeze, the replacement of a freeze that has ended, a thaw, a
/// renewal, an expired vote, a signed stake below the threshold, and a nonce at its greatest value.
/// `test_apply_freeze_vote_matches_submit_votes_finalize` in the process crate compares every rule
/// of the message and the window.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_vote_matches_submit_votes() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let list = env.committee_list();
    let height = env.height() + 1;
    assert_eq!(height, 28);

    // Builds the next block twice: with a submission of `vote`, and with a built-in vote that carries it. Neither
    // block is added. Returns `true` if both accept the vote, and `false` if both reject it.
    let mut salt = 0u8;
    let mut compare = |vote: FreezeVote, signers: &[usize], rng: &mut TestRng| -> bool {
        salt += 1;
        let case = format!("{} on {:?} and nonce {}", vote.literal(), env.freeze_value(), env.nonce());
        let submission = env.submit_unproven_with(&list, 4, signers, &vote.literal(), rng);
        let builtin = env.builtin_vote(signers, vote, salt, rng);
        let (program_block, _) = env.next_block_unverified(std::slice::from_ref(&submission), rng);
        let (builtin_block, _) = env.next_block(std::slice::from_ref(&builtin), rng);
        let program_outcome = outcome(&program_block, &submission);
        assert_eq!(program_outcome, outcome(&builtin_block, &builtin), "{case}");
        assert_eq!(env.would_pass(&builtin), program_outcome == "accepted", "{case}");
        let program_operations = confirmed(&program_block, &submission).finalize_operations();
        let builtin_operations = confirmed(&builtin_block, &builtin).finalize_operations();
        match program_outcome {
            // An execution writes its finalize operations before its fee, and a built-in after it.
            "accepted" => {
                assert_eq!(program_operations.len(), 3, "{case}");
                assert_eq!(builtin_operations.len(), 3, "{case}");
                assert_eq!(program_operations[..2], builtin_operations[1..], "{case}");
                true
            }
            "rejected" => {
                assert_eq!(program_operations.len(), 1, "{case}");
                assert_eq!(builtin_operations.len(), 1, "{case}");
                false
            }
            other => panic!("{case}: the submission was {other}"),
        }
    };
    let freeze = |duration: u32, nonce: u64| FreezeVote {
        network_id: CurrentNetwork::ID,
        action: ACTION_FREEZE,
        duration,
        nonce,
        expires: height + 1,
    };
    let thaw = |nonce: u64| FreezeVote { action: ACTION_THAW, duration: 0, ..freeze(0, nonce) };

    // No vote has passed: `freeze[0u8]` and `nonce[0u8]` are absent.
    assert!(compare(freeze(200, 0), &QUORUM, rng));

    // A freeze that ends at this height is replaced by a new freeze, and a freeze in force is thawed.
    env.write_control(DEPLOYMENT_FREEZE_KEY, FreezeWindow { start: 5, end: height }, 3);
    assert!(compare(freeze(200, 3), &QUORUM, rng));
    env.write_control(DEPLOYMENT_FREEZE_KEY, FreezeWindow { start: 10, end: 1_000 }, 3);
    assert!(compare(thaw(3), &QUORUM, rng));

    // An expired vote, and a signed stake below the threshold, on a freeze in force.
    let good = freeze(200, 3);
    assert!(!compare(FreezeVote { expires: height, ..good }, &QUORUM, rng));
    assert!(!compare(good, &SHORT, rng));
    // The nonce cannot move past its greatest value.
    env.write_control(DEPLOYMENT_FREEZE_KEY, FreezeWindow { start: 10, end: 1_000 }, u64::MAX);
    assert!(!compare(freeze(200, u64::MAX), &QUORUM, rng));

    // The renewal of a freeze in force, added to the ledger: the window and the nonce are those of the program.
    env.write_control(DEPLOYMENT_FREEZE_KEY, FreezeWindow { start: 10, end: 1_000 }, 3);
    assert!(compare(good, &QUORUM, rng));
    let renewal = env.builtin_vote(&QUORUM, good, 0, rng);
    let block = env.add_block(std::slice::from_ref(&renewal), rng);
    assert_eq!(outcome(&block, &renewal), "accepted");
    assert_eq!(env.freeze_value(), Some(FreezeWindow { start: 10, end: height + 200 }));
    assert_eq!(env.nonce(), 4);
}

/// Block 28 accepts a submission and a built-in vote, and both read and write `freeze[0u8]` and
/// `nonce[0u8]`. One freeze vote, signed once by a quorum, is in block 28 in both forms, each from
/// its own submitter, in one order and in the other. The first form passes: it writes the window
/// and moves the nonce to 1. The second form is then on a stale nonce: it is rejected, and its fee
/// is its only finalize operation. Each submitter pays the fee of its transaction in full, whether
/// it is accepted or rejected. A second VM checks each block and reaches the same state, and both
/// orders leave the same finalize state.
#[test]
#[ignore = "slow"]
fn test_deployment_freeze_vote_and_submission_in_one_block() {
    let rng = &mut TestRng::default();
    // Two outsiders are funded before the activation block, so that each can submit in block 28.
    let base = Env::new(rng);
    base.advance_to(24, rng);
    let submitters = [PrivateKey::<CurrentNetwork>::new(rng).unwrap(), PrivateKey::new(rng).unwrap()];
    let payers = submitters.each_ref().map(|key| Address::try_from(key).unwrap());
    for payer in payers {
        let inputs = [payer.to_string(), "10000000000u64".to_string()];
        let funding = base.credits(&base.keys[0], "transfer_public", &inputs, rng);
        let block = base.add_block(std::slice::from_ref(&funding), rng);
        assert_eq!(outcome(&block, &funding), "accepted");
    }
    base.advance_to(27, rng);
    let setup = SubmitVotes::from_env(base);
    let (base, list, vote) = (&setup.env, &setup.list, setup.good_vote());

    // One payload and one set of signatures, in a submission and in a built-in vote. Each passes alone.
    let (mask, signatures) = base.sign_list(list, &QUORUM, &vote.literal(), rng);
    let submission = base.try_submit_raw(&submitters[0], list, 4, mask, &signatures, &vote.literal(), rng).unwrap();
    let builtin = base.builtin_vote_with(&submitters[1], vote, signed_entries(list, mask, &signatures), 1, rng);
    assert!(base.would_pass(&builtin));
    let fees = [*submission.fee_amount().unwrap(), *builtin.fee_amount().unwrap()];
    assert!(fees.iter().all(|fee| *fee > 0));
    let window = FreezeWindow { start: 28 + FREEZE_DELAY, end: 28 + 200 };
    let state = |env: &Env| {
        let finalize_checksum = env.vm.finalize_store().get_checksum_confirmed().unwrap();
        (env.freeze_value(), env.nonce(), payers.map(|payer| env.public_balance(payer)), finalize_checksum)
    };

    let mut final_states = Vec::with_capacity(2);
    for (first, second) in [(&submission, &builtin), (&builtin, &submission)] {
        let case = if first.is_builtin() { "the built-in vote first" } else { "the submission first" };
        let env = base.copy(rng);
        let (_, _, balances_before, _) = state(&env);
        assert_eq!((env.freeze_value(), env.nonce()), (None, 0), "{case}");

        // A second VM checks the block, computes the finalize root of its header, and reaches the same state.
        let block = env.add_block_and_replay(&[first.clone(), second.clone()], rng);
        assert_eq!(block.height(), 28, "{case}");
        assert!(block.aborted_transaction_ids().is_empty(), "{case}");
        assert_eq!(block.transactions().len(), 2, "{case}");
        assert_eq!(outcome(&block, first), "accepted", "{case}");
        assert_eq!(outcome(&block, second), "rejected", "{case}");
        // The first form writes the window, the nonce and its fee; the second form, its fee.
        assert_eq!(confirmed(&block, first).finalize_operations().len(), 3, "{case}");
        assert_eq!(confirmed(&block, second).finalize_operations().len(), 1, "{case}");
        let (freeze, nonce, balances, _) = state(&env);
        assert_eq!((freeze, nonce), (Some(window), 1), "{case}");
        assert_eq!(balances, [balances_before[0] - fees[0], balances_before[1] - fees[1]], "{case}");
        final_states.push(state(&env));
    }
    assert_eq!(final_states[0], final_states[1]);
}

/// Before `IDENTITY_CONSENSUS_VERSION`, a frozen deployment whose program contains a short identity is aborted, so
/// that no block stores its program. From that version, it is rejected and pays its fee.
#[test]
#[ignore = "slow"]
fn test_frozen_deployment_with_short_identity() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let activation_height = CurrentNetwork::CONSENSUS_HEIGHT(IDENTITY_CONSENSUS_VERSION).unwrap();
    env.write_freeze(env.height() + 1, activation_height + 10);
    env.advance_to(activation_height - 2, rng);

    let identity = ShortIdentity::try_from([1; 65]).unwrap();
    let mut deploy = |name: &str| {
        let program = Program::from_str(&format!(
            r"
program {name}.aleo;

function check:
    input r0 as address.public;
    async check r0 into r1;
    output r1 as {name}.aleo/check.future;

finalize check:
    input r0 as address.public;
    assert.neq r0 {identity};

constructor:
    assert.eq true true;
"
        ))
        .unwrap();
        let deployment = sample_vm().process().deploy::<CurrentAleo, _>(&program, rng).unwrap();
        env.deploy_with(0, deployment, |frozen_min| frozen_min, rng)
    };
    let before = deploy("identity_before");
    let after = deploy("identity_after");

    for (transaction, expected) in [(before, "aborted"), (after, "rejected")] {
        let block = env.add_block(std::slice::from_ref(&transaction), rng);
        assert_eq!(outcome(&block, &transaction), expected, "height {}", block.height());
    }
    assert_eq!(env.height(), activation_height);
}
