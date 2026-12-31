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

//! Tests for the proof switch (ARC-0053): the `protocol_vote` built-in and the consensus rule
//! from `PROOF_SWITCH_CONSENSUS_VERSION`.
//!
//! The test network is the one of `test_deployment_freeze`: four validators with stakes
//! `M+1, M+1, 2M+1, 2M`, a threshold of `4M+3`, which validators 0, 1 and 2 hold exactly and
//! validators 0, 1 and 3 miss by one microcredit. `V25` starts at height 28. A fee check reads the
//! consensus version at the tip, so a signed fee is first accepted in block 29. Most tests start
//! there: a vote passes in block 29 and proofs are first disabled in block 30. The activation tests
//! cover block 28, the first of the version.

use super::{
    test_deployment_freeze::{self, Env, QUORUM, SHORT, outcome, sign_literal, small_program},
    test_signed_execution::{
        CreditsCall,
        assert_block_read_from_storage,
        assert_block_refused,
        assert_confirmed_behind_forgeries,
        assert_forgeries_without_a_valid_successor,
        assert_inactive_with_forgery,
        assert_stored,
        speculate_with_spend_limit,
    },
    test_signed_staking::{entry, signed_execution, value},
    *,
};
use crate::vm::SIGNED_EXECUTION_CONSENSUS_VERSION;

use console::{
    account::{IntentDomain, ShortIdentity, Signature},
    program::{Argument, Future},
};
use itertools::Itertools;
use snarkvm_ledger_block::{
    BuiltinAction,
    BuiltinBody,
    Execution,
    Input,
    MAX_PROTOCOL_VOTE_ENTRIES,
    Output,
    ProofSwitchVote,
    ProtocolVote,
    Rejected,
    SignedBuiltin,
    Transition,
};
use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};
use snarkvm_synthesizer_process::aleo_protocol_controls::{
    DEPLOYMENT_FREEZE_CONSENSUS_VERSION,
    DEPLOYMENT_FREEZE_KEY,
    FREEZE_MAPPING,
    FreezeWindow,
    NONCE_MAPPING,
    PROOF_SWITCH_CONSENSUS_VERSION,
    PROTOCOL_CONTROLS_PROGRAM_ID,
    ProofSystem,
    control_key,
    protocol_controls_program_id,
};

/// The compute spend of a protocol vote with 0, 1, 40 and 64 entries.
const PROTOCOL_VOTE_SPEND: [u64; 4] = [992, 3_692, 108_976, 173_767];

/// Returns the first block height of the proof switch version.
fn activation_height() -> u32 {
    CurrentNetwork::CONSENSUS_HEIGHT(PROOF_SWITCH_CONSENSUS_VERSION).unwrap()
}

/// Returns the first block height at which a signed fee is accepted: the second block of the proof
/// switch version, as a fee check reads the consensus version at the tip.
fn first_signed_fee_height() -> u32 {
    activation_height() + 1
}

/// Returns an env whose tip is the first block of the proof switch version, so that its next block
/// is the first that accepts a signed fee.
fn env_at_activation(rng: &mut TestRng) -> Env {
    let env = Env::new(rng);
    env.advance_to(first_signed_fee_height() - 1, rng);
    env
}

/// The key of the `varuna` switch in `freeze` and `nonce`.
fn key_1u8() -> Plaintext<CurrentNetwork> {
    control_key(ProofSystem::Varuna.control_key())
}

/// Reads the committed `freeze[1u8]`.
fn switch_value(env: &Env) -> Option<FreezeWindow> {
    env.mapping(PROTOCOL_CONTROLS_PROGRAM_ID, FREEZE_MAPPING, key_1u8())
        .map(|value| FreezeWindow::from_value(&value).unwrap())
}

/// Reads the committed `nonce[1u8]`, which is 0 until a vote passes.
fn switch_nonce(env: &Env) -> u64 {
    match env.mapping(PROTOCOL_CONTROLS_PROGRAM_ID, NONCE_MAPPING, key_1u8()) {
        Some(Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _))) => *nonce,
        None => 0,
        value => panic!("Unexpected nonce {value:?}"),
    }
}

/// Writes `freeze[key]` directly into committed state, bypassing every vote. It sets the key, or
/// replaces the value that is already there.
fn write_window(env: &Env, key: u8, window: FreezeWindow) {
    env.vm
        .finalize_store()
        .update_key_value(
            protocol_controls_program_id::<CurrentNetwork>(),
            Identifier::from_str(FREEZE_MAPPING).unwrap(),
            control_key(key),
            window.to_value().unwrap(),
        )
        .unwrap();
}

/// Writes `freeze[key]` and `nonce[key]` directly into committed state, bypassing every vote.
fn write_control(env: &Env, key: u8, window: FreezeWindow, nonce: u64) {
    env.write_control(key, window, nonce)
}

/// Reads the committed `freeze[key]` and `nonce[key]`.
fn read_control(env: &Env, key: u8) -> (Option<Value<CurrentNetwork>>, Option<Value<CurrentNetwork>>) {
    env.read_control(key)
}

/// Asserts that ARC-48's `freeze[0u8]` and `nonce[0u8]` hold the given values.
fn assert_deployment_freeze_untouched(env: &Env, freeze: Option<FreezeWindow>, nonce: u64) {
    assert_eq!(env.freeze_value(), freeze);
    assert_eq!(env.nonce(), nonce);
}

/// The vote message for `action` on `nonce`, expiring in `blocks_valid` blocks after the next block.
fn message(env: &Env, action: u8, nonce: u64, blocks_valid: u32) -> ProofSwitchVote {
    ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action,
        nonce,
        expires: env.height() + 1 + blocks_valid,
    }
}

/// A disable vote on the committed nonce, valid for 1,000 blocks.
fn disable(env: &Env) -> ProofSwitchVote {
    message(env, ProofSwitchVote::ACTION_DISABLE, switch_nonce(env), 1_000)
}

/// An enable vote on the committed nonce, valid for 1,000 blocks.
fn enable(env: &Env) -> ProofSwitchVote {
    message(env, ProofSwitchVote::ACTION_ENABLE, switch_nonce(env), 1_000)
}

/// Signs `vote` as `snarkos account sign` does, for each of the given validators.
fn entries(
    env: &Env,
    signers: &[usize],
    vote: &ProofSwitchVote,
    rng: &mut TestRng,
) -> Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)> {
    env.vote_entries(signers, &vote.literal(), rng)
}

/// Returns an unsigned `protocol_vote` body from validator `submitter`, valid for ten blocks.
fn vote_body(env: &Env, submitter: usize, vote: ProtocolVote<CurrentNetwork>, salt: u8) -> BuiltinBody<CurrentNetwork> {
    env.vote_body(env.address(submitter), vote, salt)
}

/// Returns a signed `protocol_vote` built-in from validator `submitter` carrying `entries` over `vote`.
fn submit_entries(
    env: &Env,
    submitter: usize,
    vote: ProofSwitchVote,
    entries: Vec<(Address<CurrentNetwork>, Signature<CurrentNetwork>)>,
    salt: u8,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    env.builtin_vote_with(&env.keys[submitter], vote, entries, salt, rng)
}

/// Returns a signed `protocol_vote` built-in from validator 0 carrying the signatures of `signers` over `vote`.
fn submit(
    env: &Env,
    signers: &[usize],
    vote: ProofSwitchVote,
    salt: u8,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    env.builtin_vote(signers, vote, salt, rng)
}

/// Returns the answer of `check_protocol_vote` on the vote of `transaction` for the env's next block.
fn would_pass(env: &Env, transaction: &Transaction<CurrentNetwork>) -> bool {
    env.would_pass(transaction)
}

/// Returns a `credits.aleo/transfer_public` of 1 microcredit from validator `index` to itself, with
/// a signed public fee and an execution that carries no proof. The block builder refuses it, as
/// `check_transaction` verifies the proof; the proof switch rejects it without that check.
fn unproven_transfer(env: &Env, index: usize, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
    let key = &env.keys[index];
    let inputs =
        [Value::<CurrentNetwork>::from_str(&env.address(index).to_string()).unwrap(), Value::from_str("1u64").unwrap()];
    let authorization = env.vm.authorize(key, "credits.aleo", "transfer_public", inputs.iter(), rng).unwrap();
    let execution = Execution::from(
        authorization.transitions().into_values(),
        InclusionRoot::State(env.vm.block_store().current_state_root()),
        None,
    )
    .unwrap();
    let consensus_version = CurrentNetwork::transaction_fee_version(env.height()).unwrap();
    let (cost, _) = execution_cost(env.vm.process(), &execution, consensus_version).unwrap();
    let fee = env.vm.authorize_fee_public(key, cost, 0, execution.to_execution_id().unwrap(), rng).unwrap();
    let fee = env.vm.execute_fee_authorization(fee, None, rng).unwrap();
    assert!(fee.signature().is_some());
    Transaction::from_execution(execution, Some(fee)).unwrap()
}

/// Returns a proven `credits.aleo/transfer_public` of 1 microcredit from validator `index` to
/// itself, with the default public fee: signed once the tip is in the proof switch version, and
/// proved before.
fn proven_transfer(env: &Env, index: usize, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
    let address = env.address(index).to_string();
    env.credits(&env.keys[index], "transfer_public", &[address, "1u64".to_string()], rng)
}

/// Returns a `fee_public` of `amount` microcredits from validator `index`, with a proof, for the
/// deployment or execution with the ID `id`.
fn proved_fee(
    env: &Env,
    index: usize,
    amount: u64,
    id: Field<CurrentNetwork>,
    rng: &mut TestRng,
) -> Fee<CurrentNetwork> {
    let fee = env.vm.authorize_fee_public(&env.keys[index], amount, 0, id, rng).unwrap();
    let fee = crate::vm::test_helpers::prove_fee_authorization(&env.vm, fee, rng).unwrap();
    assert!(fee.proof().is_some() && !fee.is_fee_private());
    fee
}

/// Returns a signed `transfer_public` of 1 microcredit from validator `index` to itself.
fn signed_transfer(env: &Env, index: usize, salt: u8, rng: &mut TestRng) -> Transaction<CurrentNetwork> {
    let call = CreditsCall::TransferPublic { recipient: env.address(index), amount: 1 };
    signed_execution(env, &env.keys[index], &call, salt, rng)
}

/// Returns the confirmed form of `transaction` in `block`.
fn confirmed_of<'a>(
    block: &'a Block<CurrentNetwork>,
    transaction: &Transaction<CurrentNetwork>,
) -> &'a ConfirmedTransaction<CurrentNetwork> {
    test_deployment_freeze::confirmed(block, transaction)
}

/// Asserts that every permutation of `transactions` gives each transaction the outcome `expected`
/// names for it, in a block built but not added.
fn assert_outcomes_in_every_order(
    env: &Env,
    transactions: &[Transaction<CurrentNetwork>],
    expected: &[&str],
    rng: &mut TestRng,
) {
    for order in transactions.iter().zip_eq(expected).permutations(transactions.len()) {
        let ordered: Vec<_> = order.iter().map(|(transaction, _)| (*transaction).clone()).collect();
        let (block, _) = env.next_block(&ordered, rng);
        for (transaction, expected) in &order {
            assert_eq!(outcome(&block, transaction), **expected, "{} in block {}", transaction.id(), block.height());
        }
    }
}

/// Returns the block at `height` in the ledger of `env`.
fn block_at(env: &Env, height: u32) -> Block<CurrentNetwork> {
    let block_store = env.vm.block_store();
    let hash = block_store.get_block_hash(height).unwrap().unwrap();
    block_store.get_block(&hash).unwrap().unwrap()
}

/// Returns the checksum of the committed finalize state of `env`, and its state root.
fn committed_state(env: &Env) -> (Field<CurrentNetwork>, <CurrentNetwork as Network>::StateRoot) {
    (env.vm.finalize_store().get_checksum_confirmed().unwrap(), env.vm.block_store().current_state_root())
}

/// Returns an env on the storage of `env`, as after a node restart: the VM of `env` is dropped, and a
/// new VM is built on its storage. With `rocks`, the database is closed and opened again from its
/// directory. The memory storage has no directory, so the new VM takes the storage itself.
fn restart(env: Env) -> Env {
    let Env { vm, keys } = env;
    #[cfg(feature = "rocks")]
    let store = {
        let storage_mode = vm.store.storage_mode().clone();
        drop(vm);
        ConsensusStore::<CurrentNetwork, LedgerType>::open(storage_mode).unwrap()
    };
    #[cfg(not(feature = "rocks"))]
    let store = {
        let store = vm.store.clone();
        drop(vm);
        store
    };
    Env { vm: VM::from(store).unwrap(), keys }
}

#[test]
fn test_proof_switch_version_is_test_height_28() {
    // The test heights below assume V25 at 28, and that votes start with signed executions.
    assert_eq!(PROOF_SWITCH_CONSENSUS_VERSION, ConsensusVersion::V25);
    assert_eq!(PROOF_SWITCH_CONSENSUS_VERSION, SIGNED_EXECUTION_CONSENSUS_VERSION);
    assert_eq!(activation_height(), 28);
    assert_eq!(first_signed_fee_height(), 29);
    assert_eq!(ProofSystem::Varuna.control_key(), 1);
    assert_eq!(key_1u8().to_string(), "1u8");
}

/// A disable passes at the threshold and fails one microcredit below. A stale nonce, an expired
/// vote, the wrong network, a non-member, a duplicate member, a bad signature, an enable while
/// enabled and a disable while disabled are rejected with the fee charged. A vote with more than
/// `MAX_PROTOCOL_VOTE_ENTRIES` entries cannot be signed.
#[test]
#[ignore = "slow"]
fn test_proof_switch_vote_threshold_and_failures() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    assert_eq!(switch_value(&env), None);
    assert_eq!(switch_nonce(&env), 0);
    let submitter = env.address(0);

    // The failing votes, in one block. Every one is rejected and charged, and nothing changes.
    let good = disable(&env);
    let outsider = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let outsider_entry = (Address::try_from(&outsider).unwrap(), sign_literal(&outsider, &good.literal(), rng));
    let mut with_outsider = entries(&env, &QUORUM, &good, rng);
    with_outsider.push(outsider_entry);
    let mut duplicate = entries(&env, &[0, 1, 2, 0], &good, rng);
    duplicate.truncate(4);
    let mut bad_signature = entries(&env, &QUORUM, &good, rng);
    bad_signature[2].1 = sign_literal(&env.keys[3], &good.literal(), rng);
    let mut other_message = entries(&env, &QUORUM, &good, rng);
    other_message[2].1 = sign_literal(&env.keys[2], &ProofSwitchVote { nonce: 1, ..good }.literal(), rng);
    let reserved = ProofSwitchVote { action: 3, ..good };
    let failing = [
        submit(&env, &SHORT, good, 1, rng),
        submit(&env, &QUORUM, ProofSwitchVote { nonce: 1, ..good }, 2, rng),
        submit(&env, &QUORUM, ProofSwitchVote { expires: env.height() + 1, ..good }, 3, rng),
        submit(&env, &QUORUM, ProofSwitchVote { network_id: CurrentNetwork::ID + 1, ..good }, 4, rng),
        submit_entries(&env, 0, good, with_outsider, 5, rng),
        submit_entries(&env, 0, good, duplicate, 6, rng),
        submit_entries(&env, 0, good, bad_signature, 7, rng),
        submit_entries(&env, 0, good, other_message, 8, rng),
        submit(&env, &QUORUM, enable(&env), 9, rng),
        submit(&env, &QUORUM, reserved, 10, rng),
        submit(&env, &[], good, 11, rng),
    ];
    let fees: u64 = failing.iter().map(|transaction| *transaction.fee_amount().unwrap()).sum();
    let balance_before = env.public_balance(submitter);
    // The read-only tally refuses each of them, as finalize does.
    for (index, transaction) in failing.iter().enumerate() {
        assert!(!would_pass(&env, transaction), "vote {index}");
    }
    let block = env.add_block(&failing, rng);
    assert_eq!(block.height(), first_signed_fee_height());
    for (index, transaction) in failing.iter().enumerate() {
        assert_eq!(outcome(&block, transaction), "rejected", "vote {index}");
        let confirmed = confirmed_of(&block, transaction);
        assert!(matches!(confirmed, ConfirmedTransaction::RejectedBuiltin(..)));
        let store = env.vm.block_store();
        assert!(store.contains_rejected_or_aborted_transaction_id(&transaction.id()).unwrap());
        assert_eq!(store.get_transaction(&transaction.id()).unwrap().as_ref(), Some(transaction));
        assert_eq!(store.get_unconfirmed_transaction(&transaction.id()).unwrap().as_ref(), Some(transaction));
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
    assert_eq!(switch_value(&env), None);
    assert_eq!(switch_nonce(&env), 0);
    assert!(!env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());

    // Sixty-five entries cannot be signed: the encoding holds at most sixty-four.
    let mut too_many = entries(&env, &QUORUM, &good, rng);
    while too_many.len() <= MAX_PROTOCOL_VOTE_ENTRIES {
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        too_many.push((Address::try_from(&key).unwrap(), sign_literal(&key, &good.literal(), rng)));
    }
    assert!(ProtocolVote::new_legacy(good, too_many.clone()).is_err());
    let (id, signature) = too_many.pop().expect("The vote has one extra entry");
    let mut body = vote_body(&env, 0, ProtocolVote::new_legacy(good, too_many).unwrap(), 12);
    let BuiltinAction::ProtocolVote(vote) = &mut body.action;
    vote.entries.push((id.into(), console::account::AccountSignature::Old(signature)));
    assert!(SignedBuiltin::sign_legacy(body, &env.keys[0], rng).is_err());

    // The quorum passes, submitted by a validator who did not sign. The vote is in its last valid
    // block: it expires at the height after this one.
    let good = ProofSwitchVote { expires: env.height() + 2, ..good };
    let passing = submit_entries(&env, 3, good, entries(&env, &QUORUM, &good, rng), 13, rng);
    let fee = *passing.fee_amount().unwrap();
    let balance_before = env.public_balance(env.address(3));
    assert!(would_pass(&env, &passing));
    let block = env.add_block(std::slice::from_ref(&passing), rng);
    assert_eq!(outcome(&block, &passing), "accepted");
    assert!(!would_pass(&env, &passing));
    let confirmed = confirmed_of(&block, &passing);
    assert!(matches!(confirmed, ConfirmedTransaction::AcceptedBuiltin(0, _, _)));
    assert_eq!(confirmed.num_finalize(), 3);
    assert_eq!(env.public_balance(env.address(3)), balance_before - fee);
    let passed_at = block.height();
    let window = FreezeWindow { start: passed_at + 1, end: u32::MAX };
    assert_eq!(switch_value(&env), Some(window));
    assert_eq!(switch_nonce(&env), 1);
    assert!(!env.vm.are_proofs_disabled_at(passed_at).unwrap());
    assert!(env.vm.are_proofs_disabled_at(passed_at + 1).unwrap());
    assert_eq!(env.vm.proof_switch_policy_at(ProofSystem::Varuna, passed_at + 1).unwrap(), Some(window));
    assert_deployment_freeze_untouched(&env, None, 0);

    // The same signatures cannot pass again, and a disable while disabled is rejected.
    let good = ProofSwitchVote { expires: env.height() + 1_000, ..good };
    let replay = submit_entries(&env, 0, good, entries(&env, &QUORUM, &good, rng), 14, rng);
    let again = submit(&env, &QUORUM, disable(&env), 15, rng);
    assert!(!would_pass(&env, &replay));
    assert!(!would_pass(&env, &again));
    let block = env.add_block(&[replay.clone(), again.clone()], rng);
    assert_eq!(outcome(&block, &replay), "rejected");
    assert_eq!(outcome(&block, &again), "rejected");
    assert_eq!(switch_value(&env), Some(window));
    assert_eq!(switch_nonce(&env), 1);
}

/// The rule end to end: a vote, a transfer and an execution in one block in every order; from the
/// next block, an execution with a signed fee is rejected and charged without its proof being
/// checked, one with a private fee or a proof `fee_public` is aborted and not charged, a deployment
/// is frozen and charged, and a signed transfer is accepted; `check_speculate` and `add_next_block` refuse a block that accepts an
/// execution or rejects one with a proof fee; an enable restores executions and deployments from the next block.
#[test]
#[ignore = "slow"]
fn test_proof_switch_consensus_rule() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let credits = ProgramID::<CurrentNetwork>::credits();
    let credits_edition = env.vm.process().get_latest_edition_for_program(&credits);

    // Block 29: a proven execution, a signed transfer, a private
    // credits record for validator 1, and the disable vote. Every order accepts them all, as the
    // rule reads committed state.
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let transfer = signed_transfer(&env, 2, 1, rng);
    let execution = proven_transfer(&env, 3, rng);
    assert_outcomes_in_every_order(&env, &[vote.clone(), transfer.clone(), execution.clone()], &["accepted"; 3], rng);
    let to_private = env.transfer_to_private(1, rng);
    let to_private_2 = env.transfer_to_private(2, rng);
    let block = env
        .add_block(&[vote.clone(), transfer.clone(), execution.clone(), to_private.clone(), to_private_2.clone()], rng);
    let passed_at = block.height();
    assert_eq!(passed_at, first_signed_fee_height());
    for transaction in [&vote, &transfer, &execution, &to_private, &to_private_2] {
        assert_eq!(outcome(&block, transaction), "accepted");
    }
    let record = env.private_credits(1, &to_private);
    let record_2 = env.private_credits(2, &to_private_2);
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: passed_at + 1, end: u32::MAX }));
    for (height, disabled) in [(passed_at - 1, false), (passed_at, false), (passed_at + 1, true), (passed_at + 2, true)]
    {
        assert_eq!(env.vm.are_proofs_disabled_at(height).unwrap(), disabled, "height {height}");
    }

    // Block 30, the first disabled block. An execution with a signed fee and no proof is rejected,
    // with its fee charged: the proof is never checked. A signed transfer is accepted. A
    // deployment is frozen and charged. An execution with a private fee or a proof `fee_public` is
    // aborted.
    let unproven = unproven_transfer(&env, 3, rng);
    assert!(env.vm.check_transaction(&unproven, None, rng).is_err());
    let transfer = signed_transfer(&env, 2, 2, rng);
    let deployment = env.deploy(0, "proof_switch_frozen", rng);
    let address = env.address(1).to_string();
    let private_fee = env
        .vm
        .execute(
            &env.keys[1],
            ("credits.aleo", "transfer_public"),
            [Value::<CurrentNetwork>::from_str(&address).unwrap(), Value::from_str("1u64").unwrap()].iter(),
            Some(record),
            0,
            None,
            rng,
        )
        .unwrap();
    assert!(private_fee.fee_transition().unwrap().is_fee_private());
    // A deployment with a private fee is aborted too: its fee cannot be charged without a proof.
    let private_fee_deployment =
        env.vm.deploy(&env.keys[2], &small_program("proof_switch_private_fee"), Some(record_2), 0, None, rng).unwrap();
    assert!(private_fee_deployment.fee_transition().unwrap().is_fee_private());
    let consensus_version = CurrentNetwork::CONSENSUS_VERSION(env.height() + 1).unwrap();
    assert!(env.vm.check_frozen_deployment_cheap(&private_fee_deployment, consensus_version, false).is_ok());
    let error =
        env.vm.check_frozen_deployment_cheap(&private_fee_deployment, consensus_version, true).unwrap_err().to_string();
    assert!(error.contains("not a signature while proofs are disabled"), "{error}");
    let error = env.vm.check_disabled_execution_cheap(&private_fee, consensus_version).unwrap_err().to_string();
    assert!(error.contains("not a signature while proofs are disabled"), "{error}");
    // An execution with a proof `fee_public`, which stays valid while proofs are enabled, is aborted
    // too: its fee proof is never checked, so its payer is not charged.
    let proof_fee_execution = {
        let execution = proven_transfer(&env, 1, rng).execution().unwrap().clone();
        let fee = proved_fee(&env, 1, 10_000, execution.to_execution_id().unwrap(), rng);
        Transaction::from_execution(execution, Some(fee)).unwrap()
    };
    let error = env.vm.check_disabled_execution_cheap(&proof_fee_execution, consensus_version).unwrap_err().to_string();
    assert!(error.contains("not a signature while proofs are disabled"), "{error}");
    let payer_before = env.public_balance(env.address(3));
    let deployer_before = env.public_balance(env.address(0));
    let proof_fee_payer_before = env.public_balance(env.address(1));
    let candidates = [
        unproven.clone(),
        transfer.clone(),
        deployment.clone(),
        private_fee.clone(),
        private_fee_deployment.clone(),
        proof_fee_execution.clone(),
    ];
    let (block, state) = env.next_block(&candidates, rng);
    assert_eq!(block.height(), passed_at + 1);
    assert_eq!(outcome(&block, &unproven), "rejected");
    assert_eq!(outcome(&block, &transfer), "accepted");
    assert_eq!(outcome(&block, &deployment), "rejected");
    assert_eq!(outcome(&block, &private_fee), "aborted");
    assert_eq!(outcome(&block, &private_fee_deployment), "aborted");
    assert_eq!(outcome(&block, &proof_fee_execution), "aborted");
    // The rejected execution and the rejected deployment carry their signed fees.
    for transaction in [&unproven, &deployment] {
        let Transaction::Fee(_, fee) = confirmed_of(&block, transaction).transaction() else {
            panic!("A rejected transaction is confirmed as its fee")
        };
        assert!(fee.signature().is_some() && fee.proof().is_none());
    }
    let rejected = confirmed_of(&block, &unproven);
    assert!(matches!(rejected, ConfirmedTransaction::RejectedExecute(..)));
    assert_eq!(rejected.to_rejected_id().unwrap(), Some(unproven.execution().unwrap().to_execution_id().unwrap()));
    // A block that accepts the execution is refused before its proof would be checked.
    let fee_operations = rejected.finalize_operations().clone();
    let forged = ConfirmedTransaction::accepted_execute(0, unproven.clone(), fee_operations.clone()).unwrap();
    for error in assert_block_refused(&env, vec![forged], rng) {
        assert!(error.contains("accepts execution") && error.contains("while proofs are disabled"), "{error}");
    }
    // A block that rejects an execution with a proof fee is refused before the fee proof would be checked.
    let proof_fee = proved_fee(&env, 3, 10_000, unproven.execution().unwrap().to_execution_id().unwrap(), rng);
    let forged = ConfirmedTransaction::rejected_execute(
        0,
        Transaction::from_fee(proof_fee).unwrap(),
        Rejected::new_execution(unproven.execution().unwrap().clone()),
        fee_operations,
    )
    .unwrap();
    for error in assert_block_refused(&env, vec![forged], rng) {
        assert!(error.contains("not a signature while proofs are disabled"), "{error}");
    }
    // The block checker accepts the builder's block.
    let block = env.add_built_block((block, state), rng);
    let rejected = confirmed_of(&block, &unproven);
    assert_eq!(env.public_balance(env.address(3)), payer_before - *unproven.fee_amount().unwrap());
    assert_eq!(env.public_balance(env.address(0)), deployer_before - *deployment.fee_amount().unwrap());
    assert_eq!(env.public_balance(env.address(1)), proof_fee_payer_before);
    assert!(!env.vm.contains_program(&ProgramID::from_str("proof_switch_frozen.aleo").unwrap()));
    assert_eq!(
        env.vm.finalize_store().get_rejected_reason(&rejected.id()).unwrap(),
        Some(RejectedReason::VM(
            Some((credits, credits_edition)),
            Some(Identifier::from_str("transfer_public").unwrap())
        ))
    );
    assert_deployment_freeze_untouched(&env, None, 0);

    // Block 31: an enable vote, a transfer and a proven execution in every order. The execution is
    // rejected in this block whatever its position, because the rule reads committed state.
    let enable_vote = submit(&env, &QUORUM, enable(&env), 3, rng);
    let transfer = signed_transfer(&env, 2, 3, rng);
    let execution = proven_transfer(&env, 3, rng);
    assert_outcomes_in_every_order(
        &env,
        &[enable_vote.clone(), transfer.clone(), execution.clone()],
        &["accepted", "accepted", "rejected"],
        rng,
    );
    let block = env.add_block(&[execution.clone(), enable_vote.clone(), transfer.clone()], rng);
    assert_eq!(block.height(), passed_at + 2);
    assert_eq!(outcome(&block, &enable_vote), "accepted");
    assert_eq!(outcome(&block, &execution), "rejected");
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(switch_nonce(&env), 2);
    assert!(!env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
    assert_eq!(env.vm.proof_switch_policy_at(ProofSystem::Varuna, env.height() + 1).unwrap(), None);

    // Block 32: executions and deployments are accepted again; an enable while enabled is rejected.
    let execution = proven_transfer(&env, 3, rng);
    let deployment = env.deploy(0, "proof_switch_thawed", rng);
    let again = submit(&env, &QUORUM, enable(&env), 4, rng);
    let block = env.add_block(&[execution.clone(), deployment.clone(), again.clone()], rng);
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(outcome(&block, &deployment), "accepted");
    assert_eq!(outcome(&block, &again), "rejected");
    assert_eq!(switch_nonce(&env), 2);
    assert!(env.vm.contains_program(&ProgramID::from_str("proof_switch_thawed.aleo").unwrap()));
    assert_deployment_freeze_untouched(&env, None, 0);
}

/// An ARC-48 deployment freeze and the proof switch coexist, in both orders: a disable during a
/// freeze, and a freeze during a disable. An enable leaves the freeze in force; the freeze's
/// expiry leaves the disable in force. Neither control touches the other's keys.
#[test]
#[ignore = "slow"]
fn test_proof_switch_and_deployment_freeze_coexist() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let start = env.height() + 1;

    // A deployment freeze is in force from block 29 to block 33; a disable passes in block 29.
    env.write_freeze(start, start + 4);
    let freeze = FreezeWindow { start, end: start + 4 };
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let deployment = env.deploy(0, "proof_switch_coexist_a", rng);
    let block = env.add_block(&[vote.clone(), deployment.clone()], rng);
    assert_eq!(outcome(&block, &vote), "accepted");
    assert_eq!(outcome(&block, &deployment), "rejected");
    assert_deployment_freeze_untouched(&env, Some(freeze), 0);
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: start + 1, end: u32::MAX }));

    // Block 30: both in force. Block 31: an enable passes; the deployment freeze still rejects deployments.
    let execution = unproven_transfer(&env, 3, rng);
    let deployment = env.deploy(1, "proof_switch_coexist_b", rng);
    let block = env.add_block(&[execution.clone(), deployment.clone()], rng);
    assert_eq!(outcome(&block, &execution), "rejected");
    assert_eq!(outcome(&block, &deployment), "rejected");
    let enable_vote = submit(&env, &QUORUM, enable(&env), 2, rng);
    env.add_block(std::slice::from_ref(&enable_vote), rng);
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: 0, end: 0 }));
    let execution = proven_transfer(&env, 3, rng);
    let deployment = env.deploy(2, "proof_switch_coexist_c", rng);
    let block = env.add_block(&[execution.clone(), deployment.clone()], rng);
    assert_eq!(block.height(), start + 3);
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(outcome(&block, &deployment), "rejected");
    assert_deployment_freeze_untouched(&env, Some(freeze), 0);

    // Block 33: the deployment freeze has expired; a disable passes again. Block 34: a deployment
    // freeze is written during the disable; both are in force. The disable outlives a freeze that
    // expires in block 36.
    let vote = submit(&env, &QUORUM, disable(&env), 3, rng);
    let deployment = env.deploy(3, "proof_switch_coexist_d", rng);
    let block = env.add_block(&[vote.clone(), deployment.clone()], rng);
    assert_eq!(block.height(), start + 4);
    assert_eq!(outcome(&block, &deployment), "accepted");
    assert_eq!(switch_nonce(&env), 3);
    write_window(&env, DEPLOYMENT_FREEZE_KEY, FreezeWindow { start: start + 5, end: start + 7 });
    for _ in 0..3 {
        let execution = unproven_transfer(&env, 3, rng);
        let deployment = env.deploy(0, &format!("proof_switch_coexist_{}", env.height()), rng);
        let block = env.add_block(&[execution.clone(), deployment.clone()], rng);
        assert_eq!(outcome(&block, &execution), "rejected", "block {}", block.height());
        assert_eq!(outcome(&block, &deployment), "rejected", "block {}", block.height());
    }
    assert_eq!(env.height(), start + 7);
    assert!(!env.vm.is_deployment_frozen_at(env.height() + 1).unwrap());
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
    assert_deployment_freeze_untouched(&env, Some(FreezeWindow { start: start + 5, end: start + 7 }), 0);
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: start + 5, end: u32::MAX }));
}

/// Before the proof switch version, a vote built-in is refused and aborted, and a switch value in
/// the mappings is not read. The first block of the version enforces the switch: an execution made
/// before the version pays a proof fee, as a signed fee is not accepted yet, so it is aborted. The
/// second block rejects and charges an execution with a signed fee, and accepts a vote.
#[test]
#[ignore = "slow"]
fn test_proof_switch_activation() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);

    // The block before the version accepts an execution, and refuses and aborts a vote. It is the
    // first block of the deployment freeze version, which creates the mappings of the switch.
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let error = env.vm.check_transaction(&vote, None, rng).unwrap_err().to_string();
    assert!(error.contains("inactive"), "{error}");
    let execution = proven_transfer(&env, 3, rng);
    let block = env.add_block(&[vote.clone(), execution.clone()], rng);
    assert_eq!(block.height(), activation_height() - 1);
    assert_eq!(outcome(&block, &vote), "aborted");
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(switch_nonce(&env), 0);

    // A switch written into the mappings before the version is ignored until the version starts.
    write_window(&env, ProofSystem::Varuna.control_key(), FreezeWindow { start: 0, end: u32::MAX });
    assert!(!env.vm.are_proofs_disabled_at(activation_height() - 1).unwrap());
    assert!(env.vm.are_proofs_disabled_at(activation_height()).unwrap());
    assert_eq!(env.vm.proof_switch(ProofSystem::Varuna, activation_height() - 1).unwrap(), None);

    // The first block of the version enforces the written switch. An execution made at this tip
    // pays a proof fee, which cannot be charged while proofs are disabled, so it is aborted and its
    // payer keeps the fee.
    let execution = proven_transfer(&env, 3, rng);
    assert!(execution.fee_transition().unwrap().proof().is_some());
    let payer_before = env.public_balance(env.address(3));
    let block = env.add_block(std::slice::from_ref(&execution), rng);
    assert_eq!(block.height(), activation_height());
    assert_eq!(outcome(&block, &execution), "aborted");
    assert_eq!(env.public_balance(env.address(3)), payer_before);

    // The second block still enforces it. An execution made at this tip pays a signed fee, so it is
    // rejected and charged. The vote, which carries no proof, is accepted. It is an enable, as
    // proofs are disabled; it clears the written switch from the next block.
    let enable_vote = submit(&env, &QUORUM, enable(&env), 2, rng);
    let execution = proven_transfer(&env, 3, rng);
    assert!(execution.fee_transition().unwrap().signature().is_some());
    let block = env.add_block(&[execution.clone(), enable_vote.clone()], rng);
    assert_eq!(block.height(), first_signed_fee_height());
    assert_eq!(outcome(&block, &execution), "rejected");
    assert_eq!(outcome(&block, &enable_vote), "accepted");
    assert_eq!(env.public_balance(env.address(3)), payer_before - *execution.fee_amount().unwrap());
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(switch_nonce(&env), 1);
    let execution = proven_transfer(&env, 3, rng);
    let block = env.add_block(std::slice::from_ref(&execution), rng);
    assert_eq!(outcome(&block, &execution), "accepted");
}

/// A `protocol_vote` built-in starts with signed executions. Before the version, a vote and a
/// signed `transfer_public` are refused and aborted, and a block that confirms the vote is
/// refused. The first block of the version accepts both,
/// in either order, and a disable passed in it is in force from the second block. There, an
/// execution with a signed fee is rejected and charged, and one with a proof fee is aborted.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_starts_with_the_signed_execution_version() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);
    let next_height = env.height() + 1;
    assert!(CurrentNetwork::CONSENSUS_VERSION(next_height).unwrap() < PROOF_SWITCH_CONSENSUS_VERSION);

    // Before the version, `check_transaction` refuses the vote and the transfer, the vote would not
    // pass, and the block aborts both.
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let transfer = signed_transfer(&env, 2, 1, rng);
    let error = env.vm.check_transaction(&vote, None, rng).unwrap_err().to_string();
    assert!(error.contains("Built-in 'protocol_vote' transactions are inactive"), "{error}");
    assert!(env.vm.check_transaction(&transfer, None, rng).is_err());
    assert!(!would_pass(&env, &vote));
    // A block that accepts the vote, and a block that rejects it, are refused.
    let execution = proven_transfer(&env, 3, rng);
    let (block, _) = env.next_block(std::slice::from_ref(&execution), rng);
    let operation = confirmed_of(&block, &execution).finalize_operations()[0];
    let accepted = ConfirmedTransaction::accepted_builtin(0, vote.clone(), vec![operation; 3]).unwrap();
    let rejected = ConfirmedTransaction::rejected_builtin(0, vote.clone(), vec![operation]).unwrap();
    for forged in [accepted, rejected] {
        let [_, add_error] = assert_block_refused(&env, vec![forged], rng);
        assert!(add_error.contains("Built-in 'protocol_vote' transactions are inactive"), "{add_error}");
    }
    let block = env.add_block(&[vote.clone(), transfer.clone()], rng);
    assert_eq!(block.height(), next_height);
    assert_eq!(outcome(&block, &vote), "aborted");
    assert_eq!(outcome(&block, &transfer), "aborted");
    assert_eq!(switch_value(&env), None);
    assert_eq!(switch_nonce(&env), 0);

    // The first block of the version accepts a vote and a transfer, in either order.
    let vote = submit(&env, &QUORUM, disable(&env), 2, rng);
    let transfer = signed_transfer(&env, 2, 2, rng);
    env.vm.check_transaction(&vote, None, rng).unwrap();
    env.vm.check_transaction(&transfer, None, rng).unwrap();
    assert!(would_pass(&env, &vote));
    assert_outcomes_in_every_order(&env, &[vote.clone(), transfer.clone()], &["accepted"; 2], rng);
    // An execution made at this tip pays a proof fee. It is accepted beside the vote, as the disable
    // is not in force yet.
    let execution = proven_transfer(&env, 3, rng);
    assert!(execution.fee_transition().unwrap().proof().is_some());
    let block = env.add_block(&[vote.clone(), transfer.clone(), execution.clone()], rng);
    assert_eq!(block.height(), activation_height());
    for transaction in [&vote, &transfer, &execution] {
        assert_eq!(outcome(&block, transaction), "accepted");
    }
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: activation_height() + 1, end: u32::MAX }));
    assert_eq!(switch_nonce(&env), 1);
    assert!(!env.vm.are_proofs_disabled_at(activation_height()).unwrap());
    assert!(env.vm.are_proofs_disabled_at(activation_height() + 1).unwrap());

    // The second block is the first disabled one, and the first that accepts a signed fee. An
    // execution with a signed fee is rejected and charged; one with a proof fee is aborted.
    let signed = unproven_transfer(&env, 3, rng);
    let proved = {
        let execution = proven_transfer(&env, 0, rng).execution().unwrap().clone();
        let fee = proved_fee(&env, 0, 10_000, execution.to_execution_id().unwrap(), rng);
        Transaction::from_execution(execution, Some(fee)).unwrap()
    };
    let (signed_payer_before, proved_payer_before) =
        (env.public_balance(env.address(3)), env.public_balance(env.address(0)));
    let block = env.add_block(&[signed.clone(), proved.clone()], rng);
    assert_eq!(block.height(), first_signed_fee_height());
    assert_eq!(outcome(&block, &signed), "rejected");
    assert_eq!(outcome(&block, &proved), "aborted");
    assert_eq!(env.public_balance(env.address(3)), signed_payer_before - *signed.fee_amount().unwrap());
    assert_eq!(env.public_balance(env.address(0)), proved_payer_before);
}

/// The restrictions list does not apply to a protocol vote. A restriction on `aleo_protocol_controls.aleo`
/// leaves a vote alone, while a restriction on `credits.aleo/transfer_public` refuses a signed transfer.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_ignores_restrictions() {
    let rng = &mut TestRng::default();
    let mut env = env_at_activation(rng);
    let restrictions = format!(
        r#"{{
            "restrictions_id": "0field",
            "programs": {{ "{PROTOCOL_CONTROLS_PROGRAM_ID}": {{ "RangeFrom": 0 }} }},
            "functions": {{
                "{PROTOCOL_CONTROLS_PROGRAM_ID}/protocol_vote": {{ "RangeFrom": 0 }},
                "credits.aleo/transfer_public": {{ "RangeFrom": 0 }}
            }},
            "arguments": {{}}
        }}"#
    );
    env.vm.restrictions = Restrictions::from_str(&restrictions).unwrap();
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let transfer = signed_transfer(&env, 2, 1, rng);
    env.vm.check_transaction(&vote, None, rng).unwrap();
    let error = env.vm.check_transaction(&transfer, None, rng).unwrap_err().to_string();
    assert!(error.contains("restriction"), "{error}");
    let block = env.add_block(&[vote.clone(), transfer.clone()], rng);
    assert_eq!(outcome(&block, &vote), "accepted");
    assert_eq!(outcome(&block, &transfer), "aborted");
    assert_eq!(switch_nonce(&env), 1);
}

/// A vote names one proof system, and reads and writes the keys of that system only. Key `0u8`, the
/// deployment freeze, and key `2u8`, which is the key of no proof system, hold a window that is in
/// force and a nonce that is not the vote's. A `varuna` vote passes on `nonce[1u8]`, changes
/// `freeze[1u8]` and `nonce[1u8]`, and leaves the other keys as they were. The window under key
/// `2u8` disables nothing.
#[test]
#[ignore = "slow"]
fn test_proof_switch_vote_touches_its_system_key_only() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let varuna = ProofSystem::Varuna;
    assert_eq!(varuna.control_key(), 1);
    assert!(ProofSystem::from_control_key(2).is_err());
    let count = |mapping: &str| {
        let program_id = protocol_controls_program_id::<CurrentNetwork>();
        env.vm.finalize_store().get_mapping_confirmed(program_id, Identifier::from_str(mapping).unwrap()).unwrap().len()
    };

    // The other keys hold a nonce of their own. Key `2u8` holds a window that is in force for ever.
    // Key `0u8` holds a deployment freeze that has ended, so that deployments are not frozen.
    let height = env.height();
    write_control(&env, DEPLOYMENT_FREEZE_KEY, FreezeWindow { start: 1, end: height }, 5);
    write_control(&env, 2, FreezeWindow { start: 0, end: u32::MAX }, 9);
    let others = [read_control(&env, DEPLOYMENT_FREEZE_KEY), read_control(&env, 2)];
    assert!(others.iter().all(|(freeze, nonce)| freeze.is_some() && nonce.is_some()));
    assert_eq!(read_control(&env, 1), (None, None));
    assert_eq!((count(FREEZE_MAPPING), count(NONCE_MAPPING)), (2, 2));

    // The window under key `2u8` is not the switch of `varuna`.
    assert_eq!(env.vm.proof_switch(varuna, height + 1).unwrap(), None);
    assert!(!env.vm.are_proofs_disabled_at(height + 1).unwrap());

    // A disable of `varuna` on nonce 0 passes: the tally reads `nonce[1u8]`, which is absent. A vote
    // on the nonce of key `0u8` or of key `2u8` is on a stale nonce.
    let good = disable(&env);
    assert_eq!((good.system, good.nonce), (varuna, 0));
    let vote = submit(&env, &QUORUM, good, 1, rng);
    let on_nonce_5 = submit(&env, &QUORUM, ProofSwitchVote { nonce: 5, ..good }, 2, rng);
    let on_nonce_9 = submit(&env, &QUORUM, ProofSwitchVote { nonce: 9, ..good }, 3, rng);
    let execution = proven_transfer(&env, 3, rng);
    assert!(would_pass(&env, &vote));
    assert!(!would_pass(&env, &on_nonce_5));
    assert!(!would_pass(&env, &on_nonce_9));
    let block = env.add_block(&[on_nonce_5.clone(), on_nonce_9.clone(), execution.clone(), vote.clone()], rng);
    assert_eq!(outcome(&block, &on_nonce_5), "rejected");
    assert_eq!(outcome(&block, &on_nonce_9), "rejected");
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(outcome(&block, &vote), "accepted");
    assert_eq!(confirmed_of(&block, &vote).num_finalize(), 3);
    let window = FreezeWindow { start: block.height() + 1, end: u32::MAX };
    assert_eq!(switch_value(&env), Some(window));
    assert_eq!(switch_nonce(&env), 1);
    assert_eq!(env.vm.proof_switch(varuna, block.height() + 1).unwrap(), Some(window));
    assert!(env.vm.are_proofs_disabled_at(block.height() + 1).unwrap());
    assert_eq!([read_control(&env, DEPLOYMENT_FREEZE_KEY), read_control(&env, 2)], others);
    assert_eq!((count(FREEZE_MAPPING), count(NONCE_MAPPING)), (3, 3));

    // An enable of `varuna` on nonce 1 passes, and the other keys are as they were.
    let enable_vote = submit(&env, &QUORUM, enable(&env), 4, rng);
    let execution = proven_transfer(&env, 3, rng);
    let block = env.add_block(&[enable_vote.clone(), execution.clone()], rng);
    assert_eq!(outcome(&block, &enable_vote), "accepted");
    assert_eq!(outcome(&block, &execution), "rejected");
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(switch_nonce(&env), 2);
    assert!(!env.vm.are_proofs_disabled_at(block.height() + 1).unwrap());
    assert_eq!([read_control(&env, DEPLOYMENT_FREEZE_KEY), read_control(&env, 2)], others);
    assert_eq!((count(FREEZE_MAPPING), count(NONCE_MAPPING)), (3, 3));
    assert_eq!(env.nonce(), 5);
}

/// Two votes in one block are tallied in order: the second sees the nonce and the switch state the
/// first wrote. The consensus rule still reads committed state, so the block's executions do not
/// depend on the votes beside them.
#[test]
#[ignore = "slow"]
fn test_proof_switch_votes_in_one_block_are_ordered() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);

    // Block 29: a disable on nonce 0, a second disable on nonce 0, an enable on nonce 1, and a
    // disable on nonce 2. The second is a replay of the first's signatures under another salt.
    let disable_0 = disable(&env);
    let enable_1 = ProofSwitchVote { nonce: 1, ..enable(&env) };
    let disable_2 = ProofSwitchVote { nonce: 2, ..disable_0 };
    let signatures = entries(&env, &QUORUM, &disable_0, rng);
    let first = submit_entries(&env, 0, disable_0, signatures.clone(), 1, rng);
    let replay = submit_entries(&env, 1, disable_0, signatures, 2, rng);
    let second = submit(&env, &QUORUM, enable_1, 3, rng);
    let third = submit(&env, &QUORUM, disable_2, 4, rng);
    let block = env.add_block(&[first.clone(), replay.clone(), second.clone(), third.clone()], rng);
    assert_eq!(block.height(), first_signed_fee_height());
    assert_eq!(outcome(&block, &first), "accepted");
    assert_eq!(outcome(&block, &replay), "rejected");
    assert_eq!(outcome(&block, &second), "accepted");
    assert_eq!(outcome(&block, &third), "accepted");
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: block.height() + 1, end: u32::MAX }));
    assert_eq!(switch_nonce(&env), 3);

    // Block 30: the order decides. An enable on nonce 4 ahead of the disable's enable on nonce 3 is
    // on a nonce that is not yet current; behind it, a disable on nonce 4 passes.
    let enable_3 = enable(&env);
    let disable_4 = ProofSwitchVote { nonce: 4, ..disable(&env) };
    let early = submit(&env, &QUORUM, disable_4, 5, rng);
    let middle = submit(&env, &QUORUM, enable_3, 6, rng);
    let late = submit(&env, &QUORUM, disable_4, 7, rng);
    let execution = proven_transfer(&env, 3, rng);
    let block = env.add_block(&[early.clone(), middle.clone(), execution.clone(), late.clone()], rng);
    assert_eq!(outcome(&block, &early), "rejected");
    assert_eq!(outcome(&block, &middle), "accepted");
    assert_eq!(outcome(&block, &late), "accepted");
    // Proofs were disabled when the block started, so the execution after the enable is rejected.
    assert_eq!(outcome(&block, &execution), "rejected");
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: block.height() + 1, end: u32::MAX }));
    assert_eq!(switch_nonce(&env), 5);

    // The disable is indefinite: with no further vote, proofs stay disabled.
    env.advance_to(env.height() + 5, rng);
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
    assert!(env.vm.are_proofs_disabled_at(u32::MAX - 1).unwrap());
    let execution = proven_transfer(&env, 3, rng);
    let block = env.add_block(std::slice::from_ref(&execution), rng);
    assert_eq!(outcome(&block, &execution), "rejected");
}

/// `check_protocol_vote` answers for a block height from the committed state at the tip, and
/// writes nothing. It agrees with finalize on a vote that is the first to pass in its block; a vote
/// behind a passing vote is tallied by finalize on the state that vote wrote.
#[test]
#[ignore = "slow"]
fn test_check_protocol_vote_reads_committed_state() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let next_height = env.height() + 1;
    assert_eq!(next_height, first_signed_fee_height());

    let disable_0 = ProofSwitchVote { expires: next_height + 2, ..disable(&env) };
    let enable_1 = ProofSwitchVote { nonce: 1, ..enable(&env) };
    let first = submit(&env, &QUORUM, disable_0, 1, rng);
    let second = submit(&env, &QUORUM, enable_1, 2, rng);
    let short = submit(&env, &SHORT, disable_0, 3, rng);
    let state_before = committed_state(&env);

    // No vote passes before the proof switch version. From it, the vote passes until it expires.
    let check = |transaction: &Transaction<CurrentNetwork>, height: u32| {
        env.vm.check_protocol_vote(transaction.protocol_vote().unwrap(), height).unwrap()
    };
    assert!(!check(&first, activation_height() - 1));
    assert!(check(&first, activation_height()));
    assert!(check(&first, next_height));
    assert!(check(&first, next_height + 1));
    assert!(!check(&first, next_height + 2));
    assert!(!check(&short, next_height));
    // The enable is on the nonce that the disable writes, which is not the committed nonce.
    assert!(!check(&second, next_height));
    assert_eq!(committed_state(&env), state_before);
    assert_eq!(switch_nonce(&env), 0);

    // Finalize tallies the enable on the state the disable wrote in the same block, and accepts both.
    let block = env.add_block(&[short.clone(), first.clone(), second.clone()], rng);
    assert_eq!(outcome(&block, &short), "rejected");
    assert_eq!(outcome(&block, &first), "accepted");
    assert_eq!(outcome(&block, &second), "accepted");
    assert_eq!(switch_nonce(&env), 2);

    // Both votes are now on a stale nonce. A disable on the committed nonce passes.
    assert!(!would_pass(&env, &first));
    assert!(!would_pass(&env, &second));
    let third = submit(&env, &QUORUM, disable(&env), 4, rng);
    let fourth = submit(&env, &QUORUM, enable(&env), 5, rng);
    assert!(would_pass(&env, &third));
    assert!(!would_pass(&env, &fourth));
    let block = env.add_block(&[fourth.clone(), third.clone()], rng);
    assert_eq!(outcome(&block, &fourth), "rejected");
    assert_eq!(outcome(&block, &third), "accepted");

    // Proofs are disabled: an enable passes, and a second disable does not.
    let fifth = submit(&env, &QUORUM, enable(&env), 6, rng);
    let sixth = submit(&env, &QUORUM, disable(&env), 7, rng);
    assert!(would_pass(&env, &fifth));
    assert!(!would_pass(&env, &sixth));
    let block = env.add_block(&[sixth.clone(), fifth.clone()], rng);
    assert_eq!(outcome(&block, &sixth), "rejected");
    assert_eq!(outcome(&block, &fifth), "accepted");
}

/// The compute spend of a protocol vote grows with its entries, and a vote with the most entries is
/// within the transaction spend limit. A vote transaction is priced by its action.
#[test]
fn test_protocol_vote_compute_spend() {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load().unwrap();
    let consensus_version = PROOF_SWITCH_CONSENSUS_VERSION;
    let limit = consensus_config_value_by_version!(CurrentNetwork, TRANSACTION_SPEND_LIMIT, consensus_version).unwrap();

    let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let message = ProofSwitchVote {
        network_id: CurrentNetwork::ID,
        system: ProofSystem::Varuna,
        action: ProofSwitchVote::ACTION_DISABLE,
        nonce: 0,
        expires: 100,
    };
    let entry = (Address::try_from(&key).unwrap(), sign_literal(&key, &message.literal(), rng));
    // The compute charge in the minimum base fee is the spend.
    let spend = |entries: usize| {
        let vote = ProtocolVote::new_legacy(message, vec![entry; entries]).unwrap();
        let action = BuiltinAction::ProtocolVote(Box::new(vote));
        let spend = builtin_compute_spend_in_microcredits(&action);
        assert_eq!(action.compute_charge(), spend);
        spend
    };
    assert_eq!(spend(0), PROTOCOL_VOTE_SPEND[0]);
    assert_eq!(spend(1), PROTOCOL_VOTE_SPEND[1]);
    assert_eq!(spend(40), PROTOCOL_VOTE_SPEND[2]);
    assert_eq!(spend(MAX_PROTOCOL_VOTE_ENTRIES), PROTOCOL_VOTE_SPEND[3]);
    assert!(spend(MAX_PROTOCOL_VOTE_ENTRIES) <= limit);

    // The spend of the transaction is the spend of its action.
    let vote = ProtocolVote::new_legacy(message, vec![entry; 40]).unwrap();
    let body = BuiltinBody::new(
        Field::<CurrentNetwork>::rand(rng).into(),
        Field::<CurrentNetwork>::rand(rng).into(),
        100,
        0,
        [0; 32],
        entry.0,
        BuiltinAction::ProtocolVote(Box::new(vote)),
    )
    .unwrap();
    let transaction = Transaction::from_builtin(SignedBuiltin::sign_legacy(body, &key, rng).unwrap()).unwrap();
    assert_eq!(
        transaction_compute_spend_in_microcredits(&process, &transaction, consensus_version).unwrap(),
        PROTOCOL_VOTE_SPEND[2]
    );
}

/// The tally uses the committee in committed state, and the stake at the time of the tally, not of
/// the signatures. Validators 0, 1 and 3 sign, one microcredit short. A delegator bonds to validator
/// 3. In the block of the bond the vote still falls short, although it follows the bond. In the next
/// block the same signatures pass, and those of validators 0, 1 and 2 miss the higher threshold.
#[test]
#[ignore = "slow"]
fn test_proof_switch_vote_tallies_committed_committee() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);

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
    assert_eq!(block.height(), first_signed_fee_height());
    assert_eq!(outcome(&block, &fund), "accepted");

    let vote = disable(&env);
    let short = entries(&env, &SHORT, &vote, rng);
    let bond = env.credits(
        &delegator,
        "bond_public",
        &[env.address(3).to_string(), delegator_address.to_string(), format!("{amount}u64")],
        rng,
    );
    let same_block = submit_entries(&env, 0, vote, short.clone(), 1, rng);
    let block = env.add_block(&[bond.clone(), same_block.clone()], rng);
    assert_eq!(outcome(&block, &bond), "accepted");
    assert_eq!(outcome(&block, &same_block), "rejected");
    assert_eq!(switch_nonce(&env), 0);

    let old_quorum = submit(&env, &QUORUM, vote, 2, rng);
    let next_block = submit_entries(&env, 0, vote, short, 3, rng);
    let block = env.add_block(&[old_quorum.clone(), next_block.clone()], rng);
    assert_eq!(outcome(&block, &old_quorum), "rejected");
    assert_eq!(outcome(&block, &next_block), "accepted");
    assert_eq!(switch_nonce(&env), 1);
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
}

/// A vote with no entries and a vote that lists a signer twice are rejected with the fee charged,
/// and their tally builds no committee. The votes of one block that reach the committee share one
/// build in each of speculation, `check_speculate` and `add_next_block`.
#[test]
#[ignore = "slow"]
fn test_protocol_votes_build_the_committee_once_per_block() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let builds = || env.vm.protocol_vote_committee_builds.load(std::sync::atomic::Ordering::Relaxed);
    let submitter = env.address(0);
    let good = disable(&env);

    // Block 29: neither the read-only tally nor finalize builds the committee for these votes.
    let empty = submit(&env, &[], good, 1, rng);
    let repeated = submit(&env, &[0, 1, 2, 0], good, 2, rng);
    let fees = *empty.fee_amount().unwrap() + *repeated.fee_amount().unwrap();
    let balance_before = env.public_balance(submitter);
    let start = builds();
    assert!(!would_pass(&env, &empty));
    assert!(!would_pass(&env, &repeated));
    assert_eq!(builds(), start);
    let block = env.add_block(&[empty.clone(), repeated.clone()], rng);
    assert_eq!(block.height(), first_signed_fee_height());
    assert_eq!(builds(), start);
    for transaction in [&empty, &repeated] {
        assert_eq!(outcome(&block, transaction), "rejected");
        assert!(matches!(confirmed_of(&block, transaction), ConfirmedTransaction::RejectedBuiltin(..)));
    }
    assert_eq!(env.public_balance(submitter), balance_before - fees);
    assert_eq!(switch_nonce(&env), 0);

    // Block 30: two votes short of the threshold, then the quorum. Each pass over the block builds
    // the committee once.
    let short_1 = submit(&env, &SHORT, good, 3, rng);
    let short_2 = submit(&env, &SHORT, good, 4, rng);
    let quorum = submit(&env, &QUORUM, good, 5, rng);
    let built = env.next_block(&[short_1.clone(), short_2.clone(), quorum.clone()], rng);
    assert_eq!(builds(), start + 1);
    let block = env.add_built_block(built, rng);
    assert_eq!(builds(), start + 3);
    assert_eq!(outcome(&block, &short_1), "rejected");
    assert_eq!(outcome(&block, &short_2), "rejected");
    assert_eq!(outcome(&block, &quorum), "accepted");
    assert_eq!(switch_nonce(&env), 1);
}

/// With proofs enabled, an execution that fails in finalize and a deployment of a program that is
/// deployed earlier in the block are rejected, and their confirmed forms carry the signed fee. The
/// block passes `check_speculate`, and the confirmed forms round-trip through bytes and JSON.
#[test]
#[ignore = "slow"]
fn test_rejected_transactions_carry_signed_fee() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    env.advance_to(first_signed_fee_height(), rng);

    // A transfer of more than the balance fails in finalize.
    let overdraft =
        env.credits(&env.keys[3], "transfer_public", &[env.address(2).to_string(), format!("{}u64", u64::MAX)], rng);
    // Two deployments of one program from different payers: the second is rejected.
    let program = small_program("proof_switch_signed_fee");
    let first = env.vm.deploy(&env.keys[0], &program, None, 0, None, rng).unwrap();
    let second = env.vm.deploy(&env.keys[1], &program, None, 0, None, rng).unwrap();
    let balances_before = [1, 3].map(|index| env.public_balance(env.address(index)));
    let block = env.add_block(&[overdraft.clone(), first.clone(), second.clone()], rng);
    assert_eq!(outcome(&block, &overdraft), "rejected");
    assert_eq!(outcome(&block, &first), "accepted");
    assert_eq!(outcome(&block, &second), "rejected");
    assert!(matches!(confirmed_of(&block, &overdraft), ConfirmedTransaction::RejectedExecute(..)));
    assert!(matches!(confirmed_of(&block, &second), ConfirmedTransaction::RejectedDeploy(..)));
    for transaction in [&overdraft, &second] {
        let confirmed = confirmed_of(&block, transaction);
        let Transaction::Fee(_, fee) = confirmed.transaction() else {
            panic!("A rejected transaction is confirmed as its fee")
        };
        assert!(fee.signature().is_some() && fee.proof().is_none());
        assert_eq!(
            ConfirmedTransaction::<CurrentNetwork>::from_bytes_le(&confirmed.to_bytes_le().unwrap()).unwrap(),
            *confirmed
        );
        let json = serde_json::to_string(confirmed).unwrap();
        assert_eq!(serde_json::from_str::<ConfirmedTransaction<CurrentNetwork>>(&json).unwrap(), *confirmed);
    }
    let balances_after = [1, 3].map(|index| env.public_balance(env.address(index)));
    assert_eq!(balances_after[0], balances_before[0] - *second.fee_amount().unwrap());
    assert_eq!(balances_after[1], balances_before[1] - *overdraft.fee_amount().unwrap());
}

/// A restart keeps the switch. After a disable passes, a VM built again on the same storage reads
/// the same `freeze[1u8]` and `nonce[1u8]`, still rejects and charges an execution, and accepts
/// an enable. After a second restart, executions are accepted again.
#[test]
#[ignore = "slow"]
fn test_proof_switch_survives_restart() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);

    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let block = env.add_block(std::slice::from_ref(&vote), rng);
    assert_eq!(outcome(&block, &vote), "accepted");
    let height = block.height();
    let window = FreezeWindow { start: height + 1, end: u32::MAX };
    assert_eq!(switch_value(&env), Some(window));
    let state = committed_state(&env);

    // The restarted VM holds the same state, and proofs are disabled in its next block.
    let env = restart(env);
    assert_eq!(env.height(), height);
    assert_eq!(committed_state(&env), state);
    assert_eq!(switch_value(&env), Some(window));
    assert_eq!(switch_nonce(&env), 1);
    assert!(env.vm.are_proofs_disabled_at(height + 1).unwrap());
    assert_eq!(env.vm.proof_switch_policy_at(ProofSystem::Varuna, height + 1).unwrap(), Some(window));

    // It rejects and charges an execution, and accepts a signed transfer.
    let execution = proven_transfer(&env, 3, rng);
    let transfer = signed_transfer(&env, 2, 1, rng);
    let balance_before = env.public_balance(env.address(3));
    let block = env.add_block(&[execution.clone(), transfer.clone()], rng);
    assert_eq!(block.height(), height + 1);
    assert_eq!(outcome(&block, &execution), "rejected");
    assert!(matches!(confirmed_of(&block, &execution), ConfirmedTransaction::RejectedExecute(..)));
    assert_eq!(outcome(&block, &transfer), "accepted");
    assert_eq!(env.public_balance(env.address(3)), balance_before - *execution.fee_amount().unwrap());
    assert_eq!(switch_value(&env), Some(window));
    assert_eq!(switch_nonce(&env), 1);

    // An enable passes on the restarted VM, and a second restart keeps it.
    let enable_vote = submit(&env, &QUORUM, enable(&env), 2, rng);
    let block = env.add_block(std::slice::from_ref(&enable_vote), rng);
    assert_eq!(outcome(&block, &enable_vote), "accepted");
    let state = committed_state(&env);
    let env = restart(env);
    assert_eq!(committed_state(&env), state);
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(switch_nonce(&env), 2);
    assert!(!env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
    let execution = proven_transfer(&env, 3, rng);
    let block = env.add_block(std::slice::from_ref(&execution), rng);
    assert_eq!(outcome(&block, &execution), "accepted");
}

/// A new VM that is given the blocks of a chain from genesis reproduces the chain. The chain holds a
/// disable, an execution and a deployment that are rejected and charged, a signed transfer while
/// proofs are disabled, an enable, and an execution and a deployment after it. Every block passes
/// `check_speculate` on the new VM with the finalize root of its header, and leaves the new VM
/// with the finalize state and the state root that the first VM had after that block.
#[test]
#[ignore = "slow"]
fn test_proof_switch_replay_from_genesis() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    // The committed state after each block, from the last block before the version.
    let first_recorded = env.height();
    let mut states = vec![committed_state(&env)];

    // Block 29: an execution and the disable.
    let execution = proven_transfer(&env, 3, rng);
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let block = env.add_block(&[execution.clone(), vote.clone()], rng);
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(outcome(&block, &vote), "accepted");
    states.push(committed_state(&env));

    // Block 30: an execution without a proof and a deployment are rejected and charged; a signed
    // transfer is accepted.
    let unproven = unproven_transfer(&env, 3, rng);
    let frozen = env.deploy(0, "proof_switch_replay_a", rng);
    let transfer = signed_transfer(&env, 2, 1, rng);
    let block = env.add_block(&[unproven.clone(), frozen.clone(), transfer.clone()], rng);
    assert_eq!(outcome(&block, &unproven), "rejected");
    assert_eq!(outcome(&block, &frozen), "rejected");
    assert_eq!(outcome(&block, &transfer), "accepted");
    let rejected_id = confirmed_of(&block, &unproven).id();
    states.push(committed_state(&env));

    // Block 31: the enable, and an execution that is still rejected.
    let enable_vote = submit(&env, &QUORUM, enable(&env), 2, rng);
    let late = proven_transfer(&env, 3, rng);
    let block = env.add_block(&[enable_vote.clone(), late.clone()], rng);
    assert_eq!(outcome(&block, &enable_vote), "accepted");
    assert_eq!(outcome(&block, &late), "rejected");
    states.push(committed_state(&env));

    // Block 32: an execution and a deployment are accepted.
    let execution = proven_transfer(&env, 3, rng);
    let thawed = env.deploy(0, "proof_switch_replay_b", rng);
    let block = env.add_block(&[execution.clone(), thawed.clone()], rng);
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(outcome(&block, &thawed), "accepted");
    states.push(committed_state(&env));

    // Replay every block on a new VM that holds only the genesis block.
    let replica = Env::new(rng);
    assert_eq!(replica.height(), 0);
    assert_eq!(block_at(&replica, 0).hash(), block_at(&env, 0).hash());
    for height in 1..=env.height() {
        let block = block_at(&env, height);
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
        assert_eq!(
            block.transactions().to_finalize_root(operations).unwrap(),
            block.header().finalize_root(),
            "block {height}"
        );
        replica.vm.add_next_block(&block).unwrap();
        if height >= first_recorded {
            assert_eq!(committed_state(&replica), states[(height - first_recorded) as usize], "block {height}");
        }
    }
    assert_eq!(replica.height(), env.height());
    assert_eq!(states.len(), (env.height() - first_recorded + 1) as usize);

    // The new VM ends with the switch enabled on nonce 2, the rejection reason, and the program.
    assert_eq!(switch_value(&replica), Some(FreezeWindow { start: 0, end: 0 }));
    assert_eq!(switch_nonce(&replica), 2);
    assert!(!replica.vm.are_proofs_disabled_at(replica.height() + 1).unwrap());
    let reason = env.vm.finalize_store().get_rejected_reason(&rejected_id).unwrap();
    assert!(reason.is_some());
    assert_eq!(replica.vm.finalize_store().get_rejected_reason(&rejected_id).unwrap(), reason);
    assert!(!replica.vm.contains_program(&ProgramID::from_str("proof_switch_replay_a.aleo").unwrap()));
    assert!(replica.vm.contains_program(&ProgramID::from_str("proof_switch_replay_b.aleo").unwrap()));
    for index in 0..env.keys.len() {
        assert_eq!(replica.public_balance(env.address(index)), env.public_balance(env.address(index)));
    }
}

/// The committee changes between the signatures and the tally. All four validators sign a disable.
/// Then validator 4 joins and validator 3 leaves. A vote that lists validator 3 is rejected, as it
/// lists a non-member. The signatures of validators 1 and 2 count for their own stake only, which
/// is short of the threshold. Those of validators 0, 1 and 2 pass: validator 4, which joined
/// after the signatures, is not needed.
#[test]
#[ignore = "slow"]
fn test_proof_switch_vote_committee_changes_after_signing() {
    let rng = &mut TestRng::default();
    let mut env = env_at_activation(rng);
    let m = MIN_VALIDATOR_STAKE;
    let in_committee = |env: &Env, address: Address<CurrentNetwork>| {
        env.mapping("credits.aleo", "committee", Plaintext::from(Literal::from(address))).is_some()
    };

    // The four validators sign while they are the committee, with stakes M+1, M+1, 2M+1 and 2M.
    let vote = disable(&env);
    let signed = entries(&env, &[0, 1, 2, 3], &vote, rng);
    let pick = |members: &[usize]| members.iter().map(|index| signed[*index]).collect::<Vec<_>>();

    // Blocks 29 and 30: validator 4 joins with a stake of M.
    env.keys.push(PrivateKey::new(rng).unwrap());
    let newcomer = env.address(4);
    let fund =
        env.credits(&env.keys[1], "transfer_public", &[newcomer.to_string(), format!("{}u64", m + 10_000_000)], rng);
    let block = env.add_block(std::slice::from_ref(&fund), rng);
    assert_eq!(outcome(&block, &fund), "accepted");
    let withdrawal = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
    let join = env.credits(
        &env.keys[4],
        "bond_validator",
        &[withdrawal.to_string(), format!("{m}u64"), "0u8".to_string()],
        rng,
    );
    let block = env.add_block(std::slice::from_ref(&join), rng);
    assert_eq!(outcome(&block, &join), "accepted");
    assert!(in_committee(&env, newcomer));

    // While validator 3 is a member, the signatures of validators 1, 2 and 3 pass: 5M+2 of 7M+3.
    let with_validator_3 = submit_entries(&env, 0, vote, pick(&[1, 2, 3]), 1, rng);
    let (block, _) = env.next_block(std::slice::from_ref(&with_validator_3), rng);
    assert_eq!(outcome(&block, &with_validator_3), "accepted");

    // Block 31: validator 3 unbonds its whole stake and leaves. The committee holds 5M+3.
    let leave = env.credits(&env.keys[3], "unbond_public", &[env.address(3).to_string(), format!("{}u64", 2 * m)], rng);
    let block = env.add_block(std::slice::from_ref(&leave), rng);
    assert_eq!(outcome(&block, &leave), "accepted");
    assert!(!in_committee(&env, env.address(3)));
    let threshold = (5 * m + 3) * 2 / 3 + 1;
    assert!(3 * m + 2 < threshold && threshold <= 4 * m + 3);

    // Block 32. Every list with validator 3 fails, although the members in the first hold the
    // threshold without it. Validators 1 and 2 hold 3M+2, below the threshold. Validators 0, 1
    // and 2 hold 4M+3 and pass.
    let all_signers = submit_entries(&env, 0, vote, pick(&[0, 1, 2, 3]), 2, rng);
    let with_validator_3 = submit_entries(&env, 0, vote, pick(&[1, 2, 3]), 3, rng);
    let without_validator_3 = submit_entries(&env, 0, vote, pick(&[1, 2]), 4, rng);
    let members = submit_entries(&env, 0, vote, pick(&[0, 1, 2]), 5, rng);
    let votes = [all_signers, with_validator_3, without_validator_3, members];
    let fees: u64 = votes.iter().map(|transaction| *transaction.fee_amount().unwrap()).sum();
    let balance_before = env.public_balance(env.address(0));
    let block = env.add_block(&votes, rng);
    for (index, transaction) in votes.iter().enumerate().take(3) {
        assert_eq!(outcome(&block, transaction), "rejected", "vote {index}");
        assert!(matches!(confirmed_of(&block, transaction), ConfirmedTransaction::RejectedBuiltin(..)));
    }
    assert_eq!(outcome(&block, &votes[3]), "accepted");
    assert_eq!(env.public_balance(env.address(0)), balance_before - fees);
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: block.height() + 1, end: u32::MAX }));
    assert_eq!(switch_nonce(&env), 1);
}

/// The first block of the proof switch version writes no state of its own. It creates no mapping,
/// it has no ratified finalize operation, and an empty first block leaves the finalize state as it
/// was. The first block of the deployment freeze version, which initializes two mappings, shows
/// that the same reads detect such a write; it is the block before the proof switch version, and
/// it aborts a vote. A vote in the second block of the version writes two values and creates no
/// mapping.
#[test]
#[ignore = "slow"]
fn test_proof_switch_activation_block_changes_no_state() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    let programs = [ProgramID::<CurrentNetwork>::credits(), protocol_controls_program_id()];
    let mapping_names =
        |env: &Env| programs.map(|program| env.vm.finalize_store().get_mapping_names_confirmed(&program).unwrap());
    // The finalize operations that the next block holds beside those of its transactions.
    let ratified_operations = |env: &Env, rng: &mut TestRng| {
        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        env.vm.speculate(env.next_state(), time_since_last_block, None, vec![], &None.into(), [].iter(), rng).unwrap().3
    };

    // The first block of the deployment freeze version initializes the two mappings of the program.
    // It is the block before the proof switch version, and it aborts a vote.
    let freeze_activation = CurrentNetwork::CONSENSUS_HEIGHT(DEPLOYMENT_FREEZE_CONSENSUS_VERSION).unwrap();
    assert_eq!(freeze_activation, activation_height() - 1);
    env.advance_to(freeze_activation - 1, rng);
    let names_before = mapping_names(&env);
    let operations = ratified_operations(&env, rng);
    assert_eq!(operations.len(), 2);
    assert!(operations.iter().all(|operation| matches!(operation, FinalizeOperation::InitializeMapping(..))));
    let early = submit(&env, &QUORUM, disable(&env), 1, rng);
    let (block, _) = env.next_block(std::slice::from_ref(&early), rng);
    assert_eq!(block.height(), activation_height() - 1);
    assert_eq!(outcome(&block, &early), "aborted");
    env.advance_to(freeze_activation, rng);
    assert_ne!(mapping_names(&env), names_before);

    // The first block of the version has no ratified finalize operation, with or without a transaction.
    env.advance_to(activation_height() - 1, rng);
    let names_before = mapping_names(&env);
    let (checksum_before, _) = committed_state(&env);
    assert!(ratified_operations(&env, rng).is_empty());
    let transfer = signed_transfer(&env, 2, 1, rng);
    let (block, state) = env.next_block(std::slice::from_ref(&transfer), rng);
    assert_eq!(block.height(), activation_height());
    assert_eq!(outcome(&block, &transfer), "accepted");
    let operations = env
        .vm
        .check_speculate(
            state,
            CurrentNetwork::BLOCK_TIME as i64,
            block.ratifications(),
            block.solutions(),
            block.transactions(),
            rng,
        )
        .unwrap();
    assert!(operations.is_empty());

    // An empty first block changes neither the mappings nor any value, and its finalize root is
    // that of the empty block after it.
    let block = env.add_block(&[], rng);
    assert_eq!(block.height(), activation_height());
    let (next_block, _) = env.next_block(&[], rng);
    assert_eq!(block.header().finalize_root(), next_block.header().finalize_root());
    assert_eq!(mapping_names(&env), names_before);
    assert_eq!(committed_state(&env).0, checksum_before);
    assert_eq!(switch_value(&env), None);
    assert_eq!(switch_nonce(&env), 0);
    assert_eq!(env.vm.proof_switch(ProofSystem::Varuna, activation_height() + 1).unwrap(), None);
    assert!(!env.vm.are_proofs_disabled_at(activation_height() + 1).unwrap());

    // The second block of the version accepts a vote. The vote writes two values and creates no mapping.
    let vote = submit(&env, &QUORUM, disable(&env), 2, rng);
    let block = env.add_block(std::slice::from_ref(&vote), rng);
    assert_eq!(block.height(), activation_height() + 1);
    assert_eq!(outcome(&block, &vote), "accepted");
    assert_eq!(switch_nonce(&env), 1);
    assert_eq!(mapping_names(&env), names_before);
}

/// While proofs are disabled, `check_speculate` and `add_next_block` refuse a block that accepts a
/// deployment, and a block that rejects a deployment with a proof fee.
#[test]
#[ignore = "slow"]
fn test_proof_switch_refuses_forged_deployment() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let block = env.add_block(std::slice::from_ref(&vote), rng);
    assert_eq!(outcome(&block, &vote), "accepted");
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());

    // The builder rejects the deployment and charges its signed fee.
    let deployment = env.deploy(0, "proof_switch_forged", rng);
    let (block, _) = env.next_block(std::slice::from_ref(&deployment), rng);
    let rejected = confirmed_of(&block, &deployment);
    assert!(matches!(rejected, ConfirmedTransaction::RejectedDeploy(..)));
    let fee_operations = rejected.finalize_operations().clone();

    // A block that accepts the deployment is refused.
    let forged = ConfirmedTransaction::accepted_deploy(0, deployment.clone(), fee_operations.clone()).unwrap();
    let [check_error, add_error] = assert_block_refused(&env, vec![forged], rng);
    assert!(check_error.contains("accepts deployment"), "{check_error}");
    assert!(add_error.contains("accepts deployment") && add_error.contains("while proofs are disabled"), "{add_error}");

    // A block that rejects the deployment with a proof fee is refused.
    let (owner, inner) = (deployment.owner().unwrap(), deployment.deployment().unwrap());
    let proof_fee = proved_fee(&env, 0, *deployment.base_fee_amount().unwrap(), inner.to_deployment_id().unwrap(), rng);
    let forged = ConfirmedTransaction::rejected_deploy(
        0,
        Transaction::from_fee(proof_fee).unwrap(),
        Rejected::new_deployment(*owner, inner.clone()),
        fee_operations,
    )
    .unwrap();
    for error in assert_block_refused(&env, vec![forged], rng) {
        assert!(error.contains("not a signature while proofs are disabled"), "{error}");
    }
    assert!(!env.vm.contains_program(&ProgramID::from_str("proof_switch_forged.aleo").unwrap()));
}

/// The heights around a disable in block `h`, where block `h - 1` is in the proof switch version
/// too. A transfer of one microcredit is accepted in block `h - 1`, and in block `h` both before
/// and after the vote. In blocks `h + 1` and `h + 2` it is rejected: the payer pays the fee only,
/// and the recipient receives nothing.
#[test]
#[ignore = "slow"]
fn test_proof_switch_boundary_heights() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    env.advance_to(first_signed_fee_height(), rng);
    let (payer, recipient) = (env.address(3), env.address(2));
    let pay = |env: &Env, rng: &mut TestRng| {
        env.credits(&env.keys[3], "transfer_public", &[recipient.to_string(), "1u64".to_string()], rng)
    };
    let balances = |env: &Env| (env.public_balance(payer), env.public_balance(recipient));
    let fee = |transaction: &Transaction<CurrentNetwork>| *transaction.fee_amount().unwrap();

    // Block h - 1.
    let execution = pay(&env, rng);
    let (payer_before, recipient_before) = balances(&env);
    let block = env.add_block(std::slice::from_ref(&execution), rng);
    assert_eq!(outcome(&block, &execution), "accepted");
    assert_eq!(balances(&env), (payer_before - fee(&execution) - 1, recipient_before + 1));

    // Block h: an execution, the vote, and an execution.
    let before = pay(&env, rng);
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let after = pay(&env, rng);
    let (payer_before, recipient_before) = balances(&env);
    let block = env.add_block(&[before.clone(), vote.clone(), after.clone()], rng);
    let h = block.height();
    assert_eq!(h, first_signed_fee_height() + 2);
    for transaction in [&before, &vote, &after] {
        assert_eq!(outcome(&block, transaction), "accepted");
    }
    assert_eq!(balances(&env), (payer_before - fee(&before) - fee(&after) - 2, recipient_before + 2));
    let window = FreezeWindow { start: h + 1, end: u32::MAX };
    assert_eq!(switch_value(&env), Some(window));

    // Blocks h + 1 and h + 2.
    for height in [h + 1, h + 2] {
        let execution = pay(&env, rng);
        let (payer_before, recipient_before) = balances(&env);
        let block = env.add_block(std::slice::from_ref(&execution), rng);
        assert_eq!(block.height(), height);
        assert_eq!(outcome(&block, &execution), "rejected", "block {height}");
        assert!(matches!(confirmed_of(&block, &execution), ConfirmedTransaction::RejectedExecute(..)));
        assert_eq!(balances(&env), (payer_before - fee(&execution), recipient_before), "block {height}");
        assert_eq!(switch_value(&env), Some(window));
    }
}

/// While proofs are disabled, a staking function as an execution is rejected, and each signed
/// staking call is accepted. A validator that bonds with a signed execution is in the committee of the next
/// block, and its signature counts in the tally of a vote from then on.
#[test]
#[ignore = "slow"]
fn test_proof_switch_signed_staking_while_disabled() {
    /// The number of blocks between an unbond and the first block that accepts its claim.
    const UNBONDING_BLOCKS: u32 = 360;
    /// One credit, in microcredits.
    const CREDIT: u64 = 1_000_000;

    let rng = &mut TestRng::default();
    let mut env = env_at_activation(rng);
    let m = MIN_VALIDATOR_STAKE;
    env.keys.push(PrivateKey::new(rng).unwrap());
    let newcomer = env.address(4);
    let delegator_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let delegator = Address::try_from(&delegator_key).unwrap();
    let withdrawal = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();

    // Block 29: the quorum disables proofs, and signed transfers fund a new validator and a delegator.
    let vote = submit(&env, &QUORUM, disable(&env), 0, rng);
    let fund = |recipient, amount, salt, rng: &mut TestRng| {
        signed_execution(&env, &env.keys[1], &CreditsCall::TransferPublic { recipient, amount }, salt, rng)
    };
    let funds = [fund(newcomer, m + CREDIT, 1, rng), fund(delegator, MIN_DELEGATOR_STAKE + CREDIT, 2, rng)];
    let block = env.add_block(&[vote.clone(), funds[0].clone(), funds[1].clone()], rng);
    assert_eq!(block.height(), first_signed_fee_height());
    for transaction in [&vote, &funds[0], &funds[1]] {
        assert_eq!(outcome(&block, transaction), "accepted");
    }
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());

    // Block 30, with proofs disabled. An execution of a staking function is rejected. The new validator
    // bonds, the delegator bonds to validator 2 and unbonds, and validator 2 closes, all with signed executions.
    // An enable vote with the signature of the new validator fails: its bond is not committed yet.
    let execution = env.credits(&env.keys[0], "set_validator_state", &["false".to_string()], rng);
    let bond_validator = CreditsCall::BondValidator { withdrawal, amount: m, commission: 0 };
    let bond_public =
        CreditsCall::BondPublic { validator: env.address(2), withdrawal: delegator, amount: MIN_DELEGATOR_STAKE };
    let unbond_public = CreditsCall::UnbondPublic { staker: delegator, amount: MIN_DELEGATOR_STAKE };
    let staking = [
        signed_execution(&env, &env.keys[4], &bond_validator, 0, rng),
        signed_execution(&env, &delegator_key, &bond_public, 0, rng),
        signed_execution(&env, &env.keys[2], &CreditsCall::SetValidatorState { is_open: false }, 0, rng),
        signed_execution(&env, &delegator_key, &unbond_public, 0, rng),
    ];
    let with_newcomer = [0, 1, 3, 4];
    let too_early = submit(&env, &with_newcomer, enable(&env), 1, rng);
    let candidates = [std::slice::from_ref(&execution), &staking[..], std::slice::from_ref(&too_early)].concat();
    let block = env.add_block(&candidates, rng);
    let claim_height = block.height() + UNBONDING_BLOCKS;
    assert_eq!(outcome(&block, &execution), "rejected");
    for transaction in &staking {
        assert_eq!(outcome(&block, transaction), "accepted");
    }
    assert_eq!(outcome(&block, &too_early), "rejected");
    assert_eq!(entry(&env, "committee", env.address(0)), value("{ is_open: true, commission: 0u8 }"));
    assert_eq!(entry(&env, "committee", env.address(2)), value("{ is_open: false, commission: 0u8 }"));
    assert_eq!(entry(&env, "committee", newcomer), value("{ is_open: true, commission: 0u8 }"));
    assert_eq!(entry(&env, "bonded", newcomer), value(&format!("{{ validator: {newcomer}, microcredits: {m}u64 }}")));
    assert_eq!(entry(&env, "bonded", delegator), None);
    assert_eq!(
        entry(&env, "unbonding", delegator),
        value(&format!("{{ microcredits: {MIN_DELEGATOR_STAKE}u64, height: {claim_height}u32 }}"))
    );

    // Proofs stay disabled until the unbonding height. There, a signed execution claims for the delegator.
    // The committee holds 7M+3, so validators 0, 1 and 3, with 4M+2, miss the threshold, and pass
    // it with the M of the validator that bonded with a signed execution.
    env.advance_to(claim_height - 1, rng);
    assert!(env.vm.are_proofs_disabled_at(claim_height).unwrap());
    let threshold = (7 * m + 3) * 2 / 3 + 1;
    assert!(4 * m + 2 < threshold && threshold <= 5 * m + 2);
    let claim = signed_execution(&env, &env.keys[3], &CreditsCall::ClaimUnbondPublic { staker: delegator }, 0, rng);
    let short = submit(&env, &SHORT, enable(&env), 1, rng);
    let passing = submit(&env, &with_newcomer, enable(&env), 2, rng);
    assert!(!would_pass(&env, &short));
    assert!(would_pass(&env, &passing));
    let delegator_before = env.public_balance(delegator);
    let block = env.add_block(&[claim.clone(), short.clone(), passing.clone()], rng);
    assert_eq!(block.height(), claim_height);
    assert_eq!(outcome(&block, &claim), "accepted");
    assert_eq!(outcome(&block, &short), "rejected");
    assert_eq!(outcome(&block, &passing), "accepted");
    assert_eq!(env.public_balance(delegator), delegator_before + MIN_DELEGATOR_STAKE);
    assert_eq!(entry(&env, "unbonding", delegator), None);
    assert_eq!(switch_nonce(&env), 2);
    assert!(!env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
}

/// A block with a vote and a signed execution confirms each under its own variant: a vote that passes and a
/// vote that fails as an accepted and a rejected built-in transaction, and the transfer as an accepted signed
/// execution. Block storage returns each transaction as it was confirmed.
#[test]
#[ignore = "slow"]
fn test_vote_and_signed_execution_confirm_under_their_own_variants() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);

    let passing = submit(&env, &QUORUM, disable(&env), 1, rng);
    let failing = submit(&env, &SHORT, disable(&env), 2, rng);
    let transfer = signed_transfer(&env, 2, 1, rng);
    // The transaction variant follows the version byte.
    assert_eq!(passing.to_bytes_le().unwrap()[..2], [1, 3]);
    assert_eq!(failing.to_bytes_le().unwrap()[..2], [1, 3]);
    assert_eq!(transfer.to_bytes_le().unwrap()[..2], [1, 4]);

    let block = env.add_block(&[transfer.clone(), failing.clone(), passing.clone()], rng);
    assert_eq!(block.height(), first_signed_fee_height());
    assert!(matches!(confirmed_of(&block, &passing), ConfirmedTransaction::AcceptedBuiltin(..)));
    assert!(matches!(confirmed_of(&block, &failing), ConfirmedTransaction::RejectedBuiltin(..)));
    assert!(matches!(confirmed_of(&block, &transfer), ConfirmedTransaction::AcceptedSignedExecution(..)));
    for (transaction, tag, num_finalize) in [(&passing, 4, 3), (&failing, 5, 1), (&transfer, 6, 3)] {
        let confirmed = confirmed_of(&block, transaction);
        assert_eq!(confirmed.to_bytes_le().unwrap()[0], tag);
        assert_eq!(confirmed.num_finalize(), num_finalize);
        assert_eq!(confirmed.transaction(), transaction);
    }
    assert_eq!(switch_value(&env), Some(FreezeWindow { start: block.height() + 1, end: u32::MAX }));

    // The stored block and its transactions read back as they were confirmed.
    let block_store = env.vm.block_store();
    assert_eq!(block_at(&env, block.height()), block);
    for transaction in [&passing, &failing, &transfer] {
        assert_eq!(block_store.get_transaction(&transaction.id()).unwrap().as_ref(), Some(transaction));
        let confirmed = block_store.get_confirmed_transaction(&transaction.id()).unwrap().unwrap();
        assert_eq!(&confirmed, confirmed_of(&block, transaction));
    }
}

/// A block that aborts the ID of a confirmed vote does not hide the block that confirms the vote. The ID of a
/// rejected vote is that of a rejected transaction while its block is stored. The ID of an accepted vote is
/// that of an aborted transaction only while a stored block aborts it.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_aborted_in_a_later_block_stays_readable() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let block_store = env.vm.block_store();
    let is_rejected_or_aborted = |transaction: &Transaction<CurrentNetwork>| {
        block_store.contains_rejected_or_aborted_transaction_id(&transaction.id()).unwrap()
    };

    let passing = submit(&env, &QUORUM, disable(&env), 1, rng);
    let failing = submit(&env, &SHORT, disable(&env), 2, rng);
    let block = env.add_block(&[failing.clone(), passing.clone()], rng);
    assert_eq!(outcome(&block, &passing), "accepted");
    assert_eq!(outcome(&block, &failing), "rejected");
    assert_eq!(confirmed_of(&block, &failing).to_unconfirmed_transaction_id().unwrap(), failing.id());
    assert!(!is_rejected_or_aborted(&passing));
    assert!(is_rejected_or_aborted(&failing));

    // A second inclusion of each vote is aborted. The stores still return each vote from the first block.
    let aborting_block = env.add_block(&[passing.clone(), failing.clone()], rng);
    for vote in [&passing, &failing] {
        assert_eq!(outcome(&aborting_block, vote), "aborted");
        assert_stored(&env, &block, vote);
        assert!(is_rejected_or_aborted(vote));
    }
    assert_block_read_from_storage(&env, &aborting_block, rng);
    assert_eq!(block_store.get_block(&block.hash()).unwrap(), Some(block.clone()));

    // Without the blocks after the first one, only the rejected vote has the ID of a rejected transaction.
    block_store.remove_last_n(env.height() - block.height()).unwrap();
    assert_eq!(env.height(), block.height());
    for vote in [&passing, &failing] {
        assert_stored(&env, &block, vote);
    }
    assert!(!is_rejected_or_aborted(&passing));
    assert!(is_rejected_or_aborted(&failing));
    // Without the first block, both IDs are unknown.
    block_store.remove_last_n(1).unwrap();
    for vote in [&passing, &failing] {
        assert!(!is_rejected_or_aborted(vote));
        assert!(!block_store.contains_transaction_id(&vote.id()).unwrap());
        assert_eq!(block_store.get_transaction(&vote.id()).unwrap(), None);
        assert_eq!(block_store.get_confirmed_transaction(&vote.id()).unwrap(), None);
        assert_eq!(block_store.find_block_hash(&vote.id()).unwrap(), None);
    }
}

/// The VM refuses a built-in transaction under another ID, one with the signature of another body, and one with
/// a signature of its body under the domain of a signed execution. A read that trusts the ID and the signature
/// returns each of them.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_with_a_wrong_id_signature_or_domain_refused() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let valid = submit(&env, &QUORUM, disable(&env), 1, rng);
    let second = submit(&env, &QUORUM, disable(&env), 2, rng);
    let third = submit(&env, &QUORUM, disable(&env), 3, rng);

    // A valid body and its signature under another ID.
    let other_id = Field::<CurrentNetwork>::rand(rng).into();
    let wrong_id = Transaction::Builtin(other_id, Box::new(valid.builtin().unwrap().clone()));
    // A body under its own ID, with the signature of another body.
    let mut signed = valid.builtin().unwrap().clone();
    signed.body = second.builtin().unwrap().body.clone();
    let wrong_signature = Transaction::Builtin(second.id(), Box::new(signed));
    assert_eq!(*wrong_signature.id(), wrong_signature.to_root().unwrap());
    // A body under its own ID, with a signature of the submitter over it under the domain of a signed
    // execution.
    let body = &third.builtin().unwrap().body;
    let unsigned = body.to_bytes_le().unwrap();
    let signature = Signature::sign_intent(&env.keys[0], IntentDomain::Execution, &unsigned, rng).unwrap();
    let wire = [
        &[1, 3][..],
        &third.id().to_bytes_le().unwrap(),
        &unsigned,
        &[0],
        &body.header.signer.legacy().unwrap().to_bytes_le().unwrap(),
        &signature.to_bytes_le().unwrap(),
    ]
    .concat();
    assert!(Transaction::<CurrentNetwork>::from_bytes_le(&wire).is_err());
    let wrong_domain = Transaction::<CurrentNetwork>::from_bytes_le_unchecked(&wire).unwrap();
    assert!(wrong_domain.is_builtin());
    assert_eq!(wrong_domain.id(), third.id());

    // Each case has a valid twin with the same body, and so with the same finalize operations.
    for (forged, twin, expected_error) in [
        (&wrong_id, &valid, "Incorrect signed transaction ID"),
        (&wrong_signature, &second, "Invalid legacy signed transaction signature"),
        (&wrong_domain, &third, "Invalid legacy signed transaction signature"),
    ] {
        // The checks at inclusion refuse it.
        let error = env.vm.check_transaction(forged, None, rng).unwrap_err().to_string();
        assert!(error.contains(expected_error), "{error}");
        // A block that lists it as accepted is refused, by `check_speculate` and by `add_next_block` alone.
        let (block, _) = env.next_block(std::slice::from_ref(twin), rng);
        assert_eq!(outcome(&block, twin), "accepted");
        let operations = confirmed_of(&block, twin).finalize_operations().clone();
        let confirmed = ConfirmedTransaction::accepted_builtin(0, forged.clone(), operations).unwrap();
        let [check_error, add_error] = assert_block_refused(&env, vec![confirmed], rng);
        assert!(check_error.contains(expected_error), "{check_error}");
        assert!(add_error.contains(expected_error), "{add_error}");
    }

    // Speculation aborts each of them, and the valid vote still passes.
    let block = env.add_block(&[wrong_id.clone(), wrong_signature.clone(), wrong_domain.clone(), valid.clone()], rng);
    for forged in [&wrong_id, &wrong_signature, &wrong_domain] {
        assert_eq!(outcome(&block, forged), "aborted");
    }
    assert_eq!(outcome(&block, &valid), "accepted");
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
}

/// Two signed variants of one vote body have one ID. A block confirms the vote once, and lists the other
/// candidates neither as confirmed nor as aborted: a block lists an ID once.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_duplicate_candidates_confirm_once() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let vote = disable(&env);
    let entries = entries(&env, &QUORUM, &vote, rng);
    let body = vote_body(&env, 0, ProtocolVote::new_legacy(vote, entries).unwrap(), 1);
    let sign = |rng: &mut TestRng| {
        Transaction::from_builtin(SignedBuiltin::sign_legacy(body.clone(), &env.keys[0], rng).unwrap()).unwrap()
    };
    let (first, second) = (sign(rng), sign(rng));
    assert_eq!(first.id(), second.id());
    assert_ne!(first, second);

    let balance_before = env.public_balance(env.address(0));
    let block = env.add_block(&[first.clone(), second.clone(), first.clone()], rng);
    assert_eq!(outcome(&block, &first), "accepted");
    assert_eq!(block.transactions().len(), 1);
    assert!(block.aborted_transaction_ids().is_empty());
    assert_eq!(confirmed_of(&block, &first).transaction(), &first);
    assert_eq!(switch_nonce(&env), 1);
    assert_eq!(env.public_balance(env.address(0)), balance_before - *first.fee_amount().unwrap());
}

/// A forgery under the ID of a vote, ahead of the vote in a block, does not take the ID: the vote is
/// accepted. See `assert_confirmed_behind_forgeries`.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_behind_forgeries_under_its_id_is_confirmed() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let other = submit(&env, &QUORUM, disable(&env), 2, rng);
    let balance_before = env.public_balance(env.address(0));

    let block = assert_confirmed_behind_forgeries(&env, &vote, &other, rng);
    assert_eq!(outcome(&block, &vote), "accepted");
    assert_eq!(switch_nonce(&env), 1);
    assert!(env.vm.are_proofs_disabled_at(env.height() + 1).unwrap());
    assert_eq!(env.public_balance(env.address(0)), balance_before - *vote.fee_amount().unwrap());

    // A vote whose tally fails is rejected and charged behind the forgeries, as it is alone: a disable
    // changes nothing while proofs are disabled.
    let rejected = submit(&env, &QUORUM, disable(&env), 3, rng);
    let other = submit(&env, &QUORUM, disable(&env), 4, rng);
    let balance_before = env.public_balance(env.address(0));
    let block = assert_confirmed_behind_forgeries(&env, &rejected, &other, rng);
    assert_eq!(outcome(&block, &rejected), "rejected");
    assert_eq!(switch_nonce(&env), 1);
    assert_eq!(env.public_balance(env.address(0)), balance_before - *rejected.fee_amount().unwrap());
}

/// Forgeries under the ID of a vote that no valid candidate follows: behind the vote they are
/// duplicates, and alone they use up the ID. See `assert_forgeries_without_a_valid_successor`. The
/// submitter then sends the vote again under another salt, which is another ID.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_forgeries_without_a_valid_successor() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    // An enable on the nonce that the disable leaves.
    let enable = message(&env, ProofSwitchVote::ACTION_ENABLE, 1, 1_000);
    let unsent = submit(&env, &QUORUM, enable, 2, rng);
    let other = submit(&env, &QUORUM, disable(&env), 3, rng);

    assert_forgeries_without_a_valid_successor(&env, &vote, &unsent, &other, "Duplicate built-in transaction ID", rng);
    assert_eq!(switch_nonce(&env), 1);

    let again = submit(&env, &QUORUM, enable, 4, rng);
    assert_ne!(again.id(), unsent.id());
    let block = env.add_block_and_replay(std::slice::from_ref(&again), rng);
    assert_eq!(outcome(&block, &again), "accepted");
    assert_eq!(switch_nonce(&env), 2);
}

/// Before the proof switch version, a vote and a forgery under its ID ahead of it are both aborted
/// as inactive.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_with_forgery_before_the_version_is_inactive() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);
    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let other = submit(&env, &QUORUM, disable(&env), 2, rng);
    assert_inactive_with_forgery(&env, &vote, &other, rng);
}

/// Before the proof switch version, speculation aborts a vote on its own, without the checks at inclusion,
/// and confirms nothing.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_before_the_version_is_aborted_by_speculation_alone() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);
    assert!(CurrentNetwork::CONSENSUS_VERSION(env.height() + 1).unwrap() < PROOF_SWITCH_CONSENSUS_VERSION);

    let vote = submit(&env, &QUORUM, disable(&env), 1, rng);
    let (_, confirmed, aborted) = speculate_with_spend_limit(&env, std::slice::from_ref(&vote), u64::MAX);
    assert!(confirmed.is_empty());
    assert_eq!(aborted.len(), 1);
    assert_eq!(aborted[0].0.id(), vote.id());
    assert!(aborted[0].1.contains("Built-in 'protocol_vote' transactions are inactive"), "{}", aborted[0].1);
}

/// A vote whose submitter cannot pay the fee from the speculative balance is aborted, and not rejected: the
/// fee of a rejected vote could not be charged. A block that lists such a vote as rejected is refused.
#[test]
#[ignore = "slow"]
fn test_protocol_vote_unpayable_fee_aborted() {
    let rng = &mut TestRng::default();
    let mut env = env_at_activation(rng);
    // The submitter is a new account, which holds the fee of one vote.
    env.keys.push(PrivateKey::new(rng).unwrap());
    let (submitter, payer) = (4, env.address(4));
    let vote = disable(&env);
    let fee = *submit_entries(&env, submitter, vote, entries(&env, &QUORUM, &vote, rng), 0, rng).fee_amount().unwrap();
    let funding =
        signed_execution(&env, &env.keys[0], &CreditsCall::TransferPublic { recipient: payer, amount: fee }, 0, rng);
    let block = env.add_block(std::slice::from_ref(&funding), rng);
    assert_eq!(outcome(&block, &funding), "accepted");
    assert_eq!(env.public_balance(payer), fee);

    // The confirmed balance of the submitter covers either fee, so the checks at inclusion accept both votes. In
    // the block, the first spends the balance, and the second cannot pay its fee: speculation aborts it.
    let vote = disable(&env);
    let first = submit_entries(&env, submitter, vote, entries(&env, &QUORUM, &vote, rng), 1, rng);
    let unpayable = submit_entries(&env, submitter, vote, entries(&env, &QUORUM, &vote, rng), 2, rng);
    assert_eq!(*first.fee_amount().unwrap(), fee);
    assert_eq!(*unpayable.fee_amount().unwrap(), fee);
    let candidates = [first.clone(), unpayable.clone()];
    for transaction in &candidates {
        env.vm.check_transaction(transaction, None, rng).unwrap();
    }
    let (_, confirmed, aborted) = speculate_with_spend_limit(&env, &candidates, u64::MAX);
    assert_eq!(confirmed.len(), 1);
    assert_eq!(aborted, vec![(unpayable.clone(), "Insufficient public balance for the built-in fee".to_string())]);
    let block = env.add_block(&candidates, rng);
    assert_eq!(outcome(&block, &first), "accepted");
    assert_eq!(outcome(&block, &unpayable), "aborted");
    assert_eq!(env.public_balance(payer), 0);
    assert_eq!(switch_nonce(&env), 1);

    // A block that lists an unpayable vote as rejected is refused, by `check_speculate` and by `add_next_block`.
    let fee_debit = confirmed_of(&block, &first).finalize_operations()[0];
    let vote = enable(&env);
    let unpayable = submit_entries(&env, submitter, vote, entries(&env, &QUORUM, &vote, rng), 3, rng);
    let rejected = ConfirmedTransaction::rejected_builtin(0, unpayable, vec![fee_debit]).unwrap();
    let [check_error, add_error] = assert_block_refused(&env, vec![rejected], rng);
    assert!(!check_error.is_empty() && !add_error.is_empty());
}

/// While proofs are disabled, an execution that carries a short identity in a public input or in a future argument
/// is aborted, so that no block stores it. The identity replaces a value of the execution. A value is not part of
/// the transition ID, so the signed fee stays valid.
#[test]
#[ignore = "slow"]
fn test_disabled_execution_with_short_identity_is_aborted() {
    let rng = &mut TestRng::default();
    let env = env_at_activation(rng);
    env.advance_to(first_signed_fee_height(), rng);
    write_window(&env, ProofSystem::Varuna.control_key(), FreezeWindow { start: env.height() + 1, end: u32::MAX });

    let identity = Plaintext::from(Literal::from_str(&ShortIdentity::try_from([1; 65]).unwrap().to_string()).unwrap());
    let with_values = |transaction: &Transaction<CurrentNetwork>, input: bool| {
        let execution = transaction.execution().unwrap();
        let transition = execution.peek().unwrap();
        let mut inputs = transition.inputs().to_vec();
        let mut outputs = transition.outputs().to_vec();
        if input {
            let Input::Public(_, value) = &mut inputs[0] else { panic!("Expected a public input") };
            *value = Some(identity.clone());
        } else {
            let Some(Output::Future(_, value)) = outputs.last_mut() else { panic!("Expected a future output") };
            let arguments = vec![Argument::Plaintext(identity.clone())];
            *value = Some(Future::new(*transition.program_id(), *transition.function_name(), arguments));
        }
        let transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            inputs,
            outputs,
            *transition.tpk(),
            *transition.tcm(),
            *transition.scm(),
        )
        .unwrap();
        let execution = Execution::from([transition].into_iter(), execution.inclusion_root(), None).unwrap();
        Transaction::from_execution(execution, transaction.fee_transition()).unwrap()
    };
    let unchanged = unproven_transfer(&env, 3, rng);
    let input = with_values(&unproven_transfer(&env, 0, rng), true);
    let future = with_values(&unproven_transfer(&env, 1, rng), false);
    let block = env.add_block(&[unchanged.clone(), input.clone(), future.clone()], rng);
    assert_eq!(outcome(&block, &unchanged), "rejected");
    assert_eq!(outcome(&block, &input), "aborted");
    assert_eq!(outcome(&block, &future), "aborted");
}
