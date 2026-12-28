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

//! Signed execution of `transfer_public`s through the VM: the activation version, the checks at
//! inclusion, the three finalize outcomes, the block spend limit, and the block checker's refusals.
//! The signed staking calls are in `test_signed_staking`.

use super::{
    test_deployment_freeze::{Env, outcome},
    *,
};
use crate::vm::SIGNED_EXECUTION_CONSENSUS_VERSION;

use console::account::{Identity, IntentDomain, MlDsa65SigningKey, ShortIdentity, Signature};
use snarkvm_ledger_block::{
    BuiltinAction,
    BuiltinScheme,
    IntentAction,
    IntentBody,
    IntentHeader,
    SignedCall,
    SignedExecution,
    SignedExecutionBody,
    SignedFunction,
    Transactions,
};
use snarkvm_ledger_test_helpers::{sample_builtin_transaction, sample_credits_call};

/// The priority fee of every signed execution in these tests.
pub(super) const PRIORITY_FEE: u64 = 5;

/// The compute charge of a `transfer_public` signed execution at the latest consensus version, which
/// `SignedExecutionBody::new` pays.
pub(super) const TRANSFER_PUBLIC_SPEND: u64 = 1_596;

/// Returns the first block height of the signed execution version.
pub(super) fn activation_height() -> u32 {
    CurrentNetwork::CONSENSUS_HEIGHT(SIGNED_EXECUTION_CONSENSUS_VERSION).unwrap()
}

/// Returns an env whose next block is the first of the signed execution version.
pub(super) fn env_before_activation(rng: &mut TestRng) -> Env {
    let env = Env::new(rng);
    env.advance_to(activation_height() - 1, rng);
    env
}

/// Returns an unsigned `transfer_public` from `signer` for the env's next block, which expires
/// `blocks_valid` blocks after that block.
fn body(
    env: &Env,
    signer: Address<CurrentNetwork>,
    recipient: Address<CurrentNetwork>,
    amount: u64,
    blocks_valid: u32,
    salt: u8,
) -> SignedExecutionBody<CurrentNetwork> {
    call_body(env, signer, CreditsCall::TransferPublic { recipient, amount }, blocks_valid, salt)
}

/// A call of a `credits.aleo` function that a signed execution may make, with its inputs by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CreditsCall {
    BondValidator { withdrawal: Address<CurrentNetwork>, amount: u64, commission: u8 },
    BondPublic { validator: Address<CurrentNetwork>, withdrawal: Address<CurrentNetwork>, amount: u64 },
    UnbondPublic { staker: Address<CurrentNetwork>, amount: u64 },
    ClaimUnbondPublic { staker: Address<CurrentNetwork> },
    SetValidatorState { is_open: bool },
    TransferPublic { recipient: Address<CurrentNetwork>, amount: u64 },
}

impl CreditsCall {
    /// Returns the name of the function in `credits.aleo`.
    pub(super) fn function_name(&self) -> &'static str {
        match self {
            Self::BondValidator { .. } => "bond_validator",
            Self::BondPublic { .. } => "bond_public",
            Self::UnbondPublic { .. } => "unbond_public",
            Self::ClaimUnbondPublic { .. } => "claim_unbond_public",
            Self::SetValidatorState { .. } => "set_validator_state",
            Self::TransferPublic { .. } => "transfer_public",
        }
    }

    /// Returns the inputs of the function, in order.
    pub(super) fn inputs(&self) -> Vec<Literal<CurrentNetwork>> {
        let amount = |amount: u64| Literal::U64(U64::new(amount));
        match *self {
            Self::BondValidator { withdrawal, amount: microcredits, commission } => {
                vec![Literal::from(withdrawal), amount(microcredits), Literal::U8(U8::new(commission))]
            }
            Self::BondPublic { validator, withdrawal, amount: microcredits } => {
                vec![Literal::from(validator), Literal::from(withdrawal), amount(microcredits)]
            }
            Self::UnbondPublic { staker, amount: microcredits } => vec![Literal::from(staker), amount(microcredits)],
            Self::ClaimUnbondPublic { staker } => vec![Literal::from(staker)],
            Self::SetValidatorState { is_open } => vec![Literal::Boolean(console::types::Boolean::new(is_open))],
            Self::TransferPublic { recipient, amount: microcredits } => {
                vec![Literal::from(recipient), amount(microcredits)]
            }
        }
    }

    /// Returns the signed call of the function with these inputs.
    pub(super) fn to_call(self) -> SignedCall<CurrentNetwork> {
        sample_credits_call(self.function_name(), self.inputs())
    }

    /// Returns the compute spend of a signed execution of the function.
    pub(super) fn compute_spend(&self) -> u64 {
        signed_execution_compute_spend_in_microcredits(self.to_call().function().unwrap(), ConsensusVersion::latest())
    }
}

/// Returns the unsigned body of a signed execution of `call` from `signer` for the env's next block, at the minimum
/// base fee, which expires `blocks_valid` blocks after that block.
pub(super) fn call_body(
    env: &Env,
    signer: Address<CurrentNetwork>,
    call: CreditsCall,
    blocks_valid: u32,
    salt: u8,
) -> SignedExecutionBody<CurrentNetwork> {
    let block_store = env.vm.block_store();
    SignedExecutionBody::new(
        block_store.get_block_hash(0).unwrap().unwrap(),
        block_store.current_state_root(),
        env.height() + 1 + blocks_valid,
        PRIORITY_FEE,
        [salt; 32],
        signer,
        call.to_call(),
    )
    .unwrap()
}

/// Signs `body` with `key` and wraps it in a transaction.
pub(super) fn sign(
    body: SignedExecutionBody<CurrentNetwork>,
    key: &PrivateKey<CurrentNetwork>,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    Transaction::from_signed_execution(SignedExecution::sign_legacy(body, key, rng).unwrap()).unwrap()
}

/// Signs `body` with `key` and wraps it in a transaction, without the checks of
/// `SignedExecution::sign_legacy` on the call.
pub(super) fn sign_unchecked(
    body: &SignedExecutionBody<CurrentNetwork>,
    key: &PrivateKey<CurrentNetwork>,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    let unsigned = body.to_bytes_le().unwrap();
    let signature = Signature::sign_intent(key, IntentDomain::Execution, &unsigned, rng).unwrap();
    let signed = [
        &unsigned[..],
        &[0],
        &body.header.signer.legacy().unwrap().to_bytes_le().unwrap(),
        &signature.to_bytes_le().unwrap(),
    ]
    .concat();
    Transaction::from_signed_execution(SignedExecution::from_bytes_le(&signed).unwrap()).unwrap()
}

/// Returns a signed `transfer_public` of `amount` from validator `signer` to `recipient`, valid for
/// ten blocks.
fn transfer(
    env: &Env,
    signer: usize,
    recipient: Address<CurrentNetwork>,
    amount: u64,
    salt: u8,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    sign(body(env, env.address(signer), recipient, amount, 10, salt), &env.keys[signer], rng)
}

/// The error of a signed transaction whose signature does not verify.
const BAD_SIGNATURE: &str = "Invalid legacy signed transaction signature";
/// The error of a signed transaction under an ID that its body does not have.
const WRONG_ID: &str = "Incorrect signed transaction ID";

/// Returns the body of `transaction` under its ID, with the signature of `other`: a signed
/// transaction of the same type, with another body. The signature does not verify.
pub(super) fn with_signature_of(
    transaction: &Transaction<CurrentNetwork>,
    other: &Transaction<CurrentNetwork>,
) -> Transaction<CurrentNetwork> {
    match (transaction, other) {
        (Transaction::Builtin(id, signed), Transaction::Builtin(_, other)) => {
            let mut forged = other.clone();
            forged.body = signed.body.clone();
            Transaction::Builtin(*id, forged)
        }
        (Transaction::SignedExecution(id, signed), Transaction::SignedExecution(_, other)) => {
            let mut forged = other.clone();
            forged.body = signed.body.clone();
            Transaction::SignedExecution(*id, forged)
        }
        _ => panic!("Expected two signed transactions of one type"),
    }
}

/// Returns `other`, a signed transaction, under the ID of `transaction`. Its signature verifies.
fn with_id_of(
    transaction: &Transaction<CurrentNetwork>,
    other: &Transaction<CurrentNetwork>,
) -> Transaction<CurrentNetwork> {
    match other {
        Transaction::Builtin(_, signed) => Transaction::Builtin(transaction.id(), signed.clone()),
        Transaction::SignedExecution(_, signed) => Transaction::SignedExecution(transaction.id(), signed.clone()),
        _ => panic!("Expected a signed transaction"),
    }
}

/// Returns what the block builder does with `candidates` for the env's next block before it
/// speculates: the candidates that it keeps, and those that it aborts, each with the reason.
pub(super) fn prepare_candidates(
    env: &Env,
    candidates: &[&Transaction<CurrentNetwork>],
    rng: &mut TestRng,
) -> (Vec<Transaction<CurrentNetwork>>, Vec<(Transaction<CurrentNetwork>, String)>) {
    let state = env.next_state();
    let controls = env.vm.block_controls_at(state.block_height()).unwrap();
    let (kept, aborted) = env.vm.prepare_for_speculate(candidates, state, controls, rng).unwrap();
    let aborted = aborted.into_iter().map(|(transaction, reason)| (transaction.clone(), reason)).collect();
    (kept.into_iter().cloned().collect(), aborted)
}

/// Builds and adds a block whose candidates are two forgeries under the ID of `transaction`, then
/// `transaction`, and returns the block. `transaction` is a signed transaction that the env's next
/// block confirms, and `other` is a signed transaction of the same type with another body.
///
/// The first forgery is the body of `transaction` with a signature that does not verify. The second
/// is `other` under the ID of `transaction`. The builder aborts each before its ID counts for the
/// block. So `transaction` is confirmed as it is alone, and the block lists the ID once, as
/// confirmed. A second VM accepts the block.
pub(super) fn assert_confirmed_behind_forgeries(
    env: &Env,
    transaction: &Transaction<CurrentNetwork>,
    other: &Transaction<CurrentNetwork>,
    rng: &mut TestRng,
) -> Block<CurrentNetwork> {
    let forgeries = [with_signature_of(transaction, other), with_id_of(transaction, other)];
    for (forged, error) in forgeries.iter().zip_eq([BAD_SIGNATURE, WRONG_ID]) {
        assert_eq!(forged.id(), transaction.id());
        assert_ne!(forged, transaction);
        let refusal = env.vm.check_transaction(forged, None, rng).unwrap_err().to_string();
        assert!(refusal.contains(error), "{refusal}");
    }

    let (kept, aborted) = prepare_candidates(env, &[&forgeries[0], &forgeries[1], transaction], rng);
    assert_eq!(kept, vec![transaction.clone()]);
    assert_eq!(aborted.len(), 2);
    for ((candidate, reason), (forged, error)) in
        aborted.iter().zip_eq(forgeries.iter().zip_eq([BAD_SIGNATURE, WRONG_ID]))
    {
        assert_eq!(candidate, forged);
        assert!(reason.contains(error), "{reason}");
    }

    let block = env.add_block_and_replay(&[forgeries[0].clone(), forgeries[1].clone(), transaction.clone()], rng);
    assert_eq!(block.transactions().len(), 1);
    assert!(block.aborted_transaction_ids().is_empty());
    assert_eq!(block.transactions().iter().next().unwrap().transaction(), transaction);
    block
}

/// Checks the block builder on forgeries that no valid candidate follows, and adds two blocks.
/// `transaction` is a signed transaction that the env's next block confirms. `unsent` and `other`
/// are signed transactions of the same type, each with another body.
///
/// Behind `transaction`, a forgery under its ID is a duplicate: the block confirms `transaction`
/// and lists the ID once. Two forgeries under the ID of `unsent`, with no valid candidate, are
/// aborted, and the block lists the ID once, as aborted. The ID is then in the ledger, so `unsent`
/// itself is aborted as a duplicate in a later block. A second VM accepts both blocks.
pub(super) fn assert_forgeries_without_a_valid_successor(
    env: &Env,
    transaction: &Transaction<CurrentNetwork>,
    unsent: &Transaction<CurrentNetwork>,
    other: &Transaction<CurrentNetwork>,
    duplicate_error: &str,
    rng: &mut TestRng,
) {
    let forged = with_signature_of(transaction, other);
    let (kept, aborted) = prepare_candidates(env, &[transaction, &forged], rng);
    assert_eq!(kept, vec![transaction.clone()]);
    assert_eq!(aborted, vec![(forged.clone(), duplicate_error.to_string())]);
    let first = env.add_block_and_replay(&[transaction.clone(), forged], rng);
    assert_eq!(first.transactions().len(), 1);
    assert!(first.aborted_transaction_ids().is_empty());
    assert_eq!(first.transactions().iter().next().unwrap().transaction(), transaction);

    let forgeries = [with_signature_of(unsent, other), with_id_of(unsent, other)];
    let (kept, aborted) = prepare_candidates(env, &[&forgeries[0], &forgeries[1]], rng);
    assert!(kept.is_empty());
    assert_eq!(aborted.len(), 2);
    let second = env.add_block_and_replay(&forgeries, rng);
    assert!(second.transactions().is_empty());
    assert_eq!(second.aborted_transaction_ids(), &vec![unsent.id()]);
    assert!(env.vm.block_store().contains_transaction_id(&unsent.id()).unwrap());

    let (kept, aborted) = prepare_candidates(env, &[unsent], rng);
    assert!(kept.is_empty());
    assert_eq!(aborted, vec![(unsent.clone(), duplicate_error.to_string())]);
    let (block, _) = env.next_block(std::slice::from_ref(unsent), rng);
    assert!(block.transactions().is_empty());
    assert_eq!(block.aborted_transaction_ids(), &vec![unsent.id()]);
}

/// Checks that the block builder aborts `transaction`, and a forgery under its ID ahead of it, as
/// inactive in the env's next block, which is before the version of `transaction`. `other` is a
/// signed transaction of the same type with another body.
pub(super) fn assert_inactive_with_forgery(
    env: &Env,
    transaction: &Transaction<CurrentNetwork>,
    other: &Transaction<CurrentNetwork>,
    rng: &mut TestRng,
) {
    let forged = with_signature_of(transaction, other);
    let (kept, aborted) = prepare_candidates(env, &[&forged, transaction], rng);
    assert!(kept.is_empty());
    assert_eq!(aborted.len(), 2);
    assert_eq!((&aborted[0].0, &aborted[1].0), (&forged, transaction));
    assert!(aborted.iter().all(|(_, reason)| reason.contains("inactive")), "{aborted:?}");
    let (block, _) = env.next_block(&[forged, transaction.clone()], rng);
    assert!(block.transactions().is_empty());
    assert_eq!(block.aborted_transaction_ids(), &vec![transaction.id()]);
}

pub(super) fn total_fee(transaction: &Transaction<CurrentNetwork>) -> u64 {
    *transaction.fee_amount().unwrap()
}

pub(super) fn fresh_address(rng: &mut TestRng) -> Address<CurrentNetwork> {
    Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap()
}

/// Returns the finalize operations of the confirmed form of `transaction` in `block`.
pub(super) fn confirmed_operations(
    block: &Block<CurrentNetwork>,
    transaction: &Transaction<CurrentNetwork>,
) -> Vec<FinalizeOperation<CurrentNetwork>> {
    block.transactions().get(&transaction.id()).unwrap().finalize_operations().clone()
}

/// The number of blocks that the block store keeps in memory: `get_block` reads a block from storage
/// once this many blocks follow it.
const BLOCK_CACHE_SIZE: u32 = 10;

/// Asserts that block storage returns `transaction`, which `block` confirms, under its ID: alone, in
/// its confirmed form, and in the transactions of `block`.
pub(super) fn assert_stored(env: &Env, block: &Block<CurrentNetwork>, transaction: &Transaction<CurrentNetwork>) {
    let store = env.vm.block_store();
    let id = transaction.id();
    let confirmed = block.transactions().get(&id).unwrap();
    assert!(store.contains_transaction_id(&id).unwrap());
    assert_eq!(store.get_transaction(&id).unwrap().as_ref(), Some(transaction));
    assert_eq!(store.get_unconfirmed_transaction(&id).unwrap().as_ref(), Some(transaction));
    assert_eq!(store.get_confirmed_transaction(&id).unwrap().as_ref(), Some(confirmed));
    assert_eq!(store.find_block_hash(&id).unwrap(), Some(block.hash()));
    assert_eq!(store.get_block_transactions(&block.hash()).unwrap().as_ref(), Some(block.transactions()));
    assert_eq!(env.vm.transaction_store().get_transaction(&id).unwrap().as_ref(), Some(transaction));
}

/// Adds blocks until `get_block` reads `block` from storage, and asserts that it returns `block`.
pub(super) fn assert_block_read_from_storage(env: &Env, block: &Block<CurrentNetwork>, rng: &mut TestRng) {
    env.advance_to(block.height() + BLOCK_CACHE_SIZE + 1, rng);
    assert_eq!(env.vm.block_store().get_block(&block.hash()).unwrap().as_ref(), Some(block));
}

/// Asserts that a block which lists the given confirmed transactions fails `check_speculate` and
/// `add_next_block`, and leaves the tip unchanged. Returns the error of each, in that order.
pub(super) fn assert_block_refused(
    env: &Env,
    confirmed: Vec<ConfirmedTransaction<CurrentNetwork>>,
    rng: &mut TestRng,
) -> [String; 2] {
    let height = env.height();
    let state = env.next_state();
    let (ratifications, _, _, operations) =
        env.vm.speculate(state, CurrentNetwork::BLOCK_TIME as i64, None, vec![], &None.into(), [].iter(), rng).unwrap();
    let transactions = Transactions::from(&confirmed);
    let (block, state) = env.block_from_parts(ratifications, transactions, vec![], operations, rng);
    let check_error = env
        .vm
        .check_speculate(
            state,
            CurrentNetwork::BLOCK_TIME as i64,
            block.ratifications(),
            block.solutions(),
            block.transactions(),
            rng,
        )
        .unwrap_err();
    let add_error = env.vm.add_next_block(&block).unwrap_err();
    assert_eq!(env.height(), height);
    [format!("{check_error:#}"), format!("{add_error:#}")]
}

#[test]
fn test_signed_execution_version_is_test_height_28() {
    assert_eq!(activation_height(), 28);
}

/// A signed transaction carries a short identity as its signer or as an input, and is refused only until short
/// identities are active.
#[test]
fn test_short_identities_in_signed_transactions() -> Result<()> {
    type VM = crate::VM<CurrentNetwork, LedgerType>;

    let rng = &mut TestRng::default();
    let legacy = Identity::Old(fresh_address(rng));
    let short_key = MlDsa65SigningKey::from_seed(&[7; 32]);
    let short = Identity::New(ShortIdentity::from_ml_dsa_65_public_key(&short_key.public_key())?);
    let body = |signer, action| -> Result<IntentBody<CurrentNetwork>> {
        let mut body = IntentBody {
            network: CurrentNetwork::ID,
            genesis: Default::default(),
            state_root: Default::default(),
            expires_at: 1,
            base_fee: 0,
            priority_fee: 0,
            salt: [0; 32],
            signer,
            action,
        };
        body.base_fee = body.minimum_base_fee()?;
        Ok(body)
    };

    let active = (0..100).find(|height| CurrentNetwork::identities_active(*height)).unwrap();
    let legacy_transfer = body(legacy, IntentAction::transfer_public(legacy, 1))?;
    let short_input = body(legacy, IntentAction::transfer_public(short, 1))?;
    let short_signer = body(short, IntentAction::transfer_public(legacy, 1))?;
    assert!(!legacy_transfer.contains_identity());
    assert!(short_input.contains_identity());
    assert!(short_signer.contains_identity());

    let vote = |signer| -> Result<bool> {
        let vote = sample_builtin_transaction(&mut TestRng::default());
        let BuiltinAction::ProtocolVote(vote) = vote.builtin().unwrap().body.action.clone();
        Ok(body(signer, IntentAction::ProtocolVote(vote))?.contains_identity())
    };
    assert!(!vote(legacy)?);
    assert!(vote(short)?);

    VM::ensure_signed_identities_are_active(false, active - 1)?;
    let error = VM::ensure_signed_identities_are_active(true, active - 1).unwrap_err().to_string();
    assert!(error.contains("Short identities are inactive"), "{error}");
    VM::ensure_signed_identities_are_active(true, active)?;
    Ok(())
}

/// A transfer to a short identity is refused and aborted in the last block before short identities are active, and
/// accepted in the next one.
#[test]
#[ignore = "slow"]
fn test_signed_transfer_to_short_identity_aborted_before_activation() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    let active = (0..100).find(|height| CurrentNetwork::identities_active(*height)).unwrap();
    env.advance_to(active - 2, rng);
    let short_key = MlDsa65SigningKey::from_seed(&[7; 32]);
    let recipient =
        Literal::from(Identity::New(ShortIdentity::from_ml_dsa_65_public_key(&short_key.public_key()).unwrap()));
    let transfer = |env: &Env, rng: &mut TestRng| {
        let body = SignedExecutionBody::new(
            env.vm.block_store().get_block_hash(0).unwrap().unwrap(),
            env.vm.block_store().current_state_root(),
            env.height() + 10,
            PRIORITY_FEE,
            [1; 32],
            env.address(1),
            sample_credits_call("transfer_public", vec![recipient.clone(), Literal::U64(U64::new(1_000_000))]),
        );
        sign(body.unwrap(), &env.keys[1], rng)
    };

    let transaction = transfer(&env, rng);
    let error = env.vm.check_transaction(&transaction, None, rng).unwrap_err().to_string();
    assert!(error.contains("inactive"), "{error}");
    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!((block.height(), outcome(&block, &transaction)), (active - 1, "aborted"));

    let transaction = transfer(&env, rng);
    env.vm.check_transaction(&transaction, None, rng).unwrap();
    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!((block.height(), outcome(&block, &transaction)), (active, "accepted"));
    let balance = env.mapping("credits.aleo", "account", Plaintext::from(recipient));
    assert_eq!(balance, Some(Value::from(Literal::U64(U64::new(1_000_000)))));
}

/// The least base fee that a block accepts is the one at the consensus version of that block, in the first block of
/// the signed execution version and in the first block that prices identities.
#[test]
#[ignore = "slow"]
fn test_signed_execution_base_fee_follows_the_block_version() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    let priced =
        (0..100).find(|height| CurrentNetwork::CONSENSUS_VERSION(*height).unwrap().prices_identities()).unwrap();
    for height in [activation_height(), priced] {
        if env.height() >= height {
            continue;
        }
        env.advance_to(height - 1, rng);
        let version = CurrentNetwork::CONSENSUS_VERSION(height).unwrap();
        let mut body = body(&env, env.address(1), fresh_address(rng), 1_000_000, 10, 1);
        body.header.base_fee = body.minimum_base_fee_at(BuiltinScheme::Legacy, version).unwrap();
        let transaction = sign_unchecked(&body, &env.keys[1], rng);
        body.header.base_fee -= 1;
        let underpaid = sign_unchecked(&body, &env.keys[1], rng);

        let error = env.vm.check_transaction(&underpaid, None, rng).unwrap_err().to_string();
        assert!(error.contains("insufficient base fee"), "{error}");
        env.vm.check_transaction(&transaction, None, rng).unwrap();
        let block = env.add_block(std::slice::from_ref(&transaction), rng);
        assert_eq!((block.height(), outcome(&block, &transaction)), (height, "accepted"));
    }
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_refused_before_activation() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);
    let recipient = fresh_address(rng);
    let transaction = transfer(&env, 1, recipient, 1_000_000, 1, rng);

    // The block builder refuses the transaction for the block before the activation.
    let error = env.vm.check_transaction(&transaction, None, rng).unwrap_err().to_string();
    assert!(error.contains("inactive"), "{error}");
    // Speculation aborts it, and the block checker accepts the block that aborts it.
    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(block.height(), activation_height() - 1);
    assert_eq!(outcome(&block, &transaction), "aborted");
    assert_eq!(env.mapping("credits.aleo", "account", Plaintext::from(Literal::from(recipient))), None);

    // The same transaction, signed for the activation block, is accepted there.
    let transaction = transfer(&env, 1, recipient, 1_000_000, 1, rng);
    env.vm.check_transaction(&transaction, None, rng).unwrap();
    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(block.height(), activation_height());
    assert_eq!(outcome(&block, &transaction), "accepted");
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_transfer_public_accepted() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let signer = env.address(1);
    let recipient = fresh_address(rng);
    let amount = 123_456_789;
    let transaction = transfer(&env, 1, recipient, amount, 1, rng);
    let fee = total_fee(&transaction);
    assert_eq!(fee, 1_000 + 425 + TRANSFER_PUBLIC_SPEND + PRIORITY_FEE);
    let signer_before = env.public_balance(signer);

    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&block, &transaction), "accepted");
    assert!(block.aborted_transaction_ids().is_empty());
    let confirmed = block.transactions().get(&transaction.id()).unwrap();
    assert!(matches!(confirmed, ConfirmedTransaction::AcceptedSignedExecution(0, _, _)));
    assert_eq!(confirmed.num_finalize(), 3);
    assert_eq!(env.public_balance(signer), signer_before - amount - fee);
    assert_eq!(env.public_balance(recipient), amount);

    // The stores return the transaction, its confirmed form and its block.
    let vm = &env.vm;
    let id = transaction.id();
    assert!(vm.block_store().contains_transaction_id(&id).unwrap());
    assert_eq!(vm.block_store().get_transaction(&id).unwrap(), Some(transaction.clone()));
    assert_eq!(vm.block_store().get_confirmed_transaction(&id).unwrap().as_ref(), Some(confirmed));
    assert_eq!(vm.block_store().find_block_hash(&id).unwrap(), Some(block.hash()));
    assert_eq!(vm.block_store().get_block(&block.hash()).unwrap(), Some(block.clone()));
    assert_eq!(vm.transaction_store().get_transaction(&id).unwrap(), Some(transaction.clone()));
    assert!(vm.finalize_store().get_rejected_reason(&id).unwrap().is_none());

    assert!(!vm.block_store().contains_rejected_or_aborted_transaction_id(&id).unwrap());
    assert_stored(&env, &block, &transaction);

    // The transaction is in the ledger: a second inclusion is refused, then aborted.
    let error = vm.check_transaction(&transaction, None, rng).unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
    let aborting_block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&aborting_block, &transaction), "aborted");
    assert_eq!(env.public_balance(recipient), amount);
    // The block that aborts the ID does not hide the block that confirms it.
    assert!(vm.block_store().contains_rejected_or_aborted_transaction_id(&id).unwrap());
    assert_stored(&env, &block, &transaction);

    // A transfer to the signer debits the fee, then writes the debit and the credit of the amount.
    let signer_before = env.public_balance(signer);
    let self_transfer = transfer(&env, 1, signer, amount, 2, rng);
    let self_transfer_block = env.add_block(std::slice::from_ref(&self_transfer), rng);
    assert_eq!(outcome(&self_transfer_block, &self_transfer), "accepted");
    assert_eq!(self_transfer_block.transactions().get(&self_transfer.id()).unwrap().num_finalize(), 3);
    assert_eq!(env.public_balance(signer), signer_before - total_fee(&self_transfer));

    // Storage returns the block that confirms the aborted ID, and the block that aborts it.
    assert_block_read_from_storage(&env, &aborting_block, rng);
    assert_eq!(vm.block_store().get_block(&block.hash()).unwrap(), Some(block.clone()));
    assert_stored(&env, &block, &transaction);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_self_transfer_writes_as_transfer_public() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let signer = env.address(1);
    let amount = 123_456_789;
    let transaction = transfer(&env, 1, signer, amount, 1, rng);
    let signer_before = env.public_balance(signer);

    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&block, &transaction), "accepted");
    let operations = confirmed_operations(&block, &transaction);
    assert_eq!(operations.len(), 3);
    assert_eq!(env.public_balance(signer), signer_before - total_fee(&transaction));

    // After the fee debit, the signed execution writes what `credits.aleo/transfer_public` from the signer to
    // itself writes on the same balance: the same keys, with the same values, in the same order.
    let inputs = [signer.to_string(), format!("{amount}u64")];
    let execution = env.credits(&env.keys[1], "transfer_public", &inputs, rng);
    let (_, executed, aborted) = speculate_with_spend_limit(&env, std::slice::from_ref(&execution), u64::MAX);
    assert!(aborted.is_empty());
    let executed = executed.iter().next().unwrap();
    assert!(matches!(executed, ConfirmedTransaction::AcceptedExecute(..)));
    assert_eq!(operations[1..], executed.finalize_operations()[..2]);

    // The accepted and the rejected forms of the signed execution list the same ID, and differ in the finalize
    // root.
    let accepted = ConfirmedTransaction::accepted_signed_execution(0, transaction.clone(), operations.clone()).unwrap();
    let rejected = ConfirmedTransaction::rejected_signed_execution(0, transaction, operations[..1].to_vec()).unwrap();
    let (accepted, rejected) = (Transactions::from(&[accepted]), Transactions::from(&[rejected]));
    assert_eq!(accepted.to_transactions_root().unwrap(), rejected.to_transactions_root().unwrap());
    assert_ne!(accepted.to_finalize_root(vec![]).unwrap(), rejected.to_finalize_root(vec![]).unwrap());
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_duplicate_candidates_confirm_once() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let transaction = transfer(&env, 2, recipient, 1_000, 1, rng);

    // The second copy is neither confirmed nor listed as aborted: a block lists an ID once.
    let block = env.add_block(&[transaction.clone(), transaction.clone()], rng);
    assert_eq!(outcome(&block, &transaction), "accepted");
    assert_eq!(block.transactions().len(), 1);
    assert!(block.aborted_transaction_ids().is_empty());
    assert_eq!(env.public_balance(recipient), 1_000);
}

/// A forgery under the ID of a signed transfer, ahead of the transfer in a block, does not take the
/// ID: the transfer is accepted. See `assert_confirmed_behind_forgeries`.
#[test]
#[ignore = "slow"]
fn test_signed_execution_behind_forgeries_under_its_id_is_confirmed() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let transaction = transfer(&env, 2, recipient, 1_000, 1, rng);
    let other = transfer(&env, 2, recipient, 2_000, 2, rng);
    let signer_before = env.public_balance(env.address(2));

    let block = assert_confirmed_behind_forgeries(&env, &transaction, &other, rng);
    assert_eq!(outcome(&block, &transaction), "accepted");
    assert_eq!(env.public_balance(recipient), 1_000);
    assert_eq!(env.public_balance(env.address(2)), signer_before - 1_000 - total_fee(&transaction));

    // A transfer that finalize rejects is rejected and charged behind the forgeries, as it is alone.
    let overdraft = env.public_balance(env.address(3));
    let rejected = transfer(&env, 3, recipient, overdraft, 3, rng);
    let other = transfer(&env, 3, recipient, 1, 4, rng);
    let block = assert_confirmed_behind_forgeries(&env, &rejected, &other, rng);
    assert_eq!(outcome(&block, &rejected), "rejected");
    assert_eq!(env.public_balance(recipient), 1_000);
    assert_eq!(env.public_balance(env.address(3)), overdraft - total_fee(&rejected));
}

/// Forgeries under the ID of a signed transfer that no valid candidate follows: behind the transfer
/// they are duplicates, and alone they use up the ID. See `assert_forgeries_without_a_valid_successor`.
/// The signer then sends the transfer again under another salt, which is another ID.
#[test]
#[ignore = "slow"]
fn test_signed_execution_forgeries_without_a_valid_successor() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let transaction = transfer(&env, 2, recipient, 1_000, 1, rng);
    let unsent = transfer(&env, 2, recipient, 10, 2, rng);
    let other = transfer(&env, 2, recipient, 2_000, 3, rng);

    assert_forgeries_without_a_valid_successor(
        &env,
        &transaction,
        &unsent,
        &other,
        "Duplicate signed execution ID",
        rng,
    );
    assert_eq!(env.public_balance(recipient), 1_000);

    let again = transfer(&env, 2, recipient, 10, 4, rng);
    assert_ne!(again.id(), unsent.id());
    let block = env.add_block_and_replay(std::slice::from_ref(&again), rng);
    assert_eq!(outcome(&block, &again), "accepted");
    assert_eq!(env.public_balance(recipient), 1_010);
}

/// Before the signed execution version, a signed transfer and a forgery under its ID ahead of it
/// are both aborted as inactive.
#[test]
#[ignore = "slow"]
fn test_signed_execution_with_forgery_before_the_version_is_inactive() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);
    let recipient = fresh_address(rng);
    let transaction = transfer(&env, 2, recipient, 1_000, 1, rng);
    let other = transfer(&env, 2, recipient, 2_000, 2, rng);
    assert_inactive_with_forgery(&env, &transaction, &other, rng);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_duplicate_variants_add_no_spend() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let spend = transfer_spend(&env);
    // The ID does not cover the signature, so each signature of one body is another transaction with the same ID.
    let variant_body = body(&env, env.address(0), recipient, 1, 10, 0);
    let variants: Vec<_> = (0..3).map(|_| sign(variant_body.clone(), &env.keys[0], rng)).collect();
    let id = variants[0].id();
    assert!(variants.iter().all(|variant| variant.id() == id));
    assert_ne!(variants[0], variants[1]);
    let honest: Vec<_> = (1..3).map(|signer| transfer(&env, signer, recipient, 1, 1, rng)).collect();
    let candidates = [variants.clone(), honest.clone()].concat();
    let limit = 3 * spend;

    // Under a limit of three transfers, the variants after the first are aborted before their spend is
    // counted, and the honest transfers are confirmed.
    let (ratifications, confirmed, aborted) = speculate_with_spend_limit(&env, &candidates, limit);
    let confirmed_ids: Vec<_> = confirmed.iter().map(|tx| tx.to_unconfirmed_transaction_id().unwrap()).collect();
    assert_eq!(confirmed_ids, vec![id, honest[0].id(), honest[1].id()]);
    assert!(confirmed.iter().all(ConfirmedTransaction::is_accepted));
    assert_eq!(aborted.len(), 2);
    for ((transaction, reason), variant) in aborted.iter().zip_eq(&variants[1..]) {
        assert_eq!(transaction, variant);
        assert_eq!(reason, "Duplicate signed execution ID");
    }
    check_with_spend_limit(&env, &ratifications, &confirmed, limit, rng).unwrap();

    // The block builder, which aborts candidates before it verifies them, builds the same block. It lists
    // the ID once, as confirmed.
    let state = state_with_spend_limit(&env, limit);
    let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
    let (ratifications, transactions, aborted_ids, operations) =
        env.vm.speculate(state, time_since_last_block, None, vec![], &None.into(), candidates.iter(), rng).unwrap();
    assert_eq!(transactions, confirmed);
    assert!(aborted_ids.is_empty());
    let (block, _) = env.block_from_parts(ratifications, transactions, aborted_ids, operations, rng);
    check_with_spend_limit(&env, block.ratifications(), block.transactions(), limit, rng).unwrap();
    env.vm.add_next_block(&block).unwrap();
    assert_eq!(env.public_balance(recipient), 3);

    // A variant of a signed execution in the ledger is aborted, and adds no spend either.
    let late = transfer(&env, 3, recipient, 1, 2, rng);
    let (_, confirmed, aborted) = speculate_with_spend_limit(&env, &[variants[1].clone(), late.clone()], spend);
    let confirmed_ids: Vec<_> = confirmed.iter().map(|tx| tx.to_unconfirmed_transaction_id().unwrap()).collect();
    assert_eq!(confirmed_ids, vec![late.id()]);
    assert_eq!(aborted, vec![(variants[1].clone(), "Duplicate signed execution ID".to_string())]);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_transfer_public_rejected_on_overdraft() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let signer = env.address(1);
    let recipient = fresh_address(rng);
    let signer_before = env.public_balance(signer);
    let transaction = transfer(&env, 1, recipient, signer_before, 1, rng);
    let fee = total_fee(&transaction);

    // The fee leaves the signer short of the amount: the fee is taken, the transfer is not.
    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&block, &transaction), "rejected");
    let confirmed = block.transactions().get(&transaction.id()).unwrap();
    assert!(matches!(confirmed, ConfirmedTransaction::RejectedSignedExecution(0, _, _)));
    assert_eq!(confirmed.num_finalize(), 1);
    assert_eq!(confirmed.to_unconfirmed_transaction_id().unwrap(), transaction.id());
    assert_eq!(confirmed.to_rejected_id().unwrap(), None);
    assert_eq!(env.public_balance(signer), signer_before - fee);
    assert_eq!(env.mapping("credits.aleo", "account", Plaintext::from(Literal::from(recipient))), None);

    // The rejection is recorded against `credits.aleo/transfer_public`.
    let credits = ProgramID::credits();
    let edition = env.vm.process().get_latest_edition_for_program(&credits);
    assert_eq!(
        env.vm.finalize_store().get_rejected_reason(&transaction.id()).unwrap(),
        Some(RejectedReason::VM(Some((credits, edition)), Some(Identifier::from_str("transfer_public").unwrap())))
    );
    // The stores return the rejected transaction under its own ID, and know that it was rejected.
    let id = transaction.id();
    assert_stored(&env, &block, &transaction);
    assert!(env.vm.block_store().contains_rejected_or_aborted_transaction_id(&id).unwrap());

    // A block that lists the rejected signed execution as accepted is refused.
    let operations = confirmed_operations(&block, &transaction);
    let rejected_as_accepted = transfer(&env, 1, recipient, u64::MAX, 2, rng);
    let fake_operations = [operations.clone(), operations.clone(), operations].concat();
    assert_block_refused(
        &env,
        vec![ConfirmedTransaction::accepted_signed_execution(0, rejected_as_accepted, fake_operations).unwrap()],
        rng,
    );

    // A second inclusion is refused, then aborted. The block that aborts the ID does not hide the block
    // that rejects it.
    let error = env.vm.check_transaction(&transaction, None, rng).unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
    let aborting_block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&aborting_block, &transaction), "aborted");
    assert_eq!(env.public_balance(signer), signer_before - fee);
    assert_stored(&env, &block, &transaction);
    assert!(env.vm.block_store().contains_rejected_or_aborted_transaction_id(&id).unwrap());
    assert_block_read_from_storage(&env, &aborting_block, rng);
    assert_eq!(env.vm.block_store().get_block(&block.hash()).unwrap(), Some(block.clone()));

    // Without the blocks after the rejection, the ID is still that of a rejected transaction.
    env.vm.block_store().remove_last_n(env.height() - block.height()).unwrap();
    assert_eq!(env.height(), block.height());
    assert_stored(&env, &block, &transaction);
    assert!(env.vm.block_store().contains_rejected_or_aborted_transaction_id(&id).unwrap());
    // Without the block of the rejection, the ID is unknown.
    env.vm.block_store().remove_last_n(1).unwrap();
    assert!(!env.vm.block_store().contains_rejected_or_aborted_transaction_id(&id).unwrap());
    assert!(!env.vm.block_store().contains_transaction_id(&id).unwrap());
    assert_eq!(env.vm.block_store().get_transaction(&id).unwrap(), None);
    assert_eq!(env.vm.block_store().get_confirmed_transaction(&id).unwrap(), None);
    assert_eq!(env.vm.block_store().find_block_hash(&id).unwrap(), None);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_signer_balance_covers_the_fee() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let keys: Vec<_> = (0..3).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
    let signers: Vec<_> = keys.iter().map(|key| Address::try_from(key).unwrap()).collect();
    let recipient = fresh_address(rng);
    let fee = total_fee(&sign(body(&env, signers[0], recipient, 1, 10, 0), &keys[0], rng));

    // The first signer has no public balance, the second has one microcredit less than the fee, and the
    // third has the fee.
    let funding = [transfer(&env, 0, signers[1], fee - 1, 1, rng), transfer(&env, 0, signers[2], fee, 2, rng)];
    let block = env.add_block(&funding, rng);
    assert!(funding.iter().all(|transaction| outcome(&block, transaction) == "accepted"));
    let transactions: Vec<_> = keys
        .iter()
        .zip_eq(&signers)
        .map(|(key, signer)| sign(body(&env, *signer, recipient, 1, 10, 3), key, rng))
        .collect();

    // The checks at inclusion refuse the first two. They check the fee, and not the amount, so they accept the third.
    let error = env.vm.check_transaction(&transactions[0], None, rng).unwrap_err().to_string();
    assert!(error.contains("has no public balance"), "{error}");
    let error = env.vm.check_transaction(&transactions[1], None, rng).unwrap_err().to_string();
    assert!(error.contains("insufficient public balance"), "{error}");
    env.vm.check_transaction(&transactions[2], None, rng).unwrap();

    // The block aborts the first two. It rejects the third, which pays the fee and cannot cover the amount.
    let block = env.add_block(&transactions, rng);
    assert_eq!(outcome(&block, &transactions[0]), "aborted");
    assert_eq!(outcome(&block, &transactions[1]), "aborted");
    assert_eq!(outcome(&block, &transactions[2]), "rejected");
    assert_eq!(
        env.mapping(
            "credits.aleo",
            "account",
            Plaintext::from(Literal::Address(console::account::Identity::Old(signers[0])))
        ),
        None
    );
    assert_eq!(env.public_balance(signers[1]), fee - 1);
    assert_eq!(env.public_balance(signers[2]), 0);
    assert_eq!(env.mapping("credits.aleo", "account", Plaintext::from(Literal::from(recipient))), None);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_unpayable_fee_aborted() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let payer_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let payer = Address::try_from(&payer_key).unwrap();
    let recipient = fresh_address(rng);
    let fee = total_fee(&sign(body(&env, payer, recipient, 1, 10, 0), &payer_key, rng));
    let funding = transfer(&env, 0, payer, 2 * fee, 1, rng);
    let block = env.add_block(std::slice::from_ref(&funding), rng);
    assert_eq!(outcome(&block, &funding), "accepted");

    // The confirmed balance of the payer covers either fee, so the checks at inclusion accept both signed
    // executions. In the block, the first spends the balance, and the second cannot pay its fee: speculation aborts it.
    let spends_all = sign(body(&env, payer, recipient, fee, 10, 2), &payer_key, rng);
    let unpayable = sign(body(&env, payer, recipient, 1, 10, 3), &payer_key, rng);
    let candidates = [spends_all.clone(), unpayable.clone()];
    for transaction in &candidates {
        env.vm.check_transaction(transaction, None, rng).unwrap();
    }
    let (_, confirmed, aborted) = speculate_with_spend_limit(&env, &candidates, u64::MAX);
    assert_eq!(confirmed.len(), 1);
    assert_eq!(aborted, vec![(
        unpayable.clone(),
        "Insufficient public balance for the signed execution fee".to_string()
    )]);
    let block = env.add_block(&candidates, rng);
    assert_eq!(outcome(&block, &spends_all), "accepted");
    assert_eq!(outcome(&block, &unpayable), "aborted");
    assert_eq!(env.public_balance(payer), 0);
    assert_eq!(env.public_balance(recipient), fee);
    assert!(env.vm.block_store().contains_transaction_id(&unpayable.id()).unwrap());
    assert!(env.vm.block_store().get_transaction(&unpayable.id()).is_err());

    // A block that lists an unpayable signed execution as accepted or rejected is refused.
    let funded = transfer(&env, 0, recipient, 1, 4, rng);
    let funded_block = env.next_block(std::slice::from_ref(&funded), rng).0;
    let operations = confirmed_operations(&funded_block, &funded);
    assert_eq!(operations.len(), 3);
    let unpayable = sign(body(&env, payer, recipient, 1, 10, 5), &payer_key, rng);
    assert_block_refused(
        &env,
        vec![ConfirmedTransaction::accepted_signed_execution(0, unpayable.clone(), operations.clone()).unwrap()],
        rng,
    );
    assert_block_refused(
        &env,
        vec![ConfirmedTransaction::rejected_signed_execution(0, unpayable, operations[..1].to_vec()).unwrap()],
        rng,
    );
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_unpayable_fees_add_no_spend() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let payer_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let payer = Address::try_from(&payer_key).unwrap();
    let recipient = fresh_address(rng);
    let spend = transfer_spend(&env);
    let fee = total_fee(&sign(body(&env, payer, recipient, 1, 10, 0), &payer_key, rng));
    // The payer can pay one fee and transfer one microcredit.
    let funding = transfer(&env, 0, payer, fee + 1, 1, rng);
    let block = env.add_block(std::slice::from_ref(&funding), rng);
    assert_eq!(outcome(&block, &funding), "accepted");

    // The confirmed balance of the payer covers one fee, so the checks at inclusion accept each signed execution.
    let signed_executions: Vec<_> =
        (2..6).map(|salt| sign(body(&env, payer, recipient, 1, 10, salt), &payer_key, rng)).collect();
    for transaction in &signed_executions {
        env.vm.check_transaction(transaction, None, rng).unwrap();
    }
    let honest: Vec<_> = (1..4).map(|signer| transfer(&env, signer, recipient, 1, 6, rng)).collect();
    let candidates = [signed_executions.clone(), honest.clone()].concat();
    let limit = 4 * spend;

    // Under a limit of the honest transfers and one signed execution, the first signed execution pays its fee.
    // The others cannot pay theirs: they are aborted before their spend is counted, and the honest transfers are
    // confirmed.
    let (ratifications, confirmed, aborted) = speculate_with_spend_limit(&env, &candidates, limit);
    let confirmed_ids: Vec<_> = confirmed.iter().map(|tx| tx.to_unconfirmed_transaction_id().unwrap()).collect();
    let expected_ids: Vec<_> = [&signed_executions[0]].into_iter().chain(&honest).map(Transaction::id).collect();
    assert_eq!(confirmed_ids, expected_ids);
    assert!(confirmed.iter().all(ConfirmedTransaction::is_accepted));
    assert_eq!(aborted.len(), signed_executions.len() - 1);
    for ((transaction, reason), unpayable) in aborted.iter().zip_eq(&signed_executions[1..]) {
        assert_eq!(transaction, unpayable);
        assert_eq!(reason, "Insufficient public balance for the signed execution fee");
    }
    check_with_spend_limit(&env, &ratifications, &confirmed, limit, rng).unwrap();

    // The block builder builds the same block, and the checker accepts it.
    let state = state_with_spend_limit(&env, limit);
    let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
    let (ratifications, transactions, aborted_ids, operations) =
        env.vm.speculate(state, time_since_last_block, None, vec![], &None.into(), candidates.iter(), rng).unwrap();
    assert_eq!(transactions, confirmed);
    assert_eq!(aborted_ids, signed_executions[1..].iter().map(Transaction::id).collect::<Vec<_>>());
    let (block, _) = env.block_from_parts(ratifications, transactions, aborted_ids, operations, rng);
    check_with_spend_limit(&env, block.ratifications(), block.transactions(), limit, rng).unwrap();
    env.vm.add_next_block(&block).unwrap();
    assert_eq!(env.public_balance(payer), 0);
    assert_eq!(env.public_balance(recipient), 4);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_expiry_and_state_root() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let signer = env.address(3);
    let recipient = fresh_address(rng);
    let check = |transaction: &Transaction<CurrentNetwork>, rng: &mut TestRng| {
        env.vm.check_transaction(transaction, None, rng).map_err(|error| error.to_string())
    };

    // One block below `V25`, the lookup of the roots of a transaction looks for the root of the header among the
    // state roots.
    let knows_roots =
        |transaction: &Transaction<CurrentNetwork>| env.vm.contains_transaction_roots(transaction).unwrap();
    assert!(CurrentNetwork::CONSENSUS_VERSION(env.height()).unwrap() < ConsensusVersion::V25);
    assert!(CurrentNetwork::CONSENSUS_VERSION(env.height() + 1).unwrap() >= ConsensusVersion::V25);
    let mut early_unknown_root = body(&env, signer, recipient, 1, 10, 6);
    early_unknown_root.header.state_root = Field::<CurrentNetwork>::rand(rng).into();
    assert!(!knows_roots(&sign(early_unknown_root, &env.keys[3], rng)));
    assert!(knows_roots(&sign(body(&env, signer, recipient, 1, 10, 7), &env.keys[3], rng)));

    // A signed execution expires at `expires_at`: the block at that height refuses it.
    let expired = sign(body(&env, signer, recipient, 1, 0, 1), &env.keys[3], rng);
    assert_eq!(expired.signed_execution().unwrap().body.header.expires_at, env.height() + 1);
    assert!(check(&expired, rng).unwrap_err().contains("expired"));
    let block = env.add_block(std::slice::from_ref(&expired), rng);
    assert_eq!(outcome(&block, &expired), "aborted");

    // An unknown state root is refused; the root of an earlier block is accepted.
    let mut unknown_root = body(&env, signer, recipient, 1, 10, 2);
    unknown_root.header.state_root = Field::<CurrentNetwork>::rand(rng).into();
    let unknown_root = sign(unknown_root, &env.keys[3], rng);
    assert!(check(&unknown_root, rng).unwrap_err().contains("state root"));
    let block = env.add_block(std::slice::from_ref(&unknown_root), rng);
    assert_eq!(outcome(&block, &unknown_root), "aborted");
    let mut old_root = body(&env, signer, recipient, 1, 10, 3);
    old_root.header.state_root = env.vm.block_store().get_state_root(0).unwrap().unwrap();
    let old_root = sign(old_root, &env.keys[3], rng);
    check(&old_root, rng).unwrap();
    // From `V25` on, the lookup of the roots of a transaction looks for that root among the state roots.
    assert!(CurrentNetwork::CONSENSUS_VERSION(env.height()).unwrap() >= ConsensusVersion::V25);
    assert!(knows_roots(&old_root) && !knows_roots(&unknown_root));

    // A commitments anchor alone cannot establish the freshness of a signed header.
    let store = env.vm.block_store();
    let anchor = store.current_commitments_root().unwrap();
    assert!(store.contains_commitments_root(&anchor).unwrap());
    let mut wrong_root = body(&env, signer, recipient, 1, 10, 8);
    wrong_root.header.state_root = (*anchor).into();
    assert!(!store.contains_state_root(&wrong_root.header.state_root).unwrap());
    let wrong_root = sign(wrong_root, &env.keys[3], rng);
    assert!(!knows_roots(&wrong_root));
    assert!(check(&wrong_root, rng).unwrap_err().contains("state root"));

    // Another genesis is refused.
    let mut other_genesis = body(&env, signer, recipient, 1, 10, 4);
    other_genesis.header.genesis = Field::<CurrentNetwork>::rand(rng).into();
    let other_genesis = sign(other_genesis, &env.keys[3], rng);
    assert!(check(&other_genesis, rng).unwrap_err().contains("genesis"));

    // A base fee below the minimum is refused.
    let mut low_fee = body(&env, signer, recipient, 1, 10, 5);
    low_fee.header.base_fee -= 1;
    let low_fee = sign(low_fee, &env.keys[3], rng);
    assert!(check(&low_fee, rng).unwrap_err().contains("insufficient base fee"));
    let block = env.add_block(&[low_fee.clone(), old_root.clone()], rng);
    assert_eq!(outcome(&block, &low_fee), "aborted");
    assert_eq!(outcome(&block, &old_root), "accepted");
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_with_a_wrong_id_or_signature_refused() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let valid = transfer(&env, 1, recipient, 1, 1, rng);
    let larger = transfer(&env, 1, recipient, 1_000_000, 1, rng);

    // A valid body and its signature under another ID.
    let other_id = Field::<CurrentNetwork>::rand(rng).into();
    let wrong_id = Transaction::SignedExecution(other_id, Box::new(valid.signed_execution().unwrap().clone()));
    // A body under its own ID, with the signature of another body. A read that trusts the ID and the signature
    // returns such transactions, so the VM refuses them.
    let mut signed = valid.signed_execution().unwrap().clone();
    signed.body = larger.signed_execution().unwrap().body.clone();
    let wrong_signature = Transaction::SignedExecution(larger.id(), Box::new(signed));
    assert_eq!(*wrong_signature.id(), wrong_signature.to_root().unwrap());

    // Each case has a valid twin with the same body, and so with the same finalize operations.
    for (forged, twin, expected_error) in [
        (&wrong_id, &valid, "Incorrect signed transaction ID"),
        (&wrong_signature, &larger, "Invalid legacy signed transaction signature"),
    ] {
        // The checks at inclusion refuse it.
        let error = env.vm.check_transaction(forged, None, rng).unwrap_err().to_string();
        assert!(error.contains(expected_error), "{error}");
        // A block that lists it as accepted is refused, by `check_speculate` and by `add_next_block` alone.
        let (block, _) = env.next_block(std::slice::from_ref(twin), rng);
        assert_eq!(outcome(&block, twin), "accepted");
        let confirmed =
            ConfirmedTransaction::accepted_signed_execution(0, forged.clone(), confirmed_operations(&block, twin))
                .unwrap();
        for error in assert_block_refused(&env, vec![confirmed], rng) {
            assert!(error.contains(expected_error), "{error}");
        }
    }

    // Speculation aborts both, and the valid transfer is still accepted.
    let block = env.add_block(&[wrong_id.clone(), wrong_signature.clone(), valid.clone()], rng);
    assert_eq!(outcome(&block, &wrong_id), "aborted");
    assert_eq!(outcome(&block, &wrong_signature), "aborted");
    assert_eq!(outcome(&block, &valid), "accepted");
    assert_eq!(env.public_balance(recipient), 1);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_restrictions() {
    let rng = &mut TestRng::default();
    let mut env = env_before_activation(rng);
    let (restricted, other) = (fresh_address(rng), fresh_address(rng));
    // Restrict `credits.aleo/claim_unbond_public`, and `credits.aleo/transfer_public` to `restricted`.
    let restrictions = format!(
        r#"{{
            "restrictions_id": "0field",
            "programs": {{}},
            "functions": {{ "credits.aleo/claim_unbond_public": {{ "RangeFrom": 0 }} }},
            "arguments": {{ "credits.aleo/transfer_public": {{ "true/0": {{ "{restricted}": {{ "RangeFrom": 0 }} }} }} }}
        }}"#
    );
    env.vm.restrictions = Restrictions::from_str(&restrictions).unwrap();
    let claim_body = call_body(&env, env.address(1), CreditsCall::ClaimUnbondPublic { staker: other }, 10, 1);
    let claim = sign(claim_body, &env.keys[1], rng);
    let to_restricted = transfer(&env, 1, restricted, 1, 2, rng);
    let to_other = transfer(&env, 1, other, 1, 3, rng);

    // The checks at inclusion refuse the restricted function and the restricted argument, and accept the
    // transfer to another recipient. The block aborts the first two.
    for transaction in [&claim, &to_restricted] {
        let error = env.vm.check_transaction(transaction, None, rng).unwrap_err().to_string();
        assert!(error.contains("restriction"), "{error}");
    }
    env.vm.check_transaction(&to_other, None, rng).unwrap();
    // The argument restriction is on `transfer_public` alone.
    let unbond = CreditsCall::UnbondPublic { staker: restricted, amount: 1 };
    env.vm
        .check_transaction(&sign(call_body(&env, env.address(1), unbond, 10, 5), &env.keys[1], rng), None, rng)
        .unwrap();
    let block = env.add_block(&[claim.clone(), to_restricted.clone(), to_other.clone()], rng);
    assert_eq!(outcome(&block, &claim), "aborted");
    assert_eq!(outcome(&block, &to_restricted), "aborted");
    assert_eq!(outcome(&block, &to_other), "accepted");
    assert_eq!(env.mapping("credits.aleo", "account", Plaintext::from(Literal::from(restricted))), None);

    // A block built without the restrictions, which accepts a transfer to `restricted`, is refused.
    let restrictions = std::mem::replace(&mut env.vm.restrictions, Restrictions::new_blank().unwrap());
    let late = transfer(&env, 1, restricted, 1, 4, rng);
    let (block, state) = env.next_block(std::slice::from_ref(&late), rng);
    assert_eq!(outcome(&block, &late), "accepted");
    env.vm.restrictions = restrictions;
    let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
    let (ratifications, solutions, transactions) = (block.ratifications(), block.solutions(), block.transactions());
    assert!(env.vm.check_speculate(state, time_since_last_block, ratifications, solutions, transactions, rng).is_err());
    // `add_next_block` runs on the VM of the sequential thread, which keeps the restrictions it was built with, so
    // this calls the check that it runs on the signed executions of a block.
    assert!(env.vm.check_signed_executions_for_finalize(block.height(), transactions).is_err());
}

/// A signed execution meets a restriction at the height of the tip that its block extends, as an execution does.
#[test]
#[ignore = "slow"]
fn test_signed_execution_restriction_height() {
    let rng = &mut TestRng::default();
    let mut env = env_before_activation(rng);
    let tip = env.vm.block_store().current_block_height();
    // Restrict `credits.aleo/transfer_public` from the height of the next block.
    let restrictions = format!(
        r#"{{
            "restrictions_id": "0field",
            "programs": {{}},
            "functions": {{ "credits.aleo/transfer_public": {{ "RangeFrom": {} }} }},
            "arguments": {{}}
        }}"#,
        tip + 1
    );
    env.vm.restrictions = Restrictions::from_str(&restrictions).unwrap();

    // The next block extends a tip below the range, so the checks at inclusion and the checks of the block
    // accept a transfer. `add_next_block` runs on a VM that keeps the restrictions it was built with, so the
    // check that it runs on the signed executions of a block is called here.
    let first = transfer(&env, 1, fresh_address(rng), 1, 1, rng);
    env.vm.check_transaction(&first, None, rng).unwrap();
    let (block, state) = env.next_block(std::slice::from_ref(&first), rng);
    assert_eq!(block.height(), tip + 1);
    assert_eq!(outcome(&block, &first), "accepted");
    env.vm.check_signed_executions_for_finalize(block.height(), block.transactions()).unwrap();
    env.add_built_block((block, state), rng);

    // The block after it extends a tip within the range, so a transfer is refused.
    let second = transfer(&env, 1, fresh_address(rng), 1, 2, rng);
    let error = env.vm.check_transaction(&second, None, rng).unwrap_err().to_string();
    assert!(error.contains("restriction"), "{error}");
}

/// Asserts that the checks at inclusion refuse `transaction` with an error that holds `expected`, that a block
/// aborts it and accepts `valid` beside it, and that a block which lists it as accepted, with the finalize
/// operations of `twin` in a block of its own, is refused.
fn assert_refused_and_aborted(
    env: &Env,
    transaction: &Transaction<CurrentNetwork>,
    twin: &Transaction<CurrentNetwork>,
    valid: &Transaction<CurrentNetwork>,
    expected: &str,
    rng: &mut TestRng,
) {
    // The transaction has an encoding: its bytes and its JSON form read back.
    let bytes = transaction.to_bytes_le().unwrap();
    assert_eq!(&Transaction::<CurrentNetwork>::from_bytes_le(&bytes).unwrap(), transaction);
    assert_eq!(&Transaction::<CurrentNetwork>::from_str(&transaction.to_string()).unwrap(), transaction);

    // The checks at inclusion refuse it.
    let error = env.vm.check_transaction(transaction, None, rng).unwrap_err().to_string();
    assert!(error.contains(expected), "{expected}: {error}");
    // Speculation aborts it, with and without the checks at inclusion.
    let (_, confirmed, aborted) = speculate_with_spend_limit(env, std::slice::from_ref(transaction), u64::MAX);
    assert!(confirmed.is_empty(), "{expected}");
    assert_eq!(aborted.len(), 1, "{expected}");
    assert!(aborted[0].1.contains(expected), "{expected}: {}", aborted[0].1);
    // A block that lists it as accepted is refused, by `check_speculate` and by `add_next_block` alone.
    let (block, _) = env.next_block(std::slice::from_ref(twin), rng);
    assert_eq!(outcome(&block, twin), "accepted");
    let operations = confirmed_operations(&block, twin);
    match ConfirmedTransaction::accepted_signed_execution(0, transaction.clone(), operations) {
        Ok(confirmed) => {
            for error in assert_block_refused(env, vec![confirmed], rng) {
                assert!(!error.is_empty());
            }
        }
        // No block holds the confirmed form of a call that a signed execution may not make.
        Err(error) => assert!(error.to_string().contains(expected), "{expected}: {error}"),
    }
    // A block aborts it, and accepts the valid transaction beside it.
    let block = env.add_block(&[transaction.clone(), valid.clone()], rng);
    assert_eq!(outcome(&block, transaction), "aborted", "{expected}");
    assert_eq!(outcome(&block, valid), "accepted", "{expected}");
}

/// A signed execution names any program function. The VM accepts the six functions of `credits.aleo`
/// and refuses every other call, although it has an encoding.
#[test]
#[ignore = "slow"]
fn test_signed_execution_outside_the_allowed_set_refused() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let inputs = [Literal::from(recipient), Literal::U64(U64::new(1))];
    let template = body(&env, env.address(1), recipient, 1, 10, 0);

    for (salt, (program, function)) in [
        // A function of `credits.aleo` with the inputs and the finalize scope of a transfer, a function of
        // `credits.aleo` with other inputs, a function of the other built-in program, and a program that the
        // ledger does not hold.
        ("credits.aleo", "transfer_public_as_signer"),
        ("credits.aleo", "fee_public"),
        ("aleo_protocol_controls.aleo", "submit_votes"),
        ("token.aleo", "transfer_public"),
    ]
    .into_iter()
    .enumerate()
    {
        let salt = u8::try_from(salt).unwrap() + 1;
        let call = SignedCall::new(
            ProgramID::from_str(program).unwrap(),
            0,
            Identifier::from_str(function).unwrap(),
            inputs.iter().cloned().map(Plaintext::from).collect(),
        )
        .unwrap();
        // The body pays more than the minimum base fee of any allowed call. A call outside the set has none.
        let header = IntentHeader { salt: [salt; 32], base_fee: 100_000, ..template.header };
        let body = SignedExecutionBody { call, header };
        assert!(body.minimum_base_fee().is_err());
        let transaction = sign_unchecked(&body, &env.keys[1], rng);
        assert!(
            transaction_compute_spend_in_microcredits(env.vm.process(), &transaction, ConsensusVersion::latest())
                .is_err()
        );

        let twin = transfer(&env, 1, recipient, 1, salt, rng);
        let valid = transfer(&env, 2, recipient, 1, salt, rng);
        let expected = format!("may not call '{program}/{function}'");
        assert_refused_and_aborted(&env, &transaction, &twin, &valid, &expected, rng);
    }
    // Only the valid transfers moved credits.
    assert_eq!(env.public_balance(recipient), 4);
}

/// A signed execution names the edition of its program. The VM refuses a call for another edition.
#[test]
#[ignore = "slow"]
fn test_signed_execution_of_another_edition_refused() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let edition = env.vm.process().get_latest_edition_for_program(&ProgramID::credits());
    assert_eq!(edition, 0);

    for (salt, wrong_edition) in [1u16, 2, u16::MAX].into_iter().enumerate() {
        let salt = u8::try_from(salt).unwrap() + 1;
        let mut body = body(&env, env.address(1), recipient, 1, 10, salt);
        assert_eq!(body.call.edition, edition);
        body.call.edition = wrong_edition;
        // The edition has a fixed size in the encoding, so the minimum base fee does not depend on it.
        assert_eq!(body.header.base_fee, body.minimum_base_fee().unwrap());
        let transaction = sign_unchecked(&body, &env.keys[1], rng);

        let twin = transfer(&env, 1, recipient, 1, salt, rng);
        let valid = transfer(&env, 2, recipient, 1, salt, rng);
        let expected = format!("at edition {wrong_edition}, but the program is at edition 0");
        assert_refused_and_aborted(&env, &transaction, &twin, &valid, &expected, rng);
    }
    assert_eq!(env.public_balance(recipient), 3);
}

/// The inputs of a signed execution are the inputs of its function, in number, order and type. The VM
/// refuses a call with other inputs, although it has an encoding.
#[test]
#[ignore = "slow"]
fn test_signed_execution_with_wrong_inputs_refused() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let (address, amount) = (Plaintext::from(Literal::from(recipient)), Plaintext::from(Literal::U64(U64::new(1))));
    let other_type = Plaintext::from(Literal::U32(console::types::U32::new(1)));
    let structure = Plaintext::<CurrentNetwork>::from_str("{ amount: 1u64 }").unwrap();
    let array = Plaintext::<CurrentNetwork>::from_str("[1u64, 2u64]").unwrap();

    for (salt, inputs) in [
        // No input, a missing input, an input too many, the inputs in another order, and an input of another type.
        vec![],
        vec![address.clone()],
        vec![address.clone(), amount.clone(), amount.clone()],
        vec![amount.clone(), address.clone()],
        vec![address.clone(), other_type],
        vec![address.clone(), structure],
        vec![address.clone(), array],
        vec![address.clone(), address.clone()],
    ]
    .into_iter()
    .enumerate()
    {
        let salt = u8::try_from(salt).unwrap() + 1;
        let template = body(&env, env.address(1), recipient, 1, 10, salt);
        let call = SignedCall { inputs, ..template.call.clone() };
        let body = SignedExecutionBody::new(
            template.header.genesis,
            template.header.state_root,
            template.header.expires_at,
            PRIORITY_FEE,
            template.header.salt,
            template.header.signer,
            call,
        )
        .unwrap();
        let transaction = sign_unchecked(&body, &env.keys[1], rng);

        let twin = transfer(&env, 1, recipient, 1, salt, rng);
        let valid = transfer(&env, 2, recipient, 1, salt, rng);
        assert_refused_and_aborted(&env, &transaction, &twin, &valid, "input", rng);
    }
    assert_eq!(env.public_balance(recipient), 8);
}

/// Returns the compute spend of a `transfer_public` signed execution.
fn transfer_spend(env: &Env) -> u64 {
    let version = CurrentNetwork::CONSENSUS_VERSION(env.height() + 1).unwrap();
    signed_execution_compute_spend_in_microcredits(SignedFunction::TransferPublic, version)
}

/// Returns the finalize state of the env's next block with the given block spend limit.
fn state_with_spend_limit(env: &Env, block_spend_limit: u64) -> FinalizeGlobalState {
    let state = env.next_state();
    FinalizeGlobalState::from(
        state.block_round(),
        state.block_height(),
        state.block_timestamp(),
        [0u8; 32],
        Some(block_spend_limit),
        None,
    )
}

/// The ratifications, the confirmed transactions, and the aborted transactions with their reasons.
type Speculation =
    (Ratifications<CurrentNetwork>, Transactions<CurrentNetwork>, Vec<(Transaction<CurrentNetwork>, String)>);

/// Speculates on `candidates` in the env's next block under the given block spend limit.
pub(super) fn speculate_with_spend_limit(
    env: &Env,
    candidates: &[Transaction<CurrentNetwork>],
    block_spend_limit: u64,
) -> Speculation {
    let (ratifications, confirmed, aborted, _) = env
        .vm
        .atomic_speculate(
            state_with_spend_limit(env, block_spend_limit),
            CurrentNetwork::BLOCK_TIME as i64,
            None,
            vec![],
            None.into(),
            candidates.to_vec(),
            BlockControls::default(),
        )
        .unwrap();
    (ratifications, confirmed.into_iter().collect(), aborted)
}

/// Runs `check_speculate` on a block of the given parts under the given block spend limit.
fn check_with_spend_limit(
    env: &Env,
    ratifications: &Ratifications<CurrentNetwork>,
    transactions: &Transactions<CurrentNetwork>,
    block_spend_limit: u64,
    rng: &mut TestRng,
) -> Result<Vec<FinalizeOperation<CurrentNetwork>>> {
    env.vm.check_speculate(
        state_with_spend_limit(env, block_spend_limit),
        CurrentNetwork::BLOCK_TIME as i64,
        ratifications,
        &None.into(),
        transactions,
        rng,
    )
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_compute_spend_matches_execution() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let consensus_version = CurrentNetwork::CONSENSUS_VERSION(env.height() + 1).unwrap();
    let process = env.vm.process();

    // The spend of the signed execution is the spend of an execution of `credits.aleo/transfer_public`.
    let execution = env.credits(&env.keys[1], "transfer_public", &[recipient.to_string(), "1u64".to_string()], rng);
    let execution_spend = transaction_compute_spend_in_microcredits(process, &execution, consensus_version).unwrap();
    let signed_execution = transfer(&env, 0, recipient, 1, 0, rng);
    let signed_execution_spend =
        transaction_compute_spend_in_microcredits(process, &signed_execution, consensus_version).unwrap();
    assert_eq!(signed_execution_spend, execution_spend);
    assert_eq!(signed_execution_spend, transfer_spend(&env));

    // The base fee of the signed execution covers its compute spend, as the base fee of the execution does.
    assert_eq!(total_fee(&signed_execution), 1_000 + 425 + TRANSFER_PUBLIC_SPEND + PRIORITY_FEE);
    assert!(TRANSFER_PUBLIC_SPEND >= signed_execution_spend);
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_base_fee_without_the_compute_charge_refused() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let signer = env.address(3);
    let recipient = fresh_address(rng);
    let spend = transfer_spend(&env);

    // A base fee of the operation cost and the storage charge alone is refused at inclusion, and the block aborts it.
    let mut storage_only = body(&env, signer, recipient, 1, 10, 1);
    let size = u64::try_from(sign(storage_only.clone(), &env.keys[3], rng).to_bytes_le().unwrap().len()).unwrap();
    storage_only.header.base_fee = 1_000 + size;
    let storage_only = sign(storage_only, &env.keys[3], rng);
    let error = env.vm.check_transaction(&storage_only, None, rng).unwrap_err().to_string();
    assert!(error.contains("insufficient base fee"), "{error}");

    // The minimum base fee adds the compute spend, and a signed execution that pays it is accepted.
    let full = sign(body(&env, signer, recipient, 1, 10, 2), &env.keys[3], rng);
    assert_eq!(full.signed_execution().unwrap().body.header.base_fee, 1_000 + size + spend);
    env.vm.check_transaction(&full, None, rng).unwrap();
    let block = env.add_block(&[storage_only.clone(), full.clone()], rng);
    assert_eq!(outcome(&block, &storage_only), "aborted");
    assert_eq!(outcome(&block, &full), "accepted");
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_block_spend_limit_with_executions() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let spend = transfer_spend(&env);
    let execute = |signer: usize, rng: &mut TestRng| {
        env.credits(&env.keys[signer], "transfer_public", &[recipient.to_string(), "1u64".to_string()], rng)
    };
    let candidates = [
        transfer(&env, 0, recipient, 1, 0, rng),
        execute(1, rng),
        transfer(&env, 2, recipient, 1, 1, rng),
        transfer(&env, 3, recipient, 1, 2, rng),
        execute(2, rng),
    ];

    // A limit of three transfers confirms the first three candidates and aborts the two that cross it.
    let (ratifications, confirmed, aborted) = speculate_with_spend_limit(&env, &candidates, 3 * spend);
    let confirmed_ids: Vec<_> = confirmed.iter().map(|tx| tx.to_unconfirmed_transaction_id().unwrap()).collect();
    assert_eq!(confirmed_ids, candidates[..3].iter().map(Transaction::id).collect::<Vec<_>>());
    assert!(confirmed.iter().all(ConfirmedTransaction::is_accepted));
    assert_eq!(aborted.len(), 2);
    for ((transaction, reason), candidate) in aborted.iter().zip_eq(&candidates[3..]) {
        assert_eq!(transaction.id(), candidate.id());
        assert_eq!(reason, &format!("Exceeds the block spend limit with compute_spend: '{spend}'"));
    }

    // One microcredit less aborts the third candidate, which is a signed execution.
    let (_, fewer, aborted) = speculate_with_spend_limit(&env, &candidates, 3 * spend - 1);
    assert_eq!(fewer.len(), 2);
    assert_eq!(
        aborted.iter().map(|(tx, _)| tx.id()).collect::<Vec<_>>(),
        candidates[2..].iter().map(Transaction::id).collect::<Vec<_>>()
    );

    // The checker accepts the builder's block under the same limit.
    check_with_spend_limit(&env, &ratifications, &confirmed, 3 * spend, rng).unwrap();
    // The checker refuses a block whose confirmed transactions cross the limit at a signed execution.
    assert!(check_with_spend_limit(&env, &ratifications, &confirmed, 3 * spend - 1, rng).is_err());

    // The checker refuses a block whose confirmed signed executions alone cross the limit.
    let signed_executions = [candidates[0].clone(), candidates[2].clone(), candidates[3].clone()];
    let (ratifications, confirmed, aborted) = speculate_with_spend_limit(&env, &signed_executions, 3 * spend);
    assert_eq!(confirmed.len(), 3);
    assert!(aborted.is_empty());
    check_with_spend_limit(&env, &ratifications, &confirmed, 3 * spend, rng).unwrap();
    assert!(check_with_spend_limit(&env, &ratifications, &confirmed, 3 * spend - 1, rng).is_err());
}

#[test]
#[ignore = "slow"]
fn test_signed_execution_count_is_bounded_by_block_spend_only() {
    /// The number of signed execution candidates.
    const NUM_TRANSACTIONS: usize = 130;

    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let recipient = fresh_address(rng);
    let spend = transfer_spend(&env);
    let transactions: Vec<_> = (0..NUM_TRANSACTIONS)
        .map(|salt| transfer(&env, salt % 4, recipient, 1, u8::try_from(salt).unwrap(), rng))
        .collect();

    // A limit of one transfer less than the candidates aborts only the last candidate.
    let (_, confirmed, aborted) =
        speculate_with_spend_limit(&env, &transactions, (NUM_TRANSACTIONS as u64 - 1) * spend);
    assert_eq!(confirmed.len(), NUM_TRANSACTIONS - 1);
    assert_eq!(aborted.len(), 1);
    assert_eq!(aborted[0].0.id(), transactions[NUM_TRANSACTIONS - 1].id());
    assert_eq!(aborted[0].1, format!("Exceeds the block spend limit with compute_spend: '{spend}'"));

    // Without a block spend limit, the block confirms every candidate and passes `check_speculate`.
    let block = env.add_block(&transactions, rng);
    assert_eq!(block.transactions().len(), NUM_TRANSACTIONS);
    assert!(block.aborted_transaction_ids().is_empty());
    for transaction in &transactions {
        assert_eq!(outcome(&block, transaction), "accepted");
    }
    assert_eq!(env.public_balance(recipient), NUM_TRANSACTIONS as u64);
}
