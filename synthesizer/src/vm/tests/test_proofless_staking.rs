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

//! The proof-less staking calls through the VM: `bond_validator`, `bond_public`,
//! `unbond_public`, `claim_unbond_public` and `set_validator_state`. Each runs the finalize scope of
//! the `credits.aleo` function of the same name, so the tests compare it with an execution of that
//! function, and check the three finalize outcomes and the checks at inclusion.

use super::{
    test_deployment_freeze::{Env, outcome},
    test_proofless_execution::{
        PRIORITY_FEE,
        TRANSFER_PUBLIC_SPEND,
        action_body,
        activation_height,
        confirmed_operations,
        env_before_activation,
        sign,
        speculate_with_spend_limit,
        total_fee,
    },
    *,
};

use crate::vm::PROOFLESS_EXECUTION_CONSENSUS_VERSION;

use snarkvm_ledger_block::ProoflessCall;
use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};

type CurrentAction = ProoflessCall<CurrentNetwork>;
type CurrentAddress = Address<CurrentNetwork>;
type CurrentKey = PrivateKey<CurrentNetwork>;

/// The mappings of `credits.aleo` that the staking functions read and write.
const STAKING_MAPPINGS: [&str; 7] =
    ["committee", "delegated", "metadata", "bonded", "unbonding", "account", "withdraw"];
/// The number of blocks between an unbond and the first block that accepts its claim.
const UNBONDING_BLOCKS: u32 = 360;
/// One credit, in microcredits.
const CREDIT: u64 = 1_000_000;
/// The key of `credits.aleo/metadata` that holds the number of committee members.
const COMMITTEE_SIZE_KEY: &str = "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc";
/// The key of `credits.aleo/metadata` that holds the number of delegators.
const DELEGATORS_KEY: &str = "aleo1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqanmpl0";

/// The compute spend of each proof-less staking call at the proof-less execution version, in the order of the
/// function tags.
const BOND_VALIDATOR_SPEND: u64 = 4_702;
const BOND_PUBLIC_SPEND: u64 = 4_102;
const UNBOND_PUBLIC_SPEND: u64 = 9_397;
const CLAIM_UNBOND_PUBLIC_SPEND: u64 = 1_735;
const SET_VALIDATOR_STATE_SPEND: u64 = 714;

/// Returns a new account: its key and its address.
fn account(rng: &mut TestRng) -> (CurrentKey, CurrentAddress) {
    let key = PrivateKey::new(rng).unwrap();
    let address = Address::try_from(&key).unwrap();
    (key, address)
}

/// Returns a signed proof-less execution of `action` from `key`, valid for ten blocks from the env's next block.
fn proofless_execution(
    env: &Env,
    key: &CurrentKey,
    action: &CurrentAction,
    salt: u8,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    sign(action_body(env, Address::try_from(key).unwrap(), *action, 10, salt), key, rng)
}

/// Returns the inputs of the `credits.aleo` function that `action` mirrors.
fn inputs(action: &CurrentAction) -> Vec<String> {
    match *action {
        ProoflessCall::BondValidator { withdrawal, amount, commission } => {
            vec![withdrawal.to_string(), format!("{amount}u64"), format!("{commission}u8")]
        }
        ProoflessCall::BondPublic { validator, withdrawal, amount } => {
            vec![validator.to_string(), withdrawal.to_string(), format!("{amount}u64")]
        }
        ProoflessCall::UnbondPublic { staker, amount } => vec![staker.to_string(), format!("{amount}u64")],
        ProoflessCall::ClaimUnbondPublic { staker } => vec![staker.to_string()],
        ProoflessCall::SetValidatorState { is_open } => vec![is_open.to_string()],
        ProoflessCall::TransferPublic { recipient, amount } => vec![recipient.to_string(), format!("{amount}u64")],
    }
}

/// Adds a block in which validator 0 transfers each amount to its address, with proof-less executions.
fn fund(env: &Env, amounts: &[(CurrentAddress, u64)], rng: &mut TestRng) {
    let transfers: Vec<_> = amounts
        .iter()
        .enumerate()
        .map(|(salt, (recipient, amount))| {
            let action = ProoflessCall::TransferPublic { recipient: *recipient, amount: *amount };
            proofless_execution(env, &env.keys[0], &action, u8::try_from(salt).unwrap(), rng)
        })
        .collect();
    let block = env.add_block(&transfers, rng);
    for transfer in &transfers {
        assert_eq!(outcome(&block, transfer), "accepted");
    }
}

/// Returns the committed entries of `credits.aleo/{name}`.
fn entries(env: &Env, name: &str) -> Vec<(Plaintext<CurrentNetwork>, Value<CurrentNetwork>)> {
    env.vm.finalize_store().get_mapping_confirmed(ProgramID::credits(), Identifier::from_str(name).unwrap()).unwrap()
}

/// Returns the committed value of `credits.aleo/{name}[{address}]`.
fn entry(env: &Env, name: &str, address: CurrentAddress) -> Option<Value<CurrentNetwork>> {
    env.mapping("credits.aleo", name, Plaintext::from(Literal::Address(address)))
}

/// Returns the value that `literal` spells.
fn value(literal: &str) -> Option<Value<CurrentNetwork>> {
    Some(Value::from_str(literal).unwrap())
}

/// Returns the microcredits of a `u64` value, or of the `microcredits` member of a struct value.
fn microcredits(value: &Value<CurrentNetwork>) -> u64 {
    match value {
        Value::Plaintext(Plaintext::Literal(Literal::U64(amount), _)) => **amount,
        Value::Plaintext(Plaintext::Struct(members, _)) => {
            match members.get(&Identifier::from_str("microcredits").unwrap()) {
                Some(Plaintext::Literal(Literal::U64(amount), _)) => **amount,
                member => panic!("Unexpected member {member:?}"),
            }
        }
        value => panic!("Unexpected value {value}"),
    }
}

/// Returns the public balance of `address`, or zero if it has none.
fn balance(env: &Env, address: CurrentAddress) -> u64 {
    entry(env, "account", address).as_ref().map_or(0, microcredits)
}

/// Returns the count that `credits.aleo/metadata` holds under `key`, or zero if it has none.
fn metadata(env: &Env, key: &str) -> u32 {
    match entry(env, "metadata", Address::from_str(key).unwrap()) {
        None => 0,
        Some(Value::Plaintext(Plaintext::Literal(Literal::U32(count), _))) => *count,
        Some(value) => panic!("Unexpected count {value}"),
    }
}

/// Returns the microcredits in public balances, bonds and unbonding balances.
fn supply(env: &Env) -> u64 {
    ["account", "bonded", "unbonding"]
        .iter()
        .flat_map(|name| entries(env, name))
        .map(|(_, value)| microcredits(&value))
        .sum()
}

/// Returns the committed entries of `STAKING_MAPPINGS`, sorted by key, after each address gets back
/// the given fees. Two networks that differ only in fees paid return the same state.
fn state_without_fees(env: &Env, fees: &HashMap<CurrentAddress, u64>) -> Vec<Vec<(String, String)>> {
    let mut state = Vec::with_capacity(STAKING_MAPPINGS.len());
    for name in STAKING_MAPPINGS {
        let mut mapping: Vec<_> = entries(env, name)
            .into_iter()
            .map(|(key, value)| match (name, &key) {
                ("account", Plaintext::Literal(Literal::Address(address), _)) => {
                    let balance = microcredits(&value) + fees.get(address).copied().unwrap_or(0);
                    (key.to_string(), balance.to_string())
                }
                _ => (key.to_string(), value.to_string()),
            })
            .collect();
        mapping.sort();
        state.push(mapping);
    }
    state
}

/// Returns the committed entries of `STAKING_MAPPINGS`, sorted by key.
fn state(env: &Env) -> Vec<Vec<(String, String)>> {
    state_without_fees(env, &HashMap::new())
}

/// Returns the compute spend of `transaction` in the env's next block.
fn spend(env: &Env, transaction: &Transaction<CurrentNetwork>) -> u64 {
    let consensus_version = CurrentNetwork::CONSENSUS_VERSION(env.height() + 1).unwrap();
    transaction_compute_spend_in_microcredits(env.vm.process(), transaction, consensus_version).unwrap()
}

/// Adds a block with a proof-less execution of `action` from `key`, and asserts that it is accepted with the given
/// number of finalize operations, the fee debit included. Returns the fee.
fn accept(env: &Env, key: &CurrentKey, action: &CurrentAction, operations: usize, rng: &mut TestRng) -> u64 {
    let transaction = proofless_execution(env, key, action, 0, rng);
    env.vm.check_transaction(&transaction, None, rng).unwrap();
    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&block, &transaction), "accepted", "{}", action.function_name());
    let confirmed = block.transactions().get(&transaction.id()).unwrap();
    assert!(matches!(confirmed, ConfirmedTransaction::AcceptedProoflessExecution(0, _, _)));
    assert_eq!(confirmed.num_finalize(), operations, "{}", action.function_name());
    assert!(env.vm.finalize_store().get_rejected_reason(&transaction.id()).unwrap().is_none());
    total_fee(&transaction)
}

/// Adds a block with a proof-less execution of `action` from `key`, and asserts that inclusion accepts it and
/// finalize rejects it: only the fee debit persists, and the reason names the `credits.aleo`
/// function. Returns the fee.
fn reject(env: &Env, key: &CurrentKey, action: &CurrentAction, rng: &mut TestRng) -> u64 {
    let function = action.function_name();
    let transaction = proofless_execution(env, key, action, 0, rng);
    let fee = total_fee(&transaction);
    env.vm.check_transaction(&transaction, None, rng).unwrap();
    let state_before = state(env);

    let block = env.add_block(std::slice::from_ref(&transaction), rng);
    assert_eq!(outcome(&block, &transaction), "rejected", "{function}");
    let confirmed = block.transactions().get(&transaction.id()).unwrap();
    assert!(matches!(confirmed, ConfirmedTransaction::RejectedProoflessExecution(0, _, _)));
    assert_eq!(confirmed.num_finalize(), 1);
    assert_eq!(confirmed.to_unconfirmed_transaction_id().unwrap(), transaction.id());
    // The state is the one before the block, but for the fee.
    let fees = HashMap::from([(Address::try_from(key).unwrap(), fee)]);
    assert_eq!(state_without_fees(env, &fees), state_before, "{function}");
    assert_ne!(state(env), state_before, "{function}");
    // The rejection is recorded against the `credits.aleo` function.
    let credits = ProgramID::credits();
    let edition = env.vm.process().get_latest_edition_for_program(&credits);
    assert_eq!(
        env.vm.finalize_store().get_rejected_reason(&transaction.id()).unwrap(),
        Some(RejectedReason::VM(Some((credits, edition)), Some(Identifier::from_str(function).unwrap())))
    );
    fee
}

/// Returns one staking action of each kind from validator 1, which passes the checks at inclusion.
fn sample_actions(env: &Env, rng: &mut TestRng) -> [CurrentAction; 5] {
    let (_, other) = account(rng);
    [
        ProoflessCall::BondValidator { withdrawal: other, amount: CREDIT, commission: 100 },
        ProoflessCall::BondPublic { validator: env.address(2), withdrawal: other, amount: CREDIT },
        ProoflessCall::UnbondPublic { staker: env.address(1), amount: CREDIT },
        ProoflessCall::ClaimUnbondPublic { staker: env.address(1) },
        ProoflessCall::SetValidatorState { is_open: false },
    ]
}

#[test]
fn test_proofless_staking_compute_spend() {
    let rng = &mut TestRng::default();
    let (_, address) = account(rng);
    let actions = [
        ProoflessCall::BondValidator { withdrawal: address, amount: CREDIT, commission: 0 },
        ProoflessCall::BondPublic { validator: address, withdrawal: address, amount: CREDIT },
        ProoflessCall::UnbondPublic { staker: address, amount: CREDIT },
        ProoflessCall::ClaimUnbondPublic { staker: address },
        ProoflessCall::SetValidatorState { is_open: true },
    ];
    let spends = actions.map(|action| proofless_execution_compute_spend_in_microcredits(&action));
    let expected = [
        BOND_VALIDATOR_SPEND,
        BOND_PUBLIC_SPEND,
        UNBOND_PUBLIC_SPEND,
        CLAIM_UNBOND_PUBLIC_SPEND,
        SET_VALIDATOR_STATE_SPEND,
    ];
    assert_eq!(spends, expected);
    // Each spend is within the transaction spend limit, so the checks at inclusion accept the action.
    let limit = consensus_config_value_by_version!(
        CurrentNetwork,
        TRANSACTION_SPEND_LIMIT,
        PROOFLESS_EXECUTION_CONSENSUS_VERSION
    );
    assert!(spends.iter().all(|spend| *spend <= limit.unwrap()));
}

#[test]
#[ignore = "slow"]
fn test_proofless_staking_refused_before_activation() {
    let rng = &mut TestRng::default();
    let env = Env::new(rng);
    env.advance_to(activation_height() - 2, rng);
    let state_before = state(&env);

    // The block builder refuses each proof-less staking call for the block before the activation.
    let transactions: Vec<_> = sample_actions(&env, rng)
        .into_iter()
        .enumerate()
        .map(|(salt, action)| proofless_execution(&env, &env.keys[1], &action, u8::try_from(salt).unwrap(), rng))
        .collect();
    for transaction in &transactions {
        let error = env.vm.check_transaction(transaction, None, rng).unwrap_err().to_string();
        assert!(error.contains("inactive"), "{error}");
    }
    // Speculation aborts them, and they write nothing.
    let block = env.add_block(&transactions, rng);
    assert_eq!(block.height(), activation_height() - 1);
    for transaction in &transactions {
        assert_eq!(outcome(&block, transaction), "aborted");
    }
    assert_eq!(state(&env), state_before);

    // The same actions, signed for the activation block, pass the checks at inclusion there.
    for (salt, action) in sample_actions(&env, rng).into_iter().enumerate() {
        let transaction = proofless_execution(&env, &env.keys[1], &action, u8::try_from(salt).unwrap(), rng);
        env.vm.check_transaction(&transaction, None, rng).unwrap();
    }
}

#[test]
#[ignore = "slow"]
fn test_proofless_staking_stateless_assertions_refused() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let signer = env.address(1);
    let (_, other) = account(rng);
    let state_before = state(&env);

    // One action for each assertion in the bodies of `bond_validator` and `bond_public`. No proof
    // enforces them for a proof-less execution, so inclusion refuses the action and a block aborts it.
    let refused = [
        (
            ProoflessCall::BondValidator { withdrawal: signer, amount: MIN_VALIDATOR_STAKE, commission: 0 },
            "withdrawal address of a validator",
        ),
        (ProoflessCall::BondValidator { withdrawal: other, amount: CREDIT - 1, commission: 0 }, "bond amount is below"),
        (
            ProoflessCall::BondValidator { withdrawal: other, amount: MIN_VALIDATOR_STAKE, commission: 101 },
            "commission exceeds",
        ),
        (
            ProoflessCall::BondPublic { validator: env.address(2), withdrawal: other, amount: CREDIT - 1 },
            "bond amount is below",
        ),
        (
            ProoflessCall::BondPublic { validator: signer, withdrawal: other, amount: MIN_DELEGATOR_STAKE },
            "bond to itself",
        ),
    ];
    for (action, expected) in refused {
        // A signer cannot sign the action, so sign another one and replace it, with the ID of the new body.
        let valid = ProoflessCall::SetValidatorState { is_open: true };
        let Transaction::ProoflessExecution(id, mut signed) = proofless_execution(&env, &env.keys[1], &valid, 0, rng)
        else {
            panic!("Expected a proof-less execution")
        };
        signed.body.action = action;
        signed.body.base_fee = signed.body.minimum_base_fee().unwrap();
        let id = Transaction::ProoflessExecution(id, signed.clone()).to_root().unwrap().into();
        let transaction = Transaction::ProoflessExecution(id, signed);

        // The checks at inclusion refuse it for the assertion, before they reach the signature.
        let error = env.vm.check_transaction(&transaction, None, rng).unwrap_err().to_string();
        assert!(error.contains(expected), "{expected}: {error}");
        // Speculation aborts it without the checks at inclusion, and with them.
        let (_, confirmed, aborted) = speculate_with_spend_limit(&env, std::slice::from_ref(&transaction), u64::MAX);
        assert!(confirmed.is_empty(), "{expected}");
        assert_eq!(aborted.len(), 1);
        assert!(aborted[0].1.contains(expected), "{expected}: {}", aborted[0].1);
        let block = env.add_block(std::slice::from_ref(&transaction), rng);
        assert_eq!(outcome(&block, &transaction), "aborted", "{expected}");
        assert_eq!(state(&env), state_before);
    }
}

/// Two networks with the same staking state. One takes each `credits.aleo` function as an execution
/// with a proof, the other as a proof-less execution.
struct Pair {
    executed: Env,
    direct: Env,
    /// The fees that each address has paid on each network since they held the same state.
    executed_fees: HashMap<CurrentAddress, u64>,
    direct_fees: HashMap<CurrentAddress, u64>,
}

impl Pair {
    /// Runs the `credits.aleo` function of `action` from `key` in the next block of each network: as an
    /// execution on one, as a proof-less execution on the other. Asserts that both are accepted with the same
    /// compute spend and the same finalize operations for the action, and leave the same state.
    fn step(&mut self, key: &CurrentKey, action: &CurrentAction, expected_spend: u64, rng: &mut TestRng) {
        let function = action.function_name();
        let payer = Address::try_from(key).unwrap();
        assert_eq!(self.executed.height(), self.direct.height());
        let execution = self.executed.credits(key, function, &inputs(action), rng);
        let proofless_execution = proofless_execution(&self.direct, key, action, 0, rng);

        // The compute spend of the proof-less execution is the one of the execution.
        assert_eq!(spend(&self.direct, &proofless_execution), spend(&self.executed, &execution), "{function}");
        assert_eq!(spend(&self.direct, &proofless_execution), expected_spend, "{function}");

        let executed_block = self.executed.add_block(std::slice::from_ref(&execution), rng);
        let direct_block = self.direct.add_block(std::slice::from_ref(&proofless_execution), rng);
        assert_eq!(outcome(&executed_block, &execution), "accepted", "{function}");
        assert_eq!(outcome(&direct_block, &proofless_execution), "accepted", "{function}");

        // An execution debits the fee after the function, and a proof-less execution before the action.
        let executed_operations = confirmed_operations(&executed_block, &execution);
        let direct_operations = confirmed_operations(&direct_block, &proofless_execution);
        let (executed_fee, executed_action) = executed_operations.split_last().unwrap();
        let (direct_fee, direct_action) = direct_operations.split_first().unwrap();
        // Both fee debits update the public balance of the payer.
        let FinalizeOperation::UpdateKeyValue(account_id, payer_id, _) = executed_fee else {
            panic!("Unexpected fee operation {executed_fee:?}")
        };
        let FinalizeOperation::UpdateKeyValue(direct_account_id, direct_payer_id, _) = direct_fee else {
            panic!("Unexpected fee operation {direct_fee:?}")
        };
        assert_eq!((account_id, payer_id), (direct_account_id, direct_payer_id), "{function}");
        // The action writes the same keys in the same order, with the same values. The value of a
        // public balance differs by the fees; the comparison of the states below covers it.
        assert!(!direct_action.is_empty());
        assert_eq!(executed_action.len(), direct_action.len(), "{function}");
        for (executed, direct) in executed_action.iter().zip_eq(direct_action) {
            match (executed, direct) {
                (
                    FinalizeOperation::InsertKeyValue(mapping_id, key_id, _),
                    FinalizeOperation::InsertKeyValue(direct_mapping_id, direct_key_id, _),
                )
                | (
                    FinalizeOperation::UpdateKeyValue(mapping_id, key_id, _),
                    FinalizeOperation::UpdateKeyValue(direct_mapping_id, direct_key_id, _),
                ) if mapping_id == account_id => {
                    assert_eq!((mapping_id, key_id), (direct_mapping_id, direct_key_id), "{function}")
                }
                _ => assert_eq!(executed, direct, "{function}"),
            }
        }

        // The states are the same, once each payer gets its fees back.
        *self.executed_fees.entry(payer).or_default() += *execution.fee_amount().unwrap();
        *self.direct_fees.entry(payer).or_default() += total_fee(&proofless_execution);
        assert_eq!(
            state_without_fees(&self.executed, &self.executed_fees),
            state_without_fees(&self.direct, &self.direct_fees),
            "{function}"
        );
    }
}

#[test]
#[ignore = "slow"]
fn test_proofless_staking_matches_execution() {
    let rng = &mut TestRng::default();
    let (validator_key, validator) = account(rng);
    let (_, validator_withdrawal) = account(rng);
    let (delegator_key, delegator) = account(rng);
    let (delegator_withdrawal_key, delegator_withdrawal) = account(rng);

    // Fund the new accounts on both networks, with the same proof-less executions.
    let funding = [
        (validator, MIN_VALIDATOR_STAKE + 100 * CREDIT),
        (delegator, MIN_DELEGATOR_STAKE + 100 * CREDIT),
        (delegator_withdrawal, 100 * CREDIT),
    ];
    let mut pair = Pair {
        executed: env_before_activation(rng),
        direct: env_before_activation(rng),
        executed_fees: HashMap::new(),
        direct_fees: HashMap::new(),
    };
    fund(&pair.executed, &funding, rng);
    fund(&pair.direct, &funding, rng);
    assert_eq!(state(&pair.executed), state(&pair.direct));
    let any_key = pair.direct.keys[1];

    // A new validator bonds, and joins the committee.
    let action =
        ProoflessCall::BondValidator { withdrawal: validator_withdrawal, amount: MIN_VALIDATOR_STAKE, commission: 10 };
    pair.step(&validator_key, &action, BOND_VALIDATOR_SPEND, rng);
    assert!(entry(&pair.direct, "committee", validator).is_some());
    // A new delegator bonds to it.
    let action = ProoflessCall::BondPublic { validator, withdrawal: delegator_withdrawal, amount: MIN_DELEGATOR_STAKE };
    pair.step(&delegator_key, &action, BOND_PUBLIC_SPEND, rng);
    assert!(entry(&pair.direct, "bonded", delegator).is_some());
    // The validator closes to new stakers.
    pair.step(&validator_key, &ProoflessCall::SetValidatorState { is_open: false }, SET_VALIDATOR_STATE_SPEND, rng);
    // The withdrawal address of the delegator unbonds the whole stake of the delegator.
    let claim_height = pair.direct.height() + 1 + UNBONDING_BLOCKS;
    let action = ProoflessCall::UnbondPublic { staker: delegator, amount: MIN_DELEGATOR_STAKE };
    pair.step(&delegator_withdrawal_key, &action, UNBOND_PUBLIC_SPEND, rng);
    assert!(entry(&pair.direct, "unbonding", delegator).is_some());
    // At the unbonding height, another account claims for the delegator.
    pair.executed.advance_to(claim_height - 1, rng);
    pair.direct.advance_to(claim_height - 1, rng);
    pair.step(&any_key, &ProoflessCall::ClaimUnbondPublic { staker: delegator }, CLAIM_UNBOND_PUBLIC_SPEND, rng);
    assert!(entry(&pair.direct, "unbonding", delegator).is_none());
    // An account transfers to a new account, which inserts its balance, then to itself and to an account
    // that holds a balance, which update theirs.
    let (_, recipient) = account(rng);
    let payer = Address::try_from(&any_key).unwrap();
    for recipient in [recipient, payer, delegator] {
        let action = ProoflessCall::TransferPublic { recipient, amount: CREDIT };
        pair.step(&any_key, &action, TRANSFER_PUBLIC_SPEND, rng);
    }
    assert!(entry(&pair.direct, "account", recipient).is_some());
    assert_eq!(pair.direct_fees.len(), 4);
}

#[test]
#[ignore = "slow"]
fn test_proofless_staking_cycle() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let (validator_key, validator) = account(rng);
    let (validator_withdrawal_key, validator_withdrawal) = account(rng);
    let (delegator_key, delegator) = account(rng);
    let (delegator_withdrawal_key, delegator_withdrawal) = account(rng);
    let any_key = env.keys[1];
    let supply_before = supply(&env);
    let committee_size = metadata(&env, COMMITTEE_SIZE_KEY);
    let delegators = metadata(&env, DELEGATORS_KEY);

    // Fund the new accounts. The withdrawal address of the delegator gets the fee of one unbond.
    let unbond = ProoflessCall::UnbondPublic { staker: delegator, amount: MIN_DELEGATOR_STAKE };
    let unbond_fee = total_fee(&proofless_execution(&env, &delegator_withdrawal_key, &unbond, 0, rng));
    assert_eq!(unbond_fee, 1_000 + 389 + UNBOND_PUBLIC_SPEND + PRIORITY_FEE);
    let funding = [
        (validator, MIN_VALIDATOR_STAKE + CREDIT),
        (validator_withdrawal, CREDIT),
        (delegator, MIN_DELEGATOR_STAKE + CREDIT),
        (delegator_withdrawal, unbond_fee),
    ];
    fund(&env, &funding, rng);
    let mut fees = funding.iter().map(|_| 1_000 + 389 + TRANSFER_PUBLIC_SPEND + PRIORITY_FEE).sum::<u64>();
    assert_eq!(supply(&env) + fees, supply_before);

    // A new validator bonds, and joins the committee, open to stakers.
    let action =
        ProoflessCall::BondValidator { withdrawal: validator_withdrawal, amount: MIN_VALIDATOR_STAKE, commission: 10 };
    let fee = accept(&env, &validator_key, &action, 7, rng);
    assert_eq!(fee, 1_000 + 390 + BOND_VALIDATOR_SPEND + PRIORITY_FEE);
    fees += fee;
    assert_eq!(entry(&env, "committee", validator), value("{ is_open: true, commission: 10u8 }"));
    assert_eq!(
        entry(&env, "bonded", validator),
        value(&format!("{{ validator: {validator}, microcredits: {MIN_VALIDATOR_STAKE}u64 }}"))
    );
    assert_eq!(entry(&env, "delegated", validator), value(&format!("{MIN_VALIDATOR_STAKE}u64")));
    assert_eq!(entry(&env, "withdraw", validator), value(&validator_withdrawal.to_string()));
    assert_eq!(metadata(&env, COMMITTEE_SIZE_KEY), committee_size + 1);
    assert_eq!(balance(&env, validator), CREDIT - fee);

    // A delegator bonds to the new validator.
    let action = ProoflessCall::BondPublic { validator, withdrawal: delegator_withdrawal, amount: MIN_DELEGATOR_STAKE };
    let fee = accept(&env, &delegator_key, &action, 6, rng);
    assert_eq!(fee, 1_000 + 422 + BOND_PUBLIC_SPEND + PRIORITY_FEE);
    fees += fee;
    assert_eq!(
        entry(&env, "bonded", delegator),
        value(&format!("{{ validator: {validator}, microcredits: {MIN_DELEGATOR_STAKE}u64 }}"))
    );
    let delegated = MIN_VALIDATOR_STAKE + MIN_DELEGATOR_STAKE;
    assert_eq!(entry(&env, "delegated", validator), value(&format!("{delegated}u64")));
    assert_eq!(entry(&env, "withdraw", delegator), value(&delegator_withdrawal.to_string()));
    assert_eq!(metadata(&env, DELEGATORS_KEY), delegators + 1);
    assert_eq!(balance(&env, delegator), CREDIT - fee);

    // The validator closes to new stakers, and opens again.
    let fee = accept(&env, &validator_key, &ProoflessCall::SetValidatorState { is_open: false }, 2, rng);
    assert_eq!(fee, 1_000 + 349 + SET_VALIDATOR_STATE_SPEND + PRIORITY_FEE);
    fees += fee;
    assert_eq!(entry(&env, "committee", validator), value("{ is_open: false, commission: 10u8 }"));
    fees += accept(&env, &validator_key, &ProoflessCall::SetValidatorState { is_open: true }, 2, rng);
    assert_eq!(entry(&env, "committee", validator), value("{ is_open: true, commission: 10u8 }"));

    // The withdrawal address of the delegator unbonds the whole stake of the delegator, with its last microcredit.
    let claim_height = env.height() + 1 + UNBONDING_BLOCKS;
    fees += accept(&env, &delegator_withdrawal_key, &unbond, 5, rng);
    assert_eq!(
        entry(&env, "unbonding", delegator),
        value(&format!("{{ microcredits: {MIN_DELEGATOR_STAKE}u64, height: {claim_height}u32 }}"))
    );
    assert_eq!(entry(&env, "bonded", delegator), None);
    assert_eq!(entry(&env, "delegated", validator), value(&format!("{MIN_VALIDATOR_STAKE}u64")));
    assert_eq!(metadata(&env, DELEGATORS_KEY), delegators);
    assert_eq!(balance(&env, delegator_withdrawal), 0);

    // The withdrawal address of the validator unbonds the whole stake of the validator, which leaves the committee.
    let action = ProoflessCall::UnbondPublic { staker: validator, amount: MIN_VALIDATOR_STAKE };
    fees += accept(&env, &validator_withdrawal_key, &action, 6, rng);
    assert_eq!(entry(&env, "committee", validator), None);
    assert_eq!(entry(&env, "bonded", validator), None);
    assert_eq!(metadata(&env, COMMITTEE_SIZE_KEY), committee_size);
    assert_eq!(
        entry(&env, "unbonding", validator),
        value(&format!("{{ microcredits: {MIN_VALIDATOR_STAKE}u64, height: {}u32 }}", claim_height + 1))
    );

    // One block before the unbonding height, a claim is rejected, and its fee is charged.
    let claim = ProoflessCall::ClaimUnbondPublic { staker: delegator };
    env.advance_to(claim_height - 2, rng);
    fees += reject(&env, &any_key, &claim, rng);
    assert_eq!(env.height(), claim_height - 1);

    // At the unbonding height, the withdrawal address cannot pay the fee out of the claim: the checks at
    // inclusion read its balance before the block, so its claim is aborted. The claim of another account
    // is accepted.
    let unpayable = proofless_execution(&env, &delegator_withdrawal_key, &claim, 0, rng);
    let error = env.vm.check_transaction(&unpayable, None, rng).unwrap_err().to_string();
    assert!(error.contains("insufficient public balance"), "{error}");
    let payable = proofless_execution(&env, &any_key, &claim, 0, rng);
    let block = env.add_block(&[unpayable.clone(), payable.clone()], rng);
    assert_eq!(block.height(), claim_height);
    assert_eq!(outcome(&block, &unpayable), "aborted");
    assert_eq!(outcome(&block, &payable), "accepted");
    assert_eq!(block.transactions().get(&payable.id()).unwrap().num_finalize(), 4);
    fees += total_fee(&payable);
    assert_eq!(balance(&env, delegator_withdrawal), MIN_DELEGATOR_STAKE);
    assert_eq!(entry(&env, "unbonding", delegator), None);
    assert_eq!(entry(&env, "withdraw", delegator), None);

    // The next block accepts the claim of the validator's stake.
    fees += accept(&env, &any_key, &ProoflessCall::ClaimUnbondPublic { staker: validator }, 4, rng);
    assert_eq!(env.height(), claim_height + 1);
    assert_eq!(entry(&env, "unbonding", validator), None);
    assert_eq!(entry(&env, "withdraw", validator), None);
    assert_eq!(entry(&env, "delegated", validator), value("0u64"));

    // The balances add up: every microcredit is in a public balance, or it was a fee.
    assert_eq!(supply(&env) + fees, supply_before);
    let validator_fees = balance(&env, validator_withdrawal) - MIN_VALIDATOR_STAKE;
    assert_eq!(validator_fees, CREDIT - (1_000 + 389 + UNBOND_PUBLIC_SPEND + PRIORITY_FEE));
    assert_eq!(entries(&env, "unbonding").len(), 0);
}

#[test]
#[ignore = "slow"]
fn test_proofless_staking_rejected_and_aborted() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let (delegator_key, delegator) = account(rng);
    let (_, withdrawal) = account(rng);
    fund(&env, &[(delegator, MIN_DELEGATOR_STAKE + CREDIT)], rng);

    // A new delegator bonds less than the least stake of a delegator.
    let action = ProoflessCall::BondPublic { validator: env.address(1), withdrawal, amount: MIN_DELEGATOR_STAKE - 1 };
    reject(&env, &delegator_key, &action, rng);

    // A delegator bonds to a closed validator.
    accept(&env, &env.keys[3], &ProoflessCall::SetValidatorState { is_open: false }, 2, rng);
    let action = ProoflessCall::BondPublic { validator: env.address(3), withdrawal, amount: MIN_DELEGATOR_STAKE };
    reject(&env, &delegator_key, &action, rng);

    // An account that is not a withdrawal address of the staker or of its validator unbonds.
    let action = ProoflessCall::UnbondPublic { staker: env.address(2), amount: CREDIT };
    reject(&env, &env.keys[1], &action, rng);

    // A claim before the unbonding height.
    let action = ProoflessCall::UnbondPublic { staker: env.address(2), amount: CREDIT };
    accept(&env, &env.keys[2], &action, 4, rng);
    assert!(entry(&env, "unbonding", env.address(2)).is_some());
    reject(&env, &env.keys[1], &ProoflessCall::ClaimUnbondPublic { staker: env.address(2) }, rng);

    // An account that is not a validator sets a validator state.
    reject(&env, &delegator_key, &ProoflessCall::SetValidatorState { is_open: true }, rng);

    // The finalize scope reads the balance after the fee debit. A bond of the balance less the fee, plus one
    // microcredit, is rejected. A bond of the balance less the fee is accepted, and leaves a balance of zero.
    let bond = |amount: u64| ProoflessCall::BondPublic { validator: env.address(1), withdrawal, amount };
    let fee = total_fee(&proofless_execution(&env, &delegator_key, &bond(MIN_DELEGATOR_STAKE), 0, rng));
    let amount = balance(&env, delegator) - fee + 1;
    assert!(amount > MIN_DELEGATOR_STAKE);
    reject(&env, &delegator_key, &bond(amount), rng);
    let amount = balance(&env, delegator) - fee;
    accept(&env, &delegator_key, &bond(amount), 6, rng);
    assert_eq!(balance(&env, delegator), 0);
    assert_eq!(
        entry(&env, "bonded", delegator),
        value(&format!("{{ validator: {}, microcredits: {amount}u64 }}", env.address(1)))
    );

    // An account that cannot pay the fee: the checks at inclusion refuse the proof-less execution, and the block aborts
    // it, with no write.
    let state_before = state(&env);
    let (poor_key, _) = account(rng);
    let refused = [
        (proofless_execution(&env, &poor_key, &bond(MIN_DELEGATOR_STAKE), 0, rng), "has no public balance"),
        (
            proofless_execution(&env, &delegator_key, &ProoflessCall::SetValidatorState { is_open: true }, 0, rng),
            "insufficient public balance",
        ),
    ];
    for (transaction, expected) in &refused {
        let error = env.vm.check_transaction(transaction, None, rng).unwrap_err().to_string();
        assert!(error.contains(expected), "{expected}: {error}");
    }
    let transactions = refused.map(|(transaction, _)| transaction);
    let block = env.add_block(&transactions, rng);
    for transaction in &transactions {
        assert_eq!(outcome(&block, transaction), "aborted");
        assert!(env.vm.block_store().get_transaction(&transaction.id()).is_err());
    }
    assert_eq!(state(&env), state_before);
}

#[test]
#[ignore = "slow"]
fn test_proofless_execution_bond_validator_within_committee_size() {
    let rng = &mut TestRng::default();
    let env = env_before_activation(rng);
    let max_committee_size =
        usize::from(consensus_config_value!(CurrentNetwork, MAX_CERTIFICATES, activation_height()).unwrap());
    let bond = |withdrawal, amount| ProoflessCall::BondValidator { withdrawal, amount, commission: 0 };

    // The genesis validators fund new validators in turn. Each new validator has a withdrawal address.
    let num_new_validators = max_committee_size + 1 - entries(&env, "committee").len();
    let validators: Vec<_> = (0..num_new_validators).map(|_| (account(rng), account(rng).1)).collect();
    let transfers: Vec<_> = validators
        .iter()
        .enumerate()
        .map(|(index, ((_, address), _))| {
            let action =
                ProoflessCall::TransferPublic { recipient: *address, amount: MIN_VALIDATOR_STAKE + 2 * CREDIT };
            proofless_execution(&env, &env.keys[index % env.keys.len()], &action, u8::try_from(index).unwrap(), rng)
        })
        .collect();
    let block = env.add_block(&transfers, rng);
    assert!(transfers.iter().all(|transfer| outcome(&block, transfer) == "accepted"));

    // All but two of the new validators bond. The committee is then one member short of the maximum size.
    let bonds: Vec<_> = validators[2..]
        .iter()
        .map(|((key, _), withdrawal)| proofless_execution(&env, key, &bond(*withdrawal, MIN_VALIDATOR_STAKE), 0, rng))
        .collect();
    let block = env.add_block(&bonds, rng);
    assert!(bonds.iter().all(|transaction| outcome(&block, transaction) == "accepted"));
    assert_eq!(entries(&env, "committee").len(), max_committee_size - 1);

    // A new validator fills the committee.
    let ((member_key, member), member_withdrawal) = &validators[0];
    accept(&env, member_key, &bond(*member_withdrawal, MIN_VALIDATOR_STAKE), 7, rng);
    let committee = entries(&env, "committee");
    assert_eq!(committee.len(), max_committee_size);

    // Another new validator is rejected with its fee charged, and the committee is unchanged.
    let ((outsider_key, outsider), outsider_withdrawal) = &validators[1];
    reject(&env, outsider_key, &bond(*outsider_withdrawal, MIN_VALIDATOR_STAKE), rng);
    assert_eq!(entries(&env, "committee"), committee);
    assert_eq!(entry(&env, "committee", *outsider), None);
    assert_eq!(entry(&env, "bonded", *outsider), None);

    // A member of the full committee bonds more.
    accept(&env, member_key, &bond(*member_withdrawal, CREDIT), 5, rng);
    assert_eq!(entries(&env, "committee").len(), max_committee_size);
    let stake = MIN_VALIDATOR_STAKE + CREDIT;
    assert_eq!(entry(&env, "bonded", *member), value(&format!("{{ validator: {member}, microcredits: {stake}u64 }}")));
}
