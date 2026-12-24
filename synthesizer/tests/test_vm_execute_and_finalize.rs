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

mod utilities;

use std::{
    collections::HashMap,
    ffi::OsStr,
    panic::AssertUnwindSafe,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use snarkvm_console::{
    account::{PrivateKey, ViewKey},
    network::prelude::*,
    program::{Entry, Identifier, Literal, Plaintext, ProgramID, Record, U64, Value},
    types::{Boolean, Field},
};
use snarkvm_ledger_block::{
    Block,
    ConfirmedTransaction,
    Header,
    Metadata,
    Ratifications,
    Transaction,
    Transactions,
    Transition,
};
use snarkvm_ledger_store::{ConsensusStorage, ConsensusStore, StorageMode};
use snarkvm_synthesizer::{
    Authorization,
    VM,
    program::FinalizeOperation,
    snark::{ProvingKey, VerifyingKey},
};
use snarkvm_synthesizer_process::{execution_cost, execution_cost_for_authorization, execution_cost_for_call};
use snarkvm_synthesizer_program::FinalizeGlobalState;

use anyhow::Result;
use indexmap::IndexMap;
use snarkvm_console::account::Address;
use utilities::*;

#[cfg(not(feature = "rocks"))]
type LedgerType = snarkvm_ledger_store::helpers::memory::ConsensusMemory<CurrentNetwork>;
#[cfg(feature = "rocks")]
type LedgerType = snarkvm_ledger_store::helpers::rocksdb::ConsensusDB<CurrentNetwork>;

// The genesis block for a seed, the RNG after the genesis block, and the `credits.aleo` keys of the VM that built it.
type Genesis = (
    Block<CurrentNetwork>,
    TestRng,
    Vec<(Identifier<CurrentNetwork>, ProvingKey<CurrentNetwork>, VerifyingKey<CurrentNetwork>)>,
);

// The names of the slowest test files, slowest first. The workers start them before the other test files.
const SLOWEST_TESTS: &[&str] = &["many_input_and_output", "interleave_async_and_non_async", "read_external_mapping"];

#[test]
fn test_vm_execute_and_finalize() {
    initialize_logger();
    // Load the tests.
    let mut tests =
        load_tests::<_, ProgramTest>("./tests/vm/execute_and_finalize", "./expectations/vm/execute_and_finalize");
    // Move the slowest tests to the front. The sort is stable, so the other tests keep their order.
    tests.sort_by_key(|test| {
        let name = test.path().file_stem();
        SLOWEST_TESTS.iter().position(|slowest| name == Some(OsStr::new(slowest))).unwrap_or(SLOWEST_TESTS.len())
    });

    // The genesis for each seed. The first test with a seed builds it, and the other tests with that seed reuse it.
    let genesis = tests.iter().map(|test| (seed(test), OnceLock::new())).collect::<HashMap<_, _>>();
    // The index of the next test to run.
    let next = AtomicUsize::new(0);
    // Run the tests on scoped workers. Each worker takes the next test until none are left.
    let failures = std::thread::scope(|scope| {
        let workers = (0..num_workers(tests.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut failures = Vec::new();
                    while let Some(test) = tests.get(next.fetch_add(1, Ordering::Relaxed)) {
                        // The `expect` cannot panic, because the map holds the seed of every test.
                        let genesis = genesis.get(&seed(test)).expect("the seed of a test has no genesis");
                        if let Err(error) = run_and_check(test, genesis) {
                            failures.push(format!("{}: {error}", test.path().display()));
                        }
                    }
                    failures
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            // The `expect` cannot panic, because `run_and_check` catches the panic of each test.
            .flat_map(|worker| worker.join().expect("a test worker panicked"))
            .collect::<Vec<_>>()
    });
    assert!(failures.is_empty(), "{} test file(s) failed:\n\n{}", failures.len(), failures.join("\n\n"));
}

// Returns the number of test files to run at once.
// The `TEST_WORKERS` environment variable sets it. Otherwise, it is a quarter of the available cores, from 1 to 8.
fn num_workers(num_tests: usize) -> usize {
    let workers = match std::env::var("TEST_WORKERS") {
        Ok(workers) => workers.parse().expect("`TEST_WORKERS` must be a number"),
        Err(_) => std::thread::available_parallelism().map_or(1, |cores| cores.get() / 4).clamp(1, 8),
    };
    workers.clamp(1, num_tests.max(1))
}

// Runs the test, checks its output against the expectation, and saves the output.
// Returns the error if the test fails or panics.
fn run_and_check(test: &ProgramTest, genesis: &OnceLock<Genesis>) -> Result<(), String> {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // Run the test.
        let output = run_test(test, genesis);
        // Check against the expected output.
        test.check(&output)?;
        // Save the output.
        test.save(&output)
    }));
    match result {
        Ok(result) => result.map_err(|error| format!("{error:#}")),
        Err(panic) => Err(format!("panicked: {}", snarkvm_utilities::panic_message(&*panic).unwrap_or("<unknown>"))),
    }
}

// Returns the seed of the RNG of the test.
fn seed(test: &ProgramTest) -> u64 {
    test.randomness().unwrap_or(123456789)
}

// A helper function to run the test and extract the outputs as YAML, to be compared against the expectation.
fn run_test(test: &ProgramTest, genesis: &OnceLock<Genesis>) -> serde_yaml::Mapping {
    // Initialize the RNG.
    let rng = &mut TestRng::fixed(seed(test));

    // RNG used only in `execution_cost_for_call`
    let cost_rng = &mut TestRng::default();

    // Initialize a private key.
    let genesis_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();

    // Initialize the VM.
    let (vm, _) = initialize_vm(&genesis_private_key, test.start_height(), genesis, rng);

    // Fund the additional keys.
    for key in test.keys() {
        // Transfer 1_000_000_000_000
        let transaction = vm
            .execute(
                &genesis_private_key,
                ("credits.aleo", "transfer_public"),
                [
                    Value::Plaintext(Plaintext::from(Literal::Address(Address::try_from(key).unwrap()))),
                    Value::Plaintext(Plaintext::from(Literal::U64(U64::new(1_000_000_000_000)))),
                ]
                .iter(),
                None,
                0,
                None,
                rng,
            )
            .unwrap();
        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = vm
            .speculate(
                construct_finalize_global_state(&vm, time_since_last_block),
                time_since_last_block,
                Some(0u64),
                vec![],
                &None.into(),
                [transaction].iter(),
                rng,
            )
            .unwrap();
        assert!(aborted_transaction_ids.is_empty());

        let block = construct_next_block(
            &vm,
            time_since_last_block,
            &genesis_private_key,
            ratifications,
            transactions,
            aborted_transaction_ids,
            ratified_finalize_operations,
            rng,
        );
        vm.add_next_block(&block.unwrap()).unwrap();
    }

    // Deploy the programs.
    for program in test.programs() {
        let transaction = match vm.deploy(&genesis_private_key, program, None, 0, None, rng) {
            Ok(transaction) => transaction,
            Err(error) => {
                let mut output = serde_yaml::Mapping::new();
                output.insert(
                    serde_yaml::Value::String("errors".to_string()),
                    serde_yaml::Value::Sequence(vec![serde_yaml::Value::String(format!(
                        "Failed to run `VM::deploy for program {}: {}",
                        program.id(),
                        error
                    ))]),
                );
                output
                    .insert(serde_yaml::Value::String("outputs".to_string()), serde_yaml::Value::Sequence(Vec::new()));
                return output;
            }
        };

        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = vm
            .speculate(
                construct_finalize_global_state(&vm, time_since_last_block),
                time_since_last_block,
                Some(0u64),
                vec![],
                &None.into(),
                [transaction].iter(),
                rng,
            )
            .unwrap();
        if !aborted_transaction_ids.is_empty() {
            // Print the program ID that was aborted.
            println!("Aborted program deployment: {:?}", program.id());
            assert!(aborted_transaction_ids.is_empty());
        }

        let block = construct_next_block(
            &vm,
            time_since_last_block,
            &genesis_private_key,
            ratifications,
            transactions,
            aborted_transaction_ids,
            ratified_finalize_operations,
            rng,
        )
        .unwrap();
        vm.add_next_block(&block).unwrap();
    }

    // Run each test case, aggregating the errors, outputs, and additional information.
    let mut outputs = Vec::with_capacity(test.cases().len());
    let mut additional = Vec::with_capacity(test.cases().len());

    for value in test.cases() {
        // TODO: Dedup from other integration tests.
        // Extract the function name, inputs, and optional private key.
        let value = value.as_mapping().expect("expected mapping for test case");
        let program_id = ProgramID::<CurrentNetwork>::from_str(
            value
                .get("program")
                .expect("expected program name for test case")
                .as_str()
                .expect("expected string for program name"),
        )
        .expect("unable to parse program name");
        let function_name = Identifier::<CurrentNetwork>::from_str(
            value
                .get("function")
                .expect("expected function name for test case")
                .as_str()
                .expect("expected string for function name"),
        )
        .expect("unable to parse function name");
        let inputs = value
            .get("inputs")
            .expect("expected inputs for test case")
            .as_sequence()
            .expect("expected sequence for inputs")
            .iter()
            .map(|input| match &input {
                serde_yaml::Value::Bool(bool) => Value::<CurrentNetwork>::from(Literal::Boolean(Boolean::new(*bool))),
                _ => Value::<CurrentNetwork>::from_str(input.as_str().expect("expected string for input"))
                    .expect("unable to parse input"),
            })
            .collect_vec();
        // TODO: Support fee records for custom private keys.
        let private_key = match value.get("private_key") {
            Some(private_key) => {
                PrivateKey::<CurrentNetwork>::from_str(private_key.as_str().expect("expected string for private key"))
                    .expect("unable to parse private key")
            }
            None => genesis_private_key,
        };

        let address = Address::try_from(&private_key).unwrap();

        // A helper function to run the test and extract the outputs as YAML, to be compared against the expectation.
        let mut run_test = || -> (serde_yaml::Value, serde_yaml::Value) {
            // Create a mapping to store the result of the test.
            let mut result = serde_yaml::Mapping::new();
            // Create a mapping to store the other items.
            let mut other = serde_yaml::Mapping::new();

            // Execute the function, extracting the transaction.
            let transaction =
                match vm.execute(&private_key, (program_id, function_name), inputs.iter(), None, 0u64, None, rng) {
                    Ok(transaction) => transaction,
                    // If the execution fails, return the error.
                    Err(err) => {
                        result.insert(
                            serde_yaml::Value::String("execute".to_string()),
                            serde_yaml::Value::String(err.to_string()),
                        );
                        return (serde_yaml::Value::Mapping(result), serde_yaml::Value::Mapping(Default::default()));
                    }
                };

            let consensus_version = CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height()).unwrap();
            let execution = transaction.execution().unwrap();

            // Test cost computation given the Authorization and the request
            if consensus_version >= ConsensusVersion::V4 {
                let actual_cost = execution_cost(vm.process(), execution, consensus_version).unwrap();

                let authorization = Authorization::from_unchecked((vec![], execution.transitions().cloned().collect()));
                let expected_cost_given_authorization =
                    execution_cost_for_authorization(vm.process(), &authorization, consensus_version).unwrap();
                assert_eq!(actual_cost, expected_cost_given_authorization);

                let expected_cost_given_call = execution_cost_for_call::<CurrentAleo, _>(
                    vm.process(),
                    address,
                    program_id,
                    function_name,
                    inputs.iter(),
                    consensus_version,
                    cost_rng,
                )
                .unwrap();

                assert_eq!(actual_cost, expected_cost_given_call);
            }

            // Attempt to verify the transaction.
            let verified = vm.check_transaction(&transaction, None, rng).is_ok();
            // Store the verification result.
            result.insert(serde_yaml::Value::String("verified".to_string()), serde_yaml::Value::Bool(verified));

            // For each root transition in the transaction, extract the transition outputs and the inputs for finalize.
            let mut execute = serde_yaml::Mapping::new();
            // Store the outputs for child transitions separately, so that they are not checked for consistency.
            let mut child_outputs = serde_yaml::Mapping::new();

            let transitions = transaction.transitions().collect::<Vec<_>>();
            for transition in transitions.iter() {
                let mut transition_output = serde_yaml::Mapping::new();
                let outputs = transition
                    .outputs()
                    .iter()
                    .map(|output| serde_yaml::Value::String(output.to_string()))
                    .collect::<Vec<_>>();
                transition_output
                    .insert(serde_yaml::Value::String("outputs".to_string()), serde_yaml::Value::Sequence(outputs));

                // If this is the last transition, add the outputs to the `execute` mapping.
                if transition.program_id() == &program_id && transition.function_name() == &function_name {
                    execute.insert(
                        serde_yaml::Value::String(format!(
                            "{}/{}",
                            transition.program_id(),
                            transition.function_name()
                        )),
                        serde_yaml::Value::Mapping(transition_output),
                    );
                }
                // Otherwise, add the outputs to the `child_outputs` mapping.
                // This is done to avoid checking the sub-transitions for consistency (since they change every execution).
                else {
                    child_outputs.insert(
                        serde_yaml::Value::String(format!(
                            "{}/{}",
                            transition.program_id(),
                            transition.function_name()
                        )),
                        serde_yaml::Value::Mapping(transition_output),
                    );
                }
            }

            // Add the `execute` mapping to the `other` mapping so that it is stored in `additional` but not
            // compared against the expected output. Transition outputs (ciphertexts, field IDs) are tied to
            // the RNG state at a specific block height and change whenever the default `start_height` shifts
            // due to a new ConsensusVersion, even when no semantic behavior changes.
            other.insert(serde_yaml::Value::String("execute".to_string()), serde_yaml::Value::Mapping(execute));
            // Add the child outputs to the `other` mapping.
            other.insert(
                serde_yaml::Value::String("child_outputs".to_string()),
                serde_yaml::Value::Mapping(child_outputs),
            );

            // Speculate on the ratifications, solutions, and transaction.
            let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
            let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = match vm
                .speculate(
                    construct_finalize_global_state(&vm, time_since_last_block),
                    time_since_last_block,
                    Some(0u64),
                    vec![],
                    &None.into(),
                    [transaction].iter(),
                    rng,
                ) {
                Ok((ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations)) => {
                    result.insert(
                        serde_yaml::Value::String("speculate".to_string()),
                        serde_yaml::Value::String(match transactions.iter().next().unwrap() {
                            ConfirmedTransaction::AcceptedExecute(_, _, _) => "the execution was accepted".to_string(),
                            ConfirmedTransaction::RejectedExecute(_, _, _, _) => {
                                "the execution was rejected".to_string()
                            }
                            ConfirmedTransaction::AcceptedDeploy(..)
                            | ConfirmedTransaction::RejectedDeploy(..)
                            | ConfirmedTransaction::AcceptedBuiltin(..)
                            | ConfirmedTransaction::RejectedBuiltin(..)
                            | ConfirmedTransaction::AcceptedSignedExecution(..)
                            | ConfirmedTransaction::RejectedSignedExecution(..) => {
                                unreachable!("expected an execution outcome")
                            }
                        }),
                    );
                    (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations)
                }
                Err(err) => {
                    result.insert(
                        serde_yaml::Value::String("speculate".to_string()),
                        serde_yaml::Value::String(err.to_string()),
                    );
                    return (serde_yaml::Value::Mapping(result), serde_yaml::Value::Mapping(Default::default()));
                }
            };
            if !aborted_transaction_ids.is_empty() {
                // Print the function that was aborted.
                println!("Aborted call to {program_id}/{function_name}");
                assert!(aborted_transaction_ids.is_empty());
            }

            // Construct the next block.
            let block = construct_next_block(
                &vm,
                time_since_last_block,
                &private_key,
                ratifications,
                transactions,
                aborted_transaction_ids,
                ratified_finalize_operations,
                rng,
            )
            .unwrap();
            // Add the next block.
            result.insert(
                serde_yaml::Value::String("add_next_block".to_string()),
                serde_yaml::Value::String(match vm.add_next_block(&block) {
                    Ok(_) => "succeeded.".to_string(),
                    Err(err) => err.to_string(),
                }),
            );
            (serde_yaml::Value::Mapping(result), serde_yaml::Value::Mapping(other))
        };

        // Run the test.
        let (result, other) = run_test();
        outputs.push(result);
        additional.push(other);
    }

    let mut output = serde_yaml::Mapping::new();
    output.insert(serde_yaml::Value::String("errors".to_string()), serde_yaml::Value::Sequence(vec![]));
    output.insert(serde_yaml::Value::String("outputs".to_string()), serde_yaml::Value::Sequence(outputs));
    output.insert(serde_yaml::Value::String("additional".to_string()), serde_yaml::Value::Sequence(additional));
    output
}

// A helper function to initialize the VM.
// Returns a VM and the first record in the genesis block.
// If `genesis` is empty, the VM builds the genesis block and stores it in `genesis`.
// Either way, `rng` ends in the state after the genesis block, and the VM holds the `credits.aleo` keys from it.
// A stored genesis ignores `private_key` and `rng`, so callers sharing `genesis` must pass the same key and RNG state.
#[allow(clippy::type_complexity)]
fn initialize_vm(
    private_key: &PrivateKey<CurrentNetwork>,
    height: u32,
    genesis: &OnceLock<Genesis>,
    rng: &mut TestRng,
) -> (VM<CurrentNetwork, LedgerType>, Vec<Record<CurrentNetwork, Plaintext<CurrentNetwork>>>) {
    // Initialize a VM.
    let vm: VM<CurrentNetwork, LedgerType> =
        VM::from(ConsensusStore::open(StorageMode::new_test(None)).unwrap()).unwrap();

    // The `unwrap`s on `credits.aleo` cannot fail, because every VM holds `credits.aleo`, with a verifying key
    // for each of its proving keys.
    let credits = ProgramID::<CurrentNetwork>::from_str("credits.aleo").unwrap();
    // Initialize the genesis block, or reuse the one built from the same seed.
    let (genesis, genesis_rng, credits_keys) = genesis.get_or_init(|| {
        let genesis = vm.genesis_beacon(private_key, rng).unwrap();
        let credits_keys = vm
            .process()
            .get_stack(credits)
            .unwrap()
            .proving_keys()
            .into_iter()
            .map(|(name, proving_key)| (name, proving_key, vm.process().get_verifying_key(credits, name).unwrap()))
            .collect();
        (genesis, rng.clone(), credits_keys)
    });
    // Continue the RNG from where the genesis block left it.
    *rng = genesis_rng.clone();
    // Insert the `credits.aleo` keys that the VM synthesized while it built the genesis block.
    for (name, proving_key, verifying_key) in credits_keys {
        vm.process().insert_proving_key(&credits, name, proving_key.clone()).unwrap();
        vm.process().insert_verifying_key(&credits, name, verifying_key.clone()).unwrap();
    }

    // Select a record to spend.
    let view_key = ViewKey::try_from(private_key).unwrap();
    let records = genesis.transitions().cloned().flat_map(Transition::into_records).collect::<IndexMap<_, _>>();
    let records = records.values().map(|record| record.decrypt(&view_key).unwrap()).collect::<Vec<_>>();

    // Add the genesis block to the VM.
    vm.add_next_block(genesis).unwrap();

    // If the desired height is greater than zero, add additional blocks to the VM.
    for _ in 0..height {
        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = vm
            .speculate(
                construct_finalize_global_state(&vm, time_since_last_block),
                time_since_last_block,
                Some(0u64),
                vec![],
                &None.into(),
                [].into_iter(),
                rng,
            )
            .unwrap();
        assert!(aborted_transaction_ids.is_empty());

        let block = construct_next_block(
            &vm,
            time_since_last_block,
            private_key,
            ratifications,
            transactions,
            aborted_transaction_ids,
            ratified_finalize_operations,
            rng,
        )
        .unwrap();
        vm.add_next_block(&block).unwrap();
    }

    (vm, records)
}

// A helper function construct the desired number of fee records from an initial record, all owned by the same key.
#[allow(unused)]
fn construct_fee_records<C: ConsensusStorage<CurrentNetwork>, R: Rng + CryptoRng>(
    vm: &VM<CurrentNetwork, C>,
    private_key: &PrivateKey<CurrentNetwork>,
    records: Vec<Record<CurrentNetwork, Plaintext<CurrentNetwork>>>,
    num_fee_records: usize,
    rng: &mut R,
) -> Vec<(Record<CurrentNetwork, Plaintext<CurrentNetwork>>, u64)> {
    // Helper function to get the balance of a `credits.aleo` record.
    let get_balance = |record: &Record<CurrentNetwork, Plaintext<CurrentNetwork>>| -> u64 {
        match record.data().get(&Identifier::from_str("microcredits").unwrap()).unwrap() {
            Entry::Private(Plaintext::Literal(Literal::U64(amount), ..)) => **amount,
            _ => unreachable!("Invalid entry type for credits.aleo."),
        }
    };

    println!("Splitting the initial fee record into {num_fee_records} fee records.");

    // Construct fee records for the tests.
    let mut fee_records = records
        .into_iter()
        .map(|record| {
            let balance = get_balance(&record);
            (record, balance)
        })
        .collect::<Vec<_>>();
    let mut fee_counter = 1;
    while fee_records.len() < num_fee_records {
        let mut transactions = Vec::with_capacity(fee_records.len());
        for (fee_record, balance) in fee_records.drain(..).collect_vec() {
            if fee_counter < num_fee_records {
                println!("Splitting out the {}-th record of size {}.", fee_counter, balance / 2);
                let (mut records, txns) = split(vm, private_key, fee_record, balance / 2, rng);
                let second = records.pop().unwrap();
                let first = records.pop().unwrap();
                let balance = get_balance(&first);
                fee_records.push((first, balance));
                let balance = get_balance(&second);
                fee_records.push((second, balance));
                transactions.extend(txns);
                fee_counter += 1;
            } else {
                fee_records.push((fee_record, balance));
            }
        }

        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = vm
            .speculate(
                construct_finalize_global_state(vm, time_since_last_block),
                time_since_last_block,
                Some(0u64),
                vec![],
                &None.into(),
                transactions.iter(),
                rng,
            )
            .unwrap();
        assert!(aborted_transaction_ids.is_empty());

        // Create a block for the fee transactions and add them to the VM.
        let block = construct_next_block(
            vm,
            time_since_last_block,
            private_key,
            ratifications,
            transactions,
            aborted_transaction_ids,
            ratified_finalize_operations,
            rng,
        )
        .unwrap();
        vm.add_next_block(&block).unwrap();
    }

    println!("Constructed fee records.");

    fee_records
}

// A helper function to construct the next block.
#[allow(clippy::too_many_arguments)]
fn construct_next_block<C: ConsensusStorage<CurrentNetwork>, R: Rng + CryptoRng>(
    vm: &VM<CurrentNetwork, C>,
    time_since_last_block: i64,
    private_key: &PrivateKey<CurrentNetwork>,
    ratifications: Ratifications<CurrentNetwork>,
    transactions: Transactions<CurrentNetwork>,
    aborted_transaction_ids: Vec<<CurrentNetwork as Network>::TransactionID>,
    ratified_finalize_operations: Vec<FinalizeOperation<CurrentNetwork>>,
    rng: &mut R,
) -> Result<Block<CurrentNetwork>> {
    // Get the most recent block.
    let block_hash = vm.block_store().get_block_hash(vm.block_store().max_height().unwrap()).unwrap().unwrap();
    let previous_block = vm.block_store().get_block(&block_hash).unwrap().unwrap();

    // Construct the metadata associated with the block.
    let metadata = Metadata::new(
        CurrentNetwork::ID,
        previous_block.round() + 1,
        previous_block.height() + 1,
        0,
        0,
        CurrentNetwork::GENESIS_COINBASE_TARGET,
        CurrentNetwork::GENESIS_PROOF_TARGET,
        previous_block.last_coinbase_target(),
        previous_block.last_coinbase_timestamp(),
        previous_block.timestamp().saturating_add(time_since_last_block),
    )?;
    // Construct the block header.
    let header = Header::from(
        vm.block_store().current_state_root(),
        transactions.to_transactions_root().unwrap(),
        transactions.to_finalize_root(ratified_finalize_operations).unwrap(),
        ratifications.to_ratifications_root().unwrap(),
        Field::zero(),
        Field::zero(),
        None,
        metadata,
    )?;

    // Construct the new block.
    Block::new_beacon(
        private_key,
        previous_block.hash(),
        header,
        ratifications,
        None.into(),
        vec![],
        transactions,
        aborted_transaction_ids,
        rng,
    )
}

// A helper function to invoke `credits.aleo/split`.
#[allow(clippy::type_complexity, unused)]
fn split<C: ConsensusStorage<CurrentNetwork>, R: Rng + CryptoRng>(
    vm: &VM<CurrentNetwork, C>,
    private_key: &PrivateKey<CurrentNetwork>,
    record: Record<CurrentNetwork, Plaintext<CurrentNetwork>>,
    amount: u64,
    rng: &mut R,
) -> (Vec<Record<CurrentNetwork, Plaintext<CurrentNetwork>>>, Vec<Transaction<CurrentNetwork>>) {
    let inputs = [Value::Record(record), Value::Plaintext(Plaintext::from(Literal::U64(U64::new(amount))))];
    let transaction = vm.execute(private_key, ("credits.aleo", "split"), inputs.iter(), None, 0, None, rng).unwrap();
    let records = transaction
        .records()
        .map(|(_, record)| record.decrypt(&ViewKey::try_from(private_key).unwrap()).unwrap())
        .collect_vec();
    assert_eq!(records.len(), 2);
    (records, vec![transaction])
}

// Construct `FinalizeGlobalState` from the current `VM` state.
fn construct_finalize_global_state<C: ConsensusStorage<CurrentNetwork>>(
    vm: &VM<CurrentNetwork, C>,
    time_since_last_block: i64,
) -> FinalizeGlobalState {
    // Retrieve the latest block.
    let block_height = vm.block_store().max_height().unwrap();
    let latest_block_hash = vm.block_store().get_block_hash(block_height).unwrap().unwrap();
    let latest_block = vm.block_store().get_block(&latest_block_hash).unwrap().unwrap();
    // Retrieve the latest round.
    let latest_round = latest_block.round();
    // Retrieve the latest height.
    let latest_height = latest_block.height();
    // Retrieve the latest cumulative weight.
    let latest_cumulative_weight = latest_block.cumulative_weight();

    // Compute the next round number./
    let next_round = latest_round.saturating_add(1);
    // Compute the next height.
    let next_height = latest_height.saturating_add(1);

    // Determine the block timestamp based on the consensus version.
    let block_timestamp =
        match next_height >= CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V12).unwrap_or_default() {
            true => Some(latest_block.timestamp().saturating_add(time_since_last_block)),
            false => None,
        };
    // Construct the finalize state.
    FinalizeGlobalState::new::<CurrentNetwork>(
        next_round,
        next_height,
        block_timestamp,
        latest_cumulative_weight,
        0u128,
        latest_block.hash(),
        None,
        None,
    )
    .unwrap()
}
