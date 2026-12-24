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

mod pending_blocks;

use crate::{
    Ledger,
    RecordsFilter,
    advance::split_candidate_solutions,
    test_helpers::{
        CurrentAleo,
        CurrentLedger,
        CurrentNetwork,
        chain_builder::GenerateBlockOptions,
        prepare_quorum_block,
    },
};
use snarkvm_ledger_store::StorageMode;

use console::{
    account::{Address, PrivateKey, ViewKey},
    network::{MainnetV0, prelude::*},
    program::{Entry, Identifier, Literal, Plaintext, ProgramID, Value},
    types::{Field, U16},
};
use snarkvm_ledger_authority::Authority;
use snarkvm_ledger_block::{Block, ConfirmedTransaction, Execution, Ratifications, Ratify, Rejected, Transaction};
use snarkvm_ledger_committee::{Committee, MIN_VALIDATOR_STAKE};
use snarkvm_ledger_narwhal::{BatchHeader, Data, Subdag, Transmission, TransmissionID};
use snarkvm_ledger_store::ConsensusStore;

use snarkvm_synthesizer::{
    program::Program,
    vm::{TransactionCacheKey, VM},
};
use snarkvm_utilities::try_vm_runtime;

use anyhow::Context;
use indexmap::IndexMap;
use rand::seq::SliceRandom;

use crate::test_helpers::{LedgerType, TestChainBuilder, chain_builder::GenerateBlocksOptions};

/// Initializes a sample VM.
fn sample_vm() -> VM<CurrentNetwork, LedgerType> {
    VM::from(ConsensusStore::<CurrentNetwork, LedgerType>::open(StorageMode::new_test(None)).unwrap()).unwrap()
}

/// Extract the transmissions from a block.
fn extract_transmissions(
    block: &Block<CurrentNetwork>,
) -> IndexMap<TransmissionID<CurrentNetwork>, Transmission<CurrentNetwork>> {
    let mut transmissions = IndexMap::new();
    for tx in block.transactions().iter() {
        let checksum = Data::Object(tx.transaction().clone()).to_checksum::<CurrentNetwork>().unwrap();
        transmissions.insert(TransmissionID::from((&tx.id(), &checksum)), tx.transaction().clone().into());
    }
    if let Some(coinbase_solution) = block.solutions().as_ref() {
        for (_, solution) in coinbase_solution.iter() {
            let checksum = Data::Object(*solution).to_checksum::<CurrentNetwork>().unwrap();
            transmissions.insert(TransmissionID::from((solution.id(), checksum)), (*solution).into());
        }
    }
    transmissions
}

/// Creates the cache key for a transaction in the partially-verified transactions cache.
fn create_cache_key(
    vm: &VM<CurrentNetwork, LedgerType>,
    transaction: &Transaction<CurrentNetwork>,
) -> Result<TransactionCacheKey<CurrentNetwork>> {
    let mut execution_stacks = IndexMap::new();
    for transition in transaction.transitions() {
        execution_stacks.insert(*transition.program_id(), vm.process().get_stack(transition.program_id())?);
    }
    let current_block_height = vm.block_store().current_block_height();
    let consensus_version = CurrentNetwork::CONSENSUS_VERSION(current_block_height)?;
    VM::<CurrentNetwork, LedgerType>::create_cache_key_with_stacks(transaction, &execution_stacks, consensus_version)
}

#[test]
fn test_load() {
    let rng = &mut TestRng::default();

    // Sample the genesis private key.
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    // Initialize the store.
    let store = ConsensusStore::<_, LedgerType>::open(StorageMode::new_test(None)).unwrap();
    // Create a genesis block.
    let genesis = VM::from(store).unwrap().genesis_beacon(&private_key, rng).unwrap();

    // Initialize the ledger with the genesis block.
    let ledger = CurrentLedger::load(genesis.clone(), StorageMode::new_test(None)).unwrap();
    assert_eq!(ledger.latest_hash(), genesis.hash());
    assert_eq!(ledger.latest_height(), genesis.height());
    assert_eq!(ledger.latest_round(), genesis.round());
    assert_eq!(ledger.latest_block(), genesis);
}

#[test]
fn test_load_unchecked() {
    let rng = &mut TestRng::default();

    // Sample the genesis private key.
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    // Initialize the store.
    let store = ConsensusStore::<_, LedgerType>::open(StorageMode::new_test(None)).unwrap();
    // Create a genesis block.
    let genesis = VM::from(store).unwrap().genesis_beacon(&private_key, rng).unwrap();

    // Initialize the ledger without checks.
    let ledger = CurrentLedger::load_unchecked(genesis.clone(), StorageMode::new_test(None)).unwrap();
    assert_eq!(ledger.latest_hash(), genesis.hash());
    assert_eq!(ledger.latest_height(), genesis.height());
    assert_eq!(ledger.latest_round(), genesis.round());
    assert_eq!(ledger.latest_block(), genesis);

    // Initialize the ledger with the genesis block.
    let ledger = CurrentLedger::load(genesis.clone(), StorageMode::new_test(None)).unwrap();
    assert_eq!(ledger.latest_hash(), genesis.hash());
    assert_eq!(ledger.latest_height(), genesis.height());
    assert_eq!(ledger.latest_round(), genesis.round());
    assert_eq!(ledger.latest_block(), genesis);
}

/// Returns a ledger on a new genesis beacon block, the genesis block, and the private key of the beacon.
fn sample_beacon_ledger(rng: &mut TestRng) -> (CurrentLedger, Block<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).expect("failed to sample a private key");
    let store = ConsensusStore::<_, LedgerType>::open(StorageMode::new_test(None)).expect("failed to open the store");
    let genesis = VM::from(store)
        .expect("failed to create the VM")
        .genesis_beacon(&private_key, rng)
        .expect("failed to create the genesis block");
    let ledger = CurrentLedger::load(genesis.clone(), StorageMode::new_test(None)).expect("failed to load the ledger");
    (ledger, genesis, private_key)
}

/// Pauses the finalize of the next block that `ledger` adds, before the finalize takes the process lock.
///
/// Returns a receiver that gets a message once the finalize is paused, and a sender that resumes the finalize.
/// The finalize also resumes when the sender is dropped.
fn pause_next_finalize(ledger: &CurrentLedger) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (paused_sender, paused_receiver) = std::sync::mpsc::channel();
    let (resume_sender, resume_receiver) = std::sync::mpsc::channel::<()>();
    ledger.vm().set_finalize_entry_hook(move || {
        // An error means that the test no longer waits for the pause.
        let _ = paused_sender.send(());
        // An error means that the resume sender was dropped, which also resumes the finalize.
        let _ = resume_receiver.recv();
    });
    (paused_receiver, resume_sender)
}

/// Advances `ledger` to `block` on a new thread.
fn spawn_advance(ledger: &CurrentLedger, block: &Block<CurrentNetwork>) -> std::thread::JoinHandle<Result<()>> {
    let ledger = ledger.clone();
    let block = block.clone();
    std::thread::spawn(move || ledger.advance_to_next_block(&block))
}

/// Waits until the finalize that [`pause_next_finalize`] paused has started, inside an advance of `ledger`.
fn wait_for_paused_finalize(ledger: &CurrentLedger, paused: &std::sync::mpsc::Receiver<()>) {
    paused.recv_timeout(std::time::Duration::from_secs(60)).expect("the finalize of the block did not start");
    assert!(ledger.advance_lock.try_read().is_none(), "the block is finalized without advance_lock");
}

/// Calls `getter` on another thread, and panics if it does not return within 60 s.
fn call_without_waiting<T: Send + 'static>(
    ledger: &CurrentLedger,
    getter: impl FnOnce(&CurrentLedger) -> T + Send + 'static,
) -> T {
    let (sender, receiver) = std::sync::mpsc::channel();
    let ledger = ledger.clone();
    std::thread::spawn(move || sender.send(getter(&ledger)).expect("the test stopped receiving"));
    // The timeout only bounds a failure. On success, the getter returns at once.
    receiver.recv_timeout(std::time::Duration::from_secs(60)).expect("the getter waited for advance_to_next_block")
}

#[test]
fn test_latest_getters_do_not_wait_for_advance() {
    let rng = &mut TestRng::default();
    let (ledger, genesis, private_key) = sample_beacon_ledger(rng);
    let next_block = ledger
        .prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng)
        .expect("failed to prepare the next block");
    let epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
    let committee = ledger.latest_committee().expect("failed to get the committee");

    let (paused, resume) = pause_next_finalize(&ledger);
    let advancer = spawn_advance(&ledger, &next_block);
    wait_for_paused_finalize(&ledger, &paused);

    // While the finalize is paused, the getters return the previous block and its caches.
    let (hash_and_height, header, latest_epoch_hash, latest_committee) = call_without_waiting(&ledger, |ledger| {
        (ledger.latest_hash_and_height(), ledger.latest_header(), ledger.latest_epoch_hash(), ledger.latest_committee())
    });
    assert_eq!(hash_and_height, (genesis.hash(), genesis.height()));
    assert_eq!(header, *genesis.header());
    assert_eq!(latest_epoch_hash.expect("failed to get the epoch hash"), epoch_hash);
    assert_eq!(latest_committee.expect("failed to get the committee"), committee);

    drop(resume);
    advancer.join().expect("the advancing thread panicked").expect("failed to advance to the next block");
    assert_eq!(ledger.latest_hash_and_height(), (next_block.hash(), next_block.height()));
}

#[test]
fn test_failed_advance_leaves_the_ledger_at_the_previous_block() {
    let rng = &mut TestRng::default();
    let (ledger, genesis, private_key) = sample_beacon_ledger(rng);
    let next_block = ledger
        .prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng)
        .expect("failed to prepare the next block");
    // The finalize rejects a genesis ratification above height 0. The VM inserts the block before the finalize.
    let ratifications =
        Ratifications::try_from_iter(genesis.ratifications().iter().chain(next_block.ratifications().iter()).cloned())
            .expect("failed to construct the ratifications");
    let failing_block = Block::new_beacon(
        &private_key,
        next_block.previous_hash(),
        *next_block.header(),
        ratifications,
        next_block.solutions().clone(),
        next_block.aborted_solution_ids().clone(),
        next_block.transactions().clone(),
        next_block.aborted_transaction_ids().clone(),
        rng,
    )
    .expect("failed to construct the failing block");
    assert_eq!(failing_block.hash(), next_block.hash());

    let state_root = ledger.latest_state_root();
    let epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
    let committee = ledger.latest_committee().expect("failed to get the committee");
    let epoch_provers = ledger.epoch_provers_cache.read().clone();

    let (paused, resume) = pause_next_finalize(&ledger);
    let advancer = spawn_advance(&ledger, &failing_block);
    wait_for_paused_finalize(&ledger, &paused);

    // While the finalize is paused, the getters return the previous block.
    let hash_and_height = call_without_waiting(&ledger, |ledger| ledger.latest_hash_and_height());
    assert_eq!(hash_and_height, (genesis.hash(), genesis.height()));
    // The in-memory block store already holds the new block. RocksDB writes the block in one batch with the finalize.
    let contains_block = ledger.contains_block_hash(&next_block.hash()).expect("failed to check the block store");
    assert_eq!(contains_block, !cfg!(feature = "rocks"));

    drop(resume);
    let error = advancer
        .join()
        .expect("the advancing thread panicked")
        .expect_err("the advance to a block with a genesis ratification succeeded");
    assert!(format!("{error:#}").contains("Ratify::Genesis(..) expected a genesis block"), "{error:#}");

    // The ledger, its caches, and its stores stay at the previous block.
    assert_eq!(ledger.latest_block(), genesis);
    assert_eq!(ledger.latest_state_root(), state_root);
    assert_eq!(ledger.latest_epoch_hash().expect("failed to get the epoch hash"), epoch_hash);
    assert_eq!(ledger.latest_committee().expect("failed to get the committee"), committee);
    assert_eq!(*ledger.epoch_provers_cache.read(), epoch_provers);
    assert!(!ledger.contains_block_hash(&next_block.hash()).expect("failed to check the block store"));
    assert!(!ledger.contains_block_height(next_block.height()).expect("failed to check the block store"));

    // The ledger then advances to a valid block of the same height.
    ledger.advance_to_next_block(&next_block).expect("failed to advance to the next block");
    assert_eq!(ledger.latest_block(), next_block);
}

#[test]
fn test_epoch_boundary_publishes_the_epoch_hash_with_the_block() {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
    let boundary = CurrentNetwork::NUM_BLOCKS_PER_EPOCH;
    crate::test_helpers::advance_to_height(&ledger, &validators, boundary - 1, rng);
    let previous_block = ledger.latest_block();
    let previous_epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
    let boundary_block = prepare_quorum_block(&ledger, &validators, vec![], vec![], rng).expect("failed to prepare");
    assert_eq!(boundary_block.height(), boundary);

    let (paused, resume) = pause_next_finalize(&ledger);
    let advancer = spawn_advance(&ledger, &boundary_block);
    wait_for_paused_finalize(&ledger, &paused);

    // While the finalize is paused, the getters return the previous block and the previous epoch hash.
    let (hash_and_height, epoch_hash) =
        call_without_waiting(&ledger, |ledger| (ledger.latest_hash_and_height(), ledger.latest_epoch_hash()));
    assert_eq!(hash_and_height, (previous_block.hash(), previous_block.height()));
    assert_eq!(epoch_hash.expect("failed to get the epoch hash"), previous_epoch_hash);

    // From the resume to the end of the advance, the epoch hash changes together with the latest block.
    // Two getter calls can straddle the swap, so each order checks one direction.
    let advance_ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observer = {
        let ledger = ledger.clone();
        let advance_ended = advance_ended.clone();
        std::thread::spawn(move || {
            loop {
                let ended = advance_ended.load(std::sync::atomic::Ordering::Acquire);
                // A reader that sees the boundary block also sees the new epoch hash.
                let height = ledger.latest_height();
                let epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
                if height == boundary {
                    assert_ne!(
                        epoch_hash, previous_epoch_hash,
                        "the boundary block is visible with the previous epoch"
                    );
                }
                // A reader that sees the new epoch hash also sees the boundary block.
                let epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
                let height = ledger.latest_height();
                if epoch_hash != previous_epoch_hash {
                    assert_eq!(height, boundary, "the new epoch hash is visible before the boundary block");
                }
                if ended {
                    break;
                }
            }
        })
    };
    drop(resume);
    advancer.join().expect("the advancing thread panicked").expect("failed to advance to the boundary block");
    advance_ended.store(true, std::sync::atomic::Ordering::Release);
    observer.join().expect("the observer saw the epoch hash and the latest block out of step");

    assert_eq!(ledger.latest_hash_and_height(), (boundary_block.hash(), boundary));
    let epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
    assert_ne!(epoch_hash, previous_epoch_hash);
    assert_eq!(epoch_hash, ledger.get_epoch_hash(boundary).expect("failed to get the epoch hash"));
    assert_eq!(ledger.latest_proof_target(), boundary_block.proof_target());
}

/// Advances `ledger` to `block`, while another thread checks that `read` changes together with the latest block.
///
/// `read` must return a different value at the height of `block` than at the previous height.
fn advance_and_check_that_it_changes_with_the_block<T: Clone + PartialEq + std::fmt::Debug + Send + 'static>(
    ledger: &CurrentLedger,
    block: &Block<CurrentNetwork>,
    read: fn(&CurrentLedger) -> T,
) {
    let previous = read(ledger);
    let height = block.height();
    let advance_ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observer = {
        let ledger = ledger.clone();
        let advance_ended = advance_ended.clone();
        let previous = previous.clone();
        std::thread::spawn(move || {
            // Two getter calls can straddle the swap, so each order checks one direction.
            loop {
                let ended = advance_ended.load(std::sync::atomic::Ordering::Acquire);
                // A reader that sees the new block also sees the new value.
                let latest_height = ledger.latest_height();
                let value = read(&ledger);
                if latest_height == height {
                    assert_ne!(value, previous, "the new block is visible with the previous value");
                }
                // A reader that sees the new value also sees the new block.
                let value = read(&ledger);
                let latest_height = ledger.latest_height();
                if value != previous {
                    assert_eq!(latest_height, height, "the new value is visible before the new block");
                }
                if ended {
                    break;
                }
            }
        })
    };
    let result = ledger.advance_to_next_block(block);
    advance_ended.store(true, std::sync::atomic::Ordering::Release);
    observer.join().expect("the observer saw the value and the latest block out of step");
    result.expect("failed to advance to the block");
    assert_ne!(read(ledger), previous);
}

/// Asserts that the latest block, committee and epoch hash of `ledger` are those that its stores hold.
fn assert_latest_block_matches_the_stores(ledger: &CurrentLedger) {
    let height = ledger.vm().block_store().max_height().expect("the block store is empty");
    assert_eq!(ledger.latest_block(), ledger.get_block(height).expect("failed to read the latest block"));
    let committee =
        ledger.vm().finalize_store().committee_store().current_committee().expect("failed to read the committee");
    assert_eq!(ledger.latest_committee().expect("failed to get the committee"), committee);
    let epoch_hash = ledger.get_epoch_hash(height).expect("failed to read the epoch hash");
    assert_eq!(ledger.latest_epoch_hash().expect("failed to get the epoch hash"), epoch_hash);
}

#[test]
fn test_advance_to_genesis_again_fails() {
    let rng = &mut TestRng::default();
    let (ledger, genesis, _) = sample_beacon_ledger(rng);
    assert_latest_block_matches_the_stores(&ledger);
    let state_root = ledger.latest_state_root();

    let error = ledger.advance_to_next_block(&genesis).expect_err("advanced to the genesis block again");
    assert!(format!("{error:#}").contains("not the direct successor"), "{error:#}");
    assert_eq!(ledger.latest_block(), genesis);
    assert_eq!(ledger.vm().block_store().max_height(), Some(0));
    assert_eq!(ledger.latest_state_root(), state_root);
    assert_latest_block_matches_the_stores(&ledger);
}

/// Returns `block` with `previous_hash` in place of its previous hash.
fn with_previous_hash(
    block: &Block<CurrentNetwork>,
    previous_hash: <CurrentNetwork as Network>::BlockHash,
) -> Block<CurrentNetwork> {
    Block::from_unchecked(
        block.hash(),
        previous_hash,
        *block.header(),
        block.authority().clone(),
        block.ratifications().clone(),
        block.solutions().clone(),
        block.aborted_solution_ids().clone(),
        block.transactions().clone(),
        block.aborted_transaction_ids().clone(),
    )
    .expect("failed to rebuild the block")
}

#[test]
fn test_load_rejects_an_invalid_genesis_block() {
    let rng = &mut TestRng::default();
    let (ledger, genesis, private_key) = sample_beacon_ledger(rng);

    // A block at the genesis round with a previous hash fails `Block::is_genesis`.
    let invalid_genesis = with_previous_hash(&genesis, Field::<CurrentNetwork>::one().into());
    let error = match CurrentLedger::load(invalid_genesis, StorageMode::new_test(None)) {
        Ok(_) => panic!("loaded a ledger from an invalid genesis block"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("Invalid previous hash"), "{error:#}");

    // A block that is not at the genesis round is not a genesis block.
    let next_block = ledger
        .prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng)
        .expect("failed to prepare the next block");
    let error = match CurrentLedger::load(next_block, StorageMode::new_test(None)) {
        Ok(_) => panic!("loaded a ledger from a block that is not a genesis block"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("is not a genesis block"), "{error:#}");
}

#[cfg(feature = "rocks")]
#[test]
fn test_reload_keeps_the_latest_block() {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
    let genesis = ledger.get_block(0).expect("failed to read the genesis block");
    let storage_mode = ledger.vm().block_store().storage_mode().clone();
    for _ in 0..2 {
        let next_block = prepare_quorum_block(&ledger, &validators, vec![], vec![], rng).expect("failed to prepare");
        ledger.advance_to_next_block(&next_block).expect("failed to advance to the next block");
    }
    assert_latest_block_matches_the_stores(&ledger);
    let block = ledger.latest_block();
    let committee = ledger.latest_committee().expect("failed to get the committee");
    let epoch_hash = ledger.latest_epoch_hash().expect("failed to get the epoch hash");
    let epoch_provers = ledger.epoch_provers_cache.read().clone();
    drop(ledger);

    let ledger = CurrentLedger::load(genesis, storage_mode).expect("failed to load the ledger again");
    assert_eq!(ledger.latest_block(), block);
    assert_eq!(ledger.latest_committee().expect("failed to get the committee"), committee);
    assert_eq!(ledger.latest_epoch_hash().expect("failed to get the epoch hash"), epoch_hash);
    assert_eq!(*ledger.epoch_provers_cache.read(), epoch_provers);
    assert_latest_block_matches_the_stores(&ledger);
}

/// Loads a ledger whose genesis state root is `Field::one()`.
#[cfg(feature = "dev-network")]
#[test]
fn test_load_dev_genesis_state_root() {
    let rng = &mut TestRng::default();

    // Sample the genesis private key.
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    // Initialize the store.
    let store = ConsensusStore::<_, LedgerType>::open(StorageMode::new_test(None)).unwrap();
    // Create a genesis block.
    let genesis = VM::from(store).unwrap().genesis_beacon(&private_key, rng).unwrap();

    // Initialize the ledger with the genesis block.
    let storage_mode = StorageMode::new_test(None);
    let ledger = CurrentLedger::load(genesis.clone(), storage_mode.clone()).unwrap();
    assert_eq!(ledger.latest_height(), 0);
    assert_eq!(ledger.latest_block(), genesis);
    assert_eq!(ledger.get_state_root(0).unwrap().unwrap(), console::types::Field::<CurrentNetwork>::one().into());
    // Block 1 speculation treats genesis as inserted when this lookup finds a height.
    assert_eq!(ledger.find_block_height_from_state_root(ledger.latest_state_root()).unwrap(), Some(0));
    drop(ledger);

    // Load the same storage mode again while the chain is still at height 0.
    let ledger = CurrentLedger::load(genesis.clone(), storage_mode).unwrap();
    assert_eq!(ledger.latest_height(), 0);
    assert_eq!(ledger.latest_block(), genesis);
    assert_eq!(ledger.get_state_root(0).unwrap().unwrap(), console::types::Field::<CurrentNetwork>::one().into());
}

#[test]
fn test_check_next_block_rejects_a_beacon_block() {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, private_key, .. } = crate::test_helpers::sample_test_env(rng);
    let block = ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng).unwrap();
    let error = ledger.check_next_block(&block, rng).unwrap_err();
    assert!(format!("{error:#}").contains("must be a quorum block"), "{error:#}");
}

#[test]
fn test_check_next_block_rejects_a_commitments_root() -> Result<()> {
    use snarkvm_ledger_block::Header;

    let rng = &mut TestRng::default();
    let mut builder = TestChainBuilder::<CurrentNetwork>::new()?;
    let ledger = builder.instantiate_ledger();

    // The next block is valid.
    let block = builder.generate_block(rng)?;
    ledger.check_next_block(&block, rng)?;

    let Authority::Quorum(subdag) = block.authority() else { unreachable!("The block is a quorum block") };
    // Returns a copy of `block` with the given header and the block hash of that header.
    let with_header = |header: Header<CurrentNetwork>| {
        Block::<CurrentNetwork>::new_quorum(
            block.previous_hash(),
            header,
            subdag.clone(),
            block.ratifications().clone(),
            block.solutions().clone(),
            block.aborted_solution_ids().clone(),
            block.transactions().clone(),
            block.aborted_transaction_ids().clone(),
        )
    };

    // The copy with the block's own header is the block.
    assert_eq!(with_header(*block.header())?, block);

    // The copy with a version 2 header that differs only in its commitments root is rejected.
    let header = Header::from(
        block.header().previous_state_root(),
        block.header().transactions_root(),
        block.header().finalize_root(),
        block.header().ratifications_root(),
        block.header().solutions_root(),
        block.header().subdag_root(),
        Some(console::types::Field::from_u64(1)),
        *block.header().metadata(),
    )?;
    assert_eq!(header.version(), 2);
    let block_with_root = with_header(header)?;
    let error = ledger.check_next_block(&block_with_root, rng).unwrap_err();
    assert!(format!("{error:#}").contains("Commitments root is present in block 1"), "{error:#}");
    assert_eq!(ledger.latest_height(), 0);

    // An advance without the check rejects the copy too, and stores nothing.
    let error = ledger.advance_to_next_block(&block_with_root).unwrap_err();
    assert!(format!("{error:#}").contains("Commitments root is present in block 1"), "{error:#}");
    assert_eq!(ledger.latest_height(), 0);
    assert!(!ledger.contains_block_hash(&block_with_root.hash())?);
    assert_eq!(ledger.vm().block_store().max_height(), Some(0));

    // The block itself is added.
    ledger.advance_to_next_block(&block)?;
    assert_eq!(ledger.latest_height(), 1);
    Ok(())
}

#[test]
fn test_prepare_beacon_block_with_timestamp_is_deterministic() -> Result<()> {
    const SEED: u64 = 1_234_567;
    // Block signing draws from the RNG, so both ledgers use RNGs with the same seed.
    let rng_a = &mut TestRng::from_seed(SEED);
    let rng_b = &mut TestRng::from_seed(SEED);
    // Both ledgers start on the genesis fixture, which does not depend on the RNG passed here.
    let crate::test_helpers::TestEnv { ledger: ledger_a, private_key, .. } =
        crate::test_helpers::sample_test_env(rng_a);
    let crate::test_helpers::TestEnv { ledger: ledger_b, .. } = crate::test_helpers::sample_test_env(rng_b);

    for _ in 0..3 {
        let timestamp = ledger_a.latest_timestamp() + CurrentNetwork::BLOCK_TIME as i64;
        let block_a = ledger_a.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            vec![],
            timestamp,
            rng_a,
        )?;
        let block_b = ledger_b.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            vec![],
            timestamp,
            rng_b,
        )?;
        assert_eq!(block_a.timestamp(), timestamp);
        assert_eq!(block_a.header().timestamp(), timestamp);
        assert_eq!(block_a.hash(), block_b.hash());
        assert_eq!(block_a.to_bytes_le()?, block_b.to_bytes_le()?);
        ledger_a.advance_to_next_block(&block_a)?;
        ledger_b.advance_to_next_block(&block_b)?;
    }
    assert_eq!(ledger_a.latest_height(), 3);
    Ok(())
}

#[test]
fn test_prepare_beacon_block_with_timestamp_rejects_out_of_range_timestamps() {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, private_key, .. } = crate::test_helpers::sample_test_env(rng);
    let genesis = CurrentNetwork::GENESIS_TIMESTAMP;
    let max = crate::advance::MAX_BEACON_BLOCK_TIMESTAMP;
    for (timestamp, expected) in [
        (i64::MIN, "is not after the genesis timestamp"),
        (genesis - 1, "is not after the genesis timestamp"),
        (genesis, "is not after the genesis timestamp"),
        (max + 1, "is after the maximum timestamp"),
        (i64::MAX, "is after the maximum timestamp"),
    ] {
        let result = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            vec![],
            timestamp,
            rng,
        );
        let Err(error) = result else { panic!("timestamp {timestamp} was accepted") };
        assert!(format!("{error:#}").contains(expected), "timestamp {timestamp}: {error:#}");
    }
    assert_eq!(ledger.latest_height(), 0);
}

#[test]
fn test_prepare_beacon_block_with_timestamp_accepts_in_range_timestamps() -> Result<()> {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, private_key, .. } = crate::test_helpers::sample_test_env(rng);
    // The ledger does not compare the timestamp to the wall clock.
    let next_year = time::OffsetDateTime::now_utc().unix_timestamp() + 365 * 24 * 60 * 60;
    for timestamp in [next_year, crate::advance::MAX_BEACON_BLOCK_TIMESTAMP] {
        let block = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            vec![],
            timestamp,
            rng,
        )?;
        assert_eq!(block.timestamp(), timestamp);
        ledger.advance_to_next_block(&block)?;
    }
    assert_eq!(ledger.latest_height(), 2);
    Ok(())
}

#[test]
fn test_prepare_beacon_block_with_timestamp_checks_the_previous_timestamp() -> Result<()> {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, private_key, .. } = crate::test_helpers::sample_test_env(rng);
    let timestamp = ledger.latest_timestamp() + 100;
    let block = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
        &private_key,
        vec![],
        vec![],
        vec![],
        timestamp,
        rng,
    )?;
    ledger.advance_to_next_block(&block)?;

    // A timestamp earlier than the previous block's timestamp is rejected.
    let result = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
        &private_key,
        vec![],
        vec![],
        vec![],
        timestamp - 1,
        rng,
    );
    let Err(error) = result else { panic!("timestamp {} was accepted", timestamp - 1) };
    assert!(format!("{error:#}").contains("is earlier than the previous block's timestamp"), "{error:#}");

    // A timestamp equal to the previous block's timestamp is accepted.
    let block = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
        &private_key,
        vec![],
        vec![],
        vec![],
        timestamp,
        rng,
    )?;
    ledger.advance_to_next_block(&block)?;
    assert_eq!(ledger.latest_height(), 2);
    assert_eq!(ledger.latest_timestamp(), timestamp);
    Ok(())
}

#[test]
fn test_get_block() {
    let rng = &mut TestRng::default();

    // Sample the genesis private key.
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    // Initialize the store.
    let store = ConsensusStore::<_, LedgerType>::open(StorageMode::new_test(None)).unwrap();
    // Create a genesis block.
    let genesis = VM::from(store).unwrap().genesis_beacon(&private_key, rng).unwrap();

    // Initialize a new ledger.
    let ledger = CurrentLedger::load(genesis.clone(), StorageMode::new_test(None)).unwrap();
    // Retrieve the genesis block.
    let candidate = ledger.get_block(0).unwrap();
    // Ensure the genesis block matches.
    assert_eq!(genesis, candidate);
}

#[test]
fn test_get_bonded_balances() {
    // Initialize an RNG.
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, .. } = crate::test_helpers::sample_test_env(rng);

    // Fetch the bonded mapping.
    let credits_program_id = ProgramID::from_str("credits.aleo").unwrap();
    let bonded_mapping = Identifier::from_str("bonded").unwrap();
    let bonded_mapping =
        ledger.vm().finalize_store().get_mapping_confirmed(credits_program_id, bonded_mapping).unwrap();
    // Deserialize the bonded stakers.
    let stakers = snarkvm_synthesizer::vm::bonded_map_into_stakers(bonded_mapping).unwrap();
    // Check that the bonded amounts match the bonded mapping.
    for (staker, (_, amount)) in stakers {
        assert_eq!(amount, ledger.get_bonded_amount(&staker).unwrap());
    }
}

#[test]
fn test_state_path() {
    let rng = &mut TestRng::default();

    // Initialize the ledger.
    let ledger = crate::test_helpers::sample_test_env(rng).ledger;
    // Retrieve the genesis block.
    let block = ledger.get_block(0).unwrap();

    // Construct the state path.
    let commitments = block.transactions().commitments().collect::<Vec<_>>();
    let commitment = commitments[0];

    let _state_path = ledger.get_state_path_for_commitment(commitment).unwrap();
}

#[test]
fn test_state_paths() {
    let rng = &mut TestRng::default();

    // Initialize the ledger.
    let ledger = crate::test_helpers::sample_test_env(rng).ledger;
    // Retrieve the genesis block.
    let block = ledger.get_block(0).unwrap();

    // Construct the state path.
    let commitments = block.transactions().commitments().copied().collect::<Vec<_>>();

    let _state_paths = ledger.get_state_paths_for_commitments(&commitments).unwrap();
}

#[test]
fn test_insufficient_private_fees() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, address, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::V8, rng);

    // A helper function to find records.
    let find_records = || {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        ledger
            .find_records(&view_key, RecordsFilter::SlowUnspent(private_key))
            .unwrap()
            .filter(|(_, record)| match record.data().get(&microcredits) {
                Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                _ => false,
            })
            .collect::<IndexMap<_, _>>()
    };

    // Fetch the unspent records.
    let records = find_records();
    let record_1 = records[0].clone();
    let record_2 = records[1].clone();

    // Check fee amount requirements for `split` calls.
    {
        // Prepare a `split` execution without a fee.
        let inputs = [Value::Record(record_1.clone()), Value::from_str("100u64").unwrap()];
        let authorization = ledger.vm.authorize(&private_key, "credits.aleo", "split", inputs, rng).unwrap();
        let split_transaction_without_fee = ledger.vm.execute_authorization(authorization, None, None, rng).unwrap();
        assert!(ledger.check_transaction_basic(&split_transaction_without_fee, None, rng).is_ok());
    }

    // Check fee amount requirements for executions.
    {
        // Prepare an execution without a fee.
        let inputs = [
            Value::Record(record_1),
            Value::from_str(&format!("{address}")).unwrap(),
            Value::from_str("100u64").unwrap(),
        ];
        let authorization = ledger.vm.authorize(&private_key, "credits.aleo", "transfer_private", inputs, rng).unwrap();
        let transaction_without_fee = ledger.vm.execute_authorization(authorization, None, None, rng).unwrap();
        let execution = transaction_without_fee.execution().unwrap();

        // Check that a transaction with sufficient fee will succeed.
        let fee_authorization = ledger
            .vm
            .authorize_fee_private(
                &private_key,
                record_2.clone(),
                10_000_000,
                1_000,
                execution.to_execution_id().unwrap(),
                rng,
            )
            .unwrap();
        let fee = ledger.vm.execute_fee_authorization(fee_authorization, None, rng).unwrap();
        let sufficient_fee_transaction = Transaction::from_execution(execution.clone(), Some(fee)).unwrap();
        assert!(ledger.check_transaction_basic(&sufficient_fee_transaction, None, rng).is_ok());

        // Check that a transaction with insufficient fee will fail.
        let insufficient_fee_authorization = ledger
            .vm
            .authorize_fee_private(&private_key, record_2.clone(), 1, 0, execution.to_execution_id().unwrap(), rng)
            .unwrap();
        let insufficient_fee = ledger.vm.execute_fee_authorization(insufficient_fee_authorization, None, rng).unwrap();
        let insufficient_fee_transaction =
            Transaction::from_execution(execution.clone(), Some(insufficient_fee)).unwrap();
        assert!(ledger.check_transaction_basic(&insufficient_fee_transaction, None, rng).is_err());
    }

    // Check fee amount requirements for deployment.

    {
        // Deploy a test program to the ledger.
        let program = Program::<CurrentNetwork>::from_str(
            r"
program dummy.aleo;
constructor:
    assert.eq edition 0u16;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as dummy.aleo/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
        )
        .unwrap();

        // Check that a deployment transaction with sufficient fee will succeed.
        let transaction = ledger.vm.deploy(&private_key, &program, Some(record_2.clone()), 0, None, rng).unwrap();
        assert!(ledger.check_transaction_basic(&transaction, None, rng).is_ok());

        // Check that a deployment transaction with insufficient fee will fail.
        let deployment = transaction.deployment().unwrap();
        let insufficient_fee_authorization = ledger
            .vm
            .authorize_fee_private(&private_key, record_2, 1, 0, deployment.to_deployment_id().unwrap(), rng)
            .unwrap();
        let insufficient_fee = ledger.vm.execute_fee_authorization(insufficient_fee_authorization, None, rng).unwrap();
        let insufficient_fee_transaction =
            Transaction::from_deployment(*transaction.owner().unwrap(), deployment.clone(), insufficient_fee).unwrap();
        assert!(ledger.check_transaction_basic(&insufficient_fee_transaction, None, rng).is_err());
    }
}

#[test]
fn test_insufficient_public_fees() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Sample recipient.
    let recipient_private_key = PrivateKey::new(rng).unwrap();
    let recipient_address = Address::try_from(&recipient_private_key).unwrap();
    let withdrawal_private_key = PrivateKey::<MainnetV0>::new(rng).unwrap();
    let withdrawal_address = Address::try_from(&withdrawal_private_key).unwrap();

    // Fund the recipient with 1 million credits.
    {
        let inputs =
            [Value::from_str(&format!("{recipient_address}")).unwrap(), Value::from_str("1000000000000u64").unwrap()];
        let transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();

        let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();
        // Add the deployment block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();
    }

    // Attempt to bond the node with insufficient public fees.
    {
        let inputs = [
            Value::from_str(&format!("{withdrawal_address}")).unwrap(),
            Value::from_str("1000000000000u64").unwrap(),
            Value::from_str("10u8").unwrap(),
        ];
        let transaction = ledger
            .vm
            .execute(&recipient_private_key, ("credits.aleo", "bond_validator"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();

        let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();
        // Add the deployment block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();
    }
}

#[test]
fn test_insufficient_finalize_fees() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, address, validators, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::V8, rng);
    let start_height = ledger.latest_height();

    // Deploy a test program to the ledger.
    let program = Program::<CurrentNetwork>::from_str(
        r"
program dummy.aleo;
constructor:
    assert.eq edition 0u16;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as dummy.aleo/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
    )
    .unwrap();

    // A helper function to find records.
    let find_records = || {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        ledger
            .find_records(&view_key, RecordsFilter::SlowUnspent(private_key))
            .unwrap()
            .filter(|(_, record)| match record.data().get(&microcredits) {
                Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                _ => false,
            })
            .collect::<IndexMap<_, _>>()
    };

    // Fetch the unspent records.
    let records = find_records();
    // Prepare the additional fee.
    let credits = Some(records.values().next().unwrap().clone());

    // Deploy.
    let transaction = ledger.vm.deploy(&private_key, &program, credits, 0, None, rng).unwrap();
    // Verify.
    ledger.vm().check_transaction(&transaction, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    // Advance to the next block.
    ledger.advance_to_next_block(&block).unwrap();
    assert_eq!(ledger.latest_height(), start_height + 1);
    assert_eq!(ledger.latest_hash(), block.hash());

    // Create a transfer transaction to produce a record with insufficient balance to pay for fees.
    let transfer_transaction = ledger.create_transfer(&private_key, address, 100, 0, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transfer_transaction.clone()], rng).unwrap();
    // Advance to the next block.
    ledger.advance_to_next_block(&block).unwrap();
    assert_eq!(ledger.latest_height(), start_height + 2);
    assert_eq!(ledger.latest_hash(), block.hash());

    // Execute the test program, without providing enough fees for finalize, and ensure that the ledger deems the transaction invalid.

    // Find records from the transfer transaction.
    let records = transfer_transaction
        .records()
        .map(|(_, record)| record.decrypt(&view_key))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    // Prepare the inputs.
    let inputs = [Value::<CurrentNetwork>::from_str("1u8").unwrap()].into_iter();

    // Check that the record has the correct balance.
    let insufficient_record = records[0].clone();
    if let Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) =
        &insufficient_record.data().get(&Identifier::from_str("microcredits").unwrap())
    {
        assert_eq!(**amount, 100)
    }
    // Ensure that we can't produce a transaction with a record that has insufficient balance to pay for fees.
    assert!(
        ledger
            .vm
            .execute(&private_key, ("dummy.aleo", "foo"), inputs.clone(), Some(insufficient_record), 0, None, rng)
            .is_err()
    );

    let sufficient_record = records[1].clone();
    // Execute with enough fees.
    let transaction =
        ledger.vm.execute(&private_key, ("dummy.aleo", "foo"), inputs, Some(sufficient_record), 0, None, rng).unwrap();
    // Verify.
    ledger.vm.check_transaction(&transaction, None, rng).unwrap();
    // Ensure that the ledger deems the transaction valid.
    assert!(ledger.check_transaction_basic(&transaction, None, rng).is_ok());
}

#[test]
fn test_rejected_execution() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, validators, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::V8, rng);

    // Deploy a test program to the ledger.
    let program_id = "test_rejected_execute.aleo";
    let program = Program::<CurrentNetwork>::from_str(&format!(
        "
program {program_id};

constructor:
    assert.eq edition 0u16;

function failed_assert:
    async failed_assert into r0;
    output r0 as {program_id}/failed_assert.future;

finalize failed_assert:
    assert.eq false true;"
    ))
    .unwrap();

    // A helper function to find records.
    let find_records = || {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        ledger
            .find_records(&view_key, RecordsFilter::SlowUnspent(private_key))
            .unwrap()
            .filter(|(_, record)| match record.data().get(&microcredits) {
                Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                _ => false,
            })
            .collect::<IndexMap<_, _>>()
    };

    // Fetch the unspent records.
    let records = find_records();
    let record_1 = records[0].clone();
    let record_2 = records[1].clone();

    // Deploy the program.
    let deployment_transaction = ledger.vm().deploy(&private_key, &program, Some(record_1), 0, None, rng).unwrap();

    // Construct the deployment block.
    let deployment_block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&deployment_block, rng).unwrap();

    // Add the deployment block to the ledger.
    ledger.advance_to_next_block(&deployment_block).unwrap();

    // Construct a transaction that will cause error from an assert call in `finalize`.
    let failed_assert_transaction = ledger
        .vm()
        .execute(
            &private_key,
            (program_id, "failed_assert"),
            Vec::<Value<_>>::new().into_iter(),
            Some(record_2),
            0,
            None,
            rng,
        )
        .unwrap();
    let failed_assert_transaction_id = failed_assert_transaction.id();

    // Construct the next block containing the new transaction.
    let next_block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![failed_assert_transaction.clone()], rng).unwrap();

    // Check that the block contains 1 rejected execution.
    assert_eq!(next_block.transactions().len(), 1);
    let confirmed_transaction = next_block.transactions().iter().next().unwrap();
    assert!(confirmed_transaction.is_rejected());
    if let Transaction::Execute(_, _, execution, fee) = failed_assert_transaction {
        let fee_transaction = Transaction::from_fee(fee.unwrap()).unwrap();
        let expected_confirmed_transaction =
            ConfirmedTransaction::RejectedExecute(0, fee_transaction, Rejected::new_execution(*execution), vec![]);

        assert_eq!(confirmed_transaction, &expected_confirmed_transaction);
    }

    // Check that the unconfirmed transaction ID of the rejected execution is correct.
    assert_eq!(confirmed_transaction.to_unconfirmed_transaction_id().unwrap(), failed_assert_transaction_id);

    // Check that the next block is valid.
    ledger.check_next_block(&next_block, rng).unwrap();

    // Add the block with the rejected transaction to the ledger.
    ledger.advance_to_next_block(&next_block).unwrap();
}

#[test]
fn test_deploy_with_public_fees() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Deploy a test program to the ledger.
    let program_id = ProgramID::<CurrentNetwork>::from_str("dummy_program.aleo").unwrap();
    let program = Program::<CurrentNetwork>::from_str(&format!(
        "
program {program_id};
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as {program_id}/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
    ))
    .unwrap();

    // Deploy.
    let transaction = ledger.vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
    // Verify.
    ledger.vm().check_transaction(&transaction, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    // Advance to the next block.
    ledger.advance_to_next_block(&block).unwrap();
    assert_eq!(ledger.latest_height(), 1);
    assert_eq!(ledger.latest_hash(), block.hash());

    assert_eq!(program, ledger.get_program(program_id).unwrap())
}

#[test]
fn test_bond_and_unbond_validator() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Sample new account for the new committee member.
    let new_member_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let new_member_address = Address::try_from(&new_member_private_key).unwrap();
    let new_member_withdrawal_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let new_member_withdrawal_address = Address::try_from(&new_member_withdrawal_private_key).unwrap();

    // Fund the new committee member and their withdrawal address.
    let inputs = [
        Value::from_str(&format!("{new_member_address}")).unwrap(),
        Value::from_str("20000000000000u64").unwrap(), // 20 million credits.
    ];
    let transfer_transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();
    let inputs = [
        Value::from_str(&format!("{new_member_withdrawal_address}")).unwrap(),
        Value::from_str("20000000u64").unwrap(), // 20 credits.
    ];
    let transfer_to_withdrawal_transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Construct the next block.
    let transfer_block = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![transfer_transaction, transfer_to_withdrawal_transaction],
        rng,
    )
    .unwrap();

    // Procure mapping-related objects.
    let program_id = ProgramID::<CurrentNetwork>::from_str("credits.aleo").unwrap();
    let metadata_mapping_name = Identifier::from_str("metadata").unwrap();
    let metadata_mapping_key =
        Plaintext::<CurrentNetwork>::from_str("aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc")
            .unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&transfer_block, rng).unwrap();

    // Add the deployment block to the ledger.
    ledger.advance_to_next_block(&transfer_block).unwrap();

    // Construct the bond public
    let bond_amount = MIN_VALIDATOR_STAKE;
    let commission = 10u8;
    let inputs = [
        Value::from_str(&format!("{new_member_withdrawal_address}")).unwrap(),
        Value::from_str(&format!("{bond_amount}u64")).unwrap(),
        Value::from_str(&format!("{commission}u8")).unwrap(),
    ];
    let bond_validator_transaction = ledger
        .vm
        .execute(&new_member_private_key, ("credits.aleo", "bond_validator"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Construct the next block.
    let bond_validator_block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![bond_validator_transaction], rng).unwrap();

    // Check that the committee does not include the new member.
    let committee = ledger.latest_committee().unwrap();
    assert!(!committee.is_committee_member(new_member_address));

    // Check that the next block is valid.
    ledger.check_next_block(&bond_validator_block, rng).unwrap();

    // Add the bond public block to the ledger. The new committee is published with the block.
    advance_and_check_that_it_changes_with_the_block(&ledger, &bond_validator_block, |ledger| {
        ledger.latest_committee().expect("failed to get the committee")
    });
    assert_latest_block_matches_the_stores(&ledger);

    // Check that the committee is updated with the new member.
    let committee = ledger.latest_committee().unwrap();
    assert!(committee.is_committee_member(new_member_address));

    // Check that number of validators in the `metadata` mapping in `credits.aleo` is updated.
    let num_validators = match ledger
        .vm()
        .finalize_store()
        .get_value_confirmed(program_id, metadata_mapping_name, &metadata_mapping_key)
        .unwrap()
        .unwrap()
    {
        Value::Plaintext(Plaintext::Literal(Literal::U32(num_validators), _)) => *num_validators as usize,
        _ => panic!("Unexpected value type"),
    };
    assert_eq!(num_validators, committee.num_members());

    // Construct the unbond public
    let unbond_amount = committee.get_stake(new_member_address);
    let inputs = [
        Value::from_str(&format!("{new_member_address}")).unwrap(),
        Value::from_str(&format!("{unbond_amount}u64")).unwrap(),
    ];
    let unbond_public_transaction = ledger
        .vm
        .execute(
            &new_member_withdrawal_private_key,
            ("credits.aleo", "unbond_public"),
            inputs.iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();

    // Construct the next block.
    let unbond_public_block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![unbond_public_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&unbond_public_block, rng).unwrap();

    // Add the bond public block to the ledger.
    ledger.advance_to_next_block(&unbond_public_block).unwrap();

    // Check that the committee does not include the new member.
    let committee = ledger.latest_committee().unwrap();
    assert!(!committee.is_committee_member(new_member_address));

    // Check that number of validators in the `metadata` mapping in `credits.aleo` is updated.
    let num_validators = match ledger
        .vm()
        .finalize_store()
        .get_value_confirmed(program_id, metadata_mapping_name, &metadata_mapping_key)
        .unwrap()
        .unwrap()
    {
        Value::Plaintext(Plaintext::Literal(Literal::U32(num_validators), _)) => *num_validators as usize,
        _ => panic!("Unexpected value type"),
    };
    assert_eq!(num_validators, committee.num_members());
}

#[test]
fn test_aborted_transaction_indexing() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Sample a recipient account.
    let recipient_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let recipient_address = Address::try_from(&recipient_private_key).unwrap();

    // Sample another recipient account.
    let recipient_private_key_2 = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let recipient_address_2 = Address::try_from(&recipient_private_key_2).unwrap();

    // Fund a new address.
    let inputs = [Value::from_str(&format!("{recipient_address}")).unwrap(), Value::from_str("185000u64").unwrap()];
    let transfer_transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Construct the next block.
    let transfer_block = prepare_quorum_block(&ledger, &validators, vec![], vec![transfer_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&transfer_block, rng).unwrap();

    // Add the deployment block to the ledger.
    ledger.advance_to_next_block(&transfer_block).unwrap();

    // Send a transaction that will be aborted due to insufficient fee.
    let inputs = [Value::from_str(&format!("{recipient_address_2}")).unwrap(), Value::from_str("1u64").unwrap()];
    let transfer_transaction = ledger
        .vm
        .execute(&recipient_private_key_2, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();
    let aborted_transaction_id = transfer_transaction.id();

    // Create another arbitrary transaction.
    let inputs = [Value::from_str(&format!("{recipient_address_2}")).unwrap(), Value::from_str("1u64").unwrap()];
    let transfer_transaction_2 = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Create a block.
    let block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![transfer_transaction, transfer_transaction_2], rng)
            .unwrap();

    // Check that the block contains the aborted transaction.
    assert_eq!(block.aborted_transaction_ids(), &[aborted_transaction_id]);

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the deployment block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();
}

#[test]
fn test_aborted_solution_ids() -> Result<()> {
    let rng = &mut TestRng::default();
    let mut builder = TestChainBuilder::<CurrentNetwork>::new()?;
    let ledger = builder.instantiate_ledger();
    let private_key = builder.validator_key(0);
    let address = builder.validator_address(0);

    // Retrieve the puzzle parameters.
    let puzzle = ledger.puzzle();
    let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
    let minimum_proof_target = ledger.latest_proof_target();

    // Create a solution that is less than the minimum proof target.
    let mut invalid_solution = puzzle.prove(latest_epoch_hash, address, rng.random(), None).unwrap();
    while puzzle.get_proof_target(&invalid_solution).unwrap() >= minimum_proof_target {
        invalid_solution = puzzle.prove(latest_epoch_hash, address, rng.random(), None).unwrap();
    }

    // Create a valid transaction for the block.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("10u64").unwrap()];
    let transfer_transaction =
        ledger.vm.execute(private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng).unwrap();

    let block = builder.generate_block_with_opts(
        GenerateBlockOptions {
            solutions: vec![invalid_solution],
            transactions: vec![transfer_transaction],
            ..Default::default()
        },
        rng,
    )?;

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).with_context(|| "Failed to check next block")?;

    // Add the deployment block to the ledger.
    ledger.advance_to_next_block(&block).with_context(|| "Failed to advance to next block")?;

    // Enforce that the block solution was aborted properly.
    assert!(block.solutions().is_empty());
    assert_eq!(block.aborted_solution_ids(), &vec![invalid_solution.id()]);

    Ok(())
}

#[test]
fn test_execute_duplicate_input_ids() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, address, validators, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::latest(), rng);

    // A helper function to find records.
    let find_records = || {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        ledger
            .find_records(&view_key, RecordsFilter::SlowUnspent(private_key))
            .unwrap()
            .filter(|(_, record)| match record.data().get(&microcredits) {
                Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                _ => false,
            })
            .collect::<IndexMap<_, _>>()
    };

    // Fetch the unspent records.
    let records = find_records();
    let record_execution = records[0].clone();
    let record_deployment = records[1].clone();

    // Prepare a transfer that spends a record.
    let inputs = [
        Value::Record(record_execution.clone()),
        Value::from_str(&format!("{address}")).unwrap(),
        Value::from_str("100u64").unwrap(),
    ];

    let num_duplicate_deployments = 3;
    let mut executions = Vec::with_capacity(num_duplicate_deployments + 1);
    let mut execution_ids = Vec::with_capacity(num_duplicate_deployments + 1);
    let mut execution_cache_keys = Vec::with_capacity(num_duplicate_deployments + 1);
    let mut deployments = Vec::with_capacity(num_duplicate_deployments);
    let mut deployment_ids = Vec::with_capacity(num_duplicate_deployments);
    let mut deployment_cache_keys = Vec::with_capacity(num_duplicate_deployments);

    // Create Executions and Deployments, spending the same record.
    for i in 0..num_duplicate_deployments {
        // Execute.
        let execution = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_private"), inputs.clone().iter(), None, 0, None, rng)
            .unwrap();
        execution_ids.push(execution.id());
        execution_cache_keys.push(create_cache_key(ledger.vm(), &execution).unwrap());
        executions.push(execution);
        // Deploy.
        let program_id = ProgramID::<CurrentNetwork>::from_str(&format!("dummy_program_{i}.aleo")).unwrap();
        let program = Program::<CurrentNetwork>::from_str(&format!(
            "
program {program_id};
constructor:
    assert.eq edition 0u16;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as {program_id}/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
        ))
        .unwrap();
        let deployment =
            ledger.vm.deploy(&private_key, &program, Some(record_deployment.clone()), 0, None, rng).unwrap();
        deployment_ids.push(deployment.id());
        deployment_cache_keys.push(create_cache_key(ledger.vm(), &deployment).unwrap());
        deployments.push(deployment);
    }

    // Create one more execution which spends the record as a fee.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("100u64").unwrap()];
    let execution = ledger
        .vm
        .execute(
            &private_key,
            ("credits.aleo", "transfer_public"),
            inputs.clone().iter(),
            Some(record_execution.clone()),
            0,
            None,
            rng,
        )
        .unwrap();
    execution_ids.push(execution.id());
    execution_cache_keys.push(create_cache_key(ledger.vm(), &execution).unwrap());
    executions.push(execution);

    // Select a transaction to mutate by a malicious validator.
    let transaction_to_mutate = executions.last().unwrap().clone();

    // Create a mutated execution which adds one transition, resulting in a different transaction id.
    // This simulates a malicious validator re-using execution content.
    let execution_to_mutate = transaction_to_mutate.execution().unwrap();
    // Sample a transition.
    let sample = snarkvm_ledger_test_helpers::sample_transition(rng);
    // Extend the transitions.
    let mutated_transitions = std::iter::once(sample).chain(execution_to_mutate.transitions().cloned());
    // Create a mutated execution.
    let mutated_execution = Execution::from(
        mutated_transitions,
        execution_to_mutate.global_state_root(),
        execution_to_mutate.proof().cloned(),
    )
    .unwrap();
    // Create a new fee for the execution.
    let fee_authorization = ledger
        .vm
        .authorize_fee_public(
            &private_key,
            *executions.last().unwrap().fee_amount().unwrap(),
            0,
            mutated_execution.to_execution_id().unwrap(),
            rng,
        )
        .unwrap();
    let fee = ledger.vm.execute_fee_authorization(fee_authorization, None, rng).unwrap();
    // Create a mutated transaction.
    let mutated_transaction = Transaction::from_execution(mutated_execution, Some(fee)).unwrap();
    execution_ids.push(mutated_transaction.id());
    execution_cache_keys.push(create_cache_key(ledger.vm(), &mutated_transaction).unwrap());
    executions.push(mutated_transaction);

    // Create a mutated execution which just takes the fee transition, resulting in a different transaction id.
    // This simulates a malicious validator transforming a transaction to a fee transaction.
    let mutated_transaction = Transaction::from_fee(transaction_to_mutate.fee_transition().unwrap()).unwrap();
    execution_ids.push(mutated_transaction.id());
    execution_cache_keys.push(create_cache_key(ledger.vm(), &mutated_transaction).unwrap());
    executions.push(mutated_transaction);

    // Create a block.
    let block = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![
            executions.pop().unwrap(),
            executions.pop().unwrap(),
            executions.pop().unwrap(),
            executions.pop().unwrap(),
            executions.pop().unwrap(),
            deployments.pop().unwrap(),
            deployments.pop().unwrap(),
        ],
        rng,
    )
    .unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 2);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&execution_ids[2], &deployment_ids[2]]);
    assert_eq!(block.aborted_transaction_ids(), &vec![
        execution_ids[5],
        execution_ids[4],
        execution_ids[3],
        execution_ids[1],
        deployment_ids[1]
    ]);

    // Ensure that verification was not run on aborted deployments.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();

    assert!(partially_verified_transaction.contains(&execution_cache_keys[2]));
    assert!(partially_verified_transaction.contains(&deployment_cache_keys[2]));
    assert!(!partially_verified_transaction.contains(&execution_cache_keys[1]));
    assert!(!partially_verified_transaction.contains(&deployment_cache_keys[1]));
    assert!(!partially_verified_transaction.contains(&execution_cache_keys[3]));
    assert!(!partially_verified_transaction.contains(&execution_cache_keys[4])); // Verification was run, but the execution was invalid.
    assert!(!partially_verified_transaction.contains(&execution_cache_keys[5]));

    // Prepare a transfer that will succeed for the subsequent block.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000u64").unwrap()];
    let transfer = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
        .unwrap();
    let transfer_id = transfer.id();
    let transfer_cache_key = create_cache_key(ledger.vm(), &transfer).unwrap();

    // Create a block.
    let block = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![executions.pop().unwrap(), deployments.pop().unwrap(), transfer],
        rng,
    )
    .unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transfer_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![execution_ids[0], deployment_ids[0]]);

    // Ensure that verification was not run on transactions aborted in a previous block.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transfer_cache_key));
    assert!(!partially_verified_transaction.contains(&execution_cache_keys[0]));
    assert!(!partially_verified_transaction.contains(&deployment_cache_keys[0]));
}

#[test]
fn test_execute_duplicate_output_ids() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, address, validators, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::latest(), rng);

    // Deploy a test program to the ledger.
    let program = Program::<CurrentNetwork>::from_str(
        "
program dummy_program.aleo;

constructor:
    assert.eq edition 0u16;

record dummy_program:
    owner as address.private;
    rand_var as u64.private;

function create_duplicate_record:
    input r0 as u64.private;
    cast self.caller 1u64 into r1 as dummy_program.record;
    output r1 as dummy_program.record;",
    )
    .unwrap();

    // Deploy.
    let deployment_transaction = ledger.vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
    // Verify.
    ledger.vm().check_transaction(&deployment_transaction, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();
    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // A helper function to find records.
    let find_records = || {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        ledger
            .find_records(&view_key, RecordsFilter::SlowUnspent(private_key))
            .unwrap()
            .filter(|(_, record)| match record.data().get(&microcredits) {
                Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                _ => false,
            })
            .collect::<IndexMap<_, _>>()
    };

    // Fetch the unspent records.
    let records = find_records();
    let record_1 = records[0].clone();

    // Create an execution with different transition ids, but with a fixed output record (output ID).
    let mut create_execution_with_duplicate_output_id = |x: u64| -> Transaction<CurrentNetwork> {
        // Use a fixed seed RNG.
        let fixed_rng = &mut TestRng::from_seed(1);

        // Create a transaction with a fixed rng.
        let inputs = [Value::from_str(&format!("{x}u64")).unwrap()];
        let transaction = ledger
            .vm
            .execute(
                &private_key,
                ("dummy_program.aleo", "create_duplicate_record"),
                inputs.into_iter(),
                None,
                0,
                None,
                fixed_rng,
            )
            .unwrap();
        // Extract the execution.
        let execution = transaction.execution().unwrap().clone();

        // Create a new fee for the execution.
        let fee_authorization = ledger
            .vm
            .authorize_fee_public(
                &private_key,
                *transaction.fee_amount().unwrap(),
                0,
                execution.to_execution_id().unwrap(),
                rng,
            )
            .unwrap();
        let fee = ledger.vm.execute_fee_authorization(fee_authorization, None, rng).unwrap();

        Transaction::from_execution(execution, Some(fee)).unwrap()
    };

    // Create an deployment with different transition ids, but with a fixed output record (output ID).
    let create_deployment_with_duplicate_output_id = |x: u64| -> Transaction<CurrentNetwork> {
        // Use a fixed seed RNG.
        let fixed_rng = &mut TestRng::from_seed(1);

        // Deploy a test program to the ledger.
        let program = Program::<CurrentNetwork>::from_str(&format!(
            "
program dummy_program_{x}.aleo;

constructor:
    assert.eq edition 0u16;

record dummy_program:
    owner as address.private;
    rand_var as u64.private;

function create_duplicate_record:
    input r0 as u64.private;
    cast self.caller 1u64 into r1 as dummy_program.record;
    output r1 as dummy_program.record;"
        ))
        .unwrap();

        // Create a transaction with a fixed rng.
        let transaction = ledger.vm.deploy(&private_key, &program, None, 0, None, fixed_rng).unwrap();

        // Extract the deployment and owner.
        let deployment = transaction.deployment().unwrap().clone();
        let owner = *transaction.owner().unwrap();

        // Create a new fee for the execution.
        let fee_authorization = ledger
            .vm
            .authorize_fee_private(
                &private_key,
                record_1.clone(),
                *transaction.fee_amount().unwrap(),
                0,
                deployment.to_deployment_id().unwrap(),
                fixed_rng,
            )
            .unwrap();
        let fee = ledger.vm.execute_fee_authorization(fee_authorization, None, fixed_rng).unwrap();

        Transaction::from_deployment(owner, deployment, fee).unwrap()
    };

    // Create the first transfer.
    let transfer_1 = create_execution_with_duplicate_output_id(1);
    let transfer_1_id = transfer_1.id();
    let transfer_1_cache_key = create_cache_key(ledger.vm(), &transfer_1).unwrap();

    // Create a second transfer with the same output id.
    let transfer_2 = create_execution_with_duplicate_output_id(2);
    let transfer_2_id = transfer_2.id();
    let transfer_2_cache_key = create_cache_key(ledger.vm(), &transfer_2).unwrap();

    // Create a third transfer with the same output id.
    let transfer_3 = create_execution_with_duplicate_output_id(3);
    let transfer_3_id = transfer_3.id();
    let transfer_3_cache_key = create_cache_key(ledger.vm(), &transfer_3).unwrap();

    // Ensure that each transaction has a duplicate output id.
    let tx_1_output_id = transfer_1.output_ids().next().unwrap();
    let tx_2_output_id = transfer_2.output_ids().next().unwrap();
    let tx_3_output_id = transfer_3.output_ids().next().unwrap();
    assert_eq!(tx_1_output_id, tx_2_output_id);
    assert_eq!(tx_1_output_id, tx_3_output_id);

    // Create the first deployment.
    let deployment_1 = create_deployment_with_duplicate_output_id(1);
    let deployment_1_id = deployment_1.id();
    let deployment_1_cache_key = create_cache_key(ledger.vm(), &deployment_1).unwrap();

    // Create a second deployment with the same output id.
    let deployment_2 = create_deployment_with_duplicate_output_id(2);
    let deployment_2_id = deployment_2.id();
    let deployment_2_cache_key = create_cache_key(ledger.vm(), &deployment_2).unwrap();

    // Create a third deployment with the same output id.
    let deployment_3 = create_deployment_with_duplicate_output_id(3);
    let deployment_3_id = deployment_3.id();
    let deployment_3_cache_key = create_cache_key(ledger.vm(), &deployment_3).unwrap();

    // Ensure that each transaction has a duplicate output id.
    let deployment_1_output_id = deployment_1.output_ids().next().unwrap();
    let deployment_2_output_id = deployment_2.output_ids().next().unwrap();
    let deployment_3_output_id = deployment_3.output_ids().next().unwrap();
    assert_eq!(deployment_1_output_id, deployment_2_output_id);
    assert_eq!(deployment_1_output_id, deployment_3_output_id);

    // Create a block.
    let block = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![transfer_1, transfer_2, deployment_1, deployment_2],
        rng,
    )
    .unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 2);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transfer_1_id, &deployment_1_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![transfer_2_id, deployment_2_id]);

    // Ensure that verification was not run on aborted deployments.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transfer_1_cache_key));
    assert!(partially_verified_transaction.contains(&deployment_1_cache_key));
    assert!(!partially_verified_transaction.contains(&transfer_2_cache_key));
    assert!(!partially_verified_transaction.contains(&deployment_2_cache_key));

    // Prepare a transfer that will succeed for the subsequent block.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000u64").unwrap()];
    let transfer_4 = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
        .unwrap();
    let transfer_4_id = transfer_4.id();
    let transfer_4_cache_key = create_cache_key(ledger.vm(), &transfer_4).unwrap();

    // Create a block.
    let block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![transfer_3, transfer_4, deployment_3], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transfer_4_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![transfer_3_id, deployment_3_id]);

    // Ensure that verification was not run on transactions aborted in a previous block.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transfer_4_cache_key));
    assert!(!partially_verified_transaction.contains(&transfer_3_cache_key));
    assert!(!partially_verified_transaction.contains(&deployment_3_cache_key));
}

// Tests that `try_get_*' returns `None` if the tranmissions does not exist.
#[test]
fn test_get_transaction() {
    let rng = &mut TestRng::default();
    let ledger = crate::test_helpers::sample_test_env(rng).ledger;

    // Generate a random transaction ID.
    let transaction = crate::test_helpers::sample_deployment_transaction(1, 0, false, true, rng);
    let transaction_id = transaction.id();

    assert_eq!(ledger.try_get_transaction(&transaction_id).unwrap(), None);
    assert_eq!(ledger.try_get_confirmed_transaction(&transaction_id).unwrap(), None);
    assert_eq!(ledger.try_get_unconfirmed_transaction(&transaction_id).unwrap(), None);

    assert!(ledger.get_transaction(transaction_id).is_err());
    assert!(ledger.get_confirmed_transaction(transaction_id).is_err());
    assert!(ledger.get_unconfirmed_transaction(&transaction_id).is_err());

    // Insert the transaction as unconfirmed into the ledger.
    ledger.vm().transaction_store().insert(&transaction).unwrap();

    assert!(ledger.try_get_transaction(&transaction_id).unwrap().is_some());
    assert_eq!(ledger.try_get_confirmed_transaction(&transaction_id).unwrap(), None);
    assert!(ledger.try_get_unconfirmed_transaction(&transaction_id).unwrap().is_some());

    assert!(ledger.get_transaction(transaction_id).is_ok());
    assert!(ledger.get_confirmed_transaction(transaction_id).is_err());
    assert!(ledger.get_unconfirmed_transaction(&transaction_id).is_ok());
}

#[test]
fn test_execute_duplicate_transition_ids() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Deploy a test program to the ledger.
    let program = Program::<CurrentNetwork>::from_str(
        "
program dummy_program.aleo;

function empty_function:
    ",
    )
    .unwrap();

    // Deploy.
    let deployment_transaction = ledger.vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
    // Verify.
    ledger.vm().check_transaction(&deployment_transaction, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();
    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Create a transaction with different transaction IDs, but with a fixed transition ID.
    // NOTE: there's no use creating deployments with duplicate (fee) transition ids,
    //       as this is only possible if they have duplicate programs, duplicate transaction_ids,
    //       which will not abort but fail on check_next_block.
    let mut create_transaction_with_duplicate_transition_id = || -> Transaction<CurrentNetwork> {
        // Use a fixed seed RNG.
        let fixed_rng = &mut TestRng::from_seed(1);

        // Create a transaction with a fixed rng.
        let inputs: [Value<_>; 0] = [];
        let transaction = ledger
            .vm
            .execute(
                &private_key,
                ("dummy_program.aleo", "empty_function"),
                inputs.into_iter(),
                None,
                0,
                None,
                fixed_rng,
            )
            .unwrap();
        // Extract the execution.
        let execution = transaction.execution().unwrap().clone();

        // Create a new fee for the execution.
        let fee_authorization = ledger
            .vm
            .authorize_fee_public(
                &private_key,
                *transaction.fee_amount().unwrap(),
                0,
                execution.to_execution_id().unwrap(),
                rng,
            )
            .unwrap();
        let fee = ledger.vm.execute_fee_authorization(fee_authorization, None, rng).unwrap();

        Transaction::from_execution(execution, Some(fee)).unwrap()
    };

    // Create the first transaction.
    let transaction_1 = create_transaction_with_duplicate_transition_id();
    let transaction_1_id = transaction_1.id();
    let transaction_1_cache_key = create_cache_key(ledger.vm(), &transaction_1).unwrap();

    // Create a second transaction with the same transition id.
    let transaction_2 = create_transaction_with_duplicate_transition_id();
    let transaction_2_id = transaction_2.id();
    let transaction_2_cache_key = create_cache_key(ledger.vm(), &transaction_2).unwrap();

    // Create a third transaction with the same transition_id
    let transaction_3 = create_transaction_with_duplicate_transition_id();
    let transaction_3_id = transaction_3.id();
    let transaction_3_cache_key = create_cache_key(ledger.vm(), &transaction_3).unwrap();

    // Ensure that each transaction has a duplicate transition id.
    let tx_1_transition_id = transaction_1.transition_ids().next().unwrap();
    let tx_2_transition_id = transaction_2.transition_ids().next().unwrap();
    let tx_3_transition_id = transaction_3.transition_ids().next().unwrap();
    assert_eq!(tx_1_transition_id, tx_2_transition_id);
    assert_eq!(tx_1_transition_id, tx_3_transition_id);

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction_1, transaction_2], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transaction_1_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![transaction_2_id]);

    // Ensure that verification was not run on aborted transactions.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transaction_1_cache_key));
    assert!(!partially_verified_transaction.contains(&transaction_2_cache_key));

    // Prepare a transfer that will succeed for the subsequent block.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000u64").unwrap()];
    let transfer_transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
        .unwrap();
    let transfer_transaction_id = transfer_transaction.id();
    let transfer_cache_key = create_cache_key(ledger.vm(), &transfer_transaction).unwrap();

    // Create a block.
    let block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![transaction_3, transfer_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transfer_transaction_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![transaction_3_id]);

    // Ensure that verification was not run on transactions aborted in a previous block.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transfer_cache_key));
    assert!(!partially_verified_transaction.contains(&transaction_3_cache_key));
}

#[test]
fn test_execute_duplicate_transition_public_keys() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Deploy a test program to the ledger.
    let program = Program::<CurrentNetwork>::from_str(
        "
program dummy_program.aleo;

function empty_function:

function simple_output:
    output 1u64 as u64.public;
    ",
    )
    .unwrap();

    // Deploy.
    let deployment_transaction = ledger.vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
    // Verify.
    ledger.vm().check_transaction(&deployment_transaction, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();
    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Create a transaction with different transaction ids, but with a duplicate TPK.
    // NOTE: there's no use creating deployments with duplicate (fee) TPKs,
    //       as this is only possible if they have duplicate programs, duplicate transaction_ids,
    //       which will not abort but fail on check_next_block.
    let mut create_transaction_with_duplicate_tpk = |function: &str| -> Transaction<CurrentNetwork> {
        // Use a fixed seed RNG.
        let fixed_rng = &mut TestRng::from_seed(1);

        // Create a transaction with a fixed rng.
        let inputs: [Value<_>; 0] = [];
        let transaction = ledger
            .vm
            .execute(&private_key, ("dummy_program.aleo", function), inputs.into_iter(), None, 0, None, fixed_rng)
            .unwrap();
        // Extract the execution.
        let execution = transaction.execution().unwrap().clone();

        // Create a new fee for the execution.
        let fee_authorization = ledger
            .vm
            .authorize_fee_public(
                &private_key,
                *transaction.fee_amount().unwrap(),
                0,
                execution.to_execution_id().unwrap(),
                rng,
            )
            .unwrap();
        let fee = ledger.vm.execute_fee_authorization(fee_authorization, None, rng).unwrap();

        Transaction::from_execution(execution, Some(fee)).unwrap()
    };

    // Create the first transaction.
    let transaction_1 = create_transaction_with_duplicate_tpk("empty_function");
    let transaction_1_id = transaction_1.id();
    let transaction_1_cache_key = create_cache_key(ledger.vm(), &transaction_1).unwrap();

    // Create a second transaction with the same tpk and tcm.
    let transaction_2 = create_transaction_with_duplicate_tpk("simple_output");
    let transaction_2_id = transaction_2.id();
    let transaction_2_cache_key = create_cache_key(ledger.vm(), &transaction_2).unwrap();

    // Create a third transaction with the same tpk and tcm.
    let transaction_3 = create_transaction_with_duplicate_tpk("simple_output");
    let transaction_3_id = transaction_3.id();
    let transaction_3_cache_key = create_cache_key(ledger.vm(), &transaction_3).unwrap();

    // Ensure that each transaction has a duplicate tcm and tpk.
    let tx_1_tpk = transaction_1.transitions().next().unwrap().tpk();
    let tx_2_tpk = transaction_2.transitions().next().unwrap().tpk();
    let tx_3_tpk = transaction_3.transitions().next().unwrap().tpk();
    assert_eq!(tx_1_tpk, tx_2_tpk);
    assert_eq!(tx_1_tpk, tx_3_tpk);

    let tx_1_tcm = transaction_1.transitions().next().unwrap().tcm();
    let tx_2_tcm = transaction_2.transitions().next().unwrap().tcm();
    let tx_3_tcm = transaction_3.transitions().next().unwrap().tcm();
    assert_eq!(tx_1_tcm, tx_2_tcm);
    assert_eq!(tx_1_tcm, tx_3_tcm);

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction_1, transaction_2], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transaction_1_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![transaction_2_id]);

    // Ensure that verification was not run on aborted transactions.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transaction_1_cache_key));
    assert!(!partially_verified_transaction.contains(&transaction_2_cache_key));

    // Prepare a transfer that will succeed for the subsequent block.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000u64").unwrap()];
    let transfer_transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
        .unwrap();
    let transfer_transaction_id = transfer_transaction.id();
    let transfer_transaction_cache_key = create_cache_key(ledger.vm(), &transfer_transaction).unwrap();

    // Create a block.
    let block =
        prepare_quorum_block(&ledger, &validators, vec![], vec![transaction_3, transfer_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().transaction_ids().collect::<Vec<_>>(), vec![&transfer_transaction_id]);
    assert_eq!(block.aborted_transaction_ids(), &vec![transaction_3_id]);

    // Ensure that verification was not run on transactions aborted in a previous block.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&transfer_transaction_cache_key));
    assert!(!partially_verified_transaction.contains(&transaction_3_cache_key));
}

#[test]
fn test_abort_multiple_deployments_with_same_payer() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Create two distinct programs
    let program_1 = Program::<CurrentNetwork>::from_str(
        "
program dummy_program_1.aleo;

function empty_function:
    ",
    )
    .unwrap();

    let program_2 = Program::<CurrentNetwork>::from_str(
        "
program dummy_program_2.aleo;

function empty_function:
    ",
    )
    .unwrap();

    // Create a deployment transaction for the first program with the same public payer.
    let deployment_1 = ledger.vm.deploy(&private_key, &program_1, None, 0, None, rng).unwrap();
    let deployment_1_id = deployment_1.id();
    let deployment_1_cache_key = create_cache_key(ledger.vm(), &deployment_1).unwrap();

    // Create a deployment transaction for the second program with the same public payer.
    let deployment_2 = ledger.vm.deploy(&private_key, &program_2, None, 0, None, rng).unwrap();
    let deployment_2_id = deployment_2.id();
    let deployment_2_cache_key = create_cache_key(ledger.vm(), &deployment_2).unwrap();

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_1, deployment_2], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.aborted_transaction_ids(), &vec![deployment_2_id]);

    // Enforce that the first program was deployed and the second was aborted.
    assert_eq!(ledger.get_program(*program_1.id()).unwrap(), program_1);
    assert!(ledger.vm.transaction_store().contains_transaction_id(&deployment_1_id).unwrap());
    assert!(ledger.vm.block_store().contains_rejected_or_aborted_transaction_id(&deployment_2_id).unwrap());

    // Ensure that verification was not run on aborted transactions.
    let partially_verified_transaction = ledger.vm().partially_verified_transactions().read().clone();
    assert!(partially_verified_transaction.contains(&deployment_1_cache_key));
    assert!(!partially_verified_transaction.contains(&deployment_2_cache_key));
}

#[test]
fn test_abort_fee_transaction() {
    let rng = &mut TestRng::default();
    let mut chain_builder = TestChainBuilder::new().unwrap();

    let private_key = chain_builder.private_keys()[0];
    let address = Address::try_from(&private_key).unwrap();

    // Construct the ledger.
    let ledger =
        Ledger::<CurrentNetwork, LedgerType>::load(chain_builder.genesis_block().clone(), StorageMode::new_test(None))
            .unwrap();

    // Construct valid transaction for the ledger.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000u64").unwrap()];
    let transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.clone().into_iter(), None, 0, None, rng)
        .unwrap();
    let transaction_id = transaction.id();

    // Convert a fee transaction.
    let transaction_to_convert_to_fee = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
        .unwrap();
    let fee_transaction = Transaction::from_fee(transaction_to_convert_to_fee.fee_transition().unwrap()).unwrap();
    let fee_transaction_id = fee_transaction.id();

    // Create a block using a fee transaction.
    let block = chain_builder
        .generate_block_with_opts(
            GenerateBlockOptions { transactions: vec![fee_transaction, transaction], ..Default::default() },
            rng,
        )
        .unwrap();

    // Check that the block aborts the invalid transaction.
    assert_eq!(block.aborted_transaction_ids(), &vec![fee_transaction_id]);
    assert_eq!(block.transaction_ids().collect::<Vec<_>>(), vec![&transaction_id]);

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();
}

#[test]
fn test_abort_invalid_transaction() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Construct a ledger on a custom genesis block.
    let custom_genesis = sample_vm().genesis_beacon(&private_key, rng).unwrap();
    let other_ledger = CurrentLedger::load(custom_genesis, StorageMode::new_test(None)).unwrap();

    // Under `dev-network` every chain stores the same state root at height 0.
    let block = other_ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng).unwrap();
    other_ledger.advance_to_next_block(&block).unwrap();

    // Generate a transaction that will be invalid on another network.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000u64").unwrap()];
    let invalid_transaction = other_ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.clone().into_iter(), None, 0, None, rng)
        .unwrap();
    let invalid_transaction_id = invalid_transaction.id();

    // Check that the ledger deems this transaction invalid.
    let error = ledger.check_transaction_basic(&invalid_transaction, None, rng).unwrap_err();
    assert!(format!("{error:#}").to_lowercase().contains("state root"), "{error:#}");

    // Construct valid transactions for the ledger.
    let valid_transaction_1 = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.clone().into_iter(), None, 0, None, rng)
        .unwrap();
    let valid_transaction_2 = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
        .unwrap();
    let valid_transaction_id_1 = valid_transaction_1.id();
    let valid_transaction_id_2 = valid_transaction_2.id();

    // Create a block.
    let block = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![valid_transaction_1, invalid_transaction, valid_transaction_2],
        rng,
    )
    .unwrap();

    // Check that the block aborts the invalid transaction.
    assert_eq!(block.aborted_transaction_ids(), &vec![invalid_transaction_id]);
    assert_eq!(block.transaction_ids().collect::<Vec<_>>(), vec![&valid_transaction_id_1, &valid_transaction_id_2]);

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();
}

#[test]
fn test_deployment_duplicate_program_id() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, validators, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::V8, rng);

    // A helper function to find records.
    let find_records = || {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        ledger
            .find_records(&view_key, RecordsFilter::SlowUnspent(private_key))
            .unwrap()
            .filter(|(_, record)| match record.data().get(&microcredits) {
                Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                _ => false,
            })
            .collect::<IndexMap<_, _>>()
    };

    // Fetch the unspent records.
    let records = find_records();
    let record_1 = records[0].clone();
    let record_2 = records[1].clone();

    // Create two programs with a duplicate program ID but different mappings
    let program_1 = Program::<CurrentNetwork>::from_str(
        r"
program dummy_program.aleo;
constructor:
    assert.eq edition 0u16;
mapping abcd1:
    key as address.public;
    value as u64.public;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as dummy_program.aleo/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
    )
    .unwrap();

    let program_2 = Program::<CurrentNetwork>::from_str(
        r"
program dummy_program.aleo;
constructor:
    assert.eq edition 0u16;
mapping abcd2:
    key as address.public;
    value as u64.public;
function foo2:
    input r0 as u8.private;
    async foo2 r0 into r1;
    output r1 as dummy_program.aleo/foo2.future;
finalize foo2:
    input r0 as u8.public;
    add r0 r0 into r1;",
    )
    .unwrap();

    // Create a deployment transaction for the first program.
    let deployment_1 = ledger.vm.deploy(&private_key, &program_1, Some(record_1), 0, None, rng).unwrap();
    let deployment_1_id = deployment_1.id();
    assert!(ledger.check_transaction_basic(&deployment_1, None, rng).is_ok());

    // Create a deployment transaction for the second program.
    let deployment_2 = ledger.vm.deploy(&private_key, &program_2, Some(record_2), 0, None, rng).unwrap();
    let deployment_2_id = deployment_2.id();
    assert!(ledger.check_transaction_basic(&deployment_2, None, rng).is_ok());

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_1, deployment_2], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Enforce that the block transactions were correct.
    assert_eq!(block.transactions().num_accepted(), 1);
    assert_eq!(block.transactions().num_rejected(), 1);
    assert_eq!(block.aborted_transaction_ids().len(), 0);

    // Enforce that the first program was deployed and the second was rejected.
    assert_eq!(ledger.get_program(*program_1.id()).unwrap(), program_1);
    assert!(ledger.vm.transaction_store().contains_transaction_id(&deployment_1_id).unwrap());
    assert!(ledger.vm.block_store().contains_rejected_or_aborted_transaction_id(&deployment_2_id).unwrap());
}

#[test]
fn test_split_candidate_solutions() {
    let rng = &mut TestRng::default();

    let max_solutions = CurrentNetwork::MAX_SOLUTIONS;

    const ITERATIONS: usize = 1_000;

    for _ in 0..ITERATIONS {
        let num_candidates = rng.random_range(0..max_solutions * 2);
        let candidate_solutions: Vec<u8> = rng.sample_iter(StandardUniform).take(num_candidates).collect();

        let (_accepted, _aborted) =
            split_candidate_solutions(candidate_solutions, max_solutions, |candidate| *candidate % 2 == 0);
    }
}

#[test]
fn test_max_committee_limit_with_bonds() {
    // Initialize an RNG.
    let rng = &mut TestRng::default();

    // Initialize the VM.
    let vm = sample_vm();

    // Construct the validators, one less than the maximum committee size.
    let max_committee_size = consensus_config_value!(CurrentNetwork, MAX_CERTIFICATES, 0).unwrap();
    let validators = (0..max_committee_size - 1)
        .map(|_| {
            let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
            let amount = MIN_VALIDATOR_STAKE;
            let is_open = true;
            (private_key, (amount, is_open))
        })
        .collect::<IndexMap<_, _>>();

    // Track the allocated amount.
    let mut allocated_amount = 0;

    // Construct the committee.
    let mut committee_map = IndexMap::new();
    for (private_key, (amount, _)) in &validators {
        let address = Address::try_from(private_key).unwrap();
        committee_map.insert(address, (*amount, true, 0));
        allocated_amount += *amount;
    }

    // Initialize two new validators.
    let first_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let first_address = Address::try_from(&first_private_key).unwrap();
    let first_withdrawal_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let first_withdrawal_address = Address::try_from(&first_withdrawal_private_key).unwrap();
    let second_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let second_address = Address::try_from(&second_private_key).unwrap();
    let second_withdrawal_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let second_withdrawal_address = Address::try_from(&second_withdrawal_private_key).unwrap();

    // Construct the public balances, allocating the remaining supply to the first validator and two new validators.
    // The remaining validators will have a balance of 0.
    let mut public_balances = IndexMap::new();
    for (private_key, _) in &validators {
        public_balances.insert(Address::try_from(private_key).unwrap(), 0);
    }
    let remaining_supply = <CurrentNetwork as Network>::STARTING_SUPPLY - allocated_amount;
    let amount = remaining_supply / 5;
    public_balances.insert(Address::try_from(validators.keys().next().unwrap()).unwrap(), amount);
    public_balances.insert(first_address, amount);
    public_balances.insert(first_withdrawal_address, amount);
    public_balances.insert(second_address, amount);
    public_balances.insert(second_withdrawal_address, remaining_supply - 4 * amount);

    // Construct the bonded balances.
    let bonded_balances = validators
        .iter()
        .map(|(private_key, (amount, _))| {
            let address = Address::try_from(private_key).unwrap();
            (address, (address, address, *amount))
        })
        .collect();

    // Construct the genesis block, which should pass.
    let genesis_block = vm
        .genesis_quorum(
            validators.keys().next().unwrap(),
            Committee::new_genesis(committee_map).unwrap(),
            public_balances,
            bonded_balances,
            rng,
        )
        .unwrap();

    // Initialize a Ledger from the genesis block.
    let ledger = Ledger::<CurrentNetwork, LedgerType>::load(genesis_block, StorageMode::new_test(None)).unwrap();
    let validator_keys = validators.keys().copied().collect::<Vec<_>>();

    // Bond the first validator.
    let bond_first_transaction = ledger
        .vm()
        .execute(
            &first_private_key,
            ("credits.aleo", "bond_validator"),
            [
                Value::<CurrentNetwork>::from_str(&first_withdrawal_address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str(&format!("{MIN_VALIDATOR_STAKE}u64")).unwrap(),
                Value::<CurrentNetwork>::from_str("10u8").unwrap(),
            ]
            .iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validator_keys, vec![], vec![bond_first_transaction], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Check that the first validator is not in the committee.
    let committee = ledger.latest_committee().unwrap();
    assert!(!committee.is_committee_member(first_address));

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Check that the first validator was added to the committee.
    let committee = ledger.latest_committee().unwrap();
    assert!(committee.is_committee_member(first_address));

    // Attempt to bond the second validator.
    let bond_second_transaction = ledger
        .vm()
        .execute(
            &second_private_key,
            ("credits.aleo", "bond_validator"),
            [
                Value::<CurrentNetwork>::from_str(&second_withdrawal_address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str(&format!("{MIN_VALIDATOR_STAKE}u64")).unwrap(),
                Value::<CurrentNetwork>::from_str("10u8").unwrap(),
            ]
            .iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validator_keys, vec![], vec![bond_second_transaction], rng).unwrap();

    // Ensure that the `bond_second_transaction` is rejected.
    assert_eq!(block.transactions().num_rejected(), 1);

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Check that the second validator is not in the committee.
    let committee = ledger.latest_committee().unwrap();
    assert!(!committee.is_committee_member(second_address));

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Check that the second validator was not added to the committee.
    let committee = ledger.latest_committee().unwrap();
    assert!(!committee.is_committee_member(second_address));

    // Check that unbonding a validator first allows the second validator to bond in.

    let unbond_first_validator = ledger
        .vm()
        .execute(
            &first_withdrawal_private_key,
            ("credits.aleo", "unbond_public"),
            [
                Value::<CurrentNetwork>::from_str(&first_address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str(&format!("{MIN_VALIDATOR_STAKE}u64")).unwrap(),
            ]
            .iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();

    // Attempt to bond the second validator.
    let bond_second_validator = ledger
        .vm()
        .execute(
            &second_private_key,
            ("credits.aleo", "bond_validator"),
            [
                Value::<CurrentNetwork>::from_str(&second_withdrawal_address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str(&format!("{MIN_VALIDATOR_STAKE}u64")).unwrap(),
                Value::<CurrentNetwork>::from_str("10u8").unwrap(),
            ]
            .iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();

    // Create a block.
    let block = prepare_quorum_block(
        &ledger,
        &validator_keys,
        vec![],
        vec![unbond_first_validator, bond_second_validator],
        rng,
    )
    .unwrap();

    // Ensure that no transactions are rejected.
    assert_eq!(block.transactions().num_rejected(), 0);
    assert_eq!(block.transactions().num_accepted(), 2);

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Check that the first validator is in the committee and the second validator is not.
    let committee = ledger.latest_committee().unwrap();
    assert!(!committee.is_committee_member(second_address));
    assert!(committee.is_committee_member(first_address));

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Check that the first validator was removed and the second validator was added to the committee.
    let committee = ledger.latest_committee().unwrap();
    assert!(committee.is_committee_member(second_address));
    assert!(!committee.is_committee_member(first_address));
}

#[test]
fn test_transaction_ordering() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Get the public balance of the address.
    let mut public_balance = match ledger.genesis_block.ratifications().iter().next().unwrap() {
        Ratify::Genesis(_, public_balance, _) => *public_balance.get(&address).unwrap(),
        _ => panic!("Expected a genesis ratification"),
    };

    // Sample multiple private keys and addresses.
    let private_key_2 = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let address_2 = Address::try_from(&private_key_2).unwrap();
    let private_key_3 = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let address_3 = Address::try_from(&private_key_3).unwrap();

    // Fund a new address.
    let amount_1 = 100000000u64;
    let inputs =
        [Value::from_str(&format!("{address_2}")).unwrap(), Value::from_str(&format!("{amount_1}u64")).unwrap()];
    let transfer_1 = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    let amount_2 = 100000000u64;
    let inputs =
        [Value::from_str(&format!("{address_3}")).unwrap(), Value::from_str(&format!("{amount_2}u64")).unwrap()];
    let transfer_2 = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Update the public balance.
    public_balance -= *transfer_1.fee_amount().unwrap();
    public_balance -= *transfer_2.fee_amount().unwrap();

    // Create a block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transfer_1, transfer_2], rng).unwrap();

    // Check that the next block is valid.
    ledger.check_next_block(&block, rng).unwrap();

    // Add the block to the ledger.
    ledger.advance_to_next_block(&block).unwrap();

    // Create multiple dummy programs.
    let program_1 = Program::<CurrentNetwork>::from_str(
        r"
program dummy_program.aleo;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as dummy_program.aleo/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
    )
    .unwrap();

    let program_2 = Program::<CurrentNetwork>::from_str(
        r"
program dummy_program_2.aleo;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as dummy_program_2.aleo/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
    )
    .unwrap();

    let program_3 = Program::<CurrentNetwork>::from_str(
        r"
program dummy_program_3.aleo;
function foo:
    input r0 as u8.private;
    async foo r0 into r1;
    output r1 as dummy_program_3.aleo/foo.future;
finalize foo:
    input r0 as u8.public;
    add r0 r0 into r1;",
    )
    .unwrap();

    // Create a transfer transaction.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000000u64").unwrap()];
    let initial_transfer = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();
    let initial_transfer_id = initial_transfer.id();

    // Create a deployment transaction.
    let deployment_transaction = ledger.vm.deploy(&private_key_2, &program_1, None, 0, None, rng).unwrap();

    // Create a deployment transaction.
    let deployment_transaction_2 = ledger.vm.deploy(&private_key_3, &program_2, None, 0, None, rng).unwrap();

    // Create a transfer transaction.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000000u64").unwrap()];
    let transfer_transaction = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Create a rejected transfer transaction.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("1000000000000000u64").unwrap()];
    let rejected_transfer = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
        .unwrap();

    // Create an aborted transfer transaction.
    let inputs = [Value::from_str(&format!("{address}")).unwrap(), Value::from_str("10u64").unwrap()];
    let aborted_transfer = ledger
        .vm
        .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, public_balance - 10, None, rng)
        .unwrap();

    // Create an aborted deployment transaction.
    let aborted_deployment = ledger.vm.deploy(&private_key, &program_3, None, public_balance - 10, None, rng).unwrap();

    const ITERATIONS: usize = 100;
    for _ in 0..ITERATIONS {
        // Create a random order for the transactions.
        let mut transactions = vec![
            deployment_transaction.clone(),
            deployment_transaction_2.clone(),
            transfer_transaction.clone(),
            rejected_transfer.clone(),
        ];
        transactions.shuffle(rng);

        // Get the confirmed transaction IDs.
        let mut confirmed_transaction_ids = transactions.iter().map(Transaction::id).collect::<Vec<_>>();

        // Randomly insert the aborted transactions.
        let mut aborted_transactions = [aborted_transfer.clone(), aborted_deployment.clone()];
        aborted_transactions.shuffle(rng);

        // Randomly insert the aborted transactions.
        let start_position = rng.random_range(0..=transactions.len());
        for (index, element) in aborted_transactions.iter().enumerate() {
            transactions.insert(start_position + index, element.clone());
        }

        // Get the aborted transaction IDs.
        let aborted_transaction_ids = aborted_transactions.iter().map(Transaction::id).collect::<Vec<_>>();

        // Add the initial transfer to the list of transactions.
        transactions.insert(0, initial_transfer.clone());
        confirmed_transaction_ids.insert(0, initial_transfer_id);

        // Create a block.
        let block = prepare_quorum_block(&ledger, &validators, vec![], transactions, rng).unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();

        // Enforce that the block transactions were correct.
        assert_eq!(block.transactions().num_accepted(), 4);
        assert_eq!(block.transactions().num_rejected(), 1);

        // Enforce that the ordering of the transactions is correct.
        let block_confirmed_transactions_ids: Vec<_> = block
            .transactions()
            .iter()
            .map(|transaction| transaction.to_unconfirmed_transaction_id().unwrap())
            .collect();
        assert_eq!(block_confirmed_transactions_ids, confirmed_transaction_ids);

        // Enforce that the aborted transactions is correct.
        assert_eq!(block.aborted_transaction_ids(), &aborted_transaction_ids);
    }
}

#[test]
fn test_metadata() {
    let rng = &mut TestRng::default();

    // Initialize the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);

    // Deploy a test program to the ledger.
    let program_id = ProgramID::<CurrentNetwork>::from_str("metadata.aleo").unwrap();
    let program = Program::<CurrentNetwork>::from_str(&format!(
        "
program {program_id};
function is_block:
    input r0 as u32.public;
    async is_block r0 into r1;
    output r1 as {program_id}/is_block.future;

finalize is_block:
    input r0 as u32.public;
    assert.eq r0 block.height;

function is_id:
    input r0 as u16.public;
    async is_id r0 into r1;
    output r1 as {program_id}/is_id.future;

finalize is_id:
    input r0 as u16.public;
    assert.eq r0 network.id;
    ",
    ))
    .unwrap();

    // Deploy.
    let transaction = ledger.vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
    // Verify.
    ledger.vm().check_transaction(&transaction, None, rng).unwrap();

    // Construct the next block.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    // Advance to the next block.
    ledger.advance_to_next_block(&block).unwrap();
    assert_eq!(ledger.latest_height(), 1);
    assert_eq!(ledger.latest_hash(), block.hash());
    assert_eq!(program, ledger.get_program(program_id).unwrap());

    // Execute functions `is_block` and `is_id` to assert that the on-chain state is as expected.
    let inputs_block: [Value<CurrentNetwork>; 1] = [Value::from_str("2u32").unwrap()];
    let tx_block =
        ledger.vm.execute(&private_key, (&program_id, "is_block"), inputs_block.iter(), None, 0, None, rng).unwrap();
    let inputs_id: [Value<CurrentNetwork>; 1] = [Value::from(Literal::U16(U16::new(CurrentNetwork::ID)))];
    let tx_id = ledger.vm.execute(&private_key, (&program_id, "is_id"), inputs_id.iter(), None, 0, None, rng).unwrap();

    // Construct the next block.
    let block_2 = prepare_quorum_block(&ledger, &validators, vec![], vec![tx_id, tx_block], rng).unwrap();
    // Advance to the next block.
    ledger.advance_to_next_block(&block_2).unwrap();

    // Execute the program.
    let inputs_block_2: [Value<CurrentNetwork>; 1] = [Value::from_str("3u32").unwrap()];
    let tx_block_2 =
        ledger.vm.execute(&private_key, (&program_id, "is_block"), inputs_block_2.iter(), None, 0, None, rng).unwrap();
    let tx_id_2 =
        ledger.vm.execute(&private_key, (&program_id, "is_id"), inputs_id.iter(), None, 0, None, rng).unwrap();

    // Construct the next block.
    let block_3 = prepare_quorum_block(&ledger, &validators, vec![], vec![tx_block_2, tx_id_2], rng).unwrap();
    // Advance to the next block.
    ledger.advance_to_next_block(&block_3).unwrap();
}

#[test]
fn test_deployment_with_cast_from_field_to_scalar() {
    // Initialize an RNG.
    let rng = &mut TestRng::default();

    const ITERATIONS: usize = 10;

    // Construct a program that casts a field to a scalar.
    let program = Program::<CurrentNetwork>::from_str(
        r"
program test_cast_field_to_scalar.aleo;
function foo:
    input r0 as field.public;
    cast r0 into r1 as scalar;",
    )
    .unwrap();

    // Constructs a program that has a struct with a field that is cast to a scalar.
    let program_2 = Program::<CurrentNetwork>::from_str(
        r"
program test_cast_f_to_s_struct.aleo;

struct message:
    first as scalar;

function foo:
    input r0 as field.public;
    cast r0 into r1 as scalar;
    cast r1 into r2 as message;",
    )
    .unwrap();

    // Constructs a program that has an array of scalars cast from fields.
    let program_3 = Program::<CurrentNetwork>::from_str(
        r"
program test_cast_f_to_s_array.aleo;

function foo:
    input r0 as field.public;
    cast r0 into r1 as scalar;
    cast r1 r1 r1 r1 into r2 as [scalar; 4u32];",
    )
    .unwrap();

    // Initialize the test environment at `ConsensusVersion::V8`, where deployments verify their certificates.
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V8).unwrap();
    crate::test_helpers::advance_to_height(&ledger, &validators, height, rng);

    // Create a helper method to deploy the programs.
    let deploy_program = |program: &Program<CurrentNetwork>, rng: &mut TestRng| {
        let mut attempts = 0;
        loop {
            if attempts >= ITERATIONS {
                panic!("Failed to craft deployment after {ITERATIONS} attempts");
            }
            match try_vm_runtime(|| ledger.vm().deploy(&private_key, program, None, 0, None, rng)) {
                Ok(result) => break result.unwrap(),
                Err(_) => attempts += 1,
            }
        }
    };

    // Deploy the programs. Keep attempting to create a deployment until it is successful.
    let deployment_tx = deploy_program(&program, rng);
    let deployment_tx_2 = deploy_program(&program_2, rng);
    let deployment_tx_3 = deploy_program(&program_3, rng);

    // Verify the deployment under different RNGs to ensure the deployment is valid.
    for _ in 0..ITERATIONS {
        let process = ledger.vm().process().clone();
        // Create a helper method to verify the deployments.
        let verify_deployment = |deployment_tx: &Transaction<CurrentNetwork>, rng: &mut TestRng| {
            let expected_result = match try_vm_runtime(|| ledger.vm().check_transaction(deployment_tx, None, rng)) {
                Ok(result) => result.is_ok(),
                Err(_) => false,
            };
            let deployment = deployment_tx.deployment().unwrap().clone();
            for _ in 0..ITERATIONS {
                let result = match try_vm_runtime(|| {
                    process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V8, &deployment, rng)
                }) {
                    Ok(result) => result.is_ok(),
                    Err(_) => false,
                };
                assert_eq!(result, expected_result);
            }
        };

        // Verify the deployments.
        verify_deployment(&deployment_tx, rng);
        verify_deployment(&deployment_tx_2, rng);
        verify_deployment(&deployment_tx_3, rng);
    }
}

// At the production proof target these tests do not finish.
#[cfg(feature = "dev-network")]
mod valid_solutions {
    use super::*;
    use crate::{CheckBlockError, is_solution_limit_reached::stake_requirements_per_solution};
    use rand::prelude::SliceRandom;
    use snarkvm_ledger_block::{Header, Metadata, Solutions, block_reward, to_next_targets};
    use snarkvm_ledger_puzzle::{PuzzleSolutions, Solution};
    use std::collections::HashSet;

    // Helper function to set up a prover's account with sufficient balance to generate solutions.
    fn setup_prover_account(
        ledger: &CurrentLedger,
        validators: &[PrivateKey<CurrentNetwork>],
        prover_private_key: &PrivateKey<CurrentNetwork>,
        rng: &mut TestRng,
    ) {
        let validator_private_key = &validators[0];
        // Fetch the validator and prover addresses.
        let validator_address = Address::try_from(validator_private_key).unwrap();
        let prover_address = Address::try_from(prover_private_key).unwrap();

        // Transfer a large number of credits to a prover address to ensure the prover has sufficient balance to generate solutions.
        let inputs =
            [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("181000000000000u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(validator_private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        let block = prepare_quorum_block(ledger, validators, vec![], vec![transfer_transaction], rng).unwrap();
        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();
        // Add the block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();

        // Bond the prover's account to ensure it can generate solutions.
        let inputs = [
            Value::from_str(&format!("{validator_address}")).unwrap(),
            Value::from_str(&format!("{prover_address}")).unwrap(),
            Value::from_str("180000000000000u64").unwrap(),
        ];
        let bond_transaction = ledger
            .vm
            .execute(prover_private_key, ("credits.aleo", "bond_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        let block = prepare_quorum_block(ledger, validators, vec![], vec![bond_transaction], rng).unwrap();
        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();
        // Add the block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();
    }

    #[test]
    fn test_duplicate_solution_ids() {
        // Initialize an RNG.
        let rng = &mut TestRng::default();

        // Initialize the test environment.
        let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
            crate::test_helpers::sample_test_env(rng);

        // Set up the prover account with sufficient balance to generate solutions.
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        // Retrieve the puzzle parameters.
        let puzzle = ledger.puzzle();
        let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
        let minimum_proof_target = ledger.latest_proof_target();

        // Create a solution that is greater than the minimum proof target.
        let mut valid_solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
        while puzzle.get_proof_target(&valid_solution).unwrap() < minimum_proof_target {
            println!(
                "Solution is invalid: {} < {}",
                puzzle.get_proof_target(&valid_solution).unwrap(),
                minimum_proof_target
            );
            valid_solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
        }

        // Create a valid transaction for the block.
        let inputs = [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("10u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        // Check that block creation fails when duplicate solution IDs are provided.
        let result = ledger.prepare_advance_to_next_beacon_block(
            &private_key,
            vec![],
            vec![valid_solution, valid_solution],
            vec![transfer_transaction.clone()],
            rng,
        );
        assert!(result.is_err());

        // Create a block.
        let block =
            prepare_quorum_block(&ledger, &validators, vec![valid_solution], vec![transfer_transaction], rng).unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();

        // Add the deployment block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();

        // Enforce that the block solution was accepted properly.
        assert_eq!(block.solutions().len(), 1);
        assert_eq!(block.aborted_solution_ids().len(), 0)
    }

    /// Asserts that the epoch provers cache holds `expected` solutions from `prover`, and matches the blocks.
    fn assert_epoch_provers(ledger: &CurrentLedger, prover: Address<CurrentNetwork>, expected: u32) {
        let epoch_provers = ledger.epoch_provers_cache.read();
        assert_eq!(*epoch_provers, ledger.load_epoch_provers());
        assert_eq!(epoch_provers.get(&prover).copied().unwrap_or(0), expected);
        assert_eq!(epoch_provers.values().sum::<u32>(), expected);
    }

    /// Returns between 1 and `MAX_SOLUTIONS` solutions that meet the latest proof target.
    fn sample_solutions(
        ledger: &CurrentLedger,
        prover: Address<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Vec<Solution<CurrentNetwork>> {
        let num_solutions = rng.random_range(1..=CurrentNetwork::MAX_SOLUTIONS);
        let epoch_hash = ledger.latest_epoch_hash().unwrap();
        let proof_target = ledger.latest_proof_target();
        let mut solutions = Vec::with_capacity(num_solutions);
        while solutions.len() < num_solutions {
            if let Ok(solution) = ledger.puzzle().prove(epoch_hash, prover, rng.random(), Some(proof_target)) {
                solutions.push(solution);
            }
        }
        solutions
    }

    #[test]
    #[ignore]
    fn test_cumulative_proof_target_correctness() {
        let rng = &mut TestRng::default();
        let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        let epoch = CurrentNetwork::NUM_BLOCKS_PER_EPOCH;
        let mut combined_targets = 0;
        let mut epoch_solutions = 0;
        while ledger.latest_height() < epoch * 2 {
            // Solutions land in the three blocks on each side of an epoch boundary.
            let next_height = ledger.latest_height() + 1;
            let solutions = match (next_height + 3) % epoch < 6 {
                true => sample_solutions(&ledger, prover_address, rng),
                false => vec![],
            };
            for solution in &solutions {
                combined_targets += ledger.puzzle().get_proof_target(solution).unwrap();
            }
            if combined_targets >= ledger.latest_block().coinbase_target().saturating_div(2) {
                combined_targets = 0;
            }

            let next_block = prepare_quorum_block(&ledger, &validators, solutions, vec![], rng).unwrap();
            assert_eq!(combined_targets as u128, next_block.cumulative_proof_target());
            ledger.check_next_block(&next_block, rng).unwrap();
            ledger.advance_to_next_block(&next_block).unwrap();

            epoch_solutions = match next_height.is_multiple_of(epoch) {
                true => 0,
                false => epoch_solutions + u32::try_from(next_block.solutions().len()).unwrap(),
            };
            assert_epoch_provers(&ledger, prover_address, epoch_solutions);
        }
    }

    #[test]
    #[ignore]
    fn test_epoch_provers_cache_cleared_at_epoch_boundary() {
        let rng = &mut TestRng::default();
        let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        let boundary = CurrentNetwork::NUM_BLOCKS_PER_EPOCH;
        crate::test_helpers::advance_to_height(&ledger, &validators, boundary - 3, rng);

        let mut epoch_solutions = 0;
        while ledger.latest_height() < boundary + 2 {
            let solutions = sample_solutions(&ledger, prover_address, rng);
            let next_block = prepare_quorum_block(&ledger, &validators, solutions, vec![], rng).unwrap();
            ledger.check_next_block(&next_block, rng).unwrap();
            ledger.advance_to_next_block(&next_block).unwrap();
            assert!(!next_block.solutions().is_empty());

            // The boundary block's solutions belong to the previous epoch.
            epoch_solutions = match next_block.height() == boundary {
                true => 0,
                false => epoch_solutions + u32::try_from(next_block.solutions().len()).unwrap(),
            };
            assert_epoch_provers(&ledger, prover_address, epoch_solutions);
        }
        assert!(epoch_solutions > 0);
    }

    #[test]
    fn test_solution_limits() -> Result<()> {
        let rng = &mut TestRng::default();
        let stake_requirements = stake_requirements_per_solution::<CurrentNetwork>();
        let mut chain_builder = TestChainBuilder::new()?;

        let private_key = chain_builder.private_keys()[0];
        let validator_address = Address::try_from(&private_key).unwrap();

        // Construct the ledger.
        let ledger = Ledger::<CurrentNetwork, LedgerType>::load(
            chain_builder.genesis_block().clone(),
            StorageMode::new_test(None),
        )?;

        // Retrieve the puzzle parameters.
        let puzzle = ledger.puzzle();
        let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
        let minimum_proof_target = ledger.latest_proof_target();

        // Create new prover account.
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();

        // Create solutions that are greater than the minimum proof target.
        let valid_solution = loop {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() >= minimum_proof_target {
                break solution;
            }
        };

        // 1. Advance to the latest timestamp.
        assert!(!ledger.is_solution_limit_reached(&prover_address, 0));

        // Transfer a public balance to the prover address.
        let inputs =
            [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("10_000_000_000_000u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();
        // Create a block that advances the ledger past the first solution limit timestamp.
        let timestamp_1 = stake_requirements[0].0;
        let next_block = chain_builder
            .generate_block_with_opts(
                GenerateBlockOptions {
                    timestamp: timestamp_1,
                    transactions: vec![transfer_transaction],
                    skip_votes: true,
                    ..Default::default()
                },
                rng,
            )
            .with_context(|| "Failed to generate first block")?;
        // Advance to the next block.
        ledger.advance_to_next_block(&next_block).with_context(|| "Failed to advance to first block")?;

        // 2. Check that the solution limit is reached because the prover does not have any stake.
        assert_eq!(ledger.num_remaining_solutions(&prover_address, 0), 0);
        assert!(ledger.is_solution_limit_reached(&prover_address, 0));

        // Create a block with a solution.
        let next_block = chain_builder
            .generate_block_with_opts(
                GenerateBlockOptions {
                    timestamp: timestamp_1,
                    solutions: vec![valid_solution],
                    skip_votes: true,
                    ..Default::default()
                },
                rng,
            )
            .with_context(|| "Failed to generate second block")?;

        // Check that the solution is aborted.
        assert!(next_block.solutions().is_empty());
        assert_eq!(next_block.aborted_solution_ids().len(), 1);
        // Advance to the next block.
        ledger.advance_to_next_block(&next_block).with_context(|| "Failed to advance to second block")?;

        // 3. Bond the required stake.

        // Bond the required stake.
        let inputs = [
            Value::<CurrentNetwork>::from_str(&validator_address.to_string()).unwrap(),
            Value::<CurrentNetwork>::from_str(&prover_address.to_string()).unwrap(),
            Value::<CurrentNetwork>::from_str(&format!("{}u64", stake_requirements[0].1)).unwrap(),
        ];
        let bond_transaction = ledger
            .vm
            .execute(&prover_private_key, ("credits.aleo", "bond_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();
        let next_block = chain_builder
            .generate_block_with_opts(
                GenerateBlockOptions {
                    timestamp: timestamp_1,
                    transactions: vec![bond_transaction],
                    skip_votes: true,
                    ..Default::default()
                },
                rng,
            )
            .with_context(|| "Failed to generate third block")?;

        // Advance to the next block.
        ledger.advance_to_next_block(&next_block).with_context(|| "Failed to advance to third block")?;

        // 4. Check that the solution is valid with sufficient stake.

        // Check that the prover can submit solutions.
        assert_eq!(ledger.num_remaining_solutions(&prover_address, 0), 1);
        assert!(!ledger.is_solution_limit_reached(&prover_address, 0));

        // 5. Check that the next block will accept the solution and abort any excess.

        // Generate new solutions to valid_solution_1 will not get rejected due to duplication.
        let mut valid_solutions = Vec::with_capacity(2);
        // Create solutions that are greater than the minimum proof target.
        while valid_solutions.len() < 2 {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() >= minimum_proof_target {
                valid_solutions.push(solution);
            }
        }
        let valid_solution_1 = valid_solutions.remove(0);
        let valid_solution_2 = valid_solutions.remove(0);

        let next_block = chain_builder
            .generate_block_with_opts(
                GenerateBlockOptions {
                    timestamp: timestamp_1,
                    solutions: vec![valid_solution_1, valid_solution_2],
                    skip_votes: true,
                    ..Default::default()
                },
                rng,
            )
            .with_context(|| "Failed to generate fourth block")?;

        // Check that the first solution is accepted and the second is aborted.
        assert!(next_block.solutions().solution_ids().contains(&valid_solution_1.id()));
        assert_eq!(next_block.aborted_solution_ids(), &vec![valid_solution_2.id()]);

        // Advance to the next block.
        ledger.advance_to_next_block(&next_block).with_context(|| "Failed to advance to fourth block")?;

        // Check that the prover can no longer submit solutions.
        assert_eq!(ledger.num_remaining_solutions(&prover_address, 0), 0);
        assert!(ledger.is_solution_limit_reached(&prover_address, 0));

        Ok(())
    }

    #[test]
    #[ignore]
    fn test_excess_invalid_solution_ids() {
        // Note that the sum of `NUM_INVALID_SOLUTIONS` and `NUM_VALID_SOLUTIONS` should exceed the maximum number of solutions.
        const NUM_INVALID_SOLUTIONS: usize = CurrentNetwork::MAX_SOLUTIONS;
        const NUM_VALID_SOLUTIONS: usize = CurrentNetwork::MAX_SOLUTIONS;

        // Initialize an RNG.
        let rng = &mut TestRng::default();

        // Initialize the test environment.
        let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
            crate::test_helpers::sample_test_env(rng);

        // Set up the prover account with sufficient balance to generate solutions.
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        // Retrieve the puzzle parameters.
        let puzzle = ledger.puzzle();
        let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
        let minimum_proof_target = ledger.latest_proof_target();

        // Initialize storage for the valid and invalid solutions
        let mut valid_solutions = Vec::with_capacity(NUM_VALID_SOLUTIONS);
        let mut invalid_solutions = Vec::with_capacity(NUM_INVALID_SOLUTIONS);

        // Create solutions that are greater than the minimum proof target.
        while valid_solutions.len() < NUM_VALID_SOLUTIONS {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() < minimum_proof_target {
                if invalid_solutions.len() < NUM_INVALID_SOLUTIONS {
                    invalid_solutions.push(solution);
                }
            } else {
                valid_solutions.push(solution);
            }
        }
        // Create the remaining solutions that are less than the minimum proof target.
        while invalid_solutions.len() < NUM_INVALID_SOLUTIONS {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() < minimum_proof_target {
                invalid_solutions.push(solution);
            }
        }

        // Check the length of the valid and invalid solutions.
        assert_eq!(valid_solutions.len(), NUM_VALID_SOLUTIONS);
        assert_eq!(invalid_solutions.len(), NUM_INVALID_SOLUTIONS);

        // Concatenate and shuffle the solutions.
        let mut candidate_solutions = valid_solutions.clone();
        candidate_solutions.extend(invalid_solutions.clone());
        candidate_solutions.shuffle(rng);

        // Create a valid transaction for the block.
        let inputs = [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("10u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        // Create a block.
        let block =
            prepare_quorum_block(&ledger, &validators, candidate_solutions, vec![transfer_transaction], rng).unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();

        // Add the deployment block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();

        // Check that the block's solutions are well-formed.
        assert_eq!(block.aborted_solution_ids().len(), NUM_INVALID_SOLUTIONS);
        assert_eq!(block.solutions().len(), NUM_VALID_SOLUTIONS);

        let block_solutions = block.solutions().solution_ids().cloned().collect::<HashSet<_>>();
        let valid_solutions = valid_solutions.iter().map(|s| s.id()).collect::<HashSet<_>>();
        assert_eq!(block_solutions, valid_solutions, "Valid solutions do not match");

        let block_aborted_solution_ids = block.aborted_solution_ids().iter().cloned().collect::<HashSet<_>>();
        let invalid_solutions = invalid_solutions.iter().map(|s| s.id()).collect::<HashSet<_>>();
        assert_eq!(block_aborted_solution_ids, invalid_solutions, "Invalid solutions do not match");
    }

    #[test]
    #[ignore]
    fn test_excess_valid_solution_ids() {
        // Note that this should be greater than the maximum number of solutions.
        const NUM_VALID_SOLUTIONS: usize = 2 * CurrentNetwork::MAX_SOLUTIONS;

        // Initialize an RNG.
        let rng = &mut TestRng::default();

        // Initialize the test environment.
        let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
            crate::test_helpers::sample_test_env(rng);

        // Set up the prover account with sufficient balance to generate solutions.
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        // Retrieve the puzzle parameters.
        let puzzle = ledger.puzzle();
        let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
        let minimum_proof_target = ledger.latest_proof_target();

        // Initialize storage for the valid solutions
        let mut valid_solutions = Vec::with_capacity(NUM_VALID_SOLUTIONS);

        // Create solutions that are greater than the minimum proof target.
        while valid_solutions.len() < NUM_VALID_SOLUTIONS {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() >= minimum_proof_target {
                valid_solutions.push(solution);
            }
        }

        // Check the length of the valid solutions.
        assert_eq!(valid_solutions.len(), NUM_VALID_SOLUTIONS);

        // Shuffle the solutions.
        let mut candidate_solutions = valid_solutions;
        candidate_solutions.shuffle(rng);

        // Create a valid transaction for the block.
        let inputs = [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("10u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        // Create a block.
        let block =
            prepare_quorum_block(&ledger, &validators, candidate_solutions.clone(), vec![transfer_transaction], rng)
                .unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();

        // Add the deployment block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();

        // Check that the block's solutions are well-formed.
        assert_eq!(block.solutions().len(), CurrentNetwork::MAX_SOLUTIONS);
        assert_eq!(block.aborted_solution_ids().len(), NUM_VALID_SOLUTIONS - CurrentNetwork::MAX_SOLUTIONS);

        let block_solutions = block.solutions().solution_ids().cloned().collect::<HashSet<_>>();
        let expected_accepted_solutions =
            candidate_solutions.iter().take(CurrentNetwork::MAX_SOLUTIONS).map(|s| s.id()).collect::<HashSet<_>>();
        assert_eq!(block_solutions, expected_accepted_solutions, "Accepted solutions do not match");

        let block_aborted_solution_ids = block.aborted_solution_ids().iter().cloned().collect::<HashSet<_>>();
        let expected_aborted_solutions =
            candidate_solutions.iter().skip(CurrentNetwork::MAX_SOLUTIONS).map(|s| s.id()).collect::<HashSet<_>>();
        assert_eq!(block_aborted_solution_ids, expected_aborted_solutions, "Aborted solutions do not match");
    }

    #[test]
    fn test_malicious_solution() {
        // Initialize an RNG.
        let rng = &mut TestRng::default();

        // Initialize the test environment.
        let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
            crate::test_helpers::sample_test_env(rng);

        // Set up the prover account with sufficient balance to generate solutions.
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        // Retrieve the puzzle parameters.
        let puzzle = ledger.puzzle();
        let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
        let minimum_proof_target = ledger.latest_proof_target();

        // Initialize a valid solution object.
        let mut valid_solution = None;
        while valid_solution.is_none() {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() >= minimum_proof_target {
                valid_solution = Some(solution);
            }
        }
        // Unwrap the valid solution.
        let valid_solution = valid_solution.unwrap();

        // Construct a malicious solution with a different target.
        let different_target = valid_solution.target().wrapping_sub(1);
        let malicious_solution = Solution::new(*valid_solution.partial_solution(), different_target);

        assert_eq!(
            valid_solution.id(),
            malicious_solution.id(),
            "The malicious solution should have the same ID as the valid solution"
        );
        assert_ne!(
            valid_solution.target(),
            malicious_solution.target(),
            "The malicious solution should have a different target than the valid solution"
        );

        // Create a valid transaction for the block.
        let inputs = [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("10u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        // Check that the block creation fixes the malformed solution.
        let expected_solution_id = valid_solution.id();
        let expected_solution = valid_solution;
        let mut check_block = |candidate_solutions: Vec<Solution<CurrentNetwork>>| {
            // Create a block.
            let block = prepare_quorum_block(
                &ledger,
                &validators,
                candidate_solutions.clone(),
                vec![transfer_transaction.clone()],
                rng,
            )
            .unwrap();

            // Check that the next block is valid.
            ledger.check_next_block(&block, rng).unwrap();

            // Check that the block's solutions are well-formed.
            assert_eq!(block.solutions().len(), 1);
            assert_eq!(block.aborted_solution_ids().len(), 0);

            // Fetch the solution from the block.
            let (solution_id, solution) = block.solutions().as_ref().unwrap().first().unwrap();
            assert_eq!(*solution_id, expected_solution_id, "Check that the block has the correct solution ID");
            assert_eq!(*solution, expected_solution, "Check that the block has the correct solution");
        };

        // Case 1: The malicious solution is included in the block construction.
        let candidate_solutions = vec![malicious_solution];
        check_block(candidate_solutions);

        // Case 2: The valid solution is included in the block construction.
        let candidate_solutions = vec![valid_solution];
        check_block(candidate_solutions);
    }

    #[test]
    fn test_solution_with_insufficient_target() {
        // Initialize an RNG.
        let rng = &mut TestRng::default();

        // Initialize the test environment.
        let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
            crate::test_helpers::sample_test_env(rng);

        // Retrieve the puzzle parameters.
        let puzzle = ledger.puzzle();
        let latest_epoch_hash = ledger.latest_epoch_hash().unwrap();
        let minimum_proof_target = ledger.latest_proof_target();

        // Set up the prover account with sufficient balance to generate solutions.
        let prover_private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let prover_address = Address::try_from(&prover_private_key).unwrap();
        setup_prover_account(&ledger, &validators, &prover_private_key, rng);

        // Initialize a valid solution object.
        let mut invalid_solution = None;
        while invalid_solution.is_none() {
            let solution = puzzle.prove(latest_epoch_hash, prover_address, rng.random(), None).unwrap();
            if puzzle.get_proof_target(&solution).unwrap() < minimum_proof_target {
                invalid_solution = Some(solution);
            }
        }
        // Unwrap the invalid solution.
        let invalid_solution = invalid_solution.unwrap();

        // Create a valid transaction for the block.
        let inputs = [Value::from_str(&format!("{prover_address}")).unwrap(), Value::from_str("10u64").unwrap()];
        let transfer_transaction = ledger
            .vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .unwrap();

        // Create a block.
        let block = prepare_quorum_block(&ledger, &validators, vec![invalid_solution], vec![transfer_transaction], rng)
            .unwrap();

        // Check that the next block is valid.
        ledger.check_next_block(&block, rng).unwrap();

        // Add the deployment block to the ledger.
        ledger.advance_to_next_block(&block).unwrap();

        // Check that the block's solutions are well-formed.
        assert_eq!(block.solutions().len(), 0);
        assert_eq!(block.aborted_solution_ids().len(), 1);

        // Check that the aborted solution is correct.
        let block_aborted_solution_id = block.aborted_solution_ids().first().unwrap();
        assert_eq!(*block_aborted_solution_id, invalid_solution.id(), "Aborted solutions do not match");
    }

    /// Returns a solution by the given prover that meets the latest proof target of the ledger.
    fn sample_valid_solution(
        ledger: &CurrentLedger,
        prover_address: Address<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<Solution<CurrentNetwork>> {
        let epoch_hash = ledger.latest_epoch_hash()?;
        let proof_target = ledger.latest_proof_target();
        loop {
            if let Ok(solution) = ledger.puzzle().prove(epoch_hash, prover_address, rng.random(), Some(proof_target)) {
                return Ok(solution);
            }
        }
    }

    /// Returns a chain builder, its ledger, the address of its first validator and the V25 height,
    /// with the ledger advanced until its latest height is `num_blocks` below the V25 height.
    fn advance_to_before_v25(
        num_blocks: u32,
        rng: &mut TestRng,
    ) -> Result<(TestChainBuilder<CurrentNetwork>, CurrentLedger, Address<CurrentNetwork>, u32)> {
        let mut builder = TestChainBuilder::<CurrentNetwork>::new()?;
        let ledger = builder.instantiate_ledger();
        let prover_address = builder.validator_address(0);

        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        while ledger.latest_height() + num_blocks < v25_height {
            let block = builder.generate_block(rng)?;
            ledger.advance_to_next_block(&block)?;
        }

        Ok((builder, ledger, prover_address, v25_height))
    }

    /// Adds the next block, which accepts a valid solution by the given prover, and returns the solution.
    fn accept_valid_solution(
        builder: &mut TestChainBuilder<CurrentNetwork>,
        ledger: &CurrentLedger,
        prover_address: Address<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<Solution<CurrentNetwork>> {
        let solution = sample_valid_solution(ledger, prover_address, rng)?;
        let block = builder
            .generate_block_with_opts(GenerateBlockOptions { solutions: vec![solution], ..Default::default() }, rng)?;
        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        assert_eq!(block.solutions().solution_ids().collect::<Vec<_>>(), [&solution.id()]);
        assert!(block.aborted_solution_ids().is_empty());
        Ok(solution)
    }

    #[test]
    fn test_solutions_aborted_from_v25() -> Result<()> {
        let rng = &mut TestRng::default();
        // Advance to the second-to-last block before V25.
        let (mut builder, ledger, prover_address, v25_height) = advance_to_before_v25(2, rng)?;

        // Before V25, a valid solution is accepted.
        accept_valid_solution(&mut builder, &ledger, prover_address, rng)?;

        // From V25, every solution is aborted, including a valid one and a second transmission of it.
        let previous_block = ledger.latest_block();
        let solution = sample_valid_solution(&ledger, prover_address, rng)?;
        let malleated_solution = Solution::new(*solution.partial_solution(), solution.target().wrapping_sub(1));
        let block = builder.generate_block_with_opts(
            GenerateBlockOptions { solutions: vec![solution, malleated_solution], ..Default::default() },
            rng,
        )?;
        assert_eq!(block.height(), v25_height);
        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        assert!(block.solutions().is_none());
        assert_eq!(block.aborted_solution_ids(), &vec![solution.id()]);

        // The puzzle reward is zero and remains the second ratification.
        let expected_block_reward = block_reward::<CurrentNetwork>(
            block.height(),
            CurrentNetwork::STARTING_SUPPLY,
            CurrentNetwork::BLOCK_TIME,
            block.timestamp().saturating_sub(previous_block.timestamp()),
            0,
            0,
        )?;
        assert_eq!(block.ratifications().iter().collect::<Vec<_>>(), [
            &Ratify::BlockReward(expected_block_reward),
            &Ratify::PuzzleReward(0)
        ]);
        assert_eq!(block.cumulative_weight(), previous_block.cumulative_weight());

        Ok(())
    }

    /// From V25, a solution in the committed subdag is listed as aborted unless the ledger already
    /// contains it, whether as accepted or as aborted. Block construction and verification agree
    /// on this, as they do before V25.
    #[test]
    fn test_solutions_in_ledger_are_not_aborted_from_v25() -> Result<()> {
        let rng = &mut TestRng::default();
        // Advance to the second-to-last block before V25.
        let (mut builder, ledger, prover_address, v25_height) = advance_to_before_v25(2, rng)?;

        // Before V25, a valid solution is accepted.
        let accepted_solution = accept_valid_solution(&mut builder, &ledger, prover_address, rng)?;

        // Constructs the next block from a subdag with the given solutions, leaving out the
        // transmissions that the ledger contains, as a validator does when it commits a subdag.
        let mut next_block = |solutions: Vec<Solution<CurrentNetwork>>, rng: &mut TestRng| -> Result<_> {
            let (subdag, mut transmissions, leader_certificate) = builder
                .build_quorum_subdag_and_transmissions_for_next_block(
                    GenerateBlockOptions { solutions, ..Default::default() },
                    rng,
                )?;
            for transmission_id in transmissions.keys().copied().collect::<Vec<_>>() {
                if let TransmissionID::Solution(solution_id, _) = transmission_id
                    && ledger.contains_solution_id(&solution_id)?
                {
                    transmissions.shift_remove(&transmission_id);
                }
            }
            let block = ledger.prepare_advance_to_next_quorum_block(subdag, transmissions, rng)?;
            ledger.check_next_block(&block, rng)?;
            ledger.advance_to_next_block(&block)?;
            builder.apply_prepared_quorum_block(&block, leader_certificate)?;
            Ok(block)
        };
        // Returns a solution, which from V25 need not meet the proof target.
        let sample_solution = |rng: &mut TestRng| -> Result<_> {
            ledger.puzzle().prove(ledger.latest_epoch_hash()?, prover_address, rng.random(), None)
        };

        // The first V25 block commits the solution that the previous block accepted, and a new one.
        // Only the new one is aborted.
        let aborted_solution = sample_solution(rng)?;
        let block = next_block(vec![accepted_solution, aborted_solution], rng)?;
        assert_eq!(block.height(), v25_height);
        assert!(block.solutions().is_none());
        assert_eq!(block.aborted_solution_ids(), &vec![aborted_solution.id()]);

        // The next block commits the solution that the previous block aborted, and a new one.
        // Only the new one is aborted.
        let solution = sample_solution(rng)?;
        let block = next_block(vec![aborted_solution, solution], rng)?;
        assert_eq!(block.height(), v25_height + 1);
        assert!(block.solutions().is_none());
        assert_eq!(block.aborted_solution_ids(), &vec![solution.id()]);

        // A block whose subdag has no new solution aborts none.
        let block = next_block(vec![accepted_solution, aborted_solution, solution], rng)?;
        assert!(block.solutions().is_none());
        assert!(block.aborted_solution_ids().is_empty());

        Ok(())
    }

    #[test]
    fn test_v25_block_with_solutions_is_rejected() -> Result<()> {
        let rng = &mut TestRng::default();
        // Advance to the last block before V25.
        let (mut builder, ledger, prover_address, v25_height) = advance_to_before_v25(1, rng)?;

        // Construct the first V25 block, with a valid solution in its subdag.
        let previous_block = ledger.latest_block();
        let solution = sample_valid_solution(&ledger, prover_address, rng)?;
        let (subdag, transmissions, leader_certificate) = builder
            .build_quorum_subdag_and_transmissions_for_next_block(
                GenerateBlockOptions { solutions: vec![solution], ..Default::default() },
                rng,
            )?;
        let block = ledger.prepare_advance_to_next_quorum_block(subdag.clone(), transmissions, rng)?;
        assert_eq!(block.height(), v25_height);
        assert_eq!(block.aborted_solution_ids(), &vec![solution.id()]);

        // Returns a variant of the block with the given header and solutions, and no aborted solution IDs.
        let forge_block = |header, solutions| {
            Block::new_quorum(
                block.previous_hash(),
                header,
                subdag.clone(),
                block.ratifications().clone(),
                solutions,
                vec![],
                block.transactions().clone(),
                block.aborted_transaction_ids().clone(),
            )
        };

        // Forge a variant of the block that accepts the solution, with a header consistent with it.
        let solutions = PuzzleSolutions::new(vec![solution])?;
        let (
            coinbase_target,
            proof_target,
            cumulative_proof_target,
            cumulative_weight,
            last_coinbase_target,
            last_coinbase_timestamp,
        ) = to_next_targets::<CurrentNetwork>(
            ConsensusVersion::V25,
            previous_block.cumulative_proof_target(),
            ledger.puzzle().get_combined_proof_target(&solutions)?,
            previous_block.coinbase_target(),
            previous_block.cumulative_weight(),
            previous_block.last_coinbase_target(),
            previous_block.last_coinbase_timestamp(),
            block.timestamp(),
        )?;
        let metadata = Metadata::new(
            CurrentNetwork::ID,
            block.round(),
            block.height(),
            cumulative_weight,
            cumulative_proof_target,
            coinbase_target,
            proof_target,
            last_coinbase_target,
            last_coinbase_timestamp,
            block.timestamp(),
        )?;
        let header = Header::from(
            block.header().previous_state_root(),
            block.header().transactions_root(),
            block.header().finalize_root(),
            block.header().ratifications_root(),
            solutions.to_accumulator_point()?,
            block.header().subdag_root(),
            block.header().commitments_root(),
            metadata,
        )?;
        let block_with_solutions = forge_block(header, Solutions::from(Some(solutions)))?;
        // The ledger rejects it before speculating on it.
        let pending_block = ledger.check_block_subdag(block_with_solutions.clone(), &[])?;
        let error = ledger.check_block_content(pending_block, rng).unwrap_err();
        assert!(
            matches!(error, CheckBlockError::SolutionsAfterPuzzleRetirement { height } if height == v25_height),
            "{error}"
        );
        let error = ledger.check_next_block(&block_with_solutions, rng).unwrap_err();
        assert!(error.to_string().contains("SolutionsAfterPuzzleRetirement"), "{error}");
        // `Block::verify` rejects it as well, for callers that do not go through the ledger.
        let committee_lookback = ledger.get_committee_lookback_for_round(block.round())?.unwrap();
        let previous_committee_lookback = ledger.get_committee_lookback_for_round(block.round() - 1)?.unwrap();
        let error = block_with_solutions
            .verify(
                &previous_block,
                ledger.latest_state_root(),
                block.header().commitments_root(),
                &previous_committee_lookback,
                &committee_lookback,
                ledger.puzzle(),
                ledger.latest_epoch_hash()?,
                block.timestamp(),
                vec![],
            )
            .unwrap_err();
        assert!(error.to_string().contains("the prover puzzle is retired"), "{error}");

        // Forge a variant of the block that omits the solution from the aborted solution IDs.
        let block_without_aborted_solution = forge_block(*block.header(), block.solutions().clone())?;
        let error = ledger.check_next_block(&block_without_aborted_solution, rng).unwrap_err();
        assert!(error.to_string().contains("PreviousSolutionNotFound"), "{error}");

        // The block itself is valid.
        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        builder.apply_prepared_quorum_block(&block, leader_certificate)?;

        Ok(())
    }
}

/// Tests multiple attacks where the subDAG of a block is invalid
/// (for example, because it contains more than one anchor)
#[test]
fn test_forged_block_subdags() -> Result<()> {
    let rng = &mut TestRng::default();
    let mut chain_builder = TestChainBuilder::new()?;
    // Construct 3 quorum blocks.
    let mut quorum_blocks = chain_builder.generate_blocks(3, rng)?;

    // Extract the individual blocks.
    let block_1 = quorum_blocks.remove(0);
    let block_2 = quorum_blocks.remove(0);
    let block_3 = quorum_blocks.remove(0);

    // Construct the ledger.
    let ledger =
        Ledger::<CurrentNetwork, LedgerType>::load(chain_builder.genesis_block().clone(), StorageMode::new_test(None))?;

    // Advance to block 1.
    ledger.advance_to_next_block(&block_1)?;

    // Check that the original block 2 is accepted.
    ledger.check_next_block(&block_2, rng).with_context(|| "Unmodified block 2 must be accepted by the ledger")?;

    // Fetch the unmodified/correct subdags.
    let Authority::Quorum(block_2_subdag) = block_2.authority() else { unreachable!("") };
    let Authority::Quorum(block_3_subdag) = block_3.authority() else { unreachable!("") };

    // Fetch the transmissions.
    let block_2_transmissions = extract_transmissions(&block_2);
    let block_3_transmissions = extract_transmissions(&block_3);

    ////////////////////////////////////////////////////////////////////////////
    // Attack 1: Forge block 2' with the subdag of block 3.
    ////////////////////////////////////////////////////////////////////////////
    {
        // Forge the block.
        let forged_block_2 = ledger
            .prepare_advance_to_next_quorum_block(
                block_3_subdag.clone(),
                block_3_transmissions.clone(),
                &mut rand::rng(),
            )
            .unwrap();

        assert_ne!(forged_block_2, block_2);

        // Attempt to verify the forged block.
        assert!(ledger.check_next_block(&forged_block_2, &mut rand::rng()).is_err());
    }

    ////////////////////////////////////////////////////////////////////////////
    // Attack 2: Forge block 2' with the combined subdag of block 2 and 3.
    ////////////////////////////////////////////////////////////////////////////
    {
        // Combined the subdags.
        let mut combined_subdag = block_2_subdag.deref().clone();
        for (round, certificates) in block_3_subdag.iter() {
            combined_subdag
                .entry(*round)
                .and_modify(|c| c.extend(certificates.clone()))
                .or_insert(certificates.clone());
        }

        // Combine the transmissions.
        let mut combined_transmissions = block_2_transmissions.clone();
        combined_transmissions.extend(block_3_transmissions);

        // Forge the block.
        let forged_block_2_from_both_subdags = ledger
            .prepare_advance_to_next_quorum_block(
                Subdag::from(combined_subdag).unwrap(),
                combined_transmissions,
                &mut rand::rng(),
            )
            .unwrap();

        assert_ne!(forged_block_2_from_both_subdags, block_1);

        // Attempt to verify the forged block.
        assert!(ledger.check_next_block(&forged_block_2_from_both_subdags, &mut rand::rng()).is_err());
    }

    ////////////////////////////////////////////////////////////////////////////
    // Attack 3:  Forge block 2' that misses some batches.
    ////////////////////////////////////////////////////////////////////////////
    {
        let mut subdag = block_2_subdag.deref().clone();

        // Get the lowest round which contains batches pointing to the previous
        // block's DAG
        let (_, first_dag_round) = subdag.iter_mut().next().unwrap();
        assert!(first_dag_round.len() > 1, "First round needs more than one batch for attack to work");
        // remove one "leaf" batch.
        let _removed_batch = first_dag_round.drain(..1).next().unwrap();

        // Build new set of transmissions that matches the modified DAG
        // (we cannot just remove it, because transmissions might be in other batches as well)
        let transmissions: IndexMap<_, _> = subdag
            .values()
            .flat_map(|batches| batches.iter())
            .flat_map(|batch| batch.transmission_ids().iter())
            .map(|tid| (*tid, block_2_transmissions.get(tid).unwrap().clone()))
            .collect();

        // Forge the block.
        let forged_block_2 = ledger
            .prepare_advance_to_next_quorum_block(Subdag::from(subdag).unwrap(), transmissions, &mut rand::rng())
            .unwrap();

        assert_ne!(forged_block_2, block_1);

        // Attempt to verify the forged block.
        assert!(ledger.check_next_block(&forged_block_2, &mut rand::rng()).is_err());
    }

    Ok(())
}

/// Test that a block that has a long branch for one validator
/// (long = half of GC)
#[test]
fn test_subdag_with_long_branch() -> Result<()> {
    let rng = &mut TestRng::default();
    let mut chain_builder = TestChainBuilder::new()?;

    let blocks = chain_builder.generate_blocks_with_opts(
        BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS / 4,
        GenerateBlocksOptions { skip_nodes: [0].into(), ..Default::default() },
        rng,
    )?;

    // Construct the ledger.
    let ledger =
        Ledger::<CurrentNetwork, LedgerType>::load(chain_builder.genesis_block().clone(), StorageMode::new_test(None))?;

    for block in blocks {
        ledger.advance_to_next_block(&block)?;
    }

    // Now create a long block.
    let block = chain_builder.generate_block(rng)?;

    // Ensure it is still accepted
    ledger.advance_to_next_block(&block)?;

    Ok(())
}

/// Create a block that is exactly GC rounds long
#[test]
fn test_subdag_with_gc_length() -> Result<()> {
    let rng = &mut TestRng::default();
    let mut chain_builder = TestChainBuilder::new().unwrap();

    let blocks = chain_builder.generate_blocks_with_opts(
        BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS / 2,
        GenerateBlocksOptions { skip_nodes: [0].into(), ..Default::default() },
        rng,
    )?;

    // Construct the ledger.
    let ledger =
        Ledger::<CurrentNetwork, LedgerType>::load(chain_builder.genesis_block().clone(), StorageMode::new_test(None))?;

    for block in blocks {
        ledger.advance_to_next_block(&block)?;
    }

    // Now create a long block.
    let block = chain_builder.generate_block(rng)?;

    {
        // First, let us ensure that the leaf check still works by removing the lowest round and trying to reinsert.
        let Authority::Quorum(block_subdag) = block.authority() else { unreachable!("") };
        let mut forged_subdag = block_subdag.deref().clone();
        let transmissions = extract_transmissions(&block);

        // Remove one round from the subDAG.
        let _ = forged_subdag.first_entry().unwrap().remove();

        // Build new set of transmissions that matches the modified DAG
        // (we cannot just remove it, because transmissions might be in other batches as well)
        let transmissions: IndexMap<_, _> = forged_subdag
            .values()
            .flat_map(|batches| batches.iter())
            .flat_map(|batch| batch.transmission_ids().iter())
            .map(|tid| (*tid, transmissions.get(tid).unwrap().clone()))
            .collect();

        // Forge the block.
        let forged_block = ledger.prepare_advance_to_next_quorum_block(
            Subdag::from(forged_subdag).unwrap(),
            transmissions,
            &mut rand::rng(),
        )?;

        assert_ne!(forged_block, block);

        // Attempt to verify the forged block.
        assert!(ledger.check_next_block(&forged_block, &mut rand::rng()).is_err());
    }

    // Ensure it is still accepted
    ledger.advance_to_next_block(&block)?;

    Ok(())
}

#[test]
fn test_record_creation_and_consumption_in_call() {
    let rng = &mut TestRng::default();

    // Sample the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, validators, .. } =
        crate::test_helpers::sample_funded_test_env(ConsensusVersion::V8, rng);

    // A helper function to get the record counts.
    let get_record_counts = || {
        let slow_spent_filter = RecordsFilter::SlowSpent(private_key);
        let slow_unspent_filter = RecordsFilter::SlowUnspent(private_key);
        let spent_records = ledger.find_records(&view_key, RecordsFilter::Spent).unwrap().collect_vec().len();
        let slow_spent_records = ledger.find_records(&view_key, slow_spent_filter).unwrap().collect_vec().len();
        let unspent_records = ledger.find_records(&view_key, RecordsFilter::Unspent).unwrap().collect_vec().len();
        let slow_unspent_records = ledger.find_records(&view_key, slow_unspent_filter).unwrap().collect_vec().len();
        let records = ledger.records().collect_vec().len();
        (spent_records, slow_spent_records, unspent_records, slow_unspent_records, records)
    };

    // Check the initial record counts.
    let (
        initial_spent_records,
        initial_slow_spent_records,
        initial_unspent_records,
        initial_slow_unspent_records,
        initial_records,
    ) = get_record_counts();
    assert_eq!(0, initial_spent_records);
    assert_eq!(0, initial_slow_spent_records);
    assert_eq!(2, initial_unspent_records);
    assert_eq!(2, initial_slow_unspent_records);
    assert_eq!(6, initial_records);

    // Initialize the two programs.
    let program_0 = Program::from_str(
        r"
program child.aleo;

constructor:
    assert.eq edition 0u16;

record data:
    owner as address.private;
    val as u64.private;

function mint:
    cast self.signer 0u64 into r0 as data.record;
    output r0 as data.record;

function burn:
    input r0 as data.record;
    ",
    )
    .unwrap();

    let program_1 = Program::from_str(
        r"
import child.aleo;

program parent.aleo;

constructor:
    assert.eq edition 0u16;

function create_without_output:
    call child.aleo/mint into r0;

function create:
    call child.aleo/mint into r0;
    output r0 as child.aleo/data.record;

function consume_without_call:
    input r0 as child.aleo/data.record;

function consume:
    input r0 as child.aleo/data.record;
    call child.aleo/burn r0;

function create_and_consume:
    call child.aleo/mint into r0;
    call child.aleo/burn r0;
    ",
    )
    .unwrap();

    // Deploy the programs.
    let deployment_0 = ledger.vm().deploy(&private_key, &program_0, None, 0, None, rng).unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_0], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    let deployment_1 = ledger.vm().deploy(&private_key, &program_1, None, 0, None, rng).unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![deployment_1], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Call the `mint` function.
    let transaction = ledger
        .vm()
        .execute(&private_key, ("child.aleo", "mint"), Vec::<Value<CurrentNetwork>>::new().iter(), None, 0, None, rng)
        .unwrap();
    let mint_record = transaction.records().last().unwrap().1.decrypt(&view_key).unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Check the record counts.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records);
    assert_eq!(num_unspent_records, initial_unspent_records + 1);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 1);
    assert_eq!(num_records, initial_records + 1);

    // Call the `consume_without_call` function, which `ConsensusVersion::V15` and later reject.
    assert!(CurrentNetwork::CONSENSUS_VERSION(ledger.latest_height()).unwrap() < ConsensusVersion::V15);
    let transaction = ledger
        .vm()
        .execute(
            &private_key,
            ("parent.aleo", "consume_without_call"),
            [Value::Record(mint_record.clone())].iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Ensure that no records were created or spent.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records);
    assert_eq!(num_unspent_records, initial_unspent_records + 1);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 1);
    assert_eq!(num_records, initial_records + 1);

    // Call the `create_without_output` function.
    let transaction = ledger
        .vm()
        .execute(
            &private_key,
            ("parent.aleo", "create_without_output"),
            Vec::<Value<CurrentNetwork>>::new().iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();

    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Check the record counts.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records);
    assert_eq!(num_unspent_records, initial_unspent_records + 2);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 2);
    assert_eq!(num_records, initial_records + 2);

    // Call the `burn` function on record created by `create_without_output`.
    let record = block.records().collect_vec().last().unwrap().1.decrypt(&view_key).unwrap();
    let transaction = ledger
        .vm()
        .execute(&private_key, ("child.aleo", "burn"), [Value::Record(record)].iter(), None, 0, None, rng)
        .unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Check the record counts.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records + 1);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records + 1);
    assert_eq!(num_unspent_records, initial_unspent_records + 1);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 1);
    assert_eq!(num_records, initial_records + 2);

    // Call the `create` function.
    let transaction = ledger
        .vm()
        .execute(
            &private_key,
            ("parent.aleo", "create"),
            Vec::<Value<CurrentNetwork>>::new().iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Ensure that a record was created and spent.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records + 1);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records + 1);
    assert_eq!(num_unspent_records, initial_unspent_records + 2);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 2);
    assert_eq!(num_records, initial_records + 3);

    // Call the `consume` function.
    let transaction = ledger
        .vm()
        .execute(&private_key, ("parent.aleo", "consume"), [Value::Record(mint_record)].iter(), None, 0, None, rng)
        .unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Ensure that the record was spent.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records + 2);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records + 2);
    assert_eq!(num_unspent_records, initial_unspent_records + 1);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 1);
    assert_eq!(num_records, initial_records + 3);

    // Call the `create_and_consume` function.
    let transaction = ledger
        .vm()
        .execute(
            &private_key,
            ("parent.aleo", "create_and_consume"),
            Vec::<Value<CurrentNetwork>>::new().iter(),
            None,
            0,
            None,
            rng,
        )
        .unwrap();
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng).unwrap();
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.advance_to_next_block(&block).unwrap();

    // Ensure that a record was created and spent.
    let (num_spent_records, num_slow_spent_records, num_unspent_records, num_slow_unspent_records, num_records) =
        get_record_counts();
    assert_eq!(num_spent_records, initial_spent_records + 3);
    assert_eq!(num_slow_spent_records, initial_slow_spent_records + 3);
    assert_eq!(num_unspent_records, initial_unspent_records + 1);
    assert_eq!(num_slow_unspent_records, initial_slow_unspent_records + 1);
    assert_eq!(num_records, initial_records + 4);
}

// Ensure that `find_records` only returns records owned by the given view key.
#[test]
fn test_find_records_filters_by_ownership() {
    let rng = &mut TestRng::default();

    // Sample the test environment.
    let crate::test_helpers::TestEnv { ledger, private_key, view_key, .. } = crate::test_helpers::sample_test_env(rng);

    // Fetch all unspent records for the primary view key.
    let owned_records =
        ledger.find_records(&view_key, RecordsFilter::SlowUnspent(private_key)).unwrap().collect::<Vec<_>>();

    // Ensure that we successfully fetched at least one record that is owned by the view key.
    assert!(!owned_records.is_empty(), "Expected at least one record owned by the view key");

    // Sample an unrelated view key.
    let unrelated_view_key = ViewKey::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();

    // Attempt to fetch records using the unrelated view key.
    let unrelated_records = ledger.find_records(&unrelated_view_key, RecordsFilter::All).unwrap().collect::<Vec<_>>();

    // Ensure that no records were returned for the unrelated view key.
    // This validates that ownership filtering is enforced before decrypting or filtering records.
    assert!(unrelated_records.is_empty(), "Expected no records for unrelated view key");
}

/// Returns a ledger on the genesis fixture that prunes with the smallest retention window, the
/// genesis private key, and the window.
fn sample_pruning_ledger() -> (crate::test_helpers::CurrentLedger, PrivateKey<CurrentNetwork>, u32) {
    let (validators, genesis) = crate::test_helpers::sample_genesis_committee();
    let window = snarkvm_ledger_store::min_authority_retention_blocks::<CurrentNetwork>();
    let options = crate::LoadOptions::default().with_authority_retention(Some(window));
    let ledger =
        crate::test_helpers::CurrentLedger::load_with_options(genesis, StorageMode::new_test(None), options).unwrap();
    (ledger, validators[0], window)
}

/// A pruned block's authority reads as pruned, and the startup spot check passes over pruned blocks.
#[test]
fn test_pruned_authority_reads() {
    let rng = &mut TestRng::default();
    let (ledger, private_key, window) = sample_pruning_ledger();
    // Each block past the window prunes one more authority.
    while ledger.latest_height() < window + 20 {
        let block = ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng).unwrap();
        ledger.advance_to_next_block(&block).unwrap();
    }
    let below = ledger.vm().block_store().authority_pruned_below().unwrap().unwrap();
    assert_eq!(below, 21);

    // Each run samples 10 of the heights, so several runs check pruned ones.
    for _ in 0..5 {
        ledger.check_random_blocks().unwrap();
    }
    let error = ledger.get_authority(1).unwrap_err().to_string();
    assert!(error.contains("has been pruned"), "{error}");
    assert!(ledger.get_authority(below).is_ok());
}

/// Blocks added through the VM prune the authority that leaves the window of a ledger loaded with pruning.
#[test]
fn test_pruned_authority_through_the_vm() {
    let rng = &mut TestRng::default();
    let (ledger, private_key, window) = sample_pruning_ledger();
    let block_store = ledger.vm().block_store();

    let mut advance = || {
        let block = ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng).unwrap();
        ledger.advance_to_next_block(&block).unwrap();
    };
    while ledger.latest_height() < window {
        advance();
    }
    assert_eq!(block_store.authority_pruned_below().unwrap(), None);
    // The block at height `window + 1` expires block 1.
    advance();
    assert_eq!(block_store.authority_pruned_below().unwrap(), Some(2));
    advance();
    assert_eq!(block_store.authority_pruned_below().unwrap(), Some(3));

    let error = ledger.get_authority(2).unwrap_err().to_string();
    assert!(error.contains("has been pruned"), "{error}");
    assert!(ledger.get_authority(3).is_ok());
    assert!(ledger.get_authority(0).is_ok());
}

/// A retention window below the floor is a configuration error, so it must not advise `snarkos clean`.
#[test]
fn test_pruned_authority_window_below_floor() {
    use crate::test_helpers::{CurrentLedger, CurrentNetwork};
    use snarkvm_ledger_store::min_authority_retention_blocks;

    let genesis = crate::test_helpers::sample_genesis_block(&mut TestRng::default());
    let window = min_authority_retention_blocks::<CurrentNetwork>() - 1;
    let options = crate::LoadOptions::default().with_authority_retention(Some(window));
    let error = match CurrentLedger::load_with_options(genesis, StorageMode::new_test(None), options) {
        Ok(_) => panic!("Loaded a ledger with a window below the floor"),
        Err(error) => error.to_string(),
    };
    assert!(error.starts_with("Failed to load ledger: ") && error.contains("at least"), "{error}");
    assert!(!error.contains("snarkos clean"), "{error}");
}

/// Ensures an `IncompatibleStore` and a failed startup pruning lose the `snarkos clean` advice and other open
/// failures keep it.
#[test]
fn test_store_open_error_advice() {
    use snarkvm_ledger_store::IncompatibleStore;

    let refusal = anyhow::Error::from(IncompatibleStore("refused".into())).context("Failed to open the block store");
    let error = crate::store_open_error(refusal).to_string();
    assert!(!error.contains("snarkos clean"), "{error}");
    assert!(error.contains("Failed to open the block store"), "{error}");

    let failed_pruning = anyhow::anyhow!("IO error: No space left on device")
        .context(snarkvm_ledger_store::AUTHORITY_PRUNING_FAILED)
        .context("Failed to open the block store");
    let error = crate::store_open_error(failed_pruning).to_string();
    assert!(!error.contains("snarkos clean"), "{error}");
    assert!(error.contains("No space left on device"), "{error}");

    let error = crate::store_open_error(anyhow::anyhow!("Corruption: bad block")).to_string();
    assert!(error.contains("snarkos clean"), "{error}");
}

#[cfg(feature = "dev-network")]
#[test]
fn test_builtin_first_transmission_and_mixed_quorum() -> Result<()> {
    use console::account::{MlDsa65SigningKey, ReceiveHash, ValidatorSigningKey};
    use snarkvm_ledger_block::{Identity, IntentAction, IntentBody, SignedIntent};
    let rng = &mut TestRng::fixed(40554);
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let genesis = ledger.latest_hash();
    crate::test_helpers::advance_to_height(&ledger, &validators, height - 1, rng);
    let payer = PrivateKey::new(rng)?;
    let payer_id = Identity::Old(Address::try_from(&payer)?);
    let recipient = Identity::Old(address);
    let key = MlDsa65SigningKey::from_seed(&[32; 32]);
    let account = Identity::New(console::account::ShortIdentity::from_ml_dsa_65_public_key(&key.public_key())?);
    let body = |signer, action, salt| -> Result<IntentBody<CurrentNetwork>> {
        let mut body = IntentBody {
            network: CurrentNetwork::ID,
            genesis,
            state_root: ledger.latest_state_root(),
            expires_at: height + 20,
            base_fee: 0,
            priority_fee: 0,
            salt: [salt; 32],
            signer,
            action,
        };
        body.base_fee = body.minimum_base_fee()?;
        Ok(body)
    };
    let payment = |recipient, amount, salt, rng: &mut TestRng| {
        Transaction::from_intent(SignedIntent::sign_legacy(
            body(Identity::Old(address), IntentAction::transfer_public(recipient, amount), salt)?,
            &private_key,
            rng,
        )?)
    };
    let funding = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![payment(payer_id, 10_000_000, 1, rng)?, payment(account, MIN_VALIDATOR_STAKE + 1_000_000, 2, rng)?],
        rng,
    )?;
    ledger.check_next_block(&funding, rng)?;
    ledger.advance_to_next_block(&funding)?;
    let mut drain = body(payer_id, IntentAction::transfer_public(recipient, 1), 3)?;
    drain.action = IntentAction::transfer_public(recipient, 10_000_000 - drain.total_fee()?);
    let drain = Transaction::from_intent(SignedIntent::sign_legacy(drain, &payer, rng)?)?;
    let retry = body(payer_id, IntentAction::transfer_public(recipient, 1), 4)?;
    let first = Transaction::from_intent(SignedIntent::sign_legacy(retry.clone(), &payer, rng)?)?;
    let second = Transaction::from_intent(SignedIntent::sign_legacy(retry, &payer, rng)?)?;
    assert_eq!(first.id(), second.id());
    assert_ne!(first.to_bytes_le()?, second.to_bytes_le()?);
    let credit = payment(payer_id, 10_000_000, 5, rng)?;
    let block = prepare_quorum_block(
        &ledger,
        &validators,
        vec![],
        vec![drain.clone(), first.clone(), credit.clone(), second],
        rng,
    )?;
    assert_eq!(block.transaction_ids().copied().collect::<Vec<_>>(), [drain.id(), credit.id()]);
    assert_eq!(block.aborted_transaction_ids(), &[first.id()]);
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;

    let bond = body(account, IntentAction::bond_validator(payer_id, MIN_VALIDATOR_STAKE, 0), 6)?;
    let bond = Transaction::from_intent(SignedIntent::sign_ml_dsa_65(bond, &key)?)?;
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![bond], rng)?;
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;
    let registered = ledger.latest_committee()?;
    assert!(registered.has_short_identity_members());
    let mut keys = validators.into_iter().map(ValidatorSigningKey::Legacy).collect::<Vec<_>>();
    keys.push(ValidatorSigningKey::MlDsa65(Box::new(key), ReceiveHash::ZERO_TAG));
    // Round eligibility uses the previous committee and the historical lookback window.
    let eligible = registered.starting_round() + Committee::<CurrentNetwork>::COMMITTEE_LOOKBACK_RANGE + 2;
    while ledger.latest_round() < eligible {
        let block = crate::test_helpers::prepare_typed_quorum_block(&ledger, &keys, vec![], vec![], rng)?;
        let decoded = Block::from_bytes_le(&block.to_bytes_le()?)?;
        ledger.check_next_block(&decoded, rng)?;
        ledger.advance_to_next_block(&decoded)?;
        if let Authority::Quorum(dag) = decoded.authority()
            && dag.has_typed_certificate()
        {
            for certificate in dag.certificates() {
                let cached =
                    ledger.get_batch_certificate(&certificate.id())?.ok_or_else(|| anyhow!("Missing certificate"))?;
                assert_eq!(cached.to_bytes_le()?, certificate.to_bytes_le()?);
                cached.verify_signatures(ledger.genesis_block.hash())?;
            }
            return Ok(());
        }
    }
    bail!("The registered identity never entered the quorum")
}

#[cfg(feature = "dev-network")]
#[test]
fn test_builtin_public_transfers_on_local_ledger() -> Result<()> {
    use console::account::{MlDsa65SigningKey, P521SigningKey, ShortIdentity, p521_builtin_public_key};
    use snarkvm_ledger_block::{Identity, IntentAction, IntentBody, SignedIntent};
    use snarkvm_synthesizer::program::{FinalizeGlobalState, FinalizeOperation, FinalizeStoreTrait};

    const CREDIT: u64 = 1_000_000;
    let rng = &mut TestRng::fixed(521);
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let genesis = ledger.latest_block();
    let replay_storage = StorageMode::new_test(None);
    let replay = CurrentLedger::load(genesis.clone(), replay_storage.clone())?;
    let activation = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let credits = ProgramID::credits();
    let account = Identifier::from_str("account")?;
    let legacy_signer = Identity::Old(address);
    let legacy_recipient = Address::try_from(&PrivateKey::new(rng)?)?;
    let payout = Identity::Old(legacy_recipient);
    let mut p521_scalar = [0; 66];
    p521_scalar[65] = 1;
    let p521_first = P521SigningKey::from_slice(&p521_scalar)?;
    p521_scalar[65] = 2;
    let p521_second = P521SigningKey::from_slice(&p521_scalar)?;
    let pq_first = MlDsa65SigningKey::from_seed(&[3; 32]);
    let pq_second = MlDsa65SigningKey::from_seed(&[4; 32]);
    let p521_first_address = ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&p521_first))?;
    let p521_second_address = ShortIdentity::from_p521_public_key(&p521_builtin_public_key(&p521_second))?;
    let pq_first_address = ShortIdentity::from_ml_dsa_65_public_key(&pq_first.public_key())?;
    let pq_second_address = ShortIdentity::from_ml_dsa_65_public_key(&pq_second.public_key())?;

    let state_root = ledger.latest_state_root();
    let body = |signer, recipient, amount, salt| -> Result<_> {
        let mut body = IntentBody {
            network: CurrentNetwork::ID,
            genesis: genesis.hash(),
            state_root,
            expires_at: activation + 10,
            base_fee: 0,
            priority_fee: 11,
            salt: [salt; 32],
            signer,
            action: IntentAction::transfer_public(recipient, amount),
        };
        body.base_fee = body.minimum_base_fee()?;
        Ok(body)
    };
    let p521_in = body(legacy_signer, Identity::New(p521_first_address), 100 * CREDIT, 1)?;
    let pq_in = body(legacy_signer, Identity::New(pq_first_address), 100 * CREDIT, 2)?;
    let p521_in_tx = Transaction::from_intent(SignedIntent::sign_legacy(p521_in.clone(), &private_key, rng)?)?;
    let pq_in_tx = Transaction::from_intent(SignedIntent::sign_legacy(pq_in, &private_key, rng)?)?;
    let fee = |transaction: &Transaction<CurrentNetwork>| -> Result<u64> {
        Ok(*transaction.base_fee_amount()? + *transaction.priority_fee_amount()?)
    };

    let prepare = |transactions, rng: &mut TestRng| {
        ledger
            .prepare_advance_to_next_beacon_block_with_timestamp(
                &private_key,
                vec![],
                vec![],
                transactions,
                ledger.latest_timestamp() + CurrentNetwork::BLOCK_TIME as i64,
                rng,
            )
            .context("Failed to prepare the public transfer test block")
    };
    let verify_and_apply = |block: &Block<CurrentNetwork>, rng: &mut TestRng| -> Result<Vec<_>> {
        let (block_spend_limit, block_synthesis_limit) = Authority::<CurrentNetwork>::beacon_limits(block.height());
        let state = FinalizeGlobalState::new::<CurrentNetwork>(
            block.round(),
            block.height(),
            (block.height() >= CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V12)?).then_some(block.timestamp()),
            block.cumulative_weight(),
            block.cumulative_proof_target(),
            block.previous_hash(),
            block_spend_limit,
            block_synthesis_limit,
        )?;
        let ratified = replay.vm.check_speculate(
            state,
            block.timestamp() - replay.latest_timestamp(),
            block.ratifications(),
            block.solutions(),
            block.transactions(),
            rng,
        )?;
        assert_eq!(block.transactions().to_finalize_root(ratified.clone())?, block.finalize_root());
        ledger.advance_to_next_block(block)?;
        replay.advance_to_next_block(&Block::from_bytes_le(&block.to_bytes_le()?)?)?;
        assert_eq!(ledger.latest_hash(), replay.latest_hash());
        assert_eq!(ledger.latest_state_root(), replay.latest_state_root());
        Ok(ratified)
    };
    let balance = |ledger: &CurrentLedger, program, key: &Plaintext<CurrentNetwork>| -> Result<u64> {
        match ledger.vm.finalize_store().get_value_confirmed(program, account, key)? {
            Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => Ok(*balance),
            None => Ok(0),
            _ => bail!("Invalid account balance"),
        }
    };
    let short_identity_key =
        |address: ShortIdentity| -> Result<Plaintext<CurrentNetwork>> { address.to_string().parse() };

    while ledger.latest_height() < activation - 2 {
        let block = prepare(vec![], rng)?;
        ledger.advance_to_next_block(&block)?;
        replay.advance_to_next_block(&block)?;
    }

    assert!(ledger.check_transaction_basic(&p521_in_tx, None, rng).is_err());
    let pre_activation = prepare(vec![p521_in_tx.clone()], rng)?;
    assert!(pre_activation.transactions().is_empty());
    assert_eq!(pre_activation.aborted_transaction_ids(), &[p521_in_tx.id()]);
    verify_and_apply(&prepare(vec![], rng)?, rng)?;
    let schema = ledger.get_program(credits)?;
    assert!(ledger.vm.finalize_store().contains_mapping_confirmed(&credits, &account)?);

    let legacy_key = Plaintext::from(Literal::from(address));
    let legacy_balance = balance(&ledger, ProgramID::credits(), &legacy_key)?;
    let duplicate = Transaction::from_intent(SignedIntent::sign_legacy(p521_in, &private_key, rng)?)?;
    assert_eq!(duplicate.id(), p521_in_tx.id());
    assert_ne!(duplicate.to_bytes_le()?, p521_in_tx.to_bytes_le()?);
    ledger.check_transaction_basic(&p521_in_tx, None, rng)?;
    let activation_block = prepare(vec![p521_in_tx.clone(), duplicate, pq_in_tx.clone()], rng)?;
    assert_eq!(activation_block.transactions().len(), 2);
    assert!(activation_block.aborted_transaction_ids().is_empty());
    let json = activation_block.to_string();
    let (prefix, receipts) = json.split_once(r#""transactions":["#).context("Expected a transaction list")?;
    let receipts = receipts.replacen(r#""inputs":"#, r#""inputs":[],"inputs":"#, 1);
    let duplicate = format!(r#"{prefix}"transactions":[{receipts}"#);
    assert_ne!(duplicate, json);
    assert!(serde_json::from_str::<Block<CurrentNetwork>>(&duplicate).is_err());
    let activation_operations = verify_and_apply(&activation_block, rng)?;
    let initializers = activation_operations
        .into_iter()
        .filter(|op| matches!(op, FinalizeOperation::InitializeMapping(_)))
        .collect::<Vec<_>>();
    assert!(initializers.is_empty());
    assert_eq!(ledger.get_program(credits)?, schema);
    for name in ["account", "bonded", "unbonding", "committee", "delegated", "withdraw", "metadata", "pool"] {
        let mapping = name.parse()?;
        assert!(schema.mappings().contains_key(&mapping));
        assert!(ledger.vm.finalize_store().contains_mapping_confirmed(&credits, &mapping)?);
    }
    for name in ["z_notes", "z_spent", "z_roots", "z_frontier", "z_metadata"] {
        let mapping = name.parse()?;
        assert!(!schema.mappings().contains_key(&mapping));
        assert!(!ledger.vm.finalize_store().contains_mapping_confirmed(&credits, &mapping)?);
    }
    for short_identity in [p521_first_address, pq_first_address] {
        assert_eq!(balance(&ledger, ProgramID::credits(), &short_identity_key(short_identity)?)?, 100 * CREDIT);
    }
    assert_eq!(ledger.get_confirmed_transaction(p521_in_tx.id())?.id(), p521_in_tx.id());

    let p521_first_account = Identity::New(p521_first_address);
    let p521_second_account = Identity::New(p521_second_address);
    let pq_first_account = Identity::New(pq_first_address);
    let pq_second_account = Identity::New(pq_second_address);
    let p521_transfer = Transaction::from_intent(SignedIntent::sign_p521(
        body(p521_first_account, p521_second_account, 10 * CREDIT, 3)?,
        &p521_first,
    )?)?;
    let pq_transfer = Transaction::from_intent(SignedIntent::sign_ml_dsa_65(
        body(pq_first_account, pq_second_account, 10 * CREDIT, 4)?,
        &pq_first,
    )?)?;
    let p521_out = Transaction::from_intent(SignedIntent::sign_p521(
        body(p521_second_account, payout, CREDIT, 5)?,
        &p521_second,
    )?)?;
    let pq_out = Transaction::from_intent(SignedIntent::sign_ml_dsa_65(
        body(pq_second_account, payout, CREDIT, 6)?,
        &pq_second,
    )?)?;
    let self_transfer = Transaction::from_intent(SignedIntent::sign_p521(
        body(p521_second_account, p521_second_account, CREDIT, 7)?,
        &p521_second,
    )?)?;
    let rejected = Transaction::from_intent(SignedIntent::sign_ml_dsa_65(
        body(pq_second_account, payout, 100 * CREDIT, 8)?,
        &pq_second,
    )?)?;
    let unfunded = MlDsa65SigningKey::from_seed(&[9; 32]);
    let unpayable_address = ShortIdentity::from_ml_dsa_65_public_key(&unfunded.public_key())?;
    let unpayable = Transaction::from_intent(SignedIntent::sign_ml_dsa_65(
        body(Identity::New(unpayable_address), payout, CREDIT, 9)?,
        &unfunded,
    )?)?;

    assert!(ledger.check_transaction_basic(&p521_in_tx, None, rng).is_err());
    // A payment earlier in the same candidate block cannot fund a confirmed fee balance.
    assert!(ledger.check_transaction_basic(&p521_out, None, rng).is_err());
    assert!(ledger.check_transaction_basic(&pq_out, None, rng).is_err());
    let funding = prepare(vec![p521_transfer.clone(), pq_transfer.clone()], rng)?;
    assert_eq!(funding.height(), activation + 1);
    assert_eq!(funding.transactions().num_accepted(), 2);
    verify_and_apply(&funding, rng)?;
    ledger.check_transaction_basic(&p521_out, None, rng)?;
    ledger.check_transaction_basic(&pq_out, None, rng)?;
    let next_block = prepare(
        vec![p521_out.clone(), pq_out.clone(), self_transfer.clone(), rejected.clone(), unpayable.clone()],
        rng,
    )?;
    assert_eq!(next_block.height(), activation + 2);
    assert_eq!(next_block.aborted_transaction_ids(), &[unpayable.id()]);
    assert_eq!(next_block.transactions().len(), 4);
    assert_eq!(next_block.transactions().get(&self_transfer.id()).context("Missing self-transfer")?.num_finalize(), 3);
    let rejected_confirmed = next_block.transactions().get(&rejected.id()).context("Missing rejection")?;
    assert!(rejected_confirmed.is_rejected());
    assert_eq!(rejected_confirmed.num_finalize(), 1);
    let operations = verify_and_apply(&next_block, rng)?;
    assert!(!operations.iter().any(|op| matches!(op, FinalizeOperation::InitializeMapping(_))));
    assert_eq!(replay.get_confirmed_transaction(rejected.id())?, *rejected_confirmed);
    assert_eq!(replay.get_unconfirmed_transaction(&rejected.id())?, rejected);
    assert_eq!(replay.get_block(next_block.height())?.transactions(), next_block.transactions());
    assert!(replay.vm.finalize_store().get_rejected_reason(&*rejected.id())?.is_some());
    assert!(ledger.check_transaction_basic(&rejected, None, rng).is_err());

    let mut expired_body = body(p521_first_account, payout, CREDIT, 10)?;
    expired_body.expires_at = activation + 3;
    let expired = Transaction::from_intent(SignedIntent::sign_p521(expired_body, &p521_first)?)?;
    assert!(ledger.check_transaction_basic(&expired, None, rng).is_err());
    let mut wrong_chain_body = body(p521_first_account, payout, CREDIT, 11)?;
    wrong_chain_body.genesis = genesis.previous_hash();
    let wrong_chain = Transaction::from_intent(SignedIntent::sign_p521(wrong_chain_body, &p521_first)?)?;
    assert!(ledger.check_transaction_basic(&wrong_chain, None, rng).is_err());

    let duplicate_block = prepare(vec![p521_in_tx.clone(), rejected.clone(), unpayable.clone()], rng)?;
    assert!(duplicate_block.transactions().is_empty());
    // The prior confirmations retain their original blocks. An abort-only ID keeps its first index.
    assert_eq!(duplicate_block.aborted_transaction_ids(), &[p521_in_tx.id(), rejected.id()]);
    verify_and_apply(&duplicate_block, rng)?;
    for view in [&ledger, &replay] {
        let store = view.vm.block_store();
        assert_eq!(store.find_block_hash(&p521_in_tx.id())?, Some(activation_block.hash()));
        assert_eq!(store.find_block_hash(&rejected.id())?, Some(next_block.hash()));
        assert_eq!(store.find_block_hash(&unpayable.id())?, Some(next_block.hash()));
    }

    for ledger in [&ledger, &replay] {
        assert_eq!(
            balance(ledger, ProgramID::credits(), &legacy_key)?,
            legacy_balance - 200 * CREDIT - fee(&p521_in_tx)? - fee(&pq_in_tx)?
        );
        let payout_key = Plaintext::from(Literal::from(legacy_recipient));
        assert_eq!(balance(ledger, ProgramID::credits(), &payout_key)?, 2 * CREDIT);
        assert_eq!(
            balance(ledger, ProgramID::credits(), &short_identity_key(p521_first_address)?)?,
            90 * CREDIT - fee(&p521_transfer)?
        );
        assert_eq!(
            balance(ledger, ProgramID::credits(), &short_identity_key(pq_first_address)?)?,
            90 * CREDIT - fee(&pq_transfer)?
        );
        assert_eq!(
            balance(ledger, ProgramID::credits(), &short_identity_key(p521_second_address)?)?,
            9 * CREDIT - fee(&p521_out)? - fee(&self_transfer)?
        );
        assert_eq!(
            balance(ledger, ProgramID::credits(), &short_identity_key(pq_second_address)?)?,
            9 * CREDIT - fee(&pq_out)? - fee(&rejected)?
        );
        assert_eq!(balance(ledger, ProgramID::credits(), &short_identity_key(unpayable_address)?)?, 0);
    }

    // Built-in transactions have no count limit of their own.
    let transfers = (100..165)
        .map(|salt| {
            Transaction::from_intent(SignedIntent::sign_p521(
                body(p521_first_account, p521_second_account, CREDIT, salt)?,
                &p521_first,
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    let many_builtins = prepare(transfers, rng)?;
    assert!(many_builtins.aborted_transaction_ids().is_empty());
    assert_eq!(many_builtins.transactions().len(), 65);
    assert!(many_builtins.transactions().iter().all(|transaction| !transaction.is_rejected()));
    verify_and_apply(&many_builtins, rng)?;

    // The proof switch uses the same committed roster on replay. Public credits stay available.
    use console::account::AccountSignature;
    use snarkvm_ledger_block::{ProofSwitchVote, ProofSystem, ProtocolVote};
    let vote = |action, nonce, salt, rng: &mut TestRng| -> Result<_> {
        let vote = ProofSwitchVote {
            network_id: CurrentNetwork::ID,
            system: ProofSystem::Varuna,
            action,
            nonce,
            expires: activation + 10,
        };
        let fields = vote.to_fields::<CurrentNetwork>()?;
        let entries = validators
            .iter()
            .map(|key| -> Result<_> {
                Ok((Identity::Old(Address::try_from(key)?), AccountSignature::Old(key.sign(&fields, rng)?)))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut request = body(legacy_signer, payout, 0, salt)?;
        request.action = IntentAction::ProtocolVote(Box::new(ProtocolVote::new(vote, entries)?));
        request.base_fee = request.minimum_base_fee()?;
        Transaction::from_intent(SignedIntent::sign_legacy(request, &private_key, rng)?)
    };
    let disable = prepare(vec![vote(1, 0, 166, rng)?], rng)?;
    assert_eq!(disable.transactions().num_accepted(), 1);
    verify_and_apply(&disable, rng)?;
    for chain in [&ledger, &replay] {
        assert!(!chain.vm.are_proofs_disabled_at(disable.height())?);
        assert!(chain.vm.are_proofs_disabled_at(disable.height() + 1)?);
    }
    let payment = Transaction::from_intent(SignedIntent::sign_p521(
        body(p521_first_account, p521_second_account, CREDIT, 167)?,
        &p521_first,
    )?)?;
    let stale = vote(1, 0, 168, rng)?;
    let enable = prepare(vec![payment.clone(), stale.clone(), vote(2, 1, 169, rng)?], rng)?;
    assert_eq!(enable.transactions().num_accepted(), 2);
    assert!(enable.transactions().get(&payment.id()).context("Missing payment")?.is_accepted());
    assert!(enable.transactions().get(&stale.id()).context("Missing stale vote")?.is_rejected());
    verify_and_apply(&enable, rng)?;
    for chain in [&ledger, &replay] {
        assert!(!chain.vm.are_proofs_disabled_at(enable.height() + 1)?);
    }

    #[cfg(feature = "rocks")]
    {
        drop(replay);
        let reopened = CurrentLedger::load(genesis, replay_storage)?;
        assert_eq!(reopened.latest_state_root(), ledger.latest_state_root());
        assert_eq!(reopened.get_program(credits)?, schema);
        assert_eq!(reopened.get_confirmed_transaction(rejected.id())?, *rejected_confirmed);
        assert_eq!(
            balance(&reopened, ProgramID::credits(), &short_identity_key(pq_second_address)?)?,
            9 * CREDIT - fee(&pq_out)? - fee(&rejected)?
        );
    }
    Ok(())
}

#[cfg(feature = "dev-network")]
#[test]
#[ignore = "slow"]
fn test_validator_registration_and_replay() -> Result<()> {
    use console::account::{IdentitySigningKey, MlDsa65SigningKey, ReceiveHash, ShortIdentity};
    use snarkvm_ledger_block::{Identity, IntentAction, IntentBody, SignedIntent};
    let rng = &mut TestRng::fixed(4055);
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let genesis = ledger.latest_block();
    let replay = CurrentLedger::load(genesis.clone(), StorageMode::new_test(None))?;
    let restart_store = crate::test_helpers::CurrentConsensusStore::open(StorageMode::new_test(None))?;
    let restart_vm = VM::from(restart_store.clone())?;
    restart_vm.add_next_block(&genesis)?;
    let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let advance = |transactions, rng: &mut TestRng| -> Result<_> {
        let block = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            transactions,
            ledger.latest_timestamp() + CurrentNetwork::BLOCK_TIME as i64,
            rng,
        )?;
        ledger.advance_to_next_block(&block)?;
        restart_vm.add_next_block(&block)?;
        replay.advance_to_next_block(&Block::from_bytes_le(&block.to_bytes_le()?)?)?;
        assert_eq!(ledger.latest_state_root(), replay.latest_state_root());
        Ok(block)
    };
    while ledger.latest_height() < height - 2 {
        advance(vec![], rng)?;
    }
    // The genesis validators use their own addresses for withdrawals.
    let old = &validators[1];
    let address = Address::try_from(old)?;
    let key = MlDsa65SigningKey::from_seed(&[71; 32]);
    let payout = MlDsa65SigningKey::from_seed(&[72; 32]);
    let receive_hash = ReceiveHash::from_digest([61; 64]);
    let validator = ShortIdentity::from_signer(IdentitySigningKey::MlDsa65(&key), receive_hash);
    let withdrawal = ShortIdentity::from_signer(IdentitySigningKey::MlDsa65(&payout), ReceiveHash::ZERO_TAG);
    let before = ledger.latest_committee()?;
    assert!(before.get_stake(address) > 0);
    advance(vec![], rng)?;

    // A deployed token and native credits have independent authorization paths.
    let program: Program<CurrentNetwork> = format!(
        "
        program public_asset.aleo;
        mapping balances:
            key as address.public;
            value as u128.public;
        function transfer_public:
            input r0 as address.public;
            input r1 as u128.public;
            async transfer_public r0 r1 self.caller into r2;
            output r2 as public_asset.aleo/transfer_public.future;
        finalize transfer_public:
            input r0 as address.public;
            input r1 as u128.public;
            input r2 as address.public;
            get balances[r2] into r3;
            sub r3 r1 into r4;
            set r4 into balances[r2];
            get.or_use balances[r0] 0u128 into r5;
            add r5 r1 into r6;
            set r6 into balances[r0];
        constructor:
            assert.eq edition 0u16;
            set 100u128 into balances[{address}];
    "
    )
    .parse()?;
    let deployment = ledger.vm.deploy(&private_key, &program, None, 0, None, rng)?;
    assert_eq!(advance(vec![deployment], rng)?.transactions().num_accepted(), 1);
    let sign = |action, legacy, salt, rng: &mut TestRng| -> Result<_> {
        let mut body = IntentBody {
            network: CurrentNetwork::ID,
            genesis: genesis.hash(),
            state_root: ledger.latest_state_root(),
            expires_at: height + 32,
            base_fee: 0,
            priority_fee: 0,
            salt: [salt; 32],
            signer: if legacy { Identity::Old(address) } else { Identity::New(validator) },
            action,
        };
        body.base_fee = body.minimum_base_fee()?;
        let signed = if legacy {
            SignedIntent::sign_legacy(body, old, rng)?
        } else {
            SignedIntent::sign_identity(body, IdentitySigningKey::MlDsa65(&key), receive_hash)?
        };
        Transaction::from_intent(signed)
    };
    let fund = sign(IntentAction::transfer_public(Identity::New(validator), 10_000_000), true, 1, rng)?;
    {
        assert_eq!(advance(vec![fund], rng)?.transactions().num_accepted(), 1);
        let pay = |recipient, amount, salt, rng: &mut TestRng| {
            sign(IntentAction::transfer_public(recipient, amount), false, salt, rng)
        };
        let old_destination = pay(Identity::Old(address), 1, 3, rng)?;
        ledger.check_transaction_basic(&old_destination, None, rng)?;
        let onward = pay(Identity::New(withdrawal), 1_000_000, 4, rng)?;
        let overspend = pay(Identity::New(withdrawal), 10_000_000, 5, rng)?;
        let fees = *onward.base_fee_amount()? + *overspend.base_fee_amount()?;
        let block = advance(vec![onward.clone(), overspend.clone()], rng)?;
        assert!(block.transactions().get(&onward.id()).context("Missing payment")?.is_accepted());
        assert!(block.transactions().get(&overspend.id()).context("Missing overspend")?.is_rejected());
        for chain in [&ledger, &replay] {
            let store = chain.vm.finalize_store();
            for (who, amount) in [(validator, 9_000_000 - fees), (withdrawal, 1_000_000)] {
                let key = Plaintext::from(Literal::Address(console::account::Identity::New(who)));
                assert_eq!(
                    store.get_value_confirmed(ProgramID::credits(), "account".parse()?, &key)?,
                    Some(format!("{amount}u64").parse()?)
                );
                assert!(store.get_value_confirmed(*program.id(), "balances".parse()?, &key)?.is_none());
            }
            assert_eq!(
                store.get_value_confirmed(
                    *program.id(),
                    "balances".parse()?,
                    &Plaintext::from(Literal::from(address))
                )?,
                Some("100u128".parse()?)
            );
        }
    }
    let stake =
        sign(IntentAction::transfer_public(Identity::New(validator), MIN_VALIDATOR_STAKE + 1_000_000), true, 6, rng)?;
    assert_eq!(advance(vec![stake], rng)?.transactions().num_accepted(), 1);
    let bond = sign(IntentAction::bond_validator(Identity::New(withdrawal), MIN_VALIDATOR_STAKE, 5), false, 7, rng)?;
    let registration = bond.clone();
    let member = console::account::Identity::New(validator);
    assert!(ledger.vm.transaction_store().get_transaction(&registration.id())?.is_none());
    assert_eq!(advance(vec![bond], rng)?.transactions().num_accepted(), 1);
    advance(vec![], rng)?;
    for chain in [&ledger, &replay] {
        let committee = chain.latest_committee()?;
        assert_eq!(committee.num_members(), before.num_members() + 1);
        assert!(committee.get_stake(address) >= before.get_stake(address));
        assert!(committee.get_stake(member) >= MIN_VALIDATOR_STAKE);
        assert_eq!(chain.get_bonded_amount(&member)?, committee.get_stake(member));
        assert_eq!(chain.vm.transaction_store().get_transaction(&registration.id())?.as_ref(), Some(&registration));
    }
    drop(restart_vm);
    let reopened = VM::from(restart_store)?;
    assert_eq!(reopened.transaction_store().get_transaction(&registration.id())?, Some(registration));
    Ok(())
}

#[cfg(feature = "dev-network")]
#[test]
fn test_identity_program_activation_and_replay() -> Result<()> {
    use console::account::{IdentitySigningKey, MlDsa65SigningKey, ReceiveHash, ShortIdentity};

    let rng = &mut TestRng::fixed(4054);
    let crate::test_helpers::TestEnv { ledger, private_key, .. } = crate::test_helpers::sample_test_env(rng);
    let replay = CurrentLedger::load(ledger.latest_block(), StorageMode::new_test(None))?;
    let activation = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let key = MlDsa65SigningKey::from_seed(&[42; 32]);
    let signer = IdentitySigningKey::MlDsa65(&key);
    let owner = ShortIdentity::from_signer(signer, ReceiveHash::from_digest([62; 64]));
    let message = Value::<CurrentNetwork>::from_str("37u64")?;
    let program = Program::<CurrentNetwork>::from_str(&format!(
        "
        program delivery_test.aleo;

        mapping balances:
            key as address.public;
            value as u64.public;

        function increment:
            input r0 as u64.public;
            add r0 1u64 into r1;
            output r1 as u64.public;

        constructor:
            assert.eq edition 0u16;
            assert.eq {owner} {owner};
            set {message} into balances[{owner}];
        "
    ))?;
    assert_eq!(program, Program::from_bytes_le(&program.to_bytes_le()?)?);
    let advance = |transactions, rng: &mut TestRng| -> Result<_> {
        let block = ledger.prepare_advance_to_next_beacon_block_with_timestamp(
            &private_key,
            vec![],
            vec![],
            transactions,
            ledger.latest_timestamp() + CurrentNetwork::BLOCK_TIME as i64,
            rng,
        )?;
        ledger.advance_to_next_block(&block)?;
        replay.advance_to_next_block(&Block::from_bytes_le(&block.to_bytes_le()?)?)?;
        assert_eq!(ledger.latest_state_root(), replay.latest_state_root());
        Ok(block)
    };
    while ledger.latest_height() < activation - 2 {
        advance(vec![], rng)?;
    }
    let tx = ledger.vm.deploy(&private_key, &program, None, 0, None, rng)?;
    let error = ledger.vm.check_transaction(&tx, None, rng).expect_err("Identity deployment before activation");
    assert!(error.to_string().contains("Identity literals are inactive"), "{error}");
    advance(vec![], rng)?;
    assert!(ledger.vm.check_transaction(&tx, None, rng).is_err());
    let tx = ledger.vm.deploy(&private_key, &program, None, 0, None, rng)?;
    ledger.vm.check_transaction(&tx, None, rng)?;
    let block = advance(vec![tx], rng)?;
    assert_eq!(block.height(), activation);
    assert_eq!(block.transactions().num_accepted(), 1);
    for chain in [&ledger, &replay] {
        let value = chain.vm.finalize_store().get_value_confirmed(
            *program.id(),
            "balances".parse()?,
            &Plaintext::from(Literal::Address(console::account::Identity::New(owner))),
        )?;
        assert_eq!(value.as_ref(), Some(&message));
    }

    Ok(())
}
