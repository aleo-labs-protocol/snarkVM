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
    program::{Entry, Identifier, Literal, Plaintext, ProgramID, Record, Value},
    types::{Field, U16},
};
use snarkvm_ledger_authority::Authority;
use snarkvm_ledger_block::{
    Block,
    ConfirmedTransaction,
    Execution,
    Header,
    InclusionRoot,
    Ratifications,
    Ratify,
    Rejected,
    Transaction,
};
use snarkvm_ledger_committee::{Committee, MIN_VALIDATOR_STAKE};
use snarkvm_ledger_narwhal::{BatchHeader, Data, Subdag, Transmission, TransmissionID};
use snarkvm_ledger_store::ConsensusStore;
use snarkvm_ledger_test_helpers::execution_transaction_with_flipped_root_kind;

use snarkvm_synthesizer::{
    process::{InclusionVersion, execution_cost_for_authorization},
    program::Program,
    vm::{TransactionCacheKey, VM},
};
use snarkvm_utilities::try_vm_runtime;

use anyhow::Context;
use indexmap::IndexMap;
use rand::seq::SliceRandom;
use std::sync::atomic::Ordering::SeqCst;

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
    let is_inclusion_v2 = InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(current_block_height)?;
    VM::<CurrentNetwork, LedgerType>::create_cache_key_with_stacks(
        transaction,
        &execution_stacks,
        consensus_version,
        is_inclusion_v2,
    )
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
    assert!(ledger.check_next_block(&block, rng).is_err());
    let error = ledger.check_block_subdag(block, &[]).unwrap_err();
    assert!(matches!(error, crate::CheckBlockError::NotQuorumBlock), "{error:?}");
}

/// Returns a copy of `block`, a quorum block, with `commitments_root` in its header and the block hash of
/// that header.
fn with_commitments_root(
    block: &Block<CurrentNetwork>,
    commitments_root: Option<CommitmentsRoot<CurrentNetwork>>,
) -> Result<Block<CurrentNetwork>> {
    with_finalize_and_commitments_roots(block, block.header().finalize_root(), commitments_root)
}

/// Returns a copy of `block`, a quorum block, with `finalize_root` and `commitments_root` in its header and
/// the block hash of that header.
fn with_finalize_and_commitments_roots(
    block: &Block<CurrentNetwork>,
    finalize_root: Field<CurrentNetwork>,
    commitments_root: Option<CommitmentsRoot<CurrentNetwork>>,
) -> Result<Block<CurrentNetwork>> {
    let Authority::Quorum(subdag) = block.authority() else { bail!("The block is not a quorum block") };
    let header = Header::from(
        block.header().previous_state_root(),
        block.header().transactions_root(),
        finalize_root,
        block.header().ratifications_root(),
        block.header().solutions_root(),
        block.header().subdag_root(),
        commitments_root,
        *block.header().metadata(),
    )?;
    Block::new_quorum(
        block.previous_hash(),
        header,
        subdag.clone(),
        block.ratifications().clone(),
        block.solutions().clone(),
        block.aborted_solution_ids().clone(),
        block.transactions().clone(),
        block.aborted_transaction_ids().clone(),
    )
}

/// Returns a transaction of `private_key` that creates one record.
fn sample_transfer_public_to_private(
    ledger: &CurrentLedger,
    private_key: &PrivateKey<CurrentNetwork>,
    rng: &mut TestRng,
) -> Transaction<CurrentNetwork> {
    let address = Address::try_from(private_key).unwrap();
    let inputs = [Value::from_str(&address.to_string()).unwrap(), Value::from_str("1_000_000u64").unwrap()];
    let locator = ("credits.aleo", "transfer_public_to_private");
    ledger.vm.execute(private_key, locator, inputs.into_iter(), None, 0, None, rng).unwrap()
}

#[test]
fn test_check_next_block_rejects_a_commitments_root() -> Result<()> {
    let rng = &mut TestRng::default();
    let mut builder = TestChainBuilder::<CurrentNetwork>::new()?;
    let ledger = builder.instantiate_ledger();

    // The next block is valid.
    let block = builder.generate_block(rng)?;
    ledger.check_next_block(&block, rng)?;

    // The copy with the block's own commitments root, none, is the block.
    assert_eq!(with_commitments_root(&block, block.header().commitments_root())?, block);

    // The copy with a version 2 header that differs only in its commitments root is rejected.
    let block_with_root = with_commitments_root(&block, Some(CommitmentsRoot::from(Field::from_u64(1))))?;
    assert_eq!(block_with_root.header().version(), 2);
    let error = ledger.check_next_block(&block_with_root, rng).unwrap_err();
    assert!(format!("{error:#}").contains("Commitments root is present in block 1"), "{error:#}");
    // The ledger rejects it before the VM checks the block.
    assert!(!format!("{error:#}").contains("VerificationFailed"), "{error:#}");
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

/// Ensures no header below `ConsensusVersion::V25` has a commitments root, and that each header from that
/// version on has the root of the record commitments tree after its block.
#[test]
fn test_header_has_the_commitments_root_from_v25() -> Result<()> {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let store = ledger.vm().block_store();
    assert_eq!(store.commitments_anchor_height(), Some(v25_height - 1));

    crate::test_helpers::advance_to_height(&ledger, &validators, v25_height - 1, rng);
    for height in 0..v25_height {
        let header = ledger.get_header(height)?;
        assert_eq!((header.commitments_root(), header.version()), (None, 1), "block {height}");
    }
    let root_below = store.current_commitments_root()?;

    // The block at V25 creates a record.
    let transaction = sample_transfer_public_to_private(&ledger, &private_key, rng);
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng)?;
    assert_eq!((block.height(), block.transactions().num_accepted()), (v25_height, 1));
    assert_eq!(block.header().version(), 2);
    let root = block.header().commitments_root().unwrap();
    assert_ne!(root, root_below);
    assert_eq!(root, store.commitments_root_after(v25_height, block.transactions())?);
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;
    assert_eq!(store.current_commitments_root()?, root);
    assert_eq!(ledger.get_header(v25_height)?.commitments_root(), Some(root));

    // The root after the block below V25 is the first anchor.
    assert_eq!(store.get_commitments_root(v25_height - 2)?, None);
    assert_eq!(store.get_commitments_root(v25_height - 1)?, Some(root_below));
    assert_eq!(store.get_commitments_root(v25_height)?, Some(root));

    // A block without record commitments repeats the root.
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![], rng)?;
    assert_eq!(block.header().commitments_root(), Some(root));
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;
    assert_eq!(store.current_commitments_root()?, root);
    Ok(())
}

/// Ensures a transaction for the last block below `ConsensusVersion::V25` proves inclusion V1 against a global
/// state root, and a transaction for a block from that version on proves inclusion V2 against a record
/// commitments root. The first `V25` block accepts the V1 transaction, and a V2 transaction that spends a record
/// from below `V25`, and keeps the kind of each root. The next block spends a record that the first `V25` block
/// created.
#[test]
fn test_inclusion_v2_in_blocks_from_v25() -> Result<()> {
    let rng = &mut TestRng::default();
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let funded_version = CurrentNetwork::CONSENSUS_VERSION(v25_height - 3)?;
    let crate::test_helpers::TestEnv { ledger, private_key, validators, view_key, address } =
        crate::test_helpers::sample_funded_test_env(funded_version, rng);
    assert_eq!(ledger.latest_height(), v25_height - 2);
    let store = ledger.vm().block_store();
    let transfer_private = |record: &Record<CurrentNetwork, Plaintext<CurrentNetwork>>, rng: &mut TestRng| {
        let inputs = [
            Value::Record(record.clone()),
            Value::from_str(&address.to_string()).unwrap(),
            Value::from_str("1u64").unwrap(),
        ];
        ledger.vm.execute(&private_key, ("credits.aleo", "transfer_private"), inputs.into_iter(), None, 0, None, rng)
    };
    let roots = |transaction: &Transaction<CurrentNetwork>| {
        (transaction.execution().unwrap().inclusion_root(), transaction.fee_transition().unwrap().inclusion_root())
    };
    let records = ledger.find_unspent_credits_records(&view_key)?.into_values().collect::<Vec<_>>();
    assert_eq!(records.len(), 2);

    // For the last block below `V25`, a transaction proves against a global state root.
    let v1_transfer = transfer_private(&records[0], rng)?;
    let (InclusionRoot::State(execution_root), InclusionRoot::State(fee_root)) = roots(&v1_transfer) else {
        bail!("Expected global state roots")
    };
    assert!(store.contains_state_root(&execution_root)? && store.contains_state_root(&fee_root)?);
    assert!(ledger.contains_transaction_roots(&v1_transfer)?);
    ledger.check_transaction_basic(&v1_transfer, None, rng)?;

    // For the first `V25` block, that transaction is valid with its global state roots, and a transaction proves
    // against the record commitments root after the block below.
    crate::test_helpers::advance_to_height(&ledger, &validators, v25_height - 1, rng);
    assert!(ledger.contains_transaction_roots(&v1_transfer)?);
    ledger.check_transaction_basic(&v1_transfer, None, rng)?;
    let root_below = store.current_commitments_root()?;
    let transfer = transfer_private(&records[1], rng)?;
    let anchor = InclusionRoot::Commitments(root_below);
    assert_eq!(roots(&transfer), (anchor, anchor));
    assert!(ledger.contains_transaction_roots(&transfer)?);
    ledger.check_transaction_basic(&transfer, None, rng)?;

    // The first `V25` block accepts the V1 transaction and the V2 transaction.
    let transactions = vec![v1_transfer.clone(), transfer.clone()];
    let block = prepare_quorum_block(&ledger, &validators, vec![], transactions.clone(), rng)?;
    assert_eq!(block.height(), v25_height);
    assert!(block.aborted_transaction_ids().is_empty());
    assert_eq!(block.transactions().num_accepted(), 2);
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;

    // The next block spends a record that the first `V25` block created, against the root after that block.
    let created = ledger.find_unspent_credits_records(&view_key)?;
    let (_, record) = created.iter().find(|(commitment, _)| transfer.commitments().any(|c| c == *commitment)).unwrap();
    let transfer = transfer_private(record, rng)?;
    let anchor = InclusionRoot::Commitments(store.current_commitments_root()?);
    assert_eq!(roots(&transfer), (anchor, anchor));
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transfer], rng)?;
    assert_eq!(block.transactions().num_accepted(), 1);
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;

    // The ledger returns the transactions of the first `V25` block with the kind of each root, also when it is
    // loaded again.
    #[cfg(feature = "rocks")]
    let ledger = {
        let genesis = ledger.get_block(0)?;
        let storage_mode = ledger.vm().block_store().storage_mode().clone();
        drop(ledger);
        CurrentLedger::load(genesis, storage_mode)?
    };
    let stored = ledger.get_block(v25_height)?;
    let stored = stored.transactions().iter().map(|confirmed| confirmed.transaction().clone()).collect::<Vec<_>>();
    assert_eq!(stored, transactions);
    assert_eq!(stored.iter().map(root_kinds).collect::<Vec<_>>(), [[false, false], [true, true]]);
    Ok(())
}

/// The error of a block whose transactions are not the transactions that speculation confirms.
const SPECULATION_ERROR: &str = "The transactions after speculation do not match the transactions in the block";

/// The three ways to flip the kind of a root of a transaction: in the execution, in the fee, and in both.
const KIND_FLIPS: [(bool, bool); 3] = [(true, false), (false, true), (true, true)];

/// Returns whether each root of `transaction` is a record commitments root: the root of the execution, and then
/// the root of the fee.
fn root_kinds(transaction: &Transaction<CurrentNetwork>) -> Vec<bool> {
    transaction.inclusion_roots().map(|root| root.is_commitments()).collect()
}

/// Returns `block`, a quorum block, with `replacement` in place of the transaction that has its ID, and with the
/// subdag of `subdag_block`, which must certify `replacement`. An accepted execution holds `replacement`. A rejected
/// execution holds the execution of `replacement`, whose fee must be the fee of the block.
fn with_transaction_and_subdag(
    block: &Block<CurrentNetwork>,
    replacement: &Transaction<CurrentNetwork>,
    subdag_block: &Block<CurrentNetwork>,
) -> Result<Block<CurrentNetwork>> {
    let Authority::Quorum(subdag) = subdag_block.authority() else { bail!("The block is not a quorum block") };
    let Transaction::Execute(_, _, execution, Some(fee)) = replacement else {
        bail!("Expected an execution with a fee")
    };
    let transactions = block
        .transactions()
        .iter()
        .map(|confirmed| match confirmed {
            _ if confirmed.to_unconfirmed_transaction_id()? != replacement.id() => Ok(confirmed.clone()),
            ConfirmedTransaction::AcceptedExecute(index, _, finalize) => {
                ConfirmedTransaction::accepted_execute(*index, replacement.clone(), finalize.clone())
            }
            ConfirmedTransaction::RejectedExecute(index, fee_transaction, _, finalize) => {
                ensure!(*fee_transaction == Transaction::from_fee(fee.clone())?, "Expected the fee of the block");
                let rejected = Rejected::new_execution((**execution).clone());
                ConfirmedTransaction::rejected_execute(*index, fee_transaction.clone(), rejected, finalize.clone())
            }
            _ => bail!("Expected an execution"),
        })
        .collect::<Result<snarkvm_ledger_block::Transactions<_>>>()?;
    let header = Header::from(
        block.header().previous_state_root(),
        transactions.to_transactions_root()?,
        block.header().finalize_root(),
        block.header().ratifications_root(),
        block.header().solutions_root(),
        subdag_block.header().subdag_root(),
        block.header().commitments_root(),
        *block.header().metadata(),
    )?;
    Block::new_quorum(
        block.previous_hash(),
        header,
        subdag.clone(),
        block.ratifications().clone(),
        block.solutions().clone(),
        block.aborted_solution_ids().clone(),
        transactions,
        block.aborted_transaction_ids().clone(),
    )
}

/// Ensures blocks keep the kind of each inclusion root across `ConsensusVersion::V25`. The copy of a transaction with
/// a root as the other kind has the same ID: the ledger rejects it, and speculation aborts it. A ledger that is loaded
/// again returns the same blocks, and a second ledger reaches the same verdicts.
#[test]
fn test_inclusion_v2_root_kind_in_blocks() -> Result<()> {
    let rng = &mut TestRng::default();
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let funded_version = CurrentNetwork::CONSENSUS_VERSION(v25_height - 3)?;
    let crate::test_helpers::TestEnv { ledger, private_key, validators, view_key, address } =
        crate::test_helpers::sample_funded_test_env(funded_version, rng);
    assert_eq!(ledger.latest_height(), v25_height - 2);
    let execute = |function: &str, inputs: Vec<Value<CurrentNetwork>>, rng: &mut TestRng| {
        ledger.vm.execute(&private_key, ("credits.aleo", function), inputs.into_iter(), None, 0, None, rng)
    };
    let recipient = Value::from_str(&address.to_string())?;
    let public_inputs = vec![recipient.clone(), Value::from_str("1u64")?];
    let records = ledger.find_unspent_credits_records(&view_key)?.into_values().collect::<Vec<_>>();
    let private_inputs = |index: usize| {
        Ok::<_, Error>(vec![Value::Record(records[index].clone()), recipient.clone(), Value::from_str("1u64")?])
    };

    // For the last block below `V25`, the prover returns global state roots. The block aborts the copy of a
    // transaction with record commitments roots.
    let public_transfer = execute("transfer_public", public_inputs.clone(), rng)?;
    assert_eq!(root_kinds(&public_transfer), [false, false]);
    ledger.check_transaction_basic(&public_transfer, None, rng)?;
    let early = execution_transaction_with_flipped_root_kind(&public_transfer, true, true);
    assert!(!ledger.contains_transaction_roots(&early)?);
    assert!(ledger.check_transaction_basic(&early, None, rng).is_err());
    // Two transactions that stay in the memory pool until the first `V25` block: a record spend and a public
    // transfer. Each pays the base fee of `V25`, because the block that includes it sets the price.
    let execute_at_v25_price = |function: &str, inputs: Vec<Value<CurrentNetwork>>, rng: &mut TestRng| {
        let authorization = ledger.vm.authorize(&private_key, "credits.aleo", function, inputs, rng)?;
        let (base_fee, _) =
            execution_cost_for_authorization(ledger.vm.process(), &authorization, ConsensusVersion::V25)?;
        let execution_id = authorization.to_execution_id()?;
        let fee = ledger.vm.authorize_fee_public(&private_key, base_fee, 0, execution_id, rng)?;
        ledger.vm.execute_authorization(authorization, Some(fee), None, rng)
    };
    let v1_spend = execute_at_v25_price("transfer_private", private_inputs(1)?, rng)?;
    let v1_public_transfer = execute_at_v25_price("transfer_public", public_inputs.clone(), rng)?;
    for transaction in [&v1_spend, &v1_public_transfer] {
        assert_eq!(root_kinds(transaction), [false, false]);
        ledger.check_transaction_basic(transaction, None, rng)?;
    }
    // The finalize of a public transfer of more than the balance fails, so a block rejects its execution.
    let overdraft_inputs = vec![recipient.clone(), Value::from_str("2_000_000_000_000u64")?];
    let overdraft_below = execute("transfer_public", overdraft_inputs.clone(), rng)?;
    let prepare = |transactions: Vec<Transaction<CurrentNetwork>>, timestamp: i64, rng: &mut TestRng| {
        crate::test_helpers::prepare_quorum_block_at(&ledger, &validators, vec![], transactions, timestamp, rng)
    };
    let timestamp = time::OffsetDateTime::now_utc().unix_timestamp();
    let block_below = prepare(vec![early.clone(), overdraft_below.clone()], timestamp, rng)?;
    assert_eq!(block_below.height(), v25_height - 1);
    assert_eq!((block_below.transactions().num_accepted(), block_below.transactions().num_rejected()), (0, 1));
    assert_eq!(block_below.aborted_transaction_ids(), &vec![early.id()]);
    ledger.check_next_block(&block_below, rng)?;

    // The same block is not valid with a record commitments root in its rejected execution, and with a subdag that
    // certifies that copy: speculation aborts the copy. The block that is built from that subdag aborts it too.
    let early_overdraft = execution_transaction_with_flipped_root_kind(&overdraft_below, true, false);
    assert_eq!(root_kinds(&early_overdraft), [true, false]);
    assert!(ledger.check_transaction_basic(&early_overdraft, None, rng).is_err());
    let block_of_copy = prepare(vec![early.clone(), early_overdraft.clone()], timestamp, rng)?;
    assert_eq!(block_of_copy.transactions().len(), 0);
    assert_eq!(block_of_copy.aborted_transaction_ids(), &vec![early.id(), early_overdraft.id()]);
    ledger.check_next_block(&block_of_copy, rng)?;
    let invalid_block_below = with_transaction_and_subdag(&block_below, &early_overdraft, &block_of_copy)?;
    let error = ledger.check_next_block(&invalid_block_below, rng).unwrap_err();
    assert!(format!("{error:#}").contains(SPECULATION_ERROR), "{error:#}");
    assert_eq!(with_transaction_and_subdag(&block_below, &overdraft_below, &block_below)?, block_below);
    ledger.advance_to_next_block(&block_below)?;

    // For the first `V25` block, the prover returns record commitments roots: for a record spend, for a public
    // transfer, and for a public transfer of more than the balance, whose finalize fails.
    let spend = execute("transfer_private", private_inputs(0)?, rng)?;
    let transfer = execute("transfer_public", public_inputs, rng)?;
    let overdraft = execute("transfer_public", overdraft_inputs, rng)?;
    for transaction in [&spend, &transfer, &overdraft] {
        assert_eq!(root_kinds(transaction), [true, true]);
        assert!(ledger.contains_transaction_roots(transaction)?);
        ledger.check_transaction_basic(transaction, None, rng)?;
    }
    // The public transfer and the record spend from below `V25` are valid with their global state roots.
    for transaction in [&v1_public_transfer, &v1_spend] {
        assert!(ledger.contains_transaction_roots(transaction)?);
        ledger.check_transaction_basic(transaction, None, rng)?;
    }

    let candidates =
        vec![spend.clone(), transfer.clone(), v1_public_transfer.clone(), overdraft.clone(), v1_spend.clone()];

    // The ledger rejects each copy with a root as the other kind, and a block that is built from the copies aborts
    // them. A block holds each transaction ID once, so it is built from one copy of each transaction.
    let timestamp = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut blocks_of_copies = Vec::with_capacity(KIND_FLIPS.len());
    for (in_execution, in_fee) in KIND_FLIPS {
        let copies = candidates
            .iter()
            .map(|transaction| execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee))
            .collect::<Vec<_>>();
        for copy in &copies {
            assert!(!ledger.contains_transaction_roots(copy)?);
            assert!(ledger.check_transaction_basic(copy, None, rng).is_err());
        }
        let block = prepare(copies.clone(), timestamp, rng)?;
        assert_eq!(block.height(), v25_height);
        assert_eq!(block.transactions().len(), 0);
        assert_eq!(block.aborted_transaction_ids(), &copies.iter().map(Transaction::id).collect::<Vec<_>>());
        ledger.check_next_block(&block, rng)?;
        blocks_of_copies.push(block);
    }

    // The first `V25` block accepts the transactions with the roots of their provers, and rejects the execution of
    // the overdraft.
    let block = prepare(candidates.clone(), timestamp, rng)?;
    assert_eq!(block.height(), v25_height);
    assert_eq!((block.transactions().num_accepted(), block.transactions().num_rejected()), (4, 1));
    assert!(block.aborted_transaction_ids().is_empty());
    ledger.check_next_block(&block, rng)?;

    // The same block with a copy in place of its transaction, and with a subdag that certifies the copy, is not
    // valid.
    let mut invalid_blocks = Vec::new();
    for (index, transaction) in [(0, &spend), (1, &transfer), (2, &v1_public_transfer), (4, &v1_spend)] {
        assert_eq!(candidates[index].id(), transaction.id());
        for (in_execution, in_fee) in KIND_FLIPS {
            let copy = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
            let mut candidates = candidates.clone();
            candidates[index] = copy.clone();
            let block_of_copy = prepare(candidates, timestamp, rng)?;
            assert_eq!(block_of_copy.aborted_transaction_ids(), &vec![copy.id()]);

            let invalid = with_transaction_and_subdag(&block, &copy, &block_of_copy)?;
            let error = ledger.check_next_block(&invalid, rng).unwrap_err();
            assert!(format!("{error:#}").contains("Invalid transaction found in the transactions list"), "{error:#}");
            invalid_blocks.push(invalid);
        }
        assert_eq!(with_transaction_and_subdag(&block, transaction, &block)?, block);
    }

    ledger.advance_to_next_block(&block)?;
    // The copy of a transaction in the ledger has the ID of that transaction.
    let error = ledger
        .check_transaction_basic(&execution_transaction_with_flipped_root_kind(&spend, true, true), None, rng)
        .unwrap_err();
    assert!(error.to_string().contains("already exists in the ledger"), "{error}");
    crate::test_helpers::advance_to_height(&ledger, &validators, v25_height + 1, rng);

    let tip = ledger.latest_height();
    let blocks = (0..=tip).map(|height| ledger.get_block(height)).collect::<Result<Vec<_>>>()?;
    let unconfirmed = blocks[v25_height as usize]
        .transactions()
        .iter()
        .map(|confirmed| confirmed.to_unconfirmed_transaction())
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(unconfirmed, candidates);
    let kinds = unconfirmed.iter().map(root_kinds).collect::<Vec<_>>();
    assert_eq!(kinds, [[true, true], [true, true], [false, false], [true, true], [false, false]]);

    // The ledger returns the same blocks when it is loaded again.
    #[cfg(feature = "rocks")]
    let ledger = {
        let storage_mode = ledger.vm().block_store().storage_mode().clone();
        drop(ledger);
        CurrentLedger::load(blocks[0].clone(), storage_mode)?
    };
    let stored = (0..=tip).map(|height| ledger.get_block(height)).collect::<Result<Vec<_>>>()?;
    assert_eq!(stored, blocks);
    for (stored, block) in stored.iter().zip_eq(&blocks) {
        assert_eq!(stored.to_bytes_le()?, block.to_bytes_le()?);
    }

    // A second ledger verifies the stored blocks from the last block below `V25` on, and reaches the same verdicts on
    // the other blocks.
    let other = CurrentLedger::load(stored[0].clone(), StorageMode::new_test(None))?;
    for block in &stored[1..] {
        if block.height() == v25_height - 1 {
            let error = other.check_next_block(&invalid_block_below, rng).unwrap_err();
            assert!(format!("{error:#}").contains(SPECULATION_ERROR), "{error:#}");
        }
        if block.height() == v25_height {
            for block_of_copies in &blocks_of_copies {
                other.check_next_block(block_of_copies, rng)?;
            }
            for invalid in &invalid_blocks {
                let error = other.check_next_block(invalid, rng).unwrap_err();
                assert!(
                    format!("{error:#}").contains("Invalid transaction found in the transactions list"),
                    "{error:#}"
                );
            }
        }
        if block.height() >= v25_height - 1 {
            other.check_next_block(block, rng)?;
        }
        other.advance_to_next_block(block)?;
    }
    assert_eq!(other.latest_hash(), ledger.latest_hash());
    Ok(())
}

/// Ensures the kind of a root alone selects the inclusion version, also when the store holds the field element of
/// the root as a root of both kinds. The copy of a transaction with a root as the other kind then passes the lookup
/// of its roots, and the proof check rejects it: a proof of inclusion V1 does not verify as a proof of inclusion V2,
/// and the reverse. The test writes each root to the map of the other kind in RocksDB.
#[cfg(feature = "rocks")]
#[test]
fn test_inclusion_root_of_both_kinds_selects_the_inclusion_version_by_its_kind() -> Result<()> {
    use snarkvm_ledger_store::{
        BlockStorage,
        helpers::{Map, rocksdb::BlockDB},
    };

    let rng = &mut TestRng::default();
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let funded_version = CurrentNetwork::CONSENSUS_VERSION(v25_height - 3)?;
    let crate::test_helpers::TestEnv { ledger, private_key, validators, view_key, address } =
        crate::test_helpers::sample_funded_test_env(funded_version, rng);
    assert_eq!(ledger.latest_height(), v25_height - 2);
    let spend = |records: &[Record<CurrentNetwork, Plaintext<CurrentNetwork>>], rng: &mut TestRng| {
        let inputs = [
            Value::Record(records[0].clone()),
            Value::from_str(&address.to_string()).unwrap(),
            Value::from_str("1u64").unwrap(),
        ];
        let locator = ("credits.aleo", "transfer_private");
        ledger.vm.execute(&private_key, locator, inputs.into_iter(), Some(records[1].clone()), 0, None, rng)
    };

    // A record spend with a private fee, proven with inclusion V1 for the last block below `V25`.
    let records = ledger.find_unspent_credits_records(&view_key)?;
    assert_eq!(records.len(), 2);
    let v1_spend = spend(&records.values().cloned().collect::<Vec<_>>(), rng)?;
    // The last block below `V25` creates two records.
    let mints = (0..2).map(|_| sample_transfer_public_to_private(&ledger, &private_key, rng)).collect::<Vec<_>>();
    let block = prepare_quorum_block(&ledger, &validators, vec![], mints, rng)?;
    assert_eq!((block.height(), block.transactions().num_accepted()), (v25_height - 1, 2));
    ledger.advance_to_next_block(&block)?;
    // A record spend with a private fee, proven with inclusion V2 for the first `V25` block.
    let minted = ledger.find_unspent_credits_records(&view_key)?;
    let minted = minted.into_iter().filter(|(commitment, _)| !records.contains_key(commitment));
    let v2_spend = spend(&minted.map(|(_, record)| record).collect::<Vec<_>>(), rng)?;

    let roots = |transaction: &Transaction<CurrentNetwork>| {
        (transaction.execution().unwrap().inclusion_root(), transaction.fee_transition().unwrap().inclusion_root())
    };
    let (InclusionRoot::State(state_root), InclusionRoot::State(fee_state_root)) = roots(&v1_spend) else {
        bail!("Expected global state roots")
    };
    let (InclusionRoot::Commitments(anchor), InclusionRoot::Commitments(fee_anchor)) = roots(&v2_spend) else {
        bail!("Expected record commitments roots")
    };
    assert_eq!((state_root, anchor), (fee_state_root, fee_anchor));
    for transaction in [&v1_spend, &v2_spend] {
        assert!(transaction.fee_transition().unwrap().is_fee_private());
        ledger.check_transaction_basic(transaction, None, rng)?;
    }

    // The store holds the field element of each root as a root of its kind alone.
    let state_root_as_anchor = CommitmentsRoot::<CurrentNetwork>::from(*state_root);
    let anchor_as_state_root = <CurrentNetwork as Network>::StateRoot::from(*anchor);
    let store = ledger.vm().block_store();
    assert!(store.contains_state_root(&state_root)? && store.contains_commitments_root(&anchor)?);
    assert!(
        !store.contains_commitments_root(&state_root_as_anchor)?
            && !store.contains_state_root(&anchor_as_state_root)?
    );
    let copies = [&v1_spend, &v2_spend].map(|transaction| {
        KIND_FLIPS.map(|(in_execution, in_fee)| {
            (execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee), in_fee)
        })
    });
    for (copy, _) in copies.iter().flatten() {
        assert!(!ledger.contains_transaction_roots(copy)?);
        assert!(ledger.check_transaction_basic(copy, None, rng).is_err());
    }

    // Write each root to the map of the other kind.
    let storage = BlockDB::<CurrentNetwork>::open(store.storage_mode().clone())?;
    let height = ledger.latest_height();
    storage.reverse_commitments_root_map().insert(state_root_as_anchor, height)?;
    storage.reverse_state_root_map().insert(anchor_as_state_root, height)?;
    assert!(
        store.contains_commitments_root(&state_root_as_anchor)? && store.contains_state_root(&anchor_as_state_root)?
    );

    // Each copy passes the lookup of its roots, and the root check if its proofs are taken as verified. The proof
    // check rejects it, for the fee first, and a block aborts it.
    for (copy, in_fee) in copies.iter().flatten() {
        assert!(ledger.contains_transaction_roots(copy)?);
        ledger.vm().check_fee(copy, None, true)?;
        let error = ledger.check_transaction_basic(copy, None, rng).unwrap_err();
        let side = if *in_fee { "Fee" } else { "Execution" };
        assert!(format!("{error:#}").contains(&format!("{side} is invalid - Failed to verify proof")), "{error:#}");
    }
    for copies in &copies {
        let (copy, _) = &copies[2];
        let block = prepare_quorum_block(&ledger, &validators, vec![], vec![copy.clone()], rng)?;
        assert_eq!(block.transactions().len(), 0);
        assert_eq!(block.aborted_transaction_ids(), &vec![copy.id()]);
    }
    // The transactions stay valid.
    for transaction in [&v1_spend, &v2_spend] {
        ledger.check_transaction_basic(transaction, None, rng)?;
    }

    // Without the two map entries, the first `V25` block accepts the transactions.
    storage.reverse_commitments_root_map().remove(&state_root_as_anchor)?;
    storage.reverse_state_root_map().remove(&anchor_as_state_root)?;
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![v1_spend, v2_spend], rng)?;
    assert_eq!((block.height(), block.transactions().num_accepted()), (v25_height, 2));
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;
    Ok(())
}

/// Ensures `check_next_block` rejects a block below `ConsensusVersion::V25` whose header has a commitments
/// root, and a block from that version on whose header has none, or another root than the root of the
/// record commitments tree after the block. The block store also rejects the other root.
#[test]
fn test_check_next_block_checks_the_commitments_root_from_v25() -> Result<()> {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, private_key, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let store = ledger.vm().block_store();

    // The block below V25 is valid without a root, and rejected with the root of the tree after it.
    crate::test_helpers::advance_to_height(&ledger, &validators, v25_height - 2, rng);
    let transaction = sample_transfer_public_to_private(&ledger, &private_key, rng);
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng)?;
    assert_eq!((block.height(), block.header().commitments_root()), (v25_height - 1, None));
    ledger.check_next_block(&block, rng)?;
    let root = store.commitments_root_after(block.height(), block.transactions())?;
    let error = ledger.check_next_block(&with_commitments_root(&block, Some(root))?, rng).unwrap_err();
    let expected = format!("Commitments root is present in block {}", v25_height - 1);
    assert!(format!("{error:#}").contains(&expected), "{error:#}");
    // The ledger rejects it before the VM checks the block.
    assert!(!format!("{error:#}").contains("VerificationFailed"), "{error:#}");
    // A caller that skips the check cannot store the block.
    let error = ledger.advance_to_next_block(&with_commitments_root(&block, Some(root))?).unwrap_err();
    assert!(format!("{error:#}").contains(&expected), "{error:#}");
    assert_eq!((ledger.latest_height(), store.max_height()), (v25_height - 2, Some(v25_height - 2)));
    ledger.advance_to_next_block(&block)?;

    for height in [v25_height, v25_height + 1] {
        let root_below = store.current_commitments_root()?;
        let transaction = sample_transfer_public_to_private(&ledger, &private_key, rng);
        let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng)?;
        assert_eq!((block.height(), block.transactions().num_accepted()), (height, 1));
        let root = block.header().commitments_root().unwrap();
        assert_ne!(root, root_below);
        ledger.check_next_block(&block, rng)?;

        let error = ledger.check_next_block(&with_commitments_root(&block, None)?, rng).unwrap_err();
        let expected = format!("Commitments root is missing in block {height}");
        assert!(format!("{error:#}").contains(&expected), "{error:#}");
        // The ledger rejects it before the VM checks the block.
        assert!(!format!("{error:#}").contains("VerificationFailed"), "{error:#}");
        // A caller that skips the check cannot store the block.
        let error = ledger.advance_to_next_block(&with_commitments_root(&block, None)?).unwrap_err();
        assert!(format!("{error:#}").contains(&expected), "{error:#}");
        assert_eq!((ledger.latest_height(), store.max_height()), (height - 1, Some(height - 1)));

        // The root of the tree before the block, and a root of no tree.
        for wrong_root in [root_below, CommitmentsRoot::from(Field::from_u64(1))] {
            let wrong = with_commitments_root(&block, Some(wrong_root))?;
            let error = ledger.check_next_block(&wrong, rng).unwrap_err();
            let expected = format!("Commitments root is incorrect in block {height}");
            assert!(format!("{error:#}").contains(&expected), "{error:#}");
            // The ledger rejects it with the error of the VM's check of the header.
            assert!(format!("{error:#}").contains("VerificationFailed"), "{error:#}");
            // The ledger rejects it before the VM checks the block: the VM compares the finalize root, which
            // only speculation gives, before the commitments root.
            let wrong_finalize_root = block.header().finalize_root() + Field::from_u64(1);
            let both_wrong = with_finalize_and_commitments_roots(&block, wrong_finalize_root, Some(wrong_root))?;
            let error = ledger.check_next_block(&both_wrong, rng).unwrap_err();
            assert!(format!("{error:#}").contains(&expected), "{error:#}");
            assert!(format!("{error:#}").contains("VerificationFailed"), "{error:#}");
            let right_root = with_finalize_and_commitments_roots(&block, wrong_finalize_root, Some(root))?;
            let error = ledger.check_next_block(&right_root, rng).unwrap_err();
            let wrong_finalize = format!("Finalize root is incorrect in block {height}");
            assert!(format!("{error:#}").contains(&wrong_finalize), "{error:#}");
            // A caller that skips the check cannot store the block.
            let error = ledger.advance_to_next_block(&wrong).unwrap_err();
            let expected = "is not the root of the record commitments tree after the block";
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert_eq!(ledger.latest_height(), height - 1);
            assert_eq!(store.current_commitments_root()?, root_below);
            assert_eq!(store.max_height(), Some(height - 1));
        }

        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        assert_eq!(store.current_commitments_root()?, root);
    }
    Ok(())
}

/// Ensures the headers keep their commitments roots when the ledger is loaded again, and that the next
/// block has the root that follows them.
#[cfg(feature = "rocks")]
#[test]
fn test_headers_keep_their_commitments_roots_after_a_reload() -> Result<()> {
    let rng = &mut TestRng::default();
    let (validators, genesis) = crate::test_helpers::sample_genesis_committee();
    let private_key = validators[0];
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let storage_mode = StorageMode::new_test(None);

    let ledger = CurrentLedger::load(genesis.clone(), storage_mode.clone())?;
    crate::test_helpers::advance_to_height(&ledger, &validators, v25_height - 1, rng);
    for _ in 0..2 {
        let transaction = sample_transfer_public_to_private(&ledger, &private_key, rng);
        let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng)?;
        ledger.advance_to_next_block(&block)?;
    }
    let tip = v25_height + 1;
    let headers = (0..=tip).map(|height| ledger.get_header(height)).collect::<Result<Vec<_>>>()?;
    let root = ledger.vm().block_store().current_commitments_root()?;
    assert_eq!(headers[tip as usize].commitments_root(), Some(root));
    assert_ne!(headers[tip as usize - 1].commitments_root(), Some(root));
    drop(ledger);

    let ledger = CurrentLedger::load(genesis, storage_mode)?;
    assert_eq!(ledger.latest_height(), tip);
    let reloaded = (0..=tip).map(|height| ledger.get_header(height)).collect::<Result<Vec<_>>>()?;
    assert_eq!(reloaded, headers);
    let store = ledger.vm().block_store();
    assert_eq!(store.current_commitments_root()?, root);

    let transaction = sample_transfer_public_to_private(&ledger, &private_key, rng);
    let block = prepare_quorum_block(&ledger, &validators, vec![], vec![transaction], rng)?;
    ledger.check_next_block(&block, rng)?;
    ledger.advance_to_next_block(&block)?;
    let next_root = store.current_commitments_root()?;
    assert_ne!(next_root, root);
    assert_eq!(block.header().commitments_root(), Some(next_root));
    Ok(())
}

/// Ensures a ledger whose store holds maps of another anchor height builds the record commitments tree
/// again by itself, and then checks, prepares, and adds a block from `ConsensusVersion::V25` on.
///
/// The test runs itself as two child processes over one store. The first writes blocks with the default
/// test heights. The second starts `ConsensusVersion::V25`, and every version after it, one block later,
/// so the store's root maps do not match its anchor height, and the tree opens behind.
#[cfg(feature = "rocks")]
#[test]
fn test_behind_commitments_tree_from_v25() -> Result<()> {
    use std::{env, path::PathBuf, process::Command};

    const ROLE: &str = "BEHIND_COMMITMENTS_TREE_TEST_ROLE";
    const DIRECTORY: &str = "BEHIND_COMMITMENTS_TREE_TEST_DIRECTORY";
    const HEIGHTS: &str = "CONSENSUS_VERSION_HEIGHTS";

    let default_v25_height = TEST_CONSENSUS_VERSION_HEIGHTS[ConsensusVersion::V25 as usize - 1].1;
    let tip = default_v25_height + 2;

    if let Ok(role) = env::var(ROLE) {
        let rng = &mut TestRng::default();
        let directory = PathBuf::from(env::var(DIRECTORY)?);
        let block_file = directory.join("block");
        let (validators, genesis) = crate::test_helpers::sample_genesis_committee();
        let ledger = CurrentLedger::load(genesis, StorageMode::Custom(directory.join("ledger"), None))?;
        let store = ledger.vm().block_store();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let prepare = |rng: &mut TestRng| prepare_quorum_block(&ledger, &validators, vec![], vec![], rng);

        if role == "write" {
            assert_eq!(v25_height, default_v25_height);
            crate::test_helpers::advance_to_height(&ledger, &validators, tip, rng);
            let block = prepare(rng)?;
            ledger.check_next_block(&block, rng)?;
            std::fs::write(block_file, block.to_bytes_le()?)?;
            return Ok(());
        }

        // The anchor height follows the heights of this process, and the store's maps do not match it, so
        // the ledger builds the tree.
        assert_eq!(v25_height, default_v25_height + 1);
        assert_eq!(store.commitments_anchor_height(), Some(default_v25_height));
        assert_eq!(ledger.latest_height(), tip);
        assert!(ledger.commitments_build.thread.lock().is_some());

        // The check waits for the build, if it still runs.
        let block = Block::<CurrentNetwork>::from_bytes_le(&std::fs::read(block_file)?)?;
        assert_eq!(block.height(), tip + 1);
        ledger.check_next_block(&block, rng)?;
        assert!(store.commitments_progress()?.ready);
        assert_eq!(prepare(rng)?.header().commitments_root(), block.header().commitments_root());
        ledger.advance_to_next_block(&block)?;
        assert_eq!(block.header().commitments_root(), Some(store.current_commitments_root()?));
        return Ok(());
    }

    let StorageMode::Test(Some(directory)) = StorageMode::new_test(None) else {
        unreachable!("`StorageMode::new_test` returns a test mode with a directory")
    };
    let later_heights = TEST_CONSENSUS_VERSION_HEIGHTS
        .iter()
        .map(|(version, height)| (height + u32::from(*version >= ConsensusVersion::V25)).to_string())
        .collect::<Vec<_>>()
        .join(",");
    for (role, heights) in [("write", None), ("read", Some(&later_heights))] {
        let mut command = Command::new(env::current_exe()?);
        command.args(["tests::test_behind_commitments_tree_from_v25", "--exact"]);
        command.env(ROLE, role).env(DIRECTORY, directory.path());
        match heights {
            Some(heights) => command.env(HEIGHTS, heights),
            None => command.env_remove(HEIGHTS),
        };
        let output = command.output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{role} failed: {stdout}");
        // A test name that matches nothing also exits successfully.
        assert!(stdout.contains("1 passed"), "{role} ran no test: {stdout}");
    }
    Ok(())
}

/// Ensures the upgrade leaf index of a block store is its number of record commitments up to the inclusion
/// upgrade height, and that a store below that height fails with `CommitmentsTreeError::NoBlockAtUpgradeHeight`.
#[test]
fn test_upgrade_leaf_index_from_block_store() -> Result<()> {
    use crate::query::Query;
    use snarkvm_ledger_store::CommitmentsTreeError;

    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
    let store = ledger.vm().block_store();
    let height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT()?;
    assert!(height > 0);

    crate::test_helpers::advance_to_height(&ledger, &validators, height - 1, rng);
    let error = Query::upgrade_leaf_index_from_block_store(store).unwrap_err();
    assert!(
        matches!(error, CommitmentsTreeError::NoBlockAtUpgradeHeight { height: found } if found == height),
        "{error:?}"
    );

    crate::test_helpers::advance_to_height(&ledger, &validators, height, rng);
    let upgrade_leaf_index = Query::upgrade_leaf_index_from_block_store(store)?;
    assert_eq!(Some(u64::from(upgrade_leaf_index)), store.get_commitment_count(height)?);
    Ok(())
}

/// Ensures a ledger over a store whose record commitments tree is ready starts no thread to build it.
#[test]
fn test_ready_commitments_tree_starts_no_thread() -> Result<()> {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
    let build = &ledger.commitments_build;
    assert!(build.thread.lock().is_none());
    assert_eq!(*build.signal.state.lock(), crate::CommitmentsBuildState::Idle);
    assert!(build.signal.ready.load(SeqCst));
    assert!(ledger.vm().block_store().commitments_progress()?.ready);

    crate::test_helpers::advance_to_height(&ledger, &validators, 2, rng);
    assert!(build.thread.lock().is_none());
    assert_eq!(build.signal.waits.load(SeqCst), 0);

    // A ledger that has not seen the tree ready, and has no thread, asks the store.
    build.signal.ready.store(false, SeqCst);
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    assert_eq!(ledger.next_height_without_commitments_tree(None)?, None);
    ledger.wait_for_commitments_tree(v25_height)?;
    assert!(build.signal.ready.load(SeqCst));
    assert_eq!(build.signal.waits.load(SeqCst), 0);
    Ok(())
}

/// Ensures [`Ledger::stop_commitments_build`] changes nothing on a ledger that started no thread, also when
/// it is called twice: the ledger advances, and a wait still reads the state of the tree from the store.
#[test]
fn test_stop_without_a_commitments_build_changes_nothing() -> Result<()> {
    let rng = &mut TestRng::default();
    let crate::test_helpers::TestEnv { ledger, validators, .. } = crate::test_helpers::sample_test_env(rng);
    let build = &ledger.commitments_build;
    for _ in 0..2 {
        ledger.stop_commitments_build();
        assert!(build.thread.lock().is_none());
        assert_eq!(*build.signal.state.lock(), crate::CommitmentsBuildState::Idle);
        assert!(build.signal.ready.load(SeqCst));
    }
    crate::test_helpers::advance_to_height(&ledger, &validators, 2, rng);

    build.signal.ready.store(false, SeqCst);
    ledger.wait_for_commitments_tree(CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?)?;
    assert!(build.signal.ready.load(SeqCst));
    assert_eq!(build.signal.waits.load(SeqCst), 0);
    Ok(())
}

/// Tests of the thread that builds the record commitments tree, and of the functions that wait for it.
/// Only a store that holds blocks opens with the tree behind, so the tests use RocksDB.
#[cfg(feature = "rocks")]
mod commitments_build {
    use super::*;
    use crate::{CheckBlockError, CommitmentsBuildError, CommitmentsBuildGate, CommitmentsBuildState};

    use snarkvm_ledger_store::{
        BlockMetadataKey,
        BlockStorage,
        CommitmentsTreeError,
        CommitmentsTreeProgress,
        aleo_ledger_dir,
        helpers::{Map, MapRead, rocksdb::BlockDB},
    };

    use std::{sync::Arc, thread, time::Instant};

    /// A chain in a RocksDB store: what a test needs to load its ledger again, and to add its blocks to
    /// another ledger.
    struct Chain {
        storage_mode: StorageMode,
        genesis: Block<CurrentNetwork>,
        validators: Vec<PrivateKey<CurrentNetwork>>,
        /// The blocks above genesis.
        blocks: Vec<Block<CurrentNetwork>>,
    }

    /// The root of the record commitments tree of a ledger's store, its number of leaves, and its progress.
    type Snapshot = (CommitmentsRoot<CurrentNetwork>, Option<u64>, CommitmentsTreeProgress);

    /// The first height at which a block of the test chain accepts the transaction of [`prepare_block`].
    const FIRST_RECORD_HEIGHT: u32 = 12;

    /// Returns the next block of `ledger`, with a transaction that creates a record if `with_record`. The
    /// block must be at [`FIRST_RECORD_HEIGHT`] or above.
    fn prepare_block(
        ledger: &CurrentLedger,
        validators: &[PrivateKey<CurrentNetwork>],
        with_record: bool,
        rng: &mut TestRng,
    ) -> Result<Block<CurrentNetwork>> {
        let transactions = match with_record {
            true => vec![sample_transfer_public_to_private(ledger, &validators[0], rng)],
            false => vec![],
        };
        let block = prepare_quorum_block(ledger, validators, vec![], transactions, rng)?;
        assert_eq!(block.transactions().num_accepted(), usize::from(with_record));
        Ok(block)
    }

    /// Adds blocks to `ledger` up to `tip`, and records them in `chain`. The blocks at `record_heights`
    /// each create a record.
    fn extend(ledger: &CurrentLedger, chain: &mut Chain, tip: u32, record_heights: &[u32], rng: &mut TestRng) {
        while ledger.latest_height() < tip {
            let with_record = record_heights.contains(&(ledger.latest_height() + 1));
            let block = prepare_block(ledger, &chain.validators, with_record, rng).unwrap();
            ledger.advance_to_next_block(&block).unwrap();
            chain.blocks.push(block);
        }
    }

    /// Returns a new ledger in RocksDB, with blocks up to `tip`, and its chain. Inserts write the maps of
    /// its record commitments tree.
    fn sample_chain(tip: u32, record_heights: &[u32], rng: &mut TestRng) -> (CurrentLedger, Chain) {
        let (validators, genesis) = crate::test_helpers::sample_genesis_committee();
        let storage_mode = StorageMode::new_test(None);
        let ledger = CurrentLedger::load(genesis.clone(), storage_mode.clone()).unwrap();
        assert!(ledger.commitments_build.thread.lock().is_none());
        let mut chain = Chain { storage_mode, genesis, validators, blocks: Vec::new() };
        extend(&ledger, &mut chain, tip, record_heights, rng);
        (ledger, chain)
    }

    /// Returns a new ledger in another RocksDB store, to which the genesis block of `chain` and `blocks`
    /// were added. Inserts write the maps of its record commitments tree.
    fn inserted_ledger(chain: &Chain, blocks: &[Block<CurrentNetwork>]) -> CurrentLedger {
        let ledger = CurrentLedger::load(chain.genesis.clone(), StorageMode::new_test(None)).unwrap();
        for block in blocks {
            ledger.advance_to_next_block(block).unwrap();
        }
        ledger
    }

    /// Returns the snapshot of the record commitments tree of `ledger`, which is ready.
    fn snapshot(ledger: &CurrentLedger) -> Snapshot {
        let store = ledger.vm().block_store();
        let progress = store.commitments_progress().unwrap();
        let leaves = store.get_commitment_count(progress.tip_height.unwrap()).unwrap();
        (store.current_commitments_root().unwrap(), leaves, progress)
    }

    /// Returns the progress of the record commitments tree of `ledger`.
    fn progress(ledger: &CurrentLedger) -> CommitmentsTreeProgress {
        ledger.vm().block_store().commitments_progress().unwrap()
    }

    /// Removes the watermark of the record commitments tree from the store of `chain`, which is closed.
    fn remove_watermark(chain: &Chain) {
        let storage = BlockDB::<CurrentNetwork>::open(chain.storage_mode.clone()).unwrap();
        storage.block_metadata_map().remove(&BlockMetadataKey::CommitmentsTree).unwrap();
    }

    /// Returns the watermark of the record commitments tree in the store of `chain`, which is closed, and the
    /// numbers of entries of its count map and of its leaf map.
    fn stored_maps(chain: &Chain) -> (Option<Vec<u8>>, usize, usize) {
        let storage = BlockDB::<CurrentNetwork>::open(chain.storage_mode.clone()).unwrap();
        let watermark = storage.block_metadata_map().get_confirmed(&BlockMetadataKey::CommitmentsTree).unwrap();
        let watermark = watermark.map(|watermark| watermark.into_owned());
        (watermark, storage.commitment_count_map().len_confirmed(), storage.commitment_leaf_map().len_confirmed())
    }

    /// Closes `ledger`, removes the watermark of its record commitments tree, and loads the ledger again.
    /// Its tree opens behind, as in a store that an earlier version wrote, and its steps clear the maps and
    /// build them from every block. With `hold`, the build waits at the returned gate.
    fn reload_behind(
        ledger: CurrentLedger,
        chain: &Chain,
        hold: bool,
    ) -> (CurrentLedger, Option<Arc<CommitmentsBuildGate>>) {
        drop(ledger);
        remove_watermark(chain);
        let gate = hold.then(CommitmentsBuildGate::hold_next_build);
        let ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()).unwrap();
        assert!(ledger.commitments_build.thread.lock().is_some());
        if hold {
            // The thread holds `running` from before the load returns.
            assert!(ledger.commitments_build.signal.running.try_read().is_none());
            assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Running);
            assert!(!progress(&ledger).ready);
        }
        (ledger, gate)
    }

    /// Waits until the thread that builds the record commitments tree of `ledger` ends.
    fn wait_for_build(ledger: &CurrentLedger) {
        drop(ledger.commitments_build.signal.running.read());
    }

    /// Waits until `condition` holds.
    fn wait_until(condition: impl Fn() -> bool) {
        let timer = Instant::now();
        while !condition() {
            assert!(timer.elapsed().as_secs() < 120, "The condition does not hold after 120 s");
            thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Returns the number of waits for the build of `ledger` that have begun.
    fn waits(ledger: &CurrentLedger) -> usize {
        ledger.commitments_build.signal.waits.load(SeqCst)
    }

    /// Runs `call` on another thread, and returns its result. Fails as soon as a wait for the build of
    /// `ledger` begins, so a call that waits for a build that a test holds does not hang the test.
    fn without_wait<T: Send + 'static>(ledger: &CurrentLedger, call: impl FnOnce() -> T + Send + 'static) -> T {
        let before = waits(ledger);
        let call = thread::spawn(call);
        wait_until(|| call.is_finished() || waits(ledger) > before);
        assert_eq!(waits(ledger), before, "The call waits for the build of the record commitments tree");
        call.join().unwrap()
    }

    /// Checks and adds blocks to `ledger` up to `tip`, as [`extend`] adds them, on another thread. Fails as
    /// soon as one of its calls waits for the build of `ledger`.
    fn extend_without_wait(ledger: &CurrentLedger, chain: &mut Chain, tip: u32, record_heights: &[u32]) {
        let blocks = without_wait(ledger, {
            let (ledger, validators) = (ledger.clone(), chain.validators.clone());
            let record_heights = record_heights.to_vec();
            move || {
                let rng = &mut TestRng::default();
                let mut blocks = Vec::new();
                while ledger.latest_height() < tip {
                    let with_record = record_heights.contains(&(ledger.latest_height() + 1));
                    let block = prepare_block(&ledger, &validators, with_record, rng).unwrap();
                    ledger.check_next_block(&block, rng).unwrap();
                    ledger.advance_to_next_block(&block).unwrap();
                    blocks.push(block);
                }
                blocks
            }
        });
        chain.blocks.extend(blocks);
    }

    /// Ensures a ledger loaded over a store whose record commitments tree is behind builds the tree without
    /// a call from outside, to the root, the number of leaves, and the watermark that inserts gave it, and
    /// that the next load starts no thread.
    #[test]
    fn test_load_builds_a_behind_commitments_tree() -> Result<()> {
        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let tip = v25_height + 1;
        let record_heights = [FIRST_RECORD_HEIGHT, v25_height - 1, v25_height, tip];
        let (ledger, chain) = sample_chain(tip, &record_heights, rng);
        let expected = snapshot(&ledger);
        let ready = CommitmentsTreeProgress { ready: true, watermark_height: Some(tip), tip_height: Some(tip) };
        assert_eq!(expected.2, ready);
        let genesis_leaves = ledger.vm().block_store().get_commitment_count(0)?.unwrap();
        assert_eq!(expected.1, Some(genesis_leaves + 4));

        let (ledger, _) = reload_behind(ledger, &chain, false);
        wait_for_build(&ledger);
        assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Idle);
        assert!(ledger.commitments_build.signal.ready.load(SeqCst));
        assert_eq!(snapshot(&ledger), expected);

        // The ledger checks and adds the next block, without a wait.
        let block = prepare_block(&ledger, &chain.validators, true, rng)?;
        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        let store = ledger.vm().block_store();
        assert_eq!(block.header().commitments_root(), Some(store.current_commitments_root()?));
        assert_eq!(waits(&ledger), 0);
        let expected = snapshot(&ledger);

        // The tree is ready at the next load.
        drop(ledger);
        let ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone())?;
        assert!(ledger.commitments_build.thread.lock().is_none());
        assert_eq!(snapshot(&ledger), expected);
        Ok(())
    }

    /// Ensures a load that fails its integrity checks starts no thread, and leaves the watermark and the
    /// maps of a behind tree as they were, and that an unchecked load starts the thread.
    #[test]
    fn test_failed_load_does_not_start_the_commitments_build() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = 4;
        let (ledger, chain) = sample_chain(tip, &[], rng);
        drop(ledger);
        remove_watermark(&chain);
        let before = stored_maps(&chain);
        assert_eq!((before.0.as_ref(), before.1), (None, tip as usize + 1));

        // The store holds another genesis block than the one of the load.
        let store = ConsensusStore::<CurrentNetwork, LedgerType>::open(StorageMode::new_test(None))?;
        let other_genesis = VM::from(store)?.genesis_beacon(&PrivateKey::new(rng)?, rng)?;
        let gate = CommitmentsBuildGate::hold_next_build();
        let error = CurrentLedger::load(other_genesis, chain.storage_mode.clone()).err().unwrap();
        assert!(error.to_string().contains("Incorrect genesis block"), "{error}");

        // A thread takes the gate when it starts.
        assert!(crate::COMMITMENTS_BUILD_GATE.with(|next| next.borrow_mut().take()).is_some());
        assert_eq!(gate.started.load(SeqCst), 0);
        assert_eq!(stored_maps(&chain), before);
        // The load failed after it had built the ledger, whose drop cached the block tree. The record
        // commitments tree is behind, and has no file.
        let files = cache_files(&chain);
        assert!(files[0].exists() && !files[1].exists());

        let ledger = CurrentLedger::load_unchecked(chain.genesis.clone(), chain.storage_mode.clone())?;
        assert!(ledger.commitments_build.thread.lock().is_some());
        wait_for_build(&ledger);
        assert!(progress(&ledger).ready);
        Ok(())
    }

    /// Ensures a load that fails after it has built the ledger, as with another genesis block, leaves the
    /// cache files of both trees: the drop of that ledger writes them, for the state that the load opened.
    /// The watermark stays, and the next load, with the genesis block of the store, takes both trees from
    /// the files and is ready.
    #[test]
    fn test_failed_load_after_the_ledger_is_built_writes_the_tree_cache_files() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = FIRST_RECORD_HEIGHT;
        let (ledger, chain) = sample_chain(tip, &[tip], rng);
        let expected = snapshot(&ledger);
        drop(ledger);
        let watermark = stored_watermark(&chain);
        assert!(watermark.is_some());

        // The store holds another genesis block than the one of the load. The load opens the store, which
        // takes both trees from their files and removes the files, and fails after that.
        let files = cache_files(&chain);
        assert!(files.iter().all(|file| file.exists()));
        let store = ConsensusStore::<CurrentNetwork, LedgerType>::open(StorageMode::new_test(None))?;
        let other_genesis = VM::from(store)?.genesis_beacon(&PrivateKey::new(rng)?, rng)?;
        let (ledger, logged) = with_logs(|| CurrentLedger::load(other_genesis, chain.storage_mode.clone()));
        let error = ledger.err().expect("The load must fail on the genesis block").to_string();
        assert!(error.contains("Incorrect genesis block"), "{error}");
        assert!(logged.contains(BLOCK_TREE_CACHED) && logged.contains(COMMITMENTS_TREE_CACHED), "{logged}");

        // The drop of the ledger that the load built wrote both files again.
        assert!(files.iter().all(|file| file.exists()));
        assert_eq!(stored_watermark(&chain), watermark);

        // They are the files of the state that the load opened: the next load uses both.
        let (ledger, logged) = with_logs(|| CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()));
        let ledger = ledger?;
        assert!(logged.contains(BLOCK_TREE_CACHED) && !logged.contains(BLOCK_TREE_CACHE_FAILED), "{logged}");
        assert!(logged.contains(COMMITMENTS_TREE_CACHED) && !logged.contains(COMMITMENTS_TREE_REBUILT), "{logged}");
        assert!(files.iter().all(|file| !file.exists()));
        assert!(ledger.commitments_build.thread.lock().is_none());
        assert!(progress(&ledger).ready);
        assert_eq!(snapshot(&ledger), expected);
        Ok(())
    }

    /// Ensures a drop of the ledger stops the thread between two steps and joins it, and that the next load
    /// goes on from the watermark, to the tree that inserts gave.
    #[test]
    fn test_drop_stops_the_commitments_build_and_a_reload_resumes_it() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = FIRST_RECORD_HEIGHT + 2;
        let (ledger, chain) = sample_chain(tip, &[FIRST_RECORD_HEIGHT, tip], rng);
        let expected = snapshot(&ledger);

        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let gate = gate.unwrap();
        assert_eq!(progress(&ledger).watermark_height, None);
        // The steps clear the maps, then write a few heights each.
        while progress(&ledger).watermark_height.is_none_or(|height| height < 4) {
            gate.run(1);
        }
        let stopped_at = progress(&ledger);
        assert!(!stopped_at.ready);
        assert!(stopped_at.watermark_height.is_some_and(|height| height < tip));
        let steps = gate.started.load(SeqCst);
        // The thread does not pause after a step that cleared entries or moved the watermark.
        assert!(steps >= 3);
        assert_eq!(gate.pauses.load(SeqCst), 0);

        // The drop returns once the thread has ended, however long the thread takes to stop.
        let signal = ledger.commitments_build.signal.clone();
        gate.stop_millis.store(500, SeqCst);
        drop(ledger);
        assert!(gate.stopped.load(SeqCst));
        assert_eq!(Arc::strong_count(&signal), 1);
        assert_eq!(*signal.state.lock(), CommitmentsBuildState::Stopped);
        assert!(!signal.ready.load(SeqCst));
        assert_eq!(gate.started.load(SeqCst), steps);

        // The next load goes on from the watermark.
        let gate = CommitmentsBuildGate::hold_next_build();
        let ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone())?;
        assert!(ledger.commitments_build.thread.lock().is_some());
        assert_eq!(progress(&ledger), stopped_at);
        gate.run(1);
        assert!(progress(&ledger).watermark_height > stopped_at.watermark_height);

        // A drop beside the steps that run waits for the step in progress.
        let signal = ledger.commitments_build.signal.clone();
        gate.open();
        drop(ledger);
        assert_eq!(Arc::strong_count(&signal), 1);
        // The step in progress made the tree ready, or the thread stopped after it.
        let stopped = *signal.state.lock() == CommitmentsBuildState::Stopped;
        assert!(stopped || *signal.state.lock() == CommitmentsBuildState::Idle);
        assert_ne!(signal.ready.load(SeqCst), stopped);
        let ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone())?;
        wait_for_build(&ledger);
        assert_eq!(snapshot(&ledger), expected);
        Ok(())
    }

    /// Ensures [`Ledger::stop_commitments_build`] stops the thread while functions that wait for the build
    /// each hold a clone of the ledger. The waits end with an error that says the build was stopped, and a
    /// later call returns that error without a wait. The ledger does not advance, and the watermark stays.
    /// The next load goes on from the watermark, and the same block passes once the tree is ready.
    #[test]
    fn test_stop_ends_the_commitments_build_and_its_waits() -> Result<()> {
        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let (ledger, chain) = sample_chain(v25_height - 1, &[FIRST_RECORD_HEIGHT], rng);
        let expected = snapshot(&ledger);
        let block = prepare_block(&ledger, &chain.validators, true, rng)?;
        assert_eq!(block.height(), v25_height);

        // The thread is held between two steps, with the watermark below the latest block.
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let gate = gate.unwrap();
        while progress(&ledger).watermark_height.is_none_or(|height| height < 4) {
            gate.run(1);
        }
        let stopped_at = progress(&ledger);
        assert!(stopped_at.watermark_height.is_some_and(|height| height < v25_height - 1));
        let steps = gate.started.load(SeqCst);

        // The check, the preparation, and the advance of the first block of V25 wait, each with a clone of
        // the ledger.
        let check = thread::spawn({
            let (ledger, block) = (ledger.clone(), block.clone());
            move || ledger.check_next_block(&block, &mut TestRng::default())
        });
        let prepare = thread::spawn({
            let (ledger, validators) = (ledger.clone(), chain.validators.clone());
            move || prepare_block(&ledger, &validators, false, &mut TestRng::default()).map(|_| ())
        });
        let advance = thread::spawn({
            let (ledger, block) = (ledger.clone(), block.clone());
            move || ledger.advance_to_next_block(&block)
        });
        let waiters = [check, prepare, advance];
        wait_until(|| waits(&ledger) == 3 || waiters.iter().any(|waiter| waiter.is_finished()));
        assert!(waiters.iter().all(|waiter| !waiter.is_finished()));
        assert!(!ledger.commitments_build.signal.stop.load(SeqCst));

        // The stop returns once the thread has ended, with the gate closed.
        ledger.stop_commitments_build();
        assert!(gate.stopped.load(SeqCst));
        assert!(ledger.commitments_build.signal.running.try_read().is_some());
        assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Stopped);
        assert!(!ledger.commitments_build.signal.ready.load(SeqCst));

        // The waits end with the error of a stopped build, which is not the error of a build that failed
        // or that no thread runs.
        let no_root = format!("This node cannot compute the commitments root of block {v25_height}");
        let check_error = |error: anyhow::Error| {
            assert_eq!(error.to_string(), no_root);
            let stopped = format!("{no_root}: The build of the record commitments tree was stopped");
            assert_eq!(format!("{error:#}"), stopped);
            // The error keeps its type and its cause, and is no fault of the block.
            let Some(typed) = error.downcast_ref::<CheckBlockError<CurrentNetwork>>() else {
                panic!("The error lost its type: {error:#}")
            };
            assert!(!typed.is_block_fault());
            assert!(matches!(
                typed,
                CheckBlockError::CommitmentsTreeUnavailable { height, cause: CommitmentsBuildError::Stopped }
                    if *height == v25_height
            ));
        };
        for waiter in waiters {
            check_error(waiter.join().unwrap().unwrap_err());
        }

        // A call after the stop returns the error without a wait.
        let later = without_wait(&ledger, {
            let (ledger, block, validators) = (ledger.clone(), block.clone(), chain.validators.clone());
            move || {
                let rng = &mut TestRng::default();
                [
                    ledger.check_next_block(&block, rng).unwrap_err(),
                    prepare_block(&ledger, &validators, false, rng).unwrap_err(),
                    ledger.advance_to_next_block(&block).unwrap_err(),
                ]
            }
        });
        later.into_iter().for_each(check_error);
        assert_eq!(waits(&ledger), 3);

        // The thread ran no step after the stop, and the ledger did not advance.
        assert_eq!(gate.started.load(SeqCst), steps);
        assert_eq!(progress(&ledger), stopped_at);
        assert_eq!(ledger.latest_height(), v25_height - 1);

        // The drop after the stop has no thread to join.
        let signal = ledger.commitments_build.signal.clone();
        drop(ledger);
        assert_eq!(Arc::strong_count(&signal), 1);

        // The next load goes on from the watermark, and the block passes once the tree is ready.
        let gate = CommitmentsBuildGate::hold_next_build();
        let ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone())?;
        assert!(ledger.commitments_build.thread.lock().is_some());
        assert_eq!(progress(&ledger), stopped_at);
        gate.run(1);
        assert!(progress(&ledger).watermark_height > stopped_at.watermark_height);
        gate.open();
        wait_for_build(&ledger);
        assert_eq!(snapshot(&ledger), expected);
        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        assert_eq!((ledger.latest_height(), waits(&ledger)), (v25_height, 0));
        Ok(())
    }

    /// Ensures each of two concurrent stops returns only once the thread has ended, and that a stopped
    /// build leaves the rest of the ledger as it is: the ledger checks and adds blocks below
    /// `ConsensusVersion::V25` without a wait, its drop caches the block tree, and the next load builds
    /// the tree with those blocks.
    #[test]
    fn test_stopped_commitments_build_leaves_the_ledger_below_v25_as_it_is() -> Result<()> {
        let rng = &mut TestRng::default();
        let first = FIRST_RECORD_HEIGHT;
        let (ledger, mut chain) = sample_chain(first, &[first], rng);
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let gate = gate.unwrap();
        gate.run(2);
        let stopped_at = progress(&ledger);
        assert!(!stopped_at.ready);

        // The thread takes 500 ms to stop, and neither stop returns before it has.
        gate.stop_millis.store(500, SeqCst);
        let other = thread::spawn({
            let (ledger, gate) = (ledger.clone(), gate.clone());
            move || {
                ledger.stop_commitments_build();
                gate.stopped.load(SeqCst)
            }
        });
        wait_until(|| ledger.commitments_build.signal.stop.load(SeqCst));
        ledger.stop_commitments_build();
        assert!(gate.stopped.load(SeqCst));
        assert!(other.join().unwrap());
        ledger.stop_commitments_build();
        assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Stopped);
        assert_eq!(progress(&ledger), stopped_at);

        // Below V25 no block needs the tree, and no step follows the latest block.
        extend_without_wait(&ledger, &mut chain, first + 2, &[first + 1]);
        assert_eq!(waits(&ledger), 0);
        let after = CommitmentsTreeProgress { tip_height: Some(first + 2), ..stopped_at };
        assert_eq!(progress(&ledger), after);
        assert_eq!(gate.started.load(SeqCst), 2);

        // The load removed the cache file of the block tree, and the drop writes it.
        let block_tree = aleo_ledger_dir(CurrentNetwork::ID, &chain.storage_mode).join("block_tree");
        assert!(!block_tree.exists());
        let signal = ledger.commitments_build.signal.clone();
        drop(ledger);
        assert_eq!(Arc::strong_count(&signal), 1);
        assert!(block_tree.exists());

        // The next load builds the tree, with the blocks that the ledger added after the stop.
        let ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone())?;
        assert!(ledger.commitments_build.thread.lock().is_some());
        wait_for_build(&ledger);
        let reference = inserted_ledger(&chain, &chain.blocks);
        assert_eq!(snapshot(&ledger), snapshot(&reference));
        Ok(())
    }

    /// Ensures a stop after the thread has made the record commitments tree ready changes nothing, also
    /// when it is called twice: the ledger checks and adds the first block of `ConsensusVersion::V25`.
    #[test]
    fn test_stop_after_the_commitments_build_changes_nothing() -> Result<()> {
        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let (ledger, chain) = sample_chain(v25_height - 1, &[FIRST_RECORD_HEIGHT], rng);
        let expected = snapshot(&ledger);

        let (ledger, _) = reload_behind(ledger, &chain, false);
        wait_for_build(&ledger);
        for _ in 0..2 {
            ledger.stop_commitments_build();
            assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Idle);
            assert!(ledger.commitments_build.signal.ready.load(SeqCst));
            assert_eq!(snapshot(&ledger), expected);
        }

        let block = prepare_block(&ledger, &chain.validators, true, rng)?;
        ledger.check_next_block(&block, rng)?;
        ledger.advance_to_next_block(&block)?;
        let store = ledger.vm().block_store();
        assert_eq!(block.header().commitments_root(), Some(store.current_commitments_root()?));
        assert_eq!((ledger.latest_height(), waits(&ledger)), (v25_height, 0));
        Ok(())
    }

    /// Ensures a ledger whose record commitments tree is behind adds the last block below
    /// `ConsensusVersion::V25` without a wait, and that the check, the preparation, and the advance of
    /// the first block of that version wait for the build, and succeed once the tree is ready. No function
    /// holds `advance_lock` while it waits: a writer takes the lock beside the waiting readers, and readers
    /// take it beside the waiting advance.
    #[test]
    fn test_blocks_from_v25_wait_for_the_commitments_build() -> Result<()> {
        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let (ledger, mut chain) = sample_chain(v25_height - 2, &[FIRST_RECORD_HEIGHT], rng);

        // The block below V25 needs no root, so nothing waits for the tree.
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        extend_without_wait(&ledger, &mut chain, v25_height - 1, &[v25_height - 1]);
        assert_eq!((ledger.latest_height(), waits(&ledger)), (v25_height - 1, 0));
        assert!(!progress(&ledger).ready);

        // A ledger whose tree is ready prepares the block at V25.
        let reference = inserted_ledger(&chain, &chain.blocks);
        let root_below = reference.vm().block_store().current_commitments_root()?;
        let block = prepare_block(&reference, &chain.validators, true, rng)?;
        let root = block.header().commitments_root().unwrap();
        assert_eq!(block.height(), v25_height);
        assert_ne!(root, root_below);

        // The check and the preparation wait. The subDAG check needs no root, and does not.
        let check = thread::spawn({
            let (ledger, block) = (ledger.clone(), block.clone());
            move || ledger.check_next_block(&block, &mut TestRng::default())
        });
        let prepare = thread::spawn({
            let (ledger, validators) = (ledger.clone(), chain.validators.clone());
            move || prepare_block(&ledger, &validators, false, &mut TestRng::default())
        });
        let prepare_beacon = thread::spawn({
            let (ledger, private_key) = (ledger.clone(), chain.validators[0]);
            move || {
                let rng = &mut TestRng::default();
                let block = ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng);
                block.map_err(|error| error.into_anyhow())
            }
        });
        let finished = || check.is_finished() || prepare.is_finished() || prepare_beacon.is_finished();
        wait_until(|| waits(&ledger) == 3 || finished());
        assert!(!finished());
        // A wait begins after its function has released `advance_lock`, so a writer can take the lock.
        assert!(ledger.advance_lock.try_write().is_some(), "A wait for the build holds advance_lock");
        ledger.check_block_subdag(block.clone(), &[]).map_err(|error| error.into_anyhow())?;
        assert_eq!(waits(&ledger), 3);

        // They succeed once the tree is ready.
        gate.unwrap().open();
        check.join().unwrap()?;
        let prepared = prepare.join().unwrap()?;
        let prepared_beacon = prepare_beacon.join().unwrap()?;
        assert!(progress(&ledger).ready);
        assert_eq!(prepared.header().commitments_root(), Some(root_below));
        assert_eq!(prepared_beacon.header().commitments_root(), Some(root_below));
        assert_eq!(ledger.latest_height(), v25_height - 1);

        // The advance waits too, and the store checks the root of the block it adds.
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let advance = thread::spawn({
            let (ledger, block) = (ledger.clone(), block.clone());
            move || ledger.advance_to_next_block(&block)
        });
        wait_until(|| waits(&ledger) == 1 || advance.is_finished());
        assert!(!advance.is_finished());
        // The advance waits without `advance_lock`, so the calls that read the lock go on.
        assert!(ledger.advance_lock.try_read().is_some(), "The wait of an advance holds advance_lock");
        ledger.check_block_subdag(block.clone(), &[]).map_err(|error| error.into_anyhow())?;
        let error = ledger.check_next_block(chain.blocks.last().unwrap(), rng).unwrap_err();
        assert!(format!("{error:#}").contains("BlockAlreadyExists"), "{error:#}");
        assert_eq!((ledger.latest_height(), waits(&ledger)), (v25_height - 1, 1));
        gate.unwrap().open();
        advance.join().unwrap()?;
        assert_eq!(ledger.latest_height(), v25_height);
        assert_eq!(ledger.vm().block_store().current_commitments_root()?, root);
        assert_eq!(ledger.get_header(v25_height)?.commitments_root(), Some(root));
        Ok(())
    }

    /// Ensures a block that is not the next block of the ledger does not wait for the build of the record
    /// commitments tree: the content check and the advance reject it at once, with the errors of a ledger
    /// whose tree is ready.
    #[test]
    fn test_block_at_another_height_does_not_wait_for_the_commitments_build() -> Result<()> {
        /// Returns the errors of `ledger` for `above` and `stale`, which are not its next block, `next`.
        fn errors(
            ledger: &CurrentLedger,
            next: &Block<CurrentNetwork>,
            above: &Block<CurrentNetwork>,
            stale: &Block<CurrentNetwork>,
        ) -> Vec<String> {
            let rng = &mut TestRng::default();
            let pending = ledger.check_block_subdag(next.clone(), &[]).unwrap();
            let pending = ledger.check_block_subdag(above.clone(), &[pending]).unwrap();
            vec![
                format!("{:#}", ledger.check_next_block(above, rng).unwrap_err()),
                format!("{:#}", ledger.check_next_block(stale, rng).unwrap_err()),
                format!("{:?}", ledger.check_block_content(pending, rng).unwrap_err()),
                format!("{:#}", ledger.advance_to_next_block(above).unwrap_err()),
                format!("{:#}", ledger.advance_to_next_block(stale).unwrap_err()),
            ]
        }

        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let (ledger, chain) = sample_chain(v25_height - 1, &[FIRST_RECORD_HEIGHT], rng);
        let stale = chain.blocks.last().unwrap().clone();

        // A ledger whose tree is ready prepares the block at V25, and the block above it.
        let reference = inserted_ledger(&chain, &chain.blocks);
        let next = prepare_block(&reference, &chain.validators, false, rng)?;
        reference.advance_to_next_block(&next)?;
        let above = prepare_block(&reference, &chain.validators, false, rng)?;
        assert_eq!((stale.height(), next.height(), above.height()), (v25_height - 1, v25_height, v25_height + 1));

        // The errors of a ledger at the same block whose tree is ready.
        let ready = inserted_ledger(&chain, &chain.blocks);
        let expected = errors(&ready, &next, &above, &stale);
        let invalid_height = format!("InvalidHeight {{ expected: {v25_height}, actual: {} }}", v25_height + 1);
        assert!(expected[0].contains(&invalid_height), "{}", expected[0]);
        assert!(expected[1].contains("BlockAlreadyExists"), "{}", expected[1]);
        assert_eq!(expected[2], invalid_height);
        for error in &expected[3..] {
            assert!(error.contains("The given block is not the direct successor of the latest block"), "{error}");
        }

        // The tree is behind and the thread is held, and the errors are the same.
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let found = without_wait(&ledger, {
            let (ledger, next, above, stale) = (ledger.clone(), next.clone(), above, stale);
            move || errors(&ledger, &next, &above, &stale)
        });
        assert_eq!(found, expected);
        assert_eq!((ledger.latest_height(), waits(&ledger)), (v25_height - 1, 0));
        assert!(!progress(&ledger).ready);

        gate.unwrap().open();
        ledger.check_next_block(&next, rng)?;
        ledger.advance_to_next_block(&next)?;
        Ok(())
    }

    /// Ensures a ledger below the last block before `ConsensusVersion::V25` checks, prepares, and adds
    /// blocks without a wait while the thread builds the record commitments tree, and that those blocks are
    /// in the tree when it is ready.
    #[test]
    fn test_ledger_advances_below_v25_during_the_commitments_build() -> Result<()> {
        let rng = &mut TestRng::default();
        let first = FIRST_RECORD_HEIGHT;
        let (ledger, mut chain) = sample_chain(first, &[first], rng);

        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let gate = gate.unwrap();
        // Before the first step, between two steps, and while the steps run.
        for (tip, steps) in [(first + 2, 2), (first + 4, 1), (first + 6, 0)] {
            let before = chain.blocks.len();
            extend_without_wait(&ledger, &mut chain, tip, &[tip]);
            for block in &chain.blocks[before..] {
                assert_eq!(ledger.get_block(block.height())?, *block);
            }
            match steps {
                0 => gate.open(),
                steps => gate.run(steps),
            }
        }
        extend_without_wait(&ledger, &mut chain, first + 8, &[first + 7]);
        assert_eq!(waits(&ledger), 0);

        wait_for_build(&ledger);
        let reference = inserted_ledger(&chain, &chain.blocks);
        assert_eq!(snapshot(&ledger), snapshot(&reference));
        assert_eq!(progress(&ledger).watermark_height, Some(first + 8));

        // Each step ran on the pool of the thread, which is as large as the global pool.
        let pools = gate.pools.lock().clone();
        assert!(pools.len() >= 4);
        for (name, num_threads) in pools {
            assert!(name.is_some_and(|name| name.starts_with("commitments-tree-")));
            assert_eq!(num_threads, rayon::current_num_threads());
        }
        Ok(())
    }

    /// Ensures the functions that wait for the build of the record commitments tree return its error when
    /// the build fails, and that the thread does not build again.
    #[test]
    fn test_failed_commitments_build_fails_the_waits() -> Result<()> {
        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let (ledger, chain) = sample_chain(v25_height - 1, &[FIRST_RECORD_HEIGHT], rng);
        let block = prepare_block(&ledger, &chain.validators, true, rng)?;

        // A record of no block is in the transition store, so the size check of the steps fails.
        let transaction = sample_transfer_public_to_private(&ledger, &chain.validators[0], rng);
        let transition = transaction.transitions().find(|transition| transition.commitments().next().is_some());
        ledger.vm().transition_store().insert(transition.unwrap())?;

        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let check = thread::spawn({
            let (ledger, block) = (ledger.clone(), block.clone());
            move || ledger.check_next_block(&block, &mut TestRng::default())
        });
        let prepare = thread::spawn({
            let (ledger, validators) = (ledger.clone(), chain.validators.clone());
            move || prepare_block(&ledger, &validators, false, &mut TestRng::default()).map(|_| ())
        });
        let advance = thread::spawn({
            let (ledger, block) = (ledger.clone(), block.clone());
            move || ledger.advance_to_next_block(&block)
        });
        let waiters = [check, prepare, advance];
        wait_until(|| waits(&ledger) == 3 || waiters.iter().any(|waiter| waiter.is_finished()));
        assert!(waiters.iter().all(|waiter| !waiter.is_finished()));

        gate.unwrap().open();
        let check_error = |error: anyhow::Error| {
            let error = format!("{error:#}");
            for expected in [
                format!("This node cannot compute the commitments root of block {v25_height}"),
                "The build of the record commitments tree failed".to_string(),
                "The transition store and the blocks disagree on the record commitments".to_string(),
            ] {
                assert!(error.contains(&expected), "'{expected}' is missing from: {error}");
            }
        };
        for waiter in waiters {
            check_error(waiter.join().unwrap().unwrap_err());
        }

        // The thread has ended, and a later call fails at once.
        let thread = ledger.commitments_build.thread.lock().take().unwrap();
        thread.join().unwrap();
        assert!(matches!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Failed(_)));
        check_error(ledger.check_next_block(&block, rng).unwrap_err());
        check_error(ledger.advance_to_next_block(&block).unwrap_err());
        // A stop keeps the error of the build.
        ledger.stop_commitments_build();
        check_error(ledger.check_next_block(&block, rng).unwrap_err());
        assert_eq!(waits(&ledger), 3);
        assert_eq!(ledger.latest_height(), v25_height - 1);
        let progress = progress(&ledger);
        assert_eq!((progress.ready, progress.watermark_height), (false, None));
        Ok(())
    }

    /// Returns a ledger at the last block below `ConsensusVersion::V25` whose build of the record commitments
    /// tree has failed, its chain, and a valid next block.
    fn sample_failed_build(rng: &mut TestRng) -> (CurrentLedger, Chain, Block<CurrentNetwork>) {
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
        let (ledger, chain) = sample_chain(v25_height - 1, &[FIRST_RECORD_HEIGHT], rng);
        let block = prepare_block(&ledger, &chain.validators, true, rng).unwrap();

        // A record of no block is in the transition store, so the size check of the steps fails.
        let transaction = sample_transfer_public_to_private(&ledger, &chain.validators[0], rng);
        let transition = transaction.transitions().find(|transition| transition.commitments().next().is_some());
        ledger.vm().transition_store().insert(transition.unwrap()).unwrap();

        let (ledger, _) = reload_behind(ledger, &chain, false);
        wait_for_build(&ledger);
        assert!(matches!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Failed(_)));
        (ledger, chain, block)
    }

    /// Ensures each function that waits for the record commitments tree gives a valid next block
    /// `CheckBlockError::CommitmentsTreeUnavailable` with the error of the failed build, that the functions
    /// that return an `anyhow::Error` keep that type in it, and that the error is no fault of the block.
    #[test]
    fn test_failed_commitments_build_is_not_a_block_fault() -> Result<()> {
        let rng = &mut TestRng::default();
        let (ledger, chain, block) = sample_failed_build(rng);
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        assert_eq!(block.height(), v25_height);

        let pending = ledger.check_block_subdag(block.clone(), &[]).map_err(|error| error.into_anyhow())?;
        let content = ledger.check_block_content(pending, rng).unwrap_err();
        assert!(matches!(content, CheckBlockError::CommitmentsTreeUnavailable { .. }), "{content:?}");
        let key = chain.validators[0];
        let beacon = ledger.prepare_advance_to_next_beacon_block(&key, vec![], vec![], vec![], rng).unwrap_err();
        assert!(matches!(beacon, CheckBlockError::CommitmentsTreeUnavailable { .. }), "{beacon:?}");

        let errors = [
            content.into_anyhow(),
            beacon.into_anyhow(),
            ledger.check_next_block(&block, rng).unwrap_err(),
            prepare_block(&ledger, &chain.validators, false, rng).unwrap_err(),
            ledger.advance_to_next_block(&block).unwrap_err(),
        ];
        for (call, error) in errors.iter().enumerate() {
            let Some(typed) = error.downcast_ref::<CheckBlockError<CurrentNetwork>>() else {
                panic!("Call {call} lost the type of its error: {error:#}")
            };
            assert!(!typed.is_block_fault(), "call {call}");
            let CheckBlockError::CommitmentsTreeUnavailable { height, cause } = typed else {
                panic!("Call {call}: expected CommitmentsTreeUnavailable, found {typed:?}")
            };
            assert_eq!(*height, v25_height, "call {call}");
            let CommitmentsBuildError::Failed { error: build_error } = cause else {
                panic!("Call {call}: expected a failed build, found {cause:?}")
            };
            let disagree = "The transition store and the blocks disagree on the record commitments";
            assert!(build_error.contains(disagree), "call {call}: {build_error}");
            // The error prints its first line, and its chain adds the cause and the error of the build.
            let no_root = format!("This node cannot compute the commitments root of block {v25_height}");
            assert_eq!(error.to_string(), no_root, "call {call}");
            let chain = format!("{no_root}: The build of the record commitments tree failed: {build_error}");
            assert_eq!(format!("{error:#}"), chain, "call {call}");
        }
        assert_eq!((ledger.latest_height(), waits(&ledger)), (v25_height - 1, 0));
        Ok(())
    }

    /// Ensures the lookups of the record commitments tree of a block store whose build failed fail with
    /// `CommitmentsTreeError::Behind`: as the error of the store, and through a query as an `anyhow::Error`
    /// of that type.
    #[test]
    fn test_lookups_after_a_failed_commitments_build_are_behind() -> Result<()> {
        use crate::query::{Query, QueryTrait};

        let rng = &mut TestRng::default();
        let (ledger, _, block) = sample_failed_build(rng);
        let store = ledger.vm().block_store();
        let query = Query::from(store);
        let commitment = *block.commitments().next().unwrap();
        let errors = [
            store.current_commitments_root().err(),
            store.get_commitment_paths(&[commitment]).err(),
            Query::upgrade_leaf_index_from_block_store(store).err(),
        ];
        for (lookup, error) in errors.into_iter().enumerate() {
            let Some(error) = error else { panic!("Lookup {lookup} of the store succeeded") };
            assert!(matches!(error, CommitmentsTreeError::Behind), "lookup {lookup} of the store: {error:?}");
        }
        let errors = [
            query.current_commitments_root().err(),
            query.get_commitment_paths(&[commitment]).err(),
            query.upgrade_leaf_index().err(),
        ];
        for (lookup, error) in errors.into_iter().enumerate() {
            let Some(error) = error else { panic!("Lookup {lookup} of the query succeeded") };
            let cause = error.downcast_ref::<CommitmentsTreeError<CurrentNetwork>>();
            assert!(matches!(cause, Some(CommitmentsTreeError::Behind)), "lookup {lookup} of the query: {error:#}");
        }
        Ok(())
    }

    /// Ensures the functions of the ledger and the VM that read a record commitments tree that is behind keep
    /// `CommitmentsTreeError::Behind` in their `anyhow::Error`, that a read which fails for another reason
    /// gives the error of that reason alone, and that the verification of a transaction names the cause.
    #[test]
    fn test_errors_of_a_behind_commitments_tree_through_the_ledger() -> Result<()> {
        type Cause = CommitmentsTreeError<CurrentNetwork>;

        let rng = &mut TestRng::default();
        let (ledger, _, block) = sample_failed_build(rng);
        let height = block.height();
        let behind = Cause::Behind.to_string();

        let error = ledger.next_commitments_root(height, block.transactions()).unwrap_err();
        assert!(matches!(error.downcast_ref(), Some(Cause::Behind)), "{error:?}");
        let context = format!("This node cannot compute the commitments root of block {height}");
        assert_eq!(format!("{error:#}"), format!("{context}: {behind}"));

        // The height after the next one.
        let height = height + 1;
        let error = ledger.next_commitments_root(height, block.transactions()).unwrap_err();
        assert!(error.downcast_ref::<Cause>().is_none(), "{error:?}");
        let context = format!("This node cannot compute the commitments root of block {height}");
        let reason = format!("Cannot compute the record commitments root of block {height}: it is not the next block");
        assert_eq!(format!("{error:#}"), format!("{context}: {reason}"));

        // The roots of the transaction are record commitments roots.
        let transaction = block.transactions().iter().next().unwrap().transaction();
        let error = ledger.contains_transaction_roots(transaction).unwrap_err();
        assert!(matches!(error.downcast_ref(), Some(Cause::Behind)), "{error:?}");
        assert_eq!(format!("{error:#}"), behind);
        let error = ledger.check_transaction_basic(transaction, None, rng).unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("Fee verification failed - Storage error - {behind}")),
            "{error:#}"
        );
        Ok(())
    }

    /// Ensures a ledger whose record commitments tree is behind verifies, for a block from
    /// `ConsensusVersion::V25` on, a record spend that is proven with inclusion V1: the check of a global state
    /// root reads no part of the tree. The same spend proven with inclusion V2 fails while the tree is behind.
    #[test]
    fn test_inclusion_v1_spend_is_verified_with_a_behind_commitments_tree() -> Result<()> {
        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let (ledger, mut chain) = sample_chain(v25_height - 2, &[FIRST_RECORD_HEIGHT], rng);
        let private_key = chain.validators[0];
        let address = Address::try_from(&private_key)?;
        let commitment = *chain.blocks[FIRST_RECORD_HEIGHT as usize - 1].commitments().next().unwrap();
        let record = ledger.find_unspent_credits_records(&ViewKey::try_from(&private_key)?)?.swap_remove(&commitment);
        let spend = |ledger: &CurrentLedger, rng: &mut TestRng| {
            let inputs = [
                Value::Record(record.clone().unwrap()),
                Value::from_str(&address.to_string()).unwrap(),
                Value::from_str("1u64").unwrap(),
            ];
            let locator = ("credits.aleo", "transfer_private");
            ledger.vm.execute(&private_key, locator, inputs.into_iter(), None, 0, None, rng)
        };

        // The record spend, proven with inclusion V1 for the last block below `V25`, and with inclusion V2 for
        // the first `V25` block.
        let v1_spend = spend(&ledger, rng)?;
        assert_eq!(root_kinds(&v1_spend), [false, false]);
        extend(&ledger, &mut chain, v25_height - 1, &[], rng);
        let v2_spend = spend(&ledger, rng)?;
        assert_eq!(root_kinds(&v2_spend), [true, true]);
        for transaction in [&v1_spend, &v2_spend] {
            ledger.check_transaction_basic(transaction, None, rng)?;
        }

        // While the tree is behind, the V1 spend is valid, and the V2 spend is not verified.
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let behind = CommitmentsTreeError::<CurrentNetwork>::Behind.to_string();
        assert!(matches!(ledger.vm().block_store().current_commitments_root(), Err(CommitmentsTreeError::Behind)));
        assert!(ledger.contains_transaction_roots(&v1_spend)?);
        ledger.check_transaction_basic(&v1_spend, None, rng)?;
        let error = ledger.check_transaction_basic(&v2_spend, None, rng).unwrap_err();
        assert!(format!("{error:#}").contains(&behind), "{error:#}");

        // When the tree is ready, both are valid.
        gate.unwrap().open();
        wait_for_build(&ledger);
        for transaction in [&v1_spend, &v2_spend] {
            ledger.check_transaction_basic(transaction, None, rng)?;
        }
        Ok(())
    }

    /// Returns a copy of `block`, a quorum block, with `round` in its header and the block hash of that header.
    fn with_round(block: &Block<CurrentNetwork>, round: u64) -> Result<Block<CurrentNetwork>> {
        let Authority::Quorum(subdag) = block.authority() else { bail!("The block is not a quorum block") };
        let header = block.header();
        let metadata = snarkvm_ledger_block::Metadata::new(
            header.network(),
            round,
            header.height(),
            header.cumulative_weight(),
            header.cumulative_proof_target(),
            header.coinbase_target(),
            header.proof_target(),
            header.last_coinbase_target(),
            header.last_coinbase_timestamp(),
            header.timestamp(),
        )?;
        let header = Header::from(
            header.previous_state_root(),
            header.transactions_root(),
            header.finalize_root(),
            header.ratifications_root(),
            header.solutions_root(),
            header.subdag_root(),
            header.commitments_root(),
            metadata,
        )?;
        Block::new_quorum(
            block.previous_hash(),
            header,
            subdag.clone(),
            block.ratifications().clone(),
            block.solutions().clone(),
            block.aborted_solution_ids().clone(),
            block.transactions().clone(),
            block.aborted_transaction_ids().clone(),
        )
    }

    /// Ensures a block at the next height that the content check rejects without the record commitments
    /// tree gets the error of that check: after a failed build in place of the error of the build, and
    /// without a wait while the build runs. A block whose header has another root than the root of the tree
    /// needs the tree, and gets the error of the build.
    #[test]
    fn test_invalid_block_is_rejected_without_the_commitments_tree() -> Result<()> {
        /// Returns the errors of the subDAG check and the content check of `ledger` for each of `blocks`.
        fn check_errors(ledger: &CurrentLedger, blocks: &[Block<CurrentNetwork>]) -> Vec<String> {
            let rng = &mut TestRng::default();
            let check = |block: &Block<CurrentNetwork>| {
                let pending = ledger.check_block_subdag(block.clone(), &[]).unwrap();
                format!("{:?}", ledger.check_block_content(pending, rng).unwrap_err())
            };
            blocks.iter().map(check).collect()
        }

        let rng = &mut TestRng::default();
        let (ledger, chain, block) = sample_failed_build(rng);
        let v25_height = block.height();
        let latest_round = ledger.latest_round();
        let wrong_root = with_commitments_root(&block, Some(CommitmentsRoot::from(Field::from_u64(1))))?;
        let invalid = [with_commitments_root(&block, None)?, with_round(&block, latest_round)?];
        let expected = [
            format!("Other(Commitments root is missing in block {v25_height})"),
            format!("InvalidRound {{ new: {latest_round}, previous: {latest_round} }}"),
        ];

        // After the failed build.
        assert_eq!(check_errors(&ledger, &invalid), expected);
        let error = ledger.check_next_block(&invalid[0], rng).unwrap_err();
        assert_eq!(error.to_string(), format!("Commitments root is missing in block {v25_height}"));
        for block in [&block, &wrong_root] {
            let error = check_errors(&ledger, std::slice::from_ref(block)).remove(0);
            assert!(error.starts_with("CommitmentsTreeUnavailable"), "{error}");
        }

        // While the build runs.
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let found = without_wait(&ledger, {
            let ledger = ledger.clone();
            move || check_errors(&ledger, &invalid)
        });
        assert_eq!(found, expected);
        assert_eq!(waits(&ledger), 0);

        // The block with another root waits for the build, which fails again.
        let check = thread::spawn({
            let ledger = ledger.clone();
            move || check_errors(&ledger, &[wrong_root]).remove(0)
        });
        wait_until(|| waits(&ledger) == 1 || check.is_finished());
        assert!(!check.is_finished());
        gate.unwrap().open();
        let error = check.join().unwrap();
        assert!(error.starts_with("CommitmentsTreeUnavailable"), "{error}");
        assert_eq!(ledger.latest_height(), v25_height - 1);
        Ok(())
    }

    /// Ensures the thread pauses between its steps while the store holds a block between its insert and its
    /// commit: with the maps at the latest block, no step can make the tree ready before that commit. The tree
    /// is ready after it.
    #[test]
    fn test_commitments_build_pauses_while_a_block_is_added() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = FIRST_RECORD_HEIGHT;
        let (ledger, mut chain) = sample_chain(tip, &[tip], rng);
        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let gate = gate.unwrap();

        // The finalize of the next block is held, so the store holds the block without its commit.
        let block = without_wait(&ledger, {
            let (ledger, validators) = (ledger.clone(), chain.validators.clone());
            move || prepare_block(&ledger, &validators, true, &mut TestRng::default())
        })?;
        let (paused, resume) = pause_next_finalize(&ledger);
        let advance = spawn_advance(&ledger, &block);
        wait_for_paused_finalize(&ledger, &paused);

        // The maps reach the latest block, and the tree stays behind.
        gate.open();
        wait_until(|| progress(&ledger).watermark_height == Some(tip));
        let (steps, timer) = (gate.finished.load(SeqCst), Instant::now());
        thread::sleep(std::time::Duration::from_millis(500));
        let steps = gate.finished.load(SeqCst) - steps;
        let elapsed = timer.elapsed().as_millis();
        assert!(!progress(&ledger).ready);
        assert!(!advance.is_finished());
        // A thread that does not pause runs tens of steps per millisecond.
        assert!((steps as u128) < elapsed, "The thread ran {steps} steps in {elapsed} ms");
        assert!(gate.pauses.load(SeqCst) > 0);

        // The tree is ready once the block is committed.
        drop(resume);
        advance.join().unwrap()?;
        chain.blocks.push(block);
        wait_for_build(&ledger);
        let reference = inserted_ledger(&chain, &chain.blocks);
        assert_eq!(snapshot(&ledger), snapshot(&reference));
        assert_eq!(progress(&ledger).watermark_height, Some(tip + 1));
        Ok(())
    }

    /// Ensures removals of blocks from the block store while the thread builds the record commitments tree,
    /// above the watermark, below it, and beside a running step, leave the build to finish, with the tree
    /// that inserts of the remaining blocks give.
    #[test]
    fn test_block_removal_during_the_commitments_build() -> Result<()> {
        let rng = &mut TestRng::default();
        let first = FIRST_RECORD_HEIGHT;
        let tip = first + 10;
        let (ledger, chain) = sample_chain(tip, &[first, first + 1, first + 2, first + 3], rng);

        let (ledger, gate) = reload_behind(ledger, &chain, true);
        let gate = gate.unwrap();
        let store = ledger.vm().block_store();
        let watermark = || progress(&ledger).watermark_height;
        // Runs steps until the watermark is at `height` or above, and returns it.
        let build_to = |height: u32| {
            while watermark().is_none_or(|watermark| watermark < height) {
                gate.run(1);
            }
            watermark().unwrap()
        };

        // Above the watermark, the maps stay.
        let before = build_to(4);
        assert!(before < tip - 1);
        store.remove_last_n(1)?;
        assert_eq!(watermark(), Some(before));

        // Below the watermark, the removal rolls the maps back.
        let before = build_to(first + 4);
        assert!(!progress(&ledger).ready);
        let remaining = before - 2;
        store.remove_last_n(store.current_block_height() - remaining)?;
        assert_eq!((watermark(), store.max_height()), (Some(remaining), Some(remaining)));

        // Beside the steps that run.
        gate.open();
        store.remove_last_n(1)?;
        wait_for_build(&ledger);
        assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Idle);
        let remaining = remaining - 1;
        assert!(remaining >= first + 3);
        let reference = inserted_ledger(&chain, &chain.blocks[..remaining as usize]);
        assert_eq!(snapshot(&ledger), snapshot(&reference));
        assert_eq!(watermark(), Some(remaining));
        Ok(())
    }

    /// Ensures a ledger on a secondary instance whose record commitments tree is behind starts no thread,
    /// and fails at once to check and to prepare a block from `ConsensusVersion::V25` on, with an error
    /// that names the tree of this node, and says that a secondary instance cannot build it.
    ///
    /// Only one database that is not a test database can be open per process, so the test runs itself as
    /// two child processes: the primary, which writes the blocks and removes the watermark, and the
    /// secondary.
    #[test]
    fn test_secondary_with_a_behind_commitments_tree_fails_at_once() -> Result<()> {
        use std::{env, path::PathBuf, process::Command};

        const ROLE: &str = "SECONDARY_BEHIND_TEST_ROLE";
        const DIRECTORY: &str = "SECONDARY_BEHIND_TEST_DIRECTORY";

        if let Ok(role) = env::var(ROLE) {
            let rng = &mut TestRng::default();
            let directory = PathBuf::from(env::var(DIRECTORY)?);
            let block_file = directory.join("block");
            let primary = directory.join("ledger");
            let (validators, genesis) = crate::test_helpers::sample_genesis_committee();
            let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;

            if role == "primary" {
                let storage_mode = StorageMode::Custom(primary, None);
                let ledger = CurrentLedger::load(genesis, storage_mode.clone())?;
                crate::test_helpers::advance_to_height(&ledger, &validators, v25_height - 1, rng);
                let block = prepare_block(&ledger, &validators, false, rng)?;
                ledger.check_next_block(&block, rng)?;
                std::fs::write(block_file, block.to_bytes_le()?)?;
                drop(ledger);
                let storage = BlockDB::<CurrentNetwork>::open(storage_mode)?;
                storage.block_metadata_map().remove(&BlockMetadataKey::CommitmentsTree)?;
                return Ok(());
            }

            let storage_mode = StorageMode::Custom(primary, Some(directory.join("secondary")));
            let ledger = CurrentLedger::load(genesis, storage_mode)?;
            assert_eq!(ledger.latest_height(), v25_height - 1);
            assert!(!progress(&ledger).ready);
            assert!(ledger.commitments_build.thread.lock().is_none());
            assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Idle);

            let block = Block::<CurrentNetwork>::from_bytes_le(&std::fs::read(block_file)?)?;
            assert_eq!(block.height(), v25_height);
            let errors = [
                ledger.check_next_block(&block, rng).unwrap_err(),
                prepare_block(&ledger, &validators, false, rng).unwrap_err(),
                ledger.advance_to_next_block(&block).unwrap_err(),
            ];
            for error in errors {
                let expected = format!("This node cannot compute the commitments root of block {v25_height}");
                assert!(error.to_string().contains(&expected), "{error}");
                let chain = format!("{error:#}");
                assert!(chain.contains("The record commitments tree is still being built"), "{chain}");
                // The error says that this instance does not build the tree, and what to do.
                assert!(chain.contains("This secondary instance cannot build the record commitments tree"), "{chain}");
                assert!(chain.contains("must be reopened after its primary has built it"), "{chain}");
                // The error keeps its type, names no build, and is no fault of the block.
                let typed = error.downcast_ref::<CheckBlockError<CurrentNetwork>>().expect(&chain);
                let CheckBlockError::CommitmentsTreeUnavailable { height, cause } = typed else {
                    panic!("Expected CommitmentsTreeUnavailable, found {typed:?}")
                };
                assert_eq!(*height, v25_height);
                let CommitmentsBuildError::NotRunning { error: store_error } = cause else {
                    panic!("Expected NotRunning, found {cause:?}")
                };
                let store_cause = store_error.downcast_ref::<CommitmentsTreeError<CurrentNetwork>>();
                assert!(matches!(store_cause, Some(CommitmentsTreeError::Behind)), "{store_error:#}");
                assert!(!typed.is_block_fault());
            }
            assert_eq!(waits(&ledger), 0);
            assert!(!ledger.commitments_build.signal.ready.load(SeqCst));

            // A stop has no thread to end, and the error stays that of a secondary instance.
            ledger.stop_commitments_build();
            assert_eq!(*ledger.commitments_build.signal.state.lock(), CommitmentsBuildState::Idle);
            let chain = format!("{:#}", ledger.check_next_block(&block, rng).unwrap_err());
            assert!(chain.contains("This secondary instance cannot build the record commitments tree"), "{chain}");
            assert_eq!(waits(&ledger), 0);
            return Ok(());
        }

        let StorageMode::Test(Some(directory)) = StorageMode::new_test(None) else {
            unreachable!("`StorageMode::new_test` returns a test mode with a directory")
        };
        for role in ["primary", "secondary"] {
            let output = Command::new(env::current_exe()?)
                .args([
                    "tests::commitments_build::test_secondary_with_a_behind_commitments_tree_fails_at_once",
                    "--exact",
                ])
                .env(ROLE, role)
                .env(DIRECTORY, directory.path())
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{role} failed: {stdout}");
            // A test name that matches nothing also exits successfully.
            assert!(stdout.contains("1 passed"), "{role} ran no test: {stdout}");
        }
        Ok(())
    }

    /// The line the block store logs when it loads the block tree from its cache file.
    const BLOCK_TREE_CACHED: &str = "Loading the cached block tree from";
    /// The line the block store logs when the block tree in its cache file fails to load.
    const BLOCK_TREE_CACHE_FAILED: &str = "Failed to load the cached block tree";
    /// The line the block store logs when it loads the record commitments tree from its cache file.
    const COMMITMENTS_TREE_CACHED: &str = "Loaded the cached record commitments tree of";
    /// The line the block store logs when it rebuilds the record commitments tree from its leaf map.
    const COMMITMENTS_TREE_REBUILT: &str = "Loaded the record commitments tree of";

    /// Returns the result of `load`, and the lines it logged on this thread at the debug level and above.
    fn with_logs<T>(load: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                // The lock is not poisoned: no holder panics.
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        // With two dispatchers registered, a callsite that another thread reaches first still logs on this thread.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let result = tracing::subscriber::with_default(subscriber, load);
        // The lock is not poisoned: no holder panics.
        let logged = String::from_utf8_lossy(&lines.0.lock().unwrap()).into_owned();
        (result, logged)
    }

    /// Ensures [`with_logs`] returns a line that another thread, which has no subscriber, logs first.
    #[test]
    fn test_with_logs_returns_a_line_another_thread_logs_first() {
        fn log() {
            debug!("A line of two threads");
        }

        let ((), logged) = with_logs(|| {
            thread::spawn(log).join().unwrap();
            log();
        });
        assert_eq!(logged.matches("A line of two threads").count(), 1);
    }

    /// Returns the paths of the cache files of the block tree and of the record commitments tree of `chain`.
    fn cache_files(chain: &Chain) -> [std::path::PathBuf; 2] {
        let directory = snarkvm_ledger_store::aleo_ledger_dir(CurrentNetwork::ID, &chain.storage_mode);
        ["block_tree", "commitments_tree"].map(|name| directory.join(name))
    }

    /// Returns the stored watermark of the record commitments tree of `chain`, whose ledger is closed.
    fn stored_watermark(chain: &Chain) -> Option<Vec<u8>> {
        let storage = BlockDB::<CurrentNetwork>::open(chain.storage_mode.clone()).unwrap();
        storage
            .block_metadata_map()
            .get_confirmed(&BlockMetadataKey::CommitmentsTree)
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }

    /// Ensures a ledger caches the block tree alone on request, and the block tree and the record
    /// commitments tree, each in its own file, when it is dropped, and that the next load takes both trees
    /// from the files, removes the files, and starts no build.
    #[test]
    fn test_drop_caches_both_trees_and_a_reload_uses_them() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = FIRST_RECORD_HEIGHT + 2;
        let (ledger, mut chain) = sample_chain(tip, &[FIRST_RECORD_HEIGHT, tip], rng);
        let expected = snapshot(&ledger);
        let block_root = ledger.vm().block_store().get_block_tree_root();
        let files = cache_files(&chain);
        assert!(files.iter().all(|file| !file.exists()));

        // On request, the block tree alone.
        ledger.cache_block_tree()?;
        assert!(files[0].exists() && !files[1].exists());
        std::fs::remove_file(&files[0])?;
        // On drop, both trees.
        drop(ledger);
        assert!(files.iter().all(|file| file.exists()));

        let (ledger, logged) = with_logs(|| CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()));
        let ledger = ledger?;
        assert!(logged.contains(BLOCK_TREE_CACHED) && !logged.contains(BLOCK_TREE_CACHE_FAILED), "{logged}");
        assert!(logged.contains(COMMITMENTS_TREE_CACHED) && !logged.contains(COMMITMENTS_TREE_REBUILT), "{logged}");
        assert!(files.iter().all(|file| !file.exists()));
        assert!(ledger.commitments_build.thread.lock().is_none());
        assert_eq!(snapshot(&ledger), expected);
        assert_eq!(ledger.vm().block_store().get_block_tree_root(), block_root);

        // The ledger checks and adds blocks over the cached trees.
        extend(&ledger, &mut chain, tip + 2, &[tip + 1], rng);
        let expected = snapshot(&ledger);
        assert_eq!(expected.1, Some(ledger.vm().block_store().get_commitment_count(tip)?.unwrap() + 1));
        drop(ledger);

        // Without the file of the record commitments tree, the load takes the block tree from its file
        // and rebuilds the record commitments tree, to the same tree.
        std::fs::remove_file(&files[1])?;
        let (ledger, logged) = with_logs(|| CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()));
        let ledger = ledger?;
        assert!(logged.contains(BLOCK_TREE_CACHED) && !logged.contains(BLOCK_TREE_CACHE_FAILED), "{logged}");
        assert!(!logged.contains(COMMITMENTS_TREE_CACHED) && logged.contains(COMMITMENTS_TREE_REBUILT), "{logged}");
        assert!(ledger.commitments_build.thread.lock().is_none());
        assert_eq!(snapshot(&ledger), expected);
        Ok(())
    }

    /// The line the drop of a ledger logs when it fails to write the cache file of the block tree.
    const BLOCK_TREE_NOT_CACHED: &str = "Couldn't cache the block tree";
    /// The line the drop of a ledger logs when it fails to write the cache file of the record commitments tree.
    const COMMITMENTS_TREE_NOT_CACHED: &str = "Couldn't cache the record commitments tree";

    /// Ensures a drop of the ledger that fails to write the cache file of one tree, as with a directory in
    /// its place, logs that failure alone and writes the file of the other tree, the same file as without
    /// the failure. The next load takes that tree from its file and rebuilds the other one, to the same
    /// trees.
    #[test]
    fn test_drop_caches_each_tree_when_the_other_fails() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = FIRST_RECORD_HEIGHT + 2;
        let (ledger, chain) = sample_chain(tip, &[FIRST_RECORD_HEIGHT, tip], rng);
        let expected = snapshot(&ledger);
        let block_root = ledger.vm().block_store().get_block_tree_root();
        let files = cache_files(&chain);
        // The files of this state, which the load below removes.
        drop(ledger);
        let written = files.clone().map(|file| std::fs::read(file).unwrap());
        let mut ledger = CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone())?;

        // The file that cannot be written: the record commitments tree's, then the block tree's.
        for blocked in [1, 0] {
            assert!(files.iter().all(|file| !file.exists()));
            std::fs::create_dir(&files[blocked])?;
            let ((), logged) = with_logs(|| drop(ledger));
            assert_eq!(logged.contains(BLOCK_TREE_NOT_CACHED), blocked == 0, "{logged}");
            assert_eq!(logged.contains(COMMITMENTS_TREE_NOT_CACHED), blocked == 1, "{logged}");
            assert!(std::fs::read_dir(&files[blocked])?.next().is_none());
            assert_eq!(std::fs::read(&files[1 - blocked])?, written[1 - blocked]);

            let (loaded, logged) = with_logs(|| CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()));
            ledger = loaded?;
            assert_eq!(logged.contains(BLOCK_TREE_CACHED), blocked == 1, "{logged}");
            assert!(!logged.contains(BLOCK_TREE_CACHE_FAILED), "{logged}");
            assert_eq!(logged.contains(COMMITMENTS_TREE_CACHED), blocked == 0, "{logged}");
            assert_eq!(logged.contains(COMMITMENTS_TREE_REBUILT), blocked == 1, "{logged}");
            assert!(ledger.commitments_build.thread.lock().is_none());
            assert_eq!(snapshot(&ledger), expected);
            assert_eq!(ledger.vm().block_store().get_block_tree_root(), block_root);
            std::fs::remove_dir(&files[blocked])?;
        }
        Ok(())
    }

    /// Ensures cache files of both trees from an earlier height, as a ledger has after it cached its trees,
    /// added blocks, and stopped without its drop, do not cost the maps of the record commitments tree.
    /// The load fails on the block tree, as it does without the record commitments tree, and writes nothing
    /// to the maps or the watermark. The load after it rebuilds the tree from the leaf map, and starts no
    /// build from the blocks.
    #[test]
    fn test_stale_tree_cache_files_keep_the_commitments_maps() -> Result<()> {
        let rng = &mut TestRng::default();
        let tip = FIRST_RECORD_HEIGHT + 2;
        let (ledger, mut chain) = sample_chain(tip, &[FIRST_RECORD_HEIGHT, tip], rng);
        let files = cache_files(&chain);
        ledger.cache_block_tree()?;
        ledger.vm().block_store().cache_commitments_tree()?;
        let stale = files.clone().map(|file| std::fs::read(file).unwrap());
        extend(&ledger, &mut chain, tip + 2, &[tip + 1], rng);
        let expected = snapshot(&ledger);
        // The drop writes files of the latest block, which the files from before replace.
        drop(ledger);
        for (file, bytes) in files.iter().zip_eq(&stale) {
            std::fs::write(file, bytes)?;
        }
        let watermark = stored_watermark(&chain);
        assert!(watermark.is_some());

        let (ledger, logged) = with_logs(|| CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()));
        let error = ledger.err().expect("The load must fail on the block tree").to_string();
        assert!(error.contains("remove the `block_tree` file"), "{error}");
        assert!(logged.contains(BLOCK_TREE_CACHED), "{logged}");
        assert!(!logged.contains(COMMITMENTS_TREE_CACHED) && !logged.contains(COMMITMENTS_TREE_REBUILT), "{logged}");
        // The watermark and its mark are as they were, and the file of the record commitments tree is gone.
        assert_eq!(stored_watermark(&chain), watermark);
        assert!(!files[1].exists());

        // This load failed in `load_unchecked_inner`, on the height of the block tree, before it built the
        // ledger. So no drop of a ledger wrote the files again: the open removed the file of the block tree,
        // and the next load builds that tree from the storage. A load that fails after it has built the
        // ledger, as with another genesis block, leaves both files.
        assert!(!files[0].exists());
        let (ledger, logged) = with_logs(|| CurrentLedger::load(chain.genesis.clone(), chain.storage_mode.clone()));
        let ledger = ledger?;
        assert!(!logged.contains(COMMITMENTS_TREE_CACHED) && logged.contains(COMMITMENTS_TREE_REBUILT), "{logged}");
        assert!(ledger.commitments_build.thread.lock().is_none());
        assert_eq!(snapshot(&ledger), expected);

        // The ledger checks and adds the next block.
        extend(&ledger, &mut chain, tip + 3, &[tip + 3], rng);
        assert_eq!(waits(&ledger), 0);
        Ok(())
    }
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
        execution_to_mutate.inclusion_root(),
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

/// Checks the `CheckBlockError` variant of a rejected next block, and whether the error is a fault of the block.
mod check_block_errors {
    use super::*;
    use crate::{
        CheckBlockError,
        test_helpers::{TestEnv, advance_to_height, prepare_quorum_block_at, sample_test_env},
    };
    use snarkvm_ledger_block::{Header, Metadata};
    use snarkvm_ledger_narwhal::BatchCertificate;

    use indexmap::IndexSet;
    use std::collections::BTreeMap;
    use time::OffsetDateTime;

    type N = CurrentNetwork;

    /// Runs the typed checks that `Ledger::check_next_block` runs, and returns their error.
    fn check_error(ledger: &CurrentLedger, block: Block<N>, rng: &mut TestRng) -> Option<CheckBlockError<N>> {
        match ledger.check_block_subdag(block, &[]) {
            Ok(pending) => ledger.check_block_content(pending, rng).err(),
            Err(error) => Some(error),
        }
    }

    /// Returns a ledger at height 4, whose latest block is a quorum block in round 8, and its validator keys.
    fn sample_env(rng: &mut TestRng) -> (CurrentLedger, Vec<PrivateKey<N>>) {
        let TestEnv { ledger, validators, .. } = sample_test_env(rng);
        advance_to_height(&ledger, &validators, 4, rng);
        assert_eq!((ledger.latest_height(), ledger.latest_round()), (4, 8));
        (ledger, validators)
    }

    /// Returns `template` as a beacon block that `key` signs, in round `round`.
    fn beacon_block(template: &Block<N>, key: &PrivateKey<N>, round: u64, rng: &mut TestRng) -> Block<N> {
        let header = template.header();
        let m = header.metadata();
        let metadata = Metadata::<N>::new(
            m.network(),
            round,
            m.height(),
            m.cumulative_weight(),
            m.cumulative_proof_target(),
            m.coinbase_target(),
            m.proof_target(),
            m.last_coinbase_target(),
            m.last_coinbase_timestamp(),
            m.timestamp(),
        )
        .unwrap();
        let header = Header::from(
            header.previous_state_root(),
            header.transactions_root(),
            header.finalize_root(),
            header.ratifications_root(),
            header.solutions_root(),
            header.subdag_root(),
            header.commitments_root(),
            metadata,
        )
        .unwrap();
        Block::new_beacon(
            key,
            template.previous_hash(),
            header,
            template.ratifications().clone(),
            template.solutions().clone(),
            template.aborted_solution_ids().clone(),
            template.transactions().clone(),
            template.aborted_transaction_ids().clone(),
            rng,
        )
        .unwrap()
    }

    /// Returns `template` with a subdag of one certificate in `round`, which the first forger authors and the
    /// others sign.
    fn far_round_block(
        ledger: &CurrentLedger,
        template: &Block<N>,
        forgers: &[PrivateKey<N>],
        round: u64,
        rng: &mut TestRng,
    ) -> Block<N> {
        let Authority::Quorum(latest_subdag) = ledger.latest_block().authority().clone() else {
            panic!("Expected a quorum block")
        };
        let previous_ids = IndexSet::from([latest_subdag.leader_certificate().id()]);
        let committee_id = ledger.latest_committee().unwrap().id();
        let batch_header = BatchHeader::new(
            &forgers[0],
            round,
            template.timestamp(),
            committee_id,
            IndexSet::new(),
            previous_ids,
            rng,
        )
        .unwrap();
        let signatures = forgers[1..].iter().map(|key| key.sign(&[batch_header.batch_id()], rng).unwrap()).collect();
        let certificate = BatchCertificate::from(batch_header, signatures).unwrap();
        let subdag = Subdag::from(BTreeMap::from([(round, IndexSet::from([certificate]))])).unwrap();
        let header = template.header();
        let header = Header::from(
            header.previous_state_root(),
            header.transactions_root(),
            header.finalize_root(),
            header.ratifications_root(),
            header.solutions_root(),
            subdag.to_subdag_root().unwrap(),
            header.commitments_root(),
            *header.metadata(),
        )
        .unwrap();
        Block::new_quorum(
            template.previous_hash(),
            header,
            subdag,
            template.ratifications().clone(),
            template.solutions().clone(),
            template.aborted_solution_ids().clone(),
            template.transactions().clone(),
            template.aborted_transaction_ids().clone(),
        )
        .unwrap()
    }

    #[test]
    fn test_timestamp_in_future() {
        let rng = &mut TestRng::default();
        let (ledger, validators) = sample_env(rng);
        let now = OffsetDateTime::now_utc().unix_timestamp();

        let block = prepare_quorum_block_at(&ledger, &validators, vec![], vec![], now + 120, rng).unwrap();
        assert_eq!(block.timestamp(), now + 120);
        let error = check_error(&ledger, block, rng).expect("The block was accepted");
        let CheckBlockError::TimestampInFuture { timestamp, current_timestamp } = error else {
            panic!("Expected TimestampInFuture, found {error:?}")
        };
        assert_eq!(timestamp, now + 120);
        assert!(current_timestamp < timestamp, "{current_timestamp}");
        assert!(!error.is_block_fault());
        assert!(error.to_string().starts_with("Timestamp is in the future"), "{error}");

        // A block is valid once the clock reaches its timestamp. The check runs in the first second that
        // the clock shows `timestamp`, unless the block took more than two seconds to build.
        let timestamp = OffsetDateTime::now_utc().unix_timestamp() + 2;
        let block = prepare_quorum_block_at(&ledger, &validators, vec![], vec![], timestamp, rng).unwrap();
        while OffsetDateTime::now_utc().unix_timestamp() < timestamp {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(check_error(&ledger, block, rng).is_none());
    }

    #[test]
    fn test_forged_quorum_block() {
        let rng = &mut TestRng::default();
        let (ledger, validators) = sample_env(rng);
        let forgers: Vec<_> = (0..4).map(|_| PrivateKey::<N>::new(rng).unwrap()).collect();
        let template = prepare_quorum_block(&ledger, &validators, vec![], vec![], rng).unwrap();

        let block = far_round_block(&ledger, &template, &forgers, ledger.latest_round() + 2, rng);
        let error = check_error(&ledger, block, rng).unwrap();
        assert!(matches!(error, CheckBlockError::SubdagQuorumNotMet { .. }), "{error:?}");
        assert!(error.is_block_fault());
        assert!(error.to_string().ends_with("does not meet quorum requirements"), "{error}");

        // A subdag in a round with no committee lookback stays `Other`.
        let block = far_round_block(&ledger, &template, &forgers, ledger.latest_round() + 1000, rng);
        let error = check_error(&ledger, block, rng).unwrap();
        assert!(
            matches!(&error, CheckBlockError::Other(error) if error.to_string().starts_with("No committee lookback")),
            "{error:?}"
        );
        assert!(!error.is_block_fault());
    }

    #[test]
    fn test_beacon_block_after_genesis() {
        let rng = &mut TestRng::default();
        let (ledger, _) = sample_env(rng);
        let key = PrivateKey::<N>::new(rng).unwrap();
        let template = ledger.prepare_advance_to_next_beacon_block(&key, vec![], vec![], vec![], rng).unwrap();
        let latest_round = ledger.latest_round();

        for round in [latest_round, latest_round + 1, latest_round + 1000] {
            let block = beacon_block(&template, &key, round, rng);
            let error = check_error(&ledger, block, rng).unwrap();
            assert!(matches!(error, CheckBlockError::NotQuorumBlock), "{round}: {error:?}");
            assert!(error.is_block_fault());
            assert_eq!(error.to_string(), "The next block must be a quorum block");
        }

        // A beacon block that the ledger holds, or that is not at the next height, keeps its error.
        let error = check_error(&ledger, ledger.get_block(0).unwrap(), rng).unwrap();
        assert!(matches!(error, CheckBlockError::BlockAlreadyExists { .. }), "{error:?}");
        assert!(!error.is_block_fault());
        let TestEnv { ledger: other, private_key, .. } = sample_test_env(rng);
        let block = other.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng).unwrap();
        let error = check_error(&ledger, block, rng).unwrap();
        assert!(matches!(error, CheckBlockError::InvalidHeight { expected: 5, actual: 1 }), "{error:?}");
        assert!(!error.is_block_fault());
    }
}

#[cfg(feature = "dev-network")]
#[test]
fn test_builtin_first_transmission_and_mixed_quorum() -> Result<()> {
    use console::account::{MlDsa65SigningKey, ReceiveHash, ValidatorSigningKey};
    use snarkvm_ledger_block::{Identity, IntentAction, IntentBody, SignedIntent};
    let rng = &mut TestRng::fixed(40554);
    let crate::test_helpers::TestEnv { ledger, private_key, address, validators, .. } =
        crate::test_helpers::sample_test_env(rng);
    let height = crate::test_helpers::identities_activation_height();
    let genesis = ledger.latest_hash();
    let genesis_block = ledger.latest_block();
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

            // A second ledger reaches the same state from the stored blocks, and keeps it over a restart.
            let storage = StorageMode::new_test(None);
            let replay = CurrentLedger::load(genesis_block.clone(), storage.clone())?;
            for height in 1..=ledger.latest_height() {
                let block = ledger.get_block(height)?;
                replay.check_next_block(&block, rng)?;
                replay.advance_to_next_block(&block)?;
            }
            #[cfg(feature = "rocks")]
            let replay = {
                drop(replay);
                CurrentLedger::load(genesis_block, storage)?
            };
            assert_eq!(replay.latest_block().to_bytes_le()?, decoded.to_bytes_le()?);
            assert_eq!(replay.latest_state_root(), ledger.latest_state_root());
            assert_eq!(replay.latest_committee()?, ledger.latest_committee()?);
            for certificate in dag.certificates() {
                let committee = replay
                    .get_committee_lookback_for_round(certificate.round())?
                    .ok_or_else(|| anyhow!("Missing committee"))?;
                assert_eq!(committee.id(), certificate.committee_id());
                let stored =
                    replay.get_batch_certificate(&certificate.id())?.ok_or_else(|| anyhow!("Missing certificate"))?;
                assert_eq!(stored.to_bytes_le()?, certificate.to_bytes_le()?);
                stored.verify_signatures(genesis)?;
                let mut signers: std::collections::HashSet<_> = stored.signer_identities().collect();
                signers.insert(stored.author_identity());
                assert!(committee.is_quorum_threshold_reached(&signers));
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
    let activation = crate::test_helpers::identities_activation_height();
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
    let height = crate::test_helpers::identities_activation_height();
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
    let activation = crate::test_helpers::identities_activation_height();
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
