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

#![forbid(unsafe_code)]
#![warn(clippy::cast_possible_truncation)]

extern crate snarkvm_console as console;

#[macro_use]
extern crate tracing;

pub use snarkvm_ledger_authority as authority;
pub use snarkvm_ledger_block as block;
pub use snarkvm_ledger_committee as committee;
pub use snarkvm_ledger_narwhal as narwhal;
pub use snarkvm_ledger_puzzle as puzzle;
pub use snarkvm_ledger_query as query;
pub use snarkvm_ledger_store as store;

#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_helpers;

mod error;
pub use error::*;

mod helpers;
pub use helpers::*;

pub use crate::block::*;

mod check_next_block;
pub use check_next_block::{CheckBlockError, PendingBlock};

mod advance;
mod check_transaction_basic;
mod contains;
mod find;
mod get;
mod is_solution_limit_reached;
mod iterators;

#[cfg(test)]
mod tests;

use console::{
    account::{Address, GraphKey, PrivateKey, ViewKey},
    network::prelude::*,
    program::{Ciphertext, Entry, Identifier, Literal, Plaintext, ProgramID, Record, StatePath, Value},
    types::{Field, Group},
};
use snarkvm_ledger_authority::Authority;
use snarkvm_ledger_committee::Committee;
use snarkvm_ledger_narwhal::{BatchCertificate, Subdag, Transmission, TransmissionID};
use snarkvm_ledger_puzzle::{Puzzle, PuzzleSolutions, Solution, SolutionID};
use snarkvm_ledger_query::QueryTrait;
use snarkvm_ledger_store::{
    AUTHORITY_PRUNING_FAILED,
    BlockAuthority,
    ConsensusStorage,
    ConsensusStore,
    IncompatibleStore,
    StorageMode,
    check_authority_retention_blocks,
};
use snarkvm_synthesizer::{
    program::{FinalizeGlobalState, Program},
    vm::VM,
};
use snarkvm_utilities::{
    locks::{Mutex, RwLock},
    timing_event,
    timing_span,
};

use anyhow::{Context, Result};
use core::ops::Range;
use indexmap::IndexMap;
use lru::LruCache;
use rand::prelude::IteratorRandom;
use std::{borrow::Cow, collections::HashSet, sync::Arc};
use time::OffsetDateTime;

use rayon::prelude::*;

pub type RecordMap<N> = IndexMap<Field<N>, Record<N, Plaintext<N>>>;

/// The capacity of the LRU cache holding the recently queried committees.
const COMMITTEE_CACHE_SIZE: usize = 16;

/// Options describing the deterministic dev committee to install on a [`Ledger`].
///
/// Installs an override that is returned by [`Ledger::get_committee_for_round`]
/// and [`Ledger::get_committee_lookback_for_round`] for any round at or after
/// the resolved start round.
///
/// This is used by devnet deployments that hot-swap the on-chain mainnet
/// committee with a deterministic dev committee on top of a mainnet snapshot.
/// Without it, validators that fall behind enough to enter `BlockSync` (and
/// therefore go through `check_block_subdag_quorum`) would look up the mainnet
/// committee at the lookback round and reject the dev-signed certificates.
#[cfg(feature = "dev-committee-override")]
#[derive(Clone, Copy, Debug)]
pub struct DevCommitteeOptions {
    /// The round the committee was swapped.
    /// If none is set, the latest round in the ledger is chosen.
    pub start_round: Option<u64>,
    /// Number of members in the dev committee.
    pub dev_num_validators: u16,
    /// Seed used to deterministically derive the dev committee's keys.
    ///
    /// Every node in a devnet deployment must use the same value, or their
    /// committees won't match. Callers can pass a project-wide constant such
    /// as `snarkos_utilities::DEVELOPMENT_MODE_RNG_SEED`.
    pub seed: u64,
}

/// Options for [`Ledger::load_with_options`]. The default loads like [`Ledger::load`].
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct LoadOptions {
    /// Prunes the authority data older than this many blocks. See
    /// [`BlockStore::open_with_authority_retention`](snarkvm_ledger_store::BlockStore::open_with_authority_retention).
    pub authority_retention: Option<u32>,
    /// Installs a dev committee override. See [`Ledger::load_with_dev_committee`].
    #[cfg(feature = "dev-committee-override")]
    pub dev_committee: Option<DevCommitteeOptions>,
}

impl LoadOptions {
    /// Sets the authority retention window.
    pub fn with_authority_retention(mut self, authority_retention: Option<u32>) -> Self {
        self.authority_retention = authority_retention;
        self
    }

    /// Sets the dev committee override.
    #[cfg(feature = "dev-committee-override")]
    pub fn with_dev_committee(mut self, dev_committee: DevCommitteeOptions) -> Self {
        self.dev_committee = Some(dev_committee);
        self
    }
}

/// Deterministically builds the dev committee from the given parameters.
///
/// Every member is given equal stake (`MIN_VALIDATOR_STAKE`). Two callers that
/// pass the same `(start_round, dev_num_validators, seed)` get bitwise-
/// identical committees.
#[cfg(feature = "dev-committee-override")]
pub fn build_dev_committee<N: Network>(start_round: u64, dev_num_validators: u16, seed: u64) -> Result<Committee<N>> {
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaChaRng::seed_from_u64(seed);
    let dev_keys = (0..dev_num_validators).map(|_| PrivateKey::<N>::new(&mut rng)).collect::<Result<Vec<_>>>()?;
    let members = dev_keys
        .iter()
        .map(Address::<N>::try_from)
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .map(|address| (address, (snarkvm_ledger_committee::MIN_VALIDATOR_STAKE, true, 0)))
        .collect::<IndexMap<_, _>>();
    Committee::new(start_round, members)
}

#[derive(Copy, Clone, Debug)]
pub enum RecordsFilter<N: Network> {
    /// Returns all records associated with the account.
    All,
    /// Returns only records associated with the account that are **spent** with the graph key.
    Spent,
    /// Returns only records associated with the account that are **not spent** with the graph key.
    Unspent,
    /// Returns all records associated with the account that are **spent** with the given private key.
    SlowSpent(PrivateKey<N>),
    /// Returns all records associated with the account that are **not spent** with the given private key.
    SlowUnspent(PrivateKey<N>),
}

/// State of the entire chain.
///
/// All stored state is held in the `VM`, while Ledger holds the `VM` and relevant cache data.
///
/// The constructor is [`Ledger::load`],
/// which loads the ledger from storage,
/// or initializes it with the genesis block if the storage is empty
///
/// # Locking
///
/// `advance_lock` orders the advance of the ledger against the checks and the preparation of blocks:
/// - [`Ledger::advance_to_next_block`] holds it for writing while the VM adds the block,
///   and while the ledger updates the caches and then swaps in the new `current_block`.
/// - [`Ledger::check_block_subdag`], [`Ledger::check_block_content`], [`Ledger::check_next_block`],
///   and the `prepare_advance_to_next_*_block` functions hold it for reading.
///   They work from a snapshot of `current_block` that they take after they get `advance_lock`.
///
/// So no check or preparation of a block runs while the ledger advances,
/// and each one sees `current_block`, the caches, and the stores of one block.
///
/// The other locks hold values that the ledger caches:
/// - `current_block`: the latest block, and its committee and epoch hash.
///   [`Ledger::advance_to_next_block`] writes it only to swap in all three at once.
/// - `epoch_provers_cache`: the prover counts of the epoch, which come from the latest block and the stores.
///   [`Ledger::advance_to_next_block`] writes it before it swaps `current_block`.
///   [`Ledger::epoch_provers`] gives it out to other crates, which must follow the same rules.
/// - `committee_cache`: recent committees by round. Any committee lookup fills it, also from `rayon` tasks.
///
/// [`Ledger::load`] adds the genesis block to the VM if the stores are empty.
/// It reads `current_block` from the stores before the ledger exists.
/// It then fills `epoch_provers_cache` without `advance_lock`, while no other thread can see the ledger.
///
/// The plain getters, such as [`Ledger::latest_height`], do not take `advance_lock`.
/// They take a cache lock only to copy a value, so they do not wait for an advance.
/// snarkOS calls them from async tasks.
/// While the ledger advances, the getters do not see one consistent state.
/// The stores and the caches can be ahead of `current_block`, but never behind it:
/// - The stores can hold block N+1 while `current_block` is still block N.
///   For example, [`Ledger::get_block`], [`Ledger::contains_block_hash`], and [`Ledger::latest_state_root`]
///   can show block N+1 before [`Ledger::latest_height`] does.
///   With in-memory storage, the block store holds block N+1 for the whole finalize,
///   and drops it again if the finalize fails.
/// - `epoch_provers_cache` can be that of block N+1 while `current_block` is still block N,
///   from the update of the cache to the swap of `current_block`.
///   For example, [`Ledger::is_solution_limit_reached`] can pair the timestamp of block N
///   with the prover counts of block N+1.
///
/// [`Ledger::latest_committee`] and [`Ledger::latest_epoch_hash`] change with `current_block`.
/// Two separate getter calls can still straddle the swap.
///
/// ## Lock order
///
/// `advance_lock` comes first. The cache locks are leaf locks: code holds one only to copy or swap a value,
/// and takes no other lock while it holds it. So no code takes `advance_lock` while it holds `current_block`.
///
/// ## Hazards
///
/// - `parking_lot`'s `RwLock` is fair: while a writer waits, new readers wait too.
/// - Do not hold a cache lock across `rayon`, across a call into the VM or the stores,
///   or across a wait for the sequential operation thread of the VM.
///   While a writer waits for that lock, each getter that reads it also waits for the work,
///   and a `rayon` task that reads it deadlocks the holder.
/// - `advance_lock` is held across work on the global `rayon` pool, and across the wait for the
///   sequential operation thread, which finalizes the block on that pool.
///   No task on a `rayon` pool that a holder of `advance_lock` waits for, and no code that the VM runs
///   while it adds a block, may take `advance_lock`. Today that pool is the global `rayon` pool.
///   Such a task can wait for the holder, or for a writer that waits behind the holder,
///   while the holder waits for the task.
///   A task on a separate `rayon` pool that no holder waits for, such as the one of the snarkOS CDN sync, can take it.
/// - Do not take `advance_lock` for reading on a thread that already holds it.
///   If a writer waits between the two reads, the second read waits forever.
#[derive(Clone)]
pub struct Ledger<N: Network, C: ConsensusStorage<N>>(Arc<InnerLedger<N, C>>);

impl<N: Network, C: ConsensusStorage<N>> Deref for Ledger<N, C> {
    type Target = InnerLedger<N, C>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[doc(hidden)]
pub struct InnerLedger<N: Network, C: ConsensusStorage<N>> {
    /// The VM state.
    vm: VM<N, C>,
    /// The genesis block.
    genesis_block: Block<N>,

    /// Taken for writing by an advance, and for reading by the checks and the preparation of blocks.
    ///
    /// Take it before any other lock of the ledger. See the locking section of [`Ledger`].
    advance_lock: RwLock<()>,

    /// The latest block that was added to the ledger, and its committee and epoch hash.
    ///
    /// A leaf lock. See the locking section of [`Ledger`].
    current_block: RwLock<LatestBlock<N>>,

    /// The recent committees of interest paired with their applicable rounds.
    ///
    /// Each entry consisting of a round `R` and a committee `C`,
    /// says that `C` is the bonded committee at round `R`,
    /// i.e. resulting from all the bonding and unbonding transactions before `R`.
    /// If `L` is the lookback round distance, `C` is the active committee at round `R + L`
    /// (i.e. the committee in charge of running consensus at round `R + L`).
    ///
    /// A leaf lock. See the locking section of [`Ledger`].
    committee_cache: Mutex<LruCache<u64, Committee<N>>>,
    /// The cache that holds the provers and the number of solutions they have submitted for the current epoch.
    ///
    /// A leaf lock. See the locking section of [`Ledger`].
    epoch_provers_cache: Arc<RwLock<IndexMap<Address<N>, u32>>>,

    /// Optional dev committee, returned for any round `>= committee.starting_round()`.
    ///
    /// See [`DevCommitteeOptions`] for details. This is only consulted by the
    /// round-based committee lookups; the height-based lookups and the
    /// on-chain committee in `current_block` continue to read from the finalize store.
    #[cfg(feature = "dev-committee-override")]
    dev_committee: Option<Committee<N>>,
}

/// The latest block of the ledger, and the committee and epoch hash that the ledger publishes with it.
#[derive(Clone)]
struct LatestBlock<N: Network> {
    /// The latest block.
    block: Arc<Block<N>>,
    /// The committee resulting from all the on-chain staking activity, up to and including `block`.
    ///
    /// The starting point, in the genesis block, is the genesis committee.
    /// If `block` has round `R`, this is the committee bonded for rounds `R+1`, `R+2`, and perhaps others
    /// (unless a block at round `R+2` changes the committee).
    /// Note that this committee is not active (i.e. in charge of running consensus)
    /// until round `R + 1 + L`, where `L` is the lookback round distance.
    ///
    /// If an advance fails to read the committee from the stores, it keeps the value of the previous block.
    committee: Arc<Committee<N>>,
    /// The epoch hash at the height of `block`, as [`Ledger::get_epoch_hash`] returns it.
    ///
    /// If an advance fails to compute it at an epoch boundary, it keeps the value of the previous block.
    epoch_hash: N::BlockHash,
}

impl<N: Network> LatestBlock<N> {
    /// Reads the block at `height`, and its committee and epoch hash, from the stores of `vm`.
    ///
    /// `height` must be the latest height in the stores, because `current_committee()` returns the committee of the
    /// latest height.
    fn load<C: ConsensusStorage<N>>(vm: &VM<N, C>, genesis_block: &Block<N>, height: u32) -> Result<Self> {
        let block = get::block_at(vm, genesis_block, height)
            .and_then(|block| block.ok_or_else(|| anyhow!("Block {height} does not exist in storage")))
            .with_context(|| format!("Failed to load block {height} from the ledger"))?;
        Ok(Self {
            block: Arc::new(block),
            committee: Arc::new(vm.finalize_store().committee_store().current_committee()?),
            epoch_hash: get::epoch_hash_at(vm, height)?,
        })
    }
}

/// Wraps a failure to open the consensus store. The `snarkos clean` advice is left out for an
/// [`IncompatibleStore`] (a store with a newer schema), which has nothing wrong with it, and for a
/// failed startup pruning, which the next open resumes unless its cause says to resync.
fn store_open_error(error: anyhow::Error) -> anyhow::Error {
    if error.chain().any(|cause| cause.is::<IncompatibleStore>() || cause.to_string() == AUTHORITY_PRUNING_FAILED) {
        anyhow::anyhow!("Failed to load ledger\n\n{error:#}\n")
    } else {
        anyhow::anyhow!("Failed to load ledger (run 'snarkos clean' and try again)\n\n{error:#}\n")
    }
}

impl<N: Network, C: ConsensusStorage<N>> Ledger<N, C> {
    /// Loads the ledger from storage.
    pub fn load(genesis_block: Block<N>, storage_mode: StorageMode) -> Result<Self> {
        Self::load_with_options(genesis_block, storage_mode, LoadOptions::default())
    }

    /// Like [`Self::load`], with the given options.
    pub fn load_with_options(genesis_block: Block<N>, storage_mode: StorageMode, options: LoadOptions) -> Result<Self> {
        let timer = timing_span!("Ledger::load").entered();

        // Retrieve the genesis hash.
        let genesis_hash = genesis_block.hash();
        // Initialize the ledger.
        let ledger = Self::load_unchecked_inner(genesis_block, storage_mode, options)?;

        // Ensure the ledger contains the correct genesis block.
        if !ledger.contains_block_hash(&genesis_hash)? {
            bail!("Incorrect genesis block (run 'snarkos clean' and try again)")
        }

        // Spot check the integrity of random blocks upon bootup.
        ledger.check_random_blocks()?;

        drop(timer);
        Ok(ledger)
    }

    /// Spot checks the integrity of random blocks. For a block whose authority has been pruned, only
    /// the remaining block data is checked.
    fn check_random_blocks(&self) -> Result<()> {
        const NUM_BLOCKS: usize = 10;
        let latest_height = self.current_block.read().block.height();
        // The callers have checked that the ledger contains the genesis block, so `max_height` is `Some`.
        debug_assert_eq!(latest_height, self.vm.block_store().max_height().unwrap(), "Mismatch in latest height");
        let num_blocks = usize::try_from(latest_height)?.min(NUM_BLOCKS);
        let block_heights: Vec<u32> = (0..=latest_height).sample(&mut rand::rng(), num_blocks);
        cfg_into_iter!(block_heights).try_for_each(|height| {
            // The stored watermark, not the window computed from the latest height, marks the pruned
            // blocks: removing blocks lowers the latest height but not the watermark.
            if self.vm.block_store().is_authority_pruned_at(height)? {
                self.vm.block_store().check_block_data_without_authority(&self.get_hash(height)?, height)?;
            } else {
                self.get_block(height)?;
            }
            Ok::<_, Error>(())
        })?;
        timing_event!("Check existence of {num_blocks} random blocks");
        Ok(())
    }

    /// Loads the ledger from storage, without performing integrity checks.
    pub fn load_unchecked(genesis_block: Block<N>, storage_mode: StorageMode) -> Result<Self> {
        Self::load_unchecked_inner(genesis_block, storage_mode, LoadOptions::default())
    }

    /// Like [`Self::load`], but installs a dev committee override that is
    /// returned by [`Self::get_committee_for_round`] and
    /// [`Self::get_committee_lookback_for_round`] for any round at or after
    /// `dev_committee.start_round`. See [`DevCommitteeOptions`].
    #[cfg(feature = "dev-committee-override")]
    pub fn load_with_dev_committee(
        genesis_block: Block<N>,
        storage_mode: StorageMode,
        dev_committee_opts: DevCommitteeOptions,
    ) -> Result<Self> {
        let _timer = timing_span!("Ledger::load_with_dev_committee").entered();
        let options = LoadOptions::default().with_dev_committee(dev_committee_opts);
        Self::load_with_options(genesis_block, storage_mode, options)
    }

    /// Like [`Self::load_unchecked`], but installs a dev committee override.
    #[cfg(feature = "dev-committee-override")]
    pub fn load_unchecked_with_dev_committee(
        genesis_block: Block<N>,
        storage_mode: StorageMode,
        dev_committee_opts: DevCommitteeOptions,
    ) -> Result<Self> {
        let options = LoadOptions::default().with_dev_committee(dev_committee_opts);
        Self::load_unchecked_inner(genesis_block, storage_mode, options)
    }

    fn load_unchecked_inner(genesis_block: Block<N>, storage_mode: StorageMode, options: LoadOptions) -> Result<Self> {
        let timer = timing_span!("Ledger::load_unchecked").entered();

        // A bad window is a configuration error, not a damaged store, so check it before the open error
        // can attach the `snarkos clean` advice.
        if let Some(retention_blocks) = options.authority_retention {
            check_authority_retention_blocks::<N>(retention_blocks)
                .map_err(|error| anyhow::anyhow!("Failed to load ledger: {error}"))?;
        }

        info!("Loading the ledger from storage...");
        // Initialize the consensus store.
        let store = ConsensusStore::<N, C>::open_with_authority_retention(storage_mode, options.authority_retention)
            .map_err(store_open_error)?;
        timing_event!("Load consensus store");

        // Initialize a new VM.
        let vm = VM::from(store)?;
        timing_event!("Initialize a new VM");

        // Create a committee cache.
        let committee_cache = Mutex::new(LruCache::new(COMMITTEE_CACHE_SIZE.try_into().unwrap()));

        // If a dev committee override was requested, resolve its start round
        // (defaulting to the round of the latest block in storage, or the
        // genesis round when storage is empty) and build the committee now,
        // before the `InnerLedger` is constructed.
        #[cfg(feature = "dev-committee-override")]
        let dev_committee = match options.dev_committee {
            Some(opts) => {
                let start_round = if let Some(round) = opts.start_round {
                    round
                } else {
                    match vm.block_store().max_height() {
                        Some(h) => {
                            let hash = vm
                                .block_store()
                                .get_block_hash(h)?
                                .ok_or_else(|| anyhow!("Missing block hash at height {h}"))?;
                            let block = vm
                                .block_store()
                                .get_block(&hash)?
                                .ok_or_else(|| anyhow!("Missing block at height {h}"))?;
                            block.round()
                        }
                        None => genesis_block.round(),
                    }
                };

                Some(build_dev_committee::<N>(start_round, opts.dev_num_validators, opts.seed)?)
            }
            None => None,
        };

        // On an empty store, check that the block is a genesis block, then add it.
        let latest_height = match vm.block_store().max_height() {
            Some(max_height) => max_height,
            None => {
                ensure!(genesis_block.is_genesis()?, "The given block {} is not a genesis block", genesis_block.hash());
                vm.add_next_block(&genesis_block).with_context(|| "Failed to add the genesis block to the VM")?;
                0
            }
        };
        timing_event!("Initialize genesis");

        // The ledger is built only after the checks below, so a failed check does not write the block tree
        // back to its cache file. Opening the store tries to remove that file, so the next start rebuilds the tree.

        // Ensure that the greatest stored height matches that of the block tree.
        let tree_derived_block_height = vm.block_store().current_block_height();
        ensure!(
            latest_height == tree_derived_block_height,
            "The stored height ({latest_height}) is different than the one in \
            the block tree ({tree_derived_block_height}); the block tree may \
            come from a stale cache, so remove the `block_tree` file from the \
            ledger directory if it still exists, then start the node again to \
            rebuild the block tree from the storage"
        );

        // Verify that the root of the cached block tree matches the one in the storage.
        // Not `get_block_tree_root`: under `dev_genesis_state_root` height 0 stores `Field::one()`.
        let tree_root = vm.block_store().current_state_root();
        let state_root = vm
            .block_store()
            .get_state_root(latest_height)?
            .ok_or_else(|| anyhow!("Missing state root in the storage"))?;
        ensure!(
            tree_root == state_root,
            "The stored state root is different than the one in the block tree; \
            the block tree may come from a stale cache, so remove the \
            `block_tree` file from the ledger directory if it still exists, \
            then start the node again to rebuild the block tree from the storage"
        );

        // Read the latest block, and its committee and epoch hash.
        let latest_block = LatestBlock::load(&vm, &genesis_block, latest_height)?;

        // Initialize the ledger.
        let ledger = Self(Arc::new(InnerLedger {
            vm,
            genesis_block,
            advance_lock: RwLock::new(()),
            current_block: RwLock::new(latest_block),
            committee_cache,
            epoch_provers_cache: Default::default(),
            #[cfg(feature = "dev-committee-override")]
            dev_committee,
        }));

        // Set the epoch prover cache.
        *ledger.epoch_provers_cache.write() = ledger.load_epoch_provers();

        timing_event!("Initialize ledger");
        drop(timer);
        Ok(ledger)
    }
}

impl<N: Network, C: ConsensusStorage<N>> Ledger<N, C> {
    /// Returns the installed dev committee, if any.
    ///
    /// The committee is determined at load time by
    /// [`Ledger::load_with_dev_committee`] (or its `unchecked` variant) and is
    /// immutable thereafter.
    #[cfg(feature = "dev-committee-override")]
    pub fn dev_committee(&self) -> Option<&Committee<N>> {
        self.dev_committee.as_ref()
    }

    /// Creates a rocksdb checkpoint in the specified directory, which needs to not exist at the
    /// moment of calling. The checkpoints are based on hard links, which means they can both be
    /// incremental (i.e. they aren't full physical copies), and used as full rollback points
    /// (a checkpoint can be used to completely replace the original ledger).
    #[cfg(feature = "rocks")]
    pub fn backup_database<P: AsRef<std::path::Path>>(&self, path: P) -> Result<()> {
        self.vm.block_store().backup_database(path).map_err(|err| anyhow!(err))
    }

    #[cfg(feature = "rocks")]
    pub fn cache_block_tree(&self) -> Result<()> {
        self.vm.block_store().cache_block_tree()
    }

    /// Loads the provers and the number of solutions they have submitted for the current epoch.
    pub fn load_epoch_provers(&self) -> IndexMap<Address<N>, u32> {
        // Fetch the current block height.
        let current_block_height = self.vm().block_store().current_block_height();

        // Determine the first block to start checking.
        // Note that the epoch boundary (where current_block_height % N::NUM_BLOCKS_PER_EPOCH == 0) can contain solutions
        // for the previous epoch X. The subsequent block is the first block to contain solutions for the current epoch X+1.
        let next_block_height = current_block_height.saturating_add(1);
        let start = next_block_height.saturating_sub(current_block_height % N::NUM_BLOCKS_PER_EPOCH);

        // If the epoch contains no blocks that have solutions for the epoch.
        if start > current_block_height {
            return IndexMap::new();
        }

        // Collect the addresses of the solutions submitted in the current epoch.
        let solution_addresses = cfg_into_iter!(start..=current_block_height)
            .flat_map(|height| match self.get_solutions(height).as_deref() {
                Ok(Some(solutions)) => solutions.iter().map(|(_, s)| s.address()).collect::<Vec<_>>(),
                _ => vec![],
            })
            .collect::<Vec<_>>();

        // Count the number of occurrences of each address in the epoch blocks.
        let mut epoch_provers = IndexMap::new();
        for address in solution_addresses {
            epoch_provers.entry(address).and_modify(|e| *e += 1).or_insert(1);
        }
        epoch_provers
    }

    /// Returns the VM.
    pub fn vm(&self) -> &VM<N, C> {
        &self.vm
    }

    /// Returns the puzzle.
    pub fn puzzle(&self) -> &Puzzle<N> {
        self.vm.puzzle()
    }

    /// Returns the size of the block cache (or `None` if the block cache is not enabled).
    pub fn block_cache_size(&self) -> Option<u32> {
        self.vm.block_store().cache_size()
    }

    /// Returns the provers and the number of solutions they have submitted for the current epoch.
    pub fn epoch_provers(&self) -> Arc<RwLock<IndexMap<Address<N>, u32>>> {
        self.epoch_provers_cache.clone()
    }

    /// Returns the latest committee,
    /// i.e. the committee resulting from all the on-chain staking activity.
    pub fn latest_committee(&self) -> Result<Committee<N>> {
        // Copy the committee only after the lock is released.
        let committee = self.current_block.read().committee.clone();
        Ok(Committee::clone(&committee))
    }

    /// Returns the latest state root.
    pub fn latest_state_root(&self) -> N::StateRoot {
        self.vm.block_store().current_state_root()
    }

    /// Returns the latest epoch number.
    pub fn latest_epoch_number(&self) -> u32 {
        self.current_block.read().block.height() / N::NUM_BLOCKS_PER_EPOCH
    }

    /// Returns the latest epoch hash.
    pub fn latest_epoch_hash(&self) -> Result<N::BlockHash> {
        Ok(self.current_block.read().epoch_hash)
    }

    /// Returns the latest block, and its committee and epoch hash, without a copy of the block or the committee.
    fn latest_snapshot(&self) -> LatestBlock<N> {
        self.current_block.read().clone()
    }

    /// Returns the latest block, without a copy of its contents.
    fn latest_block_snapshot(&self) -> Arc<Block<N>> {
        self.current_block.read().block.clone()
    }

    /// Returns the commitments root of the header of the next block, at `height` with `transactions`:
    /// none before `ConsensusVersion::V25`, and from it on the root of the record commitments tree after
    /// the block.
    ///
    /// From `ConsensusVersion::V25` on, fails while the record commitments tree of the block store is
    /// behind. The failure says nothing about the block.
    fn next_commitments_root(&self, height: u32, transactions: &Transactions<N>) -> Result<Option<Field<N>>> {
        if N::CONSENSUS_VERSION(height)? < ConsensusVersion::V25 {
            return Ok(None);
        }
        let root = self
            .vm
            .block_store()
            .commitments_root_after(height, transactions)
            .with_context(|| format!("This node cannot compute the commitments root of block {height}"))?;
        Ok(Some(root))
    }

    /// Fails if the header of `block` has a commitments root below `ConsensusVersion::V25`, or has none from it on.
    fn check_commitments_root_presence(block: &Block<N>) -> Result<()> {
        let needs_root = N::CONSENSUS_VERSION(block.height())? >= ConsensusVersion::V25;
        match (block.header().commitments_root(), needs_root) {
            (Some(found), false) => {
                bail!("Commitments root is present in block {} (found '{found}', expected none)", block.height())
            }
            (None, true) => bail!("Commitments root is missing in block {}", block.height()),
            (None, false) | (Some(_), true) => Ok(()),
        }
    }

    /// Returns the latest block.
    pub fn latest_block(&self) -> Block<N> {
        Block::clone(&self.latest_block_snapshot())
    }

    /// Returns the latest round number.
    pub fn latest_round(&self) -> u64 {
        self.current_block.read().block.round()
    }

    /// Returns the latest block height.
    pub fn latest_height(&self) -> u32 {
        self.current_block.read().block.height()
    }

    /// Returns the latest block hash.
    pub fn latest_hash(&self) -> N::BlockHash {
        self.current_block.read().block.hash()
    }

    /// Returns the latest block hash and height, read together from the same block.
    pub fn latest_hash_and_height(&self) -> (N::BlockHash, u32) {
        let latest = self.current_block.read();
        (latest.block.hash(), latest.block.height())
    }

    /// Returns the latest block header.
    pub fn latest_header(&self) -> Header<N> {
        *self.current_block.read().block.header()
    }

    /// Returns the latest block cumulative weight.
    pub fn latest_cumulative_weight(&self) -> u128 {
        self.current_block.read().block.cumulative_weight()
    }

    /// Returns the latest block cumulative proof target.
    pub fn latest_cumulative_proof_target(&self) -> u128 {
        self.current_block.read().block.cumulative_proof_target()
    }

    /// Returns the latest block solutions root.
    pub fn latest_solutions_root(&self) -> Field<N> {
        self.current_block.read().block.header().solutions_root()
    }

    /// Returns the latest block coinbase target.
    pub fn latest_coinbase_target(&self) -> u64 {
        self.current_block.read().block.coinbase_target()
    }

    /// Returns the latest block proof target.
    pub fn latest_proof_target(&self) -> u64 {
        self.current_block.read().block.proof_target()
    }

    /// Returns the last coinbase target.
    pub fn last_coinbase_target(&self) -> u64 {
        self.current_block.read().block.last_coinbase_target()
    }

    /// Returns the last coinbase timestamp.
    pub fn last_coinbase_timestamp(&self) -> i64 {
        self.current_block.read().block.last_coinbase_timestamp()
    }

    /// Returns the latest block timestamp.
    pub fn latest_timestamp(&self) -> i64 {
        self.current_block.read().block.timestamp()
    }

    /// Returns the latest block transactions.
    pub fn latest_transactions(&self) -> Transactions<N> {
        self.latest_block_snapshot().transactions().clone()
    }
}

impl<N: Network, C: ConsensusStorage<N>> Ledger<N, C> {
    /// Returns the unspent `credits.aleo` records.
    pub fn find_unspent_credits_records(&self, view_key: &ViewKey<N>) -> Result<RecordMap<N>> {
        let microcredits = Identifier::from_str("microcredits")?;
        Ok(self
            .find_records(view_key, RecordsFilter::Unspent)?
            .filter(|(_, record)| {
                // TODO (raychu86): Find cleaner approach and check that the record is associated with the `credits.aleo` program
                match record.data().get(&microcredits) {
                    Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => !amount.is_zero(),
                    _ => false,
                }
            })
            .collect::<IndexMap<_, _>>())
    }

    /// Creates a deploy transaction.
    ///
    /// The `priority_fee_in_microcredits` is an additional fee **on top** of the deployment fee.
    pub fn create_deploy<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        program: &Program<N>,
        priority_fee_in_microcredits: u64,
        query: Option<&dyn QueryTrait<N>>,
        rng: &mut R,
    ) -> Result<Transaction<N>, CreateDeployError> {
        // Fetch the unspent records.
        let records = self.find_unspent_credits_records(&ViewKey::try_from(private_key)?)?;
        if records.len().is_zero() {
            return Err(anyhow!("The Aleo account has no records to spend.").into());
        }
        let mut records = records.values();

        // Prepare the fee record.
        let fee_record = Some(records.next().unwrap().clone());

        // Create a new deploy transaction.
        Ok(self.vm.deploy(private_key, program, fee_record, priority_fee_in_microcredits, query, rng)?)
    }

    /// Creates a transfer transaction.
    ///
    /// The `priority_fee_in_microcredits` is an additional fee **on top** of the execution fee.
    pub fn create_transfer<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        to: Address<N>,
        amount_in_microcredits: u64,
        priority_fee_in_microcredits: u64,
        query: Option<&dyn QueryTrait<N>>,
        rng: &mut R,
    ) -> Result<Transaction<N>, CreateTransferError> {
        // Fetch the unspent records.
        let records = self.find_unspent_credits_records(&ViewKey::try_from(private_key)?)?;
        if records.len() < 2 {
            return Err(anyhow!("The Aleo account does not have enough records to spend.").into());
        }
        let mut records = records.values();

        // Prepare the inputs.
        let inputs = [
            Value::Record(records.next().unwrap().clone()),
            Value::from_str(&format!("{to}"))?,
            Value::from_str(&format!("{amount_in_microcredits}u64"))?,
        ];

        // Prepare the fee.
        let fee_record = Some(records.next().unwrap().clone());

        // Create a new execute transaction.
        Ok(self.vm.execute(
            private_key,
            ("credits.aleo", "transfer_private"),
            inputs.iter(),
            fee_record,
            priority_fee_in_microcredits,
            query,
            rng,
        )?)
    }
}

#[cfg(feature = "rocks")]
impl<N: Network, C: ConsensusStorage<N>> Drop for InnerLedger<N, C> {
    fn drop(&mut self) {
        // Cache the block tree in order to speed up the next startup; this operation
        // is guaranteed to conclude as long as the destructors are allowed to run
        // (a clean shutdown, panic = "unwind", an explicit call to `drop`, etc.).
        // At the moment this code is executed, the Ledger is guaranteed to be owned
        // exclusively by this method, so no other activity may interrupt it.
        if let Err(e) = self.vm.block_store().cache_block_tree() {
            error!("Couldn't cache the block tree: {e}");
        }
    }
}

pub mod prelude {
    pub use crate::{Ledger, authority, block, block::*, committee, helpers::*, narwhal, puzzle, query, store};
}
