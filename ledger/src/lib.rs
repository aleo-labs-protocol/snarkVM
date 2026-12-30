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
pub use snarkvm_synthesizer::vm::TransactionRootsStatus;

mod check_next_block;
pub use check_next_block::{CheckBlockError, CommitmentsBuildError, PendingBlock};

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
    BlockStorage,
    BlockStore,
    CommitmentsTreeError,
    ConsensusStorage,
    ConsensusStore,
    IncompatibleStore,
    StorageMode,
    aleo_secondary_ledger_dir,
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
use std::{
    borrow::Cow,
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use time::OffsetDateTime;

use rayon::prelude::*;

pub type RecordMap<N> = IndexMap<Field<N>, Record<N, Plaintext<N>>>;

/// The capacity of the LRU cache holding the recently queried committees.
const COMMITTEE_CACHE_SIZE: usize = 16;

/// The number of heights that one step of the build of the record commitments tree reads. A step cannot
/// be interrupted, so a stop of the build waits for the step in progress. Unit tests use a few heights,
/// so a short chain takes several steps.
const COMMITMENTS_BUILD_STEP_HEIGHTS: u32 = if cfg!(test) { 4 } else { 1_000 };

/// The least time between two progress logs of the build of the record commitments tree.
const COMMITMENTS_BUILD_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// The pause of the build of the record commitments tree before its next step, after a step that changed
/// nothing with the maps at the latest block. Such a step waits for the block store: the tree becomes ready
/// only between the commit of one block and the insert of the next.
const COMMITMENTS_BUILD_STALL_PAUSE: Duration = Duration::from_millis(5);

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
/// ## The record commitments tree
///
/// The block store holds the record commitments tree, which is *ready* or *behind*:
/// a store that holds blocks without the tree's maps, as one written by an earlier version, opens *behind*.
/// If the tree is behind when the ledger loads, and the store is not a secondary instance,
/// the ledger starts the thread `commitments-tree`. Each load function starts it as its last step:
/// the thread writes to the store, so [`Ledger::load`] starts it only after its checks of the genesis block
/// and of random blocks have passed. A load that fails starts no thread.
/// The thread calls [`BlockStore::advance_commitments_tree`] until the tree is ready, and then ends.
/// It also ends at the first step that fails, and between two steps after a stop.
/// [`Ledger::stop_commitments_build`] and the drop of the last clone of the ledger each stop the thread and join it.
/// The ledger starts no other thread, and the next load resumes the build from the watermark.
/// The steps run on a `rayon` pool that the thread owns, not on the global pool.
/// The thread holds a clone of the block store, not the ledger, and takes none of the locks above.
///
/// One step follows the other without a pause, with one exception.
/// The tree becomes ready only while its maps reach the latest block and the store holds no block between
/// its insert and its commit, which is the time of the finalize of that block.
/// A step that finds the maps at the latest block and cannot make the tree ready writes nothing.
/// The first such step counts the record commitments for the size check; each later one returns at once.
/// After a second such step, the thread pauses for `COMMITMENTS_BUILD_STALL_PAUSE` before each next step,
/// until a step changes the watermark or the latest block.
///
/// From `ConsensusVersion::V25` on, the header of a block holds the root of the tree after the block.
/// So the `prepare_advance_to_next_*_block` functions need a ready tree when the next block is at such a height,
/// and so do [`Ledger::check_block_content`], [`Ledger::check_next_block`], and [`Ledger::advance_to_next_block`]
/// when their block is at the next height.
/// If the tree is behind then, they release `advance_lock`, wait until the thread ends, and take `advance_lock` again.
/// They return an error if the thread fails, if a stop ends it before the tree is ready,
/// or if no thread builds the tree, as on a secondary instance.
/// They do not wait in the other cases:
/// - Below that version, and once the tree is ready. The ledger advances while the thread builds the tree.
/// - With a block that is not at the next height. The checks of the call reject that block with their own error.
/// - In [`Ledger::check_block_subdag`], and in the subDAG check of [`Ledger::check_next_block`], which do not
///   read the root.
///
/// `commitments_build` holds the state of the thread:
/// - `ready`: set once the ledger has seen the tree ready. A ready tree stays ready while its store is open.
/// - `stop`: set by a stop, and never reset. The thread reads it before each step.
/// - `state`: whether the thread runs, the error it failed with, and whether a stop ended it before the tree was ready.
/// - `running`: the thread holds it for writing while it runs. A function that waits for the thread reads it.
/// - `thread`: the handle of the thread. A stop holds this lock while it joins the thread.
///
/// ## Lock order
///
/// `advance_lock` comes first. The cache locks are leaf locks: code holds one only to copy or swap a value,
/// and takes no other lock while it holds it. So no code takes `advance_lock` while it holds `current_block`.
///
/// `commitments_build.state` is a leaf lock too. No code holds `commitments_build.running` together with
/// `advance_lock` or a cache lock: the thread takes neither, and a function that waits for the thread
/// reads `running` while it holds no other lock of the ledger.
/// A stop holds `commitments_build.thread` across its join, and no other lock of the ledger.
/// The thread does not take it.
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
/// - Do not wait for the record commitments tree while you hold `advance_lock` or a cache lock.
///   The wait lasts as long as the build of the tree, and every check, preparation, and advance would wait with it.
/// - A function that waits for the record commitments tree blocks its thread until the build ends.
///   On a `rayon` pool, it keeps a thread of that pool for that time.
/// - A caller that waits for the record commitments tree keeps the ledger alive. So the drop of every other
///   clone does not stop the thread, and the wait lasts until the tree is ready.
///   Only [`Ledger::stop_commitments_build`] ends that wait earlier.
/// - Do not join the thread `commitments-tree` while you hold `advance_lock` or a cache lock.
///   The join lasts as long as the step in progress.
/// - Do not take `advance_lock`, and do not run steps on the global `rayon` pool, on the thread `commitments-tree`.
///   A holder of `advance_lock` works on the global pool, and the steps mostly wait for disk reads.
/// - Do not start the thread `commitments-tree` before the last check of a load. The thread clears and writes
///   the maps of the tree, and a load that fails must leave the store as it found it.
/// - Do not call one step after the other without the pause above. With the maps at the latest block,
///   a step returns at once for the whole finalize of a block, and takes the write lock of the trees of the
///   block store each time once the size check has passed.
/// - Below `ConsensusVersion::V25` no function waits for the tree, so blocks can follow one another without a gap.
///   The thread then makes the tree ready only when a step falls between the commit of one block and the
///   insert of the next.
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

    /// The build of the record commitments tree of the block store. See the locking section of [`Ledger`].
    commitments_build: CommitmentsBuild,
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

/// The state of the thread that builds the record commitments tree of the block store.
#[derive(Debug, PartialEq, Eq)]
enum CommitmentsBuildState {
    /// No thread runs: none started, or the thread made the tree ready.
    Idle,
    /// The thread runs.
    Running,
    /// A stop ended the thread before the tree was ready. The ledger starts no other thread.
    Stopped,
    /// The thread ended with this error, or failed to start. The ledger starts no other thread.
    Failed(String),
}

/// What the ledger shares with the thread that builds the record commitments tree.
struct CommitmentsBuildSignal {
    /// `true` once the ledger has seen the tree ready. A ready tree stays ready while its store is open,
    /// so this is never reset.
    ready: AtomicBool,
    /// Set by [`Ledger::stop_commitments_build`] and by the drop of the ledger, so that the thread ends
    /// after its current step. It is never reset.
    stop: AtomicBool,
    /// A leaf lock. See the locking section of [`Ledger`].
    state: Mutex<CommitmentsBuildState>,
    /// The thread holds this lock for writing while it runs, from before `Ledger::start_commitments_build`
    /// returns. A read of it waits for the thread to end. See the locking section of [`Ledger`].
    running: RwLock<()>,
    /// The number of waits for the thread that have begun.
    #[cfg(test)]
    waits: std::sync::atomic::AtomicUsize,
}

/// The build of the record commitments tree of the block store, on a thread of the ledger.
struct CommitmentsBuild {
    /// What the thread shares with the ledger.
    signal: Arc<CommitmentsBuildSignal>,
    /// The thread, if one started and no stop has joined it. A stop holds this lock across its join.
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl CommitmentsBuild {
    /// Returns the build of a ledger that has started no thread.
    fn new() -> Self {
        let signal = CommitmentsBuildSignal {
            ready: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            state: Mutex::new(CommitmentsBuildState::Idle),
            running: RwLock::new(()),
            #[cfg(test)]
            waits: Default::default(),
        };
        Self { signal: Arc::new(signal), thread: Mutex::new(None) }
    }

    /// Stops the thread, if one runs, and waits for it: the step in progress finishes, then the thread is
    /// joined. A concurrent call returns only after that join. A call with no thread to join changes
    /// only the stop flag.
    fn stop_and_join(&self) {
        self.signal.stop.store(true, SeqCst);
        // Held until this function returns, so that a concurrent call waits for the join.
        let mut joining = self.thread.lock();
        let Some(thread) = joining.take() else {
            return;
        };
        let running = !thread.is_finished();
        if running {
            info!("Waiting for the build of the record commitments tree to finish its step");
        }
        let timer = Instant::now();
        // A failed join means the thread panicked, and the process is aborting.
        let _ = thread.join();
        if running {
            info!(
                "Waited {:.1} s for the build of the record commitments tree to finish its step",
                timer.elapsed().as_secs_f64()
            );
        }
    }
}

/// Runs the steps that build the record commitments tree of `store`, until the tree is ready or `signal`
/// says to stop. Returns whether the tree is ready.
///
/// The steps run on a `rayon` pool of this thread, with as many threads as the global pool has. One step
/// follows the other, with a pause of [`COMMITMENTS_BUILD_STALL_PAUSE`] only after a step that left the
/// tree behind with the maps at the latest block, as the step before it did.
fn build_commitments_tree<N: Network, B: BlockStorage<N>>(
    store: &BlockStore<N, B>,
    signal: &CommitmentsBuildSignal,
    #[cfg(test)] gate: Option<&CommitmentsBuildGate>,
) -> Result<bool> {
    // This thread is in no pool, so this is the size of the global pool.
    let num_threads = rayon::current_num_threads();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .thread_name(|index| format!("commitments-tree-{index}"))
        .build()?;
    let timer = Instant::now();
    let mut logged = timer;
    let mut previous = None;
    loop {
        #[cfg(test)]
        if let Some(gate) = gate {
            gate.wait(|| signal.stop.load(SeqCst));
        }
        if signal.stop.load(SeqCst) {
            #[cfg(test)]
            if let Some(gate) = gate {
                gate.stop();
            }
            info!("Stopped the build of the record commitments tree; the next start resumes it");
            return Ok(false);
        }
        let progress = pool.install(|| {
            #[cfg(test)]
            if let Some(gate) = gate {
                gate.record_pool();
            }
            store.advance_commitments_tree(COMMITMENTS_BUILD_STEP_HEIGHTS)
        })?;
        #[cfg(test)]
        if let Some(gate) = gate {
            gate.finished.fetch_add(1, SeqCst);
        }
        if progress.ready {
            info!("Built the record commitments tree in {:.1} s", timer.elapsed().as_secs_f64());
            return Ok(true);
        }
        if logged.elapsed() >= COMMITMENTS_BUILD_LOG_INTERVAL {
            info!(
                "Building the record commitments tree: its maps reach block {} of {} after {:.0} s",
                display_height(progress.watermark_height),
                display_height(progress.tip_height),
                timer.elapsed().as_secs_f64()
            );
            logged = Instant::now();
        }
        // A step that moved the watermark, or that cleared entries of maps without a watermark, has more to do.
        let at_tip = progress.watermark_height.is_some() && progress.watermark_height == progress.tip_height;
        if at_tip && previous == Some(progress) {
            #[cfg(test)]
            if let Some(gate) = gate {
                gate.pauses.fetch_add(1, SeqCst);
            }
            std::thread::sleep(COMMITMENTS_BUILD_STALL_PAUSE);
        }
        previous = Some(progress);
    }
}

/// Returns `height` for a log, or `none`.
fn display_height(height: Option<u32>) -> String {
    height.map_or_else(|| "none".to_string(), |height| height.to_string())
}

/// A test's control over the thread that builds the record commitments tree: the thread waits before
/// each step until the test has released more steps than have started, or until it is stopping.
#[cfg(test)]
#[derive(Default)]
struct CommitmentsBuildGate {
    /// The steps the test has released.
    released: std::sync::atomic::AtomicUsize,
    /// The steps the thread has started.
    started: std::sync::atomic::AtomicUsize,
    /// The steps the thread has finished without an error.
    finished: std::sync::atomic::AtomicUsize,
    /// The pauses the thread has made between two steps.
    pauses: std::sync::atomic::AtomicUsize,
    /// For each step, the name of the thread that ran it, and the number of threads of its `rayon` pool.
    pools: Mutex<Vec<(Option<String>, usize)>>,
    /// The time the thread takes to stop, in milliseconds, as a step in progress takes.
    stop_millis: std::sync::atomic::AtomicU64,
    /// `true` once the thread has stopped.
    stopped: AtomicBool,
}

#[cfg(test)]
impl CommitmentsBuildGate {
    /// Makes the next ledger that this thread loads hold its build at the returned gate.
    #[cfg(feature = "rocks")]
    fn hold_next_build() -> Arc<Self> {
        let gate = Arc::new(Self::default());
        COMMITMENTS_BUILD_GATE.with(|next| *next.borrow_mut() = Some(gate.clone()));
        gate
    }

    /// Releases `steps` more steps, and waits until the thread has finished them.
    #[cfg(feature = "rocks")]
    fn run(&self, steps: usize) {
        let target = self.released.fetch_add(steps, SeqCst) + steps;
        let timer = Instant::now();
        while self.finished.load(SeqCst) < target {
            assert!(timer.elapsed() < Duration::from_secs(120), "The build did not finish {target} steps");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Records the thread that runs a step, and its `rayon` pool.
    fn record_pool(&self) {
        let name = std::thread::current().name().map(str::to_string);
        self.pools.lock().push((name, rayon::current_num_threads()));
    }

    /// Stops the thread, after the time a test set for it.
    fn stop(&self) {
        std::thread::sleep(Duration::from_millis(self.stop_millis.load(SeqCst)));
        self.stopped.store(true, SeqCst);
    }

    /// Releases every step.
    #[cfg(feature = "rocks")]
    fn open(&self) {
        self.released.store(usize::MAX, SeqCst);
    }

    /// Waits for a released step, or for `stopping`.
    fn wait(&self, stopping: impl Fn() -> bool) {
        while self.released.load(SeqCst) <= self.started.load(SeqCst) {
            if stopping() {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.started.fetch_add(1, SeqCst);
    }
}

#[cfg(test)]
thread_local! {
    /// The gate of the build of the next ledger that this thread loads, if a test holds that build.
    static COMMITMENTS_BUILD_GATE: std::cell::RefCell<Option<Arc<CommitmentsBuildGate>>> =
        const { std::cell::RefCell::new(None) };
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

        // Build the record commitments tree, if the store holds blocks without it.
        ledger.start_commitments_build()?;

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
        let ledger = Self::load_unchecked_inner(genesis_block, storage_mode, LoadOptions::default())?;
        ledger.start_commitments_build()?;
        Ok(ledger)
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
        let ledger = Self::load_unchecked_inner(genesis_block, storage_mode, options)?;
        ledger.start_commitments_build()?;
        Ok(ledger)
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

        // The ledger is built only after the checks below, in this function, so one of them that fails does
        // not write the block tree back to its cache file. Opening the store tries to remove that file, so
        // the next start rebuilds the tree. The checks of the callers come after the ledger is built: a load
        // that fails one of them drops the ledger, and that drop caches the block tree again, and the record
        // commitments tree if it is ready.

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
            commitments_build: CommitmentsBuild::new(),
        }));

        // Set the epoch prover cache.
        *ledger.epoch_provers_cache.write() = ledger.load_epoch_provers();

        timing_event!("Initialize ledger");
        drop(timer);
        Ok(ledger)
    }

    /// Starts the thread that builds the record commitments tree of the block store, if the tree is behind
    /// and this instance can build it. A secondary instance cannot: its primary builds the tree.
    ///
    /// Each public load function calls it as its last step, after its checks of the store, because the
    /// thread writes to the store.
    ///
    /// A panic on the thread aborts the process.
    fn start_commitments_build(&self) -> Result<()> {
        let store = self.vm.block_store();
        let signal = &self.commitments_build.signal;
        let progress = store.commitments_progress()?;
        if progress.ready {
            signal.ready.store(true, SeqCst);
            return Ok(());
        }
        if aleo_secondary_ledger_dir(N::ID, store.storage_mode()).is_some() {
            return Ok(());
        }
        info!(
            "Building the record commitments tree: its maps reach block {} of {}; this can take a while",
            display_height(progress.watermark_height),
            display_height(progress.tip_height)
        );
        #[cfg(test)]
        let gate = COMMITMENTS_BUILD_GATE.with(|gate| gate.borrow_mut().take());
        let (started, has_started) = std::sync::mpsc::channel();
        let (store, signal) = (store.clone(), signal.clone());
        let build = move || {
            let _running = signal.running.write();
            // The receiver waits for this message, so it is still there.
            let _ = started.send(());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                build_commitments_tree(
                    &store,
                    &signal,
                    #[cfg(test)]
                    gate.as_deref(),
                )
            }));
            let state = match result {
                Ok(Ok(true)) => {
                    signal.ready.store(true, SeqCst);
                    CommitmentsBuildState::Idle
                }
                Ok(Ok(false)) => CommitmentsBuildState::Stopped,
                Ok(Err(error)) => {
                    error!("Failed to build the record commitments tree: {error:#}");
                    CommitmentsBuildState::Failed(format!("{error:#}"))
                }
                Err(_) => {
                    error!("The build of the record commitments tree panicked");
                    std::process::abort();
                }
            };
            // The state is set before `running` is released, so a waiter that wakes reads it.
            *signal.state.lock() = state;
        };
        let build_state = &self.commitments_build.signal.state;
        *build_state.lock() = CommitmentsBuildState::Running;
        match std::thread::Builder::new().name("commitments-tree".into()).spawn(build) {
            Ok(thread) => {
                // Wait until the thread holds `running`, so that every wait finds it held.
                let _ = has_started.recv();
                *self.commitments_build.thread.lock() = Some(thread);
            }
            Err(error) => {
                error!("Failed to start the build of the record commitments tree: {error}");
                *build_state.lock() = CommitmentsBuildState::Failed(format!("Failed to start its thread: {error}"));
            }
        }
        Ok(())
    }

    /// Stops the thread that builds the record commitments tree of the block store, and returns once the
    /// thread has ended: the step in progress finishes, then the thread is joined.
    /// This function blocks its thread for that time, which can be minutes on a large store.
    ///
    /// After it returns, no thread of this ledger writes the tree, and the ledger starts no other thread.
    /// The next load of the ledger resumes the build from the watermark.
    ///
    /// If the step in progress makes the tree ready, the tree is ready, and no function fails.
    /// Otherwise the tree stays behind, and from `ConsensusVersion::V25` on, each check, preparation, and
    /// advance of the next block returns [`CheckBlockError::CommitmentsTreeUnavailable`] with the cause
    /// [`CommitmentsBuildError::Stopped`]: a call that waits
    /// for the tree returns it when the thread ends, and a later call returns it at once.
    /// The ledger then does not advance to such a block. The error says nothing about the block.
    /// Below that version, the ledger checks, prepares, and adds blocks as before.
    ///
    /// The drop of the last clone of the ledger also stops the thread. A caller that waits for the tree
    /// keeps the ledger alive, so no drop ends its wait. Call this function to end the wait, for example
    /// before a node drains its block sync at shutdown.
    ///
    /// This function changes nothing if the tree is ready, if the ledger started no thread, or if the
    /// thread has ended. It can be called more than once, and from more than one thread: each call returns
    /// only once the thread has ended.
    pub fn stop_commitments_build(&self) {
        self.commitments_build.stop_and_join();
    }

    /// Returns the height of the next block if that block needs the record commitments tree and the
    /// ledger has not seen the tree ready, and `None` otherwise. Also `None` for a call with a block at
    /// `block_height` that is not the next height: the checks of the call reject that block without the tree.
    ///
    /// The height is that of one block only under `advance_lock`.
    fn next_height_without_commitments_tree(&self, block_height: Option<u32>) -> Result<Option<u32>> {
        if self.commitments_build.signal.ready.load(SeqCst) {
            return Ok(None);
        }
        let height = self.latest_height().saturating_add(1);
        if block_height.is_some_and(|block_height| block_height != height) {
            return Ok(None);
        }
        Ok((N::CONSENSUS_VERSION(height)? >= ConsensusVersion::V25).then_some(height))
    }

    /// Waits until the record commitments tree is ready, for the block at `height`, which needs it.
    /// Fails if the tree stays behind: the build failed, a stop ended it, or no thread builds the tree.
    /// After a stop that left the tree behind, it fails without a wait.
    ///
    /// The wait takes as long as the build. Call it with no lock of the ledger held.
    fn wait_for_commitments_tree(&self, height: u32) -> Result<(), CommitmentsBuildError> {
        let signal = &self.commitments_build.signal;
        if *signal.state.lock() == CommitmentsBuildState::Running {
            warn!("Block {height} waits for the build of the record commitments tree");
            let timer = Instant::now();
            #[cfg(test)]
            signal.waits.fetch_add(1, SeqCst);
            // The thread holds `running` for writing until it ends.
            drop(signal.running.read());
            info!(
                "Block {height} waited {:.1} s for the build of the record commitments tree",
                timer.elapsed().as_secs_f64()
            );
        }
        if signal.ready.load(SeqCst) {
            return Ok(());
        }
        if let CommitmentsBuildState::Failed(error) = &*signal.state.lock() {
            return Err(CommitmentsBuildError::Failed { error: error.clone() });
        }
        if *signal.state.lock() == CommitmentsBuildState::Stopped {
            return Err(CommitmentsBuildError::Stopped);
        }
        // No thread builds the tree. The tree is ready only if another caller of the steps built it.
        let store = self.vm.block_store();
        let root = store.current_commitments_root().map_err(CommitmentsTreeError::into_anyhow);
        let root = match aleo_secondary_ledger_dir(N::ID, store.storage_mode()) {
            // The tree of a secondary instance stays as it was at the open.
            Some(_) => root.context(
                "This secondary instance cannot build the record commitments tree, and must be reopened after its \
                 primary has built it",
            ),
            None => root,
        };
        root.map_err(|error| CommitmentsBuildError::NotRunning { error })?;
        signal.ready.store(true, SeqCst);
        Ok(())
    }

    /// Returns the guard of `advance_lock` that `lock` takes, for a check, a preparation, or an advance of the
    /// next block. A check or an advance gives the height of its block, `block_height`.
    ///
    /// If the next block needs the record commitments tree and the tree is behind, this first waits for the
    /// tree, without the lock. Fails with [`CheckBlockError::CommitmentsTreeUnavailable`] if the tree stays
    /// behind, as after [`Self::stop_commitments_build`]. A call with a block at another height than the
    /// next does not wait.
    fn lock_advance_for_next_block<G>(
        &self,
        block_height: Option<u32>,
        lock: impl Fn() -> G,
    ) -> Result<G, CheckBlockError<N>> {
        loop {
            let guard = lock();
            let Some(height) = self.next_height_without_commitments_tree(block_height)? else {
                return Ok(guard);
            };
            drop(guard);
            self.wait_for_commitments_tree(height)
                .map_err(|cause| CheckBlockError::CommitmentsTreeUnavailable { height, cause })?;
        }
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

    /// Caches the block tree in its file in the ledger directory, from which the next load takes it. The
    /// record commitments tree is cached only when the ledger is dropped.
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
    /// behind. The failure says nothing about the block. A caller that took `advance_lock` with
    /// [`Self::lock_advance_for_next_block`] has waited for the tree.
    fn next_commitments_root(&self, height: u32, transactions: &Transactions<N>) -> Result<Option<CommitmentsRoot<N>>> {
        if N::CONSENSUS_VERSION(height)? < ConsensusVersion::V25 {
            return Ok(None);
        }
        let root = self
            .vm
            .block_store()
            .commitments_root_after(height, transactions)
            .map_err(CommitmentsTreeError::into_anyhow)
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

    /// Fails if the header of `block` has a commitments root other than `expected`. Passes if either is absent:
    /// [`Self::check_commitments_root_presence`] makes that check.
    fn check_commitments_root(block: &Block<N>, expected: Option<CommitmentsRoot<N>>) -> Result<()> {
        match (block.header().commitments_root(), expected) {
            (Some(found), Some(expected)) if found != expected => bail!(
                "Commitments root is incorrect in block {} (found '{found}', expected '{expected}')",
                block.height()
            ),
            _ => Ok(()),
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

impl<N: Network, C: ConsensusStorage<N>> Drop for InnerLedger<N, C> {
    fn drop(&mut self) {
        // The thread holds a clone of the block store, so it ends before the store is used below.
        self.commitments_build.stop_and_join();

        // Cache the block tree and the record commitments tree in order to speed up the next
        // startup; this operation is guaranteed to conclude as long as the destructors are
        // allowed to run (a clean shutdown, panic = "unwind", an explicit call to `drop`, etc.).
        // At the moment this code is executed, the Ledger is guaranteed to be owned
        // exclusively by this method, so no other activity may interrupt it.
        // The files are independent: a failure to write one does not stop the write of the other.
        #[cfg(feature = "rocks")]
        {
            if let Err(e) = self.vm.block_store().cache_block_tree() {
                error!("Couldn't cache the block tree: {e}");
            }
            if let Err(e) = self.vm.block_store().cache_commitments_tree() {
                error!("Couldn't cache the record commitments tree: {e}");
            }
        }
    }
}

pub mod prelude {
    pub use crate::{Ledger, authority, block, block::*, committee, helpers::*, narwhal, puzzle, query, store};
}
