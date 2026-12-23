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

pub mod confirmed_tx_type;
pub use confirmed_tx_type::*;

mod authority_compaction;
use authority_compaction::CompactionState;
mod cache;
use cache::BlockCache;
mod commitments_tree;
pub(crate) use commitments_tree::CommitmentsMapsWrite;
use commitments_tree::{
    BuildingTree,
    UpgradeLeafIndex,
    check_header_commitments_root,
    commitment_leaves,
    find_upgrade_leaf_index,
    insert_block_commitments,
    open_commitments_tree,
    remove_block_commitments,
};
pub use commitments_tree::{
    CommitmentsTreeError,
    CommitmentsTreeProgress,
    CommitmentsTreeUpdate,
    commitments_anchor_height,
};

use crate::{
    TransactionStorage,
    TransactionStore,
    TransitionStorage,
    TransitionStore,
    atomic_batch_scope,
    helpers::{Map, MapRead},
};
use console::{
    network::prelude::*,
    program::{BlockTree, CommitmentsPath, CommitmentsTree, HeaderLeaf, ProgramID, StatePath},
    types::Field,
};
use snarkvm_ledger_authority::Authority;
use snarkvm_ledger_block::{
    Block,
    ConfirmedTransaction,
    Header,
    Ratifications,
    Rejected,
    Solutions,
    Transaction,
    Transactions,
};
use snarkvm_ledger_narwhal_batch_certificate::BatchCertificate;
use snarkvm_ledger_narwhal_batch_header::BatchHeader;
use snarkvm_ledger_puzzle::{Solution, SolutionID};
use snarkvm_synthesizer_program::{FinalizeOperation, Program};
#[cfg(feature = "rocks")]
use snarkvm_utilities::aleo_ledger_dir;
use snarkvm_utilities::{
    StorageMode,
    aleo_secondary_ledger_dir,
    locks::{Mutex, RwLock, RwLockReadGuard},
};

use anyhow::{Context, Result};
use std::{borrow::Cow, sync::Arc};
#[cfg(feature = "rocks")]
use std::{fs, io::BufWriter};
use tracing::{debug, info};

use rayon::prelude::*;

/// Separates the confirmed transaction into a tuple.
#[allow(clippy::type_complexity)]
fn to_confirmed_tuple<N: Network>(
    confirmed: ConfirmedTransaction<N>,
) -> Result<(ConfirmedTxType<N>, Transaction<N>, Vec<FinalizeOperation<N>>)> {
    match confirmed {
        ConfirmedTransaction::AcceptedDeploy(index, tx, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::AcceptedDeploy(index), tx, finalize_operations))
        }
        ConfirmedTransaction::AcceptedExecute(index, tx, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::AcceptedExecute(index), tx, finalize_operations))
        }
        ConfirmedTransaction::RejectedDeploy(index, tx, rejected, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::RejectedDeploy(index, rejected), tx, finalize_operations))
        }
        ConfirmedTransaction::RejectedExecute(index, tx, rejected, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::RejectedExecute(index, rejected), tx, finalize_operations))
        }
        ConfirmedTransaction::AcceptedBuiltin(index, tx, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::AcceptedBuiltin(index), tx, finalize_operations))
        }
        ConfirmedTransaction::RejectedBuiltin(index, tx, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::RejectedBuiltin(index), tx, finalize_operations))
        }
        ConfirmedTransaction::AcceptedSignedExecution(index, tx, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::AcceptedSignedExecution(index), tx, finalize_operations))
        }
        ConfirmedTransaction::RejectedSignedExecution(index, tx, finalize_operations) => {
            // Return the confirmed tuple.
            Ok((ConfirmedTxType::RejectedSignedExecution(index), tx, finalize_operations))
        }
    }
}

fn to_confirmed_transaction<N: Network>(
    confirmed_type: ConfirmedTxType<N>,
    transaction: Transaction<N>,
    finalize_operations: Vec<FinalizeOperation<N>>,
) -> Result<ConfirmedTransaction<N>> {
    match confirmed_type {
        ConfirmedTxType::AcceptedDeploy(index) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::accepted_deploy(index, transaction, finalize_operations)
        }
        ConfirmedTxType::AcceptedExecute(index) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::accepted_execute(index, transaction, finalize_operations)
        }
        ConfirmedTxType::RejectedDeploy(index, rejected) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::rejected_deploy(index, transaction, rejected, finalize_operations)
        }
        ConfirmedTxType::RejectedExecute(index, rejected) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::rejected_execute(index, transaction, rejected, finalize_operations)
        }
        ConfirmedTxType::AcceptedBuiltin(index) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::accepted_builtin(index, transaction, finalize_operations)
        }
        ConfirmedTxType::RejectedBuiltin(index) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::rejected_builtin(index, transaction, finalize_operations)
        }
        ConfirmedTxType::AcceptedSignedExecution(index) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::accepted_signed_execution(index, transaction, finalize_operations)
        }
        ConfirmedTxType::RejectedSignedExecution(index) => {
            // Return the confirmed transaction.
            ConfirmedTransaction::rejected_signed_execution(index, transaction, finalize_operations)
        }
    }
}

/// The prefix of the block tree cache file, used to recognize its format.
///
/// Bump the trailing digits whenever the cached payload changes, so that a cache
/// file written by an older version is discarded instead of failing to decode.
#[cfg(feature = "rocks")]
pub(crate) const BLOCK_TREE_CACHE_PREFIX: &[u8; 12] = b"aleo.tree.01";

/// Returns the path to the block tree cache file, or `None` if the block tree is not to be cached.
pub(crate) fn block_tree_cache_path<N: Network, B: BlockStorage<N>>(storage: &B) -> Option<std::path::PathBuf> {
    tree_cache_path::<N, B>(storage, "block_tree")
}

/// Returns the path to the cache file of the record commitments tree, or `None` if the tree is not to be
/// cached. The file is beside the block tree cache file, and independent of it.
///
/// Only a store whose storage keeps the file has a path, so no other store reads, writes or removes a
/// file in its ledger directory, which may be the directory of a node.
fn commitments_tree_cache_path<N: Network, B: BlockStorage<N>>(storage: &B) -> Option<std::path::PathBuf> {
    match storage.keeps_commitments_tree_cache() {
        true => tree_cache_path::<N, B>(storage, "commitments_tree"),
        false => None,
    }
}

/// Returns the path to the cache file `file_name` of a tree, in the ledger directory, or `None` if the
/// trees are not to be cached.
#[cfg_attr(not(feature = "rocks"), allow(unused_variables))]
fn tree_cache_path<N: Network, B: BlockStorage<N>>(storage: &B, file_name: &str) -> Option<std::path::PathBuf> {
    #[cfg(feature = "rocks")]
    {
        // A secondary instance must not touch the primary's cache, and it can't keep one of its own
        // either, as it catches up with the primary on startup, which would make its cache stale.
        if aleo_secondary_ledger_dir(N::ID, storage.storage_mode()).is_some() {
            return None;
        }

        let mut path = aleo_ledger_dir(N::ID, storage.storage_mode());
        path.push(file_name);
        Some(path)
    }
    #[cfg(not(feature = "rocks"))]
    {
        None
    }
}

fn missing_block_in_tree_error(height: u32, block_tree_cache_path: Option<&std::path::Path>) -> String {
    match block_tree_cache_path {
        Some(path) => format!(
            "Block {height} exists in tree but not in storage;\
            perhaps you used a wrong block tree cache file at '{}'?",
            path.display()
        ),
        None => format!(
            "Block {height} exists in tree but not in storage;\
            perhaps you used a wrong block tree cache file?"
        ),
    }
}

/// The network's standard authority retention window: the number of recent blocks whose authority data
/// a pruning node keeps.
///
/// At the ideal block time of 2.5 seconds, the network produces `60 * 60 * 24 / 2.5 = 34,560` blocks
/// per day, so retaining 500,000 blocks keeps roughly two weeks of authority data before pruning.
pub const AUTHORITY_RETENTION_BLOCKS: u32 = 500_000;

/// Returns the smallest allowed retention window, in blocks.
///
/// Recent authorities are read back by the block cache at open (the last `BLOCK_CACHE_SIZE` blocks), by
/// `check_next_block` (certificates up to `MAX_GC_ROUNDS - 1` rounds back) and by snarkOS when it rebuilds
/// the BFT DAG at startup (the last `MAX_GC_ROUNDS / 2` blocks). A block's anchor round is even and above
/// the previous block's, so `MAX_GC_ROUNDS` rounds span at most `MAX_GC_ROUNDS / 2` blocks. A window of
/// `MAX_GC_ROUNDS` blocks keeps twice that.
pub fn min_authority_retention_blocks<N: Network>() -> u32 {
    u32::try_from(BatchHeader::<N>::MAX_GC_ROUNDS).unwrap_or(u32::MAX)
}

/// The context of a failed startup pruning in [`BlockStore::open_with_authority_retention`]. After an
/// I/O failure the next open resumes from the watermark. A cause that reports an inconsistent store
/// says to resync it.
pub const AUTHORITY_PRUNING_FAILED: &str = "Failed to prune expired authority data";

/// Fails if `retention_blocks` is below [`min_authority_retention_blocks`].
pub fn check_authority_retention_blocks<N: Network>(retention_blocks: u32) -> Result<()> {
    let min = min_authority_retention_blocks::<N>();
    ensure!(
        retention_blocks >= min,
        "The authority retention window must be at least {min} blocks (got {retention_blocks})"
    );
    Ok(())
}

/// The keys of the block metadata map. Each key's value is raw bytes whose encoding is owned by
/// that key's getter and setter on [`BlockStorage`].
// The stored key is the variant's index, so variants may only be appended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum BlockMetadataKey {
    /// The authority-pruning watermark. See [`BlockStore::authority_pruned_below`].
    AuthorityPruned,
    /// The progress of the authority map compaction. Advisory: a missing or unreadable value means
    /// the map was never compacted.
    AuthorityCompaction,
    /// The watermark the certificate map was last compacted at. Advisory, as `AuthorityCompaction`.
    CertificateCompaction,
    /// How far the record commitments tree's maps reach, and whether they are checked. See
    /// `commitments_tree::CommitmentsWatermark`.
    CommitmentsTree,
}

/// Returns the lowest block height whose authority data a node pruning with `retention_blocks` retains
/// when the chain is at `latest_height`. What a given store has actually pruned is its watermark, see
/// [`BlockStore::authority_pruned_below`].
///
/// This assumes no rollback. After `BlockStore::remove_last_n(n)`, the stored watermark can be up to `n`
/// heights above the result, and those heights cannot be served. This is accepted: production rolls back
/// only one block, on a failed finalize with the memory backend, and BFT never rolls back committed blocks.
/// Rolling back below the watermark is not supported. A rollback that leaves fewer than `BLOCK_CACHE_SIZE`
/// blocks at or above the watermark leaves a store that fails to open, because opening reads that many of
/// the latest blocks.
pub fn oldest_retained_authority_height(latest_height: u32, retention_blocks: u32) -> u32 {
    latest_height.saturating_sub(retention_blocks.saturating_sub(1))
}

/// The number of heights pruned in one startup batch, one authority deletion each. Unit tests use a
/// small chunk, so several chunks fit in a short chain.
const AUTHORITY_PRUNING_CHUNK_HEIGHTS: u32 = if cfg!(test) { 16 } else { 10_000 };

/// Insert-time pruning logs progress at debug level once per this many blocks.
const AUTHORITY_PRUNING_LOG_INTERVAL: u32 = 10_000;

/// A block's authority, or why it is absent.
#[derive(Clone, Debug)]
pub enum BlockAuthority<N: Network> {
    /// The authority is stored.
    Present(Authority<N>),
    /// The authority has been pruned.
    Pruned,
    /// The authority is missing although it was not pruned: storage is corrupt.
    Missing,
}

/// Returns `true` if `height` is below the watermark `below`. Genesis is never pruned.
fn is_pruned_height(below: u32, height: u32) -> bool {
    (1..below).contains(&height)
}

/// Decodes the authority-pruning watermark, a little-endian `u32`.
fn decode_watermark(bytes: &[u8]) -> Result<u32> {
    let Ok(bytes) = <[u8; 4]>::try_from(bytes) else {
        bail!("Malformed authority-pruning watermark: the block store is inconsistent. Resync the store.");
    };
    Ok(u32::from_le_bytes(bytes))
}

/// The components of a block other than its authority.
struct BlockParts<N: Network> {
    previous_hash: N::BlockHash,
    header: Header<N>,
    ratifications: Ratifications<N>,
    solutions: Solutions<N>,
    aborted_solution_ids: Vec<SolutionID<N>>,
    transactions: Transactions<N>,
    aborted_transaction_ids: Vec<N::TransactionID>,
}

/// Reads every component of the block at `height` except its authority, failing on the first one that
/// is missing or inconsistent.
fn read_block_parts<N: Network, B: BlockStorage<N>>(
    storage: &B,
    block_hash: &N::BlockHash,
    height: u32,
) -> Result<BlockParts<N>> {
    let Some(header) = storage.get_block_header(block_hash)? else {
        bail!("Missing block header for block {height} ('{block_hash}')");
    };
    ensure!(header.height() == height, "Mismatching block height for block {height} ('{block_hash}')");
    let Some(previous_hash) = storage.get_previous_block_hash(height)? else {
        bail!("Missing previous block hash for block {height} ('{block_hash}')");
    };
    let Some(ratifications) = storage.get_block_ratifications(block_hash)? else {
        bail!("Missing ratifications for block {height} ('{block_hash}')");
    };
    let Ok(solutions) = storage.get_block_solutions(block_hash) else {
        bail!("Missing solutions for block {height} ('{block_hash}')");
    };
    let Some(aborted_solution_ids) = storage.get_block_aborted_solution_ids(block_hash)? else {
        bail!("Missing aborted solution IDs for block {height} ('{block_hash}')");
    };
    let Some(transactions) = storage.get_block_transactions(block_hash)? else {
        bail!("Missing transactions for block {height} ('{block_hash}')");
    };
    let Some(aborted_transaction_ids) = storage.get_block_aborted_transaction_ids(block_hash)? else {
        bail!("Missing aborted transaction IDs for block {height} ('{block_hash}')");
    };
    Ok(BlockParts {
        previous_hash,
        header,
        ratifications,
        solutions,
        aborted_solution_ids,
        transactions,
        aborted_transaction_ids,
    })
}

/// Returns the IDs of the certificates committed by an authority.
fn certificate_ids<N: Network>(authority: &Authority<N>) -> Vec<Field<N>> {
    match authority {
        Authority::Beacon(_) => Vec::new(),
        Authority::Quorum(subdag) => subdag.certificate_ids().collect(),
    }
}

/// Removes the authorities of the blocks in `heights` without reading them, and advances the
/// watermark to `heights.end`. Call it inside an atomic batch scope. While atomic writes are paused,
/// the watermark it writes is not visible to later scopes in the same pause, so a later scope must
/// start from the watermark it reads, as `BlockStorage::insert` does. Genesis is skipped; certificate
/// indexes are left to the startup pass.
fn prune_authority_heights<N: Network, B: BlockStorage<N>>(storage: &B, heights: core::ops::Range<u32>) -> Result<()> {
    for height in heights.start.max(1)..heights.end {
        let Some(block_hash) = storage.id_map().get_speculative(&height)? else {
            bail!(
                "Cannot prune the authority of block {height}: the block store has no block hash recorded at that \
                 height, so it is inconsistent. Resync the store."
            );
        };
        storage.authority_map().remove(&block_hash)?;
    }
    set_authority_pruned_below(storage, heights.end)
}

/// Returns the authority-pruning watermark, including one queued in the pending batch, so only the
/// pruning code uses it; readers use [`BlockStorage::confirmed_authority_pruned_below`].
fn speculative_authority_pruned_below<N: Network, B: BlockStorage<N>>(storage: &B) -> Result<Option<u32>> {
    storage
        .block_metadata_map()
        .get_speculative(&BlockMetadataKey::AuthorityPruned)?
        .map(|b| decode_watermark(&b))
        .transpose()
}

/// Records that the authority data of every height in `1..below` has been pruned. Call it in
/// the batch that deletes the data. The watermark never moves backwards.
fn set_authority_pruned_below<N: Network, B: BlockStorage<N>>(storage: &B, below: u32) -> Result<()> {
    debug_assert!(storage.is_atomic_in_progress(), "The watermark must share the batch of the deletes");
    if speculative_authority_pruned_below(storage)?.is_some_and(|current| current >= below) {
        return Ok(());
    }
    storage.block_metadata_map().insert(BlockMetadataKey::AuthorityPruned, below.to_le_bytes().to_vec())
}

/// Prunes, when opening storage, the authorities between the watermark and the retained window,
/// then the certificate indexes of every pruned block.
fn prune_expired_authorities<N: Network, B: BlockStorage<N>>(
    storage: &B,
    latest_height: u32,
    retention_blocks: u32,
) -> Result<()> {
    let watermark = speculative_authority_pruned_below(storage)?;
    let floor = oldest_retained_authority_height(latest_height, retention_blocks);
    if let Some(below) = prune_authority_range(storage, watermark, floor)? {
        prune_certificate_indexes(storage, below)?;
    }
    Ok(())
}

/// Prunes the authorities from the `watermark` up to `floor` in chunks, one batch each, logging
/// progress, and returns the new watermark. Each chunk advances the watermark, so an interrupted run
/// resumes where it stopped.
fn prune_authority_range<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: Option<u32>,
    floor: u32,
) -> Result<Option<u32>> {
    let start = watermark.unwrap_or(1);
    if start >= floor {
        return Ok(watermark);
    }
    let total = floor - start;
    info!("Pruning the authority data of {total} blocks below block {floor}");

    let timer = std::time::Instant::now();
    let report_every = (total / 100).max(AUTHORITY_PRUNING_CHUNK_HEIGHTS);
    let mut next_report = report_every;
    for chunk_start in (start..floor).step_by(AUTHORITY_PRUNING_CHUNK_HEIGHTS as usize) {
        let chunk_end = chunk_start.saturating_add(AUTHORITY_PRUNING_CHUNK_HEIGHTS).min(floor);
        atomic_batch_scope!(storage, { prune_authority_heights(storage, chunk_start..chunk_end) })?;

        let done = chunk_end - start;
        if done >= next_report && done < total {
            let rate = f64::from(done) / timer.elapsed().as_secs_f64().max(f64::EPSILON);
            let percent = 100.0 * f64::from(done) / f64::from(total);
            let remaining = f64::from(total - done) / rate;
            info!("Pruned {done} of {total} blocks ({percent:.0}%), {rate:.0} blocks/s, about {remaining:.0} s left");
            next_report = done + report_every;
        }
    }
    info!("Pruned the authority data below block {floor} in {:.1} s", timer.elapsed().as_secs_f64());
    Ok(Some(floor))
}

/// Removes the certificate indexes of blocks below `below`, in one pass over the certificate map.
/// It runs on every startup that prunes, since inserts leave these rows behind. The compaction
/// thread compacts the map afterwards, when that is due.
fn prune_certificate_indexes<N: Network, B: BlockStorage<N>>(storage: &B, below: u32) -> Result<()> {
    debug!("Removing certificate indexes of pruned blocks below block {below}");
    let timer = std::time::Instant::now();
    let (kept, removed) = storage.retain_certificate_indexes(|index| !is_pruned_height(below, index.0))?;
    if removed == 0 {
        debug!("No certificate indexes of pruned blocks to remove ({:.1} s)", timer.elapsed().as_secs_f64());
    } else {
        info!(
            "Removed {removed} certificate indexes of pruned blocks, kept {kept}, in {:.1} s",
            timer.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

/// A trait for block storage.
///
/// This trait is sealed. Only snarkVM implements it.
pub trait BlockStorage<N: Network>: crate::sealed::Sealed + 'static + Clone + Send + Sync {
    /// The mapping of `block height` to `state root`.
    type StateRootMap: for<'a> Map<'a, u32, N::StateRoot>;
    /// The mapping of `state root` to `block height`.
    type ReverseStateRootMap: for<'a> Map<'a, N::StateRoot, u32>;
    /// The mapping of `block height` to `block hash`.
    type IDMap: for<'a> Map<'a, u32, N::BlockHash>;
    /// The mapping of `block hash` to `block height`.
    type ReverseIDMap: for<'a> Map<'a, N::BlockHash, u32>;
    /// The mapping of `block hash` to `block header`.
    type HeaderMap: for<'a> Map<'a, N::BlockHash, Header<N>>;
    /// The mapping of `block hash` to `block authority`.
    type AuthorityMap: for<'a> Map<'a, N::BlockHash, Authority<N>>;
    /// The mapping of `certificate ID` to (`block height`, `round height`).
    type CertificateMap: for<'a> Map<'a, Field<N>, (u32, u64)>;
    /// The mapping of `block hash` to `block ratifications`.
    type RatificationsMap: for<'a> Map<'a, N::BlockHash, Ratifications<N>>;
    /// The mapping of `block hash` to `block solutions`.
    type SolutionsMap: for<'a> Map<'a, N::BlockHash, Solutions<N>>;
    /// The mapping of `solution ID` to `block height`.
    type SolutionIDsMap: for<'a> Map<'a, SolutionID<N>, u32>;
    /// The mapping of `block hash` to `[aborted solution ID]`.
    type AbortedSolutionIDsMap: for<'a> Map<'a, N::BlockHash, Vec<SolutionID<N>>>;
    /// The mapping of aborted `solution ID` to `block height`.
    type AbortedSolutionHeightsMap: for<'a> Map<'a, SolutionID<N>, u32>;
    /// The mapping of `block hash` to `[transaction ID]`.
    type TransactionsMap: for<'a> Map<'a, N::BlockHash, Vec<N::TransactionID>>;
    /// The mapping of `block hash` to `[aborted transaction ID]`.
    type AbortedTransactionIDsMap: for<'a> Map<'a, N::BlockHash, Vec<N::TransactionID>>;
    /// The mapping of rejected or aborted `transaction ID` to `block hash`.
    type RejectedOrAbortedTransactionIDMap: for<'a> Map<'a, N::TransactionID, N::BlockHash>;
    /// The mapping of `transaction ID` to `(block hash, confirmed tx type, finalize operations)`.
    type ConfirmedTransactionsMap: for<'a> Map<'a, N::TransactionID, (N::BlockHash, ConfirmedTxType<N>, Vec<FinalizeOperation<N>>)>;
    /// The rejected deployment or execution map.
    type RejectedDeploymentOrExecutionMap: for<'a> Map<'a, Field<N>, Rejected<N>>;
    /// The block metadata map: block-store state that shares the block store's atomic batches, except
    /// the compaction keys (see `put_compaction_state`). Values are raw bytes so that later keys can
    /// hold other types than the watermark's `u32`.
    type BlockMetadataMap: for<'a> Map<'a, BlockMetadataKey, Vec<u8>>;
    /// The mapping of `leaf index` to `record commitment`, for the leaves of the record commitments tree.
    type CommitmentLeafMap: for<'a> Map<'a, u64, Field<N>>;
    /// The mapping of `block height` to the number of leaves of the record commitments tree after that block.
    type CommitmentCountMap: for<'a> Map<'a, u32, u64>;
    /// The mapping of `block height` to the record commitments root after that block, for the heights whose
    /// roots are anchors.
    type CommitmentsRootMap: for<'a> Map<'a, u32, CommitmentsRoot<N>>;
    /// The mapping of an anchor `record commitments root` to the first block height after which it is the root.
    type ReverseCommitmentsRootMap: for<'a> Map<'a, CommitmentsRoot<N>, u32>;
    /// The mapping of `record commitment` to its `leaf index` in the record commitments tree.
    type ReverseCommitmentLeafMap: for<'a> Map<'a, Field<N>, u64>;
    /// The transaction storage.
    type TransactionStorage: TransactionStorage<N, TransitionStorage = Self::TransitionStorage>;
    /// The transition storage.
    type TransitionStorage: TransitionStorage<N>;

    /// Initializes the block storage.
    fn open<S: Into<StorageMode>>(storage: S) -> Result<Self>;

    /// Returns the state root map.
    fn state_root_map(&self) -> &Self::StateRootMap;
    /// Returns the reverse state root map.
    fn reverse_state_root_map(&self) -> &Self::ReverseStateRootMap;
    /// Returns the ID map.
    fn id_map(&self) -> &Self::IDMap;
    /// Returns the reverse ID map.
    fn reverse_id_map(&self) -> &Self::ReverseIDMap;
    /// Returns the header map.
    fn header_map(&self) -> &Self::HeaderMap;
    /// Returns the authority map.
    fn authority_map(&self) -> &Self::AuthorityMap;
    /// Returns the certificate map.
    fn certificate_map(&self) -> &Self::CertificateMap;
    /// Returns the ratifications map.
    fn ratifications_map(&self) -> &Self::RatificationsMap;
    /// Returns the solutions map.
    fn solutions_map(&self) -> &Self::SolutionsMap;
    /// Returns the solution IDs map.
    fn solution_ids_map(&self) -> &Self::SolutionIDsMap;
    /// Returns the aborted solution IDs map.
    fn aborted_solution_ids_map(&self) -> &Self::AbortedSolutionIDsMap;
    /// Returns the aborted solution heights map.
    fn aborted_solution_heights_map(&self) -> &Self::AbortedSolutionHeightsMap;
    /// Returns the accepted transactions map.
    fn transactions_map(&self) -> &Self::TransactionsMap;
    /// Returns the aborted transaction IDs map.
    fn aborted_transaction_ids_map(&self) -> &Self::AbortedTransactionIDsMap;
    /// Returns the rejected or aborted transaction ID map.
    fn rejected_or_aborted_transaction_id_map(&self) -> &Self::RejectedOrAbortedTransactionIDMap;
    /// Returns the confirmed transactions map.
    fn confirmed_transactions_map(&self) -> &Self::ConfirmedTransactionsMap;
    /// Returns the rejected deployment or execution map.
    fn rejected_deployment_or_execution_map(&self) -> &Self::RejectedDeploymentOrExecutionMap;
    /// Returns the block metadata map.
    fn block_metadata_map(&self) -> &Self::BlockMetadataMap;
    /// Returns the commitment leaf map.
    fn commitment_leaf_map(&self) -> &Self::CommitmentLeafMap;
    /// Returns the commitment count map.
    fn commitment_count_map(&self) -> &Self::CommitmentCountMap;
    /// Returns the commitments root map.
    fn commitments_root_map(&self) -> &Self::CommitmentsRootMap;
    /// Returns the reverse commitments root map.
    fn reverse_commitments_root_map(&self) -> &Self::ReverseCommitmentsRootMap;
    /// Returns the reverse commitment leaf map.
    fn reverse_commitment_leaf_map(&self) -> &Self::ReverseCommitmentLeafMap;

    /// Compacts the certificate map's storage, so its deleted rows stop costing reads. Storage
    /// without deferred compaction does nothing.
    fn compact_certificate_map(&self) -> Result<()> {
        Ok(())
    }

    /// Returns `true` if this storage can compact its authority map.
    fn compacts_authority_map(&self) -> bool {
        false
    }

    /// Returns the number of slices to compact the authority map in. See
    /// `DataMap::compaction_slice_count`.
    fn authority_compaction_slices(&self) -> Result<usize> {
        Ok(0)
    }

    /// Compacts one slice of the authority map. See `DataMap::compact_slice`.
    fn compact_authority_slice(&self, _i: usize, _slices: usize) -> Result<()> {
        Ok(())
    }

    /// Keeps only the certificate rows whose value `retain` accepts and returns the numbers of kept
    /// and removed rows. Bypasses the atomic batch: only the startup pass calls it, before any insert.
    fn retain_certificate_indexes(&self, retain: impl Fn(&(u32, u64)) -> bool + Sync) -> Result<(usize, usize)>;

    /// Writes the compaction state `value` under `key` now, outside any atomic batch: a batch in
    /// progress or paused neither holds the write back nor discards it. Only the compaction thread
    /// calls it, and only with the compaction keys. Storage that does not compact does nothing.
    fn put_compaction_state(&self, _key: BlockMetadataKey, _value: Vec<u8>) -> Result<()> {
        Ok(())
    }

    /// Writes `write` to the record commitments tree's maps and its watermark now, as one write, outside
    /// any atomic batch: a batch in progress or paused neither holds the write back nor discards it. Only
    /// the open of a `BlockStore` and `BlockStore::advance_commitments_tree` call it, and only while no
    /// insert writes those maps.
    #[doc(hidden)]
    fn write_commitments_outside_batch(&self, write: CommitmentsMapsWrite<N>) -> Result<()>;

    /// Takes a point-in-time view of the record commitments in the transition store now, and returns a
    /// function that counts the record commitments in that view, whatever is written later. Storage whose
    /// count takes constant time counts now.
    #[doc(hidden)]
    fn record_commitments_counter(&self) -> Box<dyn FnOnce() -> usize + '_> {
        let num_commitments = self.transition_store().num_commitments();
        Box::new(move || num_commitments)
    }

    /// Returns `true` if a store over this storage keeps the cache file of the record commitments tree:
    /// if it loads the file when it opens, and so may write and remove it. Storage that opens without
    /// blocks has no tree to load, and its store leaves the file of its ledger directory alone.
    #[doc(hidden)]
    fn keeps_commitments_tree_cache(&self) -> bool {
        false
    }

    /// Returns the number of background jobs of the storage engine that have failed since it opened.
    fn background_error_count(&self) -> u64 {
        0
    }

    /// Returns the error the storage engine's background work is stopped on, if it reports one.
    fn background_error(&self) -> Option<String> {
        None
    }

    /// Returns the committed authority-pruning watermark `W`: the authority data of every height in
    /// `1..W` has been pruned. `None` if nothing has been pruned.
    fn confirmed_authority_pruned_below(&self) -> Result<Option<u32>> {
        self.block_metadata_map()
            .get_confirmed(&BlockMetadataKey::AuthorityPruned)?
            .map(|b| decode_watermark(&b))
            .transpose()
    }

    /// Returns `true` if the authority of the block at `height` has been pruned, by the committed watermark.
    fn is_authority_pruned_at(&self, height: u32) -> Result<bool> {
        Ok(self.confirmed_authority_pruned_below()?.is_some_and(|below| is_pruned_height(below, height)))
    }

    /// Returns the authority of the block `block_hash` at `height`, or why it is absent.
    fn read_block_authority(&self, block_hash: &N::BlockHash, height: u32) -> Result<BlockAuthority<N>> {
        if let Some(authority) = self.get_block_authority(block_hash)? {
            return Ok(BlockAuthority::Present(authority));
        }
        // Read the watermark after the authority, so a block pruned meanwhile reads as pruned (RocksDB
        // commits the removal and the watermark together).
        Ok(if self.is_authority_pruned_at(height)? { BlockAuthority::Pruned } else { BlockAuthority::Missing })
    }

    /// Returns the transaction store.
    fn transaction_store(&self) -> &TransactionStore<N, Self::TransactionStorage>;

    /// Returns the transition store.
    fn transition_store(&self) -> &TransitionStore<N, Self::TransitionStorage> {
        self.transaction_store().transition_store()
    }
    /// Returns the storage mode.
    fn storage_mode(&self) -> &StorageMode {
        debug_assert!(self.transaction_store().storage_mode() == self.transition_store().storage_mode());
        self.transition_store().storage_mode()
    }

    /// Marks the storage as one that may hold pruned authority data, so that builds which would
    /// read that data as missing refuse to open it. Call it before the first pruning. Storage
    /// without a schema version does nothing.
    fn allow_authority_pruning(&self) -> Result<()> {
        Ok(())
    }

    /// Marks the storage as one that may hold a rejected execution with a record commitments root, so that
    /// builds which cannot read such an execution refuse to open it. Storage without a schema version does
    /// nothing.
    fn allow_commitments_roots(&self) -> Result<()> {
        Ok(())
    }

    /// Starts an atomic batch write operation.
    fn start_atomic(&self) {
        self.state_root_map().start_atomic();
        self.reverse_state_root_map().start_atomic();
        self.id_map().start_atomic();
        self.reverse_id_map().start_atomic();
        self.header_map().start_atomic();
        self.authority_map().start_atomic();
        self.certificate_map().start_atomic();
        self.ratifications_map().start_atomic();
        self.solutions_map().start_atomic();
        self.solution_ids_map().start_atomic();
        self.aborted_solution_ids_map().start_atomic();
        self.aborted_solution_heights_map().start_atomic();
        self.transactions_map().start_atomic();
        self.aborted_transaction_ids_map().start_atomic();
        self.rejected_or_aborted_transaction_id_map().start_atomic();
        self.confirmed_transactions_map().start_atomic();
        self.rejected_deployment_or_execution_map().start_atomic();
        self.block_metadata_map().start_atomic();
        self.commitment_leaf_map().start_atomic();
        self.commitment_count_map().start_atomic();
        self.commitments_root_map().start_atomic();
        self.reverse_commitments_root_map().start_atomic();
        self.reverse_commitment_leaf_map().start_atomic();
        self.transaction_store().start_atomic();
    }

    /// Checks if an atomic batch is in progress.
    fn is_atomic_in_progress(&self) -> bool {
        self.state_root_map().is_atomic_in_progress()
            || self.reverse_state_root_map().is_atomic_in_progress()
            || self.id_map().is_atomic_in_progress()
            || self.reverse_id_map().is_atomic_in_progress()
            || self.header_map().is_atomic_in_progress()
            || self.authority_map().is_atomic_in_progress()
            || self.certificate_map().is_atomic_in_progress()
            || self.ratifications_map().is_atomic_in_progress()
            || self.solutions_map().is_atomic_in_progress()
            || self.solution_ids_map().is_atomic_in_progress()
            || self.aborted_solution_ids_map().is_atomic_in_progress()
            || self.aborted_solution_heights_map().is_atomic_in_progress()
            || self.transactions_map().is_atomic_in_progress()
            || self.aborted_transaction_ids_map().is_atomic_in_progress()
            || self.rejected_or_aborted_transaction_id_map().is_atomic_in_progress()
            || self.confirmed_transactions_map().is_atomic_in_progress()
            || self.rejected_deployment_or_execution_map().is_atomic_in_progress()
            || self.block_metadata_map().is_atomic_in_progress()
            || self.commitment_leaf_map().is_atomic_in_progress()
            || self.commitment_count_map().is_atomic_in_progress()
            || self.commitments_root_map().is_atomic_in_progress()
            || self.reverse_commitments_root_map().is_atomic_in_progress()
            || self.reverse_commitment_leaf_map().is_atomic_in_progress()
            || self.transaction_store().is_atomic_in_progress()
    }

    /// Checkpoints the atomic batch.
    fn atomic_checkpoint(&self) {
        self.state_root_map().atomic_checkpoint();
        self.reverse_state_root_map().atomic_checkpoint();
        self.id_map().atomic_checkpoint();
        self.reverse_id_map().atomic_checkpoint();
        self.header_map().atomic_checkpoint();
        self.authority_map().atomic_checkpoint();
        self.certificate_map().atomic_checkpoint();
        self.ratifications_map().atomic_checkpoint();
        self.solutions_map().atomic_checkpoint();
        self.solution_ids_map().atomic_checkpoint();
        self.aborted_solution_ids_map().atomic_checkpoint();
        self.aborted_solution_heights_map().atomic_checkpoint();
        self.transactions_map().atomic_checkpoint();
        self.aborted_transaction_ids_map().atomic_checkpoint();
        self.rejected_or_aborted_transaction_id_map().atomic_checkpoint();
        self.confirmed_transactions_map().atomic_checkpoint();
        self.rejected_deployment_or_execution_map().atomic_checkpoint();
        self.block_metadata_map().atomic_checkpoint();
        self.commitment_leaf_map().atomic_checkpoint();
        self.commitment_count_map().atomic_checkpoint();
        self.commitments_root_map().atomic_checkpoint();
        self.reverse_commitments_root_map().atomic_checkpoint();
        self.reverse_commitment_leaf_map().atomic_checkpoint();
        self.transaction_store().atomic_checkpoint();
    }

    /// Clears the latest atomic batch checkpoint.
    fn clear_latest_checkpoint(&self) {
        self.state_root_map().clear_latest_checkpoint();
        self.reverse_state_root_map().clear_latest_checkpoint();
        self.id_map().clear_latest_checkpoint();
        self.reverse_id_map().clear_latest_checkpoint();
        self.header_map().clear_latest_checkpoint();
        self.authority_map().clear_latest_checkpoint();
        self.certificate_map().clear_latest_checkpoint();
        self.ratifications_map().clear_latest_checkpoint();
        self.solutions_map().clear_latest_checkpoint();
        self.solution_ids_map().clear_latest_checkpoint();
        self.aborted_solution_ids_map().clear_latest_checkpoint();
        self.aborted_solution_heights_map().clear_latest_checkpoint();
        self.transactions_map().clear_latest_checkpoint();
        self.aborted_transaction_ids_map().clear_latest_checkpoint();
        self.rejected_or_aborted_transaction_id_map().clear_latest_checkpoint();
        self.confirmed_transactions_map().clear_latest_checkpoint();
        self.rejected_deployment_or_execution_map().clear_latest_checkpoint();
        self.block_metadata_map().clear_latest_checkpoint();
        self.commitment_leaf_map().clear_latest_checkpoint();
        self.commitment_count_map().clear_latest_checkpoint();
        self.commitments_root_map().clear_latest_checkpoint();
        self.reverse_commitments_root_map().clear_latest_checkpoint();
        self.reverse_commitment_leaf_map().clear_latest_checkpoint();
        self.transaction_store().clear_latest_checkpoint();
    }

    /// Rewinds the atomic batch to the previous checkpoint.
    fn atomic_rewind(&self) {
        self.state_root_map().atomic_rewind();
        self.reverse_state_root_map().atomic_rewind();
        self.id_map().atomic_rewind();
        self.reverse_id_map().atomic_rewind();
        self.header_map().atomic_rewind();
        self.authority_map().atomic_rewind();
        self.certificate_map().atomic_rewind();
        self.ratifications_map().atomic_rewind();
        self.solutions_map().atomic_rewind();
        self.solution_ids_map().atomic_rewind();
        self.aborted_solution_ids_map().atomic_rewind();
        self.aborted_solution_heights_map().atomic_rewind();
        self.transactions_map().atomic_rewind();
        self.aborted_transaction_ids_map().atomic_rewind();
        self.rejected_or_aborted_transaction_id_map().atomic_rewind();
        self.confirmed_transactions_map().atomic_rewind();
        self.rejected_deployment_or_execution_map().atomic_rewind();
        self.block_metadata_map().atomic_rewind();
        self.commitment_leaf_map().atomic_rewind();
        self.commitment_count_map().atomic_rewind();
        self.commitments_root_map().atomic_rewind();
        self.reverse_commitments_root_map().atomic_rewind();
        self.reverse_commitment_leaf_map().atomic_rewind();
        self.transaction_store().atomic_rewind();
    }

    /// Aborts an atomic batch write operation.
    fn abort_atomic(&self) {
        self.state_root_map().abort_atomic();
        self.reverse_state_root_map().abort_atomic();
        self.id_map().abort_atomic();
        self.reverse_id_map().abort_atomic();
        self.header_map().abort_atomic();
        self.authority_map().abort_atomic();
        self.certificate_map().abort_atomic();
        self.ratifications_map().abort_atomic();
        self.solutions_map().abort_atomic();
        self.solution_ids_map().abort_atomic();
        self.aborted_solution_ids_map().abort_atomic();
        self.aborted_solution_heights_map().abort_atomic();
        self.transactions_map().abort_atomic();
        self.aborted_transaction_ids_map().abort_atomic();
        self.rejected_or_aborted_transaction_id_map().abort_atomic();
        self.confirmed_transactions_map().abort_atomic();
        self.rejected_deployment_or_execution_map().abort_atomic();
        self.block_metadata_map().abort_atomic();
        self.commitment_leaf_map().abort_atomic();
        self.commitment_count_map().abort_atomic();
        self.commitments_root_map().abort_atomic();
        self.reverse_commitments_root_map().abort_atomic();
        self.reverse_commitment_leaf_map().abort_atomic();
        self.transaction_store().abort_atomic();
    }

    /// Finishes an atomic batch write operation.
    fn finish_atomic(&self) -> Result<()> {
        self.state_root_map().finish_atomic()?;
        self.reverse_state_root_map().finish_atomic()?;
        self.id_map().finish_atomic()?;
        self.reverse_id_map().finish_atomic()?;
        self.header_map().finish_atomic()?;
        // The in-memory maps commit one by one. The leaves go before their indexes, the counts and the roots,
        // so a reader that finds an index, a count or a root also finds its leaves.
        self.commitment_leaf_map().finish_atomic()?;
        self.reverse_commitment_leaf_map().finish_atomic()?;
        self.commitment_count_map().finish_atomic()?;
        self.commitments_root_map().finish_atomic()?;
        self.reverse_commitments_root_map().finish_atomic()?;
        // The watermark goes before the authorities, so a reader that finds a pruned authority gone also
        // finds the watermark.
        self.block_metadata_map().finish_atomic()?;
        self.authority_map().finish_atomic()?;
        self.certificate_map().finish_atomic()?;
        self.ratifications_map().finish_atomic()?;
        self.solutions_map().finish_atomic()?;
        self.solution_ids_map().finish_atomic()?;
        self.aborted_solution_ids_map().finish_atomic()?;
        self.aborted_solution_heights_map().finish_atomic()?;
        self.transactions_map().finish_atomic()?;
        self.aborted_transaction_ids_map().finish_atomic()?;
        self.rejected_or_aborted_transaction_id_map().finish_atomic()?;
        self.confirmed_transactions_map().finish_atomic()?;
        self.rejected_deployment_or_execution_map().finish_atomic()?;
        self.transaction_store().finish_atomic()
    }

    /// Pauses atomic writes.
    fn pause_atomic_writes(&self) -> Result<()> {
        // Since this applies to the entire storage, any map can be used; this
        // one is just the first one in the list.
        self.state_root_map().pause_atomic_writes()
    }

    /// Unpauses atomic writes.
    fn unpause_atomic_writes<const DISCARD_BATCH: bool>(&self) -> Result<()> {
        // Since this applies to the entire storage, any map can be used; this
        // one is just the first one in the list.
        self.state_root_map().unpause_atomic_writes::<DISCARD_BATCH>()
    }

    /// Stores the given `(state root, block)` pair into storage and, with `commitments`, the block's record
    /// commitments as the leaves of the commitments tree that it describes. With `authority_retention`, also
    /// prunes the authority that expires with this block.
    fn insert(
        &self,
        state_root: N::StateRoot,
        block: &Block<N>,
        commitments: Option<&CommitmentsTreeUpdate<N>>,
        authority_retention: Option<u32>,
    ) -> Result<()> {
        // Prepare the confirmed transactions.
        let confirmed = block
            .transactions()
            .iter()
            .cloned()
            .map(|confirmed| to_confirmed_tuple(confirmed))
            .collect::<Result<Vec<_>, _>>()?;

        // Retrieve the certificate IDs to store.
        let certificates_to_store = match block.authority() {
            Authority::Beacon(_) => Vec::new(),
            Authority::Quorum(subdag) => {
                subdag.iter().flat_map(|(round, certificates)| certificates.iter().map(|c| (c.id(), *round))).collect()
            }
        };

        // Prepare the rejected transaction IDs and their corresponding unconfirmed transaction IDs.
        // A rejected built-in transaction or signed execution has no rejected object: it keeps its ID, which the
        // confirmed transactions map indexes.
        let rejected_transaction_ids: Vec<_> = block
            .transactions()
            .iter()
            .filter(|tx| tx.to_rejected().is_some())
            .map(|tx| tx.to_unconfirmed_transaction_id())
            .collect::<Result<Vec<_>>>()?;

        // Mark the storage before it holds the first rejected execution with a record commitments root. The
        // fee of such an execution may hold a global state root, and then the transaction store does not mark it.
        let rejects_commitments_root = block.transactions().iter().any(|tx| {
            tx.to_rejected()
                .and_then(Rejected::execution)
                .is_some_and(|execution| execution.inclusion_root().is_commitments())
        });
        if rejects_commitments_root {
            self.allow_commitments_roots()?;
        }

        atomic_batch_scope!(self, {
            // Prune from the watermark through the height that expires with this block: one height, unless
            // the watermark fell behind. A watermark ahead of that height, after blocks were removed or a
            // restart with a larger window, prunes nothing.
            if let Some(retention_blocks) = authority_retention
                && let Some(expired_height) = block.height().checked_sub(retention_blocks)
                && let watermark = speculative_authority_pruned_below(self)?.unwrap_or(1)
                && watermark <= expired_height
            {
                prune_authority_heights(self, watermark..expired_height + 1)?;
                if expired_height.is_multiple_of(AUTHORITY_PRUNING_LOG_INTERVAL) {
                    debug!("Pruned authority data up to block {expired_height}");
                }
            }

            // Store the (block height, state root) pair.
            self.state_root_map().insert(block.height(), state_root)?;
            // Store the (state root, block height) pair.
            self.reverse_state_root_map().insert(state_root, block.height())?;

            // Store the block hash.
            self.id_map().insert(block.height(), block.hash())?;
            // Store the block height.
            self.reverse_id_map().insert(block.hash(), block.height())?;
            // Store the block header.
            self.header_map().insert(block.hash(), *block.header())?;

            // Store the block authority.
            self.authority_map().insert(block.hash(), block.authority().clone())?;

            // Store the block certificates.
            for (certificate_id, round) in certificates_to_store {
                self.certificate_map().insert(certificate_id, (block.height(), round))?;
            }

            // Store the block ratifications.
            self.ratifications_map().insert(block.hash(), block.ratifications().clone())?;

            // Store the block solutions.
            self.solutions_map().insert(block.hash(), block.solutions().clone())?;

            // Store the block solution IDs.
            for solution_id in block.solutions().solution_ids() {
                self.solution_ids_map().insert(*solution_id, block.height())?;
            }

            // Store the aborted solution IDs.
            self.aborted_solution_ids_map().insert(block.hash(), block.aborted_solution_ids().clone())?;

            // Store the block aborted solution heights.
            for solution_id in block.aborted_solution_ids() {
                self.aborted_solution_heights_map().insert(*solution_id, block.height())?;
            }

            // Store the transaction IDs.
            self.transactions_map().insert(block.hash(), block.transaction_ids().copied().collect())?;

            // Store the aborted transaction IDs.
            self.aborted_transaction_ids_map().insert(block.hash(), block.aborted_transaction_ids().clone())?;

            // Index the aborted and the rejected transaction IDs. An ID that a stored block already rejects or
            // aborts keeps the entry of that block, so the removal of this block leaves it.
            for transaction_id in block.aborted_transaction_ids().iter().chain(&rejected_transaction_ids) {
                if !self.rejected_or_aborted_transaction_id_map().contains_key_confirmed(transaction_id)? {
                    self.rejected_or_aborted_transaction_id_map().insert(*transaction_id, block.hash())?;
                }
            }

            // Store the confirmed transactions.
            for (confirmed_type, transaction, finalize_operations) in confirmed {
                // Store the block hash and confirmed transaction data.
                self.confirmed_transactions_map()
                    .insert(transaction.id(), (block.hash(), confirmed_type.clone(), finalize_operations))?;
                // Store the rejected deployment or execution.
                if let ConfirmedTxType::RejectedDeploy(_, rejected) | ConfirmedTxType::RejectedExecute(_, rejected) =
                    confirmed_type
                {
                    self.rejected_deployment_or_execution_map().insert(rejected.to_id()?, rejected)?;
                }
                // Store the transaction.
                self.transaction_store().insert(&transaction)?;
            }

            // Store the block's leaves of the commitments tree.
            if let Some(commitments) = commitments {
                insert_block_commitments(self, block, commitments)?;
            }

            Ok(())
        })
    }

    /// Removes the block for the given `block hash`.
    fn remove(&self, block_hash: &N::BlockHash) -> Result<()> {
        // Retrieve the block height.
        let Some(block_height) = self.get_block_height(block_hash)? else {
            bail!("Failed to remove block: missing block height for block hash '{block_hash}'")
        };
        // Retrieve the state root.
        let Some(state_root) = self.state_root_map().get_confirmed(&block_height)?.map(|x| *x) else {
            bail!("Failed to remove block: missing state root for block height '{block_height}'");
        };
        // Retrieve the transaction IDs.
        let Some(transaction_ids) = self.transactions_map().get_confirmed(block_hash)? else {
            bail!("Failed to remove block: missing transactions for block '{block_height}' ('{block_hash}')");
        };
        // Retrieve the solutions.
        let Some(solutions) = self.solutions_map().get_confirmed(block_hash)?.map(|x| x.into_owned()) else {
            bail!("Failed to remove block: missing solutions for block '{block_height}' ('{block_hash}')");
        };

        // Retrieve the aborted solution IDs.
        let aborted_solution_ids = self.get_block_aborted_solution_ids(block_hash)?.unwrap_or_default();

        // Retrieve the aborted transaction IDs.
        let aborted_transaction_ids = self.get_block_aborted_transaction_ids(block_hash)?.unwrap_or_default();

        // Retrieve the rejected transaction IDs, and the deployment or execution ID.
        // A rejected built-in transaction or signed execution has no rejected object: it keeps its ID, which the
        // confirmed transactions map indexes.
        let rejected_transaction_ids_and_deployment_or_execution_id = match self.get_block_transactions(block_hash)? {
            Some(transactions) => transactions
                .iter()
                .filter(|tx| tx.to_rejected().is_some())
                .map(|tx| Ok((tx.to_unconfirmed_transaction_id()?, tx.to_rejected_id()?)))
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };

        // Returns `true` if the index of rejected and aborted transaction IDs names this block for the ID. It
        // names the first stored block that rejects or aborts the ID, which may be an earlier block.
        let is_indexed_to_this_block = |transaction_id: &N::TransactionID| -> Result<bool> {
            let indexed = self.rejected_or_aborted_transaction_id_map().get_confirmed(transaction_id)?;
            Ok(indexed.is_some_and(|indexed_hash| *indexed_hash == *block_hash))
        };

        // Determine the certificate IDs to remove.
        let certificate_ids_to_remove = match self.read_block_authority(block_hash, block_height)? {
            BlockAuthority::Present(authority) => certificate_ids(&authority),
            BlockAuthority::Pruned => {
                bail!("Failed to remove block {block_height} ('{block_hash}'): its authority has been pruned")
            }
            BlockAuthority::Missing => {
                bail!("Failed to remove block: missing authority for block '{block_height}' ('{block_hash}')")
            }
        };

        atomic_batch_scope!(self, {
            // Remove the (block height, state root) pair.
            self.state_root_map().remove(&block_height)?;
            // Remove the (state root, block height) pair.
            self.reverse_state_root_map().remove(&state_root)?;

            // Remove the block hash.
            self.id_map().remove(&block_height)?;
            // Remove the block height.
            self.reverse_id_map().remove(block_hash)?;
            // Remove the block header.
            self.header_map().remove(block_hash)?;

            // Remove the block authority.
            self.authority_map().remove(block_hash)?;

            // Remove the block certificates.
            for certificate_id in certificate_ids_to_remove.iter() {
                self.certificate_map().remove(certificate_id)?;
            }

            // Remove the block ratifications.
            self.ratifications_map().remove(block_hash)?;

            // Remove the block solutions.
            self.solutions_map().remove(block_hash)?;

            // Remove the block solution IDs.
            for solution_id in solutions.solution_ids() {
                self.solution_ids_map().remove(solution_id)?;
            }

            // Remove the aborted solution IDs.
            self.aborted_solution_ids_map().remove(block_hash)?;

            // Remove the aborted solution heights.
            for solution_id in aborted_solution_ids {
                self.aborted_solution_heights_map().remove(&solution_id)?;
            }

            // Remove the transaction IDs.
            self.transactions_map().remove(block_hash)?;

            // Remove the aborted transaction IDs.
            self.aborted_transaction_ids_map().remove(block_hash)?;
            for aborted_transaction_id in aborted_transaction_ids {
                if is_indexed_to_this_block(&aborted_transaction_id)? {
                    self.rejected_or_aborted_transaction_id_map().remove(&aborted_transaction_id)?;
                }
            }

            // Remove the rejected state.
            for (rejected_transaction_id, rejected_id) in rejected_transaction_ids_and_deployment_or_execution_id {
                // Remove the rejected transaction ID.
                if is_indexed_to_this_block(&rejected_transaction_id)? {
                    self.rejected_or_aborted_transaction_id_map().remove(&rejected_transaction_id)?;
                }
                // Remove the rejected deployment or execution.
                if let Some(rejected_id) = rejected_id {
                    self.rejected_deployment_or_execution_map().remove(&rejected_id)?;
                }
            }

            // Remove the block transactions.
            for transaction_id in transaction_ids.iter() {
                // Remove the reverse transaction ID.
                self.confirmed_transactions_map().remove(transaction_id)?;
                // Remove the transaction.
                self.transaction_store().remove(transaction_id)?;
            }

            // Remove the block's leaves of the commitments tree.
            remove_block_commitments(self, block_height)?;

            Ok(())
        })
    }

    /// Returns `true` if the given transaction ID exists.
    fn contains_transaction_id(&self, transaction_id: &N::TransactionID) -> Result<bool> {
        // The transaction store holds every confirmed transaction, a rejected built-in transaction and a
        // rejected signed execution included, so the index of rejected and aborted IDs answers for the
        // other IDs.
        Ok(self.transaction_store().contains_transaction_id(transaction_id)?
            || self.rejected_or_aborted_transaction_id_map().contains_key_confirmed(transaction_id)?)
    }

    /// Returns `true` if the given rejected transaction ID or aborted transaction ID exists.
    fn contains_rejected_or_aborted_transaction_id(&self, transaction_id: &N::TransactionID) -> Result<bool> {
        if self.rejected_or_aborted_transaction_id_map().contains_key_confirmed(transaction_id)? {
            return Ok(true);
        }
        // A rejected built-in transaction and a rejected signed execution keep their IDs, so the index does
        // not hold them: the confirmed type tells.
        Ok(matches!(
            self.confirmed_transactions_map().get_confirmed(transaction_id)?.as_deref(),
            Some((_, ConfirmedTxType::RejectedBuiltin(_) | ConfirmedTxType::RejectedSignedExecution(_), _))
        ))
    }

    /// Returns `true` if the given rejected deployment or execution ID.
    fn contains_rejected_deployment_or_execution_id(&self, rejected_id: &Field<N>) -> Result<bool> {
        self.rejected_deployment_or_execution_map().contains_key_confirmed(rejected_id)
    }

    /// Returns the block height that contains the given `state root`.
    fn find_block_height_from_state_root(&self, state_root: N::StateRoot) -> Result<Option<u32>> {
        Ok(self.reverse_state_root_map().get_confirmed(&state_root)?.map(|x| *x))
    }

    /// Returns the block hash that contains the given `transaction ID`.
    fn find_block_hash(&self, transaction_id: &N::TransactionID) -> Result<Option<N::BlockHash>> {
        match self.confirmed_transactions_map().get_confirmed(transaction_id)? {
            Some(Cow::Borrowed((block_hash, _, _))) => Ok(Some(*block_hash)),
            Some(Cow::Owned((block_hash, _, _))) => Ok(Some(block_hash)),
            None => match self.rejected_or_aborted_transaction_id_map().get_confirmed(transaction_id)? {
                Some(Cow::Borrowed(block_hash)) => Ok(Some(*block_hash)),
                Some(Cow::Owned(block_hash)) => Ok(Some(block_hash)),
                None => Ok(None),
            },
        }
    }

    /// Returns the block height that contains the given `solution ID`.
    fn find_block_height_from_solution_id(&self, solution_id: &SolutionID<N>) -> Result<Option<u32>> {
        Ok(match self.solution_ids_map().get_confirmed(solution_id)? {
            some @ Some(..) => some,
            None => self.aborted_solution_heights_map().get_confirmed(solution_id)?,
        }
        .map(|x| *x))
    }

    /// Returns the state root that contains the given `block height`.
    fn get_state_root(&self, block_height: u32) -> Result<Option<N::StateRoot>> {
        Ok(self.state_root_map().get_confirmed(&block_height)?.map(|x| *x))
    }

    /// Returns a state path for the given `commitment`.
    fn get_state_path_for_commitment(&self, commitment: &Field<N>, block_tree: &BlockTree<N>) -> Result<StatePath<N>> {
        // Ensure the commitment exists.
        if !self.transition_store().contains_commitment(commitment)? {
            bail!("Commitment '{commitment}' does not exist");
        }

        // Find the transition that contains the commitment.
        let transition_id = self.transition_store().find_transition_id(commitment)?;
        // Find the transaction that contains the transition.
        let Some(transaction_id) = self.transaction_store().find_transaction_id_from_transition_id(&transition_id)?
        else {
            bail!("The transaction ID for commitment '{commitment}' is missing in storage");
        };
        // Find the block that contains the transaction.
        let Some(block_hash) = self.find_block_hash(&transaction_id)? else {
            bail!("The block hash for commitment '{commitment}' is missing in storage");
        };

        // Retrieve the transition.
        let Some(transition) = self.transition_store().get_transition(&transition_id)? else {
            bail!("The transition '{transition_id}' for commitment '{commitment}' is missing in storage");
        };
        // Retrieve the block height.
        let Some(block_height) = self.get_block_height(&block_hash)? else {
            bail!("The block height for commitment '{commitment}' is missing in storage");
        };
        // Retrieve the previous block hash.
        let Some(previous_hash) = self.get_previous_block_hash(block_height)? else {
            bail!("The previous block hash for commitment '{commitment}' is missing in storage");
        };
        // Retrieve the block header.
        let Some(block_header) = self.get_block_header(&block_hash)? else {
            bail!("The block header for commitment '{commitment}' is missing in storage");
        };
        // Ensure the block height matches.
        if block_header.height() != block_height {
            bail!("Mismatching block height for block {block_height} ('{block_hash}')")
        }
        // Retrieve the block transactions.
        let Some(transactions) = self.get_block_transactions(&block_hash)? else {
            bail!("The block transactions for commitment '{commitment}' are missing in storage");
        };

        // Construct the global state root and block path.
        let global_state_root = *block_tree.root();
        let block_path = block_tree.prove(block_height as usize, &block_hash.to_bits_le())?;

        // Ensure the global state root exists in storage.
        // A block tree that contains only genesis uses the `Field::one()` stored at height 0.
        // Any other block tree must have its root stored.
        #[cfg(feature = "dev_genesis_state_root")]
        let root_in_storage = if block_tree.number_of_leaves() == 1 {
            self.get_state_root(0)?.as_ref() == Some(&Field::<N>::one().into())
        } else {
            self.reverse_state_root_map().contains_key_confirmed(&global_state_root.into())?
        };
        #[cfg(not(feature = "dev_genesis_state_root"))]
        let root_in_storage = self.reverse_state_root_map().contains_key_confirmed(&global_state_root.into())?;
        if !root_in_storage {
            bail!("The global state root '{global_state_root}' for commitment '{commitment}' is missing in storage");
        }

        // Construct the transition root, transition path and transaction leaf.
        let transition_root = transition.to_root()?;
        let transition_leaf = transition.to_leaf(commitment, false)?;
        let transition_path = transition.to_path(&transition_leaf)?;

        // Construct the transactions path.
        let Ok(transactions_path) = transactions.to_path(transaction_id) else {
            bail!("The transaction '{transaction_id}' for commitment '{commitment}' is not in the block");
        };

        // Construct the transaction path and transaction leaf.
        let Some(transaction) = transactions.get(&transaction_id) else {
            bail!("The transaction '{transaction_id}' for commitment '{commitment}' is not in the block");
        };
        let transaction_leaf = transaction.to_leaf(transition.id())?;
        let transaction_path = transaction.to_path(&transaction_leaf)?;

        // Construct the block header path.
        let header_root = block_header.to_root()?;
        let header_leaf = HeaderLeaf::<N>::new(1, block_header.transactions_root());
        let header_path = block_header.to_path(&header_leaf)?;

        Ok(StatePath::from(
            global_state_root.into(),
            block_path,
            block_hash,
            previous_hash,
            header_root,
            header_path,
            header_leaf,
            transactions_path,
            transaction.id(),
            transaction_path,
            transaction_leaf,
            transition_root,
            *transition.tcm(),
            transition_path,
            transition_leaf,
        ))
    }

    /// Returns a list of state paths for the given list of `commitment`s.
    fn get_state_paths_for_commitments(
        &self,
        commitments: &[Field<N>],
        block_tree: &BlockTree<N>,
    ) -> Result<Vec<StatePath<N>>> {
        // Restrict the number of commitments requested to the maximum number of inputs in a transition.
        if commitments.len() > N::MAX_INPUTS {
            bail!("Too many commitments provided: expected at most {}, got {}", N::MAX_INPUTS, commitments.len());
        }
        commitments.iter().map(|commitment| self.get_state_path_for_commitment(commitment, block_tree)).collect()
    }

    /// Returns the previous block hash of the given `block height`.
    fn get_previous_block_hash(&self, height: u32) -> Result<Option<N::BlockHash>> {
        if height.is_zero() {
            Ok(Some(N::BlockHash::default()))
        } else {
            Ok(self.id_map().get_confirmed(&(height - 1))?.map(|x| *x))
        }
    }

    /// Returns the block hash for the given `block height`.
    fn get_block_hash(&self, height: u32) -> Result<Option<N::BlockHash>> {
        Ok(self.id_map().get_confirmed(&height)?.map(|x| *x))
    }

    /// Returns the block height for the given `block hash`.
    fn get_block_height(&self, block_hash: &N::BlockHash) -> Result<Option<u32>> {
        Ok(self.reverse_id_map().get_confirmed(block_hash)?.map(|x| *x))
    }

    /// Returns the block header for the given `block hash`.
    fn get_block_header(&self, block_hash: &N::BlockHash) -> Result<Option<Header<N>>> {
        Ok(self.header_map().get_confirmed(block_hash)?.map(|x| x.into_owned()))
    }

    /// Returns the block authority for the given `block hash`.
    fn get_block_authority(&self, block_hash: &N::BlockHash) -> Result<Option<Authority<N>>> {
        Ok(self.authority_map().get_confirmed(block_hash)?.map(|x| x.into_owned()))
    }

    /// Returns the (block height, round) of a certificate, or `None` if it is unknown. The index of a
    /// block whose authority has been pruned can remain until the next startup that prunes removes it; it reads
    /// as absent.
    fn get_certificate_index(&self, certificate_id: &Field<N>) -> Result<Option<(u32, u64)>> {
        let Some(index) = self.certificate_map().get_confirmed(certificate_id)?.map(|x| *x) else {
            return Ok(None);
        };
        if self.is_authority_pruned_at(index.0)? {
            return Ok(None);
        }
        Ok(Some(index))
    }

    /// Returns true if there is a block that contains the specified certificate.
    fn contains_block_for_certificate(&self, certificate_id: &Field<N>) -> Result<bool> {
        Ok(self.get_certificate_index(certificate_id)?.is_some())
    }

    /// Returns the batch certificate for the given `certificate ID`.
    fn get_batch_certificate(&self, certificate_id: &Field<N>) -> Result<Option<BatchCertificate<N>>> {
        // Retrieve the height and round for the given certificate ID.
        let Some((block_height, round)) = self.get_certificate_index(certificate_id)? else {
            return Ok(None);
        };
        // Retrieve the block hash.
        let Some(block_hash) = self.get_block_hash(block_height)? else {
            bail!("The block hash for block '{block_height}' is missing in block storage")
        };
        // Retrieve the authority for the given block hash.
        let authority = match self.read_block_authority(&block_hash, block_height)? {
            BlockAuthority::Present(authority) => authority,
            // Pruning may have removed the authority after the index was read.
            BlockAuthority::Pruned => return Ok(None),
            BlockAuthority::Missing => bail!("The authority for '{block_hash}' is missing in block storage"),
        };
        // Retrieve the certificate for the given certificate ID.
        match &authority {
            Authority::Quorum(subdag) => {
                match subdag.get(&round) {
                    Some(certificates) => {
                        // Retrieve the certificate for the given certificate ID.
                        match certificates.iter().find(|certificate| &certificate.id() == certificate_id) {
                            Some(certificate) => Ok(Some(certificate.clone())),
                            None => bail!("The certificate '{certificate_id}' is missing in block storage"),
                        }
                    }
                    None => bail!("The certificates for round '{round}' is missing in block storage"),
                }
            }
            _ => bail!(
                "Cannot fetch batch certificate '{certificate_id}' - The authority for block '{block_height}' is not a subdag"
            ),
        }
    }

    /// Returns the block ratifications for the given `block hash`.
    fn get_block_ratifications(&self, block_hash: &N::BlockHash) -> Result<Option<Ratifications<N>>> {
        Ok(self.ratifications_map().get_confirmed(block_hash)?.map(|x| x.into_owned()))
    }

    /// Returns the block solutions for the given `block hash`.
    fn get_block_solutions(&self, block_hash: &N::BlockHash) -> Result<Solutions<N>> {
        let Some(solutions) = self.solutions_map().get_confirmed(block_hash)? else {
            bail!("Missing solutions for block ('{block_hash}')");
        };
        Ok(solutions.into_owned())
    }

    /// Returns the prover solution for the given solution ID, or `None` if no reference to this solution
    /// exists in the ledger.
    fn get_solution(&self, solution_id: &SolutionID<N>) -> Result<Option<Solution<N>>> {
        // Retrieve the block height for the solution ID.
        let Some(block_height) = self.find_block_height_from_solution_id(solution_id)? else {
            // In this case, the solution is not yet known to the ledger.
            return Ok(None);
        };

        // Errors below are more severe, as it measn there is a reference to solution, but
        // the solution itself is missing.

        // Get the block hash for the given height.
        let Some(block_hash) = self.get_block_hash(block_height)? else {
            bail!("The block hash for block '{block_height}' is missing in block storage")
        };

        // Get the solutions for the block.
        let Some(solutions) = self.solutions_map().get_confirmed(&block_hash)? else {
            bail!("The solutions for block '{block_height}' are missing in block storage")
        };

        // Retrieve the prover solution.
        if let Some(solutions) = solutions.deref().deref()
            && let Some(solution) = solutions.get(solution_id).cloned()
        {
            Ok(Some(solution))
        } else {
            bail!("The prover solution for solution ID '{solution_id}' is missing in block storage");
        }
    }

    /// Returns the block aborted solution IDs for the given `block hash`.
    fn get_block_aborted_solution_ids(&self, block_hash: &N::BlockHash) -> Result<Option<Vec<SolutionID<N>>>> {
        Ok(self.aborted_solution_ids_map().get_confirmed(block_hash)?.map(|x| x.into_owned()))
    }

    /// Returns the block transactions for the given `block hash`.
    fn get_block_transactions(&self, block_hash: &N::BlockHash) -> Result<Option<Transactions<N>>> {
        // Retrieve the transaction IDs.
        let Some(transaction_ids) = self.transactions_map().get_confirmed(block_hash)? else {
            return Ok(None);
        };
        // Retrieve the transactions.
        transaction_ids
            .iter()
            .map(|transaction_id| self.get_confirmed_transaction(transaction_id))
            .collect::<Result<Option<Transactions<_>>>>()
    }

    /// Returns the block aborted transaction IDs for the given `block hash`.
    fn get_block_aborted_transaction_ids(&self, block_hash: &N::BlockHash) -> Result<Option<Vec<N::TransactionID>>> {
        Ok(self.aborted_transaction_ids_map().get_confirmed(block_hash)?.map(|x| x.into_owned()))
    }

    /// Returns the transaction for the given `TransactionID`, or `None` if no transaction of this ID exists.
    fn get_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<Transaction<N>>> {
        // Retrieve the transaction that a block confirms under this ID. The transaction store answers before
        // the index of rejected and aborted IDs: a later block may abort the ID of a confirmed transaction, and
        // the index then names that block.
        if let Some(transaction) = self.transaction_store().get_transaction(transaction_id)? {
            return Ok(Some(transaction));
        }
        // Check if the transaction was rejected or aborted.
        // Note: We can only retrieve accepted or rejected transactions. We cannot retrieve aborted transactions.
        let Some(block_hash) = self.rejected_or_aborted_transaction_id_map().get_confirmed(transaction_id)? else {
            return Ok(None);
        };
        let Some(transactions) = self.get_block_transactions(&block_hash)? else {
            bail!("Missing transactions for block '{block_hash}' in block storage")
        };

        let Some(confirmed) = transactions.find_confirmed_transaction_for_unconfirmed_transaction_id(transaction_id)
        else {
            if let Some(aborted_ids) = self.get_block_aborted_transaction_ids(&block_hash)?
                && aborted_ids.contains(transaction_id)
            {
                bail!("Transaction '{transaction_id}' was aborted in block '{block_hash}'");
            } else {
                return Ok(None);
            }
        };
        Ok(Some(confirmed.transaction().clone()))
    }

    /// Returns the confirmed transaction for the given `transaction ID`, or `None` if no confirmed transaction of this ID exists.
    fn get_confirmed_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<ConfirmedTransaction<N>>> {
        // Retrieve the transaction.
        let Some(transaction) = self.get_transaction(transaction_id)? else {
            return Ok(None);
        };

        // Retrieve the confirmed attributes.
        let Some((_, confirmed_type, finalize_operations)) =
            self.confirmed_transactions_map().get_confirmed(&transaction.id())?.map(|x| x.into_owned())
        else {
            return Ok(None);
        };

        // Construct the confirmed transaction.
        to_confirmed_transaction(confirmed_type, transaction, finalize_operations).map(Some)
    }

    /// Retrieve an unconfirmed transaction using its ID.
    ///
    /// For unconfirmed and accepted transactions, this will return original transaction issued by the client.
    /// This function also returns the original execution/deployment for a rejected transaction,
    /// even when the given `TransactionID` is of a fee transaction.
    ///
    /// # Returns
    /// - `Ok(txn)` if the transaction exists and is not confirmed
    /// - `Ok(None)` if no such unconfirmed transaction exist
    /// - `Err(_)` if any other error occured (most likely a storage corruption)
    fn get_unconfirmed_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<Transaction<N>>> {
        // Retrieve the transaction that a block confirms under this ID. The transaction store answers before
        // the index of rejected and aborted IDs, as in `get_transaction`.
        if let Some(txn) = self.transaction_store().get_transaction(transaction_id)? {
            // If the transaction is a fee transaction, return the original execution/deployment instead.
            let Transaction::Fee(_, fee) = txn else {
                return Ok(Some(txn));
            };
            // Look up the original transaction in its block.
            let Some(block_hash) = self.find_block_hash(transaction_id)? else {
                // This is an error, because a fee transaction must always have an original transaction associated with it.
                bail!("Transaction {transaction_id} is a fee transaction with no associated block");
            };
            return match self.get_block_transactions(&block_hash)? {
                Some(transactions) => transactions.find_unconfirmed_transaction_for_transition_id(fee.id()),
                None => bail!(
                    "Transaction {transaction_id} is associated with block '{block_hash}' but no transactions entry exists for it"
                ),
            };
        }

        // Check if the transaction was rejected or aborted.
        // Note: We can only retrieve accepted or rejected transactions. We cannot retrieve aborted transactions.
        let Some(block_hash) = self.rejected_or_aborted_transaction_id_map().get_confirmed(transaction_id)? else {
            return Ok(None);
        };
        match self.get_block_transactions(&block_hash)? {
            Some(transactions) => {
                match transactions.find_confirmed_transaction_for_unconfirmed_transaction_id(transaction_id) {
                    Some(confirmed) => Ok(Some(confirmed.to_unconfirmed_transaction()?)),
                    None => Ok(None),
                }
            }
            // This is an error, because there must always be a transactions entry for a known block hash.
            None => bail!(
                "Transaction '{transaction_id}' is associated with a block '{block_hash}', but no transactions entry exists for it"
            ),
        }
    }

    /// Returns the block for the given `block hash`.
    fn get_block(&self, block_hash: &N::BlockHash) -> Result<Option<Block<N>>> {
        // Retrieve the block height.
        let Some(height) = self.get_block_height(block_hash)? else { return Ok(None) };
        // Retrieve the block authority. It is read before the other components, so a pruned block
        // fails here without reading them.
        let authority = match self.read_block_authority(block_hash, height)? {
            BlockAuthority::Present(authority) => authority,
            BlockAuthority::Pruned => {
                bail!("Block {height} ('{block_hash}') cannot be reconstructed: its authority has been pruned")
            }
            BlockAuthority::Missing => bail!("Missing authority for block {height} ('{block_hash}')"),
        };
        // Retrieve the remaining components.
        let parts = read_block_parts(self, block_hash, height)?;

        // Return the block.
        Ok(Some(Block::from_unchecked(
            *block_hash,
            parts.previous_hash,
            parts.header,
            authority,
            parts.ratifications,
            parts.solutions,
            parts.aborted_solution_ids,
            parts.transactions,
            parts.aborted_transaction_ids,
        )?))
    }

    #[cfg(feature = "rocks")]
    fn backup_database<P: AsRef<std::path::Path>>(&self, path: P) -> Result<(), String>;

    /// Catches up with the primary instance; only applicable to secondary instances.
    #[cfg(feature = "rocks")]
    fn catch_up_with_primary(&self) -> Result<()>;

    fn create_block_tree(&self) -> Result<BlockTree<N>>;
}

/// Returns the state root stored for a block at `block_height` whose block tree root is `root`.
///
/// A fixed genesis state root facilitates deterministic creation of transactions for easier testing.
///
/// At height 0 the stored state root is `Field::one()`. `contains_state_root` accepts that
/// value and rejects the block tree root. `current_state_root` and `Query::VM` return the fixed
/// root while the tree contains only genesis, so a transaction built from `current_state_root`
/// verifies at height 0.
/// `get_state_path_for_commitment` still embeds the block tree root. That root is not stored at
/// height 0, so spending a genesis record fails with `global state root does not exist (yet)`
/// until block 1 stores the tree root.
/// Never enable this feature on a real network. Start the ledger from genesis with the feature
/// already on. Turning it on or off against a store still at height 0 fails the state-root check
/// in `Ledger::load`.
#[cfg_attr(not(feature = "dev_genesis_state_root"), allow(unused_variables))]
fn stored_state_root<N: Network>(block_height: u32, root: Field<N>) -> N::StateRoot {
    #[cfg(feature = "dev_genesis_state_root")]
    if block_height == 0 {
        return Field::<N>::one().into();
    }
    root.into()
}

/// The Merkle trees of a `BlockStore`. One lock guards both, so a reader sees both at the same height.
#[derive(Clone)]
struct Trees<N: Network> {
    /// The block tree.
    block: BlockTree<N>,
    /// The record commitments tree: the record commitments of every block, in the order of
    /// `Block::commitments`, block by block from genesis. `None` while the tree is behind: its maps do not
    /// reach the latest block yet, or are not checked yet. See the `commitments_tree` module.
    commitments: Option<CommitmentsTree<N>>,
    /// The number of calls to `remove_last_n`. A step of `advance_commitments_tree` writes what it read only
    /// if no removal ran since it began.
    removal_epoch: u64,
}

impl<N: Network> Trees<N> {
    /// Returns the record commitments tree. Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    fn ready_commitments(&self) -> Result<&CommitmentsTree<N>, CommitmentsTreeError<N>> {
        self.commitments.as_ref().ok_or(CommitmentsTreeError::Behind)
    }
}

/// The rayon pool of [`in_trees_pool`]. Its threads never take `BlockStore::trees`.
#[cfg(not(target_family = "wasm"))]
static TREES_POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();

/// The most threads of [`TREES_POOL`]. The pool has no more threads than the rayon pool of its first caller.
#[cfg(not(target_family = "wasm"))]
const TREES_POOL_MAX_THREADS: usize = 16;

/// The stack size of a thread of [`TREES_POOL`]. A thread that waits for its own parallel work runs the work
/// of other callers on the same stack.
#[cfg(not(target_family = "wasm"))]
const TREES_POOL_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Runs `work` in a rayon pool whose threads never take `BlockStore::trees`, and blocks the caller until it
/// returns. A caller that holds that lock runs its parallel work here.
///
/// Parallel work that such a caller runs in the global pool never returns once every worker of that pool
/// waits for the lock. A caller that is a worker of another pool waits on a new thread: a worker that waits
/// in `ThreadPool::install` runs other tasks of its own pool meanwhile, and such a task may take the lock.
#[cfg(not(target_family = "wasm"))]
fn in_trees_pool<T: Send>(work: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    let is_worker = rayon::current_thread_index().is_some();
    // The only worker of a pool runs all of `work` itself, and no other task until it returns.
    if is_worker && rayon::current_num_threads() == 1 {
        return work();
    }
    let pool = match TREES_POOL.get() {
        Some(pool) => pool,
        None => {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(rayon::current_num_threads().min(TREES_POOL_MAX_THREADS))
                .stack_size(TREES_POOL_STACK_SIZE)
                .thread_name(|index| format!("store-trees-{index}"))
                .build()?;
            // If another caller set the pool first, this one is dropped.
            TREES_POOL.get_or_init(|| pool)
        }
    };
    match is_worker {
        false => pool.install(work),
        true => std::thread::scope(|scope| {
            let waiter = std::thread::Builder::new().spawn_scoped(scope, || pool.install(work))?;
            waiter.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        }),
    }
}

/// Runs `work` on the calling thread. On wasm, rayon runs parallel work there and cannot build a pool.
#[cfg(target_family = "wasm")]
fn in_trees_pool<T: Send>(work: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    work()
}

/// The roots after the block stored by `insert_deferring_block_tree`.
#[derive(Clone, Copy, Debug)]
struct PreparedRoots<N: Network> {
    /// The block tree root.
    block: Field<N>,
    /// The record commitments root, or `None` if the record commitments tree was behind.
    commitments: Option<Field<N>>,
}

/// A function that a test runs after each count of the steps' size check.
#[cfg(test)]
type CommitmentsCountHook<N, B> = Box<dyn FnMut(&BlockStore<N, B>) + Send>;

/// The `BlockStore` is the user facing API that either uses `BlockMemory` or `BlockDB` as its storae backend.
#[derive(Clone)]
pub struct BlockStore<N: Network, B: BlockStorage<N>> {
    /// The block storage.
    storage: B,
    /// The block tree and the record commitments tree.
    trees: Arc<RwLock<Trees<N>>>,
    /// The tree roots after the block stored by `insert_deferring_block_tree`, not yet installed.
    prepared_roots: Arc<Mutex<Option<PreparedRoots<N>>>>,
    /// The first height whose record commitments root is an anchor, see [`commitments_anchor_height`].
    commitments_anchor_height: Option<u32>,
    /// The upgrade leaf index of the network, or `None` if it has none, see [`find_upgrade_leaf_index`].
    upgrade_leaf_index: Option<UpgradeLeafIndex>,
    /// The record commitments tree that `advance_commitments_tree` builds while the tree is behind. The lock
    /// lets one step run at a time.
    commitments_step: Arc<Mutex<Option<BuildingTree<N>>>>,
    /// The number of times the steps counted the record commitments in the store for their size check.
    #[cfg(test)]
    commitments_size_checks: Arc<std::sync::atomic::AtomicUsize>,
    /// Runs after each count of the steps' size check, before the step installs its tree.
    #[cfg(test)]
    after_commitments_count: Arc<Mutex<Option<CommitmentsCountHook<N, B>>>>,
    /// Cache of the most recent blocks.
    block_cache: Arc<Option<RwLock<BlockCache<N>>>>,
    /// The authority retention window in blocks if this store prunes authority data.
    authority_retention: Option<u32>,
    /// The state of the background compaction.
    authority_compaction: Arc<CompactionState>,
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// Initializes the block storage and its cache.
    pub fn open<S: Into<StorageMode>>(storage: S) -> Result<Self> {
        Self::open_with_authority_retention(storage, None)
    }

    /// Initializes the block storage and its cache. With `authority_retention`, prunes the authority data
    /// older than that many blocks, and keeps pruning as blocks are inserted. A secondary instance does
    /// not prune: its primary does, and the secondary sees the result when it catches up. A pruning
    /// RocksDB store also compacts its certificate and authority maps on a background thread, each
    /// time pruning has advanced an interval since the map's last compaction, which
    /// [`Self::stop_background_work`] stops.
    ///
    /// Whether this store prunes or not, reads report the authorities below its watermark as pruned.
    pub fn open_with_authority_retention<S: Into<StorageMode>>(
        storage: S,
        authority_retention: Option<u32>,
    ) -> Result<Self> {
        if let Some(retention_blocks) = authority_retention {
            check_authority_retention_blocks::<N>(retention_blocks)?;
        }
        let storage = B::open(storage)?;
        let upgrade_leaf_index = find_upgrade_leaf_index(N::ID, N::INCLUSION_UPGRADE_HEIGHT()?);
        Self::from_storage(storage, authority_retention, commitments_anchor_height::<N>()?, upgrade_leaf_index)
    }

    /// Initializes the block store over `storage`, which [`Self::open_with_authority_retention`]
    /// describes. The record commitments roots from `commitments_anchor_height` on are anchors, and
    /// `upgrade_leaf_index` is the upgrade leaf index of the network.
    ///
    /// Reads the record commitments tree's watermark, but no block: the record commitments tree opens
    /// behind if its maps do not reach the latest block, are not checked, or have another count than
    /// `upgrade_leaf_index` at its height, and [`Self::advance_commitments_tree`] builds and checks them.
    fn from_storage(
        storage: B,
        authority_retention: Option<u32>,
        commitments_anchor_height: Option<u32>,
        upgrade_leaf_index: Option<UpgradeLeafIndex>,
    ) -> Result<Self> {
        let tree = storage.create_block_tree()?;
        let block_tree_cache_path = block_tree_cache_path::<N, _>(&storage);

        let mut initial_cache = Vec::new();
        let cache_end_height = u32::try_from(tree.number_of_leaves())?;
        let cache_start_height = cache_end_height.saturating_sub(BlockCache::<N>::BLOCK_CACHE_SIZE);

        for height in cache_start_height..cache_end_height {
            // Ignore genesis block.
            if height == 0 {
                continue;
            }

            // Get the hash for the next block to add to the cache.
            let hash = storage
                .id_map()
                .get_confirmed(&height)?
                .with_context(|| missing_block_in_tree_error(height, block_tree_cache_path.as_deref()))?;

            initial_cache.push(
                storage.get_block(&hash)?.with_context(|| format!("Block {hash} exists in tree but not in storage"))?,
            );
        }

        let block_cache = RwLock::new(BlockCache::new(initial_cache)?);

        let authority_retention =
            authority_retention.filter(|_| aleo_secondary_ledger_dir(N::ID, storage.storage_mode()).is_none());
        // Mark the storage before the startup pruning or an insert can write a watermark.
        if authority_retention.is_some() {
            storage.allow_authority_pruning().context(AUTHORITY_PRUNING_FAILED)?;
        }
        if let Some(retention_blocks) = authority_retention
            // Block heights start at zero, so the latest height is one less than the number of leaves.
            && let Some(latest_height) = cache_end_height.checked_sub(1)
        {
            // Catch up the watermark in chunks, so that an insert does not prune a long range in one batch.
            prune_expired_authorities(&storage, latest_height, retention_blocks).context(AUTHORITY_PRUNING_FAILED)?;
        }

        // A secondary instance cannot write, so it leaves maps that do not match the blocks as they are.
        let writable = aleo_secondary_ledger_dir(N::ID, storage.storage_mode()).is_none();
        let commitments = open_commitments_tree(
            &storage,
            cache_end_height.checked_sub(1),
            commitments_anchor_height,
            upgrade_leaf_index,
            writable,
        )?;

        let store = Self {
            storage,
            trees: Arc::new(RwLock::new(Trees { block: tree, commitments, removal_epoch: 0 })),
            prepared_roots: Arc::new(Mutex::new(None)),
            commitments_anchor_height,
            upgrade_leaf_index,
            commitments_step: Default::default(),
            #[cfg(test)]
            commitments_size_checks: Default::default(),
            #[cfg(test)]
            after_commitments_count: Default::default(),
            block_cache: Arc::new(Some(block_cache)),
            authority_retention,
            authority_compaction: Default::default(),
        };
        if let Some(retention_blocks) = store.authority_retention {
            store.start_due_compaction(retention_blocks)?;
        }
        Ok(store)
    }

    /// Stores the given block into storage.
    ///
    /// While the record commitments tree is ready, fails, and changes nothing, if the block's header has
    /// a commitments root other than the tree's root after the block. Fails in the same way, with
    /// [`CommitmentsTreeError::UpgradeLeafIndexMismatch`], if the block is at the inclusion upgrade height
    /// and leaves the tree with another number of leaves than the upgrade leaf index of the network.
    pub fn insert(&self, block: &Block<N>) -> Result<()> {
        let prepared = self.prepared_roots.lock();
        ensure!(prepared.is_none(), "Cannot insert a block while a block tree root is waiting to be installed");
        // Acquire the write lock on the trees.
        let mut trees = self.trees.write();
        Self::ensure_next_height(&trees, block)?;
        // While the record commitments tree is behind, the block adds nothing to it or to its maps.
        let leaves = match trees.commitments {
            Some(_) => commitment_leaves(block.transactions()),
            None => Vec::new(),
        };
        let leaves_before = trees.commitments.as_ref().map(|tree| tree.number_of_leaves());
        // Append the block hash and record commitments to the trees in place.
        Self::append(&mut trees, block, &leaves, None)?;
        // Check the tree after the block, removing the appended leaves again if the check fails.
        if let Some((root, leaves_after)) =
            trees.commitments.as_ref().map(|tree| (*tree.root(), tree.number_of_leaves()))
            && let Err(error) = self.check_commitments_after(block.header(), root, leaves_after)
        {
            return Self::undo_append(&mut trees, leaves.len(), error);
        }
        let commitments = match (leaves_before, &trees.commitments) {
            (Some(leaves_before), Some(tree)) => {
                Some(self.commitments_update(block.height(), leaves_before, leaves.len(), *tree.root())?)
            }
            _ => None,
        };
        // Insert the (state root, block height) pair, removing the appended leaves again if that fails.
        self.storage
            .insert(
                stored_state_root(block.height(), *trees.block.root()),
                block,
                commitments.as_ref(),
                self.authority_retention,
            )
            .or_else(|error| Self::undo_append(&mut trees, leaves.len(), error))?;
        self.compact_if_due(block.height());
        // Add the block to the block cache.
        self.cache_block(block)
    }

    /// Stores `block` and retains the block tree root and the record commitments root that contain it.
    /// Fails as [`Self::insert`] does for a header with another commitments root, and for a number of leaves other
    /// than the upgrade leaf index.
    ///
    /// The live trees are unchanged, and `insert` and `remove_last_n` fail until the roots are
    /// installed or dropped. `commit_paused_writes_and_publish_block_tree` appends
    /// `block` to them. `discard_prepared_block_tree` drops the retained roots.
    ///
    /// Appending `block` before its state root is readable from storage makes
    /// `get_state_path_for_commitment` fail for every commitment.
    pub fn insert_deferring_block_tree(&self, block: &Block<N>) -> Result<()> {
        let mut prepared = self.prepared_roots.lock();
        ensure!(prepared.is_none(), "A block tree root is already waiting to be installed");
        // Compute the roots containing the new block hash and, unless the record commitments tree
        // is behind, its record commitments.
        let (roots, commitments) = {
            let trees = self.trees.read();
            Self::ensure_next_height(&trees, block)?;
            let block_root = trees.block.append_root(&[block.hash().to_bits_le()])?;
            match &trees.commitments {
                Some(tree) => {
                    let leaves = commitment_leaves(block.transactions());
                    let root = in_trees_pool(|| tree.append_root(&leaves))?;
                    self.check_commitments_after(block.header(), root, tree.number_of_leaves() + leaves.len())?;
                    let update =
                        self.commitments_update(block.height(), tree.number_of_leaves(), leaves.len(), root)?;
                    (PreparedRoots { block: block_root, commitments: Some(root) }, Some(update))
                }
                None => (PreparedRoots { block: block_root, commitments: None }, None),
            }
        };
        // Insert the (state root, block height) pair.
        self.storage.insert(
            stored_state_root(block.height(), roots.block),
            block,
            commitments.as_ref(),
            self.authority_retention,
        )?;
        // Retain the roots until the caller installs or drops them.
        *prepared = Some(roots);
        Ok(())
    }

    /// Appends `block` to the live trees in place and writes the paused atomic batch.
    ///
    /// The retained roots and the trees' write lock are held across the batch write, so no other
    /// tree change can land in between. If the live trees no longer extend to the retained roots,
    /// the paused batch is discarded.
    pub fn commit_paused_writes_and_publish_block_tree(&self, block: &Block<N>) -> Result<()> {
        let mut prepared = self.prepared_roots.lock();
        let roots = prepared.take().context("No block tree root is waiting to be installed")?;
        // Hold the live trees exclusive until the batch write returns.
        let mut trees = self.trees.write();
        let leaves = match roots.commitments {
            Some(_) => commitment_leaves(block.transactions()),
            None => Vec::new(),
        };
        // Append the block to the trees in place, removing it again if the batch write fails.
        if let Err(error) = Self::append(&mut trees, block, &leaves, Some(&roots)) {
            self.storage
                .unpause_atomic_writes::<true>()
                .with_context(|| format!("Failed to discard the paused batch after: {error}"))?;
            return Err(error);
        }
        self.storage
            .unpause_atomic_writes::<false>()
            .or_else(|error| Self::undo_append(&mut trees, leaves.len(), error))?;
        self.compact_if_due(block.height());
        // Add the block to the block cache.
        self.cache_block(block)
    }

    /// Drops the roots retained by `insert_deferring_block_tree`.
    pub fn discard_prepared_block_tree(&self) {
        self.prepared_roots.lock().take();
    }

    /// Appends the hash of `block` to the block tree and, unless the record commitments tree is
    /// behind, `leaves`, its record commitments, to the commitments tree, in place. With `expected`, fails
    /// unless the trees reach those roots, and unless the commitments tree is behind exactly when it was
    /// for `expected`. On failure both trees are unchanged.
    fn append(
        trees: &mut Trees<N>,
        block: &Block<N>,
        leaves: &[Vec<bool>],
        expected: Option<&PreparedRoots<N>>,
    ) -> Result<()> {
        if let Some(roots) = expected {
            ensure!(
                roots.commitments.is_some() == trees.commitments.is_some(),
                "The record commitments tree changed state while a block tree root was waiting to be installed"
            );
        }
        let block_leaf = [block.hash().to_bits_le()];
        match expected {
            Some(roots) => trees.block.append_if_matches(&block_leaf, &roots.block)?,
            None => trees.block.append(&block_leaf)?,
        }
        let appended = match (&mut trees.commitments, expected.and_then(|roots| roots.commitments)) {
            (None, _) => Ok(()),
            (Some(tree), Some(root)) => in_trees_pool(|| tree.append_if_matches(leaves, &root)),
            (Some(tree), None) => in_trees_pool(|| tree.append(leaves)),
        };
        if let Err(error) = appended {
            trees.block.remove_last_n(1).with_context(|| format!("Failed to remove the block hash after: {error}"))?;
            return Err(error);
        }
        Ok(())
    }

    /// Removes the block hash and the `num_leaves` record commitments appended before `error`, and
    /// returns `error`.
    fn undo_append(trees: &mut Trees<N>, num_leaves: usize, error: anyhow::Error) -> Result<()> {
        trees.block.remove_last_n(1).with_context(|| format!("Failed to remove the block hash after: {error}"))?;
        // The tree rejects removing zero leaves.
        if let Some(tree) = trees.commitments.as_mut()
            && num_leaves > 0
        {
            in_trees_pool(|| tree.remove_last_n(num_leaves))
                .with_context(|| format!("Failed to remove the record commitments after: {error}"))?;
        }
        Err(error)
    }

    /// Checks the record commitments tree after the block with `header`, where it has `root` and `leaves` leaves:
    /// the root against the header's, and, at the inclusion upgrade height, the leaves against the upgrade leaf
    /// index of the network.
    fn check_commitments_after(&self, header: &Header<N>, root: Field<N>, leaves: usize) -> Result<()> {
        check_header_commitments_root(header, root)?;
        self.check_upgrade_leaf_index(header.height(), u64::try_from(leaves)?)
            .map_err(CommitmentsTreeError::into_anyhow)
    }

    /// Ensures `block` is the next block for `trees`.
    fn ensure_next_height(trees: &Trees<N>, block: &Block<N>) -> Result<()> {
        if block.height() != u32::try_from(trees.block.number_of_leaves())? {
            bail!("Attempted to insert a block at the incorrect height into storage")
        }
        Ok(())
    }

    /// Returns how inserting a block at `height`, with `num_leaves` record commitments, changes the maps
    /// of the commitments tree, which has `leaves_before` leaves before the block and `root` after it.
    fn commitments_update(
        &self,
        height: u32,
        leaves_before: usize,
        num_leaves: usize,
        root: Field<N>,
    ) -> Result<CommitmentsTreeUpdate<N>> {
        let is_anchor = self.commitments_anchor_height.is_some_and(|anchor_height| height >= anchor_height);
        // A block without record commitments repeats the root of the block below, which already points
        // the root at an earlier height, unless the block is the first anchor.
        let first_height_of_anchor = is_anchor && (num_leaves > 0 || Some(height) == self.commitments_anchor_height);
        Ok(CommitmentsTreeUpdate {
            leaves_before: u64::try_from(leaves_before)?,
            anchor: is_anchor.then_some(CommitmentsRoot::from(root)),
            first_height_of_anchor,
        })
    }

    /// Adds the block to the block cache.
    fn cache_block(&self, block: &Block<N>) -> Result<()> {
        // Genesis is not cached.
        if block.height() != 0
            && let Some(block_cache) = &*self.block_cache
        {
            block_cache.write().insert(block.clone())?;
        }
        Ok(())
    }

    /// Returns the size of the block cache (or `None` if the block cache is not enabled).
    pub fn cache_size(&self) -> Option<u32> {
        if self.block_cache.is_none() { None } else { Some(BlockCache::<N>::BLOCK_CACHE_SIZE) }
    }

    /// Removes the last (most recent) `n` blocks from storage. See [`oldest_retained_authority_height`] for
    /// how this interacts with authority pruning.
    pub fn remove_last_n(&self, n: u32) -> Result<()> {
        // Ensure 'n' is non-zero.
        ensure!(n > 0, "Cannot remove zero blocks");

        let prepared = self.prepared_roots.lock();
        ensure!(prepared.is_none(), "Cannot remove blocks while a block tree root is waiting to be installed");
        // Acquire the write lock on the trees.
        let mut trees = self.trees.write();
        // A step of `advance_commitments_tree` that read blocks before this removal writes nothing.
        trees.removal_epoch = trees.removal_epoch.wrapping_add(1);

        // Determine the block heights to remove.
        let heights = match self.max_height() {
            Some(end_height) => {
                // Determine the start block height to remove.
                let start_height = end_height
                    .checked_sub(n - 1)
                    .ok_or_else(|| anyhow!("Failed to remove last '{n}' blocks: block height underflow"))?;
                // Ensure the block height matches the number of leaves in the Merkle tree.
                ensure!(end_height == u32::try_from(trees.block.number_of_leaves())? - 1, "Block height mismatch");
                // Output the block heights.
                start_height..=end_height
            }
            None => bail!("Failed to remove last '{n}' blocks: no blocks in storage"),
        };
        let start_height = *heights.start();
        // Fetch the block hashes to remove.
        let hashes = in_trees_pool(|| {
            cfg_into_iter!(heights)
                .map(|height| match self.storage.get_block_hash(height)? {
                    Some(hash) => Ok(hash),
                    None => bail!("Failed to remove last '{n}' blocks: missing block hash for block {height}"),
                })
                .collect::<Result<Vec<_>>>()
        })?;

        // Prepare updated Merkle trees removing the last 'n' block hashes and, unless the record commitments
        // tree is behind, their record commitments. Behind, the removal rolls back only the maps.
        let block_tree = &trees.block;
        let updated_tree = in_trees_pool(|| block_tree.prepare_remove_last_n(usize::try_from(n)?))?;
        let updated_commitments = match &trees.commitments {
            Some(tree) => {
                // The record commitments of the remaining blocks.
                let remaining_leaves = match start_height.checked_sub(1) {
                    Some(height) => {
                        self.storage.commitment_count_map().get_confirmed(&height)?.map(|count| *count).with_context(
                            || format!("Failed to remove last '{n}' blocks: missing leaf count for block {height}"),
                        )?
                    }
                    None => 0,
                };
                let leaves_to_remove = u64::try_from(tree.number_of_leaves())?
                    .checked_sub(remaining_leaves)
                    .with_context(|| format!("Failed to remove last '{n}' blocks: leaf count mismatch"))?;
                // The tree rejects removing zero leaves.
                match leaves_to_remove {
                    0 => None,
                    leaves => {
                        let leaves = usize::try_from(leaves)?;
                        Some(in_trees_pool(|| tree.prepare_remove_last_n(leaves))?)
                    }
                }
            }
            None => None,
        };

        atomic_batch_scope!(self, {
            // Remove the blocks, in descending order.
            for block_hash in hashes.iter().rev() {
                self.storage.remove(block_hash)?;
            }
            Ok(())
        })?;

        // Update the trees.
        trees.block = updated_tree;
        if let Some(updated_commitments) = updated_commitments {
            trees.commitments = Some(updated_commitments);
        }
        // Also remove the last n blocks from the cache.
        if let Some(block_cache) = &*self.block_cache {
            block_cache.write().remove_last_n(n)?;
        }
        // Return success.
        Ok(())
    }

    /// Returns the transaction store.
    pub fn transaction_store(&self) -> &TransactionStore<N, B::TransactionStorage> {
        self.storage.transaction_store()
    }

    /// Returns the transition store.
    pub fn transition_store(&self) -> &TransitionStore<N, B::TransitionStorage> {
        self.storage.transaction_store().transition_store()
    }

    /// Starts an atomic batch write operation.
    pub fn start_atomic(&self) {
        self.storage.start_atomic();
    }

    /// Checks if an atomic batch is in progress.
    pub fn is_atomic_in_progress(&self) -> bool {
        self.storage.is_atomic_in_progress()
    }

    /// Checkpoints the atomic batch.
    pub fn atomic_checkpoint(&self) {
        self.storage.atomic_checkpoint();
    }

    /// Clears the latest atomic batch checkpoint.
    pub fn clear_latest_checkpoint(&self) {
        self.storage.clear_latest_checkpoint();
    }

    /// Rewinds the atomic batch to the previous checkpoint.
    pub fn atomic_rewind(&self) {
        self.storage.atomic_rewind();
    }

    /// Aborts an atomic batch write operation.
    pub fn abort_atomic(&self) {
        self.storage.abort_atomic();
    }

    /// Finishes an atomic batch write operation.
    pub fn finish_atomic(&self) -> Result<()> {
        self.storage.finish_atomic()
    }

    /// Returns the storage mode.
    pub fn storage_mode(&self) -> &StorageMode {
        self.storage.storage_mode()
    }

    /// Pauses atomic writes.
    pub fn pause_atomic_writes(&self) -> Result<()> {
        self.storage.pause_atomic_writes()
    }

    /// Unpauses atomic writes.
    pub fn unpause_atomic_writes<const DISCARD_BATCH: bool>(&self) -> Result<()> {
        self.storage.unpause_atomic_writes::<DISCARD_BATCH>()
    }

    /// Stores a database backup at the given location.
    #[cfg(feature = "rocks")]
    pub fn backup_database<P: AsRef<std::path::Path>>(&self, path: P) -> Result<(), String> {
        self.storage.backup_database(path)
    }

    /// Catches up with the primary instance, making all the blocks it has inserted so far
    /// readable from storage; only applicable to storage opened in secondary mode.
    ///
    /// # Note
    /// This only refreshes the contents of the database, and not any in-memory state (e.g. the
    /// block tree), so the latest block height should be obtained via [`Self::max_height`].
    #[cfg(feature = "rocks")]
    pub fn catch_up_with_primary(&self) -> Result<()> {
        self.storage.catch_up_with_primary()
    }

    /// Serializes and persists the current block tree. The record commitments tree has its own cache file,
    /// which [`Self::cache_commitments_tree`] writes.
    #[cfg(feature = "rocks")]
    pub fn cache_block_tree(&self) -> Result<()> {
        // Prepare the path for the target file.
        let Some(path) = block_tree_cache_path::<N, _>(&self.storage) else {
            // The block tree is not cached for this storage.
            return Ok(());
        };

        // Take an owned snapshot of the tree, so that the read lock is released before the write
        // begins. Serializing a borrowed state would instead hold the lock for the entire write,
        // which can take seconds - and `Self::insert` needs the write lock for every block, so that
        // is a stall in block processing. The cost is one extra copy of the tree's nodes, held only
        // until the write concludes.
        let state = self.trees.read().block.to_state().into_owned();

        // Create the target file. Truncating the previous cache in place is fine: it is consumed
        // and deleted on startup (see `BlockStorage::create_block_tree`), so a cache from an older
        // height is never reused, and an interrupted write leaves a file that fails to load and
        // falls back to constructing the tree from scratch - exactly what no file at all does.
        let file = fs::File::create(&path)?;
        // The block tree can become quite large, so use a BufWriter in order to
        // not have to keep the entire serialized tree in memory, and to reduce
        // the number of syscalls involved with disk writes. 1MiB should provide
        // a good balance between the CPU cache and maximum disk throughput.
        let mut writer = BufWriter::with_capacity(1024 * 1024, file);
        writer.write_all(BLOCK_TREE_CACHE_PREFIX)?;
        // Note: only the contents of the tree are cached, not its hashers; the latter are
        // deterministic, and recreating them is far cheaper than deserializing them.
        bincode::serialize_into(&mut writer, &state)?;
        writer.flush()?;
        // TODO(ljedrz): the serialization itself can still take ~2.5s, so we may want to perform
        // chunking and parallel serialization. Now that it no longer holds the block tree lock,
        // this is purely a matter of the background write finishing sooner. This may be useful for
        // other applications, so it should be implemented as a common utility.

        tracing::debug!("Cached the current block tree to {}", path.display());

        Ok(())
    }

    /// Returns the root of the block tree.
    pub fn get_block_tree_root(&self) -> Field<N> {
        *self.trees.read().block.root()
    }
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// The most commitments one call to [`Self::get_commitment_paths`] accepts: the most records one
    /// execution can spend, which all prove against one root. An execution has at most
    /// `Transaction::MAX_TRANSITIONS` transitions, each with at most `N::MAX_INPUTS` inputs.
    pub const MAX_COMMITMENT_PATHS: usize = Transaction::<N>::MAX_TRANSITIONS * N::MAX_INPUTS;

    /// Returns the first height whose record commitments root is an anchor, or `None` if no root is.
    pub fn commitments_anchor_height(&self) -> Option<u32> {
        self.commitments_anchor_height
    }

    /// Returns the current root of the record commitments tree, which may not be an anchor yet.
    /// Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn current_commitments_root(&self) -> Result<CommitmentsRoot<N>, CommitmentsTreeError<N>> {
        Ok(CommitmentsRoot::from(*self.trees.read().ready_commitments()?.root()))
    }

    /// Fails with [`CommitmentsTreeError::Behind`] while the record commitments tree is behind. Its maps then
    /// lack blocks the store holds, so the methods that read them call this first. A tree that is ready stays
    /// ready.
    fn ensure_commitments_ready(&self) -> Result<(), CommitmentsTreeError<N>> {
        self.trees.read().ready_commitments()?;
        Ok(())
    }

    /// Returns `true` if `root` is an anchor: the record commitments root after a block at or above the
    /// anchor height.
    /// Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn contains_commitments_root(&self, root: &CommitmentsRoot<N>) -> Result<bool, CommitmentsTreeError<N>> {
        self.ensure_commitments_ready()?;
        Ok(self.storage.reverse_commitments_root_map().contains_key_confirmed(root)?)
    }

    /// Returns the record commitments root after the block at `height`, if that root is an anchor.
    /// Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn get_commitments_root(&self, height: u32) -> Result<Option<CommitmentsRoot<N>>, CommitmentsTreeError<N>> {
        self.ensure_commitments_ready()?;
        Ok(self.storage.commitments_root_map().get_confirmed(&height)?.map(|root| *root))
    }

    /// Returns the first block height after which the anchor `root` is the record commitments root.
    /// Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn find_block_height_from_commitments_root(
        &self,
        root: &CommitmentsRoot<N>,
    ) -> Result<Option<u32>, CommitmentsTreeError<N>> {
        self.ensure_commitments_ready()?;
        Ok(self.storage.reverse_commitments_root_map().get_confirmed(root)?.map(|height| *height))
    }

    /// Returns the number of leaves of the record commitments tree after the block at `height`: the
    /// number of record commitments in blocks `0..=height`.
    /// Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn get_commitment_count(&self, height: u32) -> Result<Option<u64>, CommitmentsTreeError<N>> {
        self.ensure_commitments_ready()?;
        Ok(self.storage.commitment_count_map().get_confirmed(&height)?.map(|count| *count))
    }

    /// Returns the leaf index of `commitment` in the record commitments tree, or `None` if no block
    /// holds it. A commitment that occurs more than once has the index of its first leaf.
    /// Fails with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn find_commitment_leaf_index(&self, commitment: &Field<N>) -> Result<Option<u64>, CommitmentsTreeError<N>> {
        self.ensure_commitments_ready()?;
        Ok(commitments_tree::find_commitment_leaf_index(&self.storage, commitment)?)
    }

    /// Returns the current record commitments root and, for each of `commitments`, its Merkle path to
    /// that root. One read lock covers every path, so a block inserted meanwhile cannot give them
    /// different roots. The leaf indexes are read before that lock, so the lock is held for the paths
    /// only.
    ///
    /// Accepts at most [`Self::MAX_COMMITMENT_PATHS`] commitments, and fails with
    /// [`CommitmentsTreeError::TooManyCommitments`] for more. Fails with [`CommitmentsTreeError::Behind`]
    /// while the tree is behind, with [`CommitmentsTreeError::RootNotAnchor`] if the root is not an anchor,
    /// and with [`CommitmentsTreeError::CommitmentNotFound`] if a commitment is in no block.
    #[allow(clippy::type_complexity)]
    pub fn get_commitment_paths(
        &self,
        commitments: &[Field<N>],
    ) -> Result<(CommitmentsRoot<N>, Vec<CommitmentsPath<N>>), CommitmentsTreeError<N>> {
        if commitments.len() > Self::MAX_COMMITMENT_PATHS {
            return Err(CommitmentsTreeError::TooManyCommitments {
                max: Self::MAX_COMMITMENT_PATHS,
                found: commitments.len(),
            });
        }
        let (leaf_indexes, removal_epoch) = self.find_commitment_leaf_indexes(commitments)?;
        self.prove_commitment_paths(commitments, &leaf_indexes, removal_epoch)
    }

    /// Returns the leaf index of each of `commitments`, `None` for one that no block holds, and
    /// `Trees::removal_epoch` from before the first read. Holds no lock during the reads.
    /// Fails with [`CommitmentsTreeError::Behind`] while the record commitments tree is behind.
    fn find_commitment_leaf_indexes(
        &self,
        commitments: &[Field<N>],
    ) -> Result<(Vec<Option<u64>>, u64), CommitmentsTreeError<N>> {
        let removal_epoch = {
            let trees = self.trees.read();
            trees.ready_commitments()?;
            trees.removal_epoch
        };
        let leaf_indexes = commitments
            .iter()
            .map(|commitment| commitments_tree::find_commitment_leaf_index(&self.storage, commitment))
            .collect::<Result<Vec<_>>>()?;
        Ok((leaf_indexes, removal_epoch))
    }

    /// Returns the current record commitments root and the path of each of `commitments`, from the
    /// `leaf_indexes` and the `removal_epoch` that [`Self::find_commitment_leaf_indexes`] returned for them.
    ///
    /// An insert only adds leaves, so a leaf index from before the lock is still right unless a removal ran
    /// since. A commitment without a leaf index, and every commitment after a removal, is read again under
    /// the lock.
    #[allow(clippy::type_complexity)]
    fn prove_commitment_paths(
        &self,
        commitments: &[Field<N>],
        leaf_indexes: &[Option<u64>],
        removal_epoch: u64,
    ) -> Result<(CommitmentsRoot<N>, Vec<CommitmentsPath<N>>), CommitmentsTreeError<N>> {
        let trees = self.trees.read();
        let tree = trees.ready_commitments()?;
        let root = CommitmentsRoot::from(*tree.root());
        // Not `contains_commitments_root`: it takes the read lock again, which can deadlock behind a writer.
        if !self.storage.reverse_commitments_root_map().contains_key_confirmed(&root)? {
            return Err(CommitmentsTreeError::RootNotAnchor { root, anchor_height: self.commitments_anchor_height });
        }
        let removed = trees.removal_epoch != removal_epoch;
        let paths = commitments
            .iter()
            .zip_eq(leaf_indexes)
            .map(|(commitment, leaf_index)| {
                let leaf_index = match leaf_index {
                    Some(leaf_index) if !removed => Some(*leaf_index),
                    _ => commitments_tree::find_commitment_leaf_index(&self.storage, commitment)?,
                };
                let Some(leaf_index) = leaf_index else {
                    return Err(CommitmentsTreeError::CommitmentNotFound { commitment: *commitment });
                };
                let leaf_index = usize::try_from(leaf_index).map_err(anyhow::Error::from)?;
                Ok(tree.prove(leaf_index, &commitment.to_bits_le())?)
            })
            .collect::<Result<Vec<_>, CommitmentsTreeError<N>>>()?;
        Ok((root, paths))
    }

    /// Returns the record commitments root after a block at `height` with `transactions`, without
    /// changing the tree. Fails with [`CommitmentsTreeError::Other`] unless `height` is the next height, and
    /// with [`CommitmentsTreeError::Behind`] while the tree is behind.
    pub fn commitments_root_after(
        &self,
        height: u32,
        transactions: &Transactions<N>,
    ) -> Result<CommitmentsRoot<N>, CommitmentsTreeError<N>> {
        let trees = self.trees.read();
        let num_blocks = u64::try_from(trees.block.number_of_leaves()).map_err(anyhow::Error::from)?;
        if u64::from(height) != num_blocks {
            return Err(CommitmentsTreeError::Other(anyhow!(
                "Cannot compute the record commitments root of block {height}: it is not the next block"
            )));
        }
        let tree = trees.ready_commitments()?;
        let leaves = commitment_leaves(transactions);
        Ok(CommitmentsRoot::from(in_trees_pool(|| tree.append_root(&leaves))?))
    }
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// Returns the block height that contains the given `state root`.
    pub fn find_block_height_from_state_root(&self, state_root: N::StateRoot) -> Result<Option<u32>> {
        self.storage.find_block_height_from_state_root(state_root)
    }

    /// Returns the block hash that contains the given `transaction ID`.
    pub fn find_block_hash(&self, transaction_id: &N::TransactionID) -> Result<Option<N::BlockHash>> {
        self.storage.find_block_hash(transaction_id)
    }

    /// Returns the block height that contains the given `solution ID`.
    pub fn find_block_height_from_solution_id(&self, solution_id: &SolutionID<N>) -> Result<Option<u32>> {
        self.storage.find_block_height_from_solution_id(solution_id)
    }
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// Returns the read-locked `BlockCache`.
    ///
    /// This may return `None` due to lock contention, even if the cache is enabled.
    #[inline]
    fn get_block_cache(&self) -> Option<RwLockReadGuard<'_, BlockCache<N>>> {
        // This uses `try_read` to avoid deadlocks or prologned blocking of a thread in rayon: https://github.com/rayon-rs/rayon/issues/1205
        if let Some(cache) = &*self.block_cache { cache.try_read() } else { None }
    }

    /// Returns the current state root.
    pub fn current_state_root(&self) -> N::StateRoot {
        let trees = self.trees.read();
        let tree = &trees.block;
        // Height 0 stores `Field::one()` as its state root.
        #[cfg(feature = "dev_genesis_state_root")]
        if tree.number_of_leaves() == 1 {
            return Field::<N>::one().into();
        }
        (*tree.root()).into()
    }

    /// Returns the current block height.
    pub fn current_block_height(&self) -> u32 {
        u32::try_from(self.trees.read().block.number_of_leaves()).unwrap().saturating_sub(1)
    }

    /// Returns the state root that contains the given `block height`.
    pub fn get_state_root(&self, block_height: u32) -> Result<Option<N::StateRoot>> {
        self.storage.get_state_root(block_height)
    }

    /// Returns a state path for the given `commitment`.
    pub fn get_state_path_for_commitment(&self, commitment: &Field<N>) -> Result<StatePath<N>> {
        let trees = self.trees.read();
        let block_tree = &trees.block;
        in_trees_pool(|| self.storage.get_state_path_for_commitment(commitment, block_tree))
    }

    /// Returns a list of state paths for the given list of `commitment`s.
    pub fn get_state_paths_for_commitments(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        let trees = self.trees.read();
        let block_tree = &trees.block;
        in_trees_pool(|| self.storage.get_state_paths_for_commitments(commitments, block_tree))
    }

    /// Returns the previous block hash of the given `block height`.
    pub fn get_previous_block_hash(&self, height: u32) -> Result<Option<N::BlockHash>> {
        if let Some(cache) = self.get_block_cache()
            && let Some(block) = cache.get_block(height)
        {
            return Ok(Some(block.previous_hash()));
        }

        self.storage.get_previous_block_hash(height)
    }

    /// Returns the block hash for the given `block height`.
    pub fn get_block_hash(&self, height: u32) -> Result<Option<N::BlockHash>> {
        if let Some(cache) = self.get_block_cache()
            && let Some(block) = cache.get_block(height)
        {
            return Ok(Some(block.hash()));
        }

        self.storage.get_block_hash(height)
    }

    /// Returns the block height for the given `block hash`.
    pub fn get_block_height(&self, block_hash: &N::BlockHash) -> Result<Option<u32>> {
        self.storage.get_block_height(block_hash)
    }

    /// Returns the block header for the given `block hash`.
    pub fn get_block_header(&self, block_hash: &N::BlockHash) -> Result<Option<Header<N>>> {
        if let Some(cache) = self.get_block_cache()
            && let Some(block) = cache.get_block_by_hash(block_hash)
        {
            Ok(Some(*block.header()))
        } else {
            self.storage.get_block_header(block_hash)
        }
    }

    /// Returns the block authority for the given `block hash`.
    pub fn get_block_authority(&self, block_hash: &N::BlockHash) -> Result<Option<Authority<N>>> {
        match self.cached_block_authority(block_hash) {
            Some(authority) => Ok(Some(authority)),
            None => self.storage.get_block_authority(block_hash),
        }
    }

    /// Returns the authority of the block `block_hash` from the block cache.
    fn cached_block_authority(&self, block_hash: &N::BlockHash) -> Option<Authority<N>> {
        self.get_block_cache()?.get_block_by_hash(block_hash).map(|block| block.authority().clone())
    }

    /// Returns the block ratifications for the given `block hash`.
    pub fn get_block_ratifications(&self, block_hash: &N::BlockHash) -> Result<Option<Ratifications<N>>> {
        if let Some(block_cache) = self.get_block_cache()
            && let Some(block) = block_cache.get_block_by_hash(block_hash)
        {
            Ok(Some(block.ratifications().clone()))
        } else {
            self.storage.get_block_ratifications(block_hash)
        }
    }

    /// Returns the block solutions for the given `block hash`.
    pub fn get_block_solutions(&self, block_hash: &N::BlockHash) -> Result<Solutions<N>> {
        if let Some(block_cache) = self.get_block_cache()
            && let Some(block) = block_cache.get_block_by_hash(block_hash)
        {
            Ok(block.solutions().clone())
        } else {
            self.storage.get_block_solutions(block_hash)
        }
    }

    /// Returns the prover solution for the given solution ID.
    pub fn get_solution(&self, solution_id: &SolutionID<N>) -> Result<Option<Solution<N>>> {
        self.storage.get_solution(solution_id)
    }

    /// Returns the block transactions for the given `block hash`.
    pub fn get_block_transactions(&self, block_hash: &N::BlockHash) -> Result<Option<Transactions<N>>> {
        self.storage.get_block_transactions(block_hash)
    }

    /// Returns the block aborted transaction IDs for the given `block hash`.
    pub fn get_block_aborted_transaction_ids(
        &self,
        block_hash: &N::BlockHash,
    ) -> Result<Option<Vec<N::TransactionID>>> {
        self.storage.get_block_aborted_transaction_ids(block_hash)
    }

    /// Retrieve a transaction using its ID.
    ///
    /// For a rejected transaction, this returns the fee transaction, not the original/unconfirmed one.
    ///
    /// # Returns
    /// - `Ok(txn)` if the transaction exists
    /// - `Ok(None)` if no such transaction exist
    /// - `Err(_)` if any other error occured
    ///
    pub fn get_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<Transaction<N>>> {
        self.storage.get_transaction(transaction_id)
    }

    /// Retreive a confirmed transation using its ID.
    ///
    /// # Returns
    /// - `Ok(txn)` if the transaction exists
    /// - `Ok(None)` if no such confirmed transaction exist
    /// - `Err(_)` if no such transaction exist or any other error occured
    pub fn get_confirmed_transaction(
        &self,
        transaction_id: &N::TransactionID,
    ) -> Result<Option<ConfirmedTransaction<N>>> {
        self.storage.get_confirmed_transaction(transaction_id)
    }

    /// Retrieve an unconfirmed transaction using its ID.
    ///
    /// For a rejected transaction, this returns the origin transaction issued by the user, not the fee transaction.
    ///
    /// # Returns
    /// - `Ok(txn)` if the transaction exists and is not confirmed
    /// - `Ok(None)` if no such unconfirmed transaction exist
    /// - `Err(_)` if any other error occured
    ///
    pub fn get_unconfirmed_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<Transaction<N>>> {
        self.storage.get_unconfirmed_transaction(transaction_id)
    }

    /// Returns the block for the given `block hash`.
    pub fn get_block(&self, block_hash: &N::BlockHash) -> Result<Option<Block<N>>> {
        if let Some(cache) = self.block_cache.as_ref()
            && let Some(block) = cache.read().get_block_by_hash(block_hash)
        {
            return Ok(Some(block.clone()));
        }
        self.storage.get_block(block_hash)
    }

    /// Returns the authority-pruning watermark `W`: the authorities of heights `1..W` have been pruned,
    /// so those blocks cannot be served. `None` if nothing has been pruned. Pruning may be on or off.
    pub fn authority_pruned_below(&self) -> Result<Option<u32>> {
        self.storage.confirmed_authority_pruned_below()
    }

    /// Returns `true` if the authority of the block at `height` has been pruned.
    pub fn is_authority_pruned_at(&self, height: u32) -> Result<bool> {
        self.storage.is_authority_pruned_at(height)
    }

    /// Returns the authority of the block `block_hash` at `height`, or why it is absent.
    pub fn read_block_authority(&self, block_hash: &N::BlockHash, height: u32) -> Result<BlockAuthority<N>> {
        match self.cached_block_authority(block_hash) {
            Some(authority) => Ok(BlockAuthority::Present(authority)),
            None => self.storage.read_block_authority(block_hash, height),
        }
    }

    /// Checks that every component of a block except its authority is present and consistent. Use it
    /// for blocks whose authority may have been pruned.
    pub fn check_block_data_without_authority(&self, block_hash: &N::BlockHash, height: u32) -> Result<()> {
        read_block_parts(&self.storage, block_hash, height).map(|_| ())
    }

    /// Returns the latest edition for the given `program ID`.
    pub fn get_latest_edition_for_program(&self, program_id: &ProgramID<N>) -> Result<Option<u16>> {
        self.storage.transaction_store().get_latest_edition_for_program(program_id)
    }

    /// Returns the latest program for the given `program ID`.
    pub fn get_latest_program(&self, program_id: &ProgramID<N>) -> Result<Option<Program<N>>> {
        self.storage.transaction_store().get_latest_program(program_id)
    }

    /// Returns the program for the given `program ID` and `edition`.
    pub fn get_program_for_edition(&self, program_id: &ProgramID<N>, edition: u16) -> Result<Option<Program<N>>> {
        self.storage.transaction_store().get_program_for_edition(program_id, edition)
    }

    /// Returns true if there is a block for the given certificate.
    pub fn contains_block_for_certificate(&self, certificate_id: &Field<N>) -> Result<bool> {
        self.storage.contains_block_for_certificate(certificate_id)
    }

    /// Returns the batch certificate for the given `certificate ID`.
    pub fn get_batch_certificate(&self, certificate_id: &Field<N>) -> Result<Option<BatchCertificate<N>>> {
        // The confirmed index excludes pruned authorities, even if the block is still cached.
        let Some((height, round)) = self.storage.get_certificate_index(certificate_id)? else {
            return Ok(None);
        };
        let hash = self.storage.get_block_hash(height)?;
        if let Some(cache) = self.get_block_cache()
            && let Some(block) = cache.get_block(height)
            && Some(block.hash()) == hash
            && let Authority::Quorum(subdag) = block.authority()
            && let Some(certificate) =
                subdag.get(&round).and_then(|certs| certs.iter().find(|c| &c.id() == certificate_id))
        {
            return Ok(Some(certificate.clone()));
        }
        self.storage.get_batch_certificate(certificate_id)
    }
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// Returns `true` if the given state root exists.
    pub fn contains_state_root(&self, state_root: &N::StateRoot) -> Result<bool> {
        self.storage.reverse_state_root_map().contains_key_confirmed(state_root)
    }

    /// Returns `true` if the given block height exists.
    pub fn contains_block_height(&self, height: u32) -> Result<bool> {
        self.storage.id_map().contains_key_confirmed(&height)
    }

    /// Returns `true` if the given block hash exists.
    pub fn contains_block_hash(&self, block_hash: &N::BlockHash) -> Result<bool> {
        self.storage.reverse_id_map().contains_key_confirmed(block_hash)
    }

    /// Returns `true` if the given transaction ID exists.
    pub fn contains_transaction_id(&self, transaction_id: &N::TransactionID) -> Result<bool> {
        self.storage.contains_transaction_id(transaction_id)
    }

    /// Returns `true` if the given rejected transaction ID or aborted transaction ID exists.
    pub fn contains_rejected_or_aborted_transaction_id(&self, transaction_id: &N::TransactionID) -> Result<bool> {
        self.storage.contains_rejected_or_aborted_transaction_id(transaction_id)
    }

    /// Returns `true` if the given rejected deployment or execution ID.
    pub fn contains_rejected_deployment_or_execution_id(&self, rejected_id: &Field<N>) -> Result<bool> {
        self.storage.contains_rejected_deployment_or_execution_id(rejected_id)
    }

    /// Returns `true` if the given certificate ID exists.
    pub fn contains_certificate(&self, certificate_id: &Field<N>) -> Result<bool> {
        self.contains_block_for_certificate(certificate_id)
    }

    /// Returns `true` if the given solution ID exists.
    pub fn contains_solution_id(&self, solution_id: &SolutionID<N>) -> Result<bool> {
        Ok(self.storage.solution_ids_map().contains_key_confirmed(solution_id)?
            || self.contains_aborted_solution_id(solution_id)?)
    }

    /// Returns `true` if the given aborted solution ID exists.
    fn contains_aborted_solution_id(&self, solution_id: &SolutionID<N>) -> Result<bool> {
        self.storage.aborted_solution_heights_map().contains_key_confirmed(solution_id)
    }
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// Returns an iterator over the state roots, for all blocks in `self`.
    pub fn state_roots(&self) -> impl '_ + Iterator<Item = Cow<'_, N::StateRoot>> {
        self.storage.reverse_state_root_map().keys_confirmed()
    }

    /// Returns an iterator over the block heights, for all blocks in `self`.
    pub fn heights(&self) -> impl '_ + Iterator<Item = Cow<'_, u32>> {
        self.storage.id_map().keys_confirmed()
    }

    /// Returns the height of the latest block in the storage.
    pub fn max_height(&self) -> Option<u32> {
        self.storage.id_map().len_confirmed().checked_sub(1)?.try_into().ok()
    }

    /// Returns an iterator over the block hashes, for all blocks in `self`.
    pub fn hashes(&self) -> impl '_ + Iterator<Item = Cow<'_, N::BlockHash>> {
        self.storage.reverse_id_map().keys_confirmed()
    }

    /// Returns an iterator over the solution IDs, for all blocks in `self`.
    pub fn solution_ids(&self) -> impl '_ + Iterator<Item = Cow<'_, SolutionID<N>>> {
        self.storage.solution_ids_map().keys_confirmed()
    }
}

#[cfg(all(feature = "rocks", feature = "metrics"))]
impl<N: Network> BlockStore<N, crate::helpers::rocksdb::BlockDB<N>> {
    /// Reads RocksDB internal properties and publishes them to the metrics registry.
    /// This is a cheap, synchronous call — properties come from in-memory counters with no I/O.
    pub fn export_rocksdb_metrics(&self) {
        self.storage.export_rocksdb_metrics();
    }
}

#[cfg(test)]
pub(crate) mod test_chain {
    use super::*;
    use crate::test_helpers::CurrentNetwork;
    use console::account::PrivateKey;
    use snarkvm_ledger_block::Metadata;

    /// Samples a chain of `num_blocks` blocks with beacon authorities and mock headers.
    pub(crate) fn sample_block_chain(num_blocks: u32, rng: &mut TestRng) -> Vec<Block<CurrentNetwork>> {
        assert!(num_blocks > 0, "The block chain must not be empty");
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let mut previous_hash = <CurrentNetwork as Network>::BlockHash::default();
        (0..num_blocks)
            .map(|height| {
                let transactions = Transactions::from(&[]);
                let ratifications = Ratifications::try_from(vec![]).unwrap();
                let header = if height == 0 {
                    // `Header::genesis` requires a ratification, which this chain does not have.
                    Header::from(
                        Field::<CurrentNetwork>::zero().into(),
                        transactions.to_transactions_root().unwrap(),
                        transactions.to_finalize_root(vec![]).unwrap(),
                        ratifications.to_ratifications_root().unwrap(),
                        Field::zero(),
                        Field::zero(),
                        None,
                        Metadata::genesis().unwrap(),
                    )
                    .unwrap()
                } else {
                    // Mock metadata saves compute time.
                    let metadata = Metadata::new(
                        CurrentNetwork::ID,
                        u64::from(height) * 2,
                        height,
                        0,
                        u128::from(height) * 1000,
                        CurrentNetwork::GENESIS_COINBASE_TARGET,
                        CurrentNetwork::GENESIS_PROOF_TARGET + 1,
                        CurrentNetwork::GENESIS_COINBASE_TARGET,
                        CurrentNetwork::GENESIS_TIMESTAMP + i64::from(height - 1) * 100,
                        CurrentNetwork::GENESIS_TIMESTAMP + i64::from(height) * 100,
                    )
                    .unwrap();
                    Header::from(
                        rng.random(),
                        Field::from_u32(1),
                        Field::from_u32(1),
                        Field::from_u32(1),
                        Field::from_u32(1),
                        Field::from_u32(1),
                        None,
                        metadata,
                    )
                    .unwrap()
                };
                let block_hash = Field::rand(rng);
                let authority = Authority::new_beacon(&private_key, block_hash, rng).unwrap();
                let block = Block::from_unchecked(
                    block_hash.into(),
                    previous_hash,
                    header,
                    authority,
                    ratifications,
                    None.into(),
                    vec![],
                    transactions,
                    vec![],
                )
                .unwrap();
                previous_hash = block.hash();
                block
            })
            .collect()
    }

    /// Samples a block after `previous` that rejects `rejected` and confirms `fee`, and returns it with the ID
    /// of the rejected transaction. The block is not a valid successor.
    pub(crate) fn sample_block_with_rejected_execution(
        previous: &Block<CurrentNetwork>,
        fee: Transaction<CurrentNetwork>,
        rejected: Rejected<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, <CurrentNetwork as Network>::TransactionID) {
        let rejected_id = rejected.to_unconfirmed_id(&fee.fee_transition()).unwrap().into();
        let confirmed = ConfirmedTransaction::rejected_execute(0, fee, rejected, vec![]).unwrap();
        let transactions = Transactions::from_iter([confirmed]);
        (super::tests::sample_successor_block_with_transactions(previous, transactions, vec![], rng), rejected_id)
    }

    /// Returns `rejected` with a record commitments root in place of the root of its execution, with the same
    /// field element.
    pub(crate) fn with_commitments_root(rejected: &Rejected<CurrentNetwork>) -> Rejected<CurrentNetwork> {
        let execution = rejected.execution().unwrap();
        Rejected::new_execution(snarkvm_ledger_test_helpers::execution_with_flipped_root_kind(execution))
    }
}

#[cfg(test)]
mod tests {
    use super::{test_chain::sample_block_chain, *};
    use crate::helpers::memory::BlockMemory;
    #[cfg(feature = "rocks")]
    use crate::helpers::rocksdb::BlockDB;
    use std::path::Path;

    pub(super) type CurrentNetwork = console::network::MainnetV0;

    /// The retention window of the pruning tests: the smallest one allowed.
    pub(super) const TEST_RETENTION: u32 = 100;

    /// The commitments tree update of a block without record commitments in a chain without any.
    const NO_COMMITMENTS: CommitmentsTreeUpdate<CurrentNetwork> =
        CommitmentsTreeUpdate { leaves_before: 0, anchor: None, first_height_of_anchor: false };

    /// Opens a block store that prunes with [`TEST_RETENTION`].
    pub(super) fn open_pruning<B: BlockStorage<CurrentNetwork>>(storage: StorageMode) -> BlockStore<CurrentNetwork, B> {
        BlockStore::open_with_authority_retention(storage, Some(TEST_RETENTION)).unwrap()
    }

    /// Returns a chain whose block 1 carries a quorum authority, and one of that authority's certificate IDs.
    fn sample_block_chain_with_quorum(
        num_blocks: u32,
        rng: &mut TestRng,
    ) -> (Vec<Block<CurrentNetwork>>, Field<CurrentNetwork>) {
        let mut blocks = sample_block_chain(num_blocks, rng);
        let authority = snarkvm_ledger_authority::test_helpers::sample_quorum_authority(rng);
        let certificate_id = certificate_ids(&authority)[0];
        let block = blocks[1].clone();
        blocks[1] = Block::from_unchecked(
            block.hash(),
            block.previous_hash(),
            *block.header(),
            authority,
            block.ratifications().clone(),
            block.solutions().clone(),
            block.aborted_solution_ids().clone(),
            block.transactions().clone(),
            block.aborted_transaction_ids().clone(),
        )
        .unwrap();
        (blocks, certificate_id)
    }

    /// Inserts `block` into `storage` with a state root derived from its height.
    fn insert_block<B: BlockStorage<CurrentNetwork>>(
        storage: &B,
        block: &Block<CurrentNetwork>,
        retention: Option<u32>,
    ) {
        let state_root = <CurrentNetwork as Network>::StateRoot::from(Field::from_u32(block.height()));
        storage.insert(state_root, block, Some(&NO_COMMITMENTS), retention).unwrap();
    }

    /// Returns a block hash derived from a height, for tests that fill the maps directly.
    fn hash_at(height: u32) -> <CurrentNetwork as Network>::BlockHash {
        Field::<CurrentNetwork>::from_u32(height).into()
    }

    #[test]
    fn test_current_block_height_empty() {
        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();

        // Current_block_height shouldn't panic.
        assert_eq!(block_store.current_block_height(), 0);

        // Verify the equivalence of the alternative method.
        assert_eq!(block_store.max_height().unwrap_or_default(), 0);
    }

    #[test]
    fn test_insert_get_remove() {
        let rng = &mut TestRng::default();

        // Sample the block.
        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let block_hash = block.hash();

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();

        // Ensure the block does not exist.
        let candidate = block_store.get_block(&block_hash).unwrap();
        assert_eq!(None, candidate);

        // Insert the block.
        block_store.insert(&block).unwrap();

        // Retrieve the block.
        let candidate = block_store.get_block(&block_hash).unwrap();
        assert_eq!(Some(block), candidate);

        // Remove the block.
        block_store.remove_last_n(1).unwrap();

        // Ensure the block does not exist.
        let candidate = block_store.get_block(&block_hash).unwrap();
        assert_eq!(None, candidate);
    }

    /// Ensures pruning stores drop authority data outside the retention window while preserving permanent block data.
    #[test]
    fn test_authority_retention_with_pruning() {
        const NUM_BLOCKS: u32 = 103;

        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(NUM_BLOCKS, rng);
        let block_store = open_pruning::<BlockMemory<_>>(StorageMode::new_test(None));

        for block in blocks.iter().take(101) {
            block_store.insert(block).unwrap();
        }

        let genesis_hash = blocks[0].hash();
        let expired_hash = blocks[1].hash();
        let boundary_hash = blocks[2].hash();

        // At height 100, height 1 is still inside the retained window.
        assert!(block_store.get_block_authority(&expired_hash).unwrap().is_some());

        // At height 101, height 1 expires while height 2 remains retained.
        block_store.insert(&blocks[101]).unwrap();
        assert_eq!(speculative_authority_pruned_below(&block_store.storage).unwrap(), Some(2));

        assert!(block_store.get_block_authority(&genesis_hash).unwrap().is_some());
        assert!(block_store.get_block_authority(&expired_hash).unwrap().is_none());
        assert!(block_store.get_block_authority(&boundary_hash).unwrap().is_some());
        let error = block_store.get_block(&expired_hash).unwrap_err().to_string();
        assert!(error.contains("has been pruned"), "{error}");

        // A missing authority at or above the watermark is corruption, not pruning.
        block_store.storage.authority_map().remove(&boundary_hash).unwrap();
        let error = block_store.get_block(&boundary_hash).unwrap_err().to_string();
        assert!(!error.contains("pruned") && error.contains("Missing authority"), "{error}");

        // Removing a block below the watermark fails with a pruning error.
        let error = block_store.storage.remove(&expired_hash).unwrap_err().to_string();
        assert!(error.contains("has been pruned"), "{error}");

        // The check for pruned blocks reports any other missing component.
        block_store.check_block_data_without_authority(&expired_hash, 1).unwrap();
        block_store.storage.ratifications_map().remove(&expired_hash).unwrap();
        let error = block_store.check_block_data_without_authority(&expired_hash, 1).unwrap_err().to_string();
        assert!(error.contains("Missing ratifications"), "{error}");

        // Permanent block data remains available.
        assert_eq!(block_store.get_block_hash(1).unwrap(), Some(expired_hash));
        assert_eq!(block_store.get_block_header(&expired_hash).unwrap(), Some(*blocks[1].header()));
        assert_eq!(block_store.get_block_transactions(&expired_hash).unwrap(), Some(blocks[1].transactions().clone()));
    }

    /// Ensures non-pruning stores retain authority data and continue reconstructing old blocks.
    #[test]
    fn test_authority_retention_without_pruning() {
        const NUM_BLOCKS: u32 = 103;

        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(NUM_BLOCKS, rng);
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();

        for block in &blocks {
            block_store.insert(block).unwrap();
        }

        // Without pruning, height 1 outlives any window.
        let expired_hash = blocks[1].hash();
        assert!(block_store.get_block_authority(&expired_hash).unwrap().is_some());
        assert_eq!(block_store.get_block(&expired_hash).unwrap(), Some(blocks[1].clone()));
    }

    /// Ensures insert-time pruning leaves the expired block's certificate rows, that they read as
    /// absent, and that startup pruning removes them.
    #[test]
    fn test_certificate_pruning() {
        let rng = &mut TestRng::default();
        let (blocks, certificate_id) = sample_block_chain_with_quorum(103, rng);

        let block_store = open_pruning::<BlockMemory<_>>(StorageMode::new_test(None));
        for block in blocks.iter().take(101) {
            block_store.insert(block).unwrap();
        }

        assert!(block_store.contains_certificate(&certificate_id).unwrap());
        assert!(block_store.get_batch_certificate(&certificate_id).unwrap().is_some());

        block_store.insert(&blocks[101]).unwrap();

        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_none());
        assert!(block_store.storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
        assert!(!block_store.contains_certificate(&certificate_id).unwrap());
        assert!(!block_store.contains_block_for_certificate(&certificate_id).unwrap());
        assert!(block_store.get_batch_certificate(&certificate_id).unwrap().is_none());

        prune_expired_authorities(&block_store.storage, 101, TEST_RETENTION).unwrap();
        assert!(!block_store.storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
    }

    /// Ensures a failed block insertion atomically rolls back authority pruning and the watermark.
    #[test]
    fn test_insertion_failure_rolls_back_authority_pruning() {
        check_insertion_failure_rolls_back_authority_pruning(
            BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap(),
        );
    }

    /// Ensures a failed block insertion atomically rolls back authority pruning and the watermark with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insertion_failure_rolls_back_authority_pruning_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        check_insertion_failure_rolls_back_authority_pruning(
            BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap(),
        );
    }

    /// Checks that a failed block insertion atomically rolls back authority pruning and the watermark.
    fn check_insertion_failure_rolls_back_authority_pruning<B: BlockStorage<CurrentNetwork>>(storage: B) {
        let rng = &mut TestRng::default();
        let (blocks, certificate_id) = sample_block_chain_with_quorum(103, rng);

        for block in blocks.iter().take(101) {
            let state_root = <CurrentNetwork as Network>::StateRoot::from(Field::from_u32(block.height()));
            storage.insert(state_root, block, Some(&NO_COMMITMENTS), Some(TEST_RETENTION)).unwrap();
        }

        let expired_hash = blocks[1].hash();
        let candidate = &blocks[101];
        let candidate_hash = candidate.hash();
        let candidate_state_root = <CurrentNetwork as Network>::StateRoot::from(Field::from_u32(candidate.height()));
        let result: Result<()> = atomic_batch_scope!(storage, {
            storage.insert(candidate_state_root, candidate, Some(&NO_COMMITMENTS), Some(TEST_RETENTION))?;
            bail!("Injected failure after block insertion")
        });

        assert!(result.is_err());
        assert!(speculative_authority_pruned_below(&storage).unwrap().is_none());
        assert!(storage.authority_map().contains_key_confirmed(&expired_hash).unwrap());
        assert!(storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
        assert!(!storage.id_map().contains_key_confirmed(&candidate.height()).unwrap());
        assert!(!storage.reverse_id_map().contains_key_confirmed(&candidate_hash).unwrap());
        assert!(!storage.authority_map().contains_key_confirmed(&candidate_hash).unwrap());
        assert!(!storage.reverse_state_root_map().contains_key_confirmed(&candidate_state_root).unwrap());
        storage.insert(candidate_state_root, candidate, Some(&NO_COMMITMENTS), Some(TEST_RETENTION)).unwrap();
        assert!(speculative_authority_pruned_below(&storage).unwrap().is_some());
        assert!(!storage.authority_map().contains_key_confirmed(&expired_hash).unwrap());
        // The certificate row stays until the next startup that prunes, and reads as absent.
        assert!(storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
        assert!(!storage.contains_block_for_certificate(&certificate_id).unwrap());
        assert!(storage.id_map().contains_key_confirmed(&candidate.height()).unwrap());
    }

    /// Ensures that when the VM discards a failed block, the pruning marker is discarded with it, and
    /// that certificate lookups follow only the committed watermark.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_discarded_paused_batch_discards_pruning_marker() {
        let rng = &mut TestRng::default();
        let (blocks, certificate_id) = sample_block_chain_with_quorum(103, rng);
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let block_store = open_pruning::<BlockDB<_>>(StorageMode::new_test(Some(temp_dir)));
        for block in blocks.iter().take(101) {
            block_store.insert(block).unwrap();
        }

        // The VM's path for a block that fails to finalize.
        block_store.pause_atomic_writes().unwrap();
        block_store.insert_deferring_block_tree(&blocks[101]).unwrap();
        block_store.abort_atomic();
        block_store.discard_prepared_block_tree();
        block_store.unpause_atomic_writes::<true>().unwrap();
        assert!(speculative_authority_pruned_below(&block_store.storage).unwrap().is_none());
        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_some());
        assert!(block_store.contains_certificate(&certificate_id).unwrap());

        // The VM's path for a block that finalizes. Until the batch is written, certificate lookups see
        // only the committed watermark.
        block_store.pause_atomic_writes().unwrap();
        block_store.insert_deferring_block_tree(&blocks[101]).unwrap();
        assert!(block_store.contains_certificate(&certificate_id).unwrap());
        block_store.commit_paused_writes_and_publish_block_tree(&blocks[101]).unwrap();
        assert!(!block_store.contains_certificate(&certificate_id).unwrap());
    }

    /// Ensures height pruning removes an authority without touching its certificate indexes, and
    /// fails on heights without a hash.
    #[test]
    fn test_prune_authority_heights_leaves_certificate_indexes() {
        let rng = &mut TestRng::default();
        let authority = snarkvm_ledger_authority::test_helpers::sample_quorum_authority(rng);
        let certificate_id = certificate_ids(&authority)[0];
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        let block_hash: <CurrentNetwork as Network>::BlockHash = Field::<CurrentNetwork>::rand(rng).into();
        let block_height = 1;

        storage.id_map().insert(block_height, block_hash).unwrap();
        storage.authority_map().insert(block_hash, authority).unwrap();
        storage.certificate_map().insert(certificate_id, (block_height, 2)).unwrap();

        atomic_batch_scope!(storage, { prune_authority_heights(&storage, block_height..block_height + 1) }).unwrap();
        assert!(!storage.authority_map().contains_key_confirmed(&block_hash).unwrap());
        assert!(storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), Some(block_height + 1));

        // A height without a hash is an error, and rolls back the batch.
        assert!(atomic_batch_scope!(storage, { prune_authority_heights(&storage, 1..4) }).is_err());
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), Some(block_height + 1));
    }

    /// Fills the maps of `num_heights` blocks with beacon authorities, indexed by height.
    fn fill_authorities<B: BlockStorage<CurrentNetwork>>(storage: &B, num_heights: u32) {
        let rng = &mut TestRng::default();
        let authority = snarkvm_ledger_authority::test_helpers::sample_beacon_authority(rng);
        atomic_batch_scope!(storage, {
            for height in 0..num_heights {
                storage.id_map().insert(height, hash_at(height))?;
                storage.authority_map().insert(hash_at(height), authority.clone())?;
            }
            Ok(())
        })
        .unwrap();
    }

    fn check_startup_pruning_closes_multi_chunk_gap<B: BlockStorage<CurrentNetwork>>(storage: B) {
        let latest_height = 3 * AUTHORITY_PRUNING_CHUNK_HEIGHTS + TEST_RETENTION + 1;
        fill_authorities(&storage, latest_height + 1);
        // One expired block carries a quorum authority with indexed certificates.
        let quorum_height = 3 * AUTHORITY_PRUNING_CHUNK_HEIGHTS;
        let quorum = snarkvm_ledger_authority::test_helpers::sample_quorum_authority(&mut TestRng::default());
        let quorum_certificates = certificate_ids(&quorum);
        storage.authority_map().insert(hash_at(quorum_height), quorum).unwrap();
        for certificate_id in &quorum_certificates {
            storage.certificate_map().insert(*certificate_id, (quorum_height, 1)).unwrap();
        }

        let expired_indexes: Vec<Field<CurrentNetwork>> = (0..9).map(|i| Field::from_u32(1_000_000 + i)).collect();
        for (i, certificate_id) in (1..).zip(&expired_indexes) {
            storage.certificate_map().insert(*certificate_id, (i, 1)).unwrap();
        }
        // Indexes of a retained block and of genesis are kept.
        let retained_index = Field::from_u32(u32::MAX);
        storage.certificate_map().insert(retained_index, (latest_height, 1)).unwrap();
        let genesis_index = Field::from_u32(u32::MAX - 1);
        storage.certificate_map().insert(genesis_index, (0, 1)).unwrap();

        assert!(speculative_authority_pruned_below(&storage).unwrap().is_none());
        prune_expired_authorities(&storage, latest_height, TEST_RETENTION).unwrap();
        for certificate_id in quorum_certificates.iter().chain(&expired_indexes) {
            assert!(!storage.certificate_map().contains_key_confirmed(certificate_id).unwrap());
        }
        assert!(storage.certificate_map().contains_key_confirmed(&retained_index).unwrap());
        assert!(storage.certificate_map().contains_key_confirmed(&genesis_index).unwrap());

        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION);
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), Some(floor));
        assert!(storage.authority_map().contains_key_confirmed(&hash_at(0)).unwrap());
        assert!(!storage.authority_map().contains_key_confirmed(&hash_at(floor - 1)).unwrap());
        assert!(storage.authority_map().contains_key_confirmed(&hash_at(floor)).unwrap());
        assert_eq!(storage.authority_map().len_confirmed(), TEST_RETENTION as usize + 1);

        // A second run finds an empty range.
        prune_expired_authorities(&storage, latest_height, TEST_RETENTION).unwrap();
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), Some(floor));
        assert_eq!(storage.authority_map().len_confirmed(), TEST_RETENTION as usize + 1);
    }

    /// Checks that an interrupted startup resumes from the watermark instead of rescanning.
    fn check_startup_pruning_resumes_from_watermark<B: BlockStorage<CurrentNetwork>>(storage: B) {
        let latest_height = AUTHORITY_PRUNING_CHUNK_HEIGHTS + TEST_RETENTION + 1;
        fill_authorities(&storage, latest_height + 1);

        // A previous run committed the chunks below `resume` and stopped.
        let resume = 10;
        atomic_batch_scope!(storage, { set_authority_pruned_below(&storage, resume) }).unwrap();
        prune_expired_authorities(&storage, latest_height, TEST_RETENTION).unwrap();

        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION);
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), Some(floor));
        // Heights below the watermark are not revisited.
        assert!(storage.authority_map().contains_key_confirmed(&hash_at(resume - 1)).unwrap());
        assert!(!storage.authority_map().contains_key_confirmed(&hash_at(resume)).unwrap());
        assert!(!storage.authority_map().contains_key_confirmed(&hash_at(floor - 1)).unwrap());
    }

    /// Ensures a certificate row of a pruned block reads as absent, while a missing authority at or
    /// above the watermark is still reported as corruption.
    #[test]
    fn test_certificate_reader_errors_only_above_watermark() {
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        atomic_batch_scope!(storage, { set_authority_pruned_below(&storage, 3) }).unwrap();
        for (height, certificate_id) in [(2, Field::from_u32(2)), (3, Field::from_u32(3))] {
            storage.id_map().insert(height, hash_at(height)).unwrap();
            storage.certificate_map().insert(certificate_id, (height, 1)).unwrap();
        }

        // Height 2 is below the watermark: its authority was pruned.
        assert!(storage.get_batch_certificate(&Field::from_u32(2)).unwrap().is_none());
        assert!(!storage.contains_block_for_certificate(&Field::from_u32(2)).unwrap());
        // Height 3 is retained, so its missing authority is corruption.
        let error = storage.get_batch_certificate(&Field::from_u32(3)).unwrap_err().to_string();
        assert!(error.contains("authority"), "{error}");
    }

    /// The certificate ID of the test row at `height`, spread over the key space so every slice holds
    /// some rows: its first byte is `height * 37 % 256`.
    fn test_certificate_id(height: u32) -> Field<CurrentNetwork> {
        Field::from_u32(height * 256 + (height * 37) % 256)
    }

    /// Runs startup pruning on a chain of `latest_height + 1` heights, with one certificate row per
    /// height a previous run left (`watermark` and above, and genesis), and checks that only the rows
    /// of genesis and the retained heights remain, and that a rerun changes nothing.
    fn check_startup_certificate_pass<B: BlockStorage<CurrentNetwork>>(
        storage: B,
        latest_height: u32,
        watermark: Option<u32>,
    ) {
        fill_authorities(&storage, latest_height + 1);
        for height in (0..=latest_height).filter(|h| !is_pruned_height(watermark.unwrap_or(1), *h)) {
            storage.certificate_map().insert(test_certificate_id(height), (height, 1)).unwrap();
        }
        if let Some(watermark) = watermark {
            atomic_batch_scope!(storage, { set_authority_pruned_below(&storage, watermark) }).unwrap();
        }

        prune_expired_authorities(&storage, latest_height, TEST_RETENTION).unwrap();
        assert_eq!(
            speculative_authority_pruned_below(&storage).unwrap(),
            Some(oldest_retained_authority_height(latest_height, TEST_RETENTION))
        );
        assert_only_retained_certificates(&storage, latest_height);
    }

    /// Checks that only the certificate rows of genesis and the retained heights remain, and that a
    /// rerun of startup pruning leaves them.
    fn assert_only_retained_certificates<B: BlockStorage<CurrentNetwork>>(storage: &B, latest_height: u32) {
        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION);
        let retained: Vec<u32> = std::iter::once(0).chain(floor..=latest_height).collect();
        assert_eq!(storage.certificate_map().len_confirmed(), retained.len());
        for height in &retained {
            assert_eq!(
                storage.certificate_map().get_confirmed(&test_certificate_id(*height)).unwrap().as_deref(),
                Some(&(*height, 1))
            );
        }
        prune_expired_authorities(storage, latest_height, TEST_RETENTION).unwrap();
        assert_eq!(storage.certificate_map().len_confirmed(), retained.len());
    }

    /// Ensures the first startup after enabling pruning, which removes most certificate rows, leaves
    /// the retained ones, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_startup_certificate_pass_large_prune_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage = BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap();
        // Prunes 200 of 300 heights.
        check_startup_certificate_pass(storage, 3 * TEST_RETENTION, None);
    }

    /// Ensures a routine startup, which removes a few certificate rows, leaves the retained ones.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_startup_certificate_pass_small_prune_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage = BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap();
        // Prunes the 3 heights between the watermark and the floor.
        let latest_height = 3 * TEST_RETENTION;
        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION);
        check_startup_certificate_pass(storage, latest_height, Some(floor - 3));
    }

    /// Ensures in-memory storage reaches the same state.
    #[test]
    fn test_startup_certificate_pass_memory() {
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        check_startup_certificate_pass(storage, 3 * TEST_RETENTION, None);
    }

    /// Ensures a startup interrupted after some certificate slices were written finishes the rest
    /// on the next run without touching the finished ones.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_startup_certificate_pass_resumes_after_interruption_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage = BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap();
        let latest_height = 3 * TEST_RETENTION;
        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION);
        fill_authorities(&storage, latest_height + 1);
        for height in 0..=latest_height {
            storage.certificate_map().insert(test_certificate_id(height), (height, 1)).unwrap();
        }
        // The interrupted run pruned the authorities and wrote the slices of the first half of the keys.
        atomic_batch_scope!(storage, { set_authority_pruned_below(&storage, floor) }).unwrap();
        let retain = |index: &(u32, u64)| !is_pruned_height(floor, index.0);
        let first_half = |height: u32| (height * 37) % 256 < 0x80;
        let (kept, removed) = storage.certificate_map().retain_range(&[0, 0], Some(&[0x80, 0]), retain).unwrap();
        assert_eq!(kept, (0..=latest_height).filter(|h| first_half(*h) && !is_pruned_height(floor, *h)).count());
        assert_eq!(removed, (1..floor).filter(|h| first_half(*h)).count());

        // The next run removes only the rows of the other half.
        let (_, removed) = storage.retain_certificate_indexes(retain).unwrap();
        assert_eq!(removed, (1..floor).filter(|h| !first_half(*h)).count());
        assert_only_retained_certificates(&storage, latest_height);
    }

    /// Ensures an interrupted startup resumes from the watermark with in-memory storage.
    #[test]
    fn test_startup_pruning_resumes_from_watermark() {
        check_startup_pruning_resumes_from_watermark(
            BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap(),
        );
    }

    /// Ensures an interrupted startup resumes from the watermark with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_startup_pruning_resumes_from_watermark_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        check_startup_pruning_resumes_from_watermark(
            BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap(),
        );
    }

    /// Ensures a failed chunk rolls back its deletions and leaves the watermark unchanged.
    #[test]
    fn test_failed_pruning_chunk_rolls_back() {
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        fill_authorities(&storage, 10);

        let result: Result<()> = atomic_batch_scope!(storage, {
            prune_authority_heights(&storage, 1..4)?;
            bail!("Injected failure after pruning")
        });
        assert!(result.is_err());
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), None);
        assert!(storage.authority_map().contains_key_confirmed(&hash_at(1)).unwrap());
    }

    /// Ensures the block metadata keys keep their stored encodings, which existing stores hold.
    #[test]
    fn test_block_metadata_key_encoding() {
        assert_eq!(bincode::serialize(&BlockMetadataKey::AuthorityPruned).unwrap(), 0u32.to_le_bytes());
        assert_eq!(bincode::serialize(&BlockMetadataKey::AuthorityCompaction).unwrap(), 1u32.to_le_bytes());
        assert_eq!(bincode::serialize(&BlockMetadataKey::CertificateCompaction).unwrap(), 2u32.to_le_bytes());
        assert_eq!(bincode::serialize(&BlockMetadataKey::CommitmentsTree).unwrap(), 3u32.to_le_bytes());
    }

    /// Ensures readers see only the committed watermark, not one pending in a batch.
    #[test]
    fn test_pruned_reads_ignore_pending_watermark() {
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        storage.start_atomic();
        set_authority_pruned_below(&storage, 5).unwrap();
        assert!(!storage.is_authority_pruned_at(3).unwrap());
        storage.finish_atomic().unwrap();
        assert!(storage.is_authority_pruned_at(3).unwrap());
    }

    /// Ensures an insert after a block removal prunes nothing until the watermark is reached again.
    #[test]
    fn test_insert_pruning_after_removal() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(104, rng);
        let block_store = open_pruning::<BlockMemory<_>>(StorageMode::new_test(None));
        for block in blocks.iter().take(103) {
            block_store.insert(block).unwrap();
        }
        assert_eq!(speculative_authority_pruned_below(&block_store.storage).unwrap(), Some(3));

        block_store.remove_last_n(1).unwrap();
        block_store.insert(&blocks[102]).unwrap();
        assert_eq!(speculative_authority_pruned_below(&block_store.storage).unwrap(), Some(3));
        block_store.insert(&blocks[103]).unwrap();
        assert_eq!(speculative_authority_pruned_below(&block_store.storage).unwrap(), Some(4));
        assert!(block_store.get_block_authority(&blocks[3].hash()).unwrap().is_none());
    }

    /// Ensures an insert that finds the watermark behind prunes every height up to the one that expires with it.
    #[test]
    fn test_insert_pruning_catches_up_a_lagging_watermark() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(105, rng);
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        for block in &blocks[..102] {
            insert_block(&storage, block, Some(TEST_RETENTION));
        }
        assert_eq!(storage.confirmed_authority_pruned_below().unwrap(), Some(2));

        // Two inserts that do not prune leave the watermark two heights behind.
        for block in &blocks[102..104] {
            insert_block(&storage, block, None);
        }
        insert_block(&storage, &blocks[104], Some(TEST_RETENTION));
        assert_eq!(storage.confirmed_authority_pruned_below().unwrap(), Some(5));
        for block in &blocks[2..5] {
            assert!(!storage.authority_map().contains_key_confirmed(&block.hash()).unwrap());
        }
        assert!(storage.authority_map().contains_key_confirmed(&blocks[5].hash()).unwrap());
    }

    /// Ensures two inserts in one pause, where the second does not see the first's watermark, prune
    /// both expired heights.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_two_inserts_in_one_pause_prune_both() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(103, rng);
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage = BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap();
        for block in &blocks[..101] {
            insert_block(&storage, block, Some(TEST_RETENTION));
        }

        storage.pause_atomic_writes().unwrap();
        insert_block(&storage, &blocks[101], Some(TEST_RETENTION));
        insert_block(&storage, &blocks[102], Some(TEST_RETENTION));
        assert_eq!(speculative_authority_pruned_below(&storage).unwrap(), None);
        storage.unpause_atomic_writes::<false>().unwrap();

        assert_eq!(storage.confirmed_authority_pruned_below().unwrap(), Some(3));
        for block in &blocks[1..3] {
            assert!(!storage.authority_map().contains_key_confirmed(&block.hash()).unwrap());
        }
        assert!(storage.authority_map().contains_key_confirmed(&blocks[3].hash()).unwrap());
    }

    /// Ensures a pruning failure fails the block insert, direct or deferred, and leaves the block tree.
    #[test]
    fn test_insert_fails_when_pruning_fails() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(102, rng);
        for deferred in [false, true] {
            let block_store = open_pruning::<BlockMemory<_>>(StorageMode::new_test(None));
            for block in blocks.iter().take(101) {
                block_store.insert(block).unwrap();
            }
            let metadata = block_store.storage.block_metadata_map();
            metadata.insert(BlockMetadataKey::AuthorityPruned, vec![1, 2, 3]).unwrap();
            let before = block_store.trees.read().block.clone();
            let insert = |block| match deferred {
                true => block_store
                    .insert_deferring_block_tree(block)
                    .and_then(|_| block_store.commit_paused_writes_and_publish_block_tree(block)),
                false => block_store.insert(block),
            };

            assert!(insert(&blocks[101]).is_err());
            let tree = block_store.trees.read().block.clone();
            assert_eq!((tree.tree(), tree.root()), (before.tree(), before.root()));
            assert!(!block_store.storage.reverse_id_map().contains_key_confirmed(&blocks[101].hash()).unwrap());

            // Without the bad watermark, the same block inserts.
            metadata.remove(&BlockMetadataKey::AuthorityPruned).unwrap();
            insert(&blocks[101]).unwrap();
            assert_eq!(block_store.trees.read().block.number_of_leaves(), 102);
        }
    }

    /// Ensures a startup pruning failure fails the open.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_open_fails_when_startup_pruning_fails() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(102, rng);
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage_mode = StorageMode::new_test(Some(temp_dir));
        let block_store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(storage_mode.clone()).unwrap();
        for block in &blocks {
            block_store.insert(block).unwrap();
        }
        block_store.storage.block_metadata_map().insert(BlockMetadataKey::AuthorityPruned, vec![1, 2, 3]).unwrap();
        drop(block_store);

        let open =
            BlockStore::<CurrentNetwork, BlockDB<_>>::open_with_authority_retention(storage_mode, Some(TEST_RETENTION));
        let error = match open {
            Ok(_) => panic!("Opened a store whose startup pruning failed"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("Failed to prune expired authority data"), "{error}");
        assert!(format!("{error:#}").contains("Resync the store"), "{error:#}");
    }

    /// Ensures the retention window has a floor.
    #[test]
    fn test_authority_retention_floor() {
        assert_eq!(min_authority_retention_blocks::<CurrentNetwork>(), TEST_RETENTION);
        assert!(check_authority_retention_blocks::<CurrentNetwork>(TEST_RETENTION - 1).is_err());
        check_authority_retention_blocks::<CurrentNetwork>(300).unwrap();

        let open = |retention| {
            BlockStore::<CurrentNetwork, BlockMemory<_>>::open_with_authority_retention(
                StorageMode::new_test(None),
                Some(retention),
            )
        };
        assert!(open(TEST_RETENTION - 1).is_err());
        assert!(open(TEST_RETENTION).is_ok());
    }

    /// Ensures startup pruning walks heights through `id_map` and leaves authorities it does not index.
    #[test]
    fn test_startup_pruning_keeps_unindexed_authorities() {
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        let latest_height = TEST_RETENTION + 10;
        fill_authorities(&storage, latest_height + 1);
        // An authority whose hash no height points to.
        let orphan_hash = hash_at(latest_height + 1);
        let authority = storage.authority_map().get_confirmed(&hash_at(1)).unwrap().unwrap().into_owned();
        storage.authority_map().insert(orphan_hash, authority).unwrap();

        prune_expired_authorities(&storage, latest_height, TEST_RETENTION).unwrap();

        assert!(!storage.authority_map().contains_key_confirmed(&hash_at(1)).unwrap());
        assert!(storage.authority_map().contains_key_confirmed(&orphan_hash).unwrap());
    }

    /// Ensures startup pruning with nothing to prune leaves the marker unset.
    #[test]
    fn test_pruning_marker_not_written_without_pruning() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(50, rng);
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        for block in &blocks {
            block_store.insert(block).unwrap();
        }
        prune_expired_authorities(&block_store.storage, 49, TEST_RETENTION).unwrap();
        assert!(speculative_authority_pruned_below(&block_store.storage).unwrap().is_none());
    }

    /// Ensures the in-memory consensus storage passes its retention window to the block store.
    #[test]
    fn test_consensus_memory_prunes() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(TEST_RETENTION + 2, rng);
        let store = crate::ConsensusStore::<CurrentNetwork, crate::helpers::memory::ConsensusMemory<_>>::open_with_authority_retention(
            StorageMode::new_test(None),
            Some(TEST_RETENTION),
        )
        .unwrap();
        for block in &blocks {
            store.block_store().insert(block).unwrap();
        }
        assert_eq!(store.block_store().authority_pruned_below().unwrap(), Some(2));
    }

    /// Ensures a block inserted through a paused batch, as the VM does with RocksDB, prunes the
    /// authority that expires with it when the batch is written.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_deferred_insert_prunes() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(TEST_RETENTION + 2, rng);
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let block_store = open_pruning::<BlockDB<_>>(StorageMode::new_test(Some(temp_dir)));
        for block in &blocks[..=TEST_RETENTION as usize] {
            block_store.insert(block).unwrap();
        }

        let block = &blocks[TEST_RETENTION as usize + 1];
        block_store.pause_atomic_writes().unwrap();
        block_store.insert_deferring_block_tree(block).unwrap();
        assert_eq!(block_store.authority_pruned_below().unwrap(), None);
        block_store.commit_paused_writes_and_publish_block_tree(block).unwrap();
        assert_eq!(block_store.authority_pruned_below().unwrap(), Some(2));
        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_none());
    }

    /// Ensures a pruned store opens with pruning off, reads its pruned authorities as pruned and stops
    /// pruning, and that reopening with pruning catches up from the watermark, also with a larger window.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_pruned_store_with_pruning_off() {
        let rng = &mut TestRng::default();
        let blocks = sample_block_chain(TEST_RETENTION + 20, rng);
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage_mode = StorageMode::new_test(Some(temp_dir));
        let open = |retention| {
            BlockStore::<CurrentNetwork, BlockDB<_>>::open_with_authority_retention(storage_mode.clone(), retention)
                .unwrap()
        };

        let block_store = open(Some(TEST_RETENTION));
        for block in &blocks[..103] {
            block_store.insert(block).unwrap();
        }
        assert_eq!(block_store.authority_pruned_below().unwrap(), Some(3));
        drop(block_store);

        // With pruning off, the pruned blocks read as pruned and inserts prune nothing.
        let block_store = open(None);
        let error = block_store.get_block(&blocks[2].hash()).unwrap_err().to_string();
        assert!(error.contains("has been pruned"), "{error}");
        assert!(matches!(block_store.read_block_authority(&blocks[2].hash(), 2).unwrap(), BlockAuthority::Pruned));
        assert_eq!(block_store.get_block(&blocks[3].hash()).unwrap(), Some(blocks[3].clone()));
        for block in &blocks[103..110] {
            block_store.insert(block).unwrap();
        }
        assert_eq!(block_store.authority_pruned_below().unwrap(), Some(3));
        drop(block_store);

        // A larger window does not move the watermark back, and inserts prune once it is reached again.
        let block_store = open(Some(TEST_RETENTION + 8));
        assert_eq!(block_store.authority_pruned_below().unwrap(), Some(3));
        for block in &blocks[110..] {
            block_store.insert(block).unwrap();
        }
        let latest_height = TEST_RETENTION + 19;
        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION + 8);
        assert_eq!(block_store.authority_pruned_below().unwrap(), Some(floor));
        drop(block_store);

        // Back at the smaller window, startup catches up from the watermark.
        let block_store = open(Some(TEST_RETENTION));
        let floor = oldest_retained_authority_height(latest_height, TEST_RETENTION);
        assert_eq!(block_store.authority_pruned_below().unwrap(), Some(floor));
        assert!(block_store.get_block_authority(&blocks[floor as usize - 1].hash()).unwrap().is_none());
        assert!(block_store.get_block_authority(&blocks[floor as usize].hash()).unwrap().is_some());
    }

    /// Ensures startup pruning closes a multi-chunk gap and is idempotent with in-memory storage.
    #[test]
    fn test_startup_pruning_closes_multi_chunk_gap() {
        let storage = BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap();
        check_startup_pruning_closes_multi_chunk_gap(storage);
    }

    /// Ensures startup pruning closes a multi-chunk gap and is idempotent with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_startup_pruning_closes_multi_chunk_gap_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage = BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap();
        check_startup_pruning_closes_multi_chunk_gap(storage);
    }

    /// Ensures opening a pruning RocksDB store removes stale authority and certificate data.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_authority_pruning_on_startup_enabled() {
        let rng = &mut TestRng::default();
        let (blocks, certificate_id) = sample_block_chain_with_quorum(103, rng);

        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage_mode = StorageMode::new_test(Some(temp_dir));
        let block_store = open_pruning::<BlockDB<_>>(storage_mode.clone());
        for block in &blocks {
            block_store.insert(block).unwrap();
        }

        // Insert-time pruning removed block 1's authority. Its certificate row lingers until the next
        // startup, and reads as absent, not as an error.
        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_none());
        assert!(block_store.storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
        assert!(!block_store.contains_certificate(&certificate_id).unwrap());
        assert!(!block_store.contains_block_for_certificate(&certificate_id).unwrap());
        assert!(block_store.get_batch_certificate(&certificate_id).unwrap().is_none());

        // Restore stale authority data and clear the watermark to emulate a database created before pruning.
        block_store.storage.authority_map().insert(blocks[1].hash(), blocks[1].authority().clone()).unwrap();
        block_store.storage.certificate_map().insert(certificate_id, (1, 2)).unwrap();
        block_store.storage.block_metadata_map().remove(&BlockMetadataKey::AuthorityPruned).unwrap();
        drop(block_store);

        let block_store = open_pruning::<BlockDB<_>>(storage_mode.clone());
        assert!(speculative_authority_pruned_below(&block_store.storage).unwrap().is_some());
        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_none());
        assert!(!block_store.contains_certificate(&certificate_id).unwrap());
        assert!(!block_store.storage.certificate_map().contains_key_confirmed(&certificate_id).unwrap());
        drop(block_store);

        // Reopening after cleanup is idempotent.
        let block_store = open_pruning::<BlockDB<_>>(storage_mode);
        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_none());
        assert!(!block_store.contains_certificate(&certificate_id).unwrap());
    }

    /// Ensures a RocksDB store without pruning preserves authority and certificate data.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_authority_pruning_on_startup_disabled() {
        let rng = &mut TestRng::default();
        let (blocks, certificate_id) = sample_block_chain_with_quorum(103, rng);

        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage_mode = StorageMode::new_test(Some(temp_dir));
        let block_store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(storage_mode.clone()).unwrap();
        for block in &blocks {
            block_store.insert(block).unwrap();
        }

        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_some());
        assert!(block_store.contains_certificate(&certificate_id).unwrap());
        drop(block_store);

        let block_store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(storage_mode).unwrap();
        assert!(block_store.get_block_authority(&blocks[1].hash()).unwrap().is_some());
        assert!(block_store.contains_certificate(&certificate_id).unwrap());
    }

    /// Ensures state paths remain available after the corresponding block authority is removed.
    #[test]
    fn test_state_path_does_not_require_authority() {
        let rng = &mut TestRng::default();
        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let block_hash = block.hash();
        let commitment = *block.transactions().commitments().next().unwrap();
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();

        block_store.insert(&block).unwrap();
        let expected = block_store.get_state_path_for_commitment(&commitment).unwrap();

        block_store.storage.authority_map().remove(&block_hash).unwrap();
        assert!(block_store.get_block(&block_hash).is_err());
        assert_eq!(block_store.get_state_path_for_commitment(&commitment).unwrap(), expected);
    }

    #[test]
    fn test_find_block_hash() {
        let rng = &mut TestRng::default();

        // Sample the block.
        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let block_hash = block.hash();
        assert!(block.transactions().num_accepted() > 0, "This test must be run with at least one transaction.");

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();

        // Ensure the block does not exist.
        let candidate = block_store.get_block(&block_hash).unwrap();
        assert_eq!(None, candidate);

        for transaction_id in block.transaction_ids() {
            // Ensure the block hash is not found.
            let candidate = block_store.find_block_hash(transaction_id).unwrap();
            assert_eq!(None, candidate);
        }

        // Insert the block.
        block_store.insert(&block).unwrap();

        for transaction_id in block.transaction_ids() {
            // Find the block hash.
            let candidate = block_store.find_block_hash(transaction_id).unwrap();
            assert_eq!(Some(block_hash), candidate);
        }

        // Remove the block.
        block_store.remove_last_n(1).unwrap();

        for transaction_id in block.transaction_ids() {
            // Ensure the block hash is not found.
            let candidate = block_store.find_block_hash(transaction_id).unwrap();
            assert_eq!(None, candidate);
        }
    }

    #[test]
    fn test_get_transaction() {
        let rng = &mut TestRng::default();

        // Sample the block.
        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        assert!(block.transactions().num_accepted() > 0, "This test must be run with at least one transaction.");

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        // Insert the block.
        block_store.insert(&block).unwrap();

        for confirmed in block.transactions().clone().into_iter() {
            // Retrieve the transaction.
            assert_eq!(block_store.get_transaction(&confirmed.id()).unwrap().unwrap(), confirmed.into_transaction());
        }
    }

    #[test]
    fn test_get_confirmed_transaction() {
        let rng = &mut TestRng::default();

        // Sample the block.
        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        assert!(block.transactions().num_accepted() > 0, "This test must be run with at least one transaction.");

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        // Insert the block.
        block_store.insert(&block).unwrap();

        for confirmed in block.transactions().clone().into_iter() {
            // Retrieve the transaction.
            assert_eq!(block_store.get_confirmed_transaction(&confirmed.id()).unwrap().unwrap(), confirmed);
        }
    }

    #[test]
    fn test_get_unconfirmed_transaction() {
        let rng = &mut TestRng::default();

        // Sample the block.
        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        assert!(block.transactions().num_accepted() > 0, "This test must be run with at least one transaction.");

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        // Insert the block.
        block_store.insert(&block).unwrap();

        for confirmed in block.transactions().clone().into_iter() {
            // Retrieve the transaction.
            assert_eq!(
                block_store.get_unconfirmed_transaction(&confirmed.id()).unwrap().unwrap(),
                confirmed.to_unconfirmed_transaction().unwrap()
            );
        }
    }

    /// Test that we can look up a rejected transaction using the fee transaction ID.
    #[test]
    fn test_rejected_transaction() {
        let rng = &mut TestRng::default();

        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        block_store.insert(&genesis).unwrap();

        let fee = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_execution(rng);
        let transactions =
            Transactions::from_iter([
                ConfirmedTransaction::rejected_execute(0, fee.clone(), rejected.clone(), vec![]).unwrap()
            ]);

        let fee_id = fee.id();
        let unconfirmed_id = rejected.to_unconfirmed_id(&fee.fee_transition()).unwrap().into();

        let block = sample_successor_block_with_transactions(&genesis, transactions, vec![unconfirmed_id], rng);
        block_store.insert(&block).unwrap();

        let txn1 = block_store.get_unconfirmed_transaction(&unconfirmed_id).unwrap().unwrap();
        let txn2 = block_store.get_unconfirmed_transaction(&fee_id).unwrap().unwrap();

        // Ensure the execute transaction is returned in both cases.
        assert!(matches!(txn2, Transaction::Execute(..)));
        assert_eq!(txn1, txn2);

        let txn3 = block_store.get_transaction(&unconfirmed_id).unwrap().unwrap();
        let txn4 = block_store.get_transaction(&fee_id).unwrap().unwrap();

        // For get_transaction the Fee must be returned in both cases.
        assert!(matches!(txn3, Transaction::Fee(..)));
        assert_ne!(txn1, txn3);
        assert_eq!(txn3, txn4);
    }

    #[test]
    fn test_rejected_execution_keeps_its_commitments_root() {
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        check_rejected_execution_keeps_its_commitments_root(|| block_store.clone());
    }

    #[cfg(feature = "rocks")]
    #[test]
    fn test_rejected_execution_keeps_its_commitments_root_rocksdb() {
        let storage = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        check_rejected_execution_keeps_its_commitments_root(|| {
            BlockStore::<CurrentNetwork, BlockDB<_>>::open(storage.clone()).unwrap()
        });
    }

    /// A block rejects an execution that holds a record commitments root, with a fee that holds a global state
    /// root. Each read is from a store that `open` returns anew, and returns the root with its kind.
    fn check_rejected_execution_keeps_its_commitments_root<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
    ) {
        use super::test_chain::{sample_block_with_rejected_execution, with_commitments_root};

        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        open().insert(&genesis).unwrap();

        let fee = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let rejected = with_commitments_root(&snarkvm_ledger_test_helpers::sample_rejected_execution(rng));
        let (block, rejected_id) = sample_block_with_rejected_execution(&genesis, fee.clone(), rejected.clone(), rng);
        assert!(!fee.fee_transition().unwrap().inclusion_root().is_commitments());
        open().insert(&block).unwrap();

        let block_store = open();
        let unconfirmed = block_store.get_unconfirmed_transaction(&rejected_id).unwrap().unwrap();
        assert!(unconfirmed.execution().unwrap().inclusion_root().is_commitments());
        assert_eq!(unconfirmed.execution(), rejected.execution());
        let confirmed = block_store.get_confirmed_transaction(&fee.id()).unwrap().unwrap();
        assert_eq!(confirmed.to_rejected(), Some(&rejected));
        assert_eq!(block_store.storage.get_block(&block.hash()).unwrap(), Some(block.clone()));
        let transactions = block_store.get_block_transactions(&block.hash()).unwrap().unwrap();
        assert_eq!(transactions.to_bytes_le().unwrap(), block.transactions().to_bytes_le().unwrap());
        drop(block_store);

        open().remove_last_n(1).unwrap();
        assert_eq!(open().get_unconfirmed_transaction(&rejected_id).unwrap(), None);
    }

    #[test]
    fn test_rejected_or_aborted_id_keeps_its_first_block() {
        check_rejected_or_aborted_id_keeps_its_first_block(
            BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap(),
        );
    }

    #[cfg(feature = "rocks")]
    #[test]
    fn test_rejected_or_aborted_id_keeps_its_first_block_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        check_rejected_or_aborted_id_keeps_its_first_block(
            BlockStore::<CurrentNetwork, BlockDB<_>>::open(StorageMode::new_test(Some(temp_dir))).unwrap(),
        );
    }

    /// One block rejects an execution and aborts another ID, and two later blocks abort both IDs. Each ID
    /// stays with the first block until that block is removed.
    fn check_rejected_or_aborted_id_keeps_its_first_block<B: BlockStorage<CurrentNetwork>>(
        block_store: BlockStore<CurrentNetwork, B>,
    ) {
        use snarkvm_console::prelude::Rng;

        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        block_store.insert(&genesis).unwrap();

        let fee = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_execution(rng);
        let confirmed = ConfirmedTransaction::rejected_execute(0, fee.clone(), rejected, vec![]).unwrap();
        let unconfirmed = confirmed.to_unconfirmed_transaction().unwrap();
        let rejected_id = confirmed.to_unconfirmed_transaction_id().unwrap();
        assert_ne!(rejected_id, fee.id());
        let aborted_id: Field<CurrentNetwork> = rng.random();
        let aborted_id: <CurrentNetwork as Network>::TransactionID = aborted_id.into();

        let first =
            sample_successor_block_with_transactions(&genesis, Transactions::from(&[confirmed]), vec![aborted_id], rng);
        let both = vec![rejected_id, aborted_id];
        let second = sample_successor_block_with_transactions(&first, Transactions::from(&[]), both.clone(), rng);
        let third = sample_successor_block_with_transactions(&second, Transactions::from(&[]), both.clone(), rng);

        // Asserts that both IDs are known, and that the readers answer from the first block.
        let assert_first_block = || {
            for id in &both {
                assert!(block_store.contains_transaction_id(id).unwrap());
                assert!(block_store.contains_rejected_or_aborted_transaction_id(id).unwrap());
                assert_eq!(block_store.find_block_hash(id).unwrap(), Some(first.hash()));
            }
            assert_eq!(block_store.get_transaction(&rejected_id).unwrap().as_ref(), Some(&fee));
            assert_eq!(block_store.get_unconfirmed_transaction(&rejected_id).unwrap().as_ref(), Some(&unconfirmed));
            let error = block_store.get_transaction(&aborted_id).unwrap_err().to_string();
            assert!(error.contains(&format!("was aborted in block '{}'", first.hash())), "{error}");
        };
        // Asserts that no reader knows either ID.
        let assert_absent = || {
            for id in &both {
                assert!(!block_store.contains_transaction_id(id).unwrap());
                assert!(!block_store.contains_rejected_or_aborted_transaction_id(id).unwrap());
                assert_eq!(block_store.find_block_hash(id).unwrap(), None);
                assert_eq!(block_store.get_transaction(id).unwrap(), None);
                assert_eq!(block_store.get_unconfirmed_transaction(id).unwrap(), None);
            }
        };

        // Later blocks that abort the IDs do not take them from the first block.
        block_store.insert(&first).unwrap();
        assert_first_block();
        block_store.insert(&second).unwrap();
        assert_first_block();
        block_store.insert(&third).unwrap();
        assert_first_block();

        // Neither does the removal of those blocks, one at a time.
        block_store.remove_last_n(1).unwrap();
        assert_first_block();
        block_store.remove_last_n(1).unwrap();
        assert_first_block();
        block_store.remove_last_n(1).unwrap();
        assert_absent();

        // The removal of all three blocks in one batch removes both IDs.
        for block in [&first, &second, &third] {
            block_store.insert(block).unwrap();
        }
        assert_first_block();
        block_store.remove_last_n(3).unwrap();
        assert_absent();
    }

    /// The stored genesis state root is the fixed value when `dev_genesis_state_root` is enabled.
    #[cfg(feature = "dev_genesis_state_root")]
    #[test]
    fn test_dev_genesis_state_root() {
        let rng = &mut TestRng::default();

        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        // Insert the block.
        block_store.insert(&block).unwrap();

        // The stored genesis state root is the fixed value.
        let state_root = block_store.get_state_root(0).unwrap().unwrap().to_string();
        assert_eq!(state_root, "sr1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqquwxeur");
    }

    /// A genesis commitment checks the passed block tree's root.
    ///
    /// Height 0 stores `Field::one()`. That substitution applies only while the passed
    /// block tree contains genesis alone. A taller tree must have its own root stored.
    #[cfg(feature = "dev_genesis_state_root")]
    #[test]
    fn test_genesis_commitment_checks_passed_block_tree_root() {
        let rng = &mut TestRng::default();

        let block = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let commitment = block.transactions().commitments().next().unwrap();

        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        block_store.insert(&block).unwrap();

        let storage = &block_store.storage;
        let genesis_tree = storage.create_block_tree().unwrap();

        // The store's genesis tree is accepted. Height 0 stores `Field::one()`.
        storage.get_state_path_for_commitment(commitment, &genesis_tree).unwrap();

        // A tree that is not the stored genesis tree is rejected, even for a genesis commitment.
        let mut extra_leaf = block.hash().to_bits_le();
        extra_leaf[0] = !extra_leaf[0];
        let foreign_tree = genesis_tree.prepare_append(&[extra_leaf]).unwrap();
        let error = storage.get_state_path_for_commitment(commitment, &foreign_tree).unwrap_err();
        assert!(error.to_string().contains("is missing in storage"), "{error:?}");
    }

    #[test]
    fn test_missing_block_in_tree_error_includes_block_tree_path() {
        let error = missing_block_in_tree_error(42, Some(Path::new("/tmp/snarkvm/ledger/block_tree")));

        assert!(error.contains("Block 42 exists in tree but not in storage"));
        assert!(error.contains("wrong block tree cache file"));
        assert!(error.contains("/tmp/snarkvm/ledger/block_tree"));
    }

    /// Builds a block at `previous.height() + 1`. The block is not a valid successor.
    pub(super) fn sample_successor_block(previous: &Block<CurrentNetwork>, rng: &mut TestRng) -> Block<CurrentNetwork> {
        sample_successor_block_with_transactions(previous, Transactions::from(&[]), vec![], rng)
    }

    /// Builds a block at `previous.height() + 1` with the given transactions. The block is not a valid successor.
    pub(super) fn sample_successor_block_with_transactions(
        previous: &Block<CurrentNetwork>,
        transactions: Transactions<CurrentNetwork>,
        aborted_transaction_ids: Vec<<CurrentNetwork as Network>::TransactionID>,
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        use snarkvm_console::{account::PrivateKey, prelude::Rng};
        use snarkvm_ledger_block::Metadata;

        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let height = previous.height() + 1;
        let ratifications = Ratifications::try_from(vec![]).unwrap();
        let metadata = Metadata::new(
            CurrentNetwork::ID,
            u64::from(height * 2),
            height,
            0,
            u128::from(height * 1000),
            CurrentNetwork::GENESIS_COINBASE_TARGET,
            CurrentNetwork::GENESIS_PROOF_TARGET + 1,
            CurrentNetwork::GENESIS_COINBASE_TARGET,
            CurrentNetwork::GENESIS_TIMESTAMP + i64::from((height - 1) * 100),
            CurrentNetwork::GENESIS_TIMESTAMP + i64::from(height * 100),
        )
        .unwrap();
        let header = Header::from(
            rng.random(),
            Field::from_u32(1),
            Field::from_u32(1),
            Field::from_u32(1),
            Field::from_u32(1),
            Field::from_u32(1),
            None,
            metadata,
        )
        .unwrap();
        let block_hash: Field<CurrentNetwork> = rng.random();
        let authority = Authority::new_beacon(&private_key, block_hash, rng).unwrap();
        Block::from_unchecked(
            block_hash.into(),
            previous.hash(),
            header,
            authority,
            ratifications,
            None.into(),
            vec![],
            transactions,
            aborted_transaction_ids,
        )
        .unwrap()
    }

    /// The live block tree stays on the committed root until the block is committed.
    fn assert_state_path_tracks_the_committed_tree<B: BlockStorage<CurrentNetwork>>(
        block_store: &BlockStore<CurrentNetwork, B>,
        pause_atomic_writes: bool,
    ) {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let commitment = genesis.transactions().commitments().next().unwrap();
        block_store.insert(&genesis).unwrap();

        let committed_height = block_store.current_block_height();
        block_store.get_state_path_for_commitment(commitment).unwrap();

        let successor = sample_successor_block(&genesis, rng);
        if pause_atomic_writes {
            block_store.pause_atomic_writes().unwrap();
        }
        block_store.insert_deferring_block_tree(&successor).unwrap();

        // The successor is not part of the live tree yet.
        assert_eq!(block_store.current_block_height(), committed_height);
        block_store.get_state_path_for_commitment(commitment).unwrap();
        if pause_atomic_writes {
            assert!(block_store.get_state_root(successor.height()).unwrap().is_none());
        }

        block_store.commit_paused_writes_and_publish_block_tree(&successor).unwrap();

        assert_eq!(block_store.current_block_height(), successor.height());
        block_store.get_state_path_for_commitment(commitment).unwrap();
        assert!(block_store.get_state_root(successor.height()).unwrap().is_some());
    }

    /// Inserts a chain across several powers of two, directly or deferred. After each block, the
    /// block tree and stored state root match a tree built over every block hash.
    fn assert_block_tree_matches_a_rebuilt_tree<B: BlockStorage<CurrentNetwork>>(
        block_store: &BlockStore<CurrentNetwork, B>,
        deferred: bool,
        pause_atomic_writes: bool,
    ) {
        let rng = &mut TestRng::default();
        let assert_tree = |hashes: &[Vec<bool>]| {
            let expected: BlockTree<CurrentNetwork> = CurrentNetwork::merkle_tree_bhp(hashes).unwrap();
            let trees = block_store.trees.read();
            let tree = &trees.block;
            assert_eq!((tree.tree(), tree.root()), (expected.tree(), expected.root()));
            let height = u32::try_from(hashes.len() - 1).unwrap();
            let state_root = stored_state_root::<CurrentNetwork>(height, *expected.root());
            assert_eq!(block_store.get_state_root(height).unwrap(), Some(state_root));
        };

        let mut blocks = vec![snarkvm_ledger_test_helpers::sample_genesis_block(rng)];
        let mut hashes = vec![blocks[0].hash().to_bits_le()];
        block_store.insert(&blocks[0]).unwrap();
        assert_tree(&hashes);
        for _ in 1..18 {
            let block = sample_successor_block(blocks.last().unwrap(), rng);
            if deferred {
                if pause_atomic_writes {
                    block_store.pause_atomic_writes().unwrap();
                }
                block_store.insert_deferring_block_tree(&block).unwrap();
                block_store.commit_paused_writes_and_publish_block_tree(&block).unwrap();
            } else {
                block_store.insert(&block).unwrap();
            }
            hashes.push(block.hash().to_bits_le());
            blocks.push(block);
            assert_tree(&hashes);
        }

        // A block at a taken height fails to insert and leaves the tree.
        let taken = sample_successor_block(&blocks[blocks.len() - 2], rng);
        assert!(block_store.insert(&taken).is_err());
        assert!(block_store.insert_deferring_block_tree(&taken).is_err());
        assert_tree(&hashes);

        // While a root is retained, other tree changes fail, and the root still commits.
        let next = sample_successor_block(blocks.last().unwrap(), rng);
        if pause_atomic_writes {
            block_store.pause_atomic_writes().unwrap();
        }
        block_store.insert_deferring_block_tree(&next).unwrap();
        assert!(block_store.insert(&next).is_err());
        assert!(block_store.remove_last_n(1).is_err());
        block_store.commit_paused_writes_and_publish_block_tree(&next).unwrap();
        hashes.push(next.hash().to_bits_le());
        blocks.push(next);
        assert_tree(&hashes);
        let commitment = blocks[0].transactions().commitments().next().unwrap();
        block_store.get_state_path_for_commitment(commitment).unwrap();

        // A retained root that no longer extends the live tree fails to commit, leaves the tree,
        // and discards the paused batch.
        let next = sample_successor_block(blocks.last().unwrap(), rng);
        if pause_atomic_writes {
            block_store.pause_atomic_writes().unwrap();
        }
        block_store.insert_deferring_block_tree(&next).unwrap();
        block_store.trees.write().block.append(&[taken.hash().to_bits_le()]).unwrap();
        let tree = block_store.trees.read().block.clone();
        assert!(block_store.commit_paused_writes_and_publish_block_tree(&next).is_err());
        assert_eq!(block_store.trees.read().block.tree(), tree.tree());
        if pause_atomic_writes {
            assert!(block_store.get_state_root(next.height()).unwrap().is_none());
            block_store.pause_atomic_writes().unwrap();
            block_store.unpause_atomic_writes::<true>().unwrap();
        }
    }

    /// A secondary RocksDB instance refuses every write, so both insert paths fail at the storage
    /// write. The block tree must be left exactly as it was.
    ///
    /// Only one non-test database can be open per process, so each instance runs in its own.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_failed_write_leaves_the_block_tree() {
        use crate::helpers::rocksdb::BlockDB;
        use std::{env, path::PathBuf, process::Command};

        const ROLE: &str = "FAILED_WRITE_TEST_ROLE";
        const PRIMARY: &str = "FAILED_WRITE_TEST_PRIMARY";
        const SECONDARY: &str = "FAILED_WRITE_TEST_SECONDARY";
        const BLOCKS: &str = "FAILED_WRITE_TEST_BLOCKS";

        fn chain(n: usize) -> Vec<Block<CurrentNetwork>> {
            let mut blocks = vec![snarkvm_ledger_test_helpers::sample_genesis_block(&mut TestRng::from_seed(1))];
            let rng = &mut TestRng::from_seed(2);
            while blocks.len() < n {
                blocks.push(sample_successor_block(blocks.last().unwrap(), rng));
            }
            blocks
        }

        if let Ok(role) = env::var(ROLE) {
            let n: usize = env::var(BLOCKS).unwrap().parse().unwrap();
            let primary = PathBuf::from(env::var(PRIMARY).unwrap());
            if role == "primary" {
                let store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(StorageMode::Custom(primary, None)).unwrap();
                chain(n).iter().for_each(|block| store.insert(block).unwrap());
                return;
            }
            let secondary = PathBuf::from(env::var(SECONDARY).unwrap());
            let store =
                BlockStore::<CurrentNetwork, BlockDB<_>>::open(StorageMode::Custom(primary, Some(secondary))).unwrap();
            let next = chain(n + 1).pop().unwrap();
            let before = store.trees.read().block.clone();
            assert_eq!(before.number_of_leaves(), n);
            let assert_unchanged = || {
                let trees = store.trees.read();
                let tree = &trees.block;
                assert_eq!((tree.tree(), tree.root()), (before.tree(), before.root()));
            };

            assert!(store.insert(&next).is_err());
            assert_unchanged();

            store.pause_atomic_writes().unwrap();
            store.insert_deferring_block_tree(&next).unwrap();
            assert!(store.commit_paused_writes_and_publish_block_tree(&next).is_err());
            assert_unchanged();
            // The failed write leaves atomic writes unpaused.
            store.pause_atomic_writes().unwrap();
            store.unpause_atomic_writes::<true>().unwrap();
            return;
        }

        // The failed append crosses a power of two (4) or stays inside one (5).
        for n in [4usize, 5] {
            let (primary, secondary) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            for role in ["primary", "secondary"] {
                let status = Command::new(env::current_exe().unwrap())
                    .args(["block::tests::test_failed_write_leaves_the_block_tree", "--exact"])
                    .env(ROLE, role)
                    .env(BLOCKS, n.to_string())
                    .env(PRIMARY, primary.path())
                    .env(SECONDARY, secondary.path())
                    .status()
                    .unwrap();
                assert!(status.success(), "{role} failed for {n} blocks");
            }
        }
    }

    #[test]
    fn test_block_tree_matches_a_rebuilt_tree() {
        for deferred in [false, true] {
            let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
            assert_block_tree_matches_a_rebuilt_tree(&block_store, deferred, false);
        }
    }

    #[cfg(feature = "rocks")]
    #[test]
    fn test_paused_block_tree_matches_a_rebuilt_tree() {
        use crate::helpers::rocksdb::BlockDB;

        let block_store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(StorageMode::new_test(None)).unwrap();
        assert_block_tree_matches_a_rebuilt_tree(&block_store, true, true);
    }

    #[test]
    fn test_deferred_block_tree_publishes_on_commit() {
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        assert_state_path_tracks_the_committed_tree(&block_store, false);
    }

    #[cfg(feature = "rocks")]
    #[test]
    fn test_paused_block_tree_keeps_state_paths_on_the_committed_root() {
        use crate::helpers::rocksdb::BlockDB;

        let block_store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(StorageMode::new_test(None)).unwrap();
        assert_state_path_tracks_the_committed_tree(&block_store, true);
    }

    #[cfg(feature = "rocks")]
    #[test]
    fn test_discarded_block_tree_leaves_the_committed_root_in_place() {
        use crate::helpers::rocksdb::BlockDB;

        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let commitment = genesis.transactions().commitments().next().unwrap();
        let block_store = BlockStore::<CurrentNetwork, BlockDB<_>>::open(StorageMode::new_test(None)).unwrap();
        block_store.insert(&genesis).unwrap();

        let successor = sample_successor_block(&genesis, rng);
        block_store.pause_atomic_writes().unwrap();
        block_store.insert_deferring_block_tree(&successor).unwrap();
        block_store.abort_atomic();
        block_store.discard_prepared_block_tree();
        block_store.unpause_atomic_writes::<true>().unwrap();

        assert_eq!(block_store.current_block_height(), genesis.height());
        block_store.get_state_path_for_commitment(commitment).unwrap();
        assert!(block_store.get_state_root(successor.height()).unwrap().is_none());
        assert!(block_store.commit_paused_writes_and_publish_block_tree(&successor).is_err());
    }
}
