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

//! The record commitments tree's maps: what a block writes to them and removes from them, and the
//! startup pass that rebuilds the tree from them and builds them for blocks stored without them.
//!
//! The leaves are the record commitments of every block, in the order of `Block::commitments`, block
//! by block from genesis. The maps hold every block up to the watermark:
//! - the leaf map, `leaf index -> commitment`, from which the tree is rebuilt at startup;
//! - the count map, `height -> number of leaves after the block`, for every height;
//! - the root map, `height -> root after the block`, and the reverse root map, `root -> first height
//!   after which it is the root`, for the heights from the anchor height on. A root in the reverse map
//!   is an anchor.

use super::*;

use std::{ops::RangeInclusive, time::Instant};
use tracing::warn;

/// The number of heights the startup pass reads and writes in one batch. Unit tests use a small chunk,
/// so several chunks fit in a short chain.
pub(super) const COMMITMENTS_BACKFILL_CHUNK_HEIGHTS: u32 = if cfg!(test) { 16 } else { 10_000 };

/// The number of leaves read from the leaf map per append when the tree is rebuilt at startup.
const COMMITMENTS_LOAD_CHUNK_LEAVES: u64 = if cfg!(test) { 8 } else { 1 << 18 };

/// The number of entries one batch removes when the maps are cleared.
const COMMITMENTS_CLEAR_CHUNK: usize = 100_000;

/// Returns the first height whose record commitments root is an anchor, or `None` if no root is an anchor.
///
/// No consensus version selects inclusion V2, so no root is an anchor and this returns `None`. The tree,
/// the leaf map and the count map are kept regardless; only the root maps stay empty.
pub fn commitments_anchor_height<N: Network>() -> Result<Option<u32>> {
    Ok(None)
}

/// How storing a block changes the maps of the record commitments tree, besides adding the block's
/// record commitments as leaves. `BlockStore` computes it from its in-memory tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentsTreeUpdate<N: Network> {
    /// The number of leaves before the block.
    pub leaves_before: u64,
    /// The root after the block, if it is an anchor.
    pub anchor: Option<Field<N>>,
    /// Whether the block is the first after which `anchor` is the root. Only then does the reverse
    /// root map point the root at the block.
    pub first_height_of_anchor: bool,
}

/// How far the maps reach: they hold every block up to `height`, whose hash is `block_hash`, and
/// `leaves` leaves. Stored under [`BlockMetadataKey::CommitmentsTree`] as the little-endian `height`, the
/// byte form of `block_hash`, and the little-endian `leaves`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CommitmentsWatermark<N: Network> {
    pub(super) height: u32,
    pub(super) block_hash: N::BlockHash,
    pub(super) leaves: u64,
}

/// Returns the committed watermark, or `None` if the maps hold no block.
pub(super) fn get_commitments_watermark<N: Network, B: BlockStorage<N>>(
    storage: &B,
) -> Result<Option<CommitmentsWatermark<N>>> {
    let Some(bytes) = storage.block_metadata_map().get_confirmed(&BlockMetadataKey::CommitmentsTree)? else {
        return Ok(None);
    };
    let malformed = |error: std::io::Error| anyhow!("Malformed record commitments tree watermark: {error}");
    let mut reader = &bytes[..];
    let height = u32::read_le(&mut reader).map_err(malformed)?;
    let block_hash = N::BlockHash::read_le(&mut reader).map_err(malformed)?;
    let leaves = u64::read_le(&mut reader).map_err(malformed)?;
    ensure!(reader.is_empty(), "Malformed record commitments tree watermark: {} trailing bytes", reader.len());
    Ok(Some(CommitmentsWatermark { height, block_hash, leaves }))
}

/// Sets the watermark, or removes it with `None`. Call it in the batch that writes the maps.
fn set_commitments_watermark<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: Option<CommitmentsWatermark<N>>,
) -> Result<()> {
    match watermark {
        Some(CommitmentsWatermark { height, block_hash, leaves }) => {
            let mut bytes = height.to_bytes_le()?;
            block_hash.write_le(&mut bytes)?;
            leaves.write_le(&mut bytes)?;
            storage.block_metadata_map().insert(BlockMetadataKey::CommitmentsTree, bytes)
        }
        None => storage.block_metadata_map().remove(&BlockMetadataKey::CommitmentsTree),
    }
}

/// Returns the leaves `block` adds to the record commitments tree.
pub(super) fn commitment_leaves<N: Network>(block: &Block<N>) -> Vec<Vec<bool>> {
    block.commitments().map(|commitment| commitment.to_bits_le()).collect()
}

/// Returns the leaf map key of the leaf at `index`.
fn leaf_key(index: u64) -> Result<u32> {
    u32::try_from(index).map_err(|_| anyhow!("The record commitments tree cannot hold leaf {index}"))
}

/// Writes the count map entry of the block at `height`, which leaves the tree with `leaves` leaves, and
/// with `anchor`, its root map entry and, if it is the first block with that root, its reverse entry.
fn write_height<N: Network, B: BlockStorage<N>>(
    storage: &B,
    height: u32,
    leaves: u64,
    anchor: Option<(Field<N>, bool)>,
) -> Result<()> {
    storage.commitment_count_map().insert(height, leaves)?;
    if let Some((root, first_height_of_anchor)) = anchor {
        storage.commitments_root_map().insert(height, root)?;
        if first_height_of_anchor {
            storage.reverse_commitments_root_map().insert(root, height)?;
        }
    }
    Ok(())
}

/// Writes the entries of `block`, described by `update`, and advances the watermark to it. Call it in
/// the batch that stores the block.
pub(super) fn insert_block_commitments<N: Network, B: BlockStorage<N>>(
    storage: &B,
    block: &Block<N>,
    update: &CommitmentsTreeUpdate<N>,
) -> Result<()> {
    let mut leaves = update.leaves_before;
    for commitment in block.commitments() {
        storage.commitment_leaf_map().insert(leaf_key(leaves)?, *commitment)?;
        leaves += 1;
    }
    let anchor = update.anchor.map(|root| (root, update.first_height_of_anchor));
    write_height(storage, block.height(), leaves, anchor)?;
    set_commitments_watermark(
        storage,
        Some(CommitmentsWatermark { height: block.height(), block_hash: block.hash(), leaves }),
    )
}

/// Removes the entries of the block at `height`, which must be the highest block the maps hold, and moves
/// the watermark to the block below. Does nothing if the maps do not hold the block. Call it in the batch
/// that removes the block.
///
/// The reverse root map entry goes only if it points at `height`: a block without record commitments
/// repeats the root of the block below, whose entry stays.
pub(super) fn remove_block_commitments<N: Network, B: BlockStorage<N>>(storage: &B, height: u32) -> Result<()> {
    let Some(leaves_after) = storage.commitment_count_map().get_confirmed(&height)?.map(|count| *count) else {
        return Ok(());
    };
    let (watermark, leaves_before) = match height.checked_sub(1) {
        Some(below) => {
            let Some(leaves) = storage.commitment_count_map().get_confirmed(&below)?.map(|count| *count) else {
                bail!(
                    "Failed to remove block {height}: the record commitments tree has no leaf count for block {below}"
                );
            };
            let Some(block_hash) = storage.get_block_hash(below)? else {
                bail!("Failed to remove block {height}: missing block hash for block {below}");
            };
            (Some(CommitmentsWatermark { height: below, block_hash, leaves }), leaves)
        }
        None => (None, 0),
    };
    for index in leaves_before..leaves_after {
        storage.commitment_leaf_map().remove(&leaf_key(index)?)?;
    }
    storage.commitment_count_map().remove(&height)?;
    if let Some(root) = storage.commitments_root_map().get_confirmed(&height)?.map(|root| *root) {
        storage.commitments_root_map().remove(&height)?;
        if storage.reverse_commitments_root_map().get_confirmed(&root)?.is_some_and(|first| *first == height) {
            storage.reverse_commitments_root_map().remove(&root)?;
        }
    }
    set_commitments_watermark(storage, watermark)
}

/// Returns the hash of the block at `height` and its record commitments, in the order of
/// `Block::commitments`. Reads only the maps of IDs, not the transactions.
pub(super) fn read_block_commitments<N: Network, B: BlockStorage<N>>(
    storage: &B,
    height: u32,
) -> Result<(N::BlockHash, Vec<Field<N>>)> {
    let Some(block_hash) = storage.get_block_hash(height)? else {
        bail!("Missing block hash for block {height}");
    };
    let Some(transaction_ids) = storage.transactions_map().get_confirmed(&block_hash)? else {
        bail!("Missing transactions for block {height} ('{block_hash}')");
    };
    let mut commitments = Vec::new();
    // The confirmed transactions in block order. A rejected transaction is stored as its fee transaction.
    for transaction_id in transaction_ids.iter() {
        for transition_id in storage.transaction_store().get_transition_ids(transaction_id)? {
            for output_id in storage.transition_store().get_output_ids(&transition_id)? {
                // The output ID of a record output, with or without a dynamic ID, is its commitment, and
                // the record map holds the outputs of exactly those two kinds.
                if storage.transition_store().contains_commitment(&output_id)? {
                    commitments.push(output_id);
                }
            }
        }
    }
    Ok((block_hash, commitments))
}

/// Returns the leaf index of `commitment`, or `None` if no block holds it.
pub(super) fn find_commitment_leaf_index<N: Network, B: BlockStorage<N>>(
    storage: &B,
    commitment: &Field<N>,
) -> Result<Option<u64>> {
    if !storage.transition_store().contains_commitment(commitment)? {
        return Ok(None);
    }
    // Find the block that holds the commitment.
    let transition_id = storage.transition_store().find_transition_id(commitment)?;
    let Some(transaction_id) = storage.transaction_store().find_transaction_id_from_transition_id(&transition_id)?
    else {
        bail!("The transaction ID for commitment '{commitment}' is missing in storage");
    };
    let Some(block_hash) = storage.find_block_hash(&transaction_id)? else {
        bail!("The block hash for commitment '{commitment}' is missing in storage");
    };
    let Some(height) = storage.get_block_height(&block_hash)? else {
        bail!("The block height for commitment '{commitment}' is missing in storage");
    };
    // Find the commitment among the block's leaves.
    let leaves_before = match height.checked_sub(1) {
        Some(below) => storage.commitment_count_map().get_confirmed(&below)?.map(|count| *count),
        None => Some(0),
    };
    let leaves_after = storage.commitment_count_map().get_confirmed(&height)?.map(|count| *count);
    let (Some(leaves_before), Some(leaves_after)) = (leaves_before, leaves_after) else {
        bail!("The record commitments tree has no leaf count for block {height}");
    };
    for index in leaves_before..leaves_after {
        if storage.commitment_leaf_map().get_confirmed(&leaf_key(index)?)?.is_some_and(|leaf| *leaf == *commitment) {
            return Ok(Some(index));
        }
    }
    bail!("Commitment '{commitment}' is not among the leaves of block {height}")
}

/// The record commitments tree a block store opens with.
pub(super) struct OpenedCommitmentsTree<N: Network> {
    /// The tree.
    pub(super) tree: CommitmentsTree<N>,
    /// `false` if the tree lacks blocks the store holds.
    pub(super) complete: bool,
}

/// Returns the record commitments tree of a store whose latest block is at `latest_height`.
///
/// The tree is rebuilt from the leaf map up to the watermark. If the watermark does not match the
/// blocks, or the rebuilt tree does not match its stored root, the maps are cleared and rebuilt. If
/// the maps lack blocks, they are built for them, in resumable chunks, and the leaves are then checked
/// against the number of record commitments in the store. A store that is not `writable` does none
/// of this, and gets the tree its maps hold.
pub(super) fn open_commitments_tree<N: Network, B: BlockStorage<N>>(
    storage: &B,
    latest_height: Option<u32>,
    anchor_height: Option<u32>,
    writable: bool,
) -> Result<OpenedCommitmentsTree<N>> {
    let empty = || -> Result<CommitmentsTree<N>> { N::merkle_tree_bhp(&[]) };
    let mut watermark = get_commitments_watermark(storage)?;
    // A watermark that does not match the blocks cannot be trusted: its maps may hold other blocks.
    if let Some(found) = watermark
        && !watermark_matches_blocks(storage, &found, latest_height)?
    {
        if !writable {
            return Ok(OpenedCommitmentsTree { tree: empty()?, complete: false });
        }
        warn!("The record commitments tree's maps do not match the blocks; rebuilding them");
        clear_commitments_maps(storage)?;
        watermark = None;
    }
    let mut tree = match watermark {
        Some(found) => match load_commitments_tree(storage, &found) {
            Ok(tree) => tree,
            Err(error) if writable => {
                warn!("Failed to load the record commitments tree ({error}); rebuilding its maps");
                clear_commitments_maps(storage)?;
                watermark = None;
                empty()?
            }
            Err(error) => return Err(error),
        },
        None => empty()?,
    };

    let Some(latest_height) = latest_height else {
        return Ok(OpenedCommitmentsTree { tree, complete: true });
    };
    let next_height = watermark.map_or(0, |found| found.height + 1);
    if next_height > latest_height {
        return Ok(OpenedCommitmentsTree { tree, complete: true });
    }
    if !writable {
        return Ok(OpenedCommitmentsTree { tree, complete: false });
    }
    backfill_commitments_tree(
        storage,
        &mut tree,
        next_height..=latest_height,
        anchor_height,
        COMMITMENTS_BACKFILL_CHUNK_HEIGHTS,
    )?;
    check_commitments_tree_size(storage, &tree)?;
    Ok(OpenedCommitmentsTree { tree, complete: true })
}

/// Returns `true` if the block at the watermark's height is the watermark's block, holding its leaves.
fn watermark_matches_blocks<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: &CommitmentsWatermark<N>,
    latest_height: Option<u32>,
) -> Result<bool> {
    if latest_height.is_none_or(|latest_height| watermark.height > latest_height) {
        return Ok(false);
    }
    if storage.get_block_hash(watermark.height)? != Some(watermark.block_hash) {
        return Ok(false);
    }
    Ok(storage.commitment_count_map().get_confirmed(&watermark.height)?.is_some_and(|count| *count == watermark.leaves))
}

/// Builds the tree from the leaf map up to `watermark`, a chunk of leaves at a time, and checks its root
/// against the stored one, if the watermark's height has one.
fn load_commitments_tree<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: &CommitmentsWatermark<N>,
) -> Result<CommitmentsTree<N>> {
    let timer = Instant::now();
    let mut tree: CommitmentsTree<N> = N::merkle_tree_bhp(&[])?;
    let mut start = 0;
    while start < watermark.leaves {
        let end = watermark.leaves.min(start + COMMITMENTS_LOAD_CHUNK_LEAVES);
        let leaves = cfg_into_iter!(start..end)
            .map(|index| match storage.commitment_leaf_map().get_confirmed(&leaf_key(index)?)? {
                Some(commitment) => Ok(commitment.to_bits_le()),
                None => bail!("The record commitments tree's leaf {index} is missing"),
            })
            .collect::<Result<Vec<_>>>()?;
        tree.append(&leaves)?;
        start = end;
    }
    if let Some(root) = storage.commitments_root_map().get_confirmed(&watermark.height)? {
        ensure!(
            *tree.root() == *root,
            "The record commitments tree's root {} does not match the root {} stored for block {}",
            tree.root(),
            *root,
            watermark.height
        );
    }
    debug!(
        "Loaded the record commitments tree of {} leaves in {:.1} s",
        watermark.leaves,
        timer.elapsed().as_secs_f64()
    );
    Ok(tree)
}

/// Removes every entry of the maps, then the watermark. An interrupted run leaves the watermark, which
/// still does not match, so the next start clears again.
fn clear_commitments_maps<N: Network, B: BlockStorage<N>>(storage: &B) -> Result<()> {
    macro_rules! clear {
        ($map:expr) => {{
            let keys = $map.keys_confirmed().map(|key| key.into_owned()).collect::<Vec<_>>();
            for chunk in keys.chunks(COMMITMENTS_CLEAR_CHUNK) {
                atomic_batch_scope!(storage, {
                    for key in chunk {
                        $map.remove(key)?;
                    }
                    Ok(())
                })?;
            }
        }};
    }
    // The reverse root map first: a root in it is an anchor.
    clear!(storage.reverse_commitments_root_map());
    clear!(storage.commitments_root_map());
    clear!(storage.commitment_count_map());
    clear!(storage.commitment_leaf_map());
    atomic_batch_scope!(storage, { set_commitments_watermark::<N, B>(storage, None) })
}

/// Builds the maps for the blocks at `heights`, which follow the blocks `tree` holds, and appends their
/// leaves to `tree`. Each chunk of `chunk_heights` heights is one batch that also advances the watermark,
/// so an interrupted run resumes after the last chunk it wrote.
///
/// Below `anchor_height`, the leaves of a whole chunk are appended at once. From it on, each block's are
/// appended alone, to get the root after it.
pub(super) fn backfill_commitments_tree<N: Network, B: BlockStorage<N>>(
    storage: &B,
    tree: &mut CommitmentsTree<N>,
    heights: RangeInclusive<u32>,
    anchor_height: Option<u32>,
    chunk_heights: u32,
) -> Result<()> {
    let (start, end) = heights.into_inner();
    if start > end {
        return Ok(());
    }
    ensure!(chunk_heights > 0, "The chunk of the record commitments tree's startup pass is empty");
    let total = u64::from(end - start) + 1;
    info!("Building the record commitments tree for {total} blocks from block {start}");
    let timer = Instant::now();
    let report_every = (total / 100).max(u64::from(COMMITMENTS_BACKFILL_CHUNK_HEIGHTS));
    let mut next_report = report_every;

    let mut chunk_start = start;
    loop {
        let chunk_end = end.min(chunk_start.saturating_add(chunk_heights - 1));
        let blocks = cfg_into_iter!(chunk_start..=chunk_end)
            .map(|height| read_block_commitments(storage, height))
            .collect::<Result<Vec<_>>>()?;

        // Append the leaves, and record the count and, for an anchor, the root after each block.
        let leaves_before = u64::try_from(tree.number_of_leaves())?;
        let mut leaves = leaves_before;
        let mut pending = Vec::new();
        let mut entries = Vec::with_capacity(blocks.len());
        for (height, (_, commitments)) in (chunk_start..=chunk_end).zip_eq(&blocks) {
            leaves += u64::try_from(commitments.len())?;
            pending.extend(commitments.iter().map(|commitment| commitment.to_bits_le()));
            let anchor = match anchor_height {
                Some(anchor_height) if height >= anchor_height => {
                    tree.append(&pending)?;
                    pending.clear();
                    Some((*tree.root(), !commitments.is_empty() || height == anchor_height))
                }
                _ => None,
            };
            entries.push((height, leaves, anchor));
        }
        tree.append(&pending)?;
        drop(pending);

        let Some((block_hash, _)) = blocks.last() else {
            bail!("The startup pass read no block from {chunk_start} to {chunk_end}");
        };
        let watermark = CommitmentsWatermark { height: chunk_end, block_hash: *block_hash, leaves };
        atomic_batch_scope!(storage, {
            let commitments = blocks.iter().flat_map(|(_, commitments)| commitments);
            for (index, commitment) in (leaves_before..).zip(commitments) {
                storage.commitment_leaf_map().insert(leaf_key(index)?, *commitment)?;
            }
            for (height, leaves, anchor) in &entries {
                write_height(storage, *height, *leaves, *anchor)?;
            }
            set_commitments_watermark(storage, Some(watermark))
        })?;

        let done = u64::from(chunk_end - start) + 1;
        if done >= next_report && done < total {
            let rate = done as f64 / timer.elapsed().as_secs_f64().max(f64::EPSILON);
            let percent = 100.0 * done as f64 / total as f64;
            let remaining = (total - done) as f64 / rate;
            info!("Read {done} of {total} blocks ({percent:.0}%), {rate:.0} blocks/s, about {remaining:.0} s left");
            next_report = done + report_every;
        }
        if chunk_end == end {
            break;
        }
        chunk_start = chunk_end + 1;
    }
    info!(
        "Built the record commitments tree of {} leaves up to block {end} in {:.1} s",
        tree.number_of_leaves(),
        timer.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Checks that the tree has one leaf per record commitment in the store. On a mismatch, clears the maps,
/// so that the next start builds them again and fails again, instead of using them.
fn check_commitments_tree_size<N: Network, B: BlockStorage<N>>(storage: &B, tree: &CommitmentsTree<N>) -> Result<()> {
    let num_commitments = storage.transition_store().num_commitments();
    if tree.number_of_leaves() != num_commitments {
        clear_commitments_maps(storage)?;
        bail!(
            "The record commitments tree has {} leaves, but the store holds {num_commitments} record commitments: \
             the block store is inconsistent. Resync the store.",
            tree.number_of_leaves()
        );
    }
    Ok(())
}
