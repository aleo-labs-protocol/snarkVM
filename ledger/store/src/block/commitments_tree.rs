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

//! The record commitments tree: its maps, what a block writes to them and removes from them, and the steps
//! that build them for the blocks a store holds without them.
//!
//! The leaves are the record commitments of every block, in the order of `Block::commitments`, block
//! by block from genesis. The maps hold every block up to the watermark, and are trusted only with one:
//! - the leaf map, `leaf index -> commitment`, from which the tree is rebuilt, and the reverse leaf map,
//!   `commitment -> leaf index`, from which a commitment's path is found;
//! - the count map, `height -> number of leaves after the block`, for every height;
//! - the root map, `height -> root after the block`, and the reverse root map, `root -> first height
//!   after which it is the root`, for the heights from the anchor height on. A root in the reverse map
//!   is an anchor.
//!
//! A commitment that occurs more than once maps to its first leaf in the reverse leaf map. The entry is
//! then the same whether inserts or the steps wrote it, and stays when a block that holds a later leaf of
//! the commitment is removed. The VM and block verification reject a repeated commitment, but the store
//! does not check for one.
//!
//! # States
//!
//! A `BlockStore` holds the record commitments tree in one of two states, in `Trees::commitments`:
//!
//! ```text
//!   open: the maps reach the latest block         open: the maps end below the latest block, are
//!   and are checked, and the tree rebuilt         not checked, are being cleared, or do not match
//!   from them matches                             the blocks
//!                     |                                            |
//!                     v                                            v
//!               +-----------+   advance_commitments_tree:   +-----------+
//!               |   ready   | <---------------------------- |  behind   |
//!               +-----------+   the maps reach the latest   +-----------+
//!                 insert,       block, and the size check      insert, remove,
//!                 remove        passes                         advance_commitments_tree
//! ```
//!
//! - *Behind* (`None`): the maps end at the watermark, below the latest block, or reach it and are not
//!   checked, or hold the leftovers of a clear and no watermark. There is no tree in memory, and every
//!   read of the tree or its maps fails. An insert writes nothing to the maps. A removal of a block at or
//!   below the watermark rolls the maps and the watermark back in the block's batch; a removal above it
//!   changes nothing in the maps.
//! - *Ready* (`Some`): the maps reach the latest block and are checked, and the tree in memory matches
//!   them. An insert appends the block to the tree and writes its entries and the watermark in the
//!   block's batch; a removal removes them in the same way. An insert fails, and changes nothing, if the
//!   block's header has a commitments root other than the tree's root after the block, or if the block is at
//!   the inclusion upgrade height and leaves the tree with another number of leaves than the upgrade leaf
//!   index.
//!
//! A header without a commitments root is not checked, in either state: the store does not decide which
//! heights have one. While the tree is *behind*, a header's commitments root is not checked either.
//!
//! The open reads the watermark, the ends of the maps and the latest header, but no block. It enters
//! *ready* if the watermark is at the latest block, matches it and the anchor height, and is checked, the
//! count map's entry at the inclusion upgrade height is the upgrade leaf index, if the network has one and
//! the maps reach that height, and the tree, loaded from the cache file or rebuilt from the leaf map, matches
//! its stored root and the commitments root in the latest header, if that header has one; a store without
//! blocks or entries is *ready* too. Otherwise it enters *behind*. If the watermark or the count does not
//! match, or the tree fails to rebuild or to match, the open first removes the watermark, so that the steps
//! clear the maps and build them again. A failed read of the latest header or of the count says nothing about
//! the maps: the open then fails, and writes nothing. A secondary instance writes nothing, and its steps fail:
//! it is *ready* only if it opens over checked maps that reach the latest block and whose count matches.
//!
//! A stored watermark that does not parse, of another length, as one without the byte of the mark, or
//! with a mark that is neither 0 nor 1, says nothing about the maps. It is no error of the open: the open removes it as a watermark that
//! does not match, and enters *behind*. On a secondary instance it stays, and every read of the stored
//! watermark takes it for none.
//!
//! A secondary instance that is *ready* keeps the tree of its open. After `catch_up_with_primary`,
//! `current_commitments_root` still returns the root from the open, while the reads of the maps return
//! the primary's newer entries. The block tree has the same limit.
//!
//! The open takes the latest block from the block tree, which a store may load from a cache file. A
//! cache file of an earlier height gives a block tree that ends below the stored blocks. If the watermark
//! is above that tree, and storage holds the watermark's block, the maps are not at fault: the open then
//! writes nothing, neither the watermark nor its mark, and enters *behind*. The next open, with the block
//! tree of the stored blocks, judges the same maps.
//!
//! Only [`BlockStore::advance_commitments_tree`] moves the tree from *behind* to *ready*, and nothing
//! moves it back while the store is open. Each call is one step: it clears a chunk of leftover entries,
//! rebuilds its own tree from the leaf map, or reads a chunk of blocks after the watermark and writes
//! their entries and the new watermark. When the step's tree first reaches the latest block, the step
//! checks its leaf count against the record commitments in the store, and marks its tree checked, in
//! memory. A checked tree stays checked while later chunks extend it, and loses the mark when it is
//! rebuilt or rolled back. A step installs a checked tree that is at the latest block, unless that
//! block's header has a commitments root other than the tree's root: the step then fails as after a
//! failed size check. The headers of the blocks below, stored while the tree was *behind*, are not
//! compared. The step fails in the same way if the count map's entry at the inclusion upgrade height is not
//! the upgrade leaf index.
//!
//! # The checked mark
//!
//! The stored watermark says whether its maps are *checked*. Each write of the watermark sets the mark
//! by one rule:
//! - a chunk of the steps writes the watermark without the mark;
//! - the step that installs its tree first sets the mark of the stored watermark, in the same hold of
//!   the trees' write lock, and only if the stored watermark is the one its tree was built to;
//! - an insert into a *ready* tree writes the watermark with the mark. The first insert into a store
//!   without blocks does too: its tree is *ready* from the open, and holds exactly the leaves inserts add;
//! - a removal keeps the mark of the watermark it rolls back. A removal of every block removes the
//!   watermark;
//! - the open of a store that can write removes the mark of a checked watermark below the latest block:
//!   the blocks above it were stored without their entries;
//! - a failed size check, a watermark that does not match or does not parse, a tree that fails to
//!   rebuild, a latest header with another commitments root, and a count at the inclusion upgrade height
//!   other than the upgrade leaf index remove the watermark, and a clear writes none.
//!
//! So, in a store that can write, the watermark of a *ready* tree is checked, and the watermark of a
//! tree that is *behind* is not: a removal leaves a checked watermark only on a *ready* tree. A store
//! that closes after the steps' last chunk and before they install their tree opens *behind*: its next
//! step rebuilds its tree from the leaf map, runs the size check, and installs the tree, without clearing
//! the maps.
//!
//! # The upgrade leaf index
//!
//! From `ConsensusVersion::V25` on, a public input of the inclusion circuit is the upgrade leaf index: the
//! number of leaves after the block at `N::INCLUSION_UPGRADE_HEIGHT()`. A `credits.aleo` record at a lower
//! leaf index can only be spent by `credits.aleo/upgrade`. The verifier reads the index from the count map,
//! so nodes whose count maps differ at that height accept different transactions.
//!
//! `UPGRADE_LEAF_INDEXES` holds the index of `MainnetV0` and of `TestnetV0`, each at the inclusion upgrade
//! height of the network's production consensus heights. A store of such a network compares its count at
//! that height with the index before a tree that covers the height is *ready*:
//! - in the step that installs its tree. If the two differ, the step fails with
//!   [`CommitmentsTreeError::UpgradeLeafIndexMismatch`], as after a failed size check, and so does every later
//!   build that counts the same;
//! - in an insert of the block at that height into a *ready* tree, which fails with the same error and changes
//!   nothing;
//! - in the open over a checked watermark at the latest block. The mark does not say that the maps were
//!   compared with this index: a build with another index, or without one, may have set it. If the two differ,
//!   the open logs both and removes the watermark, as for a watermark that does not match. It returns no error:
//!   the store is *behind*, and its steps build the maps again and compare the new count.
//!
//! A count map without an entry at that height fails the comparison of the step and of the open in the same way,
//! but the step's error is then not a [`CommitmentsTreeError`].
//!
//! A secondary instance compares at its open too. It logs a mismatch, writes nothing and enters *behind*. It
//! stays so until it is opened again after its primary has built the maps again. It does not compare a count
//! that it reads after `catch_up_with_primary`: one that opens *ready* below the inclusion upgrade height
//! compares nothing. A network with another inclusion upgrade height, as one with the consensus heights of a
//! test or a development network, has no index, and its stores compare nothing.
//!
//! # The cache file
//!
//! A rebuild from the leaf map hashes every leaf and node of the tree again. To save that at the next
//! open, [`BlockStore::cache_commitments_tree`] writes a *ready* tree to the file `commitments_tree` in
//! the ledger directory, beside the block tree's cache file and independent of it. No other call writes
//! the file: [`BlockStore::cache_block_tree`], which a running node calls for a checkpoint or a backup,
//! writes the block tree's file alone. A ledger calls both when it is dropped, and a failure of one does
//! not stop the other. Only a store over RocksDB storage, built with the `rocks` feature, keeps the
//! file. A store over other storage, and a secondary instance, neither read, write nor remove it. The
//! file holds, in this order:
//! - the prefix `aleo.commitments_tree.01`, which names the format;
//! - the watermark the tree was at: the little-endian height, the byte form of the block hash, and the
//!   little-endian number of leaves;
//! - the tree's nodes, as the `bincode` form of its `MerkleTreeState`;
//! - the checksum of everything between the prefix and itself: its BLAKE2b digest of 32 bytes,
//!   personalized for this file.
//!
//! The file is never trusted. The open that makes the tree *ready* loads the tree from the file instead of
//! the leaf map only if all of these hold, and rebuilds it from the leaf map if any does not:
//! - the prefix matches;
//! - the watermark in the file is the stored watermark: the same height, block hash and number of leaves;
//! - the file has the length of a file for that number of leaves;
//! - the tree's nodes decode, and the checksum matches;
//! - the nodes are a tree of the stored number of leaves whose root follows from its top node;
//! - the tree's root is the root stored for the watermark's height, if that height has one, and the
//!   commitments root in the latest header, if that header has one;
//! - for the last leaf and 16 more, evenly spaced from the first, the leaf map's commitment is the tree's
//!   leaf, and the tree's path for it leads to the tree's root.
//!
//! These checks do not hash the tree again, so they do not prove that every node matches the leaf map.
//! Below the anchor height no root is stored, and a file with a valid checksum and the stored watermark
//! whose tree differs from the leaf map only in leaves outside the sample passes them. The checksum has no
//! key, so it finds a file that was damaged or cut short, and not one that was written with other content.
//! For the same reason, a load from the file does not find a leaf of the leaf map outside the sample that
//! changed since the tree was built, with or without a stored root. A rebuild finds it where a root is
//! stored, and the tree goes from file to file for as long as the store stops with a write of the file.
//!
//! A store writes the file only while its trees hold the stored blocks up to the stored watermark, and no
//! others: the tip of its block tree is at the watermark's height, with the leaf of the watermark's block,
//! the root of its block tree is the state root that storage holds for that height, and its tree has the
//! watermark's number of leaves. The state root covers every block of the block tree. The tip leaf alone
//! does not: an insert does not compare the previous hash of its block, so, while a batch is open, the
//! trees can hold another block below a tip that matches. The file then holds the tree that the store's
//! inserts and removals built for exactly the stored blocks up to the watermark. That is the tree of the
//! leaf map, unless the tree in memory and the maps differed before the write: the writer does not compare
//! them.
//!
//! A file that fails a check is no error of the open. An open that reaches the record commitments tree
//! removes the file, whether it loaded the tree from it or not: a store that stops without writing a file
//! then has none at its next open. An open that fails earlier leaves the file in place: if the storage
//! does not open, if the block tree ends above the stored blocks, or if the pruning of authorities fails.
//! A file that is left is loaded only by an open whose stored watermark is the file's, as any file is.
//!
//! The file is written without the trees' lock, and in place: a write that is interrupted leaves a file
//! that fails the checks. The open reads the file once, through the checksum, into the tree's nodes, so
//! it holds no second copy of the file. It compares the watermark and the length before it reads the
//! nodes, so a file from another state of the store, or of another length, costs one read.
//!
//! A tree without leaves is neither written nor loaded: its rebuild hashes nothing, and a file for it
//! has no leaf to check against the leaf map. The tree the steps build while the tree is *behind* is not
//! cached.
//!
//! # Locks
//!
//! - `BlockStore::trees` guards the block tree, the state, and `Trees::removal_epoch`. An insert, the
//!   commit of a deferred block and a removal hold its write lock across the block's batch. A step holds
//!   it to write a chunk, to install its tree, and to remove the watermark after its tree failed to
//!   rebuild, and checks first that no removal ran since it read: a removal between the reading and the
//!   writing of a step makes the step write nothing.
//! - `BlockStore::prepared_roots` guards a block stored by `insert_deferring_block_tree` and not yet
//!   committed. A step installs its tree only while no such block waits, because that block was stored
//!   without entries in the maps.
//! - `BlockStore::commitments_step` lets one step run at a time; a second caller waits. It holds the
//!   tree the steps build, from one step to the next.
//!
//! While a step holds `prepared_roots` and the trees' read lock, the stored blocks are exactly the blocks
//! of the block tree: the writers above hold the write lock, and a deferred block, which storage may
//! hold before its commit, waits in `prepared_roots`. There the size check takes a point-in-time view of
//! the record commitments, [`BlockStorage::record_commitments_counter`], and counts the view outside the
//! locks. A count over all records can take longer than a block interval, and blocks inserted during it do
//! not change it.
//!
//! A step takes the locks in the order `commitments_step`, `prepared_roots`, `trees`, as an insert and a removal
//! take the last two. It writes outside the store's atomic batch, with
//! [`BlockStorage::write_commitments_outside_batch`]: the VM keeps a block's batch open or paused across
//! calls that hold none of these locks, and a batch opened from the step's thread then would join that
//! block's batch, or be discarded with it.

use super::*;

#[cfg(feature = "rocks")]
use console::network::MerkleTreeState;
use console::program::COMMITMENTS_DEPTH;

use std::{collections::HashSet, path::Path, time::Instant};
use tracing::warn;

/// The number of leaves read from the leaf map per append when a tree is rebuilt from it.
const COMMITMENTS_LOAD_CHUNK_LEAVES: u64 = 1 << 18;

/// The number of leaves the open and the steps read per append. Unit tests use a small chunk, so several
/// chunks fit in a short chain.
const COMMITMENTS_OPEN_LOAD_CHUNK_LEAVES: u64 = if cfg!(test) { 8 } else { COMMITMENTS_LOAD_CHUNK_LEAVES };

/// The number of entries one step removes from the maps while they are cleared. Unit tests use a small
/// chunk, so a clear takes several steps.
const COMMITMENTS_CLEAR_CHUNK: usize = if cfg!(test) { 7 } else { 100_000 };

/// The prefix of the cache file of the record commitments tree, which names its format. A file with
/// another prefix is not loaded, so the trailing digits change whenever the format does.
#[cfg(feature = "rocks")]
const COMMITMENTS_TREE_CACHE_PREFIX: &[u8; 24] = b"aleo.commitments_tree.01";

/// The personalization of the checksum of the cache file, which no other use of the hash shares.
#[cfg(feature = "rocks")]
const COMMITMENTS_TREE_CACHE_PERSONAL: &[u8; 16] = b"commitments_tree";

/// The number of leaves, besides the last, at which a tree loaded from the cache file is checked against
/// the leaf map.
#[cfg(feature = "rocks")]
const COMMITMENTS_CACHE_SAMPLED_LEAVES: u64 = 16;

/// The size of the buffer through which the cache file is written and read. Unit tests use a small
/// buffer, so the checksum of a small tree covers several writes and reads.
#[cfg(feature = "rocks")]
const COMMITMENTS_CACHE_BUFFER: usize = if cfg!(test) { 96 } else { 1 << 20 };

#[cfg(test)]
thread_local! {
    /// The number of trees this thread loaded from the cache file, and the number it rebuilt from the
    /// leaf map.
    static COMMITMENTS_TREE_LOADS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// The error of a read of the record commitments tree or its maps while the tree is behind.
const COMMITMENTS_TREE_BEHIND: &str =
    "The record commitments tree is still being built: its maps do not reach the latest block yet";

/// The error of a read of the record commitments tree, or of the comparison of its count at the inclusion
/// upgrade height with the upgrade leaf index. Each cause that a caller can act on has its own variant, and
/// every other failure is [`Self::Other`].
#[derive(Debug)]
pub enum CommitmentsTreeError<N: Network> {
    /// The tree is behind: its maps do not reach the latest block yet. The read succeeds once the tree is
    /// ready.
    Behind,
    /// The current root of the tree, `root`, is not an anchor. The roots from the block at `anchor_height` on
    /// are anchors, and no root is one if that height is `None`.
    RootNotAnchor { root: CommitmentsRoot<N>, anchor_height: Option<u32> },
    /// No block holds `commitment`.
    CommitmentNotFound { commitment: Field<N> },
    /// The request has `found` commitments, more than `max`.
    TooManyCommitments { max: usize, found: usize },
    /// The store holds no block at `height`, the inclusion upgrade height, so it has no count of the record
    /// commitments up to that block.
    NoBlockAtUpgradeHeight { height: u32 },
    /// The store counts `found` record commitments in the blocks up to `height`, the inclusion upgrade height,
    /// and the upgrade leaf index of the network is `expected`. No read returns it.
    /// [`BlockStore::advance_commitments_tree`] returns it from the step that is to make the tree ready, and an
    /// insert into a ready tree returns it for the block at `height`: each as an `anyhow::Error`, from which
    /// `downcast_ref` returns it, also under added context. The open of a store does not return it, but logs
    /// it and leaves the tree behind.
    UpgradeLeafIndexMismatch { height: u32, expected: u32, found: u64 },
    /// The read failed for another reason, such as a failed read of the storage, or a height that is not the
    /// next one. The variant has the text and the source of its inner error.
    Other(anyhow::Error),
}

impl<N: Network> CommitmentsTreeError<N> {
    /// Returns the error as an `anyhow::Error`. [`Self::Other`] gives its inner error. Every other variant
    /// keeps its type, so that `downcast_ref::<CommitmentsTreeError<N>>()` returns it.
    ///
    /// The `?` operator in a function that returns `anyhow::Result` does not call this function: it keeps
    /// [`Self::Other`] around the inner error, and `downcast_ref` then finds no type of that error.
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Other(error) => error,
            _ => anyhow::Error::new(self),
        }
    }
}

impl<N: Network> Display for CommitmentsTreeError<N> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Self::Behind => write!(f, "{COMMITMENTS_TREE_BEHIND}"),
            Self::RootNotAnchor { root, anchor_height: Some(height) } => {
                write!(f, "The record commitments root '{root}' is not an anchor: roots are from block {height} on")
            }
            Self::RootNotAnchor { root, anchor_height: None } => {
                write!(f, "The record commitments root '{root}' is not an anchor: no root is yet")
            }
            Self::CommitmentNotFound { commitment } => write!(f, "Commitment '{commitment}' does not exist"),
            Self::TooManyCommitments { max, found } => {
                write!(f, "Too many commitments provided: expected at most {max}, got {found}")
            }
            Self::NoBlockAtUpgradeHeight { height } => write!(
                f,
                "The block store holds no record commitment count for block {height}, the inclusion upgrade height"
            ),
            Self::UpgradeLeafIndexMismatch { height, expected, found } => write!(
                f,
                "The block store counts {found} record commitments up to block {height}, the inclusion upgrade \
                 height, but the upgrade leaf index of the network is {expected}"
            ),
            Self::Other(error) => Display::fmt(error, f),
        }
    }
}

impl<N: Network> std::error::Error for CommitmentsTreeError<N> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Other(error) => error.source(),
            _ => None,
        }
    }
}

impl<N: Network> From<anyhow::Error> for CommitmentsTreeError<N> {
    fn from(error: anyhow::Error) -> Self {
        Self::Other(error)
    }
}

/// Returns the first height whose record commitments root is an anchor, or `None` if no root is an anchor.
///
/// It is the height below `ConsensusVersion::V25`, whose blocks are the first with the root in their
/// header: a transaction of the first such block proves against the root after the block below. Without
/// an anchor height, the tree, the leaf map and the count map are kept regardless; only the root maps stay
/// empty.
pub fn commitments_anchor_height<N: Network>() -> Result<Option<u32>> {
    Ok(anchor_height_below(N::CONSENSUS_HEIGHT(ConsensusVersion::V25)?))
}

/// Returns the anchor height for a consensus version that starts at `height`: the height below it, `None`
/// if the version is unscheduled, at `u32::MAX`, and genesis if it starts at genesis, which has no block
/// below.
fn anchor_height_below(height: u32) -> Option<u32> {
    match height {
        u32::MAX => None,
        height => Some(height.saturating_sub(1)),
    }
}

/// The upgrade leaf index of a network: the number of leaves of its record commitments tree after the block at
/// `height`, its inclusion upgrade height. See "The upgrade leaf index" in the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UpgradeLeafIndex {
    /// The inclusion upgrade height the index belongs to.
    pub(super) height: u32,
    /// The number of record commitments in the blocks `0..=height`. The inclusion circuit takes it as a `u32`.
    pub(super) leaves: u32,
}

impl UpgradeLeafIndex {
    /// Fails with [`CommitmentsTreeError::UpgradeLeafIndexMismatch`] if `leaves`, the number of leaves of the
    /// record commitments tree after the block at the inclusion upgrade height, is not the index.
    fn check<N: Network>(&self, leaves: u64) -> Result<(), CommitmentsTreeError<N>> {
        if leaves != u64::from(self.leaves) {
            return Err(CommitmentsTreeError::UpgradeLeafIndexMismatch {
                height: self.height,
                expected: self.leaves,
                found: leaves,
            });
        }
        Ok(())
    }
}

/// The upgrade leaf index of each network that has one, by network ID, at the inclusion upgrade height of
/// the network's production consensus heights.
const UPGRADE_LEAF_INDEXES: [(u16, UpgradeLeafIndex); 2] = [
    (MainnetV0::ID, UpgradeLeafIndex { height: 9_430_000, leaves: 15_664_179 }),
    (TestnetV0::ID, UpgradeLeafIndex { height: 9_173_000, leaves: 631_796 }),
];

/// Returns the upgrade leaf index of the network with the ID `network_id` whose inclusion upgrade height is
/// `upgrade_height`, or `None` if [`UPGRADE_LEAF_INDEXES`] holds none for the two. With other consensus heights
/// than its production ones, as in a test or a development network, a network has no index.
pub(super) fn find_upgrade_leaf_index(network_id: u16, upgrade_height: u32) -> Option<UpgradeLeafIndex> {
    UPGRADE_LEAF_INDEXES
        .into_iter()
        .find_map(|(id, index)| (id == network_id && index.height == upgrade_height).then_some(index))
}

/// Compares the count map's entry at the inclusion upgrade height with `index`, the upgrade leaf index of the
/// network. The maps hold the blocks up to `height`, or none if it is `None`.
///
/// Returns why the two differ: [`CommitmentsTreeError::UpgradeLeafIndexMismatch`], or
/// [`CommitmentsTreeError::Other`] if the map has no entry at that height. Returns `None` if they are equal, if
/// the maps end below that height, and without an index. Fails only if the read fails, which says nothing about
/// the maps.
fn find_upgrade_leaf_index_mismatch<N: Network, B: BlockStorage<N>>(
    storage: &B,
    index: Option<UpgradeLeafIndex>,
    height: Option<u32>,
) -> Result<Option<CommitmentsTreeError<N>>> {
    let Some(index) = index.filter(|index| height >= Some(index.height)) else {
        return Ok(None);
    };
    Ok(match storage.commitment_count_map().get_confirmed(&index.height)? {
        Some(leaves) => index.check(*leaves).err(),
        None => Some(CommitmentsTreeError::Other(anyhow!(
            "The record commitments tree has no leaf count for block {}, the inclusion upgrade height, but the \
             upgrade leaf index of the network is {}",
            index.height,
            index.leaves
        ))),
    })
}

/// How storing a block changes the maps of the record commitments tree, besides adding the block's
/// record commitments as leaves. `BlockStore` computes it from its in-memory tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentsTreeUpdate<N: Network> {
    /// The number of leaves before the block.
    pub leaves_before: u64,
    /// The root after the block, if it is an anchor.
    pub anchor: Option<CommitmentsRoot<N>>,
    /// Whether the block is the first after which `anchor` is the root. Only then does the reverse
    /// root map point the root at the block.
    pub first_height_of_anchor: bool,
}

/// How far [`BlockStore::advance_commitments_tree`] has built the record commitments tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentsTreeProgress {
    /// `true` if the tree is ready: its maps reach the latest block, and the tree in memory matches them.
    pub ready: bool,
    /// The height of the latest block the maps hold, or `None` if they hold none.
    pub watermark_height: Option<u32>,
    /// The height of the latest block in the store, or `None` if it holds none.
    pub tip_height: Option<u32>,
}

/// Entries of the record commitments tree's maps and its watermark, which
/// [`BlockStorage::write_commitments_outside_batch`] writes at once. Each entry writes its value, or
/// removes its key if the value is `None`.
pub struct CommitmentsMapsWrite<N: Network> {
    /// The leaf map's entries.
    pub(crate) leaves: Vec<(u64, Option<Field<N>>)>,
    /// The reverse leaf map's entries.
    pub(crate) leaf_indexes: Vec<(Field<N>, Option<u64>)>,
    /// The count map's entries.
    pub(crate) counts: Vec<(u32, Option<u64>)>,
    /// The root map's entries.
    pub(crate) roots: Vec<(u32, Option<CommitmentsRoot<N>>)>,
    /// The reverse root map's entries.
    pub(crate) first_heights: Vec<(CommitmentsRoot<N>, Option<u32>)>,
    /// The watermark's bytes, `Some(None)` to remove it, or `None` to leave it.
    pub(crate) watermark: Option<Option<Vec<u8>>>,
}

impl<N: Network> Default for CommitmentsMapsWrite<N> {
    fn default() -> Self {
        Self {
            leaves: Vec::new(),
            leaf_indexes: Vec::new(),
            counts: Vec::new(),
            roots: Vec::new(),
            first_heights: Vec::new(),
            watermark: None,
        }
    }
}

/// How far the maps reach: they hold every block up to `height`, whose hash is `block_hash`, and
/// `leaves` leaves. Stored under [`BlockMetadataKey::CommitmentsTree`] as the little-endian `height`, the
/// byte form of `block_hash`, the little-endian `leaves`, and one byte, 1 if `size_checked` and 0 if
/// not. Any other stored value does not parse, and is no watermark: see [`get_commitments_watermark`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CommitmentsWatermark<N: Network> {
    pub(super) height: u32,
    pub(super) block_hash: N::BlockHash,
    pub(super) leaves: u64,
    /// Whether the maps are checked. See "The checked mark" in the module documentation.
    pub(super) size_checked: bool,
}

impl<N: Network> CommitmentsWatermark<N> {
    /// Returns the stored form of the watermark.
    fn to_bytes(self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write_unmarked(&mut bytes)?;
        self.size_checked.write_le(&mut bytes)?;
        Ok(bytes)
    }

    /// Writes the stored form of the watermark without the checked mark: the little-endian `height`, the
    /// byte form of `block_hash`, and the little-endian `leaves`.
    fn write_unmarked<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.height.write_le(&mut writer)?;
        self.block_hash.write_le(&mut writer)?;
        self.leaves.write_le(&mut writer)
    }

    /// Reads what [`Self::write_unmarked`] writes, as a watermark that is not checked.
    fn read_unmarked<R: Read>(mut reader: R) -> IoResult<Self> {
        let height = u32::read_le(&mut reader)?;
        let block_hash = N::BlockHash::read_le(&mut reader)?;
        let leaves = u64::read_le(&mut reader)?;
        Ok(Self { height, block_hash, leaves, size_checked: false })
    }
}

/// Returns the committed watermark, or `None` if the maps hold no block.
///
/// A stored value that does not parse is no watermark either, as it says nothing about the maps. The
/// open of a store that can write removes such a value, see [`open_commitments_tree`]. On a secondary
/// instance it stays.
pub(super) fn get_commitments_watermark<N: Network, B: BlockStorage<N>>(
    storage: &B,
) -> Result<Option<CommitmentsWatermark<N>>> {
    Ok(read_stored_watermark(storage)?.and_then(Result::ok))
}

/// Returns the stored watermark, or `None` if none is stored. The watermark is an error if the stored
/// value does not parse: the error gives the length of the value and what failed, and not its bytes.
fn read_stored_watermark<N: Network, B: BlockStorage<N>>(
    storage: &B,
) -> Result<Option<Result<CommitmentsWatermark<N>>>> {
    let Some(bytes) = storage.block_metadata_map().get_confirmed(&BlockMetadataKey::CommitmentsTree)? else {
        return Ok(None);
    };
    Ok(Some(parse_commitments_watermark(&bytes).map_err(|error| anyhow!("{} bytes: {error}", bytes.len()))))
}

/// Returns the watermark that `bytes`, a stored value, holds.
fn parse_commitments_watermark<N: Network>(bytes: &[u8]) -> Result<CommitmentsWatermark<N>> {
    let mut reader = bytes;
    let watermark = CommitmentsWatermark::read_unmarked(&mut reader)?;
    let size_checked = bool::read_le(&mut reader)?;
    ensure!(reader.is_empty(), "{} trailing bytes", reader.len());
    Ok(CommitmentsWatermark { size_checked, ..watermark })
}

/// Sets the watermark, or removes it with `None`. Call it in the batch that writes the maps.
fn set_commitments_watermark<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: Option<CommitmentsWatermark<N>>,
) -> Result<()> {
    match watermark {
        Some(watermark) => {
            storage.block_metadata_map().insert(BlockMetadataKey::CommitmentsTree, watermark.to_bytes()?)
        }
        None => storage.block_metadata_map().remove(&BlockMetadataKey::CommitmentsTree),
    }
}

/// Removes the watermark, so that the maps are not trusted and the steps clear them. Writes outside the
/// atomic batch.
fn remove_commitments_watermark<N: Network, B: BlockStorage<N>>(storage: &B) -> Result<()> {
    storage.write_commitments_outside_batch(CommitmentsMapsWrite { watermark: Some(None), ..Default::default() })
}

/// Stores `watermark`, the stored watermark, with the checked mark `size_checked`. Writes outside the
/// atomic batch.
fn mark_commitments_watermark<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: CommitmentsWatermark<N>,
    size_checked: bool,
) -> Result<()> {
    let marked = CommitmentsWatermark { size_checked, ..watermark };
    storage.write_commitments_outside_batch(CommitmentsMapsWrite {
        watermark: Some(Some(marked.to_bytes()?)),
        ..Default::default()
    })
}

/// Returns the leaves a block with `transactions` adds to the record commitments tree.
pub(super) fn commitment_leaves<N: Network>(transactions: &Transactions<N>) -> Vec<Vec<bool>> {
    transactions.commitments().map(|commitment| commitment.to_bits_le()).collect()
}

/// Fails if `header` has a commitments root other than `root`, the root of the record commitments tree
/// after the header's block. A header without a commitments root passes: the store does not decide which
/// heights have one.
pub(super) fn check_header_commitments_root<N: Network>(header: &Header<N>, root: Field<N>) -> Result<()> {
    let root = CommitmentsRoot::from(root);
    if let Some(header_root) = header.commitments_root() {
        ensure!(
            header_root == root,
            "The commitments root in the header of block {} is not the root of the record commitments tree \
             after the block (found '{header_root}', expected '{root}')",
            header.height()
        );
    }
    Ok(())
}

/// Returns the header of the stored block at `height`.
fn get_header_at<N: Network, B: BlockStorage<N>>(storage: &B, height: u32) -> Result<Header<N>> {
    let Some(block_hash) = storage.get_block_hash(height)? else {
        bail!("Missing block hash for block {height}");
    };
    let Some(header) = storage.get_block_header(&block_hash)? else {
        bail!("Missing header for block {height} ('{block_hash}')");
    };
    Ok(header)
}

/// Returns the leaf map key of the leaf at `index`, or an error if a tree of depth `COMMITMENTS_DEPTH`
/// has no such leaf.
fn leaf_key(index: u64) -> Result<u64> {
    ensure!(index >> COMMITMENTS_DEPTH == 0, "The record commitments tree cannot hold leaf {index}");
    Ok(index)
}

/// Writes the count map entry of the block at `height`, which leaves the tree with `leaves` leaves, and
/// with `anchor`, its root map entry and, if it is the first block with that root, its reverse entry.
fn write_height<N: Network, B: BlockStorage<N>>(
    storage: &B,
    height: u32,
    leaves: u64,
    anchor: Option<(CommitmentsRoot<N>, bool)>,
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
/// the batch that stores the block, which must hold no other block.
///
/// The watermark it writes is checked: `update` comes from a ready tree, whose maps are checked or, in a
/// store without blocks, empty.
pub(super) fn insert_block_commitments<N: Network, B: BlockStorage<N>>(
    storage: &B,
    block: &Block<N>,
    update: &CommitmentsTreeUpdate<N>,
) -> Result<()> {
    let mut leaves = update.leaves_before;
    // The block's commitments given a leaf index in the batch. Those of the blocks below are confirmed.
    let mut indexed = HashSet::with_capacity(block.commitments().count());
    for commitment in block.commitments() {
        let key = leaf_key(leaves)?;
        storage.commitment_leaf_map().insert(key, *commitment)?;
        if indexed.insert(commitment) && !storage.reverse_commitment_leaf_map().contains_key_confirmed(commitment)? {
            storage.reverse_commitment_leaf_map().insert(*commitment, key)?;
        }
        leaves += 1;
    }
    let anchor = update.anchor.map(|root| (root, update.first_height_of_anchor));
    write_height(storage, block.height(), leaves, anchor)?;
    set_commitments_watermark(
        storage,
        Some(CommitmentsWatermark { height: block.height(), block_hash: block.hash(), leaves, size_checked: true }),
    )
}

/// Removes the entries of the block at `height`, which must be the highest block the maps hold, and moves
/// the watermark to the block below, if the maps hold the block: if its height is at or below the
/// committed watermark. Does nothing otherwise, and nothing without a watermark: the maps then hold the
/// leftovers of a clear. Call it in the batch that removes the block, once per block, from the highest.
///
/// The watermark it writes is checked if the committed one is, which is so only while the tree is ready.
///
/// The reverse root map entry goes only if it points at `height`: a block without record commitments
/// repeats the root of the block below, whose entry stays.
pub(super) fn remove_block_commitments<N: Network, B: BlockStorage<N>>(storage: &B, height: u32) -> Result<()> {
    let Some(committed) = get_commitments_watermark::<N, B>(storage)?.filter(|watermark| height <= watermark.height)
    else {
        return Ok(());
    };
    let Some(leaves_after) = storage.commitment_count_map().get_confirmed(&height)?.map(|count| *count) else {
        bail!("Failed to remove block {height}: the record commitments tree has no leaf count for it");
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
            let size_checked = committed.size_checked;
            (Some(CommitmentsWatermark { height: below, block_hash, leaves, size_checked }), leaves)
        }
        None => (None, 0),
    };
    for index in leaves_before..leaves_after {
        let key = leaf_key(index)?;
        let Some(commitment) = storage.commitment_leaf_map().get_confirmed(&key)?.map(|commitment| *commitment) else {
            bail!("Failed to remove block {height}: the record commitments tree has no leaf {index}");
        };
        // The leaf index goes only if it points at this leaf: a repeated commitment keeps its first leaf's.
        if storage.reverse_commitment_leaf_map().get_confirmed(&commitment)?.is_some_and(|first| *first == key) {
            storage.reverse_commitment_leaf_map().remove(&commitment)?;
        }
        storage.commitment_leaf_map().remove(&key)?;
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

/// Returns the leaf index of `commitment`, or `None` if no block holds it. A repeated commitment has the
/// index of its first leaf.
pub(super) fn find_commitment_leaf_index<N: Network, B: BlockStorage<N>>(
    storage: &B,
    commitment: &Field<N>,
) -> Result<Option<u64>> {
    Ok(storage.reverse_commitment_leaf_map().get_confirmed(commitment)?.map(|index| *index))
}

/// Returns the record commitments tree of a store whose latest block is at `latest_height`, or `None` if
/// the tree is behind: if the maps end below the latest block, or their watermark is not checked. Reads
/// no block, only the watermark, the ends of the maps, the latest header, the count at the inclusion upgrade
/// height, and the cache file or the leaf map.
///
/// If the watermark does not match the blocks or the anchor height, or the tree rebuilt from the leaf map
/// does not match its stored root or the commitments root in the latest header, a `writable` store removes
/// the watermark, so that the steps clear the maps and build them again. It does the same if the tree would
/// be ready, but covers the inclusion upgrade height with another count than `upgrade_leaf_index`, or with
/// none. A store that is not `writable` returns `None` in each of these cases, and writes nothing. If the
/// watermark is checked and below the latest block, a `writable` store removes its mark.
///
/// Fails, and writes nothing, if the read of the latest header or of that count fails. A header the storage
/// does not hold counts as one with another commitments root.
///
/// `latest_height` is the tip of the block tree. If the watermark is above it, and storage holds the
/// watermark's block, the block tree is not the tree of the stored blocks, and the open writes nothing.
///
/// A stored watermark that does not parse is no error: a `writable` store removes it, and the tree is
/// behind.
///
/// Removes the cache file, if the store keeps one, whether the tree was loaded from it or not.
pub(super) fn open_commitments_tree<N: Network, B: BlockStorage<N>>(
    storage: &B,
    latest_height: Option<u32>,
    anchor_height: Option<u32>,
    upgrade_leaf_index: Option<UpgradeLeafIndex>,
    writable: bool,
) -> Result<Option<CommitmentsTree<N>>> {
    let cache_path = commitments_tree_cache_path::<N, B>(storage);
    let tree = open_commitments_tree_with_cache(
        storage,
        latest_height,
        anchor_height,
        upgrade_leaf_index,
        writable,
        cache_path.as_deref(),
    );
    // The file goes whether it was loaded or not, so that one from an earlier height does not wait for a
    // later open.
    if let Some(path) = cache_path {
        let _ = std::fs::remove_file(path);
    }
    tree
}

/// Does what [`open_commitments_tree`] describes, but leaves the cache file at `cache_path` in place.
fn open_commitments_tree_with_cache<N: Network, B: BlockStorage<N>>(
    storage: &B,
    latest_height: Option<u32>,
    anchor_height: Option<u32>,
    upgrade_leaf_index: Option<UpgradeLeafIndex>,
    writable: bool,
    cache_path: Option<&Path>,
) -> Result<Option<CommitmentsTree<N>>> {
    let watermark = match read_stored_watermark(storage)? {
        Some(Ok(watermark)) => Some(watermark),
        // A stored value that does not parse says nothing about the maps, so they cannot be trusted.
        Some(Err(found)) => {
            if writable {
                warn!("The record commitments tree's watermark does not parse ({found}); rebuilding its maps");
                remove_commitments_watermark(storage)?;
            }
            return Ok(None);
        }
        None => None,
    };
    let Some(watermark) = watermark else {
        // Without a watermark, the maps are empty or hold the leftovers of a clear.
        if commitments_maps_hold_entries(storage) {
            warn!("The record commitments tree's maps hold entries without a watermark; the steps finish their clear");
            return Ok(None);
        }
        return match latest_height {
            Some(_) => Ok(None),
            None => Ok(Some(N::merkle_tree_bhp(&[])?)),
        };
    };
    // Storage holds the watermark's block above the block tree, so the block tree is the part that does
    // not match the stored blocks, as one from a cache file of an earlier height. The maps stay as they are.
    if latest_height.is_none_or(|latest_height| watermark.height > latest_height)
        && storage.get_block_hash(watermark.height)? == Some(watermark.block_hash)
    {
        warn!(
            "The block tree ends below block {}, which the storage holds and the record commitments tree's maps \
             reach: the block tree is not the tree of the stored blocks. The maps are left as they are",
            watermark.height
        );
        return Ok(None);
    }
    // A watermark that does not match the blocks cannot be trusted: its maps may hold other blocks.
    if !(watermark_matches_blocks(storage, &watermark, latest_height)?
        && root_map_matches_anchor_height(storage, &watermark, anchor_height)?)
    {
        if writable {
            warn!("The record commitments tree's maps do not match the blocks or the anchor height; rebuilding them");
            remove_commitments_watermark(storage)?;
        }
        return Ok(None);
    }
    // The steps run the size check on maps that are not checked, before the tree is ready.
    if Some(watermark.height) != latest_height || !watermark.size_checked {
        // The watermark of a tree that is behind is not checked, so that a removal leaves it so.
        if writable && watermark.size_checked {
            mark_commitments_watermark(storage, watermark, false)?;
        }
        return Ok(None);
    }
    // A header that fails to read says nothing about the maps: the open fails, and the watermark stays.
    let header = storage.get_block_header(&watermark.block_hash)?;
    // The checked mark does not say that the maps were compared with this index.
    if let Some(mismatch) = find_upgrade_leaf_index_mismatch(storage, upgrade_leaf_index, Some(watermark.height))? {
        match writable {
            true => {
                warn!("{mismatch}; rebuilding the record commitments tree's maps");
                remove_commitments_watermark(storage)?;
            }
            false => warn!("{mismatch}; the record commitments tree stays behind"),
        }
        return Ok(None);
    }
    let check_header = |tree: CommitmentsTree<N>| {
        let Some(header) = &header else {
            bail!("Missing header for block {} ('{}')", watermark.height, watermark.block_hash);
        };
        check_header_commitments_root(header, *tree.root())?;
        Ok(tree)
    };
    // A cache file that fails a check is not an error: the tree is rebuilt from the leaf map instead.
    let timer = Instant::now();
    let cached = cache_path.and_then(|path| {
        let tree = load_cached_commitments_tree(storage, path, &watermark)
            .and_then(|tree| tree.map(check_header).transpose())
            .unwrap_or_else(|error| {
                warn!("Failed to load the cached record commitments tree ({error}); rebuilding it from the leaf map");
                None
            })?;
        debug!(
            "Loaded the cached record commitments tree of {} leaves in {:.1} s",
            watermark.leaves,
            timer.elapsed().as_secs_f64()
        );
        #[cfg(test)]
        COMMITMENTS_TREE_LOADS.with(|loads| loads.set((loads.get().0 + 1, loads.get().1)));
        Some(tree)
    });
    let tree = match cached {
        Some(tree) => Ok(tree),
        None => load_commitments_tree(storage, &watermark, COMMITMENTS_OPEN_LOAD_CHUNK_LEAVES).and_then(check_header),
    };
    match tree {
        Ok(tree) => Ok(Some(tree)),
        Err(error) if writable => {
            warn!("Failed to load the record commitments tree ({error}); rebuilding its maps");
            remove_commitments_watermark(storage)?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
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

/// Returns `true` if the root map holds the heights from `anchor_height` to the watermark, as the maps
/// of a store with that anchor height do. A store whose maps were written with another anchor height,
/// such as one synced past the anchor height by a release with no anchor height, lacks anchors other
/// nodes have, or has anchors they lack.
///
/// The root map's heights are contiguous up to the watermark, so its ends decide: the watermark's
/// height, and the anchor height and the height below it.
fn root_map_matches_anchor_height<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: &CommitmentsWatermark<N>,
    anchor_height: Option<u32>,
) -> Result<bool> {
    let mut heights = vec![watermark.height];
    if let Some(anchor_height) = anchor_height.filter(|anchor_height| *anchor_height <= watermark.height) {
        heights.push(anchor_height);
        heights.extend(anchor_height.checked_sub(1));
    }
    for height in heights {
        let is_anchor = anchor_height.is_some_and(|anchor_height| height >= anchor_height);
        if storage.commitments_root_map().contains_key_confirmed(&height)? != is_anchor {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Builds the tree from the leaf map up to `watermark`, `chunk_leaves` leaves at a time, and checks its
/// root against the stored one, if the watermark's height has one.
fn load_commitments_tree<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: &CommitmentsWatermark<N>,
    chunk_leaves: u64,
) -> Result<CommitmentsTree<N>> {
    let timer = Instant::now();
    let mut tree: CommitmentsTree<N> = N::merkle_tree_bhp(&[])?;
    let mut start = 0;
    while start < watermark.leaves {
        let end = watermark.leaves.min(start + chunk_leaves);
        let leaves = cfg_into_iter!(start..end)
            .map(|index| match storage.commitment_leaf_map().get_confirmed(&leaf_key(index)?)? {
                Some(commitment) => Ok(commitment.to_bits_le()),
                None => bail!("The record commitments tree's leaf {index} is missing"),
            })
            .collect::<Result<Vec<_>>>()?;
        tree.append(&leaves)?;
        start = end;
    }
    check_stored_commitments_root(storage, watermark, &tree)?;
    debug!(
        "Loaded the record commitments tree of {} leaves in {:.1} s",
        watermark.leaves,
        timer.elapsed().as_secs_f64()
    );
    #[cfg(test)]
    COMMITMENTS_TREE_LOADS.with(|loads| loads.set((loads.get().0, loads.get().1 + 1)));
    Ok(tree)
}

/// Checks the root of `tree` against the root stored for the watermark's height, if that height has one.
fn check_stored_commitments_root<N: Network, B: BlockStorage<N>>(
    storage: &B,
    watermark: &CommitmentsWatermark<N>,
    tree: &CommitmentsTree<N>,
) -> Result<()> {
    if let Some(root) = storage.commitments_root_map().get_confirmed(&watermark.height)? {
        let tree_root = CommitmentsRoot::from(*tree.root());
        ensure!(
            tree_root == *root,
            "The record commitments tree's root {tree_root} does not match the root {} stored for block {}",
            *root,
            watermark.height
        );
    }
    Ok(())
}

/// The number of bytes of the checksum of the cache file.
#[cfg(feature = "rocks")]
const COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH: usize = 32;

/// Returns the hash that gives the checksum of the cache file, before any byte: BLAKE2b with a digest of
/// [`COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH`] bytes, personalized with [`COMMITMENTS_TREE_CACHE_PERSONAL`].
/// The checksum is its digest of the bytes between the prefix and the checksum. It has no key: it finds a
/// file that was damaged or cut short, not one that was written with other content.
#[cfg(feature = "rocks")]
fn cache_checksum() -> blake2b_simd::State {
    let mut params = blake2b_simd::Params::new();
    params.hash_length(COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH).personal(COMMITMENTS_TREE_CACHE_PERSONAL).to_state()
}

/// A writer that adds the bytes it writes to a checksum.
#[cfg(feature = "rocks")]
struct ChecksumWriter<W: Write> {
    writer: W,
    checksum: blake2b_simd::State,
}

#[cfg(feature = "rocks")]
impl<W: Write> Write for ChecksumWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.writer.write(bytes)?;
        self.checksum.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

/// A reader that adds the bytes it reads to a checksum.
#[cfg(feature = "rocks")]
struct ChecksumReader<R: Read> {
    reader: R,
    checksum: blake2b_simd::State,
}

#[cfg(feature = "rocks")]
impl<R: Read> Read for ChecksumReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.reader.read(buffer)?;
        self.checksum.update(&buffer[..read]);
        Ok(read)
    }
}

/// Writes the cache file at `path`: the tree `state`, which is at `watermark`. See "The cache file" in
/// the module documentation for the format.
///
/// The file is written in place. An interrupted write leaves a file that is cut short, which fails the
/// checks of [`load_cached_commitments_tree`].
#[cfg(feature = "rocks")]
fn write_commitments_tree_cache<N: Network>(
    path: &Path,
    watermark: &CommitmentsWatermark<N>,
    state: &MerkleTreeState<'_, N>,
) -> Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(COMMITMENTS_TREE_CACHE_PREFIX)?;
    // The buffer is above the checksum, so the checksum takes few large writes.
    let checksummed = ChecksumWriter { writer: file, checksum: cache_checksum() };
    let mut writer = BufWriter::with_capacity(COMMITMENTS_CACHE_BUFFER, checksummed);
    watermark.write_unmarked(&mut writer)?;
    bincode::serialize_into(&mut writer, state)?;
    let ChecksumWriter { writer: mut file, checksum } =
        writer.into_inner().map_err(|error| anyhow!("Failed to write the record commitments tree cache: {error}"))?;
    file.write_all(checksum.finalize().as_bytes())?;
    file.flush()?;
    Ok(())
}

/// Returns the length of the cache file of a tree at `watermark`, which follows from its number of
/// leaves.
///
/// The number of nodes is the one that `MerkleTree::from_state` requires for a number of leaves: the nodes
/// above the leaf level, which has the next power of two of places, then the leaves, and one empty leaf
/// after an odd number of leaves above one. A tree without leaves has its top node alone.
#[cfg(feature = "rocks")]
fn commitments_tree_cache_length<N: Network>(watermark: &CommitmentsWatermark<N>) -> Result<u128> {
    let leaves = u128::from(watermark.leaves);
    let padding = if leaves > 1 { leaves % 2 } else { 0 };
    let nodes = (leaves.next_power_of_two() - 1 + leaves + padding).max(1);
    let field = u128::try_from(Field::<N>::size_in_bytes())?;
    let count = u128::try_from(std::mem::size_of::<u64>())?;
    let mut unmarked = Vec::new();
    watermark.write_unmarked(&mut unmarked)?;
    // The `bincode` form of the state: the root, the number of nodes, the nodes, the empty hash, and the
    // number of leaves.
    let state = field + count + nodes * field + field + count;
    let fixed = COMMITMENTS_TREE_CACHE_PREFIX.len() + unmarked.len() + COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH;
    Ok(u128::try_from(fixed)? + state)
}

/// Returns no tree: without the `rocks` feature, no store keeps a cache file.
#[cfg(not(feature = "rocks"))]
fn load_cached_commitments_tree<N: Network, B: BlockStorage<N>>(
    _storage: &B,
    _path: &Path,
    _watermark: &CommitmentsWatermark<N>,
) -> Result<Option<CommitmentsTree<N>>> {
    Ok(None)
}

/// Returns the tree in the cache file at `path`, or `None` if there is no file. Fails if the file does
/// not pass the checks that "The cache file" in the module documentation lists, but for the commitments
/// root in the latest header, which the caller checks.
#[cfg(feature = "rocks")]
fn load_cached_commitments_tree<N: Network, B: BlockStorage<N>>(
    storage: &B,
    path: &Path,
    watermark: &CommitmentsWatermark<N>,
) -> Result<Option<CommitmentsTree<N>>> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => bail!("Failed to open '{}': {error}", path.display()),
    };
    // The checksum is the end of the file, and covers the bytes between the prefix and itself.
    let fixed_length = u64::try_from(COMMITMENTS_TREE_CACHE_PREFIX.len() + COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH)?;
    let length = file.metadata()?.len();
    let Some(checksummed_length) = length.checked_sub(fixed_length) else {
        bail!("The cache file is cut short");
    };
    let mut prefix = [0; COMMITMENTS_TREE_CACHE_PREFIX.len()];
    file.read_exact(&mut prefix)?;
    ensure!(prefix == *COMMITMENTS_TREE_CACHE_PREFIX, "The cache file has another format");

    // The buffer is above the checksum, so the checksum takes few large reads.
    let checksummed = ChecksumReader { reader: (&mut file).take(checksummed_length), checksum: cache_checksum() };
    let mut reader = std::io::BufReader::with_capacity(COMMITMENTS_CACHE_BUFFER, checksummed);
    let malformed = |error: std::io::Error| anyhow!("Malformed watermark in the cache file: {error}");
    let cached = CommitmentsWatermark::<N>::read_unmarked(&mut reader).map_err(malformed)?;
    let CommitmentsWatermark { height, block_hash, leaves, .. } = cached;
    ensure!(
        cached == CommitmentsWatermark { size_checked: false, ..*watermark },
        "The cache file holds the tree of {leaves} leaves up to block {height} ('{block_hash}'), and the maps \
         hold {} leaves up to block {} ('{}')",
        watermark.leaves,
        watermark.height,
        watermark.block_hash
    );
    // No leaf of such a file could be checked against the leaf map.
    ensure!(leaves > 0, "A tree without leaves is not loaded from a cache file");
    // The watermark fixes the length of the file, so a file of another length is not read further.
    let expected_length = commitments_tree_cache_length(watermark)?;
    ensure!(
        u128::from(length) == expected_length,
        "The cache file has {length} bytes, and the file of a tree of {leaves} leaves has {expected_length}"
    );
    // The state is not used before the checksum of its bytes is known to match.
    let state: MerkleTreeState<'_, N> = bincode::deserialize_from(&mut reader)?;
    let checksum = reader.into_inner().checksum.finalize();
    let mut stored_checksum = [0; COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH];
    file.read_exact(&mut stored_checksum)?;
    ensure!(checksum.as_bytes() == stored_checksum, "The cache file does not match its checksum");
    let tree: CommitmentsTree<N> = N::merkle_tree_bhp_from_state(state)?;
    // A tree of the watermark's leaves has the nodes that the length of the file leaves room for, so the
    // decode read, and the checksum covered, every byte between the watermark and the checksum.
    ensure!(
        u64::try_from(tree.number_of_leaves())? == watermark.leaves,
        "The tree in the cache file has {} leaves, and the maps hold {}",
        tree.number_of_leaves(),
        watermark.leaves
    );
    check_stored_commitments_root(storage, watermark, &tree)?;
    check_sampled_leaves(storage, &tree)?;
    Ok(Some(tree))
}

/// Checks `tree` against the leaf map at its last leaf and at [`COMMITMENTS_CACHE_SAMPLED_LEAVES`] more,
/// evenly spaced from the first: the leaf map's commitment is the tree's leaf, and the tree's path for it
/// leads to the tree's root.
#[cfg(feature = "rocks")]
fn check_sampled_leaves<N: Network, B: BlockStorage<N>>(storage: &B, tree: &CommitmentsTree<N>) -> Result<()> {
    let Some(last) = u64::try_from(tree.number_of_leaves())?.checked_sub(1) else {
        return Ok(());
    };
    let samples = (0..=COMMITMENTS_CACHE_SAMPLED_LEAVES).map(|sample| sample * last / COMMITMENTS_CACHE_SAMPLED_LEAVES);
    for index in samples.dedup() {
        let Some(commitment) = storage.commitment_leaf_map().get_confirmed(&leaf_key(index)?)? else {
            bail!("The record commitments tree's leaf {index} is missing");
        };
        let leaf = commitment.to_bits_le();
        // The path is only made for the leaf the tree holds.
        let path = tree.prove(usize::try_from(index)?, &leaf)?;
        ensure!(
            tree.verify(&path, tree.root(), &leaf),
            "The path of leaf {index} in the cache file does not lead to the root of its tree"
        );
    }
    Ok(())
}

/// Returns `true` if any of the maps holds an entry. Without a watermark, only an interrupted clear
/// leaves one: every write of an entry also writes the watermark.
fn commitments_maps_hold_entries<N: Network, B: BlockStorage<N>>(storage: &B) -> bool {
    storage.commitment_leaf_map().keys_confirmed().next().is_some()
        || storage.commitment_count_map().keys_confirmed().next().is_some()
        || storage.commitments_root_map().keys_confirmed().next().is_some()
        || storage.reverse_commitments_root_map().keys_confirmed().next().is_some()
        || storage.reverse_commitment_leaf_map().keys_confirmed().next().is_some()
}

/// Removes up to [`COMMITMENTS_CLEAR_CHUNK`] entries of the maps, which hold no watermark, in one write
/// outside the atomic batch: the reverse root map's first, as a root in it is an anchor, then the root
/// map's, the counts, the leaf indexes and the leaves.
fn clear_commitments_maps_chunk<N: Network, B: BlockStorage<N>>(storage: &B) -> Result<()> {
    let mut left = COMMITMENTS_CLEAR_CHUNK;
    macro_rules! take {
        ($map:expr) => {{
            let keys = $map.keys_confirmed().take(left).map(|key| (key.into_owned(), None)).collect::<Vec<_>>();
            left -= keys.len();
            keys
        }};
    }
    let first_heights = take!(storage.reverse_commitments_root_map());
    let roots = take!(storage.commitments_root_map());
    let counts = take!(storage.commitment_count_map());
    let leaf_indexes = take!(storage.reverse_commitment_leaf_map());
    let leaves =
        storage.commitment_leaf_map().keys_confirmed().take(left).map(|key| (key.into_owned(), None)).collect();
    storage.write_commitments_outside_batch(CommitmentsMapsWrite {
        leaves,
        leaf_indexes,
        counts,
        roots,
        first_heights,
        watermark: None,
    })
}

/// The tree the steps build while the record commitments tree is behind: the tree over the leaves up to
/// `watermark`, held from one step to the next.
pub(super) struct BuildingTree<N: Network> {
    /// The tree.
    tree: CommitmentsTree<N>,
    /// The watermark of the maps the tree matches, or `None` for maps that hold no block.
    watermark: Option<CommitmentsWatermark<N>>,
    /// Whether the size check passed for the tree at an earlier tip. Chunks that extend the tree keep it;
    /// a rebuild or a rollback of the tree clears it.
    size_checked: bool,
}

/// What the reading half of a step read: the blocks after `watermark`, from `start` up to at most the
/// latest block when the step began. No block if the maps reached it.
pub(super) struct CommitmentsChunk<N: Network> {
    /// The watermark the step began from.
    watermark: Option<CommitmentsWatermark<N>>,
    /// `Trees::removal_epoch` when the step began.
    removal_epoch: u64,
    /// The height of the first block read.
    start: u32,
    /// The hash and the record commitments of each block read, in height order.
    blocks: Vec<(N::BlockHash, Vec<Field<N>>)>,
    /// Whether each record commitment of `blocks`, in order, has a leaf index from a block below.
    indexed_before: Vec<bool>,
}

/// The outcome of the reading half of a step.
pub(super) enum CommitmentsStep<N: Network> {
    /// The step is done.
    Done(CommitmentsTreeProgress),
    /// The step read a chunk, for its writing half.
    Read(CommitmentsChunk<N>),
}

/// Returns the height of the latest block in the trees, or `None` if they hold none.
fn tip_height<N: Network>(trees: &Trees<N>) -> Result<Option<u32>> {
    Ok(u32::try_from(trees.block.number_of_leaves())?.checked_sub(1))
}

impl<N: Network, B: BlockStorage<N>> BlockStore<N, B> {
    /// Does one bounded step of building the record commitments tree, and returns how far it is. A caller
    /// calls it until the tree is ready; see the `commitments_tree` module for the states.
    ///
    /// While the tree is behind, a step does one of these, in this order of need:
    /// - removes up to a chunk of the leftover entries of a clear;
    /// - rebuilds its own tree from the leaf map, after the open and after a change it cannot follow;
    /// - reads up to `max_heights` blocks after the watermark, in parallel, and writes their entries and the
    ///   new watermark in one write.
    ///
    /// A step that rebuilds its tree reads the whole leaf map, however large; the other steps are bounded.
    ///
    /// When its tree first reaches the latest block, the step checks the number of leaves against the
    /// number of record commitments in the store: it takes a point-in-time view of them under the locks,
    /// and counts the view outside them. The check runs once per build of the tree. Once the tree is checked
    /// and at the latest block, and no block waits to be committed, the step marks the watermark checked and
    /// makes the tree ready. Blocks may be inserted and removed meanwhile: a step after which a removal ran
    /// writes nothing, and a removal that rolls the step's tree back makes the next step check it again.
    ///
    /// One step runs at a time: a second caller waits for the first. Fails on a secondary instance while
    /// the tree is behind, as it cannot write.
    ///
    /// A failed size check is not transient: the stored blocks and records disagree. The step removes the
    /// watermark and returns the error. A caller that calls the step again clears the maps, builds them
    /// again from every block, and gets the same error. A step fails in the same way if the header of the
    /// latest block has a commitments root other than the root of the tree it is about to make ready. It
    /// fails with [`CommitmentsTreeError::UpgradeLeafIndexMismatch`], and removes the watermark too, if the
    /// count map's entry at the inclusion upgrade height is not the upgrade leaf index of the network, and with
    /// another error if the map has no entry there.
    pub fn advance_commitments_tree(&self, max_heights: u32) -> Result<CommitmentsTreeProgress> {
        let mut building = self.commitments_step.lock();
        match self.read_commitments_chunk(&mut building, max_heights)? {
            CommitmentsStep::Done(progress) => Ok(progress),
            CommitmentsStep::Read(chunk) => self.write_commitments_chunk(&mut building, chunk),
        }
    }

    /// Writes the record commitments tree to its cache file, from which the next open loads it. Writes
    /// nothing, and leaves a file from before in place, if the store keeps no cache file, if the tree is
    /// behind or has no leaves, or if the trees are not at the stored watermark: while a batch is open,
    /// the trees hold blocks that the stored watermark does not, lack blocks that it holds, or hold another
    /// block than a stored one at or below its height.
    ///
    /// A file from before is the tree of the watermark it names, and an open loads it only under that
    /// watermark.
    #[cfg(feature = "rocks")]
    pub fn cache_commitments_tree(&self) -> Result<()> {
        let Some(path) = commitments_tree_cache_path::<N, B>(&self.storage) else {
            return Ok(());
        };
        // An owned copy of the tree's nodes, so that the file is written without the trees' lock, which
        // every insert needs. The copy lives until the write ends.
        let (watermark, state) = {
            let trees = self.trees.read();
            let Some(tree) = &trees.commitments else {
                return Ok(());
            };
            let Some(watermark) = get_commitments_watermark(&self.storage)? else {
                return Ok(());
            };
            // The file pairs the stored watermark with the tree in memory, so the trees must hold the stored
            // blocks up to the watermark, and no others: the latest block of the trees is the watermark's, by
            // its height and its leaf of the block tree, the tree has the watermark's leaves, and the root of
            // the block tree is the state root stored for the height. The proof is made only for the leaf
            // that the block tree holds at the height, and hashes that leaf alone.
            //
            // The state root is the check of the blocks below the tip: an insert does not compare the
            // previous hash of its block, so the trees can hold another block below a tip that matches.
            // Under `dev_genesis_state_root`, height 0 stores a constant, and only the tip leaf is checked.
            let at_watermark = Some(watermark.height) == tip_height(&trees)?
                && u64::try_from(tree.number_of_leaves())? == watermark.leaves
                && trees.block.prove(usize::try_from(watermark.height)?, &watermark.block_hash.to_bits_le()).is_ok()
                && self.storage.get_state_root(watermark.height)?
                    == Some(stored_state_root(watermark.height, *trees.block.root()));
            // A tree without leaves has no leaf for the open to check, and is rebuilt at no cost.
            if !at_watermark || watermark.leaves == 0 {
                return Ok(());
            }
            (watermark, tree.to_state().into_owned())
        };
        write_commitments_tree_cache(&path, &watermark, &state)?;
        debug!("Cached the record commitments tree to {}", path.display());
        Ok(())
    }

    /// Counts a count of the size check, and runs the hook a test set for it.
    #[cfg(test)]
    fn after_commitments_count(&self) {
        self.commitments_size_checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // The hook runs outside its lock, so that it can insert and remove blocks.
        let hook = self.after_commitments_count.lock().take();
        if let Some(mut hook) = hook {
            hook(self);
            let mut slot = self.after_commitments_count.lock();
            if slot.is_none() {
                *slot = Some(hook);
            }
        }
    }

    /// Returns how far the record commitments tree is, without a step.
    pub fn commitments_progress(&self) -> Result<CommitmentsTreeProgress> {
        let trees = self.trees.read();
        Ok(CommitmentsTreeProgress {
            ready: trees.commitments.is_some(),
            watermark_height: get_commitments_watermark(&self.storage)?.map(|watermark| watermark.height),
            tip_height: tip_height(&trees)?,
        })
    }

    /// The reading half of a step: everything but the writing of a chunk and the switch to ready. Holds
    /// no lock but `commitments_step` while it reads blocks.
    pub(super) fn read_commitments_chunk(
        &self,
        building: &mut Option<BuildingTree<N>>,
        max_heights: u32,
    ) -> Result<CommitmentsStep<N>> {
        ensure!(max_heights > 0, "A step of the record commitments tree must read at least one block");
        let (tip, removal_epoch) = {
            let trees = self.trees.read();
            if trees.commitments.is_some() {
                *building = None;
                drop(trees);
                return Ok(CommitmentsStep::Done(self.commitments_progress()?));
            }
            (tip_height(&trees)?, trees.removal_epoch)
        };
        ensure!(
            aleo_secondary_ledger_dir(N::ID, self.storage.storage_mode()).is_none(),
            "A secondary instance cannot build the record commitments tree: {COMMITMENTS_TREE_BEHIND}"
        );
        let watermark = get_commitments_watermark(&self.storage)?;

        // Finish a clear before anything else.
        if watermark.is_none() && commitments_maps_hold_entries(&self.storage) {
            *building = None;
            clear_commitments_maps_chunk(&self.storage)?;
            return Ok(CommitmentsStep::Done(self.commitments_progress()?));
        }

        // Bring the step's tree to the watermark.
        if !self.align_building_tree(building, watermark, removal_epoch)? {
            return Ok(CommitmentsStep::Done(self.commitments_progress()?));
        }

        // Read the blocks after the watermark, up to the latest block when the step began.
        let start = watermark.map_or(0, |watermark| watermark.height + 1);
        let blocks = match tip.filter(|tip| start <= *tip) {
            Some(tip) => {
                let end = tip.min(start.saturating_add(max_heights - 1));
                cfg_into_iter!(start..=end)
                    .map(|height| read_block_commitments(&self.storage, height))
                    .collect::<Result<Vec<_>>>()
            }
            None => Ok(Vec::new()),
        };
        let read = blocks.and_then(|blocks| {
            let commitments = blocks.iter().flat_map(|(_, commitments)| commitments).collect::<Vec<_>>();
            let indexed_before = cfg_iter!(commitments)
                .map(|commitment| self.storage.reverse_commitment_leaf_map().contains_key_confirmed(*commitment))
                .collect::<Result<Vec<_>>>()?;
            Ok((blocks, indexed_before))
        });
        match read {
            Ok((blocks, indexed_before)) => {
                Ok(CommitmentsStep::Read(CommitmentsChunk { watermark, removal_epoch, start, blocks, indexed_before }))
            }
            // A removal may have taken blocks away while the step read them.
            Err(_) if self.trees.read().removal_epoch != removal_epoch => {
                Ok(CommitmentsStep::Done(self.commitments_progress()?))
            }
            Err(error) => Err(error),
        }
    }

    /// Brings the step's tree to `watermark`: keeps it, rolls it back after a removal, or rebuilds it from
    /// the leaf map. Returns `false` if the tree fails to rebuild: the watermark is then removed, so that
    /// the next steps clear the maps.
    ///
    /// The step read `watermark` without a lock, when no removal had run since `removal_epoch`. A removal
    /// after that takes leaves away and writes the watermark of the maps it leaves, which are whole. The
    /// rebuild for `watermark` then fails, and the watermark stays: the next step reads the stored one.
    ///
    /// Between two steps, only removals change the maps, and only from the top, so a tree ahead of the
    /// watermark is rolled back to it.
    fn align_building_tree(
        &self,
        building: &mut Option<BuildingTree<N>>,
        watermark: Option<CommitmentsWatermark<N>>,
        removal_epoch: u64,
    ) -> Result<bool> {
        if let Some(built) = building.as_mut()
            && built.watermark != watermark
        {
            let built_leaves = u64::try_from(built.tree.number_of_leaves())?;
            let rolled_back = match (built.watermark, watermark) {
                // The tree rejects removing zero leaves.
                (Some(above), Some(watermark))
                    if watermark.height < above.height && watermark.leaves == built_leaves =>
                {
                    true
                }
                (Some(above), Some(watermark))
                    if watermark.height < above.height && 0 < watermark.leaves && watermark.leaves < built_leaves =>
                {
                    built.tree.remove_last_n(usize::try_from(built_leaves - watermark.leaves)?).is_ok()
                }
                (Some(_), Some(_)) => false,
                (Some(_), None) => {
                    built.tree = N::merkle_tree_bhp(&[])?;
                    true
                }
                (None, _) => false,
            };
            match rolled_back {
                true => {
                    built.watermark = watermark;
                    built.size_checked = false;
                }
                false => *building = None,
            }
        }
        if building.is_none() {
            let tree = match &watermark {
                Some(watermark) => load_commitments_tree(&self.storage, watermark, COMMITMENTS_OPEN_LOAD_CHUNK_LEAVES),
                None => N::merkle_tree_bhp(&[]),
            };
            match tree {
                Ok(tree) => *building = Some(BuildingTree { tree, watermark, size_checked: false }),
                Err(error) => {
                    // The trees' write lock keeps removals, which write the watermark, out.
                    let trees = self.trees.write();
                    if trees.removal_epoch == removal_epoch && get_commitments_watermark(&self.storage)? == watermark {
                        warn!("Failed to load the record commitments tree ({error}); rebuilding its maps");
                        remove_commitments_watermark(&self.storage)?;
                    }
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// The writing half of a step: appends the chunk's leaves to the step's tree, and writes the chunk's
    /// entries and the new watermark in one write, if no removal ran since the step began. Then, if the
    /// maps reach the latest block, checks their size and makes the tree ready.
    pub(super) fn write_commitments_chunk(
        &self,
        building: &mut Option<BuildingTree<N>>,
        chunk: CommitmentsChunk<N>,
    ) -> Result<CommitmentsTreeProgress> {
        let Some(built) = building.as_mut() else { bail!("The record commitments tree's step has no tree") };
        ensure!(built.watermark == chunk.watermark, "The record commitments tree's step read from another watermark");
        let removal_epoch = chunk.removal_epoch;
        if let Some((top_hash, _)) = chunk.blocks.last() {
            let leaves_before = u64::try_from(built.tree.number_of_leaves())?;
            let (write, watermark) = match self.chunk_write(&mut built.tree, &chunk, *top_hash) {
                Ok(written) => written,
                Err(error) => {
                    *building = None;
                    return Err(error);
                }
            };
            let appended = built.tree.number_of_leaves().saturating_sub(usize::try_from(leaves_before)?);
            match self.write_chunk_if_unchanged(&chunk, write, &watermark) {
                Ok(true) => built.watermark = Some(watermark),
                Ok(false) => {
                    // A removal ran since the step began. The tree goes back to the watermark it began from.
                    // The tree rejects removing zero leaves.
                    built.size_checked = false;
                    if appended > 0 && built.tree.remove_last_n(appended).is_err() {
                        *building = None;
                    }
                    return self.commitments_progress();
                }
                Err(error) => {
                    *building = None;
                    return Err(error);
                }
            }
        }
        self.finish_commitments_tree(building, removal_epoch)
    }

    /// Writes `write`, the entries of `chunk` and the new `watermark`, if no removal ran since the step began.
    /// Returns whether it wrote. Holds the trees' write lock, which keeps removals out, until the write
    /// returns.
    fn write_chunk_if_unchanged(
        &self,
        chunk: &CommitmentsChunk<N>,
        write: CommitmentsMapsWrite<N>,
        watermark: &CommitmentsWatermark<N>,
    ) -> Result<bool> {
        let trees = self.trees.write();
        let unchanged = trees.removal_epoch == chunk.removal_epoch
            && get_commitments_watermark(&self.storage)? == chunk.watermark
            && self.storage.get_block_hash(watermark.height)? == Some(watermark.block_hash);
        if unchanged {
            self.storage.write_commitments_outside_batch(write)?;
        }
        Ok(unchanged)
    }

    /// Appends the leaves of `chunk` to `tree`, and returns the entries and the watermark to write for it.
    /// The block at the top of the chunk has the hash `top_hash`.
    ///
    /// Below the anchor height, the leaves of the whole chunk are appended at once. From it on, each block's
    /// are appended alone, to get the root after it.
    fn chunk_write(
        &self,
        tree: &mut CommitmentsTree<N>,
        chunk: &CommitmentsChunk<N>,
        top_hash: N::BlockHash,
    ) -> Result<(CommitmentsMapsWrite<N>, CommitmentsWatermark<N>)> {
        let leaves_before = u64::try_from(tree.number_of_leaves())?;
        let mut write = CommitmentsMapsWrite::default();
        let mut leaves = leaves_before;
        let mut pending = Vec::new();
        for (height, (_, commitments)) in (chunk.start..).zip(&chunk.blocks) {
            leaves += u64::try_from(commitments.len())?;
            pending.extend(commitments.iter().map(|commitment| commitment.to_bits_le()));
            write.counts.push((height, Some(leaves)));
            if let Some(anchor_height) = self.commitments_anchor_height
                && height >= anchor_height
            {
                tree.append(&pending)?;
                pending.clear();
                let root = CommitmentsRoot::from(*tree.root());
                write.roots.push((height, Some(root)));
                // A block without record commitments repeats the root of the block below, unless it is the
                // first anchor.
                if !commitments.is_empty() || height == anchor_height {
                    write.first_heights.push((root, Some(height)));
                }
            }
        }
        tree.append(&pending)?;
        drop(pending);

        let commitments = chunk.blocks.iter().flat_map(|(_, commitments)| commitments);
        let mut indexed = HashSet::with_capacity(chunk.indexed_before.len());
        write.leaves.reserve(chunk.indexed_before.len());
        for ((index, commitment), indexed_before) in (leaves_before..).zip(commitments).zip_eq(&chunk.indexed_before) {
            let key = leaf_key(index)?;
            write.leaves.push((key, Some(*commitment)));
            if !indexed_before && indexed.insert(*commitment) {
                write.leaf_indexes.push((*commitment, Some(key)));
            }
        }
        let height = chunk.start + u32::try_from(chunk.blocks.len() - 1)?;
        // Only the step that makes the tree ready marks the watermark checked.
        let watermark = CommitmentsWatermark { height, block_hash: top_hash, leaves, size_checked: false };
        write.watermark = Some(Some(watermark.to_bytes()?));
        Ok((write, watermark))
    }

    /// Makes the step's tree the store's, if the tree is at the latest block, its size is checked, no removal
    /// ran since the step began at `removal_epoch`, no block waits to be committed, and the stored watermark
    /// is the tree's. It first marks that watermark checked, in the same hold of the trees' write lock.
    /// Fails, and removes the watermark, if the header of the latest block has a commitments root other than
    /// the tree's root, or if the count map's entry at the inclusion upgrade height is missing or, with
    /// [`CommitmentsTreeError::UpgradeLeafIndexMismatch`], is not the upgrade leaf index of the network.
    ///
    /// The size check runs when the tree first reaches the latest block, and not again while chunks extend
    /// the tree. Under `prepared_roots` and the trees' lock, the stored blocks are exactly the blocks of the
    /// trees: an insert, a commit of a deferred block and a removal write their batches while they hold the
    /// trees' write lock, and a deferred block is stored before its batch is committed only while
    /// `prepared_roots` holds its roots. There the check takes a point-in-time view of the record
    /// commitments, and counts the view outside the locks. Blocks inserted during the count do not change it.
    fn finish_commitments_tree(
        &self,
        building: &mut Option<BuildingTree<N>>,
        removal_epoch: u64,
    ) -> Result<CommitmentsTreeProgress> {
        let Some(built) = building.as_mut() else { bail!("The record commitments tree's step has no tree") };
        let watermark = built.watermark;
        let height = watermark.map(|watermark| watermark.height);
        if !built.size_checked {
            let counter = {
                let prepared = self.prepared_roots.lock();
                let trees = self.trees.read();
                if prepared.is_some() || trees.removal_epoch != removal_epoch || tip_height(&trees)? != height {
                    drop(trees);
                    drop(prepared);
                    return self.commitments_progress();
                }
                self.storage.record_commitments_counter()
            };
            let num_commitments = counter();
            #[cfg(test)]
            self.after_commitments_count();
            if let Err(error) = check_commitments_tree_size(&self.storage, &built.tree, num_commitments) {
                *building = None;
                // The trees' write lock keeps removals, which write the watermark, out.
                let _trees = self.trees.write();
                remove_commitments_watermark(&self.storage)?;
                return Err(error);
            }
            built.size_checked = true;
        }
        {
            let prepared = self.prepared_roots.lock();
            let mut trees = self.trees.write();
            if prepared.is_some()
                || trees.removal_epoch != removal_epoch
                || tip_height(&trees)? != height
                || get_commitments_watermark(&self.storage)? != watermark
            {
                drop(trees);
                drop(prepared);
                return self.commitments_progress();
            }
            // `building` holds a tree here.
            let Some(root) = building.as_ref().map(|built| *built.tree.root()) else {
                bail!("The record commitments tree's step has no tree")
            };
            // The stored watermark is the tree's, so the count map holds the heights up to the tree's.
            if let Some(mismatch) = find_upgrade_leaf_index_mismatch(&self.storage, self.upgrade_leaf_index, height)? {
                *building = None;
                // The trees' write lock, which this step holds, keeps removals, which write the watermark, out.
                remove_commitments_watermark(&self.storage)?;
                return Err(mismatch.into_anyhow().context(
                    "The record commitments tree failed the check of its leaf count at the inclusion upgrade \
                     height. The watermark was removed, so the next steps clear the maps, and build and check \
                     them again. Resync the store",
                ));
            }
            if let Some(height) = height
                && let Err(error) = check_header_commitments_root(&get_header_at(&self.storage, height)?, root)
            {
                *building = None;
                // The trees' write lock, which this step holds, keeps removals, which write the watermark, out.
                remove_commitments_watermark(&self.storage)?;
                bail!(
                    "{error}. The watermark was removed, so the next steps clear the maps, and build and check \
                     them again. Resync the store."
                );
            }
            // The mark goes before the install, so that the watermark of a ready tree is always checked.
            if let Some(watermark) = watermark {
                mark_commitments_watermark(&self.storage, watermark, true)?;
            }
            let Some(built) = building.take() else { bail!("The record commitments tree's step has no tree") };
            info!(
                "The record commitments tree is ready: {} leaves up to block {}",
                built.tree.number_of_leaves(),
                height.map_or_else(|| "none".to_string(), |height| height.to_string())
            );
            trees.commitments = Some(built.tree);
        }
        self.commitments_progress()
    }

    /// Fails with [`CommitmentsTreeError::UpgradeLeafIndexMismatch`] if `height` is the inclusion upgrade height,
    /// and `leaves`, the number of leaves of the record commitments tree after the block at `height`, is not the
    /// upgrade leaf index of the network. Passes at any other height, and for a network without an index.
    pub(super) fn check_upgrade_leaf_index(&self, height: u32, leaves: u64) -> Result<(), CommitmentsTreeError<N>> {
        match self.upgrade_leaf_index.filter(|index| index.height == height) {
            Some(index) => index.check(leaves),
            None => Ok(()),
        }
    }
}

/// Checks that the tree has one leaf per record commitment in the store, `num_commitments`. On a mismatch,
/// the caller removes the watermark, so that the next steps clear the maps, build them again and fail
/// again, instead of using them.
///
/// The check assumes that no record commitment occurs twice in the chain: the tree has a leaf per record
/// output, and the transition store a record per distinct commitment. The VM and block verification reject
/// a repeated commitment, but the store accepts one. Only the steps run this check, so a repeat in the
/// stored history stops the steps of a node that builds the maps with them, and not a node that synced the
/// blocks.
fn check_commitments_tree_size<N: Network, B: BlockStorage<N>>(
    storage: &B,
    tree: &CommitmentsTree<N>,
    num_commitments: usize,
) -> Result<()> {
    let leaves = tree.number_of_leaves();
    if leaves == num_commitments {
        return Ok(());
    }
    // The reverse leaf map has an entry per distinct commitment of the leaves.
    let distinct = storage.reverse_commitment_leaf_map().len_confirmed();
    let mut findings = Vec::with_capacity(2);
    if leaves != distinct {
        findings.push(format!(
            "The number of leaves that repeat the commitment of an earlier leaf: {}. The VM and block \
             verification reject such a chain.",
            leaves.saturating_sub(distinct)
        ));
    }
    if distinct != num_commitments {
        findings.push(
            "The transition store and the blocks disagree on the record commitments: the block store is \
             inconsistent."
                .to_string(),
        );
    }
    bail!(
        "The record commitments tree's steps appended {leaves} leaves, one per record output of the stored \
         blocks, with {distinct} distinct commitments, but the transition store holds {num_commitments} record \
         commitments, one per distinct commitment. {} The watermark was removed, so the next steps clear the \
         maps, and build and check them again. Resync the store.",
        findings.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{CurrentNetwork, sample_successor_block, sample_successor_block_with_transactions},
        *,
    };
    use crate::helpers::memory::BlockMemory;
    #[cfg(feature = "rocks")]
    use crate::helpers::rocksdb::BlockDB;
    use console::{
        program::{Identifier, ProgramID},
        types::Group,
    };
    use snarkvm_ledger_block::{Execution, InclusionRoot, Output, Transition};

    type Tree = CommitmentsTree<CurrentNetwork>;

    /// The anchor height of the tests' stores, unless a test says otherwise.
    const ANCHOR_HEIGHT: u32 = 10;

    /// The record outputs of the executions of each block above genesis, one entry per execution. The block
    /// at `ANCHOR_HEIGHT` has none, so its root repeats the root of the block below, which is no anchor.
    /// Together with genesis, the chain crosses several powers of two of leaves.
    const RECORDS: [&[usize]; 24] = [
        &[3],
        &[],
        &[],
        &[2, 1],
        &[1],
        &[0],
        &[5],
        &[2],
        &[4],
        &[],
        &[1, 1],
        &[],
        &[],
        &[7],
        &[0, 0],
        &[3],
        &[],
        &[15, 1],
        &[1],
        &[],
        &[],
        &[2, 9],
        &[1],
        &[],
    ];

    /// A store's record commitments maps and their watermark, in key order.
    #[derive(Debug, PartialEq, Eq)]
    struct Maps {
        leaf_map: Vec<(u64, Field<CurrentNetwork>)>,
        reverse_leaf_map: Vec<(Field<CurrentNetwork>, u64)>,
        count_map: Vec<(u32, u64)>,
        root_map: Vec<(u32, Field<CurrentNetwork>)>,
        reverse_root_map: Vec<(Field<CurrentNetwork>, u32)>,
        watermark: Option<CommitmentsWatermark<CurrentNetwork>>,
    }

    fn maps<B: BlockStorage<CurrentNetwork>>(storage: &B) -> Maps {
        Maps {
            leaf_map: storage.commitment_leaf_map().iter_confirmed().map(|(k, v)| (*k, *v)).sorted().collect(),
            reverse_leaf_map: storage
                .reverse_commitment_leaf_map()
                .iter_confirmed()
                .map(|(k, v)| (*k, *v))
                .sorted()
                .collect(),
            count_map: storage.commitment_count_map().iter_confirmed().map(|(k, v)| (*k, *v)).sorted().collect(),
            root_map: storage.commitments_root_map().iter_confirmed().map(|(k, v)| (*k, **v)).sorted().collect(),
            reverse_root_map: storage
                .reverse_commitments_root_map()
                .iter_confirmed()
                .map(|(k, v)| (**k, *v))
                .sorted()
                .collect(),
            watermark: get_commitments_watermark(storage).unwrap(),
        }
    }

    /// The state of a ready store's record commitments tree and its maps.
    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        root: CommitmentsRoot<CurrentNetwork>,
        leaves: usize,
        maps: Maps,
    }

    fn snapshot<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) -> Snapshot {
        let (root, leaves) = {
            let trees = store.trees.read();
            let tree = trees.commitments.as_ref().expect("The record commitments tree must be ready");
            (CommitmentsRoot::from(*tree.root()), tree.number_of_leaves())
        };
        Snapshot { root, leaves, maps: maps(&store.storage) }
    }

    /// Returns a transition of a mock program with the given outputs.
    fn sample_transition(outputs: Vec<Output<CurrentNetwork>>, rng: &mut TestRng) -> Transition<CurrentNetwork> {
        let program_id = ProgramID::from_str("commitments.aleo").unwrap();
        let function_name = Identifier::from_str("mint").unwrap();
        Transition::new(program_id, function_name, vec![], outputs, Group::rand(rng), rng.random(), rng.random())
            .unwrap()
    }

    /// Returns a public output, then `num_records` record outputs, alternately without and with a dynamic ID.
    fn sample_outputs(num_records: usize, rng: &mut TestRng) -> Vec<Output<CurrentNetwork>> {
        std::iter::once(Output::Public(rng.random(), None))
            .chain((0..num_records).map(|i| match i % 2 {
                0 => Output::Record(rng.random(), rng.random(), None, None),
                _ => Output::RecordWithDynamicID(rng.random(), rng.random(), None, None, rng.random()),
            }))
            .collect()
    }

    /// Returns an execution of the given transitions, with `fee`.
    fn sample_execution(
        transitions: Vec<Transition<CurrentNetwork>>,
        fee: Option<snarkvm_ledger_block::Fee<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let root = InclusionRoot::State(Field::<CurrentNetwork>::rand(rng).into());
        let execution = Execution::from(transitions.into_iter(), root, None).unwrap();
        Transaction::from_execution(execution, fee).unwrap()
    }

    /// Returns the block after `previous`, with one accepted execution per entry of `records`, each with a
    /// transition with that many record outputs.
    fn sample_block(previous: &Block<CurrentNetwork>, records: &[usize], rng: &mut TestRng) -> Block<CurrentNetwork> {
        if records.is_empty() {
            return sample_successor_block(previous, rng);
        }
        let transactions = records.iter().enumerate().map(|(index, num_records)| {
            let transition = sample_transition(sample_outputs(*num_records, rng), rng);
            let transaction = sample_execution(vec![transition], None, rng);
            ConfirmedTransaction::accepted_execute(u32::try_from(index).unwrap(), transaction, vec![]).unwrap()
        });
        sample_successor_block_with_transactions(previous, Transactions::from_iter(transactions), vec![], rng)
    }

    /// Returns the block after `previous`, with one accepted execution of a transition whose record outputs
    /// have the given commitments.
    fn sample_block_with_commitments(
        previous: &Block<CurrentNetwork>,
        commitments: &[Field<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        let mut outputs = Vec::with_capacity(commitments.len());
        for commitment in commitments {
            outputs.push(Output::Record(*commitment, rng.random(), None, None));
        }
        let transaction = sample_execution(vec![sample_transition(outputs, rng)], None, rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::accepted_execute(0, transaction, vec![]).unwrap()]);
        sample_successor_block_with_transactions(previous, transactions, vec![], rng)
    }

    /// Returns genesis and three blocks in which the returned commitment occurs three times: as the second
    /// leaf of the first block, and as both leaves of the third. Block verification rejects such a chain,
    /// but the store accepts it.
    fn sample_chain_with_a_repeated_commitment(
        rng: &mut TestRng,
    ) -> (Vec<Block<CurrentNetwork>>, Field<CurrentNetwork>) {
        let repeated = Field::rand(rng);
        let mut blocks = vec![snarkvm_ledger_test_helpers::sample_genesis_block(rng)];
        for commitments in [vec![Field::rand(rng), repeated], vec![Field::rand(rng)], vec![repeated, repeated]] {
            let block = sample_block_with_commitments(blocks.last().unwrap(), &commitments, rng);
            blocks.push(block);
        }
        (blocks, repeated)
    }

    /// Returns genesis and a block per entry of `RECORDS`.
    fn sample_chain(rng: &mut TestRng) -> Vec<Block<CurrentNetwork>> {
        let mut blocks = vec![snarkvm_ledger_test_helpers::sample_genesis_block(rng)];
        for records in RECORDS {
            let block = sample_block(blocks.last().unwrap(), records, rng);
            blocks.push(block);
        }
        blocks
    }

    /// Returns the leaves of the record commitments tree over `blocks`.
    fn leaves_of(blocks: &[Block<CurrentNetwork>]) -> Vec<Field<CurrentNetwork>> {
        blocks.iter().flat_map(|block| block.commitments().copied()).collect()
    }

    /// Returns `block` with `commitments_root` in its header. The block keeps its hash.
    fn with_commitments_root(
        block: &Block<CurrentNetwork>,
        commitments_root: Option<CommitmentsRoot<CurrentNetwork>>,
    ) -> Block<CurrentNetwork> {
        let header = Header::from(
            block.header().previous_state_root(),
            block.header().transactions_root(),
            block.header().finalize_root(),
            block.header().ratifications_root(),
            block.header().solutions_root(),
            block.header().subdag_root(),
            commitments_root,
            *block.header().metadata(),
        )
        .unwrap();
        Block::from_unchecked(
            block.hash(),
            block.previous_hash(),
            header,
            block.authority().clone(),
            block.ratifications().clone(),
            block.solutions().clone(),
            block.aborted_solution_ids().clone(),
            block.transactions().clone(),
            block.aborted_transaction_ids().clone(),
        )
        .unwrap()
    }

    /// Returns the chain of `sample_chain`, in which the header of each block above `ANCHOR_HEIGHT` has the
    /// root of the record commitments tree after the block.
    fn sample_chain_with_roots(rng: &mut TestRng) -> Vec<Block<CurrentNetwork>> {
        let mut tree: Tree = CurrentNetwork::merkle_tree_bhp(&[]).unwrap();
        let mut blocks = sample_chain(rng);
        for block in &mut blocks {
            tree.append(&commitment_leaves(block.transactions())).unwrap();
            if block.height() > ANCHOR_HEIGHT {
                *block = with_commitments_root(block, Some(CommitmentsRoot::from(*tree.root())));
            }
        }
        blocks
    }

    /// Opens a memory store whose anchors start at `anchor_height`.
    fn open_memory(anchor_height: Option<u32>) -> BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>> {
        let storage = BlockMemory::open(StorageMode::new_test(None)).unwrap();
        BlockStore::from_storage(storage, None, anchor_height, None).unwrap()
    }

    /// Opens the RocksDB store at `storage_mode`, whose anchors start at `anchor_height`.
    #[cfg(feature = "rocks")]
    fn open_rocks(
        storage_mode: &StorageMode,
        anchor_height: Option<u32>,
    ) -> Result<BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>> {
        open_rocks_with_index(storage_mode, anchor_height, None)
    }

    /// Does what `open_rocks` does, as the store of a network with the upgrade leaf index `index`.
    #[cfg(feature = "rocks")]
    fn open_rocks_with_index(
        storage_mode: &StorageMode,
        anchor_height: Option<u32>,
        index: Option<UpgradeLeafIndex>,
    ) -> Result<BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>> {
        BlockStore::from_storage(BlockDB::open(storage_mode.clone())?, None, anchor_height, index)
    }

    /// The number of heights a step reads in the tests, unless a test says otherwise.
    const STEP_HEIGHTS: u32 = 16;

    /// Runs steps of `max_heights` heights until the record commitments tree is ready, and returns the number
    /// of steps.
    fn catch_up<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        max_heights: u32,
    ) -> Result<usize> {
        for steps in 1..=10_000 {
            if store.advance_commitments_tree(max_heights)?.ready {
                return Ok(steps);
            }
        }
        panic!("The record commitments tree is not ready after 10,000 steps");
    }

    /// Returns `true` if the record commitments tree of `store` is ready.
    fn is_ready<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) -> bool {
        store.trees.read().commitments.is_some()
    }

    /// Removes the watermark and every entry of the maps, as a finished clear leaves them.
    fn clear_commitments_maps<B: BlockStorage<CurrentNetwork>>(storage: &B) {
        remove_commitments_watermark::<CurrentNetwork, B>(storage).unwrap();
        while commitments_maps_hold_entries::<CurrentNetwork, B>(storage) {
            clear_commitments_maps_chunk::<CurrentNetwork, B>(storage).unwrap();
        }
    }

    /// Returns `true` if storage `B` holds a paused batch until it is written. In-memory storage writes it
    /// at once: its `pause_atomic_writes` does nothing.
    fn defers_paused_writes<B: BlockStorage<CurrentNetwork>>() -> bool {
        std::any::TypeId::of::<B>() != std::any::TypeId::of::<BlockMemory<CurrentNetwork>>()
    }

    /// Inserts `block`, directly or as the VM does with RocksDB: deferred, in a paused batch. Between the two
    /// steps of a deferred insert, checks that the trees wait for the commit, and that storage holds the
    /// block only if it does not defer paused writes.
    fn insert<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        block: &Block<CurrentNetwork>,
        paused: bool,
    ) {
        if paused {
            let roots = (store.get_block_tree_root(), store.current_commitments_root().unwrap());
            store.pause_atomic_writes().unwrap();
            store.insert_deferring_block_tree(block).unwrap();
            assert_eq!((store.get_block_tree_root(), store.current_commitments_root().unwrap()), roots);
            let stored = store.storage.get_block_hash(block.height()).unwrap().is_some();
            assert_eq!(stored, !defers_paused_writes::<B>(), "block {}", block.height());
            assert_eq!(store.storage.commitment_count_map().contains_key_confirmed(&block.height()).unwrap(), stored);
            store.commit_paused_writes_and_publish_block_tree(block).unwrap();
        } else {
            store.insert(block).unwrap();
        }
    }

    /// Returns the error of an insert of `block` that fails, directly or as the VM does with RocksDB: deferred,
    /// in a paused batch, which it then discards.
    fn insert_error<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        block: &Block<CurrentNetwork>,
        paused: bool,
    ) -> anyhow::Error {
        if !paused {
            return store.insert(block).unwrap_err();
        }
        store.pause_atomic_writes().unwrap();
        let error = store.insert_deferring_block_tree(block).unwrap_err();
        store.abort_atomic();
        store.discard_prepared_block_tree();
        store.unpause_atomic_writes::<true>().unwrap();
        error
    }

    /// Checks that the tree and its maps hold exactly `blocks`, whose roots from `anchor_height` on are anchors.
    fn assert_tree_holds<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        blocks: &[Block<CurrentNetwork>],
        anchor_height: Option<u32>,
    ) {
        let leaves = leaves_of(blocks);
        let bits = leaves.iter().map(|leaf| leaf.to_bits_le()).collect::<Vec<_>>();
        let expected: Tree = CurrentNetwork::merkle_tree_bhp(&bits).unwrap();
        let state = snapshot(store);
        {
            let trees = store.trees.read();
            let tree = trees.commitments.as_ref().unwrap();
            assert_eq!((tree.tree(), tree.root()), (expected.tree(), expected.root()));
        }
        assert_eq!(state.maps.leaf_map, (0..).zip(leaves.iter().copied()).collect::<Vec<_>>());
        // Each commitment points at its first leaf.
        let mut reverse_leaf_map = Vec::new();
        for (index, leaf) in (0..).zip(&leaves) {
            if !reverse_leaf_map.iter().any(|(first, _)| first == leaf) {
                reverse_leaf_map.push((*leaf, index));
            }
        }
        assert_eq!(state.maps.reverse_leaf_map, reverse_leaf_map.into_iter().sorted().collect::<Vec<_>>());

        // The count and, for an anchor, the root after each block, by building the tree block by block.
        let mut tree: Tree = CurrentNetwork::merkle_tree_bhp(&[]).unwrap();
        let mut count_map = Vec::new();
        let mut root_map = Vec::new();
        let mut reverse_root_map = Vec::<(Field<CurrentNetwork>, u32)>::new();
        for (height, block) in (0..).zip(blocks) {
            tree.append(&commitment_leaves(block.transactions())).unwrap();
            let leaves = u64::try_from(tree.number_of_leaves()).unwrap();
            count_map.push((height, leaves));
            if anchor_height.is_some_and(|anchor_height| height >= anchor_height) {
                root_map.push((height, *tree.root()));
                if !reverse_root_map.iter().any(|(root, _)| root == tree.root()) {
                    reverse_root_map.push((*tree.root(), height));
                }
            }
        }
        assert_eq!(state.maps.count_map, count_map.into_iter().sorted().collect::<Vec<_>>());
        assert_eq!(state.maps.root_map, root_map.into_iter().sorted().collect::<Vec<_>>());
        assert_eq!(state.maps.reverse_root_map, reverse_root_map.into_iter().sorted().collect::<Vec<_>>());
        // The watermark of a ready tree is checked.
        let watermark = blocks.last().map(|block| CommitmentsWatermark {
            height: block.height(),
            block_hash: block.hash(),
            leaves: u64::try_from(leaves.len()).unwrap(),
            size_checked: true,
        });
        assert_eq!(state.maps.watermark, watermark);
    }

    /// Inserts the chain block by block, then removes blocks in steps down to nothing. After every step,
    /// the tree and its maps hold exactly the stored blocks, and the snapshot equals the one taken at
    /// that height on the way up.
    fn check_insert_and_remove<B: BlockStorage<CurrentNetwork>>(store: BlockStore<CurrentNetwork, B>, paused: bool) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let mut snapshots = Vec::new();
        for (height, block) in (0..).zip(&blocks) {
            // The root before the insert matches the root after it.
            let root_after = store.commitments_root_after(height, block.transactions()).unwrap();
            assert!(store.commitments_root_after(height + 1, block.transactions()).is_err());
            insert(&store, block, paused);
            assert_eq!(store.current_commitments_root().unwrap(), root_after);
            assert_tree_holds(&store, &blocks[..=height as usize], Some(ANCHOR_HEIGHT));
            snapshots.push(snapshot(&store));
        }
        // The anchor block repeats the root of the block below, which is no anchor.
        assert_eq!(snapshots[ANCHOR_HEIGHT as usize].root, snapshots[ANCHOR_HEIGHT as usize - 1].root);
        assert_eq!(
            store.find_block_height_from_commitments_root(&snapshots[ANCHOR_HEIGHT as usize].root).unwrap(),
            Some(ANCHOR_HEIGHT)
        );
        assert!(!store.contains_commitments_root(&snapshots[ANCHOR_HEIGHT as usize - 2].root).unwrap());

        // Remove through runs of blocks without record commitments, and through the anchor height.
        let mut height = blocks.len() - 1;
        for n in [1, 2, 3, 1, 4, 2, 1, 5, 1, 2] {
            store.remove_last_n(u32::try_from(n).unwrap()).unwrap();
            height -= n;
            assert_eq!(snapshot(&store), snapshots[height], "after removing down to block {height}");
            assert_tree_holds(&store, &blocks[..=height], Some(ANCHOR_HEIGHT));
        }
        assert_eq!(height, 2);
        assert!(store.remove_last_n(0).is_err());
        store.remove_last_n(3).unwrap();
        assert_tree_holds(&store, &[], Some(ANCHOR_HEIGHT));

        // Inserting the chain again gives the same states.
        for (block, expected) in blocks.iter().zip_eq(&snapshots) {
            insert(&store, block, paused);
            assert_eq!(&snapshot(&store), expected);
        }
    }

    /// Ensures the tree and its maps match a tree built over every leaf, through inserts and removals. The
    /// paused run defers only the trees: in-memory storage writes a paused batch at once.
    #[test]
    fn test_commitments_tree_insert_and_remove() {
        for paused in [false, true] {
            check_insert_and_remove(open_memory(Some(ANCHOR_HEIGHT)), paused);
        }
    }

    /// Ensures the tree and its maps match a tree built over every leaf, through inserts in paused batches
    /// and removals, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_commitments_tree_insert_and_remove_rocksdb() {
        for paused in [false, true] {
            let temp_dir = Arc::new(tempfile::tempdir().unwrap());
            check_insert_and_remove(
                open_rocks(&StorageMode::new_test(Some(temp_dir)), Some(ANCHOR_HEIGHT)).unwrap(),
                paused,
            );
        }
    }

    /// Ensures no root is an anchor without an anchor height, while the tree and the counts are kept.
    #[test]
    fn test_no_anchors_without_an_anchor_height() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = open_memory(None);
        for block in &blocks {
            store.insert(block).unwrap();
        }
        assert_tree_holds(&store, &blocks, None);
        let state = snapshot(&store);
        assert!(state.maps.root_map.is_empty() && state.maps.reverse_root_map.is_empty());
        assert!(!store.contains_commitments_root(&state.root).unwrap());
        let error = store.get_commitment_paths(&leaves_of(&blocks)[..1]).unwrap_err().to_string();
        assert!(error.contains("not an anchor"), "{error}");
    }

    /// Ensures the anchor height is the height below `ConsensusVersion::V25`, and that there is none while
    /// that version is unscheduled.
    #[test]
    fn test_commitments_anchor_height() {
        assert_eq!(anchor_height_below(u32::MAX), None);
        assert_eq!(anchor_height_below(u32::MAX - 1), Some(u32::MAX - 2));
        assert_eq!(anchor_height_below(28), Some(27));
        assert_eq!(anchor_height_below(1), Some(0));
        // Genesis has no block below.
        assert_eq!(anchor_height_below(0), Some(0));

        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
        assert_eq!(commitments_anchor_height::<CurrentNetwork>().unwrap(), anchor_height_below(v25_height));
        let (version, height) = TEST_CONSENSUS_VERSION_HEIGHTS[ConsensusVersion::V25 as usize - 1];
        assert_eq!(version, ConsensusVersion::V25);
        assert_eq!(anchor_height_below(height), Some(height - 1));
    }

    /// Ensures `MainnetV0` and `TestnetV0` have their upgrade leaf index at the height of `ConsensusVersion::V8`
    /// in their production consensus heights, and none at another height, and that no other network has one.
    #[test]
    fn test_upgrade_leaf_index_constants() {
        fn check_network<N: Network>(height: u32, leaves: u32) {
            let index = Some(UpgradeLeafIndex { height, leaves });
            assert_eq!(
                N::_CONSENSUS_VERSION_HEIGHTS[ConsensusVersion::V8 as usize - 1],
                (ConsensusVersion::V8, height)
            );
            assert_eq!(find_upgrade_leaf_index(N::ID, height), index);
            for other in [height - 1, height + 1, TEST_CONSENSUS_VERSION_HEIGHTS[ConsensusVersion::V8 as usize - 1].1] {
                assert_eq!(find_upgrade_leaf_index(N::ID, other), None);
            }
            assert_eq!(find_upgrade_leaf_index(u16::MAX, height), None);
            // With the `dev-network` feature of the console, the network has the test consensus heights.
            let store = BlockStore::<N, BlockMemory<N>>::open(StorageMode::new_test(None)).unwrap();
            let is_production = N::INCLUSION_UPGRADE_HEIGHT().unwrap() == height;
            assert_eq!(store.upgrade_leaf_index, index.filter(|_| is_production));
        }
        check_network::<MainnetV0>(9_430_000, 15_664_179);
        check_network::<TestnetV0>(9_173_000, 631_796);
        assert_eq!(UPGRADE_LEAF_INDEXES.len(), 2);
    }

    /// Ensures the comparison with the upgrade leaf index passes for the index's number of leaves, at another
    /// height, and without an index, and fails for another number of leaves, with the height and both numbers in
    /// its typed cause and in its text.
    #[test]
    fn test_check_upgrade_leaf_index() {
        let store = with_upgrade_leaf_index(open_memory(None), 7);
        store.check_upgrade_leaf_index(UPGRADE_HEIGHT, 7).unwrap();
        // The last but one has the low 32 bits of the index.
        for found in [0, 6, 8, (1 << 32) + 7, u64::MAX] {
            let error = store.check_upgrade_leaf_index(UPGRADE_HEIGHT, found).unwrap_err();
            assert!(is_upgrade_leaf_index_mismatch(Some(&error), 7, found), "{error:?}");
            let text = format!(
                "The block store counts {found} record commitments up to block {UPGRADE_HEIGHT}, the inclusion \
                 upgrade height, but the upgrade leaf index of the network is 7"
            );
            assert_eq!(error.to_string(), text);
            store.check_upgrade_leaf_index(UPGRADE_HEIGHT - 1, found).unwrap();
            store.check_upgrade_leaf_index(UPGRADE_HEIGHT + 1, found).unwrap();
        }
        let store = BlockStore { upgrade_leaf_index: None, ..store };
        store.check_upgrade_leaf_index(UPGRADE_HEIGHT, 8).unwrap();
    }

    /// Ensures the watermark reads back what was written, checked or not, that a watermark stored without
    /// the checked mark reads as not checked, and that a truncated or extended watermark, or one with
    /// another mark than 0 or 1, is rejected.
    #[test]
    fn test_commitments_watermark_round_trip() {
        type BlockHash = <CurrentNetwork as Network>::BlockHash;
        let rng = &mut TestRng::default();
        let storage = open_memory(None).storage;
        let metadata = storage.block_metadata_map();
        let stored = || metadata.get_confirmed(&BlockMetadataKey::CommitmentsTree).unwrap().unwrap().into_owned();
        let block_hash: BlockHash = rng.random::<Field<CurrentNetwork>>().into();
        let unmarked_len = 4 + block_hash.to_bytes_le().unwrap().len() + 8;
        for size_checked in [false, true] {
            let watermark =
                CommitmentsWatermark { height: rng.random(), block_hash, leaves: rng.random(), size_checked };
            set_commitments_watermark(&storage, Some(watermark)).unwrap();
            assert_eq!(get_commitments_watermark(&storage).unwrap(), Some(watermark));
            // The mark is one byte after the other fields.
            let bytes = stored();
            assert_eq!(bytes.len(), unmarked_len + 1);
            assert_eq!(bytes[unmarked_len], u8::from(size_checked));
            let mut unmarked = watermark.height.to_bytes_le().unwrap();
            unmarked.extend(block_hash.to_bytes_le().unwrap());
            unmarked.extend(watermark.leaves.to_le_bytes());
            assert_eq!(bytes[..unmarked_len], unmarked[..]);

            let malformed = [
                unmarked.clone(),
                unmarked[..unmarked_len - 1].to_vec(),
                [&unmarked[..], &[2]].concat(),
                [&unmarked[..], &[u8::MAX]].concat(),
                [&bytes[..], &[0]].concat(),
                [&bytes[..], &[1]].concat(),
            ];
            // A value that does not parse is no watermark, and its error gives its length.
            for malformed in malformed {
                let length = malformed.len();
                metadata.insert(BlockMetadataKey::CommitmentsTree, malformed).unwrap();
                assert_eq!(get_commitments_watermark(&storage).unwrap(), None);
                let error = read_stored_watermark(&storage).unwrap().unwrap().unwrap_err().to_string();
                assert!(error.starts_with(&format!("{length} bytes: ")), "{error}");
            }
        }
        set_commitments_watermark(&storage, None).unwrap();
        assert_eq!(get_commitments_watermark(&storage).unwrap(), None);
    }

    /// Ensures the leaf map takes the last leaf index of the tree, and rejects the first index above it.
    #[test]
    fn test_leaf_key_ends_at_the_capacity_of_the_tree() {
        let capacity = 1u64 << COMMITMENTS_DEPTH;
        assert_eq!(leaf_key(0).unwrap(), 0);
        assert_eq!(leaf_key(capacity - 1).unwrap(), capacity - 1);
        for index in [capacity, capacity + 1, u64::MAX] {
            let error = leaf_key(index).unwrap_err().to_string();
            assert_eq!(error, format!("The record commitments tree cannot hold leaf {index}"));
        }
    }

    /// Inserts 20 blocks of the chain, then checks that a failed insert, direct or deferred, leaves the trees,
    /// the maps and the stored blocks unchanged. Then checks that a deferred block whose retained roots no
    /// longer extend the live trees fails to commit and leaves the trees. Its paused batch is then discarded
    /// if storage defers paused writes; in-memory storage has already written it.
    fn check_failed_insert<B: BlockStorage<CurrentNetwork>>(store: BlockStore<CurrentNetwork, B>) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        for block in &blocks[..20] {
            store.insert(block).unwrap();
        }
        let next = sample_block(&blocks[19], &[3], rng);
        let before = snapshot(&store);
        let block_tree = store.trees.read().block.clone();
        let assert_unchanged = || {
            assert_eq!(snapshot(&store), before);
            assert_eq!(store.trees.read().block.tree(), block_tree.tree());
            assert_eq!(store.storage.get_block_hash(20).unwrap(), None);
            assert_eq!(store.storage.get_block_height(&next.hash()).unwrap(), None);
        };

        // A malformed authority-pruning watermark fails the storage write of a store that prunes.
        let metadata = store.storage.block_metadata_map();
        metadata.insert(BlockMetadataKey::AuthorityPruned, vec![1, 2, 3]).unwrap();
        let failing = BlockStore { authority_retention: Some(TEST_RETENTION_FOR_FAILURE), ..store.clone() };
        assert!(failing.insert(&next).is_err());
        assert_unchanged();
        assert!(failing.insert_deferring_block_tree(&next).is_err());
        assert_unchanged();
        metadata.remove(&BlockMetadataKey::AuthorityPruned).unwrap();

        // A retained root that no longer extends the live tree fails to commit and leaves both trees.
        store.pause_atomic_writes().unwrap();
        store.insert_deferring_block_tree(&blocks[20]).unwrap();
        let foreign = Field::<CurrentNetwork>::rand(rng).to_bits_le();
        store.trees.write().commitments.as_mut().unwrap().append(&[foreign]).unwrap();
        let tampered = store.trees.read().clone();
        assert!(store.commit_paused_writes_and_publish_block_tree(&blocks[20]).is_err());
        assert_eq!(store.trees.read().block.tree(), tampered.block.tree());
        assert_eq!(
            store.trees.read().commitments.as_ref().unwrap().tree(),
            tampered.commitments.as_ref().unwrap().tree()
        );
        let stored = store.storage.get_block_hash(20).unwrap().is_some();
        assert_eq!(stored, !defers_paused_writes::<B>());
        assert_eq!(store.storage.commitment_count_map().contains_key_confirmed(&20).unwrap(), stored);
    }

    /// Ensures a failed insert, direct or deferred, leaves the trees, the maps and the stored blocks
    /// unchanged, with in-memory storage.
    #[test]
    fn test_failed_insert_leaves_the_commitments_tree() {
        check_failed_insert(open_memory(Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a failed insert, direct or deferred, leaves the trees, the maps and the stored blocks
    /// unchanged, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_failed_insert_leaves_the_commitments_tree_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        check_failed_insert(open_rocks(&StorageMode::new_test(Some(temp_dir)), Some(ANCHOR_HEIGHT)).unwrap());
    }

    /// The error of an insert of a block whose header has a commitments root other than the tree's.
    const WRONG_HEADER_ROOT: &str = "is not the root of the record commitments tree after the block";

    /// Checks that a ready store inserts a block whose header has the tree's root after the block, or no
    /// root, and that it rejects a block whose header has another root, directly or deferred as the VM
    /// does, and leaves the trees, the maps and the stored blocks unchanged.
    fn check_insert_checks_the_header_root<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
        paused: bool,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain_with_roots(rng);
        for block in &blocks[..18] {
            insert(&store, block, paused);
        }
        // Block 18 adds 16 leaves, block 19 one, and block 20 none.
        for height in 18..=20 {
            let block = &blocks[height as usize];
            let root = block.header().commitments_root().unwrap();
            let root_before = store.current_commitments_root().unwrap();
            assert_eq!(root == root_before, block.commitments().next().is_none());
            assert_eq!(store.commitments_root_after(height, block.transactions()).unwrap(), root);
            let before = snapshot(&store);
            let block_tree = store.trees.read().block.clone();

            // A root of no tree, the root before the block, and the root of the block's leaves alone.
            let leaves_alone: Tree = CurrentNetwork::merkle_tree_bhp(&commitment_leaves(block.transactions())).unwrap();
            for wrong_root in [CommitmentsRoot::rand(rng), root_before, CommitmentsRoot::from(*leaves_alone.root())] {
                if wrong_root == root {
                    continue;
                }
                let wrong = with_commitments_root(block, Some(wrong_root));
                let error = insert_error(&store, &wrong, paused);
                assert!(error.to_string().contains(WRONG_HEADER_ROOT), "{error}");
                assert_eq!(snapshot(&store), before);
                assert_eq!(store.trees.read().block.tree(), block_tree.tree());
                assert_eq!(store.storage.get_block_hash(height).unwrap(), None);
                assert_eq!(store.storage.get_block_height(&wrong.hash()).unwrap(), None);
                assert!(store.prepared_roots.lock().is_none());
            }

            insert(&store, block, paused);
            assert_eq!(store.current_commitments_root().unwrap(), root);
            assert_eq!(store.get_block_header(&block.hash()).unwrap().unwrap().commitments_root(), Some(root));
        }
        // A header without a root is not checked.
        insert(&store, &with_commitments_root(&blocks[21], None), paused);
        assert_tree_holds(&store, &blocks[..=21], Some(ANCHOR_HEIGHT));
    }

    /// Ensures a ready store checks the commitments root in the header of a block it inserts, with in-memory
    /// storage.
    #[test]
    fn test_insert_checks_the_header_root() {
        for paused in [false, true] {
            check_insert_checks_the_header_root(open_memory(Some(ANCHOR_HEIGHT)), paused);
        }
    }

    /// Ensures a ready store checks the commitments root in the header of a block it inserts, with RocksDB
    /// storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insert_checks_the_header_root_rocksdb() {
        for paused in [false, true] {
            check_insert_checks_the_header_root(open_fresh_rocks(), paused);
        }
    }

    /// A retention window small enough to prune in a short chain.
    const TEST_RETENTION_FOR_FAILURE: u32 = 5;

    /// Ensures a block discarded from a paused batch, as the VM discards a block that fails to finalize,
    /// leaves the trees and the maps unchanged.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_discarded_paused_block_leaves_the_commitments_tree() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let store = open_rocks(&StorageMode::new_test(Some(temp_dir)), Some(ANCHOR_HEIGHT)).unwrap();
        for block in &blocks[..20] {
            store.insert(block).unwrap();
        }
        let before = snapshot(&store);

        store.pause_atomic_writes().unwrap();
        store.insert_deferring_block_tree(&blocks[20]).unwrap();
        // Until the batch is written, nothing of the block is readable.
        assert_eq!(snapshot(&store), before);
        store.abort_atomic();
        store.discard_prepared_block_tree();
        store.unpause_atomic_writes::<true>().unwrap();
        assert_eq!(snapshot(&store), before);

        // The same block inserts afterwards.
        insert(&store, &blocks[20], true);
        assert_tree_holds(&store, &blocks[..=20], Some(ANCHOR_HEIGHT));
    }

    /// Ensures reopening a RocksDB store whose maps reach the latest block reloads the same tree from its leaf
    /// map, and that a store with a missing leaf opens behind and is rebuilt by the steps.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_reopen_reloads_the_commitments_tree() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        let store = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap();
        for block in &blocks {
            insert(&store, block, true);
        }
        let before = snapshot(&store);
        let tree = store.trees.read().commitments.clone().unwrap();
        drop(store);

        let store = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap();
        assert!(is_ready(&store));
        assert_eq!(snapshot(&store), before);
        assert_eq!(store.trees.read().commitments.as_ref().unwrap().tree(), tree.tree());
        // A missing leaf makes the open leave the tree behind, and the steps rebuild the maps from the blocks.
        store.storage.commitment_leaf_map().remove(&3).unwrap();
        drop(store);
        let store = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), before);
    }

    /// Writes a watermark directly.
    fn set_watermark<B: BlockStorage<CurrentNetwork>>(
        storage: &B,
        watermark: Option<CommitmentsWatermark<CurrentNetwork>>,
    ) {
        atomic_batch_scope!(storage, { set_commitments_watermark(storage, watermark) }).unwrap();
    }

    /// Returns `maps` with a watermark that is not checked.
    fn unchecked(maps: Maps) -> Maps {
        let watermark = maps.watermark.map(|watermark| CommitmentsWatermark { size_checked: false, ..watermark });
        Maps { watermark, ..maps }
    }

    /// Returns `store`'s watermark height.
    fn watermark_height<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) -> Option<u32> {
        get_commitments_watermark::<CurrentNetwork, B>(&store.storage).unwrap().map(|watermark| watermark.height)
    }

    /// Runs steps of at most `max_heights` heights until the watermark reaches `height`, without passing it.
    fn build_up_to<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        max_heights: u32,
        height: u32,
    ) {
        while watermark_height(store).is_none_or(|watermark| watermark < height) {
            let next = watermark_height(store).map_or(0, |watermark| watermark + 1);
            store.advance_commitments_tree(max_heights.min(height + 1 - next)).unwrap();
        }
        assert_eq!(watermark_height(store), Some(height));
    }

    /// Builds the chain live, then checks that the steps rebuild the same maps and tree: from nothing, after
    /// an interrupted run, after a failed chunk, and after a watermark that does not match the blocks.
    /// `reopen` opens a new store over the same storage.
    fn check_steps_rebuild<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        for block in &blocks {
            insert(&store, block, false);
        }
        let expected = snapshot(&store);
        let num_leaves = u64::try_from(expected.leaves).unwrap();

        // A store written without the maps, as by an earlier version, opens behind, and the steps build them.
        clear_commitments_maps(&store.storage);
        assert!(get_commitments_watermark::<CurrentNetwork, _>(&store.storage).unwrap().is_none());
        assert_eq!(store.storage.commitment_leaf_map().len_confirmed(), 0);
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected);

        // An interrupted run resumes from its watermark.
        for (chunk_heights, interrupted_at) in [(1, 0), (7, 13), (16, 15), (5, tip - 1)] {
            clear_commitments_maps(&store.storage);
            let interrupted = reopen(store.clone()).unwrap();
            build_up_to(&interrupted, chunk_heights, interrupted_at);
            assert!(!is_ready(&interrupted));
            let store_reopened = reopen(interrupted).unwrap();
            assert!(!is_ready(&store_reopened));
            catch_up(&store_reopened, STEP_HEIGHTS).unwrap();
            assert_eq!(
                snapshot(&store_reopened),
                expected,
                "chunks of {chunk_heights}, interrupted at {interrupted_at}"
            );
        }

        // A chunk that fails to read leaves the watermark after the last chunk written, and the next steps
        // resume from it.
        clear_commitments_maps(&store.storage);
        let failing = reopen(store.clone()).unwrap();
        let failing_height = 9;
        let block_hash = blocks[failing_height].hash();
        let transaction_ids =
            store.storage.transactions_map().get_confirmed(&block_hash).unwrap().unwrap().into_owned();
        store.storage.transactions_map().remove(&block_hash).unwrap();
        let error = catch_up(&failing, 4).unwrap_err();
        assert!(error.to_string().contains("Missing transactions for block 9"), "{error}");
        assert_eq!(watermark_height(&failing), Some(7));
        store.storage.transactions_map().insert(block_hash, transaction_ids).unwrap();
        catch_up(&failing, 4).unwrap();
        assert_eq!(snapshot(&failing), expected);
        let store = reopen(failing).unwrap();
        assert_eq!(snapshot(&store), expected);

        // A watermark that does not match the blocks, though it is checked, makes the open leave the tree
        // behind, and the steps rebuild the maps.
        let mismatches = [
            (tip + 3, blocks[3].hash(), num_leaves),
            (tip, blocks[3].hash(), num_leaves),
            (tip, blocks[tip as usize].hash(), num_leaves + 1),
        ];
        for (height, block_hash, leaves) in mismatches {
            let watermark = CommitmentsWatermark { height, block_hash, leaves, size_checked: true };
            set_watermark(&store.storage, Some(watermark));
            // A stale anchor the rebuild must remove.
            store.storage.reverse_commitments_root_map().insert(CommitmentsRoot::from(Field::from_u32(7)), 1).unwrap();
            let store = reopen(store.clone()).unwrap();
            assert!(!is_ready(&store));
            catch_up(&store, STEP_HEIGHTS).unwrap();
            assert_eq!(snapshot(&store), expected);
        }
        // A store without blocks drops the maps of a stale watermark.
        let store = reopen(store).unwrap();
        store.remove_last_n(tip + 1).unwrap();
        set_watermark(
            &store.storage,
            Some(CommitmentsWatermark { height: 0, block_hash: blocks[0].hash(), leaves: 3, size_checked: true }),
        );
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store).maps.watermark, None);
        assert_tree_holds(&store, &[], Some(ANCHOR_HEIGHT));
    }

    /// Ensures a store opened with another anchor height than its maps were written with opens behind, and
    /// its steps rebuild the maps with its own: later, earlier, from none, to none, and at the watermark.
    #[test]
    fn test_commitments_maps_follow_the_anchor_height() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        let store = open_memory(None);
        for block in &blocks {
            store.insert(block).unwrap();
        }
        for anchor_height in
            [Some(ANCHOR_HEIGHT), Some(15), Some(3), Some(0), Some(tip), Some(tip + 1), None, Some(tip)]
        {
            let store = BlockStore::from_storage(store.storage.clone(), None, anchor_height, None).unwrap();
            catch_up(&store, STEP_HEIGHTS).unwrap();
            assert_tree_holds(&store, &blocks, anchor_height);
        }
    }

    /// Puts the maps in the state a clear leaves when it stops after its first batch, which removes the
    /// watermark. The later batches remove the reverse root map, the root map, the counts, the leaf indexes
    /// and the leaves, in that order. `stop` 0 removes nothing more, 1 the reverse root map and the root
    /// map's rows below 16, and 2 every map but every other leaf.
    fn interrupt_clear<B: BlockStorage<CurrentNetwork>>(storage: &B, stop: usize) {
        macro_rules! remove {
            ($map:expr, $filter:expr) => {{
                let keys = $map.keys_confirmed().map(|key| key.into_owned()).filter($filter).collect::<Vec<_>>();
                for key in keys {
                    $map.remove(&key).unwrap();
                }
            }};
        }
        set_watermark(storage, None);
        if stop >= 1 {
            remove!(storage.reverse_commitments_root_map(), |_| true);
            remove!(storage.commitments_root_map(), |height| stop >= 2 || *height < 16);
        }
        if stop >= 2 {
            remove!(storage.commitment_count_map(), |_| true);
            remove!(storage.reverse_commitment_leaf_map(), |_| true);
            remove!(storage.commitment_leaf_map(), |index| index % 2 == 0);
        }
    }

    /// Ensures the next open finishes a clear of the maps that stopped after any of its batches, and then
    /// builds the maps a store opened with its anchor height from the start has. The clears follow a raised
    /// anchor height, an anchor height gone, and a failed size check, which keeps the anchor height.
    #[test]
    fn test_interrupted_clear_is_finished() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        let next = sample_block(blocks.last().unwrap(), &[1], rng);
        for (written_with, reopened_with) in
            [(Some(8), Some(ANCHOR_HEIGHT)), (Some(ANCHOR_HEIGHT), None), (Some(ANCHOR_HEIGHT), Some(ANCHOR_HEIGHT))]
        {
            let clean = open_memory(reopened_with);
            for block in &blocks {
                clean.insert(block).unwrap();
            }
            let expected = snapshot(&clean);
            clean.insert(&next).unwrap();
            let expected_after_next = snapshot(&clean);

            for stop in 0..3 {
                let context = format!("written with {written_with:?}, reopened with {reopened_with:?}, stop {stop}");
                let store = open_memory(written_with);
                for block in &blocks {
                    store.insert(block).unwrap();
                }
                interrupt_clear(&store.storage, stop);
                let store = BlockStore::from_storage(store.storage.clone(), None, reopened_with, None).unwrap();
                assert!(!is_ready(&store), "{context}");
                catch_up(&store, STEP_HEIGHTS).unwrap();
                assert_eq!(snapshot(&store), expected, "{context}");
                // The next block registers the same anchors as in the clean store.
                store.insert(&next).unwrap();
                assert_eq!(snapshot(&store), expected_after_next, "{context}");
                // No root below a later anchor height is left.
                let store = BlockStore::from_storage(store.storage.clone(), None, Some(tip + 5), None).unwrap();
                catch_up(&store, STEP_HEIGHTS).unwrap();
                assert!(snapshot(&store).maps.root_map.is_empty(), "{context}");
                assert_eq!(store.get_commitments_root(12).unwrap(), None, "{context}");
            }
        }
    }

    /// Ensures the steps build the same maps as live inserts, with in-memory storage.
    #[test]
    fn test_steps_rebuild_the_commitments_maps() {
        check_steps_rebuild(open_memory(Some(ANCHOR_HEIGHT)), |store| {
            BlockStore::from_storage(store.storage.clone(), None, Some(ANCHOR_HEIGHT), None)
        });
    }

    /// Ensures the steps build the same maps as a live insert for a block that holds signed executions and
    /// built-in transactions, accepted and rejected, beside an execution with record outputs. A transaction
    /// without transitions adds no leaf.
    #[test]
    fn test_steps_rebuild_a_block_with_signed_transactions() {
        use snarkvm_ledger_test_helpers::{sample_builtin_transaction, sample_signed_execution_transaction};

        let rng = &mut TestRng::default();
        let operations = |count: usize, rng: &mut TestRng| -> Vec<FinalizeOperation<CurrentNetwork>> {
            (0..count)
                .map(|_| FinalizeOperation::UpdateKeyValue(Uniform::rand(rng), Uniform::rand(rng), Uniform::rand(rng)))
                .collect()
        };
        let execution = sample_execution(vec![sample_transition(sample_outputs(2, rng), rng)], None, rng);
        let transactions = [
            ConfirmedTransaction::accepted_signed_execution(
                0,
                sample_signed_execution_transaction(rng),
                operations(3, rng),
            ),
            ConfirmedTransaction::accepted_execute(1, execution, vec![]),
            ConfirmedTransaction::accepted_builtin(2, sample_builtin_transaction(rng), operations(3, rng)),
            ConfirmedTransaction::rejected_signed_execution(
                3,
                sample_signed_execution_transaction(rng),
                operations(1, rng),
            ),
            ConfirmedTransaction::rejected_builtin(4, sample_builtin_transaction(rng), operations(1, rng)),
        ]
        .map(Result::unwrap);
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let block =
            sample_successor_block_with_transactions(&genesis, Transactions::from_iter(transactions), vec![], rng);

        let store = open_memory(Some(ANCHOR_HEIGHT));
        store.insert(&genesis).unwrap();
        let leaves_before = snapshot(&store).leaves;
        store.insert(&block).unwrap();
        let expected = snapshot(&store);
        assert_eq!(expected.leaves, leaves_before + 2);

        clear_commitments_maps(&store.storage);
        let store = BlockStore::from_storage(store.storage.clone(), None, Some(ANCHOR_HEIGHT), None).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected);
    }

    /// Ensures the steps build the same maps as live inserts, with RocksDB storage, reopened.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_steps_rebuild_the_commitments_maps_rocksdb() {
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        let reopen = |store: BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>| {
            drop(store);
            open_rocks(&storage_mode, Some(ANCHOR_HEIGHT))
        };
        check_steps_rebuild(open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap(), reopen);
    }

    /// Times the steps over a RocksDB chain of `CTREE_BENCH_BLOCKS` blocks with 3 record commitments each,
    /// in chunks of 10,000 heights, and the open's reload of the tree they build with the chunk of leaves
    /// production uses. Does nothing without the variable. Run it with `--release --ignored --nocapture`.
    #[cfg(feature = "rocks")]
    #[test]
    #[ignore = "a timing, not a check"]
    fn time_commitments_tree_steps() {
        let Ok(num_blocks) = std::env::var("CTREE_BENCH_BLOCKS") else {
            return;
        };
        let num_blocks: u32 = num_blocks.parse().unwrap();
        let rng = &mut TestRng::default();
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        let store = open_rocks(&storage_mode, Some(num_blocks / 2)).unwrap();
        let mut previous = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        store.insert(&previous).unwrap();
        let timer = Instant::now();
        for _ in 1..num_blocks {
            let block = sample_block(&previous, &[2, 1], rng);
            store.insert(&block).unwrap();
            previous = block;
        }
        println!("Inserted {num_blocks} blocks in {:.1} s", timer.elapsed().as_secs_f64());
        let expected = store.current_commitments_root().unwrap();

        clear_commitments_maps(&store.storage);
        drop(store);
        let store = open_rocks(&storage_mode, Some(num_blocks / 2)).unwrap();
        let timer = Instant::now();
        let steps = catch_up(&store, 10_000).unwrap();
        println!(
            "{steps} steps over {num_blocks} blocks, {} leaves: {:.2} s",
            snapshot(&store).leaves,
            timer.elapsed().as_secs_f64()
        );
        assert_eq!(store.current_commitments_root().unwrap(), expected);

        // The open reloads the tree with a small chunk of leaves in unit tests, so this reloads it directly.
        drop(store);
        let storage = BlockDB::<CurrentNetwork>::open(storage_mode).unwrap();
        let watermark = get_commitments_watermark(&storage).unwrap().unwrap();
        let timer = Instant::now();
        let tree = load_commitments_tree(&storage, &watermark, COMMITMENTS_LOAD_CHUNK_LEAVES).unwrap();
        println!("Reload of the tree of {} leaves: {:.2} s", watermark.leaves, timer.elapsed().as_secs_f64());
        assert_eq!(*tree.root(), *expected);
    }

    /// Ensures the paths for leaves at the edges of the tree, of blocks and of powers of two verify
    /// against the returned root, which is an anchor, and that requests for unknown commitments fail.
    #[test]
    fn test_commitment_paths() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = open_memory(Some(0));
        for block in &blocks {
            store.insert(block).unwrap();
        }
        let leaves = leaves_of(&blocks);
        let last = leaves.len() - 1;
        // The last leaf of each block with leaves, and the first leaf after it.
        let mut indexes = vec![0, 1, 7, 8, 15, 16, 31, 32, last];
        let mut end = 0;
        for block in &blocks {
            let count = block.commitments().count();
            if count > 0 && end > 0 && end + count <= leaves.len() {
                indexes.extend([end - 1, end]);
            }
            end += count;
        }
        assert!(last >= 32, "The chain must cross 32 leaves");

        for chunk in indexes.chunks(CurrentNetwork::MAX_INPUTS) {
            let commitments = chunk.iter().map(|index| leaves[*index]).collect::<Vec<_>>();
            let (root, paths) = store.get_commitment_paths(&commitments).unwrap();
            assert_eq!(root, store.current_commitments_root().unwrap());
            assert!(store.contains_commitments_root(&root).unwrap());
            for ((index, commitment), path) in chunk.iter().zip_eq(&commitments).zip_eq(&paths) {
                assert_eq!(*path.leaf_index(), u64::try_from(*index).unwrap());
                assert!(CurrentNetwork::verify_merkle_path_bhp(path, &root, &commitment.to_bits_le()));
                assert_eq!(store.find_commitment_leaf_index(commitment).unwrap(), Some(u64::try_from(*index).unwrap()));
            }
        }

        // An unknown commitment has no leaf, and a request for it fails.
        let unknown = Field::rand(rng);
        assert_eq!(store.find_commitment_leaf_index(&unknown).unwrap(), None);
        assert!(store.get_commitment_paths(&[leaves[0], unknown]).is_err());
        // Too many commitments fail.
        let max = BlockStore::<CurrentNetwork, BlockMemory<CurrentNetwork>>::MAX_COMMITMENT_PATHS;
        assert_eq!(max, Transaction::<CurrentNetwork>::MAX_TRANSITIONS * CurrentNetwork::MAX_INPUTS);
        assert!(store.get_commitment_paths(&vec![leaves[0]; max + 1]).is_err());
        // As many commitments as one execution can spend succeed, more than one transition's inputs.
        let commitments = leaves.iter().copied().cycle().take(max).collect::<Vec<_>>();
        assert!(commitments.len() > CurrentNetwork::MAX_INPUTS);
        let (root, paths) = store.get_commitment_paths(&commitments).unwrap();
        for (commitment, path) in commitments.iter().zip_eq(&paths) {
            assert!(CurrentNetwork::verify_merkle_path_bhp(path, &root, &commitment.to_bits_le()));
        }
        // The leaf count after each block delimits its leaves.
        let mut count = 0;
        for (height, block) in (0..).zip(&blocks) {
            count += u64::try_from(block.commitments().count()).unwrap();
            assert_eq!(store.get_commitment_count(height).unwrap(), Some(count));
            let root = store.get_commitments_root(height).unwrap().unwrap();
            assert!(store.find_block_height_from_commitments_root(&root).unwrap().is_some_and(|first| first <= height));
        }
        assert_eq!(store.get_commitment_count(u32::try_from(blocks.len()).unwrap()).unwrap(), None);
    }

    /// Ensures the paths from leaf indexes that were read before the lock are right: after an insert, which
    /// adds a commitment that had no leaf, and after a removal, which moves a commitment to another leaf.
    #[test]
    fn test_commitment_paths_from_leaf_indexes_read_before_an_insert_or_a_removal() {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let base = u64::try_from(genesis.commitments().count()).unwrap();
        let (first, moved, late) = (Field::rand(rng), Field::rand(rng), Field::rand(rng));
        let block = sample_block_with_commitments(&genesis, &[first, moved], rng);
        let store = open_memory(Some(0));
        store.insert(&genesis).unwrap();
        store.insert(&block).unwrap();
        let check = |commitments: &[Field<CurrentNetwork>], leaf_indexes: &[Option<u64>], epoch, expected: &[u64]| {
            let (root, paths) = store.prove_commitment_paths(commitments, leaf_indexes, epoch).unwrap();
            assert_eq!(root, store.current_commitments_root().unwrap());
            for ((commitment, path), expected) in commitments.iter().zip_eq(&paths).zip_eq(expected) {
                assert_eq!(*path.leaf_index(), *expected);
                assert!(CurrentNetwork::verify_merkle_path_bhp(path, &root, &commitment.to_bits_le()));
            }
        };

        // An insert after the reads gives `late` a leaf.
        let commitments = [first, late, moved];
        let (leaf_indexes, epoch) = store.find_commitment_leaf_indexes(&commitments).unwrap();
        assert_eq!(leaf_indexes, [Some(base), None, Some(base + 1)]);
        store.insert(&sample_block_with_commitments(&block, &[late], rng)).unwrap();
        check(&commitments, &leaf_indexes, epoch, &[base, base + 2, base + 1]);

        // A removal after the reads, and another block, move `moved` and leave `late` without a leaf.
        let (leaf_indexes, epoch) = store.find_commitment_leaf_indexes(&commitments).unwrap();
        assert_eq!(leaf_indexes, [Some(base), Some(base + 2), Some(base + 1)]);
        store.remove_last_n(2).unwrap();
        store.insert(&sample_block_with_commitments(&genesis, &[first, Field::rand(rng), moved], rng)).unwrap();
        check(&[first, moved], &[leaf_indexes[0], leaf_indexes[2]], epoch, &[base, base + 2]);
        let error = store.prove_commitment_paths(&commitments, &leaf_indexes, epoch).unwrap_err();
        assert_eq!(error.to_string(), format!("Commitment '{late}' does not exist"));
    }

    /// Ensures a record commitment that occurs more than once keeps the leaf index of its first leaf, whether
    /// the maps were written by inserts or by the steps, and after the blocks with its later leaves are
    /// removed.
    #[test]
    fn test_repeated_commitment_keeps_its_first_leaf_index() {
        let rng = &mut TestRng::default();
        let (blocks, repeated) = sample_chain_with_a_repeated_commitment(rng);
        let first = u64::try_from(blocks[0].commitments().count()).unwrap() + 1;
        let store = open_memory(Some(0));
        for block in &blocks {
            store.insert(block).unwrap();
        }
        assert_eq!(store.find_commitment_leaf_index(&repeated).unwrap(), Some(first));
        let (root, paths) = store.get_commitment_paths(&[repeated]).unwrap();
        assert_eq!(*paths[0].leaf_index(), first);
        assert!(CurrentNetwork::verify_merkle_path_bhp(&paths[0], &root, &repeated.to_bits_le()));

        // The steps write the same maps, with the repeats in one chunk and across chunks. The size check then
        // fails on the repeat and removes the watermark, so the maps match but for it.
        let live = snapshot(&store).maps;
        for chunk_heights in [1, 2, 4] {
            clear_commitments_maps(&store.storage);
            let steps = BlockStore::from_storage(store.storage.clone(), None, Some(0), None).unwrap();
            let error = catch_up(&steps, chunk_heights).unwrap_err();
            assert!(error.to_string().contains("repeat the commitment of an earlier leaf"), "{error}");
            let built = maps(&store.storage);
            assert_eq!(built.watermark, None);
            assert_eq!(Maps { watermark: live.watermark, ..built }, live, "chunks of {chunk_heights}");
        }
        // The removals below run on a store whose maps inserts wrote.
        let store = open_memory(Some(0));
        for block in &blocks {
            store.insert(block).unwrap();
        }

        // The transition store cannot remove the first block afterwards: the removal of the third removed
        // the record that both hold.
        for _ in 0..2 {
            store.remove_last_n(1).unwrap();
            assert_eq!(store.find_commitment_leaf_index(&repeated).unwrap(), Some(first));
        }
    }

    /// Ensures the steps' size check fails on a chain in which a record commitment occurs more than once,
    /// says what it compared and found, and removes the watermark, so that the next steps clear the maps,
    /// build them again and fail the same way.
    #[test]
    fn test_size_check_reports_a_repeated_commitment() {
        let rng = &mut TestRng::default();
        let (blocks, _) = sample_chain_with_a_repeated_commitment(rng);
        let store = open_memory(Some(0));
        for block in &blocks {
            store.insert(block).unwrap();
        }
        let leaves = leaves_of(&blocks).len();
        // A store written without the maps, as by an earlier version.
        clear_commitments_maps(&store.storage);
        let store = BlockStore::from_storage(store.storage.clone(), None, Some(0), None).unwrap();
        for _ in 0..2 {
            let error = catch_up(&store, STEP_HEIGHTS).unwrap_err().to_string();
            assert!(!is_ready(&store));
            for expected in [
                format!("appended {leaves} leaves"),
                format!("{} distinct commitments", leaves - 2),
                format!("holds {} record commitments", leaves - 2),
                "leaves that repeat the commitment of an earlier leaf: 2".to_string(),
            ] {
                assert!(error.contains(&expected), "'{expected}' is missing from: {error}");
            }
            // The transition store agrees with the leaves' distinct commitments.
            assert!(!error.contains("disagree"), "{error}");
            let storage = &store.storage;
            assert!(get_commitments_watermark::<CurrentNetwork, _>(storage).unwrap().is_none());
            // The next steps clear the maps before they build them again.
            while commitments_maps_hold_entries::<CurrentNetwork, _>(storage) {
                let progress = store.advance_commitments_tree(STEP_HEIGHTS).unwrap();
                assert_eq!(progress.watermark_height, None);
            }
            assert_eq!(storage.commitment_leaf_map().len_confirmed(), 0);
            assert_eq!(storage.commitment_count_map().len_confirmed(), 0);
            assert_eq!(storage.commitments_root_map().len_confirmed(), 0);
            assert_eq!(storage.reverse_commitments_root_map().len_confirmed(), 0);
            assert_eq!(storage.reverse_commitment_leaf_map().len_confirmed(), 0);
        }
    }

    /// Ensures the leaf index and the path of every leaf of chains whose second block holds a private fee's
    /// record: of a rejected execution, and of an accepted execution after its transition's records.
    #[test]
    fn test_leaf_index_of_fee_commitments() {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        // The two private fees are the same fee, so each goes in its own chain.
        let fee = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_execution(rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::rejected_execute(0, fee, rejected, vec![]).unwrap()]);
        let rejected_block = sample_successor_block_with_transactions(&genesis, transactions, vec![], rng);
        let fee = snarkvm_ledger_test_helpers::sample_fee_private_hardcoded(rng);
        let fee_commitment = *fee.transition().commitments().next().unwrap();
        let execution = sample_execution(vec![sample_transition(sample_outputs(2, rng), rng)], Some(fee), rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::accepted_execute(0, execution, vec![]).unwrap()]);
        let accepted_block = sample_successor_block_with_transactions(&genesis, transactions, vec![], rng);
        assert_eq!(accepted_block.commitments().last(), Some(&fee_commitment));

        for blocks in [[genesis.clone(), rejected_block], [genesis, accepted_block]] {
            let store = open_memory(Some(0));
            for block in &blocks {
                store.insert(block).unwrap();
            }
            for (index, leaf) in (0..).zip(leaves_of(&blocks)) {
                assert_eq!(store.find_commitment_leaf_index(&leaf).unwrap(), Some(index), "leaf {index}");
                let (root, paths) = store.get_commitment_paths(&[leaf]).unwrap();
                assert_eq!(*paths[0].leaf_index(), index);
                assert!(CurrentNetwork::verify_merkle_path_bhp(&paths[0], &root, &leaf.to_bits_le()));
            }
        }
    }

    /// Ensures a secondary RocksDB instance opened while its primary has not finished the maps opens behind,
    /// and rejects every read of the record commitments tree and every step, instead of answering from the
    /// maps it has. The maps are cleared, built up to a block below the tip, cleared partway, or reach the
    /// tip with a watermark that is not checked. Inserts and removals fail too, as a secondary instance
    /// writes nothing.
    ///
    /// Only one non-test database can be open per process, so each instance runs in its own.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_secondary_rejects_incomplete_commitments_maps() {
        use std::{env, path::PathBuf, process::Command};

        const ROLE: &str = "INCOMPLETE_MAPS_TEST_ROLE";
        const STATE: &str = "INCOMPLETE_MAPS_TEST_STATE";
        const PRIMARY: &str = "INCOMPLETE_MAPS_TEST_PRIMARY";
        const SECONDARY: &str = "INCOMPLETE_MAPS_TEST_SECONDARY";

        if let Ok(role) = env::var(ROLE) {
            let rng = &mut TestRng::from_seed(1);
            let blocks = sample_chain(rng);
            let tip = u32::try_from(blocks.len() - 1).unwrap();
            let primary = PathBuf::from(env::var(PRIMARY).unwrap());
            if role == "primary" {
                let storage = BlockDB::open(StorageMode::Custom(primary, None)).unwrap();
                let store = BlockStore::from_storage(storage, None, Some(ANCHOR_HEIGHT), None).unwrap();
                for block in &blocks {
                    store.insert(block).unwrap();
                }
                let storage = &store.storage;
                match env::var(STATE).unwrap().as_str() {
                    "cleared" => clear_commitments_maps(storage),
                    "built partway" => {
                        clear_commitments_maps(storage);
                        let steps = BlockStore::from_storage(storage.clone(), None, Some(ANCHOR_HEIGHT), None).unwrap();
                        build_up_to(&steps, 4, tip - 4);
                    }
                    "not checked" => {
                        let watermark = maps(storage).watermark.unwrap();
                        set_watermark(storage, Some(CommitmentsWatermark { size_checked: false, ..watermark }));
                    }
                    "under a watermark that does not parse" => {
                        let write = CommitmentsMapsWrite { watermark: Some(Some(vec![7; 10])), ..Default::default() };
                        storage.write_commitments_outside_batch(write).unwrap();
                    }
                    _ => interrupt_clear(storage, 1),
                }
                return;
            }
            let secondary = PathBuf::from(env::var(SECONDARY).unwrap());
            let storage = BlockDB::open(StorageMode::Custom(primary, Some(secondary))).unwrap();
            let store = BlockStore::from_storage(storage, None, Some(ANCHOR_HEIGHT), None).unwrap();
            assert_eq!(store.current_block_height(), tip);
            let leaf = leaves_of(&blocks)[0];
            let root = CommitmentsRoot::rand(rng);
            let next = sample_block(&blocks[tip as usize], &[1], rng);
            assert!(!is_ready(&store));
            let errors = [
                store.current_commitments_root().err(),
                store.contains_commitments_root(&root).err(),
                store.get_commitments_root(ANCHOR_HEIGHT).err(),
                store.find_block_height_from_commitments_root(&root).err(),
                store.get_commitment_count(0).err(),
                store.find_commitment_leaf_index(&leaf).err(),
                store.get_commitment_paths(&[leaf]).err(),
                store.commitments_root_after(tip + 1, next.transactions()).err(),
            ];
            for (call, error) in errors.into_iter().enumerate() {
                let Some(error) = error else { panic!("Call {call} succeeded") };
                assert!(matches!(error, CommitmentsTreeError::Behind), "call {call}: {error}");
            }
            let error = store.advance_commitments_tree(STEP_HEIGHTS).unwrap_err();
            assert!(error.to_string().contains(COMMITMENTS_TREE_BEHIND), "{error}");
            assert!(store.insert(&next).is_err());
            assert!(store.insert_deferring_block_tree(&next).is_err());
            assert!(store.remove_last_n(1).is_err());
            assert_eq!(store.current_block_height(), tip);
            assert!(!is_ready(&store));
            // The progress is readable. A watermark that does not parse counts as none, and stays.
            let state = env::var(STATE).unwrap();
            let watermark_height = match state.as_str() {
                "built partway" => Some(tip - 4),
                "not checked" => Some(tip),
                _ => None,
            };
            let progress = CommitmentsTreeProgress { ready: false, watermark_height, tip_height: Some(tip) };
            assert_eq!(store.commitments_progress().unwrap(), progress);
            if state == "under a watermark that does not parse" {
                let metadata = store.storage.block_metadata_map();
                let stored = metadata.get_confirmed(&BlockMetadataKey::CommitmentsTree).unwrap();
                assert_eq!(stored.map(|bytes| bytes.into_owned()), Some(vec![7; 10]));
            }
            return;
        }

        let states =
            ["cleared", "built partway", "not checked", "cleared partway", "under a watermark that does not parse"];
        for state in states {
            let (primary, secondary) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            for role in ["primary", "secondary"] {
                let output = Command::new(env::current_exe().unwrap())
                    .args([
                        "block::commitments_tree::tests::test_secondary_rejects_incomplete_commitments_maps",
                        "--exact",
                    ])
                    .env(ROLE, role)
                    .env(STATE, state)
                    .env(PRIMARY, primary.path())
                    .env(SECONDARY, secondary.path())
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(output.status.success(), "{role} failed with the maps {state}: {stdout}");
                // A test name that matches nothing also exits successfully.
                assert!(stdout.contains("1 passed"), "{role} ran no test with the maps {state}: {stdout}");
            }
        }
    }

    /// Returns the record commitments of `block` from its outputs, naming the output kinds that are leaves.
    fn record_outputs(block: &Block<CurrentNetwork>) -> Vec<Field<CurrentNetwork>> {
        block
            .transactions()
            .iter()
            .flat_map(|confirmed| confirmed.transaction().transitions())
            .flat_map(Transition::outputs)
            .filter_map(|output| match output {
                Output::Record(commitment, ..) | Output::RecordWithDynamicID(commitment, ..) => Some(*commitment),
                Output::Constant(..)
                | Output::Public(..)
                | Output::Private(..)
                | Output::Future(..)
                | Output::ExternalRecord(..)
                | Output::DynamicRecord(..)
                | Output::ExternalRecordWithDynamicID(..) => None,
            })
            .collect()
    }

    /// Inserts `blocks` and checks, for each, that `Block::commitments` yields exactly the record outputs
    /// of its confirmed transactions' transitions in order, that the startup pass reads the same from the
    /// maps of IDs, that it adds `expected[i]` leaves, and that `commitments_root_after` gave the root that
    /// the insert leaves. Then checks that the leaves are the keys of the record map.
    fn check_leaves_of_blocks(blocks: &[Block<CurrentNetwork>], expected: &[usize]) {
        let store = open_memory(Some(0));
        for (block, expected) in blocks.iter().zip_eq(expected) {
            let root_after = store.commitments_root_after(block.height(), block.transactions()).unwrap();
            store.insert(block).unwrap();
            assert_eq!(store.current_commitments_root().unwrap(), root_after, "block {}", block.height());
            let commitments = block.commitments().copied().collect::<Vec<_>>();
            assert_eq!(commitments, record_outputs(block), "block {}", block.height());
            assert_eq!(commitments.len(), *expected, "block {}", block.height());
            let (block_hash, read) = read_block_commitments(&store.storage, block.height()).unwrap();
            assert_eq!((block_hash, read), (block.hash(), commitments));
        }
        assert_tree_holds(&store, blocks, Some(0));
        let leaves = leaves_of(blocks).into_iter().sorted().collect::<Vec<_>>();
        let records = store.transition_store().commitments().map(|commitment| *commitment).sorted().collect::<Vec<_>>();
        assert_eq!(leaves, records);
        assert_eq!(store.transition_store().num_commitments(), leaves.len());
        // An output that is not a record has no path.
        let external =
            blocks.iter().flat_map(|block| block.transitions()).flat_map(Transition::outputs).find_map(|output| {
                match output {
                    Output::ExternalRecord(id) => Some(*id),
                    _ => None,
                }
            });
        if let Some(external) = external {
            assert!(store.get_commitment_paths(&[external]).is_err());
        }
    }

    /// Ensures the leaves of executions, rejected executions and aborted transactions: every output kind,
    /// the fee after the execution transitions, the fee alone of a rejected execution, and nothing of an
    /// aborted transaction.
    #[test]
    fn test_leaves_of_transactions() {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let genesis_leaves = genesis.commitments().count();
        assert!(genesis_leaves > 0);

        // A rejected execution with a private fee, and an aborted transaction.
        let fee = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_execution(rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::rejected_execute(0, fee, rejected, vec![]).unwrap()]);
        let block_1 = sample_successor_block_with_transactions(
            &genesis,
            transactions,
            vec![rng.random::<Field<CurrentNetwork>>().into()],
            rng,
        );
        // A block without transactions.
        let block_2 = sample_successor_block(&block_1, rng);
        // An execution of a transition with every kind of output and a transition with fresh records,
        // with a public fee.
        let every_output =
            snarkvm_ledger_test_helpers::sample_outputs().into_iter().skip(1).map(|(_, output)| output).collect();
        let transitions = vec![sample_transition(every_output, rng), sample_transition(sample_outputs(3, rng), rng)];
        let fee = snarkvm_ledger_test_helpers::sample_fee_public_hardcoded(rng);
        let execution = sample_execution(transitions, Some(fee), rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::accepted_execute(0, execution, vec![]).unwrap()]);
        let block_3 = sample_successor_block_with_transactions(&block_2, transactions, vec![], rng);

        check_leaves_of_blocks(&[genesis, block_1, block_2, block_3], &[genesis_leaves, 1, 0, 4 + 3]);
    }

    /// Ensures the leaves of an execution with a private fee end with the fee's, and that a rejected
    /// deployment with a public fee adds none.
    #[test]
    fn test_leaves_of_fees_and_rejected_deployments() {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let genesis_leaves = genesis.commitments().count();

        let fee = snarkvm_ledger_test_helpers::sample_fee_private_hardcoded(rng);
        let fee_commitment = *fee.transition().commitments().next().unwrap();
        let execution = sample_execution(vec![sample_transition(sample_outputs(2, rng), rng)], Some(fee), rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::accepted_execute(0, execution, vec![]).unwrap()]);
        let block_1 = sample_successor_block_with_transactions(&genesis, transactions, vec![], rng);
        assert_eq!(block_1.commitments().last(), Some(&fee_commitment));

        let fee = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_deployment(1, 0, false, rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::rejected_deploy(0, fee, rejected, vec![]).unwrap()]);
        let block_2 = sample_successor_block_with_transactions(&block_1, transactions, vec![], rng);

        check_leaves_of_blocks(&[genesis, block_1, block_2], &[genesis_leaves, 3, 0]);
    }

    /// Ensures the steps read the leaves of transactions with a fee from RocksDB storage, which reads the
    /// ID of a fee's transition from the start of the fee's row: a rejected execution with a private fee,
    /// an accepted execution with a public fee, and a rejected deployment. The leaves that a step reads
    /// are the block's record commitments, and the maps that the steps build equal the maps of inserts.
    ///
    /// A public fee has no record, so the steps find the same leaves with any ID for its transition. The
    /// record of the private fee is a leaf only if the ID that is read is the fee's.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_steps_read_the_leaves_of_fees_rocksdb() {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let genesis_leaves = genesis.commitments().count();

        let fee = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_execution(rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::rejected_execute(0, fee, rejected, vec![]).unwrap()]);
        let block_1 = sample_successor_block_with_transactions(&genesis, transactions, vec![], rng);

        let fee = snarkvm_ledger_test_helpers::sample_fee_public_hardcoded(rng);
        let execution = sample_execution(vec![sample_transition(sample_outputs(2, rng), rng)], Some(fee), rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::accepted_execute(0, execution, vec![]).unwrap()]);
        let block_2 = sample_successor_block_with_transactions(&block_1, transactions, vec![], rng);

        // The test helpers have one public fee, so the fee transaction is the fee of the execution above.
        let fee = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_deployment(1, 0, false, rng);
        let transactions =
            Transactions::from_iter([ConfirmedTransaction::rejected_deploy(0, fee, rejected, vec![]).unwrap()]);
        let block_3 = sample_successor_block_with_transactions(&block_2, transactions, vec![], rng);

        let blocks = [genesis, block_1, block_2, block_3];
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        let store = open_rocks(&storage_mode, Some(0)).unwrap();
        for (block, expected) in blocks.iter().zip_eq([genesis_leaves, 1, 2, 0]) {
            store.insert(block).unwrap();
            let commitments = block.commitments().copied().collect::<Vec<_>>();
            assert_eq!(commitments.len(), expected, "block {}", block.height());
            let (block_hash, read) = read_block_commitments(&store.storage, block.height()).unwrap();
            assert_eq!((block_hash, read), (block.hash(), commitments), "block {}", block.height());
        }
        assert_tree_holds(&store, &blocks, Some(0));
        let inserted = snapshot(&store);

        clear_commitments_maps(&store.storage);
        drop(store);
        let store = open_rocks(&storage_mode, Some(0)).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, 2).unwrap();
        assert_eq!(snapshot(&store), inserted);
    }

    /// Checks that the map `$map` of `$storage` joins the storage's atomic batches: each lifecycle method
    /// of the storage reaches it. `$entries` are four distinct entries.
    macro_rules! check_map_joins_the_batches {
        ($storage:expr, $map:ident, $entries:expr) => {{
            let storage = &$storage;
            let [(k1, v1), (k2, v2), (k3, v3), (k4, v4)] = $entries;
            let map = || storage.$map();

            // `is_atomic_in_progress` sees the map's batch.
            map().start_atomic();
            assert!(storage.is_atomic_in_progress(), "is_atomic_in_progress misses {}", stringify!($map));
            map().abort_atomic();
            assert!(!storage.is_atomic_in_progress());

            // `start_atomic` and `finish_atomic` reach the map.
            atomic_batch_scope!(storage, { map().insert(k1, v1) }).unwrap();
            assert!(map().contains_key_confirmed(&k1).unwrap(), "finish_atomic misses {}", stringify!($map));

            // `start_atomic` and `abort_atomic` reach the map.
            let result: Result<()> = atomic_batch_scope!(storage, {
                map().insert(k2, v2.clone())?;
                bail!("Injected failure")
            });
            assert!(result.is_err());
            assert!(
                !map().contains_key_confirmed(&k2).unwrap(),
                "start_atomic or abort_atomic misses {}",
                stringify!($map)
            );
            assert!(!storage.is_atomic_in_progress(), "abort_atomic misses {}", stringify!($map));

            // `atomic_checkpoint` and `atomic_rewind` reach the map: a failed nested scope drops only its
            // own writes.
            atomic_batch_scope!(storage, {
                map().insert(k3, v3.clone())?;
                let nested: Result<()> = atomic_batch_scope!(storage, {
                    map().insert(k2, v2.clone())?;
                    bail!("Injected failure")
                });
                assert!(nested.is_err());
                Ok(())
            })
            .unwrap();
            assert!(map().contains_key_confirmed(&k3).unwrap(), "atomic_checkpoint misses {}", stringify!($map));
            assert!(!map().contains_key_confirmed(&k2).unwrap(), "atomic_rewind misses {}", stringify!($map));

            // `clear_latest_checkpoint` reaches the map: after a nested scope succeeds, its enclosing scope
            // rewinds to its own checkpoint.
            atomic_batch_scope!(storage, {
                let middle: Result<()> = atomic_batch_scope!(storage, {
                    map().insert(k4, v4)?;
                    atomic_batch_scope!(storage, { map().insert(k2, v2) })?;
                    bail!("Injected failure")
                });
                assert!(middle.is_err());
                Ok(())
            })
            .unwrap();
            assert!(!map().contains_key_confirmed(&k4).unwrap(), "clear_latest_checkpoint misses {}", stringify!($map));
            assert!(!map().contains_key_confirmed(&k2).unwrap());
        }};
    }

    /// Checks that every map of the commitments tree joins the storage's atomic batches.
    fn check_maps_join_the_batches<B: BlockStorage<CurrentNetwork>>(storage: B) {
        let field = |i: u32| Field::<CurrentNetwork>::from_u32(i);
        let root = |i: u32| CommitmentsRoot::from(field(i));
        check_map_joins_the_batches!(storage, commitment_leaf_map, [
            (1, field(1)),
            (2, field(2)),
            (3, field(3)),
            (4, field(4))
        ]);
        check_map_joins_the_batches!(storage, commitment_count_map, [(1, 1u64), (2, 2), (3, 3), (4, 4)]);
        check_map_joins_the_batches!(storage, commitments_root_map, [
            (1, root(1)),
            (2, root(2)),
            (3, root(3)),
            (4, root(4))
        ]);
        check_map_joins_the_batches!(storage, reverse_commitments_root_map, [
            (root(1), 1u32),
            (root(2), 2),
            (root(3), 3),
            (root(4), 4)
        ]);
        check_map_joins_the_batches!(storage, reverse_commitment_leaf_map, [
            (field(1), 1u64),
            (field(2), 2),
            (field(3), 3),
            (field(4), 4)
        ]);
    }

    /// Ensures every map of the commitments tree is in every atomic lifecycle method, with in-memory storage.
    #[test]
    fn test_commitments_maps_join_the_batches() {
        check_maps_join_the_batches(BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap());
    }

    /// Ensures every map of the commitments tree is in every atomic lifecycle method, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_commitments_maps_join_the_batches_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        check_maps_join_the_batches(BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap());
    }

    /// Opens a new memory store over the storage of `store`, whose anchors start at `ANCHOR_HEIGHT`.
    fn reopen_memory(
        store: BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>,
    ) -> Result<BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>> {
        reopen_memory_with_index(store, None)
    }

    /// Does what `reopen_memory` does, as the store of a network with the upgrade leaf index `index`.
    fn reopen_memory_with_index(
        store: BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>,
        index: Option<UpgradeLeafIndex>,
    ) -> Result<BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>> {
        BlockStore::from_storage(store.storage.clone(), None, Some(ANCHOR_HEIGHT), index)
    }

    /// Opens a fresh RocksDB store whose anchors start at `ANCHOR_HEIGHT`.
    #[cfg(feature = "rocks")]
    fn open_fresh_rocks() -> BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>> {
        open_rocks(&StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap()))), Some(ANCHOR_HEIGHT)).unwrap()
    }

    /// Closes `store` and opens its RocksDB storage again, as after a restart.
    #[cfg(feature = "rocks")]
    fn reopen_rocks(
        store: BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>,
    ) -> Result<BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>> {
        reopen_rocks_with_index(store, None)
    }

    /// Does what `reopen_rocks` does, as the store of a network with the upgrade leaf index `index`.
    #[cfg(feature = "rocks")]
    fn reopen_rocks_with_index(
        store: BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>,
        index: Option<UpgradeLeafIndex>,
    ) -> Result<BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>> {
        let storage_mode = store.storage_mode().clone();
        drop(store);
        open_rocks_with_index(&storage_mode, Some(ANCHOR_HEIGHT), index)
    }

    /// Inserts `blocks` into `store`, clears the maps, and returns a store reopened over the same storage,
    /// which is behind, as a store written by an earlier version opens.
    fn reopen_behind<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
        blocks: &[Block<CurrentNetwork>],
        reopen: &impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) -> BlockStore<CurrentNetwork, B> {
        for block in blocks {
            store.insert(block).unwrap();
        }
        clear_commitments_maps(&store.storage);
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        store
    }

    /// Returns the snapshot of a store over `blocks` whose maps only inserts wrote.
    fn inserted_snapshot(blocks: &[Block<CurrentNetwork>], anchor_height: Option<u32>) -> Snapshot {
        let store = open_memory(anchor_height);
        for block in blocks {
            store.insert(block).unwrap();
        }
        snapshot(&store)
    }

    /// Runs steps of `max_heights` heights until the tree is ready, checks the progress of each, and returns
    /// the number of steps.
    fn build_with_steps<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        max_heights: u32,
    ) -> u32 {
        let tip = store.current_block_height();
        let mut watermark = watermark_height(store);
        for steps in 1..=10_000 {
            let progress = store.advance_commitments_tree(max_heights).unwrap();
            assert_eq!(progress.tip_height, Some(tip));
            assert_eq!(progress.watermark_height, watermark_height(store));
            // A step writes at most `max_heights` blocks.
            let advanced = match (watermark, progress.watermark_height) {
                (None, None) => 0,
                (None, Some(height)) => height + 1,
                (Some(before), Some(after)) => after.checked_sub(before).unwrap(),
                (Some(_), None) => panic!("The watermark went away without a removal"),
            };
            assert!(advanced <= max_heights, "a step of {max_heights} heights wrote {advanced}");
            watermark = progress.watermark_height;
            assert_eq!(progress.ready, is_ready(store));
            if progress.ready {
                assert_eq!(watermark, Some(tip));
                return steps;
            }
        }
        panic!("The record commitments tree is not ready after 10,000 steps");
    }

    /// Checks that the maps a chain gets from steps alone equal the ones it gets from inserts alone, with
    /// chunks of one height, of several, and of more than the chain.
    fn check_steps_equal_inserts<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let num_blocks = u32::try_from(blocks.len()).unwrap();
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        for max_heights in [1, 2, 5, STEP_HEIGHTS, 1000] {
            let store = reopen_behind(open(), &blocks, &reopen);
            let steps = build_with_steps(&store, max_heights);
            assert_eq!(steps, num_blocks.div_ceil(max_heights), "chunks of {max_heights}");
            assert_eq!(snapshot(&store), expected, "chunks of {max_heights}");
            // A ready store's step does nothing.
            assert!(store.advance_commitments_tree(max_heights).unwrap().ready);
            assert_eq!(snapshot(&store), expected, "chunks of {max_heights}");
        }
    }

    /// Ensures the maps steps build equal the maps inserts write, with in-memory storage.
    #[test]
    fn test_steps_equal_inserts() {
        check_steps_equal_inserts(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures the maps steps build equal the maps inserts write, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_steps_equal_inserts_rocksdb() {
        check_steps_equal_inserts(open_fresh_rocks, reopen_rocks);
    }

    /// Ensures steps run in a rayon pool of one thread build the same maps and tree as steps run in the
    /// default pool, and as inserts.
    #[test]
    fn test_steps_in_one_thread_equal_steps_in_the_pool() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        let one_thread = rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        for in_one_thread in [true, false] {
            let store = reopen_behind(open_memory(Some(ANCHOR_HEIGHT)), &blocks, &reopen_memory);
            match in_one_thread {
                true => one_thread.install(|| catch_up(&store, 7)).unwrap(),
                false => catch_up(&store, 7).unwrap(),
            };
            assert_eq!(snapshot(&store), expected, "in one thread: {in_one_thread}");
        }
    }

    /// Checks that a store reopened after any number of steps, as after a crash between two steps, resumes
    /// and ends with the maps inserts write. The run starts from the leftovers of an interrupted clear, so it
    /// stops in the clear, in the rebuild of the steps' tree, between chunks, and before the switch to ready.
    fn check_steps_resume_after_reopen<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        const MAX_HEIGHTS: u32 = 3;
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        let interrupted = || {
            let store = open();
            for block in &blocks {
                store.insert(block).unwrap();
            }
            interrupt_clear(&store.storage, 0);
            let store = reopen(store).unwrap();
            assert!(!is_ready(&store));
            store
        };
        let total = catch_up(&interrupted(), MAX_HEIGHTS).unwrap();
        // The clear takes several steps, and so do the chunks.
        assert!(total > blocks.len() / 3 + 2, "{total} steps");
        for steps in 0..total {
            let store = interrupted();
            for _ in 0..steps {
                assert!(!store.advance_commitments_tree(MAX_HEIGHTS).unwrap().ready);
            }
            let store = reopen(store).unwrap();
            assert!(!is_ready(&store), "stopped after {steps} steps");
            catch_up(&store, MAX_HEIGHTS).unwrap();
            assert_eq!(snapshot(&store), expected, "stopped after {steps} steps");
        }
    }

    /// Ensures the steps resume after a reopen between any two steps, with in-memory storage.
    #[test]
    fn test_steps_resume_after_reopen() {
        check_steps_resume_after_reopen(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures the steps resume after a reopen between any two steps, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_steps_resume_after_reopen_rocksdb() {
        check_steps_resume_after_reopen(open_fresh_rocks, reopen_rocks);
    }

    /// Inserts `block` as the VM does with RocksDB: deferred, in a paused batch.
    fn insert_deferred<B: BlockStorage<CurrentNetwork>>(
        store: &BlockStore<CurrentNetwork, B>,
        block: &Block<CurrentNetwork>,
    ) {
        store.pause_atomic_writes().unwrap();
        store.insert_deferring_block_tree(block).unwrap();
        store.commit_paused_writes_and_publish_block_tree(block).unwrap();
    }

    /// Checks that blocks inserted while the tree is behind, directly and deferred, write nothing to the maps,
    /// that later steps pick them up, and that the result equals the maps inserts write.
    fn check_inserts_while_behind<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        let store = reopen_behind(open(), &blocks[..10], &reopen);
        for (i, block) in blocks[10..].iter().enumerate() {
            let before = maps(&store.storage);
            match i % 2 {
                0 => store.insert(block).unwrap(),
                _ => insert_deferred(&store, block),
            }
            assert_eq!(maps(&store.storage), before, "block {}", block.height());
            // One height per step: the maps stay as far behind as they start.
            let progress = store.advance_commitments_tree(1).unwrap();
            assert!(!progress.ready);
            assert_eq!(progress.tip_height, Some(block.height()));
        }
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected);
    }

    /// Ensures blocks inserted while the tree is behind are picked up by later steps, with in-memory storage.
    #[test]
    fn test_inserts_while_behind() {
        check_inserts_while_behind(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures blocks inserted while the tree is behind are picked up by later steps, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_inserts_while_behind_rocksdb() {
        check_inserts_while_behind(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that, while the tree is behind, removing blocks above the watermark changes nothing in the maps,
    /// that removing blocks at or below it rolls the maps back to those an insert-only store has at the new
    /// latest block, and that later steps build the maps of the chain that follows. Then removes every block.
    fn check_removals_while_behind<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        // The maps of an insert-only store at each height, but for the checked mark: while the tree is
        // behind, the steps and the removals leave the watermark without it.
        let ready = open_memory(Some(ANCHOR_HEIGHT));
        let mut maps_at = Vec::with_capacity(blocks.len());
        for block in &blocks {
            ready.insert(block).unwrap();
            maps_at.push(unchecked(maps(&ready.storage)));
        }

        let store = reopen_behind(open(), &blocks, &reopen);
        build_up_to(&store, 4, 15);
        let before = maps(&store.storage);
        assert_eq!(before, maps_at[15]);
        // Above the watermark.
        store.remove_last_n(3).unwrap();
        assert_eq!(maps(&store.storage), before);
        // Through the watermark.
        store.remove_last_n(8).unwrap();
        assert_eq!(store.current_block_height(), 13);
        assert_eq!(maps(&store.storage), maps_at[13]);
        assert!(!is_ready(&store));

        // A fork of other blocks follows, and the steps build its maps.
        let mut fork = blocks[..=13].to_vec();
        for records in [&[2][..], &[], &[1, 4], &[3]] {
            let block = sample_block(fork.last().unwrap(), records, rng);
            store.insert(&block).unwrap();
            fork.push(block);
        }
        catch_up(&store, 4).unwrap();
        assert_eq!(snapshot(&store), inserted_snapshot(&fork, Some(ANCHOR_HEIGHT)));

        // Removing every block of a store that is behind empties the maps, and a step makes it ready.
        let store = reopen_behind(open(), &blocks, &reopen);
        build_up_to(&store, 4, 3);
        store.remove_last_n(u32::try_from(blocks.len()).unwrap()).unwrap();
        assert_eq!(maps(&store.storage), maps(&open_memory(Some(ANCHOR_HEIGHT)).storage));
        catch_up(&store, 4).unwrap();
        assert_tree_holds(&store, &[], Some(ANCHOR_HEIGHT));
    }

    /// Ensures removals while the tree is behind roll the maps back only where they hold the removed blocks,
    /// with in-memory storage.
    #[test]
    fn test_removals_while_behind() {
        check_removals_while_behind(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures removals while the tree is behind roll the maps back only where they hold the removed blocks,
    /// with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_removals_while_behind_rocksdb() {
        check_removals_while_behind(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a removal between the reading and the writing half of a step makes the step write nothing:
    /// above the chunk the step read, into it, a removal of a block that is inserted again, and through the
    /// watermark. The steps then build the maps of the remaining chain.
    fn check_removal_between_the_halves_of_a_step<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = reopen_behind(open(), &blocks, &reopen);
        build_up_to(&store, 4, 7);
        // The number of blocks to remove, and the blocks to insert again before the writing half.
        let cases: [(u32, &[Block<CurrentNetwork>]); 4] = [(2, &[]), (13, &[]), (1, &blocks[9..=9]), (3, &[])];
        for (removed, inserted) in cases {
            let before = maps(&store.storage);
            let tip = store.current_block_height();
            let mut building = store.commitments_step.lock();
            let CommitmentsStep::Read(chunk) = store.read_commitments_chunk(&mut building, 4).unwrap() else {
                panic!("The step must read a chunk");
            };
            assert_eq!(chunk.start, 8);
            assert_eq!(chunk.blocks.len(), usize::try_from(tip.min(11) - 7).unwrap());
            store.remove_last_n(removed).unwrap();
            for block in inserted {
                store.insert(block).unwrap();
            }
            let after_removal = maps(&store.storage);
            let progress = store.write_commitments_chunk(&mut building, chunk).unwrap();
            drop(building);
            assert!(!progress.ready);
            assert_eq!(maps(&store.storage), after_removal, "removing {removed}");
            // Only the removal through the watermark changed the maps.
            assert_eq!(after_removal == before, removed != 3, "removing {removed}");
        }
        assert_eq!(store.current_block_height(), 6);
        for block in &blocks[7..] {
            store.insert(block).unwrap();
        }
        catch_up(&store, 4).unwrap();
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a removal between the halves of a step makes it write nothing, with in-memory storage.
    #[test]
    fn test_removal_between_the_halves_of_a_step() {
        check_removal_between_the_halves_of_a_step(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a removal between the halves of a step makes it write nothing, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_removal_between_the_halves_of_a_step_rocksdb() {
        check_removal_between_the_halves_of_a_step(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a removal between a step's read of the watermark and the rebuild of its tree does not
    /// cost the maps. The removal rolls the maps back and takes leaves away, so the rebuild for the
    /// watermark that the step read fails. The step must then leave the watermark that the removal wrote,
    /// and the next steps go on from it without a clear of the maps. Without a removal, a tree that fails
    /// to rebuild still removes the watermark.
    fn check_removal_before_the_rebuild_of_a_step<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        // A store that reopens has no tree for its steps: its first step rebuilds one from the leaf map.
        let behind_at_20 = || {
            let store = reopen_behind(open(), &blocks, &reopen);
            build_up_to(&store, 4, 20);
            let store = reopen(store).unwrap();
            assert!(!is_ready(&store));
            store
        };

        // The step begins: it reads the removal epoch and the watermark.
        let store = behind_at_20();
        let mut building = store.commitments_step.lock();
        let removal_epoch = store.trees.read().removal_epoch;
        let watermark = get_commitments_watermark(&store.storage).unwrap();
        assert_eq!(watermark.map(|watermark| watermark.height), Some(20));
        // A removal rolls the maps back to block 17, and takes the leaves of the blocks above it away.
        store.remove_last_n(tip - 17).unwrap();
        let rolled_back = maps(&store.storage);
        assert_eq!(rolled_back.watermark.map(|watermark| watermark.height), Some(17));
        assert!(rolled_back.watermark.unwrap().leaves < watermark.unwrap().leaves);
        // The rebuild fails on a leaf that is gone, and the maps stay as the removal left them.
        assert!(!store.align_building_tree(&mut building, watermark, removal_epoch).unwrap());
        assert!(building.is_none());
        drop(building);
        assert_eq!(maps(&store.storage), rolled_back);

        // The next steps go on from the watermark, without a clear: no step leaves the store without one.
        for block in &blocks[18..] {
            store.insert(block).unwrap();
        }
        loop {
            let progress = store.advance_commitments_tree(4).unwrap();
            assert!(progress.watermark_height >= Some(17));
            if progress.ready {
                break;
            }
        }
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT)));

        // No removal ran: the maps lack a leaf of their own watermark, and the step removes the watermark.
        let store = behind_at_20();
        store.storage.commitment_leaf_map().remove(&3).unwrap();
        let progress = store.advance_commitments_tree(4).unwrap();
        assert_eq!((progress.ready, progress.watermark_height), (false, None));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a removal before the rebuild of a step's tree keeps the maps, with in-memory storage.
    #[test]
    fn test_removal_before_the_rebuild_of_a_step() {
        check_removal_before_the_rebuild_of_a_step(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a removal before the rebuild of a step's tree keeps the maps, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_removal_before_the_rebuild_of_a_step_rocksdb() {
        check_removal_before_the_rebuild_of_a_step(open_fresh_rocks, reopen_rocks);
    }

    /// Ensures that after the last step the store is ready, that a following insert appends directly, and
    /// that paths from the store verify against its root.
    #[test]
    fn test_ready_after_the_last_step() {
        let rng = &mut TestRng::default();
        let mut blocks = sample_chain(rng);
        let reopen = |store: BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>| {
            BlockStore::from_storage(store.storage.clone(), None, Some(0), None)
        };
        let store = reopen_behind(open_memory(Some(0)), &blocks, &reopen);
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert!(is_ready(&store));
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks, Some(0)));

        let next = sample_block(blocks.last().unwrap(), &[2, 1], rng);
        let root_after = store.commitments_root_after(next.height(), next.transactions()).unwrap();
        store.insert(&next).unwrap();
        blocks.push(next);
        assert_eq!(store.current_commitments_root().unwrap(), root_after);
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks, Some(0)));

        let leaves = leaves_of(&blocks);
        let commitments = [leaves[0], leaves[leaves.len() / 2], *leaves.last().unwrap()];
        let (root, paths) = store.get_commitment_paths(&commitments).unwrap();
        assert_eq!(root, root_after);
        for (commitment, path) in commitments.iter().zip_eq(&paths) {
            assert!(CurrentNetwork::verify_merkle_path_bhp(path, &root, &commitment.to_bits_le()));
        }
        assert!(!CurrentNetwork::verify_merkle_path_bhp(&paths[0], &root, &leaves[1].to_bits_le()));
    }

    /// Checks that the steps do not make the tree ready while a deferred block waits to be committed, as it
    /// was stored while the tree was behind, and that the tree may become ready after the VM pauses writes
    /// and before it defers the block.
    fn check_ready_and_deferred_blocks<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks[..=20], Some(ANCHOR_HEIGHT));

        // A deferred block waits: the maps reach the latest block, but the tree stays behind.
        let store = reopen_behind(open(), &blocks[..20], &reopen);
        store.pause_atomic_writes().unwrap();
        store.insert_deferring_block_tree(&blocks[20]).unwrap();
        build_up_to(&store, STEP_HEIGHTS, 19);
        for _ in 0..3 {
            let progress = store.advance_commitments_tree(STEP_HEIGHTS).unwrap();
            assert!(!progress.ready);
            assert_eq!(progress.watermark_height, Some(19));
            assert_eq!(progress.tip_height, Some(19));
        }
        store.commit_paused_writes_and_publish_block_tree(&blocks[20]).unwrap();
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected);

        // The tree becomes ready while writes are paused, before the block is deferred.
        let store = reopen_behind(open(), &blocks[..20], &reopen);
        store.pause_atomic_writes().unwrap();
        catch_up(&store, STEP_HEIGHTS).unwrap();
        store.insert_deferring_block_tree(&blocks[20]).unwrap();
        store.commit_paused_writes_and_publish_block_tree(&blocks[20]).unwrap();
        assert_eq!(snapshot(&store), expected);
    }

    /// Ensures the tree becomes ready only while no deferred block waits, with in-memory storage.
    #[test]
    fn test_ready_and_deferred_blocks() {
        check_ready_and_deferred_blocks(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures the tree becomes ready only while no deferred block waits, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_ready_and_deferred_blocks_rocksdb() {
        check_ready_and_deferred_blocks(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that the steps make a tree ready over blocks whose headers have the tree's roots. Then
    /// checks that a step fails and removes the watermark if the latest header, stored while the tree was
    /// behind, has another root, that the next steps fail again, and that the steps make the tree ready
    /// once the block is removed. Then checks that a header below the latest block is not compared, and
    /// that a store whose latest header has another root than its tree opens behind.
    fn check_ready_checks_the_header_root<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain_with_roots(rng);
        let tip = blocks.len() - 1;
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        let expected_below = inserted_snapshot(&blocks[..tip], Some(ANCHOR_HEIGHT));

        let store = reopen_behind(open(), &blocks, &reopen);
        build_with_steps(&store, STEP_HEIGHTS);
        assert_eq!(snapshot(&store), expected);

        // A behind store does not check the header it stores.
        let wrong = with_commitments_root(&blocks[tip], Some(CommitmentsRoot::rand(rng)));
        let store = reopen_behind(open(), &blocks[..tip], &reopen);
        store.insert(&wrong).unwrap();
        for _ in 0..2 {
            let error = catch_up(&store, STEP_HEIGHTS).unwrap_err().to_string();
            assert!(error.contains(WRONG_HEADER_ROOT), "{error}");
            assert!(error.contains("The watermark was removed"), "{error}");
            assert!(!is_ready(&store));
            assert_eq!(watermark_height(&store), None);
            assert!(store.current_commitments_root().is_err());
        }
        store.remove_last_n(1).unwrap();
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected_below);
        // The store is ready, and checks the header it stores.
        assert!(store.insert(&wrong).unwrap_err().to_string().contains(WRONG_HEADER_ROOT));
        store.insert(&blocks[tip]).unwrap();
        assert_eq!(snapshot(&store), expected);

        // Only the latest header is compared.
        let below = with_commitments_root(&blocks[tip - 1], Some(CommitmentsRoot::rand(rng)));
        let store = reopen_behind(open(), &blocks[..tip - 1], &reopen);
        store.insert(&below).unwrap();
        store.insert(&blocks[tip]).unwrap();
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected);

        // The open compares the latest header with the tree it loads.
        let store = reopen(store).unwrap();
        assert!(is_ready(&store));
        store.storage.header_map().insert(wrong.hash(), *wrong.header()).unwrap();
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        assert_eq!(watermark_height(&store), None);
        let error = catch_up(&store, STEP_HEIGHTS).unwrap_err().to_string();
        assert!(error.contains(WRONG_HEADER_ROOT), "{error}");
    }

    /// Ensures a tree becomes ready only if its root is the commitments root in the latest header, with
    /// in-memory storage.
    #[test]
    fn test_ready_checks_the_header_root() {
        check_ready_checks_the_header_root(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a tree becomes ready only if its root is the commitments root in the latest header, with
    /// RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_ready_checks_the_header_root_rocksdb() {
        check_ready_checks_the_header_root(open_fresh_rocks, reopen_rocks);
    }

    /// The inclusion upgrade height of the stores that the tests give an upgrade leaf index. The block at it,
    /// the block below and the block above each have record commitments.
    const UPGRADE_HEIGHT: u32 = 8;

    /// Returns the upgrade leaf index `leaves` at `UPGRADE_HEIGHT`.
    fn index_of(leaves: usize) -> Option<UpgradeLeafIndex> {
        Some(UpgradeLeafIndex { height: UPGRADE_HEIGHT, leaves: u32::try_from(leaves).unwrap() })
    }

    /// Returns `store` as the store of a network whose upgrade leaf index is `leaves`, at `UPGRADE_HEIGHT`.
    fn with_upgrade_leaf_index<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
        leaves: usize,
    ) -> BlockStore<CurrentNetwork, B> {
        BlockStore { upgrade_leaf_index: index_of(leaves), ..store }
    }

    /// Returns `true` if `cause` is the mismatch of the count `leaves` at `UPGRADE_HEIGHT` with the upgrade leaf
    /// index `index`.
    fn is_upgrade_leaf_index_mismatch(
        cause: Option<&CommitmentsTreeError<CurrentNetwork>>,
        index: u32,
        leaves: u64,
    ) -> bool {
        matches!(
            cause,
            Some(CommitmentsTreeError::UpgradeLeafIndexMismatch { height, expected, found })
                if (*height, *expected, *found) == (UPGRADE_HEIGHT, index, leaves)
        )
    }

    /// Returns the number of leaves after the block at `UPGRADE_HEIGHT` of `blocks`, and a function that returns
    /// `true` if the cause of an error is the mismatch of that number with an index.
    fn upgrade_leaves(blocks: &[Block<CurrentNetwork>]) -> (usize, impl Fn(&anyhow::Error, usize) -> bool) {
        let leaves = leaves_of(&blocks[..=UPGRADE_HEIGHT as usize]).len();
        let found = u64::try_from(leaves).unwrap();
        (leaves, move |error, index| {
            is_upgrade_leaf_index_mismatch(error.downcast_ref(), u32::try_from(index).unwrap(), found)
        })
    }

    /// Checks that the steps make a tree ready only if its count at the inclusion upgrade height is the upgrade
    /// leaf index: that the step fails otherwise with its typed cause and removes the watermark, that the next
    /// steps and the steps after a reopen fail again, and that the steps then make the tree ready with the
    /// index of the chain. Then checks that the step fails if the count is missing, and that the steps compare
    /// nothing for a tree that ends below that height.
    fn check_ready_checks_the_upgrade_leaf_index<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (below, from_upgrade) = blocks.split_at(UPGRADE_HEIGHT as usize);
        let (leaves, is_mismatch) = upgrade_leaves(&blocks);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));

        // The index minus one, and the counts of the block below and of the block above.
        for wrong in [leaves - 1, leaves_of(below).len(), leaves + from_upgrade[1].commitments().count()] {
            assert_ne!(wrong, leaves);
            let mut store = with_upgrade_leaf_index(reopen_behind(open(), &blocks, &reopen), wrong);
            for _ in 0..2 {
                for _ in 0..2 {
                    let error = catch_up(&store, STEP_HEIGHTS).unwrap_err();
                    assert!(is_mismatch(&error, wrong), "{error:?}");
                    assert!(error.to_string().contains("The watermark was removed"), "{error}");
                    assert!(!is_ready(&store));
                    assert_eq!(watermark_height(&store), None);
                }
                store = with_upgrade_leaf_index(reopen(store).unwrap(), wrong);
                assert!(!is_ready(&store));
            }
            let store = with_upgrade_leaf_index(store, leaves);
            catch_up(&store, STEP_HEIGHTS).unwrap();
            assert_eq!(snapshot(&store), expected);
            // The compared number is the count that the inclusion verifier reads.
            assert_eq!(store.get_commitment_count(UPGRADE_HEIGHT).unwrap(), Some(u64::try_from(leaves).unwrap()));
        }

        // The tree ends at the upgrade height.
        let up_to_upgrade = &blocks[..=UPGRADE_HEIGHT as usize];
        let store = with_upgrade_leaf_index(reopen_behind(open(), up_to_upgrade, &reopen), leaves + 1);
        let error = catch_up(&store, STEP_HEIGHTS).unwrap_err();
        assert!(is_mismatch(&error, leaves + 1), "{error:?}");

        // The maps hold no count at the upgrade height. The next steps build it again.
        let store = filled(with_upgrade_leaf_index(open(), leaves), &blocks);
        let watermark = get_commitments_watermark(&store.storage).unwrap().unwrap();
        mark_commitments_watermark(&store.storage, watermark, false).unwrap();
        store.storage.commitment_count_map().remove(&UPGRADE_HEIGHT).unwrap();
        let store = with_upgrade_leaf_index(reopen(store).unwrap(), leaves);
        let error = catch_up(&store, STEP_HEIGHTS).unwrap_err();
        assert!(format!("{error:#}").contains(&format!("no leaf count for block {UPGRADE_HEIGHT}")), "{error:#}");
        assert!(error.downcast_ref::<CommitmentsTreeError<CurrentNetwork>>().is_none(), "{error:?}");
        assert_eq!((is_ready(&store), watermark_height(&store)), (false, None));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), expected);

        // The tree ends below the upgrade height. The store is ready, and compares the block it inserts there.
        let store = with_upgrade_leaf_index(reopen_behind(open(), below, &reopen), leaves + 1);
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), inserted_snapshot(below, Some(ANCHOR_HEIGHT)));
        let error = store.insert(&from_upgrade[0]).unwrap_err();
        assert!(is_mismatch(&error, leaves + 1), "{error:?}");
    }

    /// Ensures a tree becomes ready only if its count at the inclusion upgrade height is the upgrade leaf
    /// index, with in-memory storage.
    #[test]
    fn test_ready_checks_the_upgrade_leaf_index() {
        check_ready_checks_the_upgrade_leaf_index(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a tree becomes ready only if its count at the inclusion upgrade height is the upgrade leaf
    /// index, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_ready_checks_the_upgrade_leaf_index_rocksdb() {
        check_ready_checks_the_upgrade_leaf_index(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a ready store inserts the block at the inclusion upgrade height, directly or deferred as
    /// the VM does, only if the block leaves the tree with as many leaves as the upgrade leaf index, that it
    /// rejects the block with its typed cause otherwise, and leaves the trees, the maps and the stored blocks
    /// unchanged, that it compares no block at another height, and that it compares the block again after a
    /// removal.
    fn check_insert_checks_the_upgrade_leaf_index<B: BlockStorage<CurrentNetwork>>(
        mut store: BlockStore<CurrentNetwork, B>,
        paused: bool,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (below, from_upgrade) = blocks.split_at(UPGRADE_HEIGHT as usize);
        let (leaves, is_mismatch) = upgrade_leaves(&blocks);

        store = with_upgrade_leaf_index(store, leaves);
        for block in below {
            insert(&store, block, paused);
        }
        let before = snapshot(&store);
        let block_tree = store.trees.read().block.clone();

        for _ in 0..2 {
            // The count of the block below, and the index minus and plus one.
            for wrong in [leaves_of(below).len(), leaves - 1, leaves + 1] {
                assert_ne!(wrong, leaves);
                store = with_upgrade_leaf_index(store, wrong);
                let error = insert_error(&store, &from_upgrade[0], paused);
                assert!(is_mismatch(&error, wrong), "{error:?}");
                assert_eq!(snapshot(&store), before);
                assert_eq!(store.trees.read().block.tree(), block_tree.tree());
                assert_eq!(store.storage.get_block_hash(UPGRADE_HEIGHT).unwrap(), None);
                assert!(store.prepared_roots.lock().is_none());
            }

            store = with_upgrade_leaf_index(store, leaves);
            for block in from_upgrade {
                insert(&store, block, paused);
            }
            assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
            // The compared number is the count that the inclusion verifier reads.
            assert_eq!(store.get_commitment_count(UPGRADE_HEIGHT).unwrap(), Some(u64::try_from(leaves).unwrap()));
            store.remove_last_n(u32::try_from(from_upgrade.len()).unwrap()).unwrap();
            assert_eq!(snapshot(&store), before);
        }
    }

    /// Ensures a ready store compares the block it inserts at the inclusion upgrade height with the upgrade
    /// leaf index, with in-memory storage.
    #[test]
    fn test_insert_checks_the_upgrade_leaf_index() {
        for paused in [false, true] {
            check_insert_checks_the_upgrade_leaf_index(open_memory(Some(ANCHOR_HEIGHT)), paused);
        }
    }

    /// Ensures a ready store compares the block it inserts at the inclusion upgrade height with the upgrade
    /// leaf index, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insert_checks_the_upgrade_leaf_index_rocksdb() {
        for paused in [false, true] {
            check_insert_checks_the_upgrade_leaf_index(open_fresh_rocks(), paused);
        }
    }

    /// Returns `store` with `blocks` inserted.
    fn filled<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
        blocks: &[Block<CurrentNetwork>],
    ) -> BlockStore<CurrentNetwork, B> {
        for block in blocks {
            store.insert(block).unwrap();
        }
        store
    }

    /// Checks that a store with a checked watermark at its latest block opens ready only if its count at the
    /// inclusion upgrade height is the upgrade leaf index. Otherwise, or without that count, the open removes
    /// the watermark and nothing else, and loads no tree. The steps then build the maps again: they make the
    /// tree ready if that gives the index, and fail with the typed cause and without a watermark if not. The
    /// open compares nothing for a tree that ends below that height, for a network without an index, and for
    /// a watermark that is not checked. An open that finds the index writes nothing to the maps.
    fn check_open_checks_the_upgrade_leaf_index<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>, Option<UpgradeLeafIndex>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let below = &blocks[..UPGRADE_HEIGHT as usize];
        let (leaves, is_mismatch) = upgrade_leaves(&blocks);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        // Reopens a ready store, and checks that it is ready over the same maps without a step.
        let reopen_ready = |store: BlockStore<CurrentNetwork, B>, index| {
            let before = snapshot(&store);
            let store = reopen(store, index).unwrap();
            assert!(is_ready(&store), "{index:?}");
            assert_eq!(snapshot(&store), before, "{index:?}");
            assert!(store.advance_commitments_tree(1).unwrap().ready);
            assert_eq!(size_checks(&store), 0);
            store
        };
        // Reopens a ready store, and checks that the open removes its watermark.
        let reopen_mismatch = |store: BlockStore<CurrentNetwork, B>, index| {
            let before = maps(&store.storage);
            assert!(before.watermark.unwrap().size_checked);
            let loads = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
            let store = reopen(store, index).unwrap();
            assert!(!is_ready(&store), "{index:?}");
            assert_eq!(maps(&store.storage), Maps { watermark: None, ..before }, "{index:?}");
            assert_eq!(COMMITMENTS_TREE_LOADS.with(|loads| loads.get()), loads);
            store
        };

        // The count is the index, in a tree that ends above the upgrade height and in one that ends at it.
        reopen_ready(filled(open(), &blocks), index_of(leaves));
        reopen_ready(filled(open(), &blocks[..=UPGRADE_HEIGHT as usize]), index_of(leaves));

        // A build gives the same count again: the count of the block below, and the index minus and plus one.
        for wrong in [leaves_of(below).len(), leaves - 1, leaves + 1] {
            assert_ne!(wrong, leaves);
            let mut store = reopen_mismatch(filled(open(), &blocks), index_of(wrong));
            for _ in 0..2 {
                let error = catch_up(&store, STEP_HEIGHTS).unwrap_err();
                assert!(is_mismatch(&error, wrong), "{error:?}");
                assert_eq!((is_ready(&store), watermark_height(&store)), (false, None));
                store = reopen(store, index_of(wrong)).unwrap();
                assert_eq!((is_ready(&store), watermark_height(&store)), (false, None));
            }
            // The index of the chain, as of a release that corrects it.
            let store = reopen(store, index_of(leaves)).unwrap();
            catch_up(&store, STEP_HEIGHTS).unwrap();
            assert_eq!(snapshot(&store), expected);
            reopen_ready(store, index_of(leaves));
        }
        reopen_mismatch(filled(open(), &blocks[..=UPGRADE_HEIGHT as usize]), index_of(leaves + 1));

        // A build corrects the count, or adds the missing one. The third has the low 32 bits of the index.
        let count = u64::try_from(leaves).unwrap();
        for found in [Some(count - 1), Some(count + 1), Some((1 << 32) + count), None] {
            let store = filled(open(), &blocks);
            match found {
                Some(found) => store.storage.commitment_count_map().insert(UPGRADE_HEIGHT, found).unwrap(),
                None => store.storage.commitment_count_map().remove(&UPGRADE_HEIGHT).unwrap(),
            }
            // A network without an index compares nothing.
            let store = reopen_ready(store, None);
            let store = reopen_mismatch(store, index_of(leaves));
            catch_up(&store, STEP_HEIGHTS).unwrap();
            assert_eq!(snapshot(&store), expected, "{found:?}");
            reopen_ready(store, index_of(leaves));
        }

        // The tree ends below the upgrade height. The store compares the block it inserts there.
        let store = reopen_ready(filled(open(), below), index_of(leaves + 1));
        let error = store.insert(&blocks[UPGRADE_HEIGHT as usize]).unwrap_err();
        assert!(is_mismatch(&error, leaves + 1), "{error:?}");

        // The watermark is not checked. The open leaves it, and the step that is to make the tree ready compares.
        let store = filled(open(), &blocks);
        let unchecked = unchecked(maps(&store.storage));
        set_watermark(&store.storage, unchecked.watermark);
        let store = reopen(store, index_of(leaves + 1)).unwrap();
        assert!(!is_ready(&store));
        assert_eq!(maps(&store.storage), unchecked);
        let error = store.advance_commitments_tree(1).unwrap_err();
        assert!(is_mismatch(&error, leaves + 1), "{error:?}");
    }

    /// Ensures a store opens ready only if its count at the inclusion upgrade height is the upgrade leaf index,
    /// with in-memory storage, and that the open logs why it is not.
    #[test]
    #[tracing_test::traced_test]
    fn test_open_checks_the_upgrade_leaf_index() {
        check_open_checks_the_upgrade_leaf_index(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory_with_index);
        let rebuilding = "rebuilding the record commitments tree's maps";
        for cause in ["The block store counts", "The record commitments tree has no leaf count for block 8"] {
            logs_assert(|lines| match lines.iter().any(|line| line.contains(cause) && line.contains(rebuilding)) {
                true => Ok(()),
                false => Err(format!("No line has '{cause}' and '{rebuilding}'")),
            });
        }
    }

    /// Ensures a store opens ready only if its count at the inclusion upgrade height is the upgrade leaf index,
    /// with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_open_checks_the_upgrade_leaf_index_rocksdb() {
        check_open_checks_the_upgrade_leaf_index(open_fresh_rocks, reopen_rocks_with_index);
    }

    /// Ensures an open that finds another count than the upgrade leaf index loads no tree from the cache file
    /// and removes the file, and that an open that finds the index loads the tree from it.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_open_checks_the_upgrade_leaf_index_before_the_cache_file() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (leaves, _) = upgrade_leaves(&blocks);
        for (index, expected) in [(leaves, CACHED), (leaves + 1, (0, 0))] {
            let (store, storage_mode) = rocks_with(&blocks, Some(ANCHOR_HEIGHT));
            cache_trees(&store);
            assert!(cache_file(&storage_mode).exists());
            let before = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
            let store = reopen_rocks_with_index(store, index_of(index)).unwrap();
            let after = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
            assert_eq!((after.0 - before.0, after.1 - before.1), expected);
            assert_eq!(is_ready(&store), expected == CACHED);
            assert!(!cache_file(&storage_mode).exists());
        }
    }

    /// Ensures a failed read of the count at the inclusion upgrade height fails the open, and writes nothing to
    /// the maps. Once the count reads again, the store opens ready over the same maps.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_failed_read_at_open_of_the_upgrade_leaf_index_keeps_the_watermark() {
        use crate::helpers::rocksdb::{BlockMap, DataMap, Database, MapID, RocksDB};

        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (leaves, _) = upgrade_leaves(&blocks);
        let (store, storage_mode) = rocks_with(&blocks, Some(ANCHOR_HEIGHT));
        let before = snapshot(&store);
        let storage = store.storage.clone();

        // A value that is no count, under the key of the upgrade height.
        let values: DataMap<u32, u8> =
            RocksDB::open_map(CurrentNetwork::ID, storage_mode, MapID::Block(BlockMap::CommitmentCount)).unwrap();
        values.insert(UPGRADE_HEIGHT, 0).unwrap();
        let read_error = storage.commitment_count_map().get_confirmed(&UPGRADE_HEIGHT).unwrap_err().to_string();
        let error = reopen_rocks_with_index(store, index_of(leaves)).map(|_| ()).unwrap_err();
        assert_eq!(error.to_string(), read_error);
        assert_eq!(get_commitments_watermark(&storage).unwrap(), before.maps.watermark);

        let count = u64::try_from(leaves).unwrap();
        storage.commitment_count_map().insert(UPGRADE_HEIGHT, count).unwrap();
        let store = BlockStore::from_storage(storage, None, Some(ANCHOR_HEIGHT), index_of(leaves)).unwrap();
        assert_eq!(snapshot(&store), before);
    }

    /// Ensures a secondary RocksDB instance compares the count at the inclusion upgrade height with the upgrade
    /// leaf index, and writes nothing: over a primary whose count is not the index, it opens behind and the
    /// primary's watermark stays checked, so that a secondary with the count as its index, or without an index,
    /// still opens ready. It opens behind too once an open of the primary has removed the watermark.
    ///
    /// Only one non-test database can be open per process, so each instance runs in its own.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_secondary_checks_the_upgrade_leaf_index() {
        use std::{env, path::PathBuf, process::Command};

        const ROLE: &str = "UPGRADE_LEAF_INDEX_TEST_ROLE";
        const PRIMARY: &str = "UPGRADE_LEAF_INDEX_TEST_PRIMARY";
        const SECONDARY: &str = "UPGRADE_LEAF_INDEX_TEST_SECONDARY";

        if let Ok(role) = env::var(ROLE) {
            let rng = &mut TestRng::from_seed(1);
            let blocks = sample_chain(rng);
            let tip = u32::try_from(blocks.len() - 1).unwrap();
            let (leaves, _) = upgrade_leaves(&blocks);
            let primary = PathBuf::from(env::var(PRIMARY).unwrap());
            let secondary = role.starts_with("secondary").then(|| PathBuf::from(env::var(SECONDARY).unwrap()));
            let storage_mode = StorageMode::Custom(primary, secondary);
            let index = match role.as_str() {
                "primary" | "secondary without an index" => None,
                "secondary with the count as its index" => index_of(leaves),
                _ => index_of(leaves + 1),
            };
            let store = open_rocks_with_index(&storage_mode, Some(ANCHOR_HEIGHT), index).unwrap();
            let behind =
                |watermark_height| CommitmentsTreeProgress { ready: false, watermark_height, tip_height: Some(tip) };
            match role.as_str() {
                "primary" => drop(filled(store, &blocks)),
                "secondary" => {
                    assert_eq!(store.commitments_progress().unwrap(), behind(Some(tip)));
                    assert!(matches!(store.get_commitment_count(UPGRADE_HEIGHT), Err(CommitmentsTreeError::Behind)));
                }
                "secondary with the count as its index" | "secondary without an index" => {
                    assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
                    let count = store.get_commitment_count(UPGRADE_HEIGHT).unwrap();
                    assert_eq!(count, Some(u64::try_from(leaves).unwrap()));
                }
                _ => assert_eq!(store.commitments_progress().unwrap(), behind(None)),
            }
            return;
        }

        let (primary, secondary) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let roles = [
            "primary",
            "secondary",
            "secondary with the count as its index",
            "secondary without an index",
            "primary with an index",
            "secondary without a watermark",
        ];
        for role in roles {
            let output = Command::new(env::current_exe().unwrap())
                .args(["block::commitments_tree::tests::test_secondary_checks_the_upgrade_leaf_index", "--exact"])
                .env(ROLE, role)
                .env(PRIMARY, primary.path())
                .env(SECONDARY, secondary.path())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{role} failed: {stdout}");
            // A test name that matches nothing also exits successfully.
            assert!(stdout.contains("1 passed"), "{role} ran no test: {stdout}");
        }
    }

    /// Checks that a block deferred during the count of the size check keeps the step from making its tree
    /// ready. The step began its count while no block waited, so only its look before the install sees the
    /// block, which is stored while the tree is behind. Once the block is committed, the steps add it to the
    /// checked tree without a second count, and the result equals the maps inserts write.
    fn check_deferred_block_during_the_count<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = reopen_behind(open(), &blocks[..20], &reopen);
        let next = blocks[20].clone();
        let mut deferred = false;
        *store.after_commitments_count.lock() = Some(Box::new(move |store| {
            if !deferred {
                deferred = true;
                store.pause_atomic_writes().unwrap();
                store.insert_deferring_block_tree(&next).unwrap();
            }
        }));
        while size_checks(&store) == 0 {
            assert!(!store.advance_commitments_tree(STEP_HEIGHTS).unwrap().ready);
        }
        // The maps reach the latest block and the size check passed, but the deferred block waits.
        for _ in 0..3 {
            let progress = store.advance_commitments_tree(STEP_HEIGHTS).unwrap();
            assert!(!progress.ready);
            assert_eq!((progress.watermark_height, progress.tip_height), (Some(19), Some(19)));
            assert!(!is_ready(&store));
        }
        store.commit_paused_writes_and_publish_block_tree(&blocks[20]).unwrap();
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(size_checks(&store), 1);
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks[..=20], Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a block deferred during the count of the size check keeps the tree behind until it is
    /// committed, with in-memory storage.
    #[test]
    fn test_deferred_block_during_the_count() {
        check_deferred_block_during_the_count(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a block deferred during the count of the size check keeps the tree behind until it is
    /// committed, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_deferred_block_during_the_count_rocksdb() {
        check_deferred_block_during_the_count(open_fresh_rocks, reopen_rocks);
    }

    /// Ensures every read of the record commitments tree fails while the tree is behind, before and after
    /// some steps, and succeeds once it is ready.
    #[test]
    fn test_queries_while_behind() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        let reopen = |store: BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>| {
            BlockStore::from_storage(store.storage.clone(), None, Some(0), None)
        };
        let store = reopen_behind(open_memory(Some(0)), &blocks, &reopen);
        let leaf = leaves_of(&blocks)[0];
        let root = CommitmentsRoot::rand(rng);
        let next = sample_block(&blocks[tip as usize], &[1], rng);
        let reads = |store: &BlockStore<CurrentNetwork, BlockMemory<CurrentNetwork>>| {
            [
                store.current_commitments_root().err(),
                store.contains_commitments_root(&root).err(),
                store.get_commitments_root(0).err(),
                store.find_block_height_from_commitments_root(&root).err(),
                store.get_commitment_count(0).err(),
                store.find_commitment_leaf_index(&leaf).err(),
                store.get_commitment_paths(&[leaf]).err(),
                store.commitments_root_after(tip + 1, next.transactions()).err(),
            ]
        };
        for watermark in [None, Some(12)] {
            if let Some(height) = watermark {
                build_up_to(&store, 5, height);
            }
            for (read, error) in reads(&store).into_iter().enumerate() {
                let Some(error) = error else { panic!("Read {read} succeeded with the watermark at {watermark:?}") };
                assert!(error.to_string().contains(COMMITMENTS_TREE_BEHIND), "read {read}: {error}");
            }
        }
        catch_up(&store, 5).unwrap();
        for (read, error) in reads(&store).into_iter().enumerate() {
            assert!(error.is_none(), "read {read}: {error:?}");
        }
    }

    /// Checks the typed error of each failed read of the record commitments tree, and its text: a root that
    /// is not an anchor, a commitment of no block, too many commitments, a tree that is behind, and a failure
    /// with another cause.
    fn check_causes_of_failed_reads<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn(Option<u32>) -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        type Cause = CommitmentsTreeError<CurrentNetwork>;

        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        let leaves = leaves_of(&blocks);
        let unknown = Field::rand(rng);

        // No root is an anchor without an anchor height, or below it.
        for (anchor_height, since) in
            [(None, "no root is yet".to_string()), (Some(tip + 1), format!("roots are from block {} on", tip + 1))]
        {
            let store = open(anchor_height);
            for block in &blocks {
                store.insert(block).unwrap();
            }
            let root = store.current_commitments_root().unwrap();
            // The root is checked before the commitments.
            let error = store.get_commitment_paths(&[leaves[0], unknown]).unwrap_err();
            assert!(matches!(error, Cause::RootNotAnchor { .. }), "{error:?}");
            assert_eq!(error.to_string(), format!("The record commitments root '{root}' is not an anchor: {since}"));
        }

        let store = open(Some(ANCHOR_HEIGHT));
        for block in &blocks {
            store.insert(block).unwrap();
        }

        // A commitment of no block, after one of a block.
        let error = store.get_commitment_paths(&[leaves[0], unknown]).unwrap_err();
        assert!(matches!(error, Cause::CommitmentNotFound { .. }), "{error:?}");
        assert_eq!(error.to_string(), format!("Commitment '{unknown}' does not exist"));
        // As an `anyhow::Error`, the error keeps its type and its text, also under added context.
        let error = error.into_anyhow();
        assert_eq!(error.to_string(), format!("Commitment '{unknown}' does not exist"));
        let error = error.context("Failed to get the commitment paths").context("Failed to serve the request");
        let cause = error.downcast_ref::<Cause>();
        assert!(matches!(cause, Some(Cause::CommitmentNotFound { commitment }) if *commitment == unknown), "{error:?}");

        // Too many commitments.
        let max = BlockStore::<CurrentNetwork, B>::MAX_COMMITMENT_PATHS;
        let too_many = vec![unknown; max + 1];
        let too_many_text = format!("Too many commitments provided: expected at most {max}, got {}", max + 1);
        let error = store.get_commitment_paths(&too_many).unwrap_err();
        assert!(matches!(error, Cause::TooManyCommitments { .. }), "{error:?}");
        assert_eq!(error.to_string(), too_many_text);

        // A failure with another cause: a height that is not the next one.
        let next = sample_block(&blocks[tip as usize], &[1], rng);
        let not_next_text =
            format!("Cannot compute the record commitments root of block {}: it is not the next block", tip + 2);
        let error = store.commitments_root_after(tip + 2, next.transactions()).unwrap_err();
        assert!(matches!(error, Cause::Other(_)), "{error:?}");
        assert_eq!(error.to_string(), not_next_text);

        // Every read of a tree that is behind.
        clear_commitments_maps(&store.storage);
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        let root = CommitmentsRoot::rand(rng);
        let errors = [
            store.current_commitments_root().err(),
            store.contains_commitments_root(&root).err(),
            store.get_commitments_root(0).err(),
            store.find_block_height_from_commitments_root(&root).err(),
            store.get_commitment_count(0).err(),
            store.find_commitment_leaf_index(&leaves[0]).err(),
            store.get_commitment_paths(&[leaves[0], unknown]).err(),
            store.commitments_root_after(tip + 1, next.transactions()).err(),
        ];
        for (read, error) in errors.into_iter().enumerate() {
            let Some(error) = error else { panic!("Read {read} succeeded") };
            assert!(matches!(error, Cause::Behind), "read {read}: {error:?}");
            assert_eq!(error.to_string(), COMMITMENTS_TREE_BEHIND, "read {read}");
        }
        // The number of commitments is checked before the tree.
        let error = store.get_commitment_paths(&too_many).unwrap_err();
        assert!(matches!(error, Cause::TooManyCommitments { .. }), "{error:?}");
        assert_eq!(error.to_string(), too_many_text);
        // The height is checked before the tree.
        let error = store.commitments_root_after(tip + 2, next.transactions()).unwrap_err();
        assert!(matches!(error, Cause::Other(_)), "{error:?}");
        assert_eq!(error.to_string(), not_next_text);
    }

    /// Ensures `CommitmentsTreeError::Other` has the text and the sources of its inner error, and that
    /// `into_anyhow` returns that error, while `?` keeps the variant around it.
    #[test]
    fn test_other_cause_keeps_its_inner_error() {
        type Cause = CommitmentsTreeError<CurrentNetwork>;
        fn inner() -> anyhow::Error {
            let io = std::io::Error::other("The disk failed");
            anyhow::Error::new(io).context("Failed to read the map").context("Failed to read the storage")
        }
        fn with_question_mark() -> Result<()> {
            Err(Cause::from(inner()))?
        }
        let chain = "Failed to read the storage: Failed to read the map: The disk failed";

        // The variant has the first line of the inner error, and its sources.
        let error = Cause::from(inner());
        assert!(matches!(error, Cause::Other(_)), "{error:?}");
        assert_eq!(error.to_string(), "Failed to read the storage");
        // The alternate form prints the whole chain, as it does for an `anyhow::Error`.
        assert_eq!(format!("{error:#}"), chain);
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.to_string(), "Failed to read the map");
        assert_eq!(source.source().unwrap().to_string(), "The disk failed");

        // `into_anyhow` returns the inner error, with its types.
        let error = error.into_anyhow();
        assert_eq!(format!("{error:#}"), chain);
        assert!(error.downcast_ref::<Cause>().is_none());
        assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().to_string(), "The disk failed");

        // `?` keeps the variant around the inner error: the text is the same, and the types of the inner
        // error are out of reach of `downcast_ref`.
        let error = with_question_mark().unwrap_err();
        assert_eq!(format!("{error:#}"), chain);
        assert!(matches!(error.downcast_ref::<Cause>(), Some(Cause::Other(_))));
        assert!(error.downcast_ref::<std::io::Error>().is_none());
    }

    /// Ensures each failed read of the record commitments tree has its typed cause, with in-memory storage.
    #[test]
    fn test_causes_of_failed_reads() {
        check_causes_of_failed_reads(open_memory, reopen_memory);
    }

    /// Ensures each failed read of the record commitments tree has its typed cause, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_causes_of_failed_reads_rocksdb() {
        let open = |anchor_height| {
            let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
            open_rocks(&storage_mode, anchor_height).unwrap()
        };
        check_causes_of_failed_reads(open, reopen_rocks);
    }

    /// Checks a store without blocks and a store with only genesis: a store without blocks opens ready, also
    /// after the steps clear leftover entries; a store with only genesis and no maps is ready after one step.
    fn check_empty_and_genesis_only_stores<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let empty = maps(&open_memory(Some(0)).storage);
        let empty_tree: Tree = CurrentNetwork::merkle_tree_bhp(&[]).unwrap();
        let empty_root = CommitmentsRoot::from(*empty_tree.root());

        let store = open();
        assert!(is_ready(&store));
        let progress = store.advance_commitments_tree(1).unwrap();
        assert_eq!(progress, CommitmentsTreeProgress { ready: true, watermark_height: None, tip_height: None });
        assert_eq!(store.current_commitments_root().unwrap(), empty_root);

        // Leftover entries without a watermark.
        store.storage.commitment_leaf_map().insert(0, Field::rand(rng)).unwrap();
        store.storage.commitment_count_map().insert(0, 1).unwrap();
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, 1).unwrap();
        assert_eq!(maps(&store.storage), empty);
        assert_eq!(store.current_commitments_root().unwrap(), empty_root);

        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let store = reopen_behind(store, std::slice::from_ref(&genesis), &reopen);
        let progress = store.advance_commitments_tree(1).unwrap();
        assert_eq!(progress, CommitmentsTreeProgress { ready: true, watermark_height: Some(0), tip_height: Some(0) });
        assert_eq!(snapshot(&store), inserted_snapshot(&[genesis], Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a store without blocks and a store with only genesis become ready, with in-memory storage.
    #[test]
    fn test_empty_and_genesis_only_stores() {
        check_empty_and_genesis_only_stores(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a store without blocks and a store with only genesis become ready, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_empty_and_genesis_only_stores_rocksdb() {
        check_empty_and_genesis_only_stores(open_fresh_rocks, reopen_rocks);
    }

    /// Ensures steps called from several threads at once wait for each other and build the same maps.
    #[test]
    fn test_concurrent_steps() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = reopen_behind(open_memory(Some(ANCHOR_HEIGHT)), &blocks, &reopen_memory);
        std::thread::scope(|scope| {
            let threads = (0..4).map(|_| scope.spawn(|| catch_up(&store, 2).unwrap())).collect::<Vec<_>>();
            for thread in threads {
                thread.join().unwrap();
            }
        });
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT)));
    }

    /// Checks that steps on one thread and deferred inserts on another, as the VM inserts blocks, run side by
    /// side, and end with the maps inserts write. The interleaving differs from run to run, so it runs several
    /// rounds.
    fn check_steps_beside_deferred_inserts<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        for round in 0..4 {
            let store = reopen_behind(open(), &blocks[..5], &reopen);
            std::thread::scope(|scope| {
                let inserter = scope.spawn(|| {
                    for block in &blocks[5..] {
                        insert_deferred(&store, block);
                    }
                });
                while !inserter.is_finished() {
                    store.advance_commitments_tree(2).unwrap();
                }
                // A panic of the inserting thread fails the test here.
                inserter.join().unwrap();
            });
            catch_up(&store, 2).unwrap();
            assert_eq!(snapshot(&store), expected, "round {round}");
        }
    }

    /// Ensures steps run beside deferred inserts, with in-memory storage.
    #[test]
    fn test_steps_beside_deferred_inserts() {
        check_steps_beside_deferred_inserts(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures steps run beside deferred inserts, whose batches RocksDB pauses.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_steps_beside_deferred_inserts_rocksdb() {
        check_steps_beside_deferred_inserts(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that `write_commitments_outside_batch` writes at once while an atomic batch is in progress, and
    /// that aborting the batch keeps the write.
    fn check_write_outside_batch<B: BlockStorage<CurrentNetwork>>(storage: B) {
        let counts = storage.commitment_count_map();
        storage.start_atomic();
        counts.insert(1, 1).unwrap();
        let write = CommitmentsMapsWrite { counts: vec![(2, Some(2))], ..Default::default() };
        storage.write_commitments_outside_batch(write).unwrap();
        assert_eq!(counts.get_confirmed(&2).unwrap().map(|count| *count), Some(2));
        assert_eq!(counts.get_confirmed(&1).unwrap(), None);
        storage.abort_atomic();
        assert_eq!(counts.get_confirmed(&2).unwrap().map(|count| *count), Some(2));
        assert_eq!(counts.get_confirmed(&1).unwrap(), None);

        // A removal outside the batch.
        let write = CommitmentsMapsWrite { counts: vec![(2, None)], ..Default::default() };
        storage.write_commitments_outside_batch(write).unwrap();
        assert_eq!(counts.get_confirmed(&2).unwrap(), None);
    }

    /// Ensures a write outside the batch is independent of a batch in progress, with in-memory storage.
    #[test]
    fn test_write_outside_batch() {
        check_write_outside_batch(BlockMemory::<CurrentNetwork>::open(StorageMode::new_test(None)).unwrap());
    }

    /// Ensures a write outside the batch is independent of a batch in progress, and of a paused batch that is
    /// discarded, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_write_outside_batch_rocksdb() {
        let temp_dir = Arc::new(tempfile::tempdir().unwrap());
        let storage = BlockDB::<CurrentNetwork>::open(StorageMode::new_test(Some(temp_dir))).unwrap();
        check_write_outside_batch(storage.clone());

        let counts = storage.commitment_count_map();
        storage.pause_atomic_writes().unwrap();
        atomic_batch_scope!(storage, { counts.insert(3, 3) }).unwrap();
        let write = CommitmentsMapsWrite { counts: vec![(4, Some(4))], ..Default::default() };
        storage.write_commitments_outside_batch(write).unwrap();
        assert_eq!(counts.get_confirmed(&4).unwrap().map(|count| *count), Some(4));
        storage.unpause_atomic_writes::<true>().unwrap();
        assert_eq!(counts.get_confirmed(&3).unwrap(), None);
        assert_eq!(counts.get_confirmed(&4).unwrap().map(|count| *count), Some(4));
    }

    /// Returns the number of times `store`'s steps counted the record commitments for their size check.
    fn size_checks<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) -> usize {
        store.commitments_size_checks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Checks that blocks inserted after the size check's count, one after each count, do not make the steps
    /// count again: the steps count once, extend the checked tree with the new blocks, and install it. The
    /// maps, root and leaf count then equal those of the insert-only chain.
    fn check_one_count_beside_inserts<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = reopen_behind(open(), &blocks[..15], &reopen);
        let later = blocks[15..].to_vec();
        let mut later = later.into_iter();
        *store.after_commitments_count.lock() = Some(Box::new(move |store| {
            if let Some(block) = later.next() {
                store.insert(&block).unwrap();
            }
        }));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        let tip = store.current_block_height();
        assert_eq!(size_checks(&store), 1, "the steps counted again for blocks up to {tip}");
        assert_eq!(tip, 15);
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks[..=tip as usize], Some(ANCHOR_HEIGHT)));
    }

    /// Ensures blocks inserted after the size check's count do not make the steps count again, with
    /// in-memory storage.
    #[test]
    fn test_one_count_beside_inserts() {
        check_one_count_beside_inserts(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures blocks inserted after the size check's count do not make the steps count again, with RocksDB
    /// storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_one_count_beside_inserts_rocksdb() {
        check_one_count_beside_inserts(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a removal after the size check's count makes the steps count again before they install
    /// their tree, and that the result equals the insert-only chain.
    fn check_removal_after_the_count<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let store = reopen_behind(open(), &blocks[..15], &reopen);
        let mut removed = false;
        *store.after_commitments_count.lock() = Some(Box::new(move |store| {
            if !removed {
                removed = true;
                store.remove_last_n(1).unwrap();
            }
        }));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(size_checks(&store), 2);
        assert_eq!(store.current_block_height(), 13);
        assert_eq!(snapshot(&store), inserted_snapshot(&blocks[..=13], Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a removal after the size check's count makes the steps count again, with in-memory storage.
    #[test]
    fn test_removal_after_the_count() {
        check_removal_after_the_count(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a removal after the size check's count makes the steps count again, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_removal_after_the_count_rocksdb() {
        check_removal_after_the_count(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that the record commitments counter counts the record commitments stored when it was taken,
    /// and not those of blocks committed after it.
    fn check_counter_ignores_later_blocks<B: BlockStorage<CurrentNetwork>>(store: BlockStore<CurrentNetwork, B>) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        for block in &blocks[..10] {
            store.insert(block).unwrap();
        }
        let before = store.storage.transition_store().num_commitments();
        let counter = store.storage.record_commitments_counter();
        for block in &blocks[10..12] {
            insert(&store, block, true);
        }
        let after = store.storage.transition_store().num_commitments();
        assert!(after > before, "the later blocks must hold record commitments");
        assert_eq!(counter(), before);
        assert_eq!(store.storage.record_commitments_counter()(), after);
    }

    /// Ensures the record commitments counter ignores blocks committed after it was taken, with in-memory
    /// storage.
    #[test]
    fn test_counter_ignores_later_blocks() {
        check_counter_ignores_later_blocks(open_memory(Some(ANCHOR_HEIGHT)));
    }

    /// Ensures the record commitments counter ignores blocks committed after it was taken, with RocksDB
    /// storage, whose counter counts a snapshot.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_counter_ignores_later_blocks_rocksdb() {
        check_counter_ignores_later_blocks(open_fresh_rocks());
    }

    /// Runs the steps of `store` until one stops after the count of its size check and before the check
    /// ends, as a process that exits there. The maps then reach the latest block, and their watermark is not
    /// checked.
    fn stop_in_the_size_check<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) {
        *store.after_commitments_count.lock() = Some(Box::new(|_| panic!("The step stops in its size check")));
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| catch_up(store, STEP_HEIGHTS)));
        assert!(stopped.is_err());
        assert_eq!(size_checks(store), 1);
        assert!(!is_ready(store));
        let watermark = maps(&store.storage).watermark.unwrap();
        assert_eq!(watermark.height, store.current_block_height());
        assert!(!watermark.size_checked);
    }

    /// Returns the progress of a ready store whose latest block is at `tip`.
    fn ready_at(tip: u32) -> CommitmentsTreeProgress {
        CommitmentsTreeProgress { ready: true, watermark_height: Some(tip), tip_height: Some(tip) }
    }

    /// Checks that a store reopened after the steps' last chunk and before the end of their size check opens
    /// behind, that its steps then run the size check once and make the tree ready, in one step that writes
    /// no entry if no block arrived, and that the store then reopens ready without a size check.
    fn check_reopen_before_the_size_check<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        for arrivals in [0, 1] {
            let store = reopen_behind(open(), &blocks[..20], &reopen);
            stop_in_the_size_check(&store);
            let built = inserted_snapshot(&blocks[..20], Some(ANCHOR_HEIGHT)).maps;
            assert_eq!(maps(&store.storage), unchecked(built));

            let store = reopen(store).unwrap();
            assert!(!is_ready(&store));
            let expected = inserted_snapshot(&blocks[..20 + arrivals], Some(ANCHOR_HEIGHT));
            match arrivals {
                // The maps reach the latest block: one step, which has no block to read, makes the tree ready.
                0 => assert_eq!(store.advance_commitments_tree(1).unwrap(), ready_at(19)),
                _ => {
                    store.insert(&blocks[20]).unwrap();
                    catch_up(&store, STEP_HEIGHTS).unwrap();
                }
            }
            assert_eq!(size_checks(&store), 1, "{arrivals} blocks arrived");
            assert_eq!(snapshot(&store), expected, "{arrivals} blocks arrived");

            let store = reopen(store).unwrap();
            assert!(is_ready(&store));
            assert!(store.advance_commitments_tree(1).unwrap().ready);
            assert_eq!(size_checks(&store), 0);
            assert_eq!(snapshot(&store), expected, "{arrivals} blocks arrived");
        }
    }

    /// Ensures a store reopened before the end of the steps' size check opens behind and runs the check, with
    /// in-memory storage.
    #[test]
    fn test_reopen_before_the_size_check() {
        check_reopen_before_the_size_check(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a store reopened before the end of the steps' size check opens behind and runs the check, with
    /// RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_reopen_before_the_size_check_rocksdb() {
        check_reopen_before_the_size_check(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a store whose chain fails the size check, reopened after the steps' last chunk and before
    /// the end of the check, opens behind, and that its next step fails the check and removes the watermark.
    fn check_reopen_before_a_failing_size_check<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let (blocks, _) = sample_chain_with_a_repeated_commitment(rng);
        let store = reopen_behind(open(), &blocks, &reopen);
        stop_in_the_size_check(&store);

        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        let error = store.advance_commitments_tree(STEP_HEIGHTS).unwrap_err().to_string();
        assert!(error.contains("repeat the commitment of an earlier leaf"), "{error}");
        assert_eq!(size_checks(&store), 1);
        assert!(!is_ready(&store));
        assert_eq!(maps(&store.storage).watermark, None);

        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
    }

    /// Ensures a store reopened before the end of a size check that fails opens behind and fails the check,
    /// with in-memory storage.
    #[test]
    fn test_reopen_before_a_failing_size_check() {
        check_reopen_before_a_failing_size_check(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a store reopened before the end of a size check that fails opens behind and fails the check,
    /// with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_reopen_before_a_failing_size_check_rocksdb() {
        check_reopen_before_a_failing_size_check(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a store synced from nothing by inserts has a checked watermark through inserts, direct
    /// and deferred, and removals, and reopens ready after them without a size check: after the first block,
    /// after more blocks, after a removal, and after the removal of every block and a new first block.
    fn check_ready_store_keeps_the_mark<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        // Reopens `store`, which holds `held`, and checks that it is ready with a checked watermark.
        let reopen_ready = |store: BlockStore<CurrentNetwork, B>, held: &[Block<CurrentNetwork>]| {
            assert_tree_holds(&store, held, Some(ANCHOR_HEIGHT));
            let store = reopen(store).unwrap();
            assert!(is_ready(&store), "with {} blocks", held.len());
            assert!(store.advance_commitments_tree(1).unwrap().ready);
            assert_eq!(size_checks(&store), 0);
            assert_tree_holds(&store, held, Some(ANCHOR_HEIGHT));
            store
        };
        let store = open();
        insert(&store, &blocks[0], false);
        let store = reopen_ready(store, &blocks[..1]);
        for (height, block) in (1..).zip(&blocks[1..15]) {
            insert(&store, block, height % 2 == 0);
        }
        let store = reopen_ready(store, &blocks[..15]);
        store.remove_last_n(4).unwrap();
        let store = reopen_ready(store, &blocks[..11]);
        for (height, block) in (11..).zip(&blocks[11..]) {
            insert(&store, block, height % 2 == 0);
        }
        let store = reopen_ready(store, &blocks);
        // A store without blocks has no watermark.
        store.remove_last_n(u32::try_from(blocks.len()).unwrap()).unwrap();
        let store = reopen_ready(store, &[]);
        insert(&store, &blocks[0], true);
        reopen_ready(store, &blocks[..1]);
    }

    /// Ensures a store that inserts made ready keeps a checked watermark, with in-memory storage.
    #[test]
    fn test_ready_store_keeps_the_mark() {
        check_ready_store_keeps_the_mark(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a store that inserts made ready keeps a checked watermark, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_ready_store_keeps_the_mark_rocksdb() {
        check_ready_store_keeps_the_mark(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a removal while the tree is behind leaves a watermark that is not checked, whether it stops
    /// at the watermark or rolls it back: the store, whose maps then reach the latest block, reopens behind,
    /// and one step runs the size check and makes the tree ready.
    fn check_removal_while_behind_keeps_the_maps_unchecked<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        for new_tip in [15, 13] {
            let store = reopen_behind(open(), &blocks, &reopen);
            build_up_to(&store, 4, 15);
            store.remove_last_n(tip - new_tip).unwrap();
            let expected = inserted_snapshot(&blocks[..=new_tip as usize], Some(ANCHOR_HEIGHT));
            let watermark = maps(&store.storage).watermark.unwrap();
            assert_eq!((watermark.height, watermark.size_checked), (new_tip, false));

            let store = reopen(store).unwrap();
            assert!(!is_ready(&store), "removed down to block {new_tip}");
            assert_eq!(store.advance_commitments_tree(1).unwrap(), ready_at(new_tip));
            assert_eq!(size_checks(&store), 1);
            assert_eq!(snapshot(&store), expected, "removed down to block {new_tip}");
        }
    }

    /// Ensures a removal while the tree is behind leaves the maps unchecked, with in-memory storage.
    #[test]
    fn test_removal_while_behind_keeps_the_maps_unchecked() {
        check_removal_while_behind_keeps_the_maps_unchecked(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a removal while the tree is behind leaves the maps unchecked, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_removal_while_behind_keeps_the_maps_unchecked_rocksdb() {
        check_removal_while_behind_keeps_the_maps_unchecked(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a store with a checked watermark below the latest block, as a store whose latest blocks
    /// were stored without their entries has, opens behind and removes the mark. A removal down to the
    /// watermark then leaves it unchecked: the store reopens behind, and one step runs the size check.
    fn check_checked_watermark_below_the_latest_block<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks[..=15], Some(ANCHOR_HEIGHT));
        let store = open();
        for block in &blocks[..=20] {
            store.insert(block).unwrap();
        }
        // Remove the entries of the blocks above 15, and not the blocks.
        let storage = &store.storage;
        atomic_batch_scope!(storage, {
            for height in (16..=20).rev() {
                remove_block_commitments(storage, height)?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(maps(storage), expected.maps);

        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        assert_eq!(store.current_block_height(), 20);
        let watermark = maps(&store.storage).watermark.unwrap();
        assert_eq!((watermark.height, watermark.size_checked), (15, false));

        store.remove_last_n(5).unwrap();
        let watermark = maps(&store.storage).watermark.unwrap();
        assert_eq!((watermark.height, watermark.size_checked), (15, false));
        let store = reopen(store).unwrap();
        assert!(!is_ready(&store));
        assert_eq!(store.advance_commitments_tree(1).unwrap(), ready_at(15));
        assert_eq!(size_checks(&store), 1);
        assert_eq!(snapshot(&store), expected);
    }

    /// Ensures a store with a checked watermark below the latest block opens behind and removes the mark,
    /// with in-memory storage.
    #[test]
    fn test_checked_watermark_below_the_latest_block() {
        check_checked_watermark_below_the_latest_block(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a store with a checked watermark below the latest block opens behind and removes the mark,
    /// with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_checked_watermark_below_the_latest_block_rocksdb() {
        check_checked_watermark_below_the_latest_block(open_fresh_rocks, reopen_rocks);
    }

    /// Returns stored values that do not parse as a watermark, each with what is wrong with it. `marked` is
    /// the stored form of a watermark.
    fn unparsable_watermarks(marked: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let unmarked = marked.len() - 1;
        let mut other_block_hash = marked.to_vec();
        other_block_hash[4..unmarked - 8].fill(u8::MAX);
        vec![
            ("no bytes", Vec::new()),
            ("cut short in the height", marked[..3].to_vec()),
            ("cut short in the leaves", marked[..unmarked - 1].to_vec()),
            ("without the byte of the mark", marked[..unmarked].to_vec()),
            ("a mark that is neither 0 nor 1", [&marked[..unmarked], &[2]].concat()),
            ("one byte too long", [marked, &[0]].concat()),
            ("a block hash that is no field element", other_block_hash),
        ]
    }

    /// Checks that a stored watermark that does not parse does not fail the open of a store that can write.
    /// The open removes the watermark, leaves the entries of the maps, and enters behind. The steps then
    /// clear the maps and build them again, to the maps that inserts write.
    fn check_unparsable_watermark<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let tip = u32::try_from(blocks.len() - 1).unwrap();
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        let stored = |store: &BlockStore<CurrentNetwork, B>| {
            let metadata = store.storage.block_metadata_map();
            metadata.get_confirmed(&BlockMetadataKey::CommitmentsTree).unwrap().map(|bytes| bytes.into_owned())
        };
        let mut store = open();
        for block in &blocks {
            store.insert(block).unwrap();
        }
        let marked = stored(&store).unwrap();
        for (name, bytes) in unparsable_watermarks(&marked) {
            assert_eq!(snapshot(&store), expected, "{name}");
            let write = CommitmentsMapsWrite { watermark: Some(Some(bytes.clone())), ..Default::default() };
            store.storage.write_commitments_outside_batch(write).unwrap();
            assert_eq!(stored(&store), Some(bytes), "{name}");
            assert!(read_stored_watermark(&store.storage).unwrap().is_some_and(|watermark| watermark.is_err()));

            // The open removes the watermark and nothing else.
            store = reopen(store).unwrap();
            assert!(!is_ready(&store), "{name}");
            assert_eq!(stored(&store), None, "{name}");
            let opened = maps(&store.storage);
            assert_eq!(opened.watermark, None, "{name}");
            assert_eq!(
                (
                    &opened.leaf_map,
                    &opened.reverse_leaf_map,
                    &opened.count_map,
                    &opened.root_map,
                    &opened.reverse_root_map
                ),
                (
                    &expected.maps.leaf_map,
                    &expected.maps.reverse_leaf_map,
                    &expected.maps.count_map,
                    &expected.maps.root_map,
                    &expected.maps.reverse_root_map
                ),
                "{name}"
            );
            let progress = CommitmentsTreeProgress { ready: false, watermark_height: None, tip_height: Some(tip) };
            assert_eq!(store.commitments_progress().unwrap(), progress, "{name}");

            // The first step begins the clear, and the steps build the maps again.
            assert_eq!(store.advance_commitments_tree(STEP_HEIGHTS).unwrap(), progress, "{name}");
            assert!(maps(&store.storage).reverse_root_map.len() < expected.maps.reverse_root_map.len(), "{name}");
            catch_up(&store, STEP_HEIGHTS).unwrap();
            assert_eq!(snapshot(&store), expected, "{name}");
        }
    }

    /// Ensures a stored watermark that does not parse makes the open remove it and the steps rebuild the
    /// maps, with in-memory storage.
    #[test]
    fn test_unparsable_watermark() {
        check_unparsable_watermark(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a stored watermark that does not parse makes the open remove it and the steps rebuild the
    /// maps, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_unparsable_watermark_rocksdb() {
        check_unparsable_watermark(open_fresh_rocks, reopen_rocks);
    }

    /// Checks that a step whose size check passed neither marks the watermark checked nor installs its tree
    /// if the stored watermark is not the one its tree was built to. The later steps build the maps again.
    fn check_install_needs_the_built_watermark<B: BlockStorage<CurrentNetwork>>(
        open: impl Fn() -> BlockStore<CurrentNetwork, B>,
        reopen: impl Fn(BlockStore<CurrentNetwork, B>) -> Result<BlockStore<CurrentNetwork, B>>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let expected = inserted_snapshot(&blocks, Some(ANCHOR_HEIGHT));
        let store = reopen_behind(open(), &blocks, &reopen);
        let leaves = u64::try_from(expected.leaves).unwrap();
        // Another watermark, written after the first count.
        let mut written = false;
        *store.after_commitments_count.lock() = Some(Box::new(move |store| {
            if !written {
                written = true;
                let watermark = maps(&store.storage).watermark.unwrap();
                set_watermark(&store.storage, Some(CommitmentsWatermark { leaves: leaves + 1, ..watermark }));
            }
        }));
        while size_checks(&store) == 0 {
            assert!(!store.advance_commitments_tree(STEP_HEIGHTS).unwrap().ready);
        }
        assert!(!is_ready(&store));
        let watermark = maps(&store.storage).watermark.unwrap();
        assert_eq!((watermark.leaves, watermark.size_checked), (leaves + 1, false));

        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(size_checks(&store), 2);
        assert_eq!(snapshot(&store), expected);
    }

    /// Ensures a step installs its tree only over the watermark it was built to, with in-memory storage.
    #[test]
    fn test_install_needs_the_built_watermark() {
        check_install_needs_the_built_watermark(|| open_memory(Some(ANCHOR_HEIGHT)), reopen_memory);
    }

    /// Ensures a step installs its tree only over the watermark it was built to, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_install_needs_the_built_watermark_rocksdb() {
        check_install_needs_the_built_watermark(open_fresh_rocks, reopen_rocks);
    }

    /// Ensures a block tree from a cache file of an earlier height, which ends below the stored blocks, does
    /// not make the open remove the watermark or its mark. The open writes nothing and leaves the tree
    /// behind, and the next open, with the block tree of the stored blocks, is ready over the same maps.
    /// A watermark above the block tree whose block the storage does not hold is removed, and a block tree
    /// that ends above the stored blocks fails the open before it reads the watermark.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_stale_block_tree_cache_keeps_the_commitments_watermark() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let open = |storage_mode: &StorageMode| open_rocks(storage_mode, Some(ANCHOR_HEIGHT));
        // Returns a store that cached its block tree with `cached` blocks, and holds `stored` blocks.
        let store_with = |cached: usize, stored: usize| {
            let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
            let store = open(&storage_mode).unwrap();
            for block in &blocks[..cached.min(stored)] {
                insert(&store, block, true);
            }
            if cached <= stored {
                store.cache_block_tree().unwrap();
            }
            for block in &blocks[cached.min(stored)..cached.max(stored)] {
                insert(&store, block, true);
            }
            if cached > stored {
                store.cache_block_tree().unwrap();
                store.remove_last_n(u32::try_from(cached - stored).unwrap()).unwrap();
            }
            (store, storage_mode)
        };

        // The blocks above the cached block tree with record commitments, without them, and all of them.
        for (cached, stored) in [(21, 23), (20, 22), (22, 23), (1, 23), (0, 23), (0, 1)] {
            let (store, storage_mode) = store_with(cached, stored);
            let before = snapshot(&store);
            assert!(before.maps.watermark.unwrap().size_checked);
            drop(store);

            let store = open(&storage_mode).unwrap();
            assert_eq!(store.trees.read().block.number_of_leaves(), cached);
            assert_eq!(store.max_height(), u32::try_from(stored).unwrap().checked_sub(1));
            assert!(!is_ready(&store));
            assert_eq!(maps(&store.storage), before.maps, "cached {cached}, stored {stored}");
            assert!(!block_tree_cache_file(&storage_mode).exists());
            // A step over the stale block tree writes nothing either.
            assert!(!store.advance_commitments_tree(STEP_HEIGHTS).unwrap().ready);
            assert_eq!(maps(&store.storage), before.maps, "cached {cached}, stored {stored}");
            drop(store);

            // The block tree is built from the stored blocks, and the tree is ready without a step.
            let store = open(&storage_mode).unwrap();
            assert!(is_ready(&store));
            assert_eq!(snapshot(&store), before, "cached {cached}, stored {stored}");
            assert_tree_holds(&store, &blocks[..stored], Some(ANCHOR_HEIGHT));
        }

        // The storage does not hold the watermark's block: the watermark is removed, and the steps build
        // the maps again.
        let (store, storage_mode) = store_with(21, 23);
        let before = snapshot(&store);
        let watermark = before.maps.watermark.unwrap();
        set_watermark(&store.storage, Some(CommitmentsWatermark { block_hash: rng.random(), ..watermark }));
        drop(store);
        let store = open(&storage_mode).unwrap();
        assert_eq!(store.trees.read().block.number_of_leaves(), 21);
        assert_eq!(maps(&store.storage).watermark, None);
        let store = reopen_rocks(store).unwrap();
        assert!(!is_ready(&store));
        catch_up(&store, STEP_HEIGHTS).unwrap();
        assert_eq!(snapshot(&store), before);

        // A block tree that ends above the stored blocks fails the open, which writes nothing. The next
        // open is ready.
        for (cached, stored) in [(23, 21), (23, 22), (23, 0)] {
            let (store, storage_mode) = store_with(cached, stored);
            let before = snapshot(&store);
            drop(store);
            let error = open(&storage_mode).err().unwrap().to_string();
            assert!(error.contains("exists in tree but not in storage"), "{error}");
            assert!(!block_tree_cache_file(&storage_mode).exists());
            let store = open(&storage_mode).unwrap();
            assert!(is_ready(&store));
            assert_eq!(snapshot(&store), before, "cached {cached}, stored {stored}");
        }
    }

    /// The loads of an open that took the tree from the cache file: one from the file, none rebuilt.
    #[cfg(feature = "rocks")]
    const CACHED: (usize, usize) = (1, 0);

    /// The loads of an open that rebuilt the tree from the leaf map.
    #[cfg(feature = "rocks")]
    const REBUILT: (usize, usize) = (0, 1);

    /// Returns the path of the cache file of the record commitments tree of the store at `storage_mode`.
    #[cfg(feature = "rocks")]
    fn cache_file(storage_mode: &StorageMode) -> std::path::PathBuf {
        aleo_ledger_dir(CurrentNetwork::ID, storage_mode).join("commitments_tree")
    }

    /// Returns the path of the cache file of the block tree of the store at `storage_mode`.
    #[cfg(feature = "rocks")]
    fn block_tree_cache_file(storage_mode: &StorageMode) -> std::path::PathBuf {
        aleo_ledger_dir(CurrentNetwork::ID, storage_mode).join("block_tree")
    }

    /// Caches the block tree and the record commitments tree of `store`, as a ledger does when it is dropped.
    #[cfg(feature = "rocks")]
    fn cache_trees<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) {
        store.cache_block_tree().unwrap();
        store.cache_commitments_tree().unwrap();
    }

    /// Opens the RocksDB store at `storage_mode`, and returns it with the number of trees the open loaded
    /// from the cache file, and the number it rebuilt from the leaf map.
    #[cfg(feature = "rocks")]
    fn open_counting(
        storage_mode: &StorageMode,
        anchor_height: Option<u32>,
    ) -> (BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>, (usize, usize)) {
        let before = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
        let store = open_rocks(storage_mode, anchor_height).unwrap();
        let after = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
        (store, (after.0 - before.0, after.1 - before.1))
    }

    /// Returns a new RocksDB store that holds `blocks`, inserted in paused batches, and its storage mode.
    #[cfg(feature = "rocks")]
    fn rocks_with(
        blocks: &[Block<CurrentNetwork>],
        anchor_height: Option<u32>,
    ) -> (BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>, StorageMode) {
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        let store = open_rocks(&storage_mode, anchor_height).unwrap();
        for block in blocks {
            insert(&store, block, true);
        }
        (store, storage_mode)
    }

    /// Returns the nodes of the record commitments tree of `store`, which is ready.
    #[cfg(feature = "rocks")]
    fn nodes<B: BlockStorage<CurrentNetwork>>(store: &BlockStore<CurrentNetwork, B>) -> Vec<Field<CurrentNetwork>> {
        store.trees.read().commitments.as_ref().unwrap().tree().to_vec()
    }

    /// Ensures a ready RocksDB store that caches its trees opens with the tree of the cache file, which
    /// equals the tree rebuilt from the leaf map, and that the open removes the file.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_reopen_loads_the_cached_commitments_tree() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        for anchor_height in [Some(ANCHOR_HEIGHT), None] {
            let (store, storage_mode) = rocks_with(&blocks, anchor_height);
            let before = snapshot(&store);
            let tree = nodes(&store);
            assert!(!cache_file(&storage_mode).exists());
            cache_trees(&store);
            drop(store);

            // The file begins with the prefix and the watermark, and ends with the checksum of the rest,
            // which took several writes.
            let file = std::fs::read(cache_file(&storage_mode)).unwrap();
            let watermark = before.maps.watermark.unwrap();
            let mut start = b"aleo.commitments_tree.01".to_vec();
            watermark.height.write_le(&mut start).unwrap();
            watermark.block_hash.write_le(&mut start).unwrap();
            watermark.leaves.write_le(&mut start).unwrap();
            assert!(file.starts_with(&start));
            let body = &file[24..file.len() - 32];
            assert!(body.len() > 16 * COMMITMENTS_CACHE_BUFFER);
            let checksum = blake2b_simd::Params::new().hash_length(32).personal(b"commitments_tree").hash(body);
            assert_eq!(file[file.len() - 32..], *checksum.as_bytes());

            let (store, loads) = open_counting(&storage_mode, anchor_height);
            assert_eq!(loads, CACHED);
            assert!(!cache_file(&storage_mode).exists());
            assert!(is_ready(&store));
            assert_eq!(snapshot(&store), before);
            assert_eq!(nodes(&store), tree);
            assert_tree_holds(&store, &blocks, anchor_height);
            drop(store);

            // The file is used once: the next open rebuilds the same tree.
            let (store, loads) = open_counting(&storage_mode, anchor_height);
            assert_eq!(loads, REBUILT);
            assert_eq!(snapshot(&store), before);
            assert_eq!(nodes(&store), tree);
        }
    }

    /// Ensures the cache file is written only for a ready tree that is at the stored watermark: not while
    /// the tree is behind, and not while a block that the tree holds waits in a paused batch.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_cache_file_is_written_for_a_ready_tree_at_the_watermark() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);

        // Behind: the block tree is cached alone. An open removes a file from before.
        let store = reopen_behind(open_fresh_rocks(), &blocks, &reopen_rocks);
        let storage_mode = store.storage_mode().clone();
        cache_trees(&store);
        assert!(block_tree_cache_file(&storage_mode).exists());
        assert!(!cache_file(&storage_mode).exists());
        std::fs::write(cache_file(&storage_mode), b"from before").unwrap();
        let store = reopen_rocks(store).unwrap();
        assert!(!is_ready(&store));
        assert!(!cache_file(&storage_mode).exists());
        // Ready after the steps: both trees are cached.
        catch_up(&store, STEP_HEIGHTS).unwrap();
        cache_trees(&store);
        assert!(cache_file(&storage_mode).exists());
        drop(store);
        assert_eq!(open_counting(&storage_mode, Some(ANCHOR_HEIGHT)).1, CACHED);

        // A block in a paused batch, with and without record commitments: the tree holds it, and the
        // stored watermark does not.
        for tip in [21, 20] {
            assert_eq!(blocks[tip + 1].commitments().count() == 0, tip == 20);
            let (store, storage_mode) = rocks_with(&blocks[..=tip], Some(ANCHOR_HEIGHT));
            store.pause_atomic_writes().unwrap();
            store.insert(&blocks[tip + 1]).unwrap();
            cache_trees(&store);
            assert!(block_tree_cache_file(&storage_mode).exists());
            assert!(!cache_file(&storage_mode).exists());
            store.unpause_atomic_writes::<false>().unwrap();
            cache_trees(&store);
            assert!(cache_file(&storage_mode).exists());
            drop(store);
            let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
            assert_eq!(loads, CACHED);
            assert_tree_holds(&store, &blocks[..=tip + 1], Some(ANCHOR_HEIGHT));
        }
    }

    /// Ensures the cache file is not written while the trees hold another block than the stored watermark's
    /// at its height, as in a paused batch after a removal: with as many record commitments, so that only
    /// the block differs, and with fewer. A file from before stays as it is. It is the tree of the stored
    /// blocks if the batch is never written, and is not loaded if it is. Nor is the file written for a tree
    /// with another number of leaves than the stored watermark's, or under a stored watermark with another
    /// block hash than the tip leaf of the block tree.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_cache_file_is_not_written_for_another_block_at_the_watermark() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let same_leaves = sample_block(&blocks[21], RECORDS[21], rng);
        let fewer_leaves = sample_block(&blocks[21], &[1], rng);
        assert_eq!(same_leaves.commitments().count(), blocks[22].commitments().count());
        assert_ne!(fewer_leaves.commitments().count(), blocks[22].commitments().count());

        for (fork, file_from_before, batch_written) in [
            (&same_leaves, false, false),
            (&same_leaves, true, false),
            (&same_leaves, true, true),
            (&fewer_leaves, false, false),
            (&fewer_leaves, true, true),
        ] {
            let case = format!("{} leaves, file from before: {file_from_before}", fork.commitments().count());
            let (store, storage_mode) = rocks_with(&blocks[..=22], Some(ANCHOR_HEIGHT));
            if file_from_before {
                cache_trees(&store);
            }
            let file = std::fs::read(cache_file(&storage_mode)).ok();
            assert_eq!(file.is_some(), file_from_before);
            let before = snapshot(&store);

            // The trees hold the fork, and the stored watermark the block it replaces, at one height.
            store.pause_atomic_writes().unwrap();
            store.remove_last_n(1).unwrap();
            store.insert(fork).unwrap();
            assert_eq!(store.current_block_height(), 22);
            assert_eq!(maps(&store.storage).watermark, before.maps.watermark);
            cache_trees(&store);
            assert_eq!(std::fs::read(cache_file(&storage_mode)).ok(), file, "{case}");

            let stored = match batch_written {
                true => {
                    store.unpause_atomic_writes::<false>().unwrap();
                    [&blocks[..22], std::slice::from_ref(fork)].concat()
                }
                // The store stops with the batch unwritten, as in a crash.
                false => blocks[..=22].to_vec(),
            };
            drop(store);
            // The block tree was cached with the fork.
            std::fs::remove_file(block_tree_cache_file(&storage_mode)).unwrap();
            let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
            assert_eq!(loads, if file_from_before && !batch_written { CACHED } else { REBUILT }, "{case}");
            assert_tree_holds(&store, &stored, Some(ANCHOR_HEIGHT));
            if !batch_written {
                assert_eq!(snapshot(&store), before, "{case}");
            }
        }

        // The writer compares the number of leaves too, which only a tree that is not the store's shows:
        // the trees are at the watermark's block, and the tree has one leaf less.
        let (store, storage_mode) = rocks_with(&blocks[..=22], Some(ANCHOR_HEIGHT));
        let leaves = leaves_of(&blocks[..=22]);
        store.trees.write().commitments = Some(tree_of(&leaves[..leaves.len() - 1]));
        cache_trees(&store);
        assert!(block_tree_cache_file(&storage_mode).exists());
        assert!(!cache_file(&storage_mode).exists());

        // The writer compares the watermark's block hash with the tip leaf too, which only a watermark that
        // is not the store's shows: the trees are the trees of the stored blocks, whose state root the
        // block tree has, and the stored watermark names another block at their tip.
        let (store, storage_mode) = rocks_with(&blocks[..=22], Some(ANCHOR_HEIGHT));
        let watermark = maps(&store.storage).watermark.unwrap();
        set_watermark(&store.storage, Some(CommitmentsWatermark { block_hash: same_leaves.hash(), ..watermark }));
        cache_trees(&store);
        assert!(block_tree_cache_file(&storage_mode).exists());
        assert!(!cache_file(&storage_mode).exists());
    }

    /// Ensures the cache file is not written while the trees hold another block below the stored watermark's
    /// block, and that block itself at the tip, as in a paused batch after a removal: the store does not
    /// compare the previous hash of a block that it inserts. The other block has the record commitments of
    /// the block it replaces, but for one leaf that an open does not check against the leaf map. A file
    /// from before stays as it is, and the store, which stops with the batch unwritten, opens with the tree
    /// of its blocks.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_cache_file_is_not_written_for_another_block_below_the_watermark() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let blocks = &blocks[..=23];
        let leaves_below = leaves_of(&blocks[..22]).len();
        let sample = sampled_leaves(leaves_of(blocks).len());
        let changed = (leaves_below..leaves_of(&blocks[..=22]).len()).find(|index| !sample.contains(index)).unwrap();
        let mut commitments = blocks[22].commitments().copied().collect::<Vec<_>>();
        commitments[changed - leaves_below] = Field::rand(rng);
        let fork = sample_block_with_commitments(&blocks[21], &commitments, rng);

        for (anchor_height, file_from_before) in
            [(None, false), (None, true), (Some(ANCHOR_HEIGHT), false), (Some(ANCHOR_HEIGHT), true)]
        {
            let case = format!("anchor height {anchor_height:?}, file from before: {file_from_before}");
            let (store, storage_mode) = rocks_with(blocks, anchor_height);
            if file_from_before {
                cache_trees(&store);
            }
            let file = std::fs::read(cache_file(&storage_mode)).ok();
            assert_eq!(file.is_some(), file_from_before);
            let before = snapshot(&store);
            let watermark = before.maps.watermark.unwrap();
            let tree = nodes(&store);

            // The trees hold the other block below the watermark's block, and are at the stored watermark
            // by their tip and their number of leaves.
            store.pause_atomic_writes().unwrap();
            store.remove_last_n(2).unwrap();
            store.insert(&fork).unwrap();
            store.insert(&blocks[23]).unwrap();
            assert_eq!(maps(&store.storage).watermark, Some(watermark));
            {
                let trees = store.trees.read();
                assert_eq!(tip_height(&trees).unwrap(), Some(watermark.height));
                assert!(trees.block.prove(23, &watermark.block_hash.to_bits_le()).is_ok());
                let tree = trees.commitments.as_ref().unwrap();
                assert_eq!(u64::try_from(tree.number_of_leaves()).unwrap(), watermark.leaves);
            }
            assert_ne!(nodes(&store), tree);
            cache_trees(&store);
            assert!(block_tree_cache_file(&storage_mode).exists(), "{case}");
            assert_eq!(std::fs::read(cache_file(&storage_mode)).ok(), file, "{case}");

            // The store stops with the batch unwritten, as in a crash. The block tree was cached with the
            // other block.
            store.abort_atomic();
            store.unpause_atomic_writes::<true>().unwrap();
            drop(store);
            std::fs::remove_file(block_tree_cache_file(&storage_mode)).unwrap();
            let (store, loads) = open_counting(&storage_mode, anchor_height);
            assert_eq!(loads, if file_from_before { CACHED } else { REBUILT }, "{case}");
            assert_eq!(snapshot(&store), before, "{case}");
            assert_eq!(nodes(&store), tree, "{case}");
            assert_tree_holds(&store, blocks, anchor_height);
        }
    }

    /// Ensures a store over in-memory storage that is built with the `rocks` feature leaves the cache file
    /// of its ledger directory alone, which may be the directory of a node: its open neither loads nor
    /// removes a file that a RocksDB store over the same blocks would load, and it writes none.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_memory_store_leaves_the_cache_file_alone() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
        let storage = BlockMemory::open(storage_mode.clone()).unwrap();
        let store = BlockStore::from_storage(storage, None, Some(ANCHOR_HEIGHT), None).unwrap();
        for block in &blocks {
            store.insert(block).unwrap();
        }
        let before = snapshot(&store);
        let tree = store.trees.read().commitments.clone().unwrap();
        let file = cache_bytes(&before.maps.watermark.unwrap(), &tree);
        std::fs::write(cache_file(&storage_mode), &file).unwrap();

        // An open over the blocks rebuilds the tree, and an open without blocks loads none.
        let loads_before = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
        let store = reopen_memory(store).unwrap();
        let loads = COMMITMENTS_TREE_LOADS.with(|loads| loads.get());
        assert_eq!((loads.0 - loads_before.0, loads.1 - loads_before.1), REBUILT);
        assert_eq!(snapshot(&store), before);
        let storage = BlockMemory::open(storage_mode.clone()).unwrap();
        assert!(is_ready(&BlockStore::from_storage(storage, None, Some(ANCHOR_HEIGHT), None).unwrap()));
        assert_eq!(std::fs::read(cache_file(&storage_mode)).unwrap(), file);

        // The store writes neither over the file nor a file of its own.
        cache_trees(&store);
        assert_eq!(std::fs::read(cache_file(&storage_mode)).unwrap(), file);
        std::fs::remove_file(cache_file(&storage_mode)).unwrap();
        cache_trees(&store);
        assert!(!cache_file(&storage_mode).exists());
    }

    /// Returns the tree over `leaves`.
    #[cfg(feature = "rocks")]
    fn tree_of(leaves: &[Field<CurrentNetwork>]) -> Tree {
        CurrentNetwork::merkle_tree_bhp(&leaves.iter().map(|leaf| leaf.to_bits_le()).collect::<Vec<_>>()).unwrap()
    }

    /// Returns the bytes of a cache file that holds `tree` under `watermark`, with its checksum.
    #[cfg(feature = "rocks")]
    fn cache_bytes(watermark: &CommitmentsWatermark<CurrentNetwork>, tree: &Tree) -> Vec<u8> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache");
        write_commitments_tree_cache(&path, watermark, &tree.to_state()).unwrap();
        std::fs::read(path).unwrap()
    }

    /// Returns the leaf indexes at which a tree of `leaves` leaves from the cache file is checked against
    /// the leaf map: the last leaf, and 16 more, evenly spaced from the first.
    #[cfg(feature = "rocks")]
    fn sampled_leaves(leaves: usize) -> Vec<usize> {
        (0..=16).map(|sample| sample * (leaves - 1) / 16).dedup().collect()
    }

    /// Returns cache files that an open of a store over `leaves`, at `watermark`, must not load, each with
    /// what is wrong with it. `valid` is the file the store wrote. Every file but the first ones has a
    /// valid checksum.
    #[cfg(feature = "rocks")]
    fn invalid_caches(
        valid: &[u8],
        watermark: CommitmentsWatermark<CurrentNetwork>,
        leaves: &[Field<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Vec<(&'static str, Vec<u8>)> {
        let tree = tree_of(leaves);
        assert_eq!(valid, cache_bytes(&watermark, &tree));
        let (prefix, length) = (COMMITMENTS_TREE_CACHE_PREFIX.len(), valid.len());
        let with_leaf = |index: usize, leaf: Field<CurrentNetwork>| {
            let mut leaves = leaves.to_vec();
            leaves[index] = leaf;
            cache_bytes(&watermark, &tree_of(&leaves))
        };
        let mut garbage = valid.to_vec();
        garbage[prefix..].iter_mut().for_each(|byte| *byte = rng.random());
        let mut longer = leaves.to_vec();
        longer.push(Field::rand(rng));
        let last = leaves.len() - 1;
        vec![
            ("no bytes", Vec::new()),
            (
                "no more than a part of the watermark",
                valid[..prefix + COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH + 3].to_vec(),
            ),
            ("cut short in the tree", valid[..length / 2].to_vec()),
            ("cut short by one byte", valid[..length - 1].to_vec()),
            ("one byte too long", [valid, &[0]].concat()),
            ("one byte more in the tree", with_checksum([&valid[..length / 2], &[0], &valid[length / 2..]].concat())),
            ("one byte less in the tree", with_checksum([&valid[..length / 2], &valid[length / 2 + 1..]].concat())),
            ("one byte more between the tree and the checksum", {
                let (checksummed, checksum) = valid.split_at(length - COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH);
                with_checksum([checksummed, &[0], checksum].concat())
            }),
            ("garbage after the prefix", garbage),
            (
                "the height above",
                cache_bytes(&CommitmentsWatermark { height: watermark.height + 1, ..watermark }, &tree),
            ),
            (
                "the height below",
                cache_bytes(&CommitmentsWatermark { height: watermark.height - 1, ..watermark }, &tree),
            ),
            ("another block hash", cache_bytes(&CommitmentsWatermark { block_hash: rng.random(), ..watermark }, &tree)),
            (
                "one leaf more in the watermark",
                cache_bytes(&CommitmentsWatermark { leaves: watermark.leaves + 1, ..watermark }, &tree),
            ),
            (
                "one leaf less in the watermark",
                cache_bytes(&CommitmentsWatermark { leaves: watermark.leaves - 1, ..watermark }, &tree),
            ),
            ("a tree with one leaf more", cache_bytes(&watermark, &tree_of(&longer))),
            ("a tree with one leaf less", cache_bytes(&watermark, &tree_of(&leaves[..last]))),
            ("a tree without leaves", cache_bytes(&watermark, &tree_of(&[]))),
            ("another last leaf", with_leaf(last, Field::rand(rng))),
            ("another first leaf", with_leaf(0, Field::rand(rng))),
            ("another leaf in the sample", with_leaf(sampled_leaves(leaves.len())[8], Field::rand(rng))),
            ("two leaves in the sample exchanged", {
                let sample = sampled_leaves(leaves.len());
                let mut leaves = leaves.to_vec();
                leaves.swap(sample[3], sample[4]);
                cache_bytes(&watermark, &tree_of(&leaves))
            }),
        ]
    }

    /// Ensures the length that the loader requires of a cache file is the length of the file that the
    /// writer writes, for trees around the numbers of leaves at which the number of nodes changes shape:
    /// none, one, odd and even numbers, powers of two, and one more.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_cache_file_length_follows_from_the_number_of_leaves() {
        let rng = &mut TestRng::default();
        let leaves = (0..65).map(|_| Field::rand(rng)).collect::<Vec<_>>();
        for count in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
            let watermark = CommitmentsWatermark::<CurrentNetwork> {
                height: rng.random(),
                block_hash: rng.random(),
                leaves: u64::try_from(count).unwrap(),
                size_checked: true,
            };
            let file = cache_bytes(&watermark, &tree_of(&leaves[..count]));
            let expected = commitments_tree_cache_length(&watermark).unwrap();
            assert_eq!(u128::try_from(file.len()).unwrap(), expected, "{count} leaves");
        }
        // A number of leaves that no tree has gives a length, which no file has.
        let watermark = CommitmentsWatermark::<CurrentNetwork> {
            height: 0,
            block_hash: rng.random(),
            leaves: u64::MAX,
            size_checked: true,
        };
        assert!(commitments_tree_cache_length(&watermark).unwrap() > u128::from(u64::MAX));
    }

    /// Ensures a tree without leaves is neither written to a cache file nor loaded from one: the loader has
    /// no leaf of such a file to check, so the file could hold any top node. A store without blocks has no
    /// file either.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_tree_without_leaves_is_not_cached() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (store, storage_mode) = rocks_with(&blocks, None);
        let path = cache_file(&storage_mode);
        let watermark = CommitmentsWatermark { leaves: 0, ..maps(&store.storage).watermark.unwrap() };
        let empty = tree_of(&[]);

        // The file that the writer would write for the tree loads no tree.
        std::fs::write(&path, cache_bytes(&watermark, &empty)).unwrap();
        let error = load_cached_commitments_tree(&store.storage, &path, &watermark).err().unwrap();
        assert!(error.to_string().contains("without leaves"), "{error}");
        std::fs::remove_file(&path).unwrap();

        // The store writes no file while its tree has no leaves, at the watermark of the latest block.
        set_watermark(&store.storage, Some(watermark));
        store.trees.write().commitments = Some(empty);
        cache_trees(&store);
        assert!(block_tree_cache_file(&storage_mode).exists());
        assert!(!path.exists());

        // A store without blocks has no watermark: it writes no file, and its open loads no tree.
        let (store, storage_mode) = rocks_with(&[], Some(ANCHOR_HEIGHT));
        cache_trees(&store);
        drop(store);
        assert!(!cache_file(&storage_mode).exists());
        let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
        assert_eq!(loads, (0, 0));
        assert!(is_ready(&store));
    }

    /// Returns the first leaf index of a tree of `leaves` leaves that is not checked against the leaf map.
    #[cfg(feature = "rocks")]
    fn leaf_outside_the_sample(leaves: usize) -> usize {
        let sample = sampled_leaves(leaves);
        (0..leaves).find(|index| !sample.contains(index)).expect("The chain must have a leaf outside the sample")
    }

    /// Ensures an open does not load a cache file that fails a check, rebuilds the tree from the leaf map
    /// instead, to the same tree, and removes the file: with roots stored from the anchor height, with no
    /// root stored, and with no root stored but the root in the latest header. The chains have an odd
    /// number of leaves, and an even one, after which the file of a tree with one leaf less has the length
    /// of the store's file.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_invalid_cache_file_falls_back_to_the_rebuild() {
        let rng = &mut TestRng::default();
        let plain = sample_chain(rng);
        let with_roots = sample_chain_with_roots(rng);
        let even = &plain[..=22];
        assert_eq!((leaves_of(&plain).len() % 2, leaves_of(even).len() % 2), (1, 0));
        for (blocks, anchor_height) in [
            (&plain[..], Some(ANCHOR_HEIGHT)),
            (&plain[..], None),
            (&with_roots[..], None),
            (even, Some(ANCHOR_HEIGHT)),
            (even, None),
        ] {
            let leaves = leaves_of(blocks);
            let (store, storage_mode) = rocks_with(blocks, anchor_height);
            let before = snapshot(&store);
            let tree = nodes(&store);
            let watermark = before.maps.watermark.unwrap();
            let has_stored_root = !before.maps.root_map.is_empty();
            let has_header_root = blocks.last().unwrap().header().commitments_root().is_some();
            assert_eq!(has_stored_root, anchor_height.is_some());
            cache_trees(&store);
            drop(store);
            let valid = std::fs::read(cache_file(&storage_mode)).unwrap();

            let mut caches = invalid_caches(&valid, watermark, &leaves, rng);
            // A tree with one leaf less than an even number has as many nodes, so the length of its file
            // does not show it.
            let one_leaf_less = caches.iter().find(|(name, _)| *name == "a tree with one leaf less").unwrap();
            assert_eq!(one_leaf_less.1.len() == valid.len(), leaves.len().is_multiple_of(2));
            // A changed leaf outside the sample changes the root, which only a stored root or a root in
            // the latest header shows.
            if has_stored_root || has_header_root {
                let mut changed = leaves.clone();
                changed[leaf_outside_the_sample(leaves.len())] = Field::rand(rng);
                caches.push(("another leaf outside the sample", cache_bytes(&watermark, &tree_of(&changed))));
            }
            for (name, bytes) in caches {
                std::fs::write(cache_file(&storage_mode), bytes).unwrap();
                let (store, loads) = open_counting(&storage_mode, anchor_height);
                assert_eq!(loads, REBUILT, "{name}");
                assert!(!cache_file(&storage_mode).exists(), "{name}");
                assert!(is_ready(&store), "{name}");
                assert_eq!(snapshot(&store), before, "{name}");
                assert_eq!(nodes(&store), tree, "{name}");
            }

            // The file the store wrote is loaded after all of them.
            std::fs::write(cache_file(&storage_mode), &valid).unwrap();
            let (store, loads) = open_counting(&storage_mode, anchor_height);
            assert_eq!(loads, CACHED);
            assert_eq!(snapshot(&store), before);
            assert_eq!(nodes(&store), tree);
        }
    }

    /// Returns `bytes`, a cache file, with the checksum of its bytes as they are.
    #[cfg(feature = "rocks")]
    fn with_checksum(mut bytes: Vec<u8>) -> Vec<u8> {
        let end = bytes.len() - COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH;
        let mut checksum = cache_checksum();
        checksum.update(&bytes[COMMITMENTS_TREE_CACHE_PREFIX.len()..end]);
        bytes[end..].copy_from_slice(checksum.finalize().as_bytes());
        bytes
    }

    /// Ensures the loader rejects the cache file after a change of any one of its bytes, whichever check
    /// the byte falls under, and loads the unchanged file.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_cache_file_with_a_changed_byte_is_rejected() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (store, storage_mode) = rocks_with(&blocks, None);
        let watermark = maps(&store.storage).watermark.unwrap();
        let path = cache_file(&storage_mode);
        cache_trees(&store);
        let valid = std::fs::read(&path).unwrap();
        let load = || load_cached_commitments_tree(&store.storage, &path, &watermark);
        assert_eq!(load().unwrap().unwrap().tree(), nodes(&store));

        for index in 0..valid.len() {
            let mut bytes = valid.clone();
            bytes[index] ^= 1 << (index % 8);
            std::fs::write(&path, bytes).unwrap();
            assert!(load().is_err(), "byte {index}");
        }
        // Without a file, there is nothing to load.
        std::fs::remove_file(&path).unwrap();
        assert!(load().unwrap().is_none());
    }

    /// Shows what the checks of a cache file cover once its checksum matches, as it does in a file that
    /// was written with other content. No check hashes the tree again. The checks reject a change of any
    /// byte outside the tree's nodes, of the top node, of a sampled leaf, and of a node beside the path
    /// from a sampled leaf to the top. Other nodes have only the checksum: the test finds one whose change
    /// is loaded, with and without a stored root. With no root stored for the watermark's height and none
    /// in the latest header, a tree with another leaf outside the sample is loaded too, with another root.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_checks_of_a_cache_file_with_a_matching_checksum() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let leaves = leaves_of(&blocks);
        for anchor_height in [Some(ANCHOR_HEIGHT), None] {
            let (store, storage_mode) = rocks_with(&blocks, anchor_height);
            let watermark = maps(&store.storage).watermark.unwrap();
            let path = cache_file(&storage_mode);
            cache_trees(&store);
            let valid = std::fs::read(&path).unwrap();
            assert_eq!(with_checksum(valid.clone()), valid);
            let tree = store.trees.read().commitments.clone().unwrap();
            let load = |bytes: Vec<u8>| {
                std::fs::write(&path, with_checksum(bytes)).unwrap();
                load_cached_commitments_tree(&store.storage, &path, &watermark)
            };

            // The file: the prefix, the watermark, the root, the number of nodes, the nodes, the empty
            // hash, the number of leaves, and the checksum.
            let (num_nodes, num_leaves) = (tree.tree().len(), tree.number_of_leaves());
            let nodes_start = COMMITMENTS_TREE_CACHE_PREFIX.len() + (4 + 32 + 8) + 32 + 8;
            let nodes_end = nodes_start + 32 * num_nodes;
            assert_eq!(valid.len(), nodes_end + 32 + 8 + COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH);
            for (index, node) in tree.tree().iter().enumerate() {
                assert_eq!(valid[nodes_start + 32 * index..][..32], node.to_bytes_le().unwrap());
            }
            let with_byte = |index: usize| {
                let mut bytes = valid.clone();
                bytes[index] ^= 1;
                bytes
            };

            // A change of any byte outside the nodes is rejected.
            for index in (0..nodes_start).chain(nodes_end..valid.len() - COMMITMENTS_TREE_CACHE_CHECKSUM_LENGTH) {
                assert!(load(with_byte(index)).is_err(), "byte {index}");
            }

            // The nodes that the checks read: the top node, and for each sampled leaf its node and the
            // node beside each node on its way to the top. A change of any of them is rejected.
            let first_leaf = num_leaves.next_power_of_two() - 1;
            let mut checked = HashSet::from([0]);
            for leaf in sampled_leaves(num_leaves) {
                let mut node = first_leaf + leaf;
                checked.insert(node);
                while node > 0 {
                    let beside = if node % 2 == 1 { node + 1 } else { node - 1 };
                    checked.insert(beside);
                    node = (node - 1) / 2;
                }
            }
            for node in &checked {
                assert!(load(with_byte(nodes_start + 32 * node)).is_err(), "node {node}");
            }
            // The limit: a change of some other node is loaded.
            let mut others = (0..num_nodes).filter(|node| !checked.contains(node));
            assert!(others.any(|node| load(with_byte(nodes_start + 32 * node)).is_ok_and(|tree| tree.is_some())));

            // The limit without a root to compare: the tree over other leaves, with its own root, is
            // loaded for some leaf outside the sample.
            if anchor_height.is_none() {
                let sample = sampled_leaves(num_leaves);
                let mut outside = (0..num_leaves).filter(|leaf| !sample.contains(leaf));
                assert!(outside.any(|leaf| {
                    let mut changed = leaves.clone();
                    changed[leaf] = Field::rand(rng);
                    let loaded = load(cache_bytes(&watermark, &tree_of(&changed)));
                    loaded.is_ok_and(|loaded| loaded.is_some_and(|loaded| loaded.root() != tree.root()))
                }));
            }
        }
    }

    /// Ensures a cache file from another state of the store is not loaded, and the store opens with the
    /// tree of the stored blocks, rebuilt from the leaf map: after a stop without a new file, as a crash
    /// is, with blocks added or removed since the file was written, and after another block took the
    /// place of the latest block.
    ///
    /// The block tree's cache file is then from another state too. With it in place, the first open has
    /// a block tree that is not the tree of the stored blocks: it leaves the maps as they are, or fails,
    /// and the second open rebuilds the tree.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_stale_cache_file_falls_back_to_the_rebuild() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let fork = sample_block(&blocks[21], RECORDS[21], rng);
        assert_eq!(fork.commitments().count(), blocks[22].commitments().count());
        assert_ne!(fork.hash(), blocks[22].hash());
        let with_fork = [&blocks[..22], std::slice::from_ref(&fork)].concat();

        /// What the first open does while the block tree's cache file from another state is in place.
        #[derive(Clone, Copy, PartialEq)]
        enum FirstOpen {
            /// The block tree ends below the stored blocks: the tree opens behind, and nothing is written.
            Behind,
            /// The block tree ends above the stored blocks: the open fails.
            Fails,
            /// The block tree ends at the latest block: the tree is rebuilt.
            Rebuilds,
        }
        type Store = BlockStore<CurrentNetwork, BlockDB<CurrentNetwork>>;
        type Change = fn(&Store, &[Block<CurrentNetwork>], &Block<CurrentNetwork>);
        // The latest block when the files are written, the change after it, and the latest block then.
        let cases: [(&str, usize, Change, usize, FirstOpen); 6] = [
            (
                "a block with record commitments added",
                21,
                |store, blocks, _| insert(store, &blocks[22], true),
                22,
                FirstOpen::Behind,
            ),
            (
                "a block without record commitments added",
                19,
                |store, blocks, _| insert(store, &blocks[20], true),
                20,
                FirstOpen::Behind,
            ),
            (
                "several blocks added",
                17,
                |store, blocks, _| blocks[18..=23].iter().for_each(|block| insert(store, block, false)),
                23,
                FirstOpen::Behind,
            ),
            (
                "a block with record commitments removed",
                22,
                |store, _, _| store.remove_last_n(1).unwrap(),
                21,
                FirstOpen::Fails,
            ),
            (
                "a block without record commitments removed",
                21,
                |store, _, _| store.remove_last_n(1).unwrap(),
                20,
                FirstOpen::Fails,
            ),
            (
                "another block at the same height, with as many leaves",
                22,
                |store, _, fork| {
                    store.remove_last_n(1).unwrap();
                    insert(store, fork, true);
                },
                22,
                FirstOpen::Rebuilds,
            ),
        ];
        for (anchor_height, stale_block_tree) in
            [(Some(ANCHOR_HEIGHT), true), (Some(ANCHOR_HEIGHT), false), (None, true), (None, false)]
        {
            for (name, cached_tip, change, tip, first_open) in cases {
                let name = format!("{name}, anchor height {anchor_height:?}, stale block tree: {stale_block_tree}");
                let (store, storage_mode) = rocks_with(&blocks[..=cached_tip], anchor_height);
                cache_trees(&store);
                change(&store, &blocks, &fork);
                let before = snapshot(&store);
                // The store stops without new files.
                drop(store);
                assert!(cache_file(&storage_mode).exists(), "{name}");
                assert!(block_tree_cache_file(&storage_mode).exists(), "{name}");

                let first_open = match stale_block_tree {
                    true => first_open,
                    false => {
                        std::fs::remove_file(block_tree_cache_file(&storage_mode)).unwrap();
                        FirstOpen::Rebuilds
                    }
                };
                match first_open {
                    FirstOpen::Behind => {
                        let (store, loads) = open_counting(&storage_mode, anchor_height);
                        assert_eq!(loads, (0, 0), "{name}");
                        assert!(!is_ready(&store), "{name}");
                        assert_eq!(maps(&store.storage), before.maps, "{name}");
                        assert!(!cache_file(&storage_mode).exists(), "{name}");
                    }
                    FirstOpen::Fails => assert!(open_rocks(&storage_mode, anchor_height).is_err(), "{name}"),
                    FirstOpen::Rebuilds => {}
                }

                let (store, loads) = open_counting(&storage_mode, anchor_height);
                assert_eq!(loads, REBUILT, "{name}");
                assert!(!cache_file(&storage_mode).exists(), "{name}");
                assert!(!block_tree_cache_file(&storage_mode).exists(), "{name}");
                assert!(is_ready(&store), "{name}");
                assert_eq!(snapshot(&store), before, "{name}");
                let stored = if name.starts_with("another block") { &with_fork[..] } else { &blocks[..=tip] };
                assert_tree_holds(&store, stored, anchor_height);
            }
        }

        // A file that the store wrote before it removed blocks is its tree again once the same blocks are
        // back: the watermark's block hash fixes every leaf.
        let (store, storage_mode) = rocks_with(&blocks[..=22], Some(ANCHOR_HEIGHT));
        cache_trees(&store);
        let before = snapshot(&store);
        store.remove_last_n(3).unwrap();
        for block in &blocks[20..=22] {
            insert(&store, block, true);
        }
        drop(store);
        let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
        assert_eq!(loads, CACHED);
        assert_eq!(snapshot(&store), before);
        assert_tree_holds(&store, &blocks[..=22], Some(ANCHOR_HEIGHT));
    }

    /// Ensures a store whose tree came from the cache file and a store whose tree was rebuilt from the leaf
    /// map give the same roots, nodes, maps and commitment paths through later inserts and removals.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_cached_tree_equals_the_rebuilt_tree_through_inserts_and_removals() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        for anchor_height in [Some(ANCHOR_HEIGHT), None] {
            let open = |cache: bool| {
                let (store, storage_mode) = rocks_with(&blocks[..=14], anchor_height);
                if cache {
                    cache_trees(&store);
                }
                drop(store);
                let (store, loads) = open_counting(&storage_mode, anchor_height);
                assert_eq!(loads, if cache { CACHED } else { REBUILT });
                store
            };
            let (cached, rebuilt) = (open(true), open(false));
            let mut tip = 14;
            let compare = |tip: usize| {
                assert_eq!(snapshot(&cached), snapshot(&rebuilt), "at block {tip}");
                assert_eq!(nodes(&cached), nodes(&rebuilt), "at block {tip}");
                assert_tree_holds(&cached, &blocks[..=tip], anchor_height);
                // The root is an anchor, and has paths, only from the anchor height on.
                let leaves = leaves_of(&blocks[..=tip]);
                let has_paths = anchor_height.is_some_and(|anchor_height| tip >= anchor_height as usize);
                for chunk in leaves.chunks(CurrentNetwork::MAX_INPUTS) {
                    let (paths, expected) = (cached.get_commitment_paths(chunk), rebuilt.get_commitment_paths(chunk));
                    assert_eq!(paths.is_ok(), has_paths, "at block {tip}");
                    assert_eq!(paths.as_ref().ok(), expected.as_ref().ok(), "at block {tip}");
                    if let Ok((root, paths)) = paths {
                        for (commitment, path) in chunk.iter().zip_eq(&paths) {
                            assert!(CurrentNetwork::verify_merkle_path_bhp(path, &root, &commitment.to_bits_le()));
                        }
                    }
                }
            };
            compare(tip);
            // Inserts, direct and in paused batches, then removals through blocks with and without record
            // commitments, then inserts again.
            for (step, target) in [18usize, 24, 21, 20, 16, 15, 22, 9, 24].into_iter().enumerate() {
                while tip < target {
                    tip += 1;
                    let next = &blocks[tip];
                    let root_after = cached.commitments_root_after(next.height(), next.transactions()).unwrap();
                    assert_eq!(rebuilt.commitments_root_after(next.height(), next.transactions()).unwrap(), root_after);
                    insert(&cached, next, step % 2 == 0);
                    insert(&rebuilt, next, step % 2 == 0);
                    assert_eq!(cached.current_commitments_root().unwrap(), root_after);
                    compare(tip);
                }
                if tip > target {
                    let n = u32::try_from(tip - target).unwrap();
                    cached.remove_last_n(n).unwrap();
                    rebuilt.remove_last_n(n).unwrap();
                    tip = target;
                    compare(tip);
                }
            }
        }
    }

    /// The line an open logs when it loads the block tree from its cache file.
    #[cfg(feature = "rocks")]
    const BLOCK_TREE_CACHED: &str = "Loading the cached block tree from";

    /// The line an open logs when the block tree in its cache file fails to load.
    #[cfg(feature = "rocks")]
    const BLOCK_TREE_FAILED: &str = "Failed to load the cached block tree";

    /// The line an open logs when it builds the block tree from the stored blocks.
    #[cfg(feature = "rocks")]
    const BLOCK_TREE_REBUILT: &str = "Creating the block tree from scratch";

    /// Ensures the cache file of each tree is used whatever the state of the other's: a missing file or
    /// one that fails to load makes only its own tree rebuild.
    #[cfg(feature = "rocks")]
    #[test]
    #[tracing_test::traced_test]
    fn test_tree_cache_files_are_independent() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (store, storage_mode) = rocks_with(&blocks, Some(ANCHOR_HEIGHT));
        let before = snapshot(&store);
        let block_root = store.get_block_tree_root();
        cache_trees(&store);
        drop(store);
        let (block_path, commitments_path) = (block_tree_cache_file(&storage_mode), cache_file(&storage_mode));
        let block_cache = std::fs::read(&block_path).unwrap();
        let commitments_cache = std::fs::read(&commitments_path).unwrap();
        let garbage = |valid: &[u8], prefix: usize| [&valid[..prefix], &[0xff; 64]].concat();

        // The numbers of the lines that the opens logged for the block tree so far.
        let block_tree_lines = || {
            let counts = std::cell::Cell::new((0, 0, 0));
            logs_assert(|lines: &[&str]| {
                let count = |text: &str| lines.iter().filter(|line| line.contains(text)).count();
                counts.set((count(BLOCK_TREE_CACHED), count(BLOCK_TREE_FAILED), count(BLOCK_TREE_REBUILT)));
                Ok(())
            });
            counts.get()
        };

        // The block tree's file, the commitments tree's file, whether the block tree is loaded from its
        // file, and the loads of the commitments tree.
        let cases = [
            (Some(block_cache.clone()), Some(commitments_cache.clone()), true, CACHED),
            (Some(block_cache.clone()), None, true, REBUILT),
            (Some(block_cache.clone()), Some(garbage(&commitments_cache, 24)), true, REBUILT),
            (Some(block_cache.clone()), Some(garbage(&commitments_cache, 0)), true, REBUILT),
            (None, Some(commitments_cache.clone()), false, CACHED),
            (Some(garbage(&block_cache, 12)), Some(commitments_cache.clone()), false, CACHED),
            (None, None, false, REBUILT),
        ];
        for (case, (block_file, commitments_file, block_tree_cached, commitments_loads)) in
            cases.into_iter().enumerate()
        {
            let garbage_block_file = block_file.as_ref().is_some_and(|bytes| *bytes != block_cache);
            for (path, file) in [(&block_path, block_file), (&commitments_path, commitments_file)] {
                match file {
                    Some(bytes) => std::fs::write(path, bytes).unwrap(),
                    None => assert!(!path.exists(), "case {case}"),
                }
            }
            let lines_before = block_tree_lines();
            let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
            let lines = block_tree_lines();
            let lines = (lines.0 - lines_before.0, lines.1 - lines_before.1, lines.2 - lines_before.2);
            match (block_tree_cached, garbage_block_file) {
                (true, _) => assert_eq!(lines, (1, 0, 0), "case {case}"),
                (false, true) => assert_eq!(lines, (1, 1, 0), "case {case}"),
                (false, false) => assert_eq!(lines, (0, 0, 1), "case {case}"),
            }
            assert_eq!(loads, commitments_loads, "case {case}");
            assert!(!block_path.exists() && !commitments_path.exists(), "case {case}");
            assert_eq!(store.get_block_tree_root(), block_root, "case {case}");
            assert_eq!(snapshot(&store), before, "case {case}");
        }

        // Each file has its own call, which fails alone: a directory is in the place of the other file.
        let (store, _) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
        for blocked in [&block_path, &commitments_path] {
            std::fs::create_dir(blocked).unwrap();
            assert_eq!(store.cache_block_tree().is_err(), *blocked == block_path);
            assert_eq!(store.cache_commitments_tree().is_err(), *blocked == commitments_path);
            let written = if *blocked == block_path { &commitments_path } else { &block_path };
            assert!(written.is_file());
            std::fs::remove_dir(blocked).unwrap();
            std::fs::remove_file(written).unwrap();
        }
    }

    /// Ensures `cache_block_tree` writes the file of the block tree alone, as the checkpoint of a running
    /// node needs it, also while the file of the record commitments tree cannot be written: a directory
    /// is in its place. The next open loads the block tree from its file, and rebuilds the record
    /// commitments tree from the leaf map.
    #[cfg(feature = "rocks")]
    #[test]
    #[tracing_test::traced_test]
    fn test_cache_block_tree_writes_the_block_tree_alone() {
        let rng = &mut TestRng::default();
        let blocks = sample_chain(rng);
        let (store, storage_mode) = rocks_with(&blocks, Some(ANCHOR_HEIGHT));
        let before = snapshot(&store);
        let block_root = store.get_block_tree_root();
        let (block_path, commitments_path) = (block_tree_cache_file(&storage_mode), cache_file(&storage_mode));

        store.cache_block_tree().unwrap();
        assert!(block_path.is_file() && !commitments_path.exists());
        std::fs::remove_file(&block_path).unwrap();

        std::fs::create_dir(&commitments_path).unwrap();
        store.cache_block_tree().unwrap();
        assert!(block_path.is_file());
        assert!(std::fs::read_dir(&commitments_path).unwrap().next().is_none());
        drop(store);

        let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
        assert!(logs_contain(BLOCK_TREE_CACHED) && !logs_contain(BLOCK_TREE_FAILED));
        assert!(!block_path.exists());
        assert_eq!(loads, REBUILT);
        assert_eq!(store.get_block_tree_root(), block_root);
        assert_eq!(snapshot(&store), before);
        assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
    }

    /// Ensures a secondary instance neither reads nor removes the cache file of its primary, and writes
    /// none: it rebuilds its tree from the leaf map.
    ///
    /// Only one non-test database can be open per process, so each instance runs in its own.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_secondary_ignores_the_cache_file() {
        use std::{env, path::PathBuf, process::Command};

        const ROLE: &str = "CACHE_FILE_TEST_ROLE";
        const PRIMARY: &str = "CACHE_FILE_TEST_PRIMARY";
        const SECONDARY: &str = "CACHE_FILE_TEST_SECONDARY";

        if let Ok(role) = env::var(ROLE) {
            let rng = &mut TestRng::from_seed(1);
            let blocks = sample_chain(rng);
            let primary = PathBuf::from(env::var(PRIMARY).unwrap());
            if role == "primary" {
                let storage_mode = StorageMode::Custom(primary, None);
                let store = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap();
                for block in &blocks {
                    store.insert(block).unwrap();
                }
                cache_trees(&store);
                assert!(cache_file(&storage_mode).exists());
                return;
            }
            let secondary = PathBuf::from(env::var(SECONDARY).unwrap());
            let storage_mode = StorageMode::Custom(primary, Some(secondary));
            let (store, loads) = open_counting(&storage_mode, Some(ANCHOR_HEIGHT));
            assert_eq!(loads, REBUILT);
            assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
            cache_trees(&store);
            return;
        }

        let (primary, secondary) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let run = |role: &str| {
            let output = Command::new(env::current_exe().unwrap())
                .args(["block::commitments_tree::tests::test_secondary_ignores_the_cache_file", "--exact"])
                .env(ROLE, role)
                .env(PRIMARY, primary.path())
                .env(SECONDARY, secondary.path())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{role} failed: {stdout}");
            // A test name that matches nothing also exits successfully.
            assert!(stdout.contains("1 passed"), "{role} ran no test: {stdout}");
        };
        run("primary");
        let files =
            |directory: &Path| ["block_tree", "commitments_tree"].map(|name| std::fs::read(directory.join(name)).ok());
        let cached = files(primary.path());
        assert!(cached.iter().all(|file| file.is_some()));
        run("secondary");
        // The primary's files are as they were, and the secondary's directory has none.
        assert_eq!(files(primary.path()), cached);
        assert_eq!(files(secondary.path()), [None, None]);
    }

    /// Ensures a failed read of the latest header fails the open, of a store that can write and of a
    /// secondary instance, with and without a cache file, and writes nothing to the maps. Once the header
    /// reads again, the store opens ready over the same maps.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_failed_header_read_keeps_the_commitments_watermark() {
        use crate::helpers::rocksdb::{BlockMap, DataMap, Database, MapID, RocksDB};

        let rng = &mut TestRng::default();
        let blocks = sample_chain_with_roots(rng);
        // The open of a store reads its latest block before the tree, unless that block is genesis.
        for stored in [1, blocks.len()] {
            let tip = &blocks[stored - 1];
            let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
            let store = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap();
            for block in &blocks[..stored] {
                store.insert(block).unwrap();
            }
            let before = snapshot(&store);
            // The first open below finds the tree in the cache file, and the second rebuilds it.
            store.cache_commitments_tree().unwrap();
            assert!(cache_file(&storage_mode).exists());
            let storage = store.storage.clone();
            drop(store);
            // The count at the upgrade height is not the index, and the open fails before it compares the two.
            let open = |writable| {
                open_commitments_tree(&storage, Some(tip.height()), Some(ANCHOR_HEIGHT), index_of(0), writable)
            };

            // A value that is no header, under the key of the latest header.
            let values: DataMap<<CurrentNetwork as Network>::BlockHash, u8> =
                RocksDB::open_map(CurrentNetwork::ID, storage_mode.clone(), MapID::Block(BlockMap::Header)).unwrap();
            values.insert(tip.hash(), 0).unwrap();
            let read_error = storage.get_block_header(&tip.hash()).unwrap_err().to_string();
            for writable in [true, false] {
                assert_eq!(open(writable).err().unwrap().to_string(), read_error, "{stored} blocks");
                assert_eq!(maps(&storage), before.maps, "{stored} blocks");
            }
            if stored == 1 {
                let error = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).err().unwrap().to_string();
                assert_eq!(error, read_error);
                assert_eq!(maps(&storage), before.maps);
            }

            storage.header_map().insert(tip.hash(), *tip.header()).unwrap();
            let store = open_rocks(&storage_mode, Some(ANCHOR_HEIGHT)).unwrap();
            assert_eq!(snapshot(&store), before, "{stored} blocks");
        }
    }

    /// Checks that the open of a store that can write removes the watermark if the storage holds no header
    /// for the latest block, and that the open of a secondary instance fails and writes nothing.
    fn check_missing_header_removes_the_watermark<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
    ) {
        let rng = &mut TestRng::default();
        let blocks = sample_chain_with_roots(rng);
        let tip = blocks.last().unwrap();
        for block in &blocks {
            store.insert(block).unwrap();
        }
        let before = maps(&store.storage);
        store.storage.header_map().remove(&tip.hash()).unwrap();
        let open =
            |writable| open_commitments_tree(&store.storage, Some(tip.height()), Some(ANCHOR_HEIGHT), None, writable);

        let error = open(false).err().unwrap().to_string();
        assert!(error.contains("Missing header for block"), "{error}");
        assert_eq!(maps(&store.storage), before);
        assert!(open(true).unwrap().is_none());
        assert_eq!(maps(&store.storage), Maps { watermark: None, ..before });
    }

    /// Ensures a missing latest header makes the open remove the watermark, with in-memory storage.
    #[test]
    fn test_missing_header_removes_the_watermark() {
        check_missing_header_removes_the_watermark(open_memory(Some(ANCHOR_HEIGHT)));
    }

    /// Ensures a missing latest header makes the open remove the watermark, with RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_missing_header_removes_the_watermark_rocksdb() {
        check_missing_header_removes_the_watermark(open_fresh_rocks());
    }

    /// The record outputs of the executions of two blocks after genesis. The tree hashes the record
    /// commitments of each in the rayon pool. The first block adds levels to the tree and the second adds
    /// none, so the tree hashes in the pool again when it removes the second.
    const BUSY_POOL_RECORDS: [&[usize]; 2] = [&[15; 40], &[15; 26]];

    /// How long an operation may take while the global rayon pool is busy.
    const BUSY_POOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    /// Lets one test at a time keep the global rayon pool busy.
    static BUSY_POOL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Runs `operation` on a new thread while every worker of the global rayon pool is busy, and returns its
    /// result. Panics if `operation` does not return within `BUSY_POOL_TIMEOUT`.
    ///
    /// With `writes`, `operation` must take the trees' write lock before anything else. It waits for a read
    /// lock that this function holds until every worker but one waits behind it in `current_block_height`.
    /// The last worker waits for this function. Without `writes`, every worker waits for this function, and
    /// `operation` starts then.
    ///
    /// The workers that wait for this function are released when `operation` returns or is out of time, so
    /// an `operation` that waits for the pool returns late, and no thread stays blocked.
    fn run_with_a_busy_pool<B: BlockStorage<CurrentNetwork>, T: Send>(
        store: &BlockStore<CurrentNetwork, B>,
        name: &str,
        writes: bool,
        operation: impl FnOnce() -> T + Send,
    ) -> T {
        let _one_at_a_time = BUSY_POOL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let gate = std::sync::RwLock::new(());
        let (start, started) = std::sync::mpsc::channel::<()>();
        let (ready, readied) = std::sync::mpsc::channel();
        let (done, finished) = std::sync::mpsc::channel();
        let result = std::thread::scope(|scope| {
            let closed = gate.write().unwrap();
            // Dropped if this thread panics, which ends the thread below.
            let start = start;
            scope.spawn(move || {
                if started.recv().is_ok() {
                    done.send(operation()).unwrap();
                }
            });
            let held = writes.then(|| {
                let held = store.trees.read();
                start.send(()).unwrap();
                // A waiting writer keeps new readers out.
                let deadline = Instant::now() + BUSY_POOL_TIMEOUT;
                while store.trees.try_read().is_some() {
                    assert!(Instant::now() < deadline, "`{name}` did not take the trees' write lock");
                    std::thread::yield_now();
                }
                held
            });
            scope.spawn(|| {
                rayon::broadcast(|context| {
                    ready.send(()).unwrap();
                    match writes && context.index() > 0 {
                        true => _ = store.current_block_height(),
                        false => drop(gate.read()),
                    }
                })
            });
            for _ in 0..rayon::current_num_threads() {
                readied.recv().unwrap();
            }
            match held {
                Some(held) => drop(held),
                None => start.send(()).unwrap(),
            }
            let result = finished.recv_timeout(BUSY_POOL_TIMEOUT);
            drop(closed);
            result
        });
        result.unwrap_or_else(|_| panic!("`{name}` waited for the global rayon pool while it held the trees' lock"))
    }

    /// Returns genesis and a block per entry of `BUSY_POOL_RECORDS`.
    fn sample_busy_pool_chain(rng: &mut TestRng) -> Vec<Block<CurrentNetwork>> {
        let mut blocks = vec![snarkvm_ledger_test_helpers::sample_genesis_block(rng)];
        for records in BUSY_POOL_RECORDS {
            let block = sample_block(blocks.last().unwrap(), records, rng);
            blocks.push(block);
        }
        // The last block adds no level to the tree.
        assert!(leaves_of(&blocks[..2]).len() > 512 && leaves_of(&blocks).len() <= 1024);
        blocks
    }

    /// Checks that blocks with hundreds of record commitments are inserted, directly or deferred, while
    /// every worker of the global rayon pool is busy, and give the tree built over every leaf.
    fn check_insert_with_a_busy_pool<B: BlockStorage<CurrentNetwork>>(
        store: BlockStore<CurrentNetwork, B>,
        paused: bool,
    ) {
        let blocks = sample_busy_pool_chain(&mut TestRng::default());
        store.insert(&blocks[0]).unwrap();
        for block in &blocks[1..] {
            if paused {
                store.pause_atomic_writes().unwrap();
                run_with_a_busy_pool(&store, "insert_deferring_block_tree", false, || {
                    store.insert_deferring_block_tree(block)
                })
                .unwrap();
                run_with_a_busy_pool(&store, "commit_paused_writes_and_publish_block_tree", true, || {
                    store.commit_paused_writes_and_publish_block_tree(block)
                })
                .unwrap();
            } else {
                run_with_a_busy_pool(&store, "insert", true, || store.insert(block)).unwrap();
            }
        }
        assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
    }

    /// Ensures an insert does not wait for the global rayon pool while it holds the trees' lock, with
    /// in-memory storage: the pool's workers may all wait for that lock.
    #[test]
    fn test_insert_with_a_busy_pool() {
        for paused in [false, true] {
            check_insert_with_a_busy_pool(open_memory(Some(ANCHOR_HEIGHT)), paused);
        }
    }

    /// Ensures an insert does not wait for the global rayon pool while it holds the trees' lock, with
    /// RocksDB storage.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insert_with_a_busy_pool_rocksdb() {
        for paused in [false, true] {
            let temp_dir = Arc::new(tempfile::tempdir().unwrap());
            check_insert_with_a_busy_pool(
                open_rocks(&StorageMode::new_test(Some(temp_dir)), Some(ANCHOR_HEIGHT)).unwrap(),
                paused,
            );
        }
    }

    /// Ensures `commitments_root_after` does not wait for the global rayon pool while it holds the trees'
    /// read lock: a writer that waits for the lock keeps the pool's workers that read the trees waiting too.
    #[test]
    fn test_commitments_root_after_with_a_busy_pool() {
        let blocks = sample_busy_pool_chain(&mut TestRng::default());
        let store = open_memory(Some(ANCHOR_HEIGHT));
        store.insert(&blocks[0]).unwrap();
        let root = run_with_a_busy_pool(&store, "commitments_root_after", false, || {
            store.commitments_root_after(1, blocks[1].transactions())
        })
        .unwrap();
        let leaves = leaves_of(&blocks[..2]).iter().map(|leaf| leaf.to_bits_le()).collect::<Vec<_>>();
        let expected: Tree = CurrentNetwork::merkle_tree_bhp(&leaves).unwrap();
        assert_eq!(root, CommitmentsRoot::from(*expected.root()));
    }

    /// Ensures the removal of a block with hundreds of record commitments does not wait for the global rayon
    /// pool while it holds the trees' lock.
    #[test]
    fn test_removal_with_a_busy_pool() {
        let blocks = sample_busy_pool_chain(&mut TestRng::default());
        let store = open_memory(Some(ANCHOR_HEIGHT));
        for block in &blocks {
            store.insert(block).unwrap();
        }
        run_with_a_busy_pool(&store, "remove_last_n", true, || store.remove_last_n(1)).unwrap();
        assert_tree_holds(&store, &blocks[..2], Some(ANCHOR_HEIGHT));
    }

    /// Ensures an insert whose storage write fails does not wait for the global rayon pool while it removes
    /// the block's record commitments from the tree again.
    #[test]
    fn test_failed_insert_with_a_busy_pool() {
        let blocks = sample_busy_pool_chain(&mut TestRng::default());
        let store = open_memory(Some(ANCHOR_HEIGHT));
        for block in &blocks[..2] {
            store.insert(block).unwrap();
        }
        let before = snapshot(&store);
        // A malformed authority-pruning watermark fails the storage write of a store that prunes at the block.
        store.storage.block_metadata_map().insert(BlockMetadataKey::AuthorityPruned, vec![1, 2, 3]).unwrap();
        let failing = BlockStore { authority_retention: Some(1), ..store.clone() };
        assert!(run_with_a_busy_pool(&failing, "insert", true, || failing.insert(&blocks[2])).is_err());
        assert_eq!(snapshot(&store), before);
    }

    /// Ensures a worker of the global rayon pool that inserts a block runs no other task of that pool while
    /// it holds the trees' lock: such a task may take the lock, and the worker would then wait for itself.
    #[test]
    fn test_insert_from_a_pool_worker_runs_no_other_task() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let blocks = sample_busy_pool_chain(&mut TestRng::default());
        let store = open_memory(Some(ANCHOR_HEIGHT));
        store.insert(&blocks[0]).unwrap();

        let _one_at_a_time = BUSY_POOL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let gate = std::sync::RwLock::new(());
        let all_workers = std::sync::Barrier::new(rayon::current_num_threads());
        let (inserting, ran_during_insert) = (AtomicBool::new(false), AtomicBool::new(false));
        let (done, finished) = std::sync::mpsc::channel();
        let result = std::thread::scope(|scope| {
            let closed = gate.write().unwrap();
            scope.spawn(|| {
                rayon::broadcast(|context| {
                    all_workers.wait();
                    // The other workers stay busy, so only the first worker can run its task.
                    if context.index() > 0 {
                        return drop(gate.read());
                    }
                    rayon::scope(|tasks| {
                        tasks.spawn(|_| ran_during_insert.store(inserting.load(Ordering::SeqCst), Ordering::SeqCst));
                        inserting.store(true, Ordering::SeqCst);
                        let result = blocks[1..].iter().try_for_each(|block| store.insert(block));
                        inserting.store(false, Ordering::SeqCst);
                        done.send(result).unwrap();
                    });
                })
            });
            let result = finished.recv_timeout(BUSY_POOL_TIMEOUT);
            drop(closed);
            result
        });
        result.expect("`insert` did not return").unwrap();
        assert!(!ran_during_insert.load(Ordering::SeqCst));
        assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
    }

    /// Ensures inserts called from the worker of a rayon pool of one thread, which hashes the record
    /// commitments itself, give the tree built over every leaf.
    #[test]
    fn test_insert_in_a_pool_of_one_thread() {
        let blocks = sample_busy_pool_chain(&mut TestRng::default());
        let store = open_memory(Some(ANCHOR_HEIGHT));
        let one_thread = rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap();
        one_thread.install(|| blocks.iter().try_for_each(|block| store.insert(block))).unwrap();
        assert_tree_holds(&store, &blocks, Some(ANCHOR_HEIGHT));
    }

    /// Ensures the removal of hundreds of blocks, which reads their hashes and hashes the block tree in the
    /// rayon pool, does not wait for the global rayon pool while it holds the trees' lock.
    #[test]
    fn test_removal_of_blocks_with_a_busy_pool() {
        let rng = &mut TestRng::default();
        let mut blocks = vec![snarkvm_ledger_test_helpers::sample_genesis_block(rng)];
        let store = open_memory(Some(ANCHOR_HEIGHT));
        for _ in 1..480 {
            store.insert(blocks.last().unwrap()).unwrap();
            let block = sample_successor_block(blocks.last().unwrap(), rng);
            blocks.push(block);
        }
        store.insert(blocks.last().unwrap()).unwrap();
        // The block tree keeps its number of levels, so it hashes the nodes above the removed leaves.
        run_with_a_busy_pool(&store, "remove_last_n", true, || store.remove_last_n(210)).unwrap();
        assert_eq!(store.current_block_height(), 269);
        let block_tree: BlockTree<CurrentNetwork> = CurrentNetwork::merkle_tree_bhp(
            &blocks[..270].iter().map(|block| block.hash().to_bits_le()).collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(store.get_block_tree_root(), *block_tree.root());
        assert_tree_holds(&store, &blocks[..270], Some(ANCHOR_HEIGHT));
    }

    /// Ensures the state path of a commitment in a block with more transactions than the transactions tree
    /// hashes on one thread does not wait for the global rayon pool while it holds the trees' read lock.
    #[test]
    fn test_state_path_with_a_busy_pool() {
        let rng = &mut TestRng::default();
        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let block = sample_block(&genesis, &[1; 120], rng);
        let store = open_memory(Some(ANCHOR_HEIGHT));
        for block in [&genesis, &block] {
            store.insert(block).unwrap();
        }
        let commitment = *block.commitments().next().unwrap();
        let expected = store.get_state_path_for_commitment(&commitment).unwrap();
        let path = run_with_a_busy_pool(&store, "get_state_path_for_commitment", false, || {
            store.get_state_path_for_commitment(&commitment)
        });
        assert_eq!(path.unwrap(), expected);
        let paths = run_with_a_busy_pool(&store, "get_state_paths_for_commitments", false, || {
            store.get_state_paths_for_commitments(&[commitment])
        });
        assert_eq!(paths.unwrap(), [expected]);
    }
}
