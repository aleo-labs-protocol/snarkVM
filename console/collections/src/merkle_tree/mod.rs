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

mod helpers;
pub use helpers::*;

mod path;
pub use path::*;

#[cfg(test)]
mod tests;

use snarkvm_console_types::prelude::*;

use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap};

use rayon::prelude::*;

/// A binary Merkle tree constructed with a leaf-digest hash function and a
/// two-to-one compressing hash function.
///
/// If the number of leaves is less than `2**DEPTH`, the leaf layer is first
/// padded to the next power of 2 with the empty-hash value `e` returned by the
/// implementation of `PathHash::hash_empty()` for `PH`, then a balanced binary
/// tree is built. In concrete terms, at most one `e` leaf is added: the rest
/// are only virtual in that instead nodes with the value `PH::hash_children(e,
/// e)` are added to the next level, which is indeed full of size equal to a
/// power of 2.
///
/// Padding levels are then added as needed to reach the full `DEPTH`, each of
/// which is constructed by hashing the root of the previous level together with
/// `e`.
#[derive(Clone)]
pub struct MerkleTree<E: Environment, LH: LeafHash<Hash = PH::Hash>, PH: PathHash<Hash = Field<E>>, const DEPTH: u8> {
    /// The leaf hasher for the Merkle tree.
    leaf_hasher: LH,
    /// The path hasher for the Merkle tree.
    path_hasher: PH,
    /// The computed root of the full Merkle tree.
    root: PH::Hash,
    /// The internal hashes, from root to hashed leaves, of the full Merkle tree.
    tree: Vec<PH::Hash>,
    /// The canonical empty hash.
    empty_hash: Field<E>,
    /// The number of hashed leaves in the tree.
    number_of_leaves: usize,
}

/// The contents of a [`MerkleTree`], sans its hashers.
///
/// This is the serializable form of a Merkle tree, intended for caching one on
/// disk. Note that a [`MerkleTree`] itself is deliberately **not** serializable:
/// its hashers hold precomputed bases (tens of MiBs of group elements for the
/// BHP hashers), and deserializing those is orders of magnitude more expensive
/// than setting them up from scratch - each group element costs a subgroup check,
/// i.e. a full scalar multiplication.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(bound = "E: Serialize + DeserializeOwned")]
pub struct MerkleTreeState<'a, E: Environment> {
    /// The computed root of the full Merkle tree.
    root: Field<E>,
    /// The internal hashes, from root to hashed leaves, of the full Merkle tree.
    tree: Cow<'a, [Field<E>]>,
    /// The canonical empty hash.
    empty_hash: Field<E>,
    /// The number of hashed leaves in the tree.
    number_of_leaves: usize,
}

impl<E: Environment> MerkleTreeState<'_, E> {
    /// Converts the state into one that borrows nothing, cloning the tree's nodes if needed.
    ///
    /// This is what allows a state taken from a [`MerkleTree`] behind a lock to be used after the
    /// lock is released - most importantly, to be serialized without holding it for the duration of
    /// the write. It is a no-op for a state that already owns its nodes, such as a deserialized one.
    pub fn into_owned(self) -> MerkleTreeState<'static, E> {
        MerkleTreeState {
            root: self.root,
            tree: Cow::Owned(self.tree.into_owned()),
            empty_hash: self.empty_hash,
            number_of_leaves: self.number_of_leaves,
        }
    }
}

impl<E: Environment, LH: LeafHash<Hash = PH::Hash>, PH: PathHash<Hash = Field<E>>, const DEPTH: u8>
    MerkleTree<E, LH, PH, DEPTH>
{
    #[inline]
    /// Initializes a new Merkle tree with the given leaves.
    pub fn new(leaf_hasher: &LH, path_hasher: &PH, leaves: &[LH::Leaf]) -> Result<Self> {
        let timer = timing_span!("MerkleTree::new").entered();

        // Ensure the Merkle tree depth is greater than 0.
        ensure!(DEPTH > 0, "Merkle tree depth must be greater than 0");
        // Ensure the Merkle tree depth is less than or equal to 64.
        ensure!(DEPTH <= 64u8, "Merkle tree depth must be less than or equal to 64");

        // Compute the maximum number of leaves.
        let max_leaves = match leaves.len().checked_next_power_of_two() {
            Some(num_leaves) => num_leaves,
            None => bail!("Integer overflow when computing the maximum number of leaves in the Merkle tree"),
        };

        // Compute the number of nodes.
        let num_nodes = max_leaves - 1;
        // Compute the tree size as the maximum number of leaves plus the number of nodes.
        let tree_size = max_leaves + num_nodes;
        // Compute the number of levels in the Merkle tree (i.e. log2(tree_size)).
        let tree_depth = tree_depth::<DEPTH>(tree_size)?;
        // Compute the number of padded levels.
        let padding_depth = DEPTH - tree_depth;

        // Compute the empty hash.
        let empty_hash = path_hasher.hash_empty()?;

        // Calculate the size of the tree which excludes leafless nodes.
        // The minimum tree size is either a single root node or the calculated number of nodes plus
        // the supplied leaves; if the number of leaves is odd, an empty hash is added for padding.
        let minimum_tree_size =
            std::cmp::max(1, num_nodes + leaves.len() + if leaves.len() > 1 { leaves.len() % 2 } else { 0 });

        // Initialize the Merkle tree.
        let mut tree = vec![empty_hash; minimum_tree_size];

        // Compute and store each leaf hash.
        tree[num_nodes..num_nodes + leaves.len()].copy_from_slice(&leaf_hasher.hash_leaves(leaves)?);
        timing_event!("Hashed {} leaves", leaves.len());

        // Compute and store the hashes for each level, iterating from the penultimate level to the root level.
        let mut start_index = num_nodes;
        // Compute the start index of the current level.
        while let Some(start) = parent(start_index) {
            // Compute the end index of the current level.
            let end = left_child(start);
            // Construct the children for each node in the current level; the leaves are padded, which means
            // that there either are 2 children, or there are none, at which point we may stop iterating.
            let tuples = (start..end)
                .take_while(|&i| tree.get(left_child(i)).is_some())
                .map(|i| (tree[left_child(i)], tree[right_child(i)]))
                .collect::<Vec<_>>();
            // Compute and store the hashes for each node in the current level.
            let num_full_nodes = tuples.len();
            tree[start..][..num_full_nodes].copy_from_slice(&path_hasher.hash_all_children(&tuples)?);
            // Use the precomputed empty node hash for every empty node, if there are any.
            if start + num_full_nodes < end {
                let empty_node_hash = path_hasher.hash_children(&empty_hash, &empty_hash)?;
                for node in tree.iter_mut().take(end).skip(start + num_full_nodes) {
                    *node = empty_node_hash;
                }
            }
            // Update the start index for the next level.
            start_index = start;
        }
        timing_event!("Hashed {} levels", tree_depth);

        // Compute the root hash, by iterating from the root level up to `DEPTH`.
        let mut root_hash = tree[0];
        for _ in 0..padding_depth {
            // Update the root hash, by hashing the current root hash with the empty hash.
            root_hash = path_hasher.hash_children(&root_hash, &empty_hash)?;
        }
        timing_event!("Hashed {} padding levels", padding_depth);

        drop(timer);

        Ok(Self {
            leaf_hasher: leaf_hasher.clone(),
            path_hasher: path_hasher.clone(),
            root: root_hash,
            tree,
            empty_hash,
            number_of_leaves: leaves.len(),
        })
    }

    /// Returns the contents of the Merkle tree, sans its hashers.
    ///
    /// This borrows from the tree, so it is cheap even for very large trees; use
    /// [`Self::from_state`] to recreate the tree from the returned state.
    ///
    /// note: The borrow lasts as long as the state does, so a state obtained through a lock guard
    /// keeps that guard alive. Serializing such a state therefore holds the lock for the entire
    /// write, which for a large tree is far longer than taking it; [`MerkleTreeState::into_owned`]
    /// trades a copy of the tree for the ability to release the lock first.
    pub fn to_state(&self) -> MerkleTreeState<'_, E> {
        MerkleTreeState {
            root: self.root,
            tree: Cow::Borrowed(&self.tree),
            empty_hash: self.empty_hash,
            number_of_leaves: self.number_of_leaves,
        }
    }

    /// Recreates a Merkle tree from the given state, using the given hashers.
    ///
    /// The state is checked for internal consistency, which includes recomputing
    /// the root from the topmost node; since only the padding levels are hashed,
    /// this is cheap. Note that this cannot attest that the tree corresponds to
    /// any particular set of leaves, so the caller is still expected to check the
    /// resulting root against a trusted value.
    pub fn from_state(leaf_hasher: &LH, path_hasher: &PH, state: MerkleTreeState<'_, E>) -> Result<Self> {
        // Ensure the Merkle tree depth is greater than 0.
        ensure!(DEPTH > 0, "Merkle tree depth must be greater than 0");
        // Ensure the Merkle tree depth is less than or equal to 64.
        ensure!(DEPTH <= 64u8, "Merkle tree depth must be less than or equal to 64");

        let MerkleTreeState { root, tree, empty_hash, number_of_leaves } = state;
        // Note: this is a no-op if the state was deserialized, as opposed to borrowed.
        let tree = tree.into_owned();

        // Ensure the empty hash matches the one produced by the given path hasher; a
        // mismatch means that the state was produced for a different network or hasher.
        ensure!(empty_hash == path_hasher.hash_empty()?, "The Merkle tree state has an invalid empty hash");

        // Compute the maximum number of leaves.
        let max_leaves = match number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves,
            None => bail!("Integer overflow when computing the maximum number of leaves in the Merkle tree"),
        };
        // Compute the number of nodes.
        let num_nodes = max_leaves - 1;
        // Compute the number of padded levels.
        let padding_depth = DEPTH - tree_depth::<DEPTH>(max_leaves + num_nodes)?;

        // Ensure the tree contains exactly as many nodes as its number of leaves implies.
        let minimum_tree_size = std::cmp::max(
            1,
            num_nodes + number_of_leaves + if number_of_leaves > 1 { number_of_leaves % 2 } else { 0 },
        );
        ensure!(
            tree.len() == minimum_tree_size,
            "The Merkle tree state contains {} nodes, expected {minimum_tree_size} for {number_of_leaves} leaves",
            tree.len()
        );

        // Recompute the root hash, by iterating from the root level up to `DEPTH`.
        let mut root_hash = tree[0];
        for _ in 0..padding_depth {
            // Update the root hash, by hashing the current root hash with the empty hash.
            root_hash = path_hasher.hash_children(&root_hash, &empty_hash)?;
        }
        ensure!(root_hash == root, "The Merkle tree state has an invalid root");

        Ok(Self {
            leaf_hasher: leaf_hasher.clone(),
            path_hasher: path_hasher.clone(),
            root,
            tree,
            empty_hash,
            number_of_leaves,
        })
    }

    #[inline]
    /// Returns a new Merkle tree with the given new leaves appended to it.
    pub fn prepare_append(&self, new_leaves: &[LH::Leaf]) -> Result<Self> {
        let timer = timing_span!("MerkleTree::prepare_append").entered();

        // Compute the maximum number of leaves.
        let max_leaves = match (self.number_of_leaves + new_leaves.len()).checked_next_power_of_two() {
            Some(num_leaves) => num_leaves,
            None => bail!("Integer overflow when computing the maximum number of leaves in the Merkle tree"),
        };
        // Compute the number of nodes.
        let num_nodes = max_leaves - 1;
        // Compute the tree size as the maximum number of leaves plus the number of nodes.
        let tree_size = num_nodes + max_leaves;
        // Compute the number of levels in the Merkle tree (i.e. log2(tree_size)).
        let tree_depth = tree_depth::<DEPTH>(tree_size)?;
        // Compute the number of padded levels.
        let padding_depth = DEPTH - tree_depth;

        // Initialize the Merkle tree.
        let mut tree = vec![self.empty_hash; num_nodes];

        // Extend the new Merkle tree with the existing leaf hashes.
        tree.extend(self.leaf_hashes()?);
        // Extend the new Merkle tree with the new leaf hashes.
        tree.extend(&self.leaf_hasher.hash_leaves(new_leaves)?);

        // Calculate the size of the tree which excludes leafless nodes.
        let new_number_of_leaves = self.number_of_leaves + new_leaves.len();
        let minimum_tree_size = std::cmp::max(
            1,
            num_nodes + new_number_of_leaves + if new_number_of_leaves > 1 { new_number_of_leaves % 2 } else { 0 },
        );

        // Resize the new Merkle tree with empty hashes to pad up to `tree_size`.
        tree.resize(minimum_tree_size, self.empty_hash);
        timing_event!("Hashed {} new leaves", new_leaves.len());

        // Initialize a start index to track the starting index of the current level.
        let start_index = num_nodes;
        // Initialize a middle index to separate the precomputed indices from the new indices that need to be computed.
        let middle_index = num_nodes + self.number_of_leaves;
        // Initialize a precompute index to track the starting index of each precomputed level.
        let start_precompute_index = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves - 1,
            None => bail!("Integer overflow when computing the Merkle tree precompute index"),
        };
        // Initialize a precompute index to track the middle index of each precomputed level.
        let middle_precompute_index = match num_nodes == start_precompute_index {
            // If the old tree and new tree are of the same size, then we can copy over the right half of the old tree.
            true => Some(start_precompute_index + self.number_of_leaves + new_leaves.len() + 1),
            // Otherwise, we need to compute the right half of the new tree.
            false => None,
        };

        // Compute and store the hashes for each level, iterating from the penultimate level to the root level.
        self.compute_updated_tree(
            &mut tree,
            start_index,
            middle_index,
            start_precompute_index,
            middle_precompute_index,
        )?;

        // Compute the root hash, by iterating from the root level up to `DEPTH`.
        let mut root_hash = tree[0];
        for _ in 0..padding_depth {
            // Update the root hash, by hashing the current root hash with the empty hash.
            root_hash = self.path_hasher.hash_children(&root_hash, &self.empty_hash)?;
        }
        timing_event!("Hashed {} padding levels", padding_depth);

        drop(timer);

        Ok(Self {
            leaf_hasher: self.leaf_hasher.clone(),
            path_hasher: self.path_hasher.clone(),
            root: root_hash,
            tree,
            empty_hash: self.empty_hash,
            number_of_leaves: self.number_of_leaves + new_leaves.len(),
        })
    }

    #[inline]
    /// Updates the Merkle tree with the given new leaves appended to it.
    ///
    /// Nothing is written until every hash has succeeded.
    pub fn append(&mut self, new_leaves: &[LH::Leaf]) -> Result<()> {
        self.append_checked(new_leaves, None)
    }

    /// Appends the given new leaves, failing without changing the tree unless the root they make is `root`.
    ///
    /// This checks that the leaves agree with `root`, not that `root` is right: `root` must come from a source the
    /// caller trusts, or be verified against one.
    pub fn append_if_matches(&mut self, new_leaves: &[LH::Leaf], root: &PH::Hash) -> Result<()> {
        self.append_checked(new_leaves, Some(root))
    }

    /// Appends the given new leaves, failing without changing the tree if `expected` is given and is not the root
    /// they make.
    ///
    /// Nothing is written until every hash has succeeded and the root matches `expected`.
    fn append_checked(&mut self, new_leaves: &[LH::Leaf], expected: Option<&PH::Hash>) -> Result<()> {
        let check = |root: &PH::Hash| match expected {
            Some(expected) if expected != root => bail!("The Merkle root would be {root}, but {expected} was expected"),
            _ => Ok(()),
        };
        if new_leaves.is_empty() {
            return check(&self.root);
        }
        let timer = timing_span!("MerkleTree::append").entered();

        match self.in_place_append(new_leaves)? {
            None => {
                let updated_tree = self.prepare_append(new_leaves)?;
                check(&updated_tree.root)?;
                *self = updated_tree;
            }
            Some((root, updated_hashes)) => {
                check(&root)?;
                let num_nodes = self.number_of_leaves.next_power_of_two() - 1;
                let number_of_leaves = self.number_of_leaves + new_leaves.len();
                let tree_len =
                    num_nodes + number_of_leaves + if number_of_leaves > 1 { number_of_leaves % 2 } else { 0 };
                // `resize` alone would grow the capacity by doubling, past the size of the whole power of two.
                self.tree.reserve_exact(2 * num_nodes + 1 - self.tree.len());
                self.tree.resize(tree_len, self.empty_hash);
                for (index, hash) in updated_hashes {
                    self.tree[index] = hash;
                }
                self.root = root;
                self.number_of_leaves = number_of_leaves;
            }
        }
        drop(timer);
        Ok(())
    }

    /// Returns the root the tree would have after appending the given new leaves, without changing the tree.
    pub fn append_root(&self, new_leaves: &[LH::Leaf]) -> Result<PH::Hash> {
        if new_leaves.is_empty() {
            return Ok(self.root);
        }
        match self.in_place_append(new_leaves)? {
            Some((root, ..)) => Ok(root),
            None => self.root_across_power_of_two(new_leaves),
        }
    }

    /// Returns the root after appending the non-empty `new_leaves` across a power of two, without building the
    /// larger tree.
    ///
    /// The tree of the old capacity, filled up, becomes the leftmost subtree of the larger tree. The leaves beyond
    /// it hash up beside it, and a node without a leaf under it is the root of an empty subtree of its height.
    fn root_across_power_of_two(&self, new_leaves: &[LH::Leaf]) -> Result<PH::Hash> {
        // A tree without leaves has no nodes to reuse, and its larger tree holds only the new leaves.
        if self.number_of_leaves == 0 {
            return Ok(self.prepare_append(new_leaves)?.root);
        }
        let overflow = || anyhow!("Integer overflow when computing the maximum number of leaves in the Merkle tree");
        let capacity = self.number_of_leaves.checked_next_power_of_two().ok_or_else(overflow)?;
        let number_of_leaves = self.number_of_leaves.checked_add(new_leaves.len()).ok_or_else(overflow)?;
        let max_leaves = number_of_leaves.checked_next_power_of_two().ok_or_else(overflow)?;
        // Reject a tree deeper than `DEPTH` before hashing.
        let new_depth = tree_depth::<DEPTH>(max_leaves.checked_mul(2).ok_or_else(overflow)? - 1)?;

        // Compute the root of the tree of the old capacity, after the new leaves that fit in it.
        let (fill, beyond) = new_leaves.split_at(capacity - self.number_of_leaves);
        let filled_root = match fill.is_empty() {
            true => self.tree[0],
            false => {
                let num_nodes = capacity - 1;
                let leaf_hashes = self.leaf_hasher.hash_leaves(fill)?;
                let start = num_nodes + self.number_of_leaves;
                let old_depth = tree_depth::<DEPTH>(num_nodes + capacity)?;
                let (_, mut updates) = self.path_updates((start..).zip(leaf_hashes).collect(), old_depth)?;
                match updates.find(|(index, _)| *index == 0) {
                    Some((_, hash)) => hash,
                    None => bail!("Failed to compute the root of the filled Merkle tree"),
                }
            }
        };

        // Hashes one level of nodes into their parents; a node without a right sibling takes `empty`.
        let hash_level = |nodes: &[PH::Hash], empty: &PH::Hash| {
            let children = nodes.chunks(2).map(|pair| (pair[0], *pair.get(1).unwrap_or(empty))).collect::<Vec<_>>();
            self.path_hasher.hash_all_children(&children)
        };

        // Hash the leaves beyond the old capacity up to the height of its root. They start at an even index on
        // every level below it.
        let mut nodes = self.leaf_hasher.hash_leaves(beyond)?;
        let mut empty = self.empty_hash;
        let old_levels = capacity.trailing_zeros();
        for _ in 0..old_levels {
            nodes = hash_level(&nodes, &empty)?;
            empty = self.path_hasher.hash_children(&empty, &empty)?;
        }
        // Hash the root of the old capacity and the nodes beside it up to the root of the larger tree.
        nodes.insert(0, filled_root);
        while nodes.len() > 1 {
            nodes = hash_level(&nodes, &empty)?;
            empty = self.path_hasher.hash_children(&empty, &empty)?;
        }

        // Compute the root hash, by iterating from the root level up to `DEPTH`.
        let mut root = nodes[0];
        for _ in new_depth..DEPTH {
            root = self.path_hasher.hash_children(&root, &self.empty_hash)?;
        }
        Ok(root)
    }

    /// Returns the root after appending the non-empty `new_leaves` in place, and every node that changes, without
    /// writing either.
    ///
    /// Returns `None` if the append crosses a power of two, which moves every node to a new index. Otherwise every node
    /// keeps its index, and only the new leaves and their paths to the root change.
    fn in_place_append(
        &self,
        new_leaves: &[LH::Leaf],
    ) -> Result<Option<(Field<E>, impl Iterator<Item = NodeHash<E>> + use<E, LH, PH, DEPTH>)>> {
        let max_leaves = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves,
            None => bail!("Integer overflow when computing the maximum number of leaves in the Merkle tree"),
        };
        let number_of_leaves = self.number_of_leaves + new_leaves.len();
        if number_of_leaves.checked_next_power_of_two() != Some(max_leaves) {
            return Ok(None);
        }
        let num_nodes = max_leaves - 1;

        let mut leaf_hashes = self.leaf_hasher.hash_leaves(new_leaves)?;
        if number_of_leaves > 1 && number_of_leaves % 2 == 1 {
            leaf_hashes.push(self.empty_hash);
        }
        let start = num_nodes + self.number_of_leaves;
        self.path_updates((start..).zip(leaf_hashes).collect(), tree_depth::<DEPTH>(num_nodes + max_leaves)?).map(Some)
    }

    #[inline]
    /// Updates the Merkle tree at the location of the given leaf index with the new leaf.
    pub fn update(&mut self, leaf_index: usize, new_leaf: &LH::Leaf) -> Result<()> {
        let timer = timing_span!("MerkleTree::update").entered();

        // Compute the updated Merkle tree with the new leaves.
        let updated_tree = self.prepare_update(leaf_index, new_leaf)?;
        // Update the tree at the very end, so the original tree is not altered in case of failure.
        *self = updated_tree;

        drop(timer);
        Ok(())
    }

    #[inline]
    /// Returns a new Merkle tree with updates at the location of the given leaf index with the new leaf.
    pub fn prepare_update(&self, leaf_index: usize, new_leaf: &LH::Leaf) -> Result<Self> {
        let timer = timing_span!("MerkleTree::prepare_update").entered();

        // Check that the leaf index is within the bounds of the Merkle tree.
        ensure!(
            leaf_index < self.number_of_leaves,
            "Leaf index must be less than the number of leaves in the Merkle tree {leaf_index} , {}",
            self.number_of_leaves
        );

        // Allocate a vector to store the path hashes.
        let mut path_hashes = Vec::with_capacity(DEPTH as usize);

        // Compute and add the new leaf hash to the path hashes.
        path_hashes.push(self.leaf_hasher.hash_leaf(new_leaf)?);
        timing_event!("Hashed 1 new leaf");

        // Compute the start index (on the left) for the leaf hashes level in the Merkle tree.
        let start = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves - 1,
            None => bail!("Integer overflow when computing the Merkle tree start index"),
        };

        // Compute the new hashes for the path from the leaf to the root.
        let mut index = start + leaf_index;
        while let Some(parent) = parent(index) {
            // Get the left and right child hashes of the parent.
            let (left, right) = match is_left_child(index) {
                true => (path_hashes.last().unwrap(), &self.tree[right_child(parent)]),
                false => (&self.tree[left_child(parent)], path_hashes.last().unwrap()),
            };
            // Compute and add the new parent hash to the path hashes.
            path_hashes.push(self.path_hasher.hash_children(left, right)?);
            // Update the index to the parent.
            index = parent;
        }

        // Compute the number of levels in the Merkle tree (i.e. log2(tree_size)).
        let tree_depth = tree_depth::<DEPTH>(self.tree.len())?;
        // Compute the padding depth.
        let padding_depth = DEPTH - tree_depth;

        // Update the root hash.
        // This unwrap is safe, as the path hashes vector is guaranteed to have at least one element.
        let mut root_hash = *path_hashes.last().unwrap();
        for _ in 0..padding_depth {
            // Update the root hash, by hashing the current root hash with the empty hash.
            root_hash = self.path_hasher.hash_children(&root_hash, &self.empty_hash)?;
        }
        timing_event!("Hashed {} padding levels", padding_depth);

        // Initialize the Merkle tree.
        let mut tree = Vec::with_capacity(self.tree.len());
        // Extend the new Merkle tree with the existing leaf hashes.
        tree.extend(&self.tree);

        // Update the rest of the tree with the new path hashes.
        let mut index = Some(start + leaf_index);
        for path_hash in path_hashes {
            tree[index.unwrap()] = path_hash;
            index = parent(index.unwrap());
        }

        drop(timer);

        Ok(Self {
            leaf_hasher: self.leaf_hasher.clone(),
            path_hasher: self.path_hasher.clone(),
            root: root_hash,
            tree,
            empty_hash: self.empty_hash,
            number_of_leaves: self.number_of_leaves,
        })
    }

    #[inline]
    /// Updates the Merkle tree at the location of the given leaf indices with the new leaves.
    pub fn update_many(&mut self, updates: &BTreeMap<usize, LH::Leaf>) -> Result<()> {
        let timer = timing_span!("MerkleTree::update_many").entered();

        // Check that there are updates to perform.
        ensure!(!updates.is_empty(), "There must be at least one leaf to update in the Merkle tree");

        // Check that the latest leaf index is less than number of leaves in the Merkle tree.
        // Note: This unwrap is safe since updates is guaranteed to be non-empty.
        ensure!(
            *updates.last_key_value().unwrap().0 < self.number_of_leaves,
            "Leaf index must be less than the number of leaves in the Merkle tree"
        );

        // Compute the start index (on the left) for the leaf hashes level in the Merkle tree.
        let start = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves - 1,
            None => bail!("Integer overflow when computing the Merkle tree start index"),
        };

        // A helper to compute the leaf hash.
        let hash_update = |(leaf_index, leaf): &(&usize, &LH::Leaf)| {
            self.leaf_hasher.hash_leaf(leaf).map(|hash| (start + **leaf_index, hash))
        };

        // Hash the leaves and add them to the updated hashes.
        let leaf_hashes: Vec<(usize, LH::Hash)> = match updates.len() {
            0..=100 => updates.iter().map(|update| hash_update(&update)).collect::<Result<Vec<_>>>()?,
            _ => cfg_iter!(updates).map(|update| hash_update(&update)).collect::<Result<Vec<_>>>()?,
        };
        timing_event!("Hashed {} new leaves", leaf_hashes.len());

        let tree_depth = tree_depth::<DEPTH>(self.tree.len())?;
        let (root_hash, updated_hashes) = self.path_updates(leaf_hashes, tree_depth)?;
        timing_event!("Hashed {} levels and {} padding levels", tree_depth, DEPTH - tree_depth);

        // Update the root hash.
        self.root = root_hash;

        // Update the rest of the tree with the updated hashes.
        for (index, hash) in updated_hashes {
            self.tree[index] = hash;
        }

        drop(timer);
        Ok(())
    }

    /// Returns the root, and the new hash of every node on a path from `leaf_hashes` to it, without writing either.
    ///
    /// `leaf_hashes` must be non-empty and in index order, and a sibling not among them is read from the tree.
    fn path_updates(
        &self,
        leaf_hashes: Vec<NodeHash<E>>,
        tree_depth: u8,
    ) -> Result<(Field<E>, impl Iterator<Item = NodeHash<E>> + use<E, LH, PH, DEPTH>)> {
        // Store the updated hashes by level.
        let mut updated_hashes = Vec::new();
        updated_hashes.push(leaf_hashes);

        // A helper function to compute the path hashes for a given level.
        type Update<PH> = (usize, (<PH as PathHash>::Hash, <PH as PathHash>::Hash));
        let compute_path_hashes = |inputs: &[Update<PH>]| match inputs.len() {
            0..=100 => inputs
                .iter()
                .map(|(index, (left, right))| self.path_hasher.hash_children(left, right).map(|hash| (*index, hash)))
                .collect::<Result<Vec<_>>>(),
            _ => cfg_iter!(inputs)
                .map(|(index, (left, right))| self.path_hasher.hash_children(left, right).map(|hash| (*index, hash)))
                .collect::<Result<Vec<_>>>(),
        };

        // Allocate a vector to store the inputs to the path hasher.
        let mut inputs = Vec::with_capacity(updated_hashes[0].len());
        // For each level in the tree, compute the path hashes.
        // In the first iteration, we compute the path hashes for the updated leaf hashes.
        // In the subsequent iterations, we compute the path hashes for the updated path hashes, until we reach the root.
        for level in 0..tree_depth as usize {
            let mut current = 0;
            while current < updated_hashes[level].len() {
                let (current_leaf_index, current_leaf_hash) = updated_hashes[level][current];
                // Get the sibling of the current leaf.
                let sibling_leaf_index = match sibling(current_leaf_index) {
                    Some(sibling_index) => sibling_index,
                    // If there is no sibling, then we have reached the root.
                    None => break,
                };
                // Check if the sibling hash is the next hash in the vector.
                let sibling_is_next_hash = match current + 1 < updated_hashes[level].len() {
                    true => updated_hashes[level][current + 1].0 == sibling_leaf_index,
                    false => false,
                };
                // Get the sibling hash.
                // Note: This algorithm assumes that the sibling hash is either the next hash in the vector,
                // or in the original Merkle tree. Consequently, updates need to be provided in sequential order.
                // This is enforced by the type of `updates: `BTreeMap<usize, LH::Leaf>`.
                // If this assumption is violated, then the algorithm will compute incorrect path hashes in the Merkle tree.
                let sibling_leaf_hash = match sibling_is_next_hash {
                    true => updated_hashes[level][current + 1].1,
                    false => self.tree[sibling_leaf_index],
                };
                // Order the current and sibling hashes.
                let (left, right) = match is_left_child(current_leaf_index) {
                    true => (current_leaf_hash, sibling_leaf_hash),
                    false => (sibling_leaf_hash, current_leaf_hash),
                };
                // Compute the parent index.
                // Note that this unwrap is safe, since we check that the `current_leaf_index` is not the root.
                let parent_index = parent(current_leaf_index).unwrap();
                // Add the parent hash to the updated hashes.
                inputs.push((parent_index, (left, right)));
                // Update the current index.
                match sibling_is_next_hash {
                    true => current += 2,
                    false => current += 1,
                }
            }
            // Compute the path hashes for the current level.
            let path_hashes = compute_path_hashes(&inputs)?;
            // Add the path hashes to the updated hashes.
            updated_hashes.push(path_hashes);
            // Clear the inputs.
            inputs.clear();
        }

        // Compute the padding depth.
        let padding_depth = DEPTH - tree_depth;

        // Update the root hash.
        // This unwrap is safe, as the updated hashes is guaranteed to have at least one element.
        let mut root_hash = updated_hashes.last().unwrap()[0].1;
        for _ in 0..padding_depth {
            // Update the root hash, by hashing the current root hash with the empty hash.
            root_hash = self.path_hasher.hash_children(&root_hash, &self.empty_hash)?;
        }

        Ok((root_hash, updated_hashes.into_iter().flatten()))
    }

    #[inline]
    /// Returns a new Merkle tree with the last 'n' leaves removed from it.
    pub fn prepare_remove_last_n(&self, n: usize) -> Result<Self> {
        let timer = timing_span!("MerkleTree::prepare_remove_last_n").entered();

        ensure!(n > 0, "Cannot remove zero leaves from the Merkle tree");

        // Determine the updated number of leaves, after removing the last 'n' leaves.
        let updated_number_of_leaves = self.number_of_leaves.checked_sub(n).ok_or_else(|| {
            anyhow!("Failed to remove '{n}' leaves from the Merkle tree, as it only contains {}", self.number_of_leaves)
        })?;

        // Compute the maximum number of leaves.
        let max_leaves = match (updated_number_of_leaves).checked_next_power_of_two() {
            Some(num_leaves) => num_leaves,
            None => bail!("Integer overflow when computing the maximum number of leaves in the Merkle tree"),
        };
        // Compute the number of nodes.
        let num_nodes = max_leaves - 1;
        // Compute the tree size as the maximum number of leaves plus the number of nodes.
        let tree_size = num_nodes + max_leaves;
        // Compute the number of levels in the Merkle tree (i.e. log2(tree_size)).
        let tree_depth = tree_depth::<DEPTH>(tree_size)?;
        // Compute the number of padded levels.
        let padding_depth = DEPTH - tree_depth;

        // Calculate the size of the tree which excludes leafless nodes.
        let minimum_tree_size = std::cmp::max(
            1,
            num_nodes
                + updated_number_of_leaves
                + if updated_number_of_leaves > 1 { updated_number_of_leaves % 2 } else { 0 },
        );

        // Initialize the Merkle tree.
        let mut tree = vec![self.empty_hash; num_nodes];
        // Extend the new Merkle tree with the existing leaf hashes, excluding the last 'n' leaves.
        tree.extend(&self.leaf_hashes()?[..updated_number_of_leaves]);
        // Resize the new Merkle tree with empty hashes to pad up to `tree_size`.
        tree.resize(minimum_tree_size, self.empty_hash);
        timing_event!("Resizing to {} leaves", updated_number_of_leaves);

        // Initialize a start index to track the starting index of the current level.
        let start_index = num_nodes;
        // Initialize a middle index to separate the precomputed indices from the new indices that need to be computed.
        let middle_index = num_nodes + updated_number_of_leaves;
        // Initialize a precompute index to track the starting index of each precomputed level.
        let start_precompute_index = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves - 1,
            None => bail!("Integer overflow when computing the Merkle tree precompute index"),
        };
        // Initialize a precompute index to track the middle index of each precomputed level.
        let middle_precompute_index = match num_nodes == start_precompute_index {
            // If the old tree and new tree are of the same size, then we can copy over the right half of the old tree.
            true => Some(start_precompute_index + self.number_of_leaves + 1),
            // true => None,
            // Otherwise, do nothing, since shrinking the tree is already free.
            false => None,
        };

        // Compute and store the hashes for each level, iterating from the penultimate level to the root level.
        self.compute_updated_tree(
            &mut tree,
            start_index,
            middle_index,
            start_precompute_index,
            middle_precompute_index,
        )?;

        // Compute the root hash, by iterating from the root level up to `DEPTH`.
        let mut root_hash = tree[0];
        for _ in 0..padding_depth {
            // Update the root hash, by hashing the current root hash with the empty hash.
            root_hash = self.path_hasher.hash_children(&root_hash, &self.empty_hash)?;
        }
        timing_event!("Hashed {} padding levels", padding_depth);

        drop(timer);

        Ok(Self {
            leaf_hasher: self.leaf_hasher.clone(),
            path_hasher: self.path_hasher.clone(),
            root: root_hash,
            tree,
            empty_hash: self.empty_hash,
            number_of_leaves: updated_number_of_leaves,
        })
    }

    #[inline]
    /// Updates the Merkle tree with the last 'n' leaves removed from it.
    pub fn remove_last_n(&mut self, n: usize) -> Result<()> {
        let timer = timing_span!("MerkleTree::remove_last_n").entered();

        // Compute the updated Merkle tree with the last 'n' leaves removed.
        let updated_tree = self.prepare_remove_last_n(n)?;
        // Update the tree at the very end, so the original tree is not altered in case of failure.
        *self = updated_tree;

        drop(timer);
        Ok(())
    }

    #[inline]
    /// Returns the Merkle path for the given leaf index and leaf.
    pub fn prove(&self, leaf_index: usize, leaf: &LH::Leaf) -> Result<MerklePath<E, DEPTH>> {
        // Ensure the leaf index is valid.
        ensure!(leaf_index < self.number_of_leaves, "The given Merkle leaf index is out of bounds");

        // Compute the leaf hash.
        let leaf_hash = self.leaf_hasher.hash_leaf(leaf)?;

        // Compute the start index (on the left) for the leaf hashes level in the Merkle tree.
        let start = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves - 1,
            None => bail!("Integer overflow when computing the Merkle tree start index"),
        };

        // Compute the absolute index of the leaf in the Merkle tree.
        let mut index = start + leaf_index;
        // Ensure the leaf index is valid.
        ensure!(index < self.tree.len(), "The given Merkle leaf index is out of bounds");
        // Ensure the leaf hash matches the one in the tree.
        ensure!(self.tree[index] == leaf_hash, "The given Merkle leaf does not match the one in the Merkle tree");

        // Initialize a vector for the Merkle path.
        let mut path = Vec::with_capacity(DEPTH as usize);

        // Iterate from the leaf hash to the root level, storing the sibling hashes along the path.
        for _ in 0..DEPTH {
            // Compute the index of the sibling hash, if it exists.
            if let Some(sibling) = sibling(index) {
                // Append the sibling hash to the path.
                path.push(self.tree[sibling]);
                // Compute the index of the parent hash, if it exists.
                match parent(index) {
                    // Update the index to the parent index.
                    Some(parent) => index = parent,
                    // If the parent does not exist, the path is complete.
                    None => break,
                }
            }
        }

        // If the Merkle path length is not equal to `DEPTH`, pad the path with the empty hash.
        path.resize(DEPTH as usize, self.empty_hash);

        // Return the Merkle path.
        MerklePath::try_from((U64::new(leaf_index as u64), path))
    }

    /// Returns `true` if the given Merkle path is valid for the given root and leaf.
    pub fn verify(&self, path: &MerklePath<E, DEPTH>, root: &PH::Hash, leaf: &LH::Leaf) -> bool {
        path.verify(&self.leaf_hasher, &self.path_hasher, root, leaf)
    }

    /// Returns the Merkle root of the tree.
    pub const fn root(&self) -> &PH::Hash {
        &self.root
    }

    /// Returns the Merkle tree (excluding the hashes of the leaves).
    pub fn tree(&self) -> &[PH::Hash] {
        &self.tree
    }

    /// Returns the empty hash.
    pub const fn empty_hash(&self) -> &PH::Hash {
        &self.empty_hash
    }

    /// Returns the leaf hashes from the Merkle tree.
    pub fn leaf_hashes(&self) -> Result<&[LH::Hash]> {
        // Compute the start index (on the left) for the leaf hashes level in the Merkle tree.
        let start = match self.number_of_leaves.checked_next_power_of_two() {
            Some(num_leaves) => num_leaves - 1,
            None => bail!("Integer overflow when computing the Merkle tree start index"),
        };
        // Compute the end index (on the right) for the leaf hashes level in the Merkle tree.
        let end = start + self.number_of_leaves;
        // Return the leaf hashes.
        Ok(&self.tree[start..end])
    }

    /// Returns the number of leaves in the Merkle tree.
    pub const fn number_of_leaves(&self) -> usize {
        self.number_of_leaves
    }

    /// Compute and store the hashes for each level, iterating from the penultimate level to the root level.
    ///
    /// ```ignore
    ///  start_index      middle_index                              end_index
    ///  start_precompute_index         middle_precompute_index     end_index
    /// ```
    #[inline]
    fn compute_updated_tree(
        &self,
        tree: &mut [Field<E>],
        mut start_index: usize,
        mut middle_index: usize,
        mut start_precompute_index: usize,
        mut middle_precompute_index: Option<usize>,
    ) -> Result<()> {
        // Initialize a timer for the while loop.
        let timer = timing_span!("MerkleTree::compute_updated_tree").entered();

        // Compute and store the hashes for each level, iterating from the penultimate level to the root level.
        let empty_hash = self.path_hasher.hash_empty()?;
        // When the tree grows a level, nodes below `child_boundary` on the level below have leaves under them, and the
        // rest are roots of empty subtrees, all of which hash to `empty_subtree_hash`.
        let mut child_boundary = tree.len();
        let mut empty_subtree_hash = empty_hash;
        while let (Some(start), Some(middle)) = (parent(start_index), parent(middle_index)) {
            // Compute the end index of the current level.
            let end = left_child(start);

            // If the current level has precomputed indices, copy them instead of recomputing them.
            if let Some(start_precompute) = parent(start_precompute_index) {
                // Compute the end index of the precomputed level.
                let end_precompute = start_precompute + (middle - start);
                // Copy the hashes for each node in the current level.
                tree[start..middle].copy_from_slice(&self.tree[start_precompute..end_precompute]);
                // Update the precompute index for the next level.
                start_precompute_index = start_precompute;
            } else {
                // Ensure the start index is equal to the middle index, as all precomputed indices have been processed.
                ensure!(start == middle, "Failed to process all left precomputed indices in the Merkle tree");
            }
            timing_event!("Precompute (Left): {start} -> {middle}");

            // If the current level has precomputed indices, copy them instead of recomputing them.
            // Note: This logic works because the old tree and new tree are the same power of two.
            if let Some(middle_precompute) = middle_precompute_index {
                if let Some(middle_precompute) = parent(middle_precompute) {
                    // Construct the children for the new indices in the current level.
                    let tuples = (middle..middle_precompute)
                        .map(|i| {
                            (
                                tree.get(left_child(i)).copied().unwrap_or(empty_hash),
                                tree.get(right_child(i)).copied().unwrap_or(empty_hash),
                            )
                        })
                        .collect::<Vec<_>>();
                    // Process the indices that need to be computed for the current level.
                    // If any level requires computing more than 100 nodes, borrow the tree for performance.
                    match tuples.len() >= 100 {
                        // Option 1: Borrow the tree to compute and store the hashes for the new indices in the current level.
                        true => cfg_iter_mut!(tree[middle..middle_precompute]).zip_eq(cfg_iter!(tuples)).try_for_each(
                            |(node, (left, right))| {
                                *node = self.path_hasher.hash_children(left, right)?;
                                Ok::<_, Error>(())
                            },
                        )?,
                        // Option 2: Compute and store the hashes for the new indices in the current level.
                        false => tree[middle..middle_precompute].iter_mut().zip_eq(&tuples).try_for_each(
                            |(node, (left, right))| {
                                *node = self.path_hasher.hash_children(left, right)?;
                                Ok::<_, Error>(())
                            },
                        )?,
                    }
                    timing_event!("Compute: {middle} -> {middle_precompute}");

                    // Copy the hashes for each node in the current level.
                    tree[middle_precompute..end].copy_from_slice(&self.tree[middle_precompute..end]);
                    // Update the precompute index for the next level.
                    middle_precompute_index = Some(middle_precompute + 1);
                    timing_event!("Precompute (Right): {middle_precompute} -> {end}");
                } else {
                    // Ensure the middle precompute index is equal to the end index, as all precomputed indices have been processed.
                    ensure!(
                        middle_precompute == end,
                        "Failed to process all right precomputed indices in the Merkle tree"
                    );
                }
            } else {
                // Only the nodes before `boundary` have leaves under them; hash those, and fill the rest.
                let boundary = (child_boundary / 2).clamp(middle, end);
                empty_subtree_hash = self.path_hasher.hash_children(&empty_subtree_hash, &empty_subtree_hash)?;
                tree[boundary..end].fill(empty_subtree_hash);
                child_boundary = boundary;
                // Construct the children for the new indices in the current level.
                let tuples = (middle..boundary)
                    .map(|i| {
                        (
                            tree.get(left_child(i)).copied().unwrap_or(empty_hash),
                            tree.get(right_child(i)).copied().unwrap_or(empty_hash),
                        )
                    })
                    .collect::<Vec<_>>();
                // Process the indices that need to be computed for the current level.
                // If any level requires computing more than 100 nodes, borrow the tree for performance.
                match tuples.len() >= 100 {
                    // Option 1: Borrow the tree to compute and store the hashes for the new indices in the current level.
                    true => cfg_iter_mut!(tree[middle..boundary]).zip_eq(cfg_iter!(tuples)).try_for_each(
                        |(node, (left, right))| {
                            *node = self.path_hasher.hash_children(left, right)?;
                            Ok::<_, Error>(())
                        },
                    )?,
                    // Option 2: Compute and store the hashes for the new indices in the current level.
                    false => {
                        tree[middle..boundary].iter_mut().zip_eq(&tuples).try_for_each(|(node, (left, right))| {
                            *node = self.path_hasher.hash_children(left, right)?;
                            Ok::<_, Error>(())
                        })?
                    }
                }
                timing_event!("Compute: {middle} -> {boundary}");
            }

            // Update the start index for the next level.
            start_index = start;
            // Update the middle index for the next level.
            middle_index = middle;
        }

        // End the timer for the while loop.
        drop(timer);

        Ok(())
    }
}

/// A node's index in the tree, and its hash.
type NodeHash<E> = (usize, Field<E>);

/// Returns the depth of the tree, given the size of the tree.
#[inline]
fn tree_depth<const DEPTH: u8>(tree_size: usize) -> Result<u8> {
    let tree_size = u64::try_from(tree_size)?;
    // Since we only allow tree sizes up to u64::MAX, the maximum possible depth is 63.
    let tree_depth = u8::try_from(tree_size.checked_ilog2().unwrap_or(0))?;
    // Ensure the tree depth is within the depth bound.
    match tree_depth <= DEPTH {
        // Return the tree depth.
        true => Ok(tree_depth),
        false => bail!("Merkle tree cannot exceed depth {DEPTH}: attempted to reach depth {tree_depth}"),
    }
}

/// Returns the index of the left child, given an index.
#[inline]
const fn left_child(index: usize) -> usize {
    2 * index + 1
}

/// Returns the index of the right child, given an index.
#[inline]
const fn right_child(index: usize) -> usize {
    2 * index + 2
}

/// Returns the index of the sibling, given an index.
#[inline]
const fn sibling(index: usize) -> Option<usize> {
    if is_root(index) {
        None
    } else if is_left_child(index) {
        Some(index + 1)
    } else {
        Some(index - 1)
    }
}

/// Returns true iff the index represents the root.
#[inline]
const fn is_root(index: usize) -> bool {
    index == 0
}

/// Returns true iff the given index represents a left child.
#[inline]
const fn is_left_child(index: usize) -> bool {
    index % 2 == 1
}

/// Returns the index of the parent, given the index of a child.
#[inline]
const fn parent(index: usize) -> Option<usize> {
    if index > 0 { Some((index - 1) >> 1) } else { None }
}
