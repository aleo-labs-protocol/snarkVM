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

use snarkvm_console_types::prelude::*;

/// Returns the node at height `height + 1` over the children `left` and `right` at height `height`.
///
/// The node is `BLAKE2s-256(left || right)` with the given personalization, and with a salt whose first byte is
/// `height` and whose other bytes are zero. The input is one BLAKE2s block.
pub fn hash_children(personalization: &[u8; 8], height: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let salt = [height, 0, 0, 0, 0, 0, 0, 0];
    let hash = blake2s_simd::Params::new()
        .hash_length(32)
        .salt(&salt)
        .personal(personalization)
        .to_state()
        .update(left)
        .update(right)
        .finalize();
    *hash.as_array()
}

/// An append-only binary Merkle tree of depth `DEPTH` over 32-byte leaves, hashed with BLAKE2s-256.
///
/// A leaf is a node at height 0: the tree applies no leaf hash. A node above the leaves is the
/// [`hash_children`] of its two children. A leaf that has not been appended is 32 zero bytes, so a caller
/// that must tell a leaf from a missing one must never append 32 zero bytes.
///
/// The tree holds every node that is above at least one leaf, which is about 64 bytes per leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake2sMerkleTree<const DEPTH: u8> {
    /// The BLAKE2s personalization of the node hash.
    personalization: [u8; 8],
    /// The nodes above no leaf: `empty_nodes[height]` is the node at `height` in a tree without leaves.
    empty_nodes: Vec<[u8; 32]>,
    /// The nodes above at least one leaf: `levels[height]` holds the nodes at `height`, from the left.
    levels: Vec<Vec<[u8; 32]>>,
}

impl<const DEPTH: u8> Blake2sMerkleTree<DEPTH> {
    /// Returns a new tree with the given personalization and leaves.
    pub fn new(personalization: [u8; 8], leaves: &[[u8; 32]]) -> Result<Self> {
        // Ensure the Merkle tree depth is greater than 0.
        ensure!(DEPTH > 0, "Merkle tree depth must be greater than 0");
        // Ensure the Merkle tree depth is less than or equal to 64.
        ensure!(DEPTH <= 64u8, "Merkle tree depth must be less than or equal to 64");

        // Compute the nodes of the tree without leaves.
        let mut empty_nodes = Vec::with_capacity(DEPTH as usize + 1);
        let mut empty_node = [0u8; 32];
        empty_nodes.push(empty_node);
        for height in 0..DEPTH {
            empty_node = hash_children(&personalization, height, &empty_node, &empty_node);
            empty_nodes.push(empty_node);
        }

        // Append the leaves to the tree without leaves.
        let mut tree = Self { personalization, empty_nodes, levels: vec![Vec::new(); DEPTH as usize + 1] };
        tree.append(leaves)?;
        Ok(tree)
    }

    /// Appends the given leaves to the tree. On an error, the tree is unchanged.
    pub fn append(&mut self, new_leaves: &[[u8; 32]]) -> Result<()> {
        // Ensure the leaves fit in the tree.
        let num_leaves = self.number_of_leaves();
        ensure!(
            (num_leaves as u128) + (new_leaves.len() as u128) <= (1u128 << DEPTH),
            "Merkle tree of depth {DEPTH} cannot hold {} more leaves, it holds {num_leaves}",
            new_leaves.len()
        );
        // Append the leaves, and recompute the nodes above them.
        self.levels[0].extend_from_slice(new_leaves);
        self.recompute_from(num_leaves);
        Ok(())
    }

    /// Removes the last `n` leaves from the tree. On an error, the tree is unchanged.
    pub fn remove_last_n(&mut self, n: usize) -> Result<()> {
        // Ensure the tree holds the leaves to remove.
        let num_leaves = self.number_of_leaves();
        let Some(num_leaves_after) = num_leaves.checked_sub(n) else {
            bail!("Cannot remove {n} leaves from a Merkle tree with {num_leaves} leaves");
        };
        // Remove the leaves, and recompute the nodes that were above them.
        self.levels[0].truncate(num_leaves_after);
        self.recompute_from(num_leaves_after);
        Ok(())
    }

    /// Returns the Merkle path for the given leaf index and leaf.
    pub fn prove(&self, leaf_index: usize, leaf: &[u8; 32]) -> Result<Blake2sMerklePath<DEPTH>> {
        // Ensure the leaf index is valid, and the leaf is the one at the index.
        match self.levels[0].get(leaf_index) {
            Some(found) => ensure!(found == leaf, "The given Merkle leaf does not match the one in the Merkle tree"),
            None => bail!("The given Merkle leaf index is out of bounds"),
        }

        // Collect the sibling of the node on the path at each height below the root.
        let mut siblings = Vec::with_capacity(DEPTH as usize);
        let mut index = leaf_index;
        for (level, empty_node) in self.levels.iter().zip(&self.empty_nodes).take(DEPTH as usize) {
            siblings.push(*level.get(index ^ 1).unwrap_or(empty_node));
            index >>= 1;
        }
        Blake2sMerklePath::try_from((leaf_index as u64, siblings))
    }

    /// Returns `true` if the given Merkle path is valid for the given root and leaf.
    pub fn verify(&self, path: &Blake2sMerklePath<DEPTH>, root: &[u8; 32], leaf: &[u8; 32]) -> bool {
        path.verify(&self.personalization, root, leaf)
    }

    /// Returns the Merkle root of the tree.
    pub fn root(&self) -> &[u8; 32] {
        self.levels[DEPTH as usize].first().unwrap_or(&self.empty_nodes[DEPTH as usize])
    }

    /// Returns the BLAKE2s personalization of the node hash.
    pub const fn personalization(&self) -> &[u8; 8] {
        &self.personalization
    }

    /// Returns the leaves of the tree.
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.levels[0]
    }

    /// Returns the number of leaves in the tree.
    pub fn number_of_leaves(&self) -> usize {
        self.levels[0].len()
    }

    /// Recomputes the nodes above the leaves, given that the leaves before `first_changed_leaf` and the
    /// nodes above only those leaves are unchanged.
    fn recompute_from(&mut self, first_changed_leaf: usize) {
        let mut first_changed = first_changed_leaf;
        for height in 0..DEPTH {
            let (children, parents) = self.levels.split_at_mut(height as usize + 1);
            let (children, parents) = (&children[height as usize], &mut parents[0]);

            // A parent is unchanged if it is left of the parent of the first changed child.
            first_changed >>= 1;
            let num_parents = children.len().div_ceil(2);
            parents.truncate(first_changed);
            parents.reserve(num_parents.saturating_sub(first_changed));

            let empty_node = &self.empty_nodes[height as usize];
            for chunk in children.chunks(2).skip(first_changed) {
                let (left, right) = (&chunk[0], chunk.get(1).unwrap_or(empty_node));
                parents.push(hash_children(&self.personalization, height, left, right));
            }
        }
    }
}

/// A Merkle path in a [`Blake2sMerkleTree`] of depth `DEPTH`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Blake2sMerklePath<const DEPTH: u8> {
    /// The leaf index for the path.
    leaf_index: u64,
    /// The `siblings` contains a list of sibling nodes from the leaf to the root.
    siblings: Vec<[u8; 32]>,
}

impl<const DEPTH: u8> TryFrom<(u64, Vec<[u8; 32]>)> for Blake2sMerklePath<DEPTH> {
    type Error = Error;

    /// Returns a new instance of a Merkle path.
    fn try_from((leaf_index, siblings): (u64, Vec<[u8; 32]>)) -> Result<Self> {
        // Ensure the Merkle tree depth is greater than 0.
        ensure!(DEPTH > 0, "Merkle tree depth must be greater than 0");
        // Ensure the Merkle tree depth is less than or equal to 64.
        ensure!(DEPTH <= 64u8, "Merkle tree depth must be less than or equal to 64");
        // Ensure the leaf index is within the tree depth.
        ensure!((leaf_index as u128) < (1u128 << DEPTH), "Found an out of bounds Merkle leaf index");
        // Ensure the Merkle path is the correct length.
        ensure!(siblings.len() == DEPTH as usize, "Found an incorrect Merkle path length");
        // Return the Merkle path.
        Ok(Self { leaf_index, siblings })
    }
}

impl<const DEPTH: u8> Blake2sMerklePath<DEPTH> {
    /// Returns the leaf index for the path.
    pub const fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    /// Returns the siblings for the path.
    pub fn siblings(&self) -> &[[u8; 32]] {
        &self.siblings
    }

    /// Returns `true` if the Merkle path is valid for the given root and leaf, in a tree with the given
    /// personalization.
    pub fn verify(&self, personalization: &[u8; 8], root: &[u8; 32], leaf: &[u8; 32]) -> bool {
        // Ensure the leaf index is within the tree depth, and the path length matches the depth.
        if (self.leaf_index as u128) >= (1u128 << DEPTH) || self.siblings.len() != DEPTH as usize {
            return false;
        }

        // Compute the node on the path at each height, from the leaf to the root.
        let mut current = *leaf;
        let mut index = self.leaf_index;
        for (height, sibling) in (0..DEPTH).zip(&self.siblings) {
            current = match index & 1 == 0 {
                true => hash_children(personalization, height, &current, sibling),
                false => hash_children(personalization, height, sibling, &current),
            };
            index >>= 1;
        }

        // Ensure the final node is the root.
        current == *root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The personalization of the trees in these tests.
    const PERSONALIZATION: [u8; 8] = *b"TestTree";

    /// Returns the bytes encoded by the hex string `hex`.
    fn decode_hex(hex: &str) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (byte, i) in bytes.iter_mut().zip((0..hex.len()).step_by(2)) {
            // The hex constants in these tests are well-formed, so `unwrap` does not panic.
            *byte = u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        }
        bytes
    }

    /// Returns leaf `index` of the trees in these tests: 32 bytes of the low byte of `index + 1`.
    fn sample_leaf(index: usize) -> [u8; 32] {
        [(index + 1).to_le_bytes()[0]; 32]
    }

    /// Returns the first `num_leaves` leaves of the trees in these tests.
    fn sample_leaves(num_leaves: usize) -> Vec<[u8; 32]> {
        (0..num_leaves).map(sample_leaf).collect()
    }

    /// Returns the root of the tree of depth `DEPTH` over `leaves`, by hashing all `2^DEPTH` leaves.
    fn reference_root<const DEPTH: u8>(leaves: &[[u8; 32]]) -> [u8; 32] {
        let mut nodes = leaves.to_vec();
        nodes.resize(1 << DEPTH, [0u8; 32]);
        for height in 0..DEPTH {
            nodes = nodes.chunks(2).map(|pair| hash_children(&PERSONALIZATION, height, &pair[0], &pair[1])).collect();
        }
        nodes[0]
    }

    #[test]
    fn test_hash_children_vectors() {
        // Computed with Python's `hashlib.blake2s(left + right, digest_size=32, salt=bytes([height]) + bytes(7),
        // person=b"TestTree")`.
        let (left, right) = (sample_leaf(0), sample_leaf(1));
        assert_eq!(
            hash_children(&PERSONALIZATION, 0, &left, &right),
            decode_hex("b77e3cfcd51312cba0f02fd4f5866ef5edd0d9cc290f0faeaf28784ca5c7373c")
        );
        assert_eq!(
            hash_children(&PERSONALIZATION, 1, &left, &right),
            decode_hex("b291bee803201e34dcb29a7b0d400501cbe1ce3b96ed983d6a7722e9577cc86a")
        );

        // The node depends on the personalization and on the order of the children.
        assert_ne!(hash_children(b"TestTre2", 0, &left, &right), hash_children(&PERSONALIZATION, 0, &left, &right));
        assert_ne!(
            hash_children(&PERSONALIZATION, 0, &right, &left),
            hash_children(&PERSONALIZATION, 0, &left, &right)
        );
    }

    #[test]
    fn test_root_vectors() -> Result<()> {
        // Computed with an independent Python implementation, for a tree of depth 4.
        let expected_roots = [
            (0, "36f43debf94f616630899a2256af394a99b67c9c4d7529932481175dd520417a"),
            (1, "c52a67cf745a25af4cb924db7d389758a21ed9060ff24cdbc920a495f4a1e08d"),
            (2, "aa0a4f8f81c2a87ff02e5580407ab6044a9d08833634fb643d7b19398d5f7dc7"),
            (3, "95cb8f0f9ef03383ce302139154a896a52b6266780030aecf3cd6d5146636bdb"),
            (5, "a3a62dc1ee3e5b743f937de0a412e786f154b0c88047d5e88bf797c001aa3929"),
            (16, "791c02dbaaccff9e07f2799360e70dd59e1b04e7e7a39a2275950d59ca3a2b67"),
        ];
        for (num_leaves, expected_root) in expected_roots {
            let tree = Blake2sMerkleTree::<4>::new(PERSONALIZATION, &sample_leaves(num_leaves))?;
            assert_eq!(*tree.root(), decode_hex(expected_root));
            assert_eq!(*tree.root(), reference_root::<4>(&sample_leaves(num_leaves)));
        }
        Ok(())
    }

    #[test]
    fn test_append_matches_new() -> Result<()> {
        const DEPTH: u8 = 5;
        let leaves = sample_leaves(1 << DEPTH);

        // Appending in batches of every size gives the tree that is built at once, at every number of leaves.
        for batch_size in 1..=leaves.len() {
            let mut tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &[])?;
            for batch in leaves.chunks(batch_size) {
                tree.append(batch)?;
                let num_leaves = tree.number_of_leaves();
                assert_eq!(tree, Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..num_leaves])?);
                assert_eq!(*tree.root(), reference_root::<DEPTH>(&leaves[..num_leaves]));
                assert_eq!(tree.leaves(), &leaves[..num_leaves]);
            }
        }

        // Appending no leaves changes nothing.
        let mut tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..5])?;
        let expected = tree.clone();
        tree.append(&[])?;
        assert_eq!(tree, expected);
        Ok(())
    }

    #[test]
    fn test_remove_last_n() -> Result<()> {
        const DEPTH: u8 = 5;
        let leaves = sample_leaves(1 << DEPTH);

        // Removing leaves gives the tree that is built from the remaining leaves.
        for num_leaves in 0..=leaves.len() {
            for n in 0..=num_leaves {
                let mut tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..num_leaves])?;
                tree.remove_last_n(n)?;
                assert_eq!(tree, Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..num_leaves - n])?);

                // Appending the removed leaves again restores the tree.
                tree.append(&leaves[num_leaves - n..num_leaves])?;
                assert_eq!(tree, Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..num_leaves])?);
            }

            // Removing more leaves than the tree holds is an error, and changes nothing.
            let mut tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..num_leaves])?;
            let expected = tree.clone();
            assert!(tree.remove_last_n(num_leaves + 1).is_err());
            assert_eq!(tree, expected);
        }
        Ok(())
    }

    #[test]
    fn test_capacity() -> Result<()> {
        const DEPTH: u8 = 3;
        let leaves = sample_leaves((1 << DEPTH) + 1);

        // A tree holds `2^DEPTH` leaves and no more.
        assert!(Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves).is_err());
        let mut tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..1 << DEPTH])?;
        let expected = tree.clone();
        assert!(tree.append(&leaves[..1]).is_err());
        assert_eq!(tree, expected);

        // A batch that does not fit is not appended in part.
        let mut tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..6])?;
        let expected = tree.clone();
        assert!(tree.append(&leaves[..3]).is_err());
        assert_eq!(tree, expected);
        tree.append(&leaves[6..8])?;
        assert_eq!(tree, Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..8])?);

        // A tree has a depth from 1 to 64.
        assert!(Blake2sMerkleTree::<0>::new(PERSONALIZATION, &[]).is_err());
        assert!(Blake2sMerkleTree::<65>::new(PERSONALIZATION, &[]).is_err());
        assert_eq!(
            *Blake2sMerkleTree::<1>::new(PERSONALIZATION, &leaves[..2])?.root(),
            reference_root::<1>(&leaves[..2])
        );
        Ok(())
    }

    #[test]
    fn test_prove_and_verify() -> Result<()> {
        const DEPTH: u8 = 5;
        let leaves = sample_leaves(1 << DEPTH);
        let other_leaf = [0xffu8; 32];

        for num_leaves in 1..=leaves.len() {
            let tree = Blake2sMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves[..num_leaves])?;
            let root = tree.root();

            for (leaf_index, leaf) in leaves[..num_leaves].iter().enumerate() {
                // The path of a leaf verifies for the leaf and the root.
                let path = tree.prove(leaf_index, leaf)?;
                assert_eq!(path.leaf_index(), leaf_index as u64);
                assert_eq!(path.siblings().len(), DEPTH as usize);
                assert!(tree.verify(&path, root, leaf));
                assert!(path.verify(&PERSONALIZATION, root, leaf));

                // It does not verify for another leaf, root or personalization.
                assert!(!path.verify(&PERSONALIZATION, root, &other_leaf));
                assert!(!path.verify(&PERSONALIZATION, &other_leaf, leaf));
                assert!(!path.verify(b"TestTre2", root, leaf));

                // It does not verify at another leaf index.
                for other_index in (0..1u64 << DEPTH).filter(|index| *index != leaf_index as u64) {
                    let other_path = Blake2sMerklePath::<DEPTH>::try_from((other_index, path.siblings().to_vec()))?;
                    assert!(!other_path.verify(&PERSONALIZATION, root, leaf));
                }

                // The tree gives no path for a leaf that is not the one at the index.
                assert!(tree.prove(leaf_index, &other_leaf).is_err());
            }

            // The tree gives no path for a leaf it does not hold, and a missing leaf has no path either.
            assert!(tree.prove(num_leaves, &[0u8; 32]).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_path_bounds() {
        const DEPTH: u8 = 5;
        let siblings = vec![[0u8; 32]; DEPTH as usize];

        // A path has a leaf index below `2^DEPTH` and `DEPTH` siblings.
        assert!(Blake2sMerklePath::<DEPTH>::try_from(((1 << DEPTH) - 1, siblings.clone())).is_ok());
        assert!(Blake2sMerklePath::<DEPTH>::try_from((1 << DEPTH, siblings.clone())).is_err());
        assert!(Blake2sMerklePath::<DEPTH>::try_from((0, siblings[1..].to_vec())).is_err());
        assert!(Blake2sMerklePath::<DEPTH>::try_from((0, vec![[0u8; 32]; DEPTH as usize + 1])).is_err());
        assert!(Blake2sMerklePath::<64>::try_from((u64::MAX, vec![[0u8; 32]; 64])).is_ok());
    }
}
