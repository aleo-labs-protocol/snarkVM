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

use snarkvm_console_algorithms::Blake2b512;
use snarkvm_console_types::prelude::*;

use rayon::prelude::*;

/// A binary Merkle tree of depth `DEPTH` over byte-string leaves, hashed with BLAKE2b-512.
///
/// The tree has the shape of [`MerkleTree`](crate::merkle_tree::MerkleTree), with one personalized hash in place
/// of the leaf hasher and the path hasher. Let `H` be BLAKE2b-512 with the 16-byte personalization of the tree:
///
/// - The hash of a leaf `x` is `H(0x00 || x)`.
/// - The hash of a node with the children `left` and `right` is `H(0x01 || left || right)`.
/// - The empty hash `e` is the hash of a node whose two children are 64 zero bytes each.
///
/// For `n` leaves, let `m` be the least power of two that is at least `n` and at least 1. Level 0 holds `m`
/// values: the hashes of the `n` leaves in order, then `m - n` copies of `e`. Each next level holds the node
/// hashes of the pairs of the level below it, up to the level that holds one value `t`. The root is `t` after
/// `DEPTH - log2(m)` steps, each of which replaces `t` with the hash of the node with the children `t` and `e`.
/// A tree without leaves has `t = e`, and a tree with one leaf has the hash of that leaf as `t`.
///
/// Hazard: the right child in each of those steps is `e` itself, at every height. A tree with `2^DEPTH` values at
/// level 0, of which all after the first `n` are `e`, has another root, unless `m = 2^DEPTH` or `DEPTH = 1`.
///
/// `DEPTH` is from 1 to 64, and a tree holds at most `2^DEPTH` leaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake2bMerkleTree<const DEPTH: u8> {
    /// The BLAKE2b personalization of the leaf hash and the node hash.
    personalization: [u8; 16],
    /// The root of the tree.
    root: [u8; 64],
    /// The levels up to the one that holds `t`, without the copies of `e` and the nodes above only those copies:
    /// `levels[0]` holds the hash of each leaf.
    levels: Vec<Vec<[u8; 64]>>,
}

impl<const DEPTH: u8> Blake2bMerkleTree<DEPTH> {
    /// Returns a new tree with the given personalization and leaves.
    pub fn new<L: AsRef<[u8]> + Sync>(personalization: &[u8; 16], leaves: &[L]) -> Result<Self> {
        let mut levels = Vec::new();
        let root = Self::compute_root(personalization, leaves, Some(&mut levels))?;
        Ok(Self { personalization: *personalization, root, levels })
    }

    /// Returns the root of the tree with the given personalization and leaves, without keeping the tree.
    pub fn root_of<L: AsRef<[u8]> + Sync>(personalization: &[u8; 16], leaves: &[L]) -> Result<[u8; 64]> {
        Self::compute_root(personalization, leaves, None)
    }

    /// Returns the Merkle path for the given leaf index and leaf.
    pub fn prove(&self, leaf_index: usize, leaf: &[u8]) -> Result<Blake2bMerklePath<DEPTH>> {
        // Ensure the leaf index is valid, and the leaf hash matches the one in the tree.
        let leaf_hash = hash_leaf(&self.personalization, leaf)?;
        match self.levels.first().and_then(|leaf_hashes| leaf_hashes.get(leaf_index)) {
            Some(found) => {
                ensure!(*found == leaf_hash, "The given Merkle leaf does not match the one in the Merkle tree")
            }
            None => bail!("The given Merkle leaf index is out of bounds"),
        }

        let empty_hash = hash_empty(&self.personalization);
        // The value of a node that is above only copies of the empty hash, at the height of the current level.
        let mut empty_node = empty_hash;

        // Collect the sibling on each level below the one that holds a single value.
        let mut siblings = Vec::with_capacity(DEPTH as usize);
        let mut index = leaf_index;
        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            siblings.push(*level.get(index ^ 1).unwrap_or(&empty_node));
            empty_node = hash_node(&self.personalization, &empty_node, &empty_node);
            index >>= 1;
        }
        // The sibling on each level above that is the empty hash.
        siblings.resize(DEPTH as usize, empty_hash);

        Blake2bMerklePath::try_from((u64::try_from(leaf_index)?, siblings))
    }

    /// Returns the Merkle root of the tree.
    pub const fn root(&self) -> &[u8; 64] {
        &self.root
    }

    /// Returns the number of leaves in the tree.
    pub fn number_of_leaves(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    /// Returns the root of the tree with the given personalization and leaves.
    ///
    /// If `levels` is given, this appends each level to it, as [`Blake2bMerkleTree`] holds them.
    fn compute_root<L: AsRef<[u8]> + Sync>(
        personalization: &[u8; 16],
        leaves: &[L],
        mut levels: Option<&mut Vec<Vec<[u8; 64]>>>,
    ) -> Result<[u8; 64]> {
        // Ensure the Merkle tree depth is greater than 0.
        ensure!(DEPTH > 0, "Merkle tree depth must be greater than 0");
        // Ensure the Merkle tree depth is less than or equal to 64.
        ensure!(DEPTH <= 64u8, "Merkle tree depth must be less than or equal to 64");
        // Ensure the leaves fit in the tree.
        ensure!(
            (leaves.len() as u128) <= (1u128 << DEPTH),
            "Merkle tree of depth {DEPTH} cannot hold {} leaves",
            leaves.len()
        );

        let empty_hash = hash_empty(personalization);
        // The value of a node that is above only copies of the empty hash, at the height of the current level.
        let mut empty_node = empty_hash;

        // Compute each level from the one below it, up to the level that holds a single value.
        let mut level = hash_leaves(personalization, leaves)?;
        let mut height = 0u8;
        while level.len() > 1 {
            let parents = hash_level(personalization, &level, &empty_node);
            if let Some(levels) = levels.as_mut() {
                levels.push(level);
            }
            level = parents;
            empty_node = hash_node(personalization, &empty_node, &empty_node);
            height += 1;
        }

        // A tree without leaves has the empty hash as that single value.
        let mut root = level.first().copied().unwrap_or(empty_hash);
        if let Some(levels) = levels {
            levels.push(level);
        }
        // Hash the value with the empty hash, once for each remaining level up to `DEPTH`.
        for _ in height..DEPTH {
            root = hash_node(personalization, &root, &empty_hash);
        }
        Ok(root)
    }
}

/// A Merkle path in a [`Blake2bMerkleTree`] of depth `DEPTH`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Blake2bMerklePath<const DEPTH: u8> {
    /// The leaf index for the path.
    leaf_index: u64,
    /// The `siblings` contains a list of sibling hashes from the leaf to the root.
    siblings: Vec<[u8; 64]>,
}

impl<const DEPTH: u8> TryFrom<(u64, Vec<[u8; 64]>)> for Blake2bMerklePath<DEPTH> {
    type Error = Error;

    /// Returns a new instance of a Merkle path.
    fn try_from((leaf_index, siblings): (u64, Vec<[u8; 64]>)) -> Result<Self> {
        // Ensure the Merkle tree depth is greater than 0.
        ensure!(DEPTH > 0, "Merkle tree depth must be greater than 0");
        // Ensure the Merkle tree depth is less than or equal to 64.
        ensure!(DEPTH <= 64u8, "Merkle tree depth must be less than or equal to 64");
        // Ensure the leaf index is within the tree depth.
        ensure!(is_leaf_index::<DEPTH>(leaf_index), "Found an out of bounds Merkle leaf index");
        // Ensure the Merkle path is the correct length.
        ensure!(siblings.len() == DEPTH as usize, "Found an incorrect Merkle path length");
        // Return the Merkle path.
        Ok(Self { leaf_index, siblings })
    }
}

impl<const DEPTH: u8> Blake2bMerklePath<DEPTH> {
    /// Returns the leaf index for the path.
    pub const fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    /// Returns the siblings for the path.
    pub fn siblings(&self) -> &[[u8; 64]] {
        &self.siblings
    }

    /// Returns `true` if the Merkle path is valid for the given root and leaf, in a tree with the given
    /// personalization.
    pub fn verify(&self, personalization: &[u8; 16], root: &[u8; 64], leaf: &[u8]) -> bool {
        // Ensure the leaf index is within the tree depth, and the path length matches the depth.
        if !is_leaf_index::<DEPTH>(self.leaf_index) || self.siblings.len() != DEPTH as usize {
            return false;
        }

        // Initialize a tracker for the current hash, by computing the leaf hash to start.
        let Ok(mut current_hash) = hash_leaf(personalization, leaf) else {
            return false;
        };

        // Compute the hash on each level, from the leaf to the root. The current hash is the left child where
        // the bit of the leaf index for the level is 0, and the right child where it is 1.
        let mut index = self.leaf_index;
        for sibling_hash in &self.siblings {
            current_hash = match index & 1 == 0 {
                true => hash_node(personalization, &current_hash, sibling_hash),
                false => hash_node(personalization, sibling_hash, &current_hash),
            };
            index >>= 1;
        }

        // Ensure the final hash matches the given root.
        current_hash == *root
    }
}

/// Returns `true` if `leaf_index` is less than `2^DEPTH`.
fn is_leaf_index<const DEPTH: u8>(leaf_index: u64) -> bool {
    // A shift by 64 or more is `None`, and every `u64` is less than `2^64`.
    leaf_index.checked_shr(u32::from(DEPTH)).is_none_or(|high_bits| high_bits == 0)
}

/// Returns the hash of the given leaf.
fn hash_leaf(personalization: &[u8; 16], leaf: &[u8]) -> Result<[u8; 64]> {
    let mut hasher = Blake2b512::new(personalization);
    // Prepend the leaf with a `0x00` byte.
    hasher.write_all(&[0x00])?;
    hasher.write_all(leaf)?;
    Ok(hasher.finalize())
}

/// Returns the hash of the node with the given children.
fn hash_node(personalization: &[u8; 16], left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut input = [0u8; 129];
    // Prepend the children with a `0x01` byte.
    input[0] = 0x01;
    input[1..65].copy_from_slice(left);
    input[65..].copy_from_slice(right);
    Blake2b512::hash(&input, personalization)
}

/// Returns the empty hash.
fn hash_empty(personalization: &[u8; 16]) -> [u8; 64] {
    hash_node(personalization, &[0u8; 64], &[0u8; 64])
}

/// Returns the hash of each of the given leaves.
fn hash_leaves<L: AsRef<[u8]> + Sync>(personalization: &[u8; 16], leaves: &[L]) -> Result<Vec<[u8; 64]>> {
    match leaves.len() {
        0..=100 => leaves.iter().map(|leaf| hash_leaf(personalization, leaf.as_ref())).collect(),
        _ => cfg_iter!(leaves).map(|leaf| hash_leaf(personalization, leaf.as_ref())).collect(),
    }
}

/// Returns the level above `level`: the node over each pair of `level`, and, if `level` has an odd length, the
/// node over its last value and `empty_node`.
fn hash_level(personalization: &[u8; 16], level: &[[u8; 64]], empty_node: &[u8; 64]) -> Vec<[u8; 64]> {
    let (pairs, last) = level.as_chunks::<2>();
    let mut parents = Vec::with_capacity(pairs.len() + last.len());
    match pairs.len() {
        0..=100 => parents.extend(pairs.iter().map(|[left, right]| hash_node(personalization, left, right))),
        _ => parents.par_extend(cfg_iter!(pairs).map(|[left, right]| hash_node(personalization, left, right))),
    }
    parents.extend(last.iter().map(|left| hash_node(personalization, left, empty_node)));
    parents
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle_tree::{LeafHash, MerkleTree, PathHash};
    use snarkvm_console_algorithms::{BHP512, BHP1024};
    use snarkvm_console_types::prelude::Console;

    type CurrentEnvironment = Console;
    type LeafHasher = BHP1024<CurrentEnvironment>;
    type PathHasher = BHP512<CurrentEnvironment>;

    /// The personalization of the trees in these tests.
    const PERSONALIZATION: &[u8; 16] = b"blake2b-tree-tst";

    /// Returns the 64 bytes encoded by the hex string `hex`.
    fn decode_hex(hex: &str) -> [u8; 64] {
        assert_eq!(hex.len(), 128);
        let mut bytes = [0u8; 64];
        for (byte, i) in bytes.iter_mut().zip((0..hex.len()).step_by(2)) {
            // The hex constants in these tests are well-formed, so `unwrap` does not panic.
            *byte = u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        }
        bytes
    }

    /// Returns leaf `index` of the trees in these tests: `index % 41` bytes, each equal to `index % 251`.
    fn sample_leaf(index: usize) -> Vec<u8> {
        vec![(index % 251).to_le_bytes()[0]; index % 41]
    }

    /// Returns the first `num_leaves` leaves of the trees in these tests.
    fn sample_leaves(num_leaves: usize) -> Vec<Vec<u8>> {
        (0..num_leaves).map(sample_leaf).collect()
    }

    /// Returns the hash of each of the given leaves.
    fn hash_sample_leaves(leaves: &[Vec<u8>]) -> Result<Vec<[u8; 64]>> {
        leaves.iter().map(|leaf| hash_leaf(PERSONALIZATION, leaf)).collect()
    }

    /// Returns `hash` with its lowest bit flipped.
    fn flip(hash: &[u8; 64]) -> [u8; 64] {
        let mut flipped = *hash;
        flipped[0] ^= 1;
        flipped
    }

    /// Returns the root that `MerkleTree::new` computes for a tree of the given depth, or `None` where it
    /// returns an error.
    ///
    /// This follows `MerkleTree::new` step by step, with the same array of nodes and the same indices. It takes
    /// the leaf hashes in place of the leaf hasher, `hash_children` in place of the path hasher, and `zero` in
    /// place of the zero field element.
    fn reference_root<T: Copy>(
        depth: u8,
        leaf_hashes: &[T],
        zero: T,
        hash_children: impl Fn(&T, &T) -> T,
    ) -> Option<T> {
        if depth == 0 || depth > 64 {
            return None;
        }
        let num_leaves = leaf_hashes.len();
        let max_leaves = num_leaves.checked_next_power_of_two()?;
        let num_nodes = max_leaves - 1;
        let tree_size = max_leaves + num_nodes;
        // The logarithm of a `usize` is less than 64, so `unwrap` does not panic.
        let tree_depth = u8::try_from(tree_size.ilog2()).unwrap();
        let padding_depth = depth.checked_sub(tree_depth)?;

        let empty_hash = hash_children(&zero, &zero);
        let minimum_tree_size =
            std::cmp::max(1, num_nodes + num_leaves + if num_leaves > 1 { num_leaves % 2 } else { 0 });
        let mut tree = vec![empty_hash; minimum_tree_size];
        tree[num_nodes..num_nodes + num_leaves].copy_from_slice(leaf_hashes);

        let mut start_index = num_nodes;
        while start_index > 0 {
            let start = (start_index - 1) / 2;
            let end = 2 * start + 1;
            let num_full_nodes = (start..end).take_while(|&i| tree.get(2 * i + 1).is_some()).count();
            for i in start..start + num_full_nodes {
                tree[i] = hash_children(&tree[2 * i + 1], &tree[2 * i + 2]);
            }
            if start + num_full_nodes < end {
                let empty_node_hash = hash_children(&empty_hash, &empty_hash);
                tree[start + num_full_nodes..end].fill(empty_node_hash);
            }
            start_index = start;
        }

        let mut root_hash = tree[0];
        for _ in 0..padding_depth {
            root_hash = hash_children(&root_hash, &empty_hash);
        }
        Some(root_hash)
    }

    /// Checks, for trees of depth `DEPTH`, that `reference_root` is the root of `MerkleTree` with the BHP
    /// hashers, and the root of `Blake2bMerkleTree` with the BLAKE2b hashes.
    fn check_shape<const DEPTH: u8>(leaf_hasher: &LeafHasher, path_hasher: &PathHasher) -> Result<()> {
        for num_leaves in (0..=17).chain([31, 32, 33, 64, 100, 101, 200, 201, 257]) {
            // Check that the reference is faithful to the existing tree.
            let leaves: Vec<_> = (0..num_leaves as u64).map(|index| index.to_bits_le()).collect();
            let leaf_hashes = leaf_hasher.hash_leaves(&leaves)?;
            let expected = reference_root(DEPTH, &leaf_hashes, Field::zero(), |left, right| {
                // The BHP path hasher does not fail on two field elements.
                path_hasher.hash_children(left, right).unwrap()
            });
            let tree =
                MerkleTree::<CurrentEnvironment, LeafHasher, PathHasher, DEPTH>::new(leaf_hasher, path_hasher, &leaves);
            assert_eq!(expected, tree.ok().map(|tree| *tree.root()), "depth {DEPTH}, {num_leaves} leaves");

            // Check that the BLAKE2b tree is the reference with the BLAKE2b hashes.
            let leaves = sample_leaves(num_leaves);
            let leaf_hashes = hash_sample_leaves(&leaves)?;
            let expected =
                reference_root(DEPTH, &leaf_hashes, [0u8; 64], |left, right| hash_node(PERSONALIZATION, left, right));
            // The reference accepts the leaves exactly when they fit in a tree of the depth.
            assert_eq!(expected.is_some(), (num_leaves as u128) <= (1u128 << DEPTH));
            let tree = Blake2bMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves);
            assert_eq!(expected, tree.ok().map(|tree| *tree.root()), "depth {DEPTH}, {num_leaves} leaves");
            let root = Blake2bMerkleTree::<DEPTH>::root_of(PERSONALIZATION, &leaves);
            assert_eq!(expected, root.ok(), "depth {DEPTH}, {num_leaves} leaves");
        }
        Ok(())
    }

    #[test]
    fn test_hash_vectors() -> Result<()> {
        // Computed with Python's `hashlib.blake2b(data, digest_size=64, person=b"blake2b-tree-tst")`.
        assert_eq!(
            hash_node(PERSONALIZATION, &[0u8; 64], &[0u8; 64]),
            decode_hex(
                "c7dd35fcfa3f918b9de92ab38e00a0a55e1fc1751594dd14cdb7881dc0280235\
                 57c3fa117edeaaaca8f1ec0e551529614c1bb8de16f14f27ed315ff41e71599b"
            )
        );
        assert_eq!(
            hash_leaf(PERSONALIZATION, b"")?,
            decode_hex(
                "a2d57fe93b96278481e51f64548ecd12d5acb2a81909c4f1fba9fa0a50521b1e\
                 784173f745dd9c3afd32ef4a7d492fc19ec5e4f9a028216baa3bb9faf72eac49"
            )
        );
        assert_eq!(
            hash_leaf(PERSONALIZATION, &sample_leaf(1))?,
            decode_hex(
                "c33bdde1b77a592ad031f98ee7642196631d15c4a1b6136dc99ce844918ae86c\
                 6bcf0b69baf8f26dcb7b6e2096deb9b12c7ecaea2c198ad9f333e2ff1a8a6c1b"
            )
        );
        let (left, right) =
            (hash_leaf(PERSONALIZATION, &sample_leaf(0))?, hash_leaf(PERSONALIZATION, &sample_leaf(1))?);
        assert_eq!(
            hash_node(PERSONALIZATION, &left, &right),
            decode_hex(
                "2bab6abfba4ea8716ffb36220b3cb6a691046e4fa8ac1cfdc9375fda142fc675\
                 83775eeadcccd964047d0d656580dc4a1c29bb90576e5bb4576bcd8c4399edcc"
            )
        );

        // The hashes depend on the personalization, and the node hash on the order of the children.
        assert_ne!(hash_leaf(b"blake2b-tree-ts2", b"")?, hash_leaf(PERSONALIZATION, b"")?);
        assert_ne!(hash_node(b"blake2b-tree-ts2", &left, &right), hash_node(PERSONALIZATION, &left, &right));
        assert_ne!(hash_node(PERSONALIZATION, &right, &left), hash_node(PERSONALIZATION, &left, &right));
        Ok(())
    }

    #[test]
    fn test_root_vectors() -> Result<()> {
        // Computed with a Python implementation of the rule in the documentation of `Blake2bMerkleTree`.
        let expected_roots = [
            (
                0,
                "b2f301bde4e85369ed89a86224f0eb03082939bcff1a37b1944fa8631fa73d9c\
                 0b52e45c8214c7f92dc66a3823a8568c5d85722ca05e59bd8d6d471312993b36",
            ),
            (
                1,
                "a55b724bed853ee67d0b3a08681f027dd1bf63cbe6f9b485d8ab6c1f7075ee99\
                 679b241cded182b557635b980bdc16816ccdc09eb9976410b1a5950b017c89f9",
            ),
            (
                2,
                "74506b81e83c888b10aadb51303d49840d3566239f096beb19ea96f0d066be2a\
                 f1f7034d658a04bc838892cc6b217d62213640fa264535e5920f69549741da11",
            ),
            (
                3,
                "6d605942a4c3e0fd0b5285c61211dd27f4312eef29bbe695e331ef7148fac88e\
                 05b1e8c41c8675b0ea8eddf5b58a722ef399d9669b4b616dfcb0bb8b715a7389",
            ),
            (
                4,
                "57a77e312f8b3e5f626f0a53df2293f0fc68e60c60ca836fa6e1fc3991d9b520\
                 a7d04b9cdd9d31a4eec27726b18e6170df7ba12167e46cacccfd19c91411db8b",
            ),
            (
                5,
                "e551be200b95eef3abac4dcb1ce11ceec34927ba539b448525e8e8753d8c2fc6\
                 0849b08c3d96cb826c07f6e72673cfbd2c3338c5bbf74beb93c6f5bd732df73b",
            ),
            (
                8,
                "ac063fb69d104c33f8647300dba47f9183b64cc7f757dbe9ffa99b44976cb260\
                 e1a7e2d6b8669c7479ee074edb6c9cfa39741a3eb20bab0946c17fb9bc3d9f68",
            ),
        ];
        for (num_leaves, expected) in expected_roots {
            let leaves = sample_leaves(num_leaves);
            let tree = Blake2bMerkleTree::<3>::new(PERSONALIZATION, &leaves)?;
            assert_eq!(*tree.root(), decode_hex(expected), "{num_leaves} leaves");
            assert_eq!(tree.number_of_leaves(), num_leaves);
            assert_eq!(Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &leaves)?, *tree.root());
        }

        let leaves = sample_leaves(1000);
        let expected = decode_hex(
            "784d0b52a96197f457c5ea9a3376787b03495ef3ab0c8527c8b65ac15deeb15b\
             b612b8cc79902d8c2386c4323c891c9d3227bcc28e1dc39a650e10b4fa4fbe9d",
        );
        assert_eq!(*Blake2bMerkleTree::<20>::new(PERSONALIZATION, &leaves)?.root(), expected);
        assert_eq!(Blake2bMerkleTree::<20>::root_of(PERSONALIZATION, &leaves)?, expected);

        let leaves = sample_leaves(3);
        let expected = decode_hex(
            "f138724c7e682d711940f440b615b2df3fc61dda83887b0ccbeb136761a92e56\
             d4517956f4759c8310b4832d7ba14427a8244b9346177a9c9d423ba1d2366f71",
        );
        assert_eq!(*Blake2bMerkleTree::<64>::new(PERSONALIZATION, &leaves)?.root(), expected);
        assert_eq!(Blake2bMerkleTree::<64>::root_of(PERSONALIZATION, &leaves)?, expected);
        Ok(())
    }

    #[test]
    fn test_path_vector() -> Result<()> {
        // Computed with a Python implementation of the rule in the documentation of `Blake2bMerkleTree`: the
        // path of the last of 5 leaves is the empty hash, then the node over two empty hashes, then the node
        // over the first 4 leaves.
        let leaves = sample_leaves(5);
        let path = Blake2bMerkleTree::<3>::new(PERSONALIZATION, &leaves)?.prove(4, &leaves[4])?;
        assert_eq!(path.leaf_index(), 4);
        assert_eq!(path.siblings(), [
            decode_hex(
                "c7dd35fcfa3f918b9de92ab38e00a0a55e1fc1751594dd14cdb7881dc0280235\
                 57c3fa117edeaaaca8f1ec0e551529614c1bb8de16f14f27ed315ff41e71599b"
            ),
            decode_hex(
                "1fc4171e4fb8c710d6014722a3f9b79fca47610d46636e7a144a4481a9c4a619\
                 e2dacc4e2d2098b8e4294ef01de183c71be975091d18952d3c98b34fea297659"
            ),
            decode_hex(
                "d643c1feade12ff64cf433853ad70e711f474335945fbd9b9bd0590811d0e8e9\
                 c10a2238ae64460d8bb078c93af21f6d2bb8b2657e81790d8e9dcdbf32b608cc"
            ),
        ]);
        Ok(())
    }

    #[test]
    fn test_shape_matches_merkle_tree() -> Result<()> {
        let leaf_hasher = LeafHasher::setup("AleoMerkleTreeTest0")?;
        let path_hasher = PathHasher::setup("AleoMerkleTreeTest1")?;

        check_shape::<1>(&leaf_hasher, &path_hasher)?;
        check_shape::<2>(&leaf_hasher, &path_hasher)?;
        check_shape::<3>(&leaf_hasher, &path_hasher)?;
        check_shape::<5>(&leaf_hasher, &path_hasher)?;
        check_shape::<16>(&leaf_hasher, &path_hasher)?;
        check_shape::<20>(&leaf_hasher, &path_hasher)?;
        check_shape::<32>(&leaf_hasher, &path_hasher)?;
        Ok(())
    }

    #[test]
    fn test_depth_bounds_match_merkle_tree() -> Result<()> {
        let leaf_hasher = LeafHasher::setup("AleoMerkleTreeTest0")?;
        let path_hasher = PathHasher::setup("AleoMerkleTreeTest1")?;

        /// Returns the error of `MerkleTree::new` and of `Blake2bMerkleTree::new` at depth `DEPTH`.
        fn errors<const DEPTH: u8>(leaf_hasher: &LeafHasher, path_hasher: &PathHasher) -> [Option<String>; 3] {
            let leaves: [Vec<bool>; 0] = [];
            let existing =
                MerkleTree::<CurrentEnvironment, LeafHasher, PathHasher, DEPTH>::new(leaf_hasher, path_hasher, &leaves);
            let leaves: [Vec<u8>; 0] = [];
            let tree = Blake2bMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves);
            let root = Blake2bMerkleTree::<DEPTH>::root_of(PERSONALIZATION, &leaves);
            [
                existing.err().map(|error| error.to_string()),
                tree.err().map(|error| error.to_string()),
                root.err().map(|error| error.to_string()),
            ]
        }

        // Both trees reject depth 0 and depth 65, with the same error, and accept depth 1 and depth 64.
        let too_small = Some("Merkle tree depth must be greater than 0".to_string());
        let too_large = Some("Merkle tree depth must be less than or equal to 64".to_string());
        assert_eq!(errors::<0>(&leaf_hasher, &path_hasher), [too_small.clone(), too_small.clone(), too_small]);
        assert_eq!(errors::<1>(&leaf_hasher, &path_hasher), [None, None, None]);
        assert_eq!(errors::<64>(&leaf_hasher, &path_hasher), [None, None, None]);
        assert_eq!(errors::<65>(&leaf_hasher, &path_hasher), [too_large.clone(), too_large.clone(), too_large]);
        assert_eq!(errors::<255>(&leaf_hasher, &path_hasher)[1..], errors::<65>(&leaf_hasher, &path_hasher)[1..]);

        // A path has the same bounds on the depth.
        assert!(Blake2bMerklePath::<0>::try_from((0, vec![])).is_err());
        assert!(Blake2bMerklePath::<64>::try_from((u64::MAX, vec![[0u8; 64]; 64])).is_ok());
        assert!(Blake2bMerklePath::<65>::try_from((0, vec![[0u8; 64]; 65])).is_err());

        // The depth-64 tree has the shape of the existing tree too.
        check_shape::<64>(&leaf_hasher, &path_hasher)
    }

    #[test]
    fn test_capacity() -> Result<()> {
        // A tree of depth 3 holds 8 leaves, and rejects 9.
        let leaves = sample_leaves(9);
        assert_eq!(Blake2bMerkleTree::<3>::new(PERSONALIZATION, &leaves[..8])?.number_of_leaves(), 8);
        assert!(Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &leaves[..8]).is_ok());
        assert!(Blake2bMerkleTree::<3>::new(PERSONALIZATION, &leaves).is_err());
        assert!(Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &leaves).is_err());

        // A tree of depth 1 holds 2 leaves, and rejects 3.
        assert!(Blake2bMerkleTree::<1>::new(PERSONALIZATION, &leaves[..2]).is_ok());
        assert!(Blake2bMerkleTree::<1>::new(PERSONALIZATION, &leaves[..3]).is_err());
        assert!(Blake2bMerkleTree::<1>::root_of(PERSONALIZATION, &leaves[..3]).is_err());
        Ok(())
    }

    #[test]
    fn test_leaf_types() -> Result<()> {
        // The root depends on the bytes of the leaves, and not on the type that holds them.
        let vectors = sample_leaves(4);
        let slices: Vec<&[u8]> = vectors.iter().map(Vec::as_slice).collect();
        let expected = Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &vectors)?;
        assert_eq!(Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &slices)?, expected);

        let arrays = [[7u8; 64], [8u8; 64]];
        let vectors = arrays.map(|array| array.to_vec());
        assert_eq!(
            Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &arrays)?,
            Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &vectors)?
        );
        Ok(())
    }

    /// Checks every path of the trees of depth `DEPTH` with 1 to `max_leaves` leaves.
    fn check_prove_and_verify<const DEPTH: u8>(max_leaves: usize) -> Result<()> {
        for num_leaves in 1..=max_leaves {
            let leaves = sample_leaves(num_leaves);
            let tree = Blake2bMerkleTree::<DEPTH>::new(PERSONALIZATION, &leaves)?;
            let root = tree.root();

            for (leaf_index, leaf) in leaves.iter().enumerate() {
                let path = tree.prove(leaf_index, leaf)?;
                assert_eq!(path.leaf_index(), leaf_index as u64);
                assert_eq!(path.siblings().len(), DEPTH as usize);
                assert!(path.verify(PERSONALIZATION, root, leaf), "{num_leaves} leaves, leaf {leaf_index}");

                // The path fails for a different leaf, root, or personalization.
                let mut different_leaf = leaf.clone();
                different_leaf.push(0);
                assert!(!path.verify(PERSONALIZATION, root, &different_leaf));
                assert!(!path.verify(PERSONALIZATION, root, &sample_leaf(leaf_index + 1)));
                assert!(!path.verify(PERSONALIZATION, &flip(root), leaf));
                assert!(!path.verify(PERSONALIZATION, &[0u8; 64], leaf));
                assert!(!path.verify(b"blake2b-tree-ts2", root, leaf));

                // The path fails for each different leaf index: each index of a shallow tree, and each index
                // that differs in one bit.
                let index = path.leaf_index();
                let different_indices = (0..1u64 << DEPTH.min(6)).chain((0..DEPTH).map(|bit| index ^ (1 << bit)));
                for different_index in different_indices.filter(|different_index| *different_index != index) {
                    let different = Blake2bMerklePath::<DEPTH>::try_from((different_index, path.siblings().to_vec()))?;
                    assert!(!different.verify(PERSONALIZATION, root, leaf));
                }

                // The path fails with a change to any one sibling.
                for height in 0..DEPTH as usize {
                    let mut siblings = path.siblings().to_vec();
                    siblings[height] = flip(&siblings[height]);
                    let different = Blake2bMerklePath::<DEPTH>::try_from((path.leaf_index(), siblings))?;
                    assert!(!different.verify(PERSONALIZATION, root, leaf));
                }

                // The tree rejects a leaf that is not the one at the index.
                assert!(tree.prove(leaf_index, &different_leaf).is_err());
            }

            // The tree rejects an index that is not the index of a leaf.
            assert!(tree.prove(num_leaves, &leaves[0]).is_err());
            assert!(tree.prove(usize::MAX, &leaves[0]).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_prove_and_verify() -> Result<()> {
        // Depth 3 has a tree that is full, with 8 leaves.
        check_prove_and_verify::<3>(8)?;
        check_prove_and_verify::<4>(9)?;
        check_prove_and_verify::<20>(9)?;
        check_prove_and_verify::<64>(9)
    }

    #[test]
    fn test_path_bounds() -> Result<()> {
        let leaves = sample_leaves(3);
        let tree = Blake2bMerkleTree::<3>::new(PERSONALIZATION, &leaves)?;
        let path = tree.prove(2, &leaves[2])?;
        assert!(path.verify(PERSONALIZATION, tree.root(), &leaves[2]));

        // A path rejects a leaf index that is not in a tree of its depth, and a number of siblings that is not
        // its depth.
        let siblings = path.siblings().to_vec();
        assert!(Blake2bMerklePath::<3>::try_from((7, siblings.clone())).is_ok());
        assert!(Blake2bMerklePath::<3>::try_from((8, siblings.clone())).is_err());
        assert!(Blake2bMerklePath::<3>::try_from((2, siblings[..2].to_vec())).is_err());
        assert!(Blake2bMerklePath::<3>::try_from((2, [siblings.clone(), siblings.clone()].concat())).is_err());

        // A path that holds either of those does not verify. The index 10 has the low 3 bits of the index 2.
        let out_of_bounds = Blake2bMerklePath::<3> { leaf_index: 10, siblings: siblings.clone() };
        assert!(!out_of_bounds.verify(PERSONALIZATION, tree.root(), &leaves[2]));
        let mut too_long = siblings.clone();
        too_long.push([0u8; 64]);
        let too_long = Blake2bMerklePath::<3> { leaf_index: 2, siblings: too_long };
        assert!(!too_long.verify(PERSONALIZATION, tree.root(), &leaves[2]));

        // The first 2 siblings of the path lead to the root of the tree of depth 2 over the same leaves.
        let shallow_root = Blake2bMerkleTree::<2>::root_of(PERSONALIZATION, &leaves)?;
        let too_short = Blake2bMerklePath::<3> { leaf_index: 2, siblings: siblings[..2].to_vec() };
        assert!(!too_short.verify(PERSONALIZATION, &shallow_root, &leaves[2]));
        assert!(Blake2bMerklePath::<2>::try_from((2, siblings[..2].to_vec()))?.verify(
            PERSONALIZATION,
            &shallow_root,
            &leaves[2]
        ));
        Ok(())
    }

    #[test]
    fn test_leaf_and_node_domains() -> Result<()> {
        let leaves = sample_leaves(2);
        let (left, right) = (hash_leaf(PERSONALIZATION, &leaves[0])?, hash_leaf(PERSONALIZATION, &leaves[1])?);
        let node = hash_node(PERSONALIZATION, &left, &right);

        // A leaf that is the two children of a node does not hash to the node.
        let concatenation = [left, right].concat();
        assert_ne!(hash_leaf(PERSONALIZATION, &concatenation)?, node);
        // The root over that one leaf is not the root over the two leaves, at the same depth or one level up.
        let two_leaf_root = Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &leaves)?;
        assert_ne!(Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &[&concatenation])?, two_leaf_root);
        assert_ne!(Blake2bMerkleTree::<2>::root_of(PERSONALIZATION, &[&concatenation])?, two_leaf_root);

        // A 64-byte leaf that is a node hash is hashed as a leaf: the tree of depth 2 over that leaf does not
        // have the root of the tree of depth 3 over the two leaves, whose first level above the leaves is that
        // node hash.
        assert_ne!(hash_leaf(PERSONALIZATION, &node)?, node);
        assert_ne!(Blake2bMerkleTree::<2>::root_of(PERSONALIZATION, &[node])?, two_leaf_root);
        assert_eq!(
            Blake2bMerkleTree::<2>::root_of(PERSONALIZATION, &[node])?,
            reference_root(2, &[hash_leaf(PERSONALIZATION, &node)?], [0u8; 64], |left, right| {
                hash_node(PERSONALIZATION, left, right)
            })
            // The reference accepts one leaf at depth 2.
            .unwrap()
        );

        // A path of the two-leaf tree, cut below its node, does not prove that node hash as a leaf.
        let path = Blake2bMerkleTree::<3>::new(PERSONALIZATION, &leaves)?.prove(0, &leaves[0])?;
        let cut = Blake2bMerklePath::<2>::try_from((0, path.siblings()[1..].to_vec()))?;
        assert!(!cut.verify(PERSONALIZATION, &two_leaf_root, &node));

        // The empty hash is not the hash of an empty leaf, and a tree without leaves does not have the root of a
        // tree with an empty leaf.
        assert_ne!(hash_leaf(PERSONALIZATION, b"")?, hash_node(PERSONALIZATION, &[0u8; 64], &[0u8; 64]));
        let no_leaves: [&[u8]; 0] = [];
        assert_ne!(
            Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &no_leaves)?,
            Blake2bMerkleTree::<3>::root_of(PERSONALIZATION, &[b""])?
        );
        Ok(())
    }
}
