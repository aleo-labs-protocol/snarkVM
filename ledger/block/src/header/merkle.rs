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

use super::*;

impl<N: Network> Header<N> {
    /// Returns the block header root. Returns an error for a version 2 header.
    pub fn to_root(&self) -> Result<Field<N>> {
        Ok(*self.to_tree()?.root())
    }

    /// Returns the Merkle path for the Merkle tree of the block header. Returns an error for a version 2 header.
    pub fn to_path(&self, leaf: &HeaderLeaf<N>) -> Result<HeaderPath<N>> {
        // Compute the Merkle path.
        self.to_tree()?.prove(leaf.index() as usize, &leaf.to_bits_le())
    }

    /// Returns the Merkle leaf for the given ID in the header. Returns an error for a version 2 header.
    pub fn to_leaf(&self, id: &Field<N>) -> Result<HeaderLeaf<N>> {
        let HeaderRoots::V1 { transactions_root, finalize_root, ratifications_root, solutions_root, subdag_root } =
            &self.roots
        else {
            bail!("A version {} block header has no Merkle leaves", self.version());
        };

        // If the ID is the previous state root, return the 0th leaf.
        if id == &*self.previous_state_root {
            Ok(HeaderLeaf::<N>::new(0, *self.previous_state_root))
        }
        // If the ID is the transactions root, return the 1st leaf.
        else if id == transactions_root {
            Ok(HeaderLeaf::<N>::new(1, *transactions_root))
        }
        // If the ID is the finalize root, return the 2nd leaf.
        else if id == finalize_root {
            Ok(HeaderLeaf::<N>::new(2, *finalize_root))
        }
        // If the ID is the ratifications root, return the 3rd leaf.
        else if id == ratifications_root {
            Ok(HeaderLeaf::<N>::new(3, *ratifications_root))
        }
        // If the ID is the solutions root, return the 4th leaf.
        else if id == solutions_root {
            Ok(HeaderLeaf::<N>::new(4, *solutions_root))
        }
        // If the ID is the subdag root, return the 5th leaf
        else if id == subdag_root {
            Ok(HeaderLeaf::<N>::new(5, *subdag_root))
        }
        // If the ID is the metadata hash, then return the 7th leaf.
        else if id == &self.metadata.to_hash()? {
            Ok(HeaderLeaf::<N>::new(7, *id))
        }
        // Otherwise, bail.
        else {
            bail!("Non-existent block header leaf ID: {id}")
        }
    }

    /// Returns an instance of the Merkle tree for the block header. Returns an error for a version 2 header.
    pub fn to_tree(&self) -> Result<HeaderTree<N>> {
        let HeaderRoots::V1 { transactions_root, .. } = self.roots else {
            bail!("A version {} block header has no Merkle tree", self.version());
        };
        self.to_inclusion_tree(transactions_root)
    }
}

impl<N: Network> Header<N> {
    /// The index of the leaf of the header tree that holds the transactions inclusion root.
    const TRANSACTIONS_LEAF_INDEX: u8 = 1;

    /// Returns the inclusion header root: the root of [`Self::to_inclusion_tree`], which is the header's node on a
    /// record's state path.
    ///
    /// For a version 1 header, this is [`Self::to_root`].
    pub fn to_inclusion_root(&self, transactions_inclusion_root: Field<N>) -> Result<Field<N>> {
        Ok(*self.to_inclusion_tree(transactions_inclusion_root)?.root())
    }

    /// Returns the Merkle path for the leaf of [`Self::to_inclusion_leaf`] in [`Self::to_inclusion_tree`].
    pub fn to_inclusion_path(&self, transactions_inclusion_root: Field<N>) -> Result<HeaderPath<N>> {
        let leaf = self.to_inclusion_leaf(transactions_inclusion_root)?;
        // Compute the Merkle path.
        self.to_inclusion_tree(transactions_inclusion_root)?.prove(leaf.index() as usize, &leaf.to_bits_le())
    }

    /// Returns the leaf of [`Self::to_inclusion_tree`] that holds the transactions inclusion root.
    ///
    /// Returns an error for a version 1 header that holds another transactions root.
    pub fn to_inclusion_leaf(&self, transactions_inclusion_root: Field<N>) -> Result<HeaderLeaf<N>> {
        let leaf_ids = self.inclusion_leaf_ids(transactions_inclusion_root)?;
        Ok(HeaderLeaf::<N>::new(Self::TRANSACTIONS_LEAF_INDEX, leaf_ids[Self::TRANSACTIONS_LEAF_INDEX as usize]))
    }

    /// Returns the inclusion header tree: the BHP Merkle tree of depth `HEADER_DEPTH` whose leaf at each index is
    /// the `HeaderLeaf` of that index.
    ///
    /// For a version 2 header, leaf 0 holds the previous state root, leaf 1 holds `transactions_inclusion_root`,
    /// leaves 2 to 6 hold zero, and leaf 7 holds the metadata hash. `transactions_inclusion_root` is the root of
    /// the BHP Merkle tree of the inclusion roots of the transactions in the block, which
    /// `Transactions::to_transactions_root` returns.
    ///
    /// For a version 1 header, this is [`Self::to_tree`]. It returns an error if `transactions_inclusion_root` is
    /// not the transactions root in the header.
    pub fn to_inclusion_tree(&self, transactions_inclusion_root: Field<N>) -> Result<HeaderTree<N>> {
        // Retrieve the IDs of the leaves.
        let leaf_ids = self.inclusion_leaf_ids(transactions_inclusion_root)?;

        // Determine the number of leaves.
        let num_leaves = usize::pow(2, HEADER_DEPTH as u32);

        // Construct the Merkle leaves. The state path verifiers check the index that the opened leaf encodes, and
        // not the position of that leaf in the tree, so each leaf must encode its own index.
        let mut leaves: Vec<Vec<bool>> = Vec::with_capacity(num_leaves);
        for (index, id) in leaf_ids.into_iter().enumerate() {
            leaves.push(HeaderLeaf::<N>::new(u8::try_from(index)?, id).to_bits_le());
        }

        // Ensure the correct number of leaves are allocated.
        ensure!(num_leaves == leaves.len(), "Incorrect number of leaves in the Merkle tree for the block header");

        // Compute the Merkle tree.
        N::merkle_tree_bhp::<HEADER_DEPTH>(&leaves)
    }

    /// Returns the IDs of the leaves of the inclusion header tree, in the order of their indices.
    ///
    /// The record inclusion circuit opens the leaf at `TRANSACTIONS_LEAF_INDEX` only. The other leaves reach it as
    /// sibling hashes on the header path.
    fn inclusion_leaf_ids(&self, transactions_inclusion_root: Field<N>) -> Result<[Field<N>; 8]> {
        match self.roots {
            HeaderRoots::V1 { transactions_root, finalize_root, ratifications_root, solutions_root, subdag_root } => {
                ensure!(
                    transactions_inclusion_root == transactions_root,
                    "The transactions inclusion root is not the transactions root in the version 1 block header"
                );
                Ok([
                    *self.previous_state_root,
                    transactions_root,
                    finalize_root,
                    ratifications_root,
                    solutions_root,
                    subdag_root,
                    Field::zero(),
                    self.metadata.to_hash()?,
                ])
            }
            // A version 2 header holds its roots as digests, which are not leaves of this tree.
            HeaderRoots::V2 { .. } => Ok([
                *self.previous_state_root,
                transactions_inclusion_root,
                Field::zero(),
                Field::zero(),
                Field::zero(),
                Field::zero(),
                Field::zero(),
                self.metadata.to_hash()?,
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    const ITERATIONS: u64 = 1_000;

    fn check_path<N: Network>(header_path: HeaderPath<N>, root: Field<N>, leaf: &HeaderLeaf<N>) -> Result<()> {
        // Ensure that the path is valid for the corresponding root and leaf.
        assert!(N::verify_merkle_path_bhp(&header_path, &root, &leaf.to_bits_le()));

        // Check serialization.
        let expected_bytes = header_path.to_bytes_le()?;
        assert_eq!(header_path, HeaderPath::<N>::read_le(&expected_bytes[..])?);
        assert!(HeaderPath::<N>::read_le(&expected_bytes[1..]).is_err());
        Ok(())
    }

    #[test]
    fn test_pinned_v1_root() -> Result<()> {
        use crate::header::test_helpers::{PINNED_V1_HEADER_ROOT, pinned_v1_header};

        assert_eq!(PINNED_V1_HEADER_ROOT, pinned_v1_header().to_root()?.to_string());
        Ok(())
    }

    #[test]
    fn test_merkle() -> Result<()> {
        let rng = &mut TestRng::default();

        for _ in 0..ITERATIONS {
            let coinbase_target = u64::rand(rng);
            let proof_target = rng.random_range(0..coinbase_target);

            let header = Header::<CurrentNetwork>::from(
                Into::<<CurrentNetwork as Network>::StateRoot>::into(Field::rand(rng)),
                Field::rand(rng),
                Field::rand(rng),
                Field::rand(rng),
                Field::rand(rng),
                Field::rand(rng),
                Metadata::new(
                    CurrentNetwork::ID,
                    u64::rand(rng),
                    u32::rand(rng),
                    u128::rand(rng),
                    u128::rand(rng),
                    coinbase_target,
                    proof_target,
                    u64::rand(rng),
                    rng.random_range(0..i64::MAX),
                    rng.random_range(0..i64::MAX),
                )
                .with_context(|| "Failed to generate block metadata")?,
            )
            .with_context(|| "Failed to create block header")?;

            // Compute the header root.
            let root = header.to_root()?;

            // Check the 0th leaf.
            let leaf = header.to_leaf(&*header.previous_state_root())?;
            assert_eq!(leaf.index(), 0);
            check_path(header.to_path(&leaf)?, root, &leaf)?;

            // Check the 1st leaf.
            let leaf = header.to_leaf(&header.transactions_root().to_legacy_field()?)?;
            assert_eq!(leaf.index(), 1);
            check_path(header.to_path(&leaf)?, root, &leaf)?;

            // Check the 2nd leaf.
            let leaf = header.to_leaf(&header.finalize_root().to_legacy_field()?)?;
            assert_eq!(leaf.index(), 2);
            check_path(header.to_path(&leaf)?, root, &leaf)?;

            // Check the 3rd leaf.
            let leaf = header.to_leaf(&header.ratifications_root().to_legacy_field()?)?;
            assert_eq!(leaf.index(), 3);
            check_path(header.to_path(&leaf)?, root, &leaf)?;

            // Check the 4th leaf.
            let leaf = header.to_leaf(&header.solutions_root().to_legacy_field()?)?;
            assert_eq!(leaf.index(), 4);
            check_path(header.to_path(&leaf)?, root, &leaf)?;

            // Check the 5th leaf.
            let leaf = header.to_leaf(&header.subdag_root().to_legacy_field()?)?;
            assert_eq!(leaf.index(), 5);
            check_path(header.to_path(&leaf)?, root, &leaf)?;

            // Check the 7th leaf.
            let leaf = header.to_leaf(&CurrentNetwork::hash_bhp1024(&header.metadata().to_bits_le())?)?;
            assert_eq!(leaf.index(), 7);
            check_path(header.to_path(&leaf)?, root, &leaf)?;
        }

        Ok(())
    }

    /// The inclusion header root of [`pinned_v2_header`] with the transactions inclusion root `1234567890field`.
    ///
    /// [`pinned_v2_header`]: crate::header::test_helpers::pinned_v2_header
    const PINNED_V2_INCLUSION_HEADER_ROOT: &str =
        "8405920953465218856499684057280991587901376333187059819819940509664463325701field";

    /// Returns the root of the BHP Merkle tree for the block header whose leaf at each index holds the ID at
    /// that index.
    fn expected_root(leaf_ids: [Field<CurrentNetwork>; 8]) -> Result<Field<CurrentNetwork>> {
        let mut leaves = Vec::with_capacity(leaf_ids.len());
        for (index, id) in leaf_ids.into_iter().enumerate() {
            leaves.push(HeaderLeaf::<CurrentNetwork>::new(u8::try_from(index)?, id).to_bits_le());
        }
        Ok(*CurrentNetwork::merkle_tree_bhp::<HEADER_DEPTH>(&leaves)?.root())
    }

    #[test]
    fn test_inclusion_tree_of_version_1_is_the_header_tree() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, sample_block_header, sample_block_header_v1};

        let rng = &mut TestRng::default();

        let headers = [
            pinned_v1_header(),
            sample_block_header(rng),
            sample_block_header_v1(rng),
            sample_block_header_v1(rng),
            sample_block_header_v1(rng),
        ];
        for header in headers {
            assert_eq!(header.version(), 1);
            let transactions_root = header.transactions_root().to_legacy_field()?;

            // The inclusion header tree is the header tree.
            let root = header.to_root()?;
            let leaf = header.to_leaf(&transactions_root)?;
            assert_eq!(leaf, HeaderLeaf::new(1, transactions_root));
            assert_eq!(header.to_inclusion_root(transactions_root)?, root);
            assert_eq!(header.to_inclusion_tree(transactions_root)?.root(), header.to_tree()?.root());
            assert_eq!(header.to_inclusion_leaf(transactions_root)?, leaf);
            assert_eq!(header.to_inclusion_path(transactions_root)?, header.to_path(&leaf)?);

            // Another transactions inclusion root is rejected.
            for other in [Field::zero(), transactions_root + Field::one(), Field::rand(rng)] {
                let message =
                    "The transactions inclusion root is not the transactions root in the version 1 block header";
                assert_eq!(header.to_inclusion_root(other).unwrap_err().to_string(), message);
                assert_eq!(
                    header.to_inclusion_tree(other).err().map(|error| error.to_string()).as_deref(),
                    Some(message)
                );
                assert_eq!(header.to_inclusion_leaf(other).unwrap_err().to_string(), message);
                assert_eq!(header.to_inclusion_path(other).unwrap_err().to_string(), message);
            }
        }
        Ok(())
    }

    #[test]
    fn test_pinned_v2_inclusion_root() -> Result<()> {
        use crate::header::test_helpers::{PINNED_V1_HEADER_ROOT, pinned_v2_header};

        let root = pinned_v2_header().to_inclusion_root(Field::from_u64(1234567890))?.to_string();
        assert_eq!(root, PINNED_V2_INCLUSION_HEADER_ROOT);
        // The version 1 header with the same previous state root and metadata has another root.
        assert_ne!(root, PINNED_V1_HEADER_ROOT);
        Ok(())
    }

    #[test]
    fn test_inclusion_tree_of_version_2() -> Result<()> {
        use crate::header::test_helpers::{pinned_v2_header, sample_block_header_v2};

        let rng = &mut TestRng::default();

        let zero = Field::<CurrentNetwork>::zero();
        for header in [pinned_v2_header(), sample_block_header_v2(rng), sample_block_header_v2(rng)] {
            assert_eq!(header.version(), 2);
            let previous_state_root = *header.previous_state_root();
            let metadata_hash = header.metadata().to_hash()?;

            let mut roots = Vec::new();
            for transactions_inclusion_root in [zero, Field::one(), Field::rand(rng), Field::rand(rng)] {
                // The tree holds the previous state root, the transactions inclusion root, five zeros, and the
                // metadata hash.
                let root = header.to_inclusion_root(transactions_inclusion_root)?;
                let leaf_ids =
                    [previous_state_root, transactions_inclusion_root, zero, zero, zero, zero, zero, metadata_hash];
                assert_eq!(root, expected_root(leaf_ids)?);
                assert_eq!(*header.to_inclusion_tree(transactions_inclusion_root)?.root(), root);

                // The leaf at index 1 holds the transactions inclusion root, and has a path to the root.
                let leaf = header.to_inclusion_leaf(transactions_inclusion_root)?;
                assert_eq!(leaf, HeaderLeaf::new(1, transactions_inclusion_root));
                let path = header.to_inclusion_path(transactions_inclusion_root)?;
                assert_eq!(*path.leaf_index(), 1);
                check_path(path, root, &leaf)?;

                // The functions of a header tree return an error.
                assert!(header.to_root().is_err());
                assert!(header.to_path(&leaf).is_err());
                roots.push(root);
            }
            // Each transactions inclusion root gives another root.
            for (i, root) in roots.iter().enumerate() {
                assert!(!roots[i + 1..].contains(root), "root {i} is not unique");
            }

            // The root binds the previous state root and the metadata.
            let transactions_inclusion_root = Field::rand(rng);
            let root = header.to_inclusion_root(transactions_inclusion_root)?;
            let HeaderRoots::V2 {
                transactions_root,
                finalize_root,
                ratifications_root,
                solutions_root,
                subdag_root,
                commitments_root,
            } = header.roots
            else {
                bail!("Expected a version 2 header");
            };
            let with =
                |previous_state_root: Field<CurrentNetwork>, metadata, roots: [[u8; 64]; 5], commitments_root| {
                    Header::<CurrentNetwork>::from_digest_roots(
                        previous_state_root.into(),
                        roots[0],
                        roots[1],
                        roots[2],
                        roots[3],
                        roots[4],
                        commitments_root,
                        metadata,
                    )?
                    .to_inclusion_root(transactions_inclusion_root)
                };
            let roots = [transactions_root, finalize_root, ratifications_root, solutions_root, subdag_root];
            let metadata = *header.metadata();
            assert_eq!(with(previous_state_root, metadata, roots, commitments_root)?, root);
            assert_ne!(with(previous_state_root + Field::one(), metadata, roots, commitments_root)?, root);
            let other_metadata = Metadata::new(
                metadata.network(),
                metadata.round() + 1,
                metadata.height(),
                metadata.cumulative_weight(),
                metadata.cumulative_proof_target(),
                metadata.coinbase_target(),
                metadata.proof_target(),
                metadata.last_coinbase_target(),
                metadata.last_coinbase_timestamp(),
                metadata.timestamp(),
            )?;
            assert_ne!(with(previous_state_root, other_metadata, roots, commitments_root)?, root);

            // The root does not depend on the digest roots or on the commitments root.
            for i in 0..roots.len() {
                let mut other_roots = roots;
                other_roots[i][0] ^= 1;
                assert_eq!(with(previous_state_root, metadata, other_roots, commitments_root)?, root);
            }
            let mut other_commitments_root = commitments_root;
            other_commitments_root[0] ^= 1;
            assert_eq!(with(previous_state_root, metadata, roots, other_commitments_root)?, root);
        }
        Ok(())
    }

    #[test]
    fn test_version_2_has_no_merkle_tree() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, pinned_v2_header, sample_block_header_v2};

        let rng = &mut TestRng::default();

        // A leaf and an ID of a version 1 header with the same previous state root and metadata.
        let header_v1 = pinned_v1_header();
        let leaf = header_v1.to_leaf(&*header_v1.previous_state_root())?;
        let metadata_hash = header_v1.metadata().to_hash()?;
        assert!(header_v1.to_path(&leaf).is_ok());

        for header in [pinned_v2_header(), sample_block_header_v2(rng)] {
            let error = header.to_root().unwrap_err();
            assert_eq!(error.to_string(), "A version 2 block header has no Merkle tree");
            assert!(header.to_tree().is_err());
            assert!(header.to_path(&leaf).is_err());
            assert!(header.to_leaf(&*header.previous_state_root()).is_err());
            assert!(header.to_leaf(&metadata_hash).is_err());
            assert!(header.to_leaf(&Field::zero()).is_err());
        }
        Ok(())
    }
}
