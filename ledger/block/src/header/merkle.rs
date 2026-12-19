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
        let HeaderRoots::V1 { transactions_root, finalize_root, ratifications_root, solutions_root, subdag_root } =
            self.roots
        else {
            bail!("A version {} block header has no Merkle tree", self.version());
        };

        // Determine the number of leaves.
        let num_leaves = usize::pow(2, HEADER_DEPTH as u32);

        // Construct the Merkle leaves.
        let mut leaves: Vec<Vec<bool>> = Vec::with_capacity(num_leaves);
        leaves.push(HeaderLeaf::<N>::new(0, *self.previous_state_root).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(1, transactions_root).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(2, finalize_root).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(3, ratifications_root).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(4, solutions_root).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(5, subdag_root).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(6, Field::zero()).to_bits_le());
        leaves.push(HeaderLeaf::<N>::new(7, self.metadata.to_hash()?).to_bits_le());

        // Ensure the correct number of leaves are allocated.
        ensure!(num_leaves == leaves.len(), "Incorrect number of leaves in the Merkle tree for the block header");

        // Compute the Merkle tree.
        N::merkle_tree_bhp::<HEADER_DEPTH>(&leaves)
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
