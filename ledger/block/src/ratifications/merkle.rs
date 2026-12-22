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

impl<N: Network> Ratifications<N> {
    /// Returns the ratifications root, by computing the root for a Merkle tree of the ratification IDs.
    pub fn to_ratifications_root(&self) -> Result<Field<N>> {
        Ok(*self.to_tree()?.root())
    }

    /// Returns the digest ratifications root: the root of the BLAKE2b Merkle tree of depth `RATIFICATIONS_DEPTH`,
    /// under `RATIFICATIONS_ROOT_PERSONALIZATION`, whose leaves are the bytes of each ratification in order.
    pub fn to_ratifications_digest_root(&self) -> Result<[u8; 64]> {
        // Ensure the number of ratifications is within the allowed range.
        ensure!(
            self.ratifications.len() <= Self::MAX_RATIFICATIONS,
            "Block cannot exceed {} ratifications, found {}",
            Self::MAX_RATIFICATIONS,
            self.ratifications.len()
        );
        // Prepare the leaves.
        let leaves = self.ratifications.values().map(ToBytes::to_bytes_le).collect::<Result<Vec<_>>>()?;
        // Compute the ratifications root.
        Blake2bMerkleTree::<RATIFICATIONS_DEPTH>::root_of(&RATIFICATIONS_ROOT_PERSONALIZATION, &leaves)
    }

    /// Returns the Merkle path for the ratifications leaf.
    pub fn to_path(&self, ratification_id: N::RatificationID) -> Result<RatificationsPath<N>> {
        match self.ratifications.get_index_of(&ratification_id) {
            Some(ratification_index) => self.to_tree()?.prove(ratification_index, &ratification_id.to_bits_le()),
            None => bail!("The ratification '{ratification_id}' is not in the block ratifications"),
        }
    }

    /// The Merkle tree of ratification IDs for the block.
    pub fn to_tree(&self) -> Result<RatificationsTree<N>> {
        Self::ratifications_tree(self.ratifications.keys())
    }

    /// Returns the Merkle tree for the given ratifications.
    fn ratifications_tree<'a>(
        ratifications: impl ExactSizeIterator<Item = &'a N::RatificationID>,
    ) -> Result<RatificationsTree<N>> {
        // Ensure the number of ratifications is within the allowed range.
        ensure!(
            ratifications.len() <= Self::MAX_RATIFICATIONS,
            "Block cannot exceed {} ratifications, found {}",
            Self::MAX_RATIFICATIONS,
            ratifications.len()
        );
        // Prepare the leaves.
        let leaves = ratifications.map(|id| id.to_bits_le());
        // Compute the ratifications tree.
        N::merkle_tree_bhp::<RATIFICATIONS_DEPTH>(&leaves.collect::<Vec<_>>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_ratifications_depth() {
        // Ensure the log2 relationship between depth and the maximum number of ratifications.
        assert_eq!(2usize.pow(RATIFICATIONS_DEPTH as u32), Ratifications::<CurrentNetwork>::MAX_RATIFICATIONS);
    }

    /// The digest ratifications root of a block without ratifications, encoded as hex.
    const PINNED_EMPTY_RATIFICATIONS_DIGEST_ROOT_HEX: &str = "a771ec2ae40aee306bb4c8594863e11ad4eec4dad8575c4a84e5b0af35863dcfeae4d4b612cc5cb77a6f8261e294cf9383c0bd43f9e298e0254298fcbe037454";

    /// The digest ratifications root of the mainnet genesis block, encoded as hex.
    const PINNED_GENESIS_RATIFICATIONS_DIGEST_ROOT_HEX: &str = "e78246a03c175805f69028b4727c7b098e4ae3b0270aa9d42d470a8d78e470d6cafab39a9e7fb97728d95323c6bfc41bad6f646b6f69d871eeeed31236cf9400";

    /// Returns the digest ratifications root of the given ratifications in order.
    fn digest_root_of(ratifications: &[&Ratify<CurrentNetwork>]) -> Result<[u8; 64]> {
        Ratifications::try_from_iter(ratifications.iter().map(|ratification| (*ratification).clone()))?
            .to_ratifications_digest_root()
    }

    #[test]
    fn test_ratifications_digest_root_is_the_root_of_the_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        let ratifications = crate::ratifications::test_helpers::sample_block_ratifications(rng);
        assert_eq!(ratifications.len(), 3);
        assert_eq!(RATIFICATIONS_DEPTH, 16);

        // Each leaf is the bytes of a ratification.
        let leaves = ratifications.iter().map(ToBytes::to_bytes_le).collect::<Result<Vec<_>>>()?;
        let expected = Blake2bMerkleTree::<RATIFICATIONS_DEPTH>::root_of(b"AleoRatifyRoot00", &leaves)?;
        assert_eq!(ratifications.to_ratifications_digest_root()?, expected);
        Ok(())
    }

    #[test]
    fn test_ratifications_digest_root_binds_each_ratification() -> Result<()> {
        let rng = &mut TestRng::default();

        let ratifications = crate::ratify::test_helpers::sample_ratifications(rng);
        let [genesis, block_reward, puzzle_reward] = &ratifications[..] else { bail!("Expected three ratifications") };
        let Ratify::BlockReward(amount) = block_reward else { bail!("Expected a block reward") };
        let other_block_reward = Ratify::BlockReward(amount.wrapping_add(1));
        // The same amount, as the other kind of reward.
        let as_puzzle_reward = Ratify::PuzzleReward(*amount);

        let roots = [
            digest_root_of(&[genesis, block_reward, puzzle_reward])?,
            // A ratification changes.
            digest_root_of(&[genesis, &other_block_reward, puzzle_reward])?,
            digest_root_of(&[genesis, &as_puzzle_reward, puzzle_reward])?,
            // Two ratifications swap.
            digest_root_of(&[genesis, puzzle_reward, block_reward])?,
            digest_root_of(&[block_reward, genesis, puzzle_reward])?,
            // A ratification is appended.
            digest_root_of(&[genesis, block_reward, puzzle_reward, &other_block_reward])?,
            // A ratification is removed.
            digest_root_of(&[genesis, block_reward])?,
            digest_root_of(&[block_reward, puzzle_reward])?,
            digest_root_of(&[block_reward])?,
            digest_root_of(&[])?,
        ];
        for (i, root) in roots.iter().enumerate() {
            assert!(!roots[i + 1..].contains(root), "root {i} is not unique");
        }
        Ok(())
    }

    #[test]
    fn test_pinned_empty_ratifications_digest_root() -> Result<()> {
        let root = digest_root_of(&[])?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_EMPTY_RATIFICATIONS_DIGEST_ROOT_HEX);

        let no_leaves: [&[u8]; 0] = [];
        assert_eq!(root, Blake2bMerkleTree::<RATIFICATIONS_DEPTH>::root_of(b"AleoRatifyRoot00", &no_leaves)?);
        crate::test_helpers::print_vector("empty.ratifications_root", &root);
        Ok(())
    }

    #[test]
    fn test_mainnet_genesis_ratifications_digest_root_is_pinned() -> Result<()> {
        let Some(block) = crate::test_helpers::shipped_genesis_block() else { return Ok(()) };
        let ratifications = block.ratifications();
        assert_eq!(ratifications.len(), 1);

        let leaves = ratifications.iter().map(ToBytes::to_bytes_le).collect::<Result<Vec<_>>>()?;
        let root = ratifications.to_ratifications_digest_root()?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_GENESIS_RATIFICATIONS_DIGEST_ROOT_HEX);
        assert_eq!(root, Blake2bMerkleTree::<RATIFICATIONS_DEPTH>::root_of(b"AleoRatifyRoot00", &leaves)?);

        let count = u32::try_from(leaves.len())?.to_le_bytes();
        crate::test_helpers::print_vector("mainnet_genesis.ratifications_leaf.count", &count);
        for (i, leaf) in leaves.iter().enumerate() {
            crate::test_helpers::print_vector(&format!("mainnet_genesis.ratifications_leaf.{i}"), leaf);
        }
        crate::test_helpers::print_vector("mainnet_genesis.ratifications_root", &root);
        Ok(())
    }
}
