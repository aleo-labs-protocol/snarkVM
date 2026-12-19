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

use console::{
    algorithms::Blake2b512,
    network::{FINALIZE_SEED_PERSONALIZATION, prelude::*},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FinalizeGlobalState {
    /// The block round.
    block_round: u64,
    /// The block height.
    block_height: u32,
    /// The block timestamp.
    block_timestamp: Option<i64>, // TODO (raychu86): Consider adding the entire Metadata here instead.
    /// The block-specific random seed.
    random_seed: [u8; 32],
    /// The block spend limit.
    block_spend_limit: Option<u64>,
    /// The block synthesis limit.
    block_synthesis_limit: Option<u64>,
}

impl FinalizeGlobalState {
    /// Initializes a new genesis global state.
    #[inline]
    pub fn new_genesis<N: Network>() -> Result<Self> {
        // Initialize the parameters.
        let block_round = 0;
        let block_height = 0;
        let block_cumulative_weight = 0;
        let block_cumulative_proof_target = 0;
        let previous_block_hash = N::BlockHash::default();
        // Return the new global state.
        Self::new::<N>(
            block_round,
            block_height,
            None,
            block_cumulative_weight,
            block_cumulative_proof_target,
            previous_block_hash,
            None,
            None,
        )
    }

    /// Initializes a new global state from the given inputs.
    #[inline]
    pub fn new<N: Network>(
        block_round: u64,
        block_height: u32,
        block_timestamp: Option<i64>,
        block_cumulative_weight: u128,
        block_cumulative_proof_target: u128,
        previous_block_hash: N::BlockHash,
        block_spend_limit: Option<u64>,
        block_synthesis_limit: Option<u64>,
    ) -> Result<Self> {
        // The seed takes the previous block hash as a field element.
        let previous_block_hash = previous_block_hash.to_legacy_field()?;
        // Initialize the preimage, optionally including the block timestamp.
        let preimage = to_bits_le![
            block_round,
            block_height,
            block_cumulative_weight,
            block_cumulative_proof_target,
            previous_block_hash; 605
        ]
        .into_iter()
        .chain(block_timestamp.into_iter().flat_map(|ts| to_bits_le![ts]))
        .collect::<Vec<_>>();

        // Hash the preimage to get the random seed.
        let seed = N::hash_bhp768(&preimage)?.to_bytes_le()?;
        // Ensure the seed is 32-bytes.
        ensure!(seed.len() == 32, "Invalid seed length for finalize global state.");

        // Convert the seed into a 32-byte array.
        let mut random_seed = [0u8; 32];
        random_seed.copy_from_slice(&seed[..32]);

        Ok(Self { block_round, block_height, block_timestamp, random_seed, block_spend_limit, block_synthesis_limit })
    }

    /// Returns the digest random seed of the block with the given values: the first 32 bytes of the BLAKE2b-512
    /// digest, under `FINALIZE_SEED_PERSONALIZATION`, of the block round, the block height, the cumulative weight,
    /// the cumulative proof target, the bytes of the previous block hash, and the block timestamp.
    ///
    /// The previous block hash is a legacy hash or a digest.
    #[inline]
    pub fn digest_random_seed<N: Network>(
        block_round: u64,
        block_height: u32,
        block_timestamp: i64,
        block_cumulative_weight: u128,
        block_cumulative_proof_target: u128,
        previous_block_hash: N::BlockHash,
    ) -> Result<[u8; 32]> {
        let mut hasher = Blake2b512::new(&FINALIZE_SEED_PERSONALIZATION);
        block_round.write_le(&mut hasher)?;
        block_height.write_le(&mut hasher)?;
        block_cumulative_weight.write_le(&mut hasher)?;
        block_cumulative_proof_target.write_le(&mut hasher)?;
        previous_block_hash.write_le(&mut hasher)?;
        block_timestamp.write_le(&mut hasher)?;

        // Take the first 32 bytes of the digest.
        let mut random_seed = [0u8; 32];
        random_seed.copy_from_slice(&hasher.finalize()[..32]);
        Ok(random_seed)
    }

    /// Initializes a new global state.
    #[inline]
    pub const fn from(
        block_round: u64,
        block_height: u32,
        block_timestamp: Option<i64>,
        random_seed: [u8; 32],
        block_spend_limit: Option<u64>,
        block_synthesis_limit: Option<u64>,
    ) -> Self {
        Self { block_round, block_height, block_timestamp, random_seed, block_spend_limit, block_synthesis_limit }
    }

    /// Returns the block round.
    #[inline]
    pub const fn block_round(&self) -> u64 {
        self.block_round
    }

    /// Returns the block height.
    #[inline]
    pub const fn block_height(&self) -> u32 {
        self.block_height
    }

    /// Returns the random seed.
    #[inline]
    pub const fn random_seed(&self) -> &[u8; 32] {
        &self.random_seed
    }

    /// Returns the block timestamp.
    #[inline]
    pub const fn block_timestamp(&self) -> Option<i64> {
        self.block_timestamp
    }

    /// Returns the block spend limit.
    #[inline]
    pub const fn block_spend_limit(&self) -> Option<u64> {
        self.block_spend_limit
    }

    /// Returns the block synthesis limit.
    #[inline]
    pub const fn block_synthesis_limit(&self) -> Option<u64> {
        self.block_synthesis_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::types::Field;

    type CurrentNetwork = console::network::MainnetV0;
    type BlockHash = <CurrentNetwork as Network>::BlockHash;

    /// The block round, the block height, the block timestamp, the cumulative weight and the cumulative proof
    /// target of the pinned seeds.
    const PINNED_VALUES: (u64, u32, i64, u128, u128) = (1000017, 1000000, 1725469200, 123456789012345, 987654321);

    /// The digest random seed of [`PINNED_VALUES`] after [`pinned_legacy_previous_hash`], encoded as hex.
    const PINNED_DIGEST_SEED_AFTER_LEGACY_HEX: &str =
        "c2b8f238f61dcde615b00239a48a7145f371fc2bf11ebadf68cf507b508aabdc";
    /// The digest random seed of [`PINNED_VALUES`] after [`pinned_digest_previous_hash`], encoded as hex.
    const PINNED_DIGEST_SEED_AFTER_DIGEST_HEX: &str =
        "45c149adb60b3e3d6e40fbe22931e3fdd232ff7a55db0d090d262785ed8549f1";

    /// Returns the digest whose byte `i` is `start + 3 * i`, modulo 256.
    fn digest_pattern(start: u8) -> [u8; 64] {
        let mut digest = [0u8; 64];
        let mut value = start;
        for byte in digest.iter_mut() {
            *byte = value;
            value = value.wrapping_add(3);
        }
        digest
    }

    /// Returns a legacy block hash.
    fn pinned_legacy_previous_hash() -> BlockHash {
        BlockHash::from_legacy_field(Field::from_u64(1234567890))
    }

    /// Returns a digest block hash.
    fn pinned_digest_previous_hash() -> BlockHash {
        BlockHash::from_digest(digest_pattern(200))
    }

    /// Returns the bytes of [`pinned_legacy_previous_hash`]: the field element 1234567890.
    fn pinned_legacy_previous_hash_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes[..4].copy_from_slice(&[0xd2, 0x02, 0x96, 0x49]);
        bytes
    }

    /// Returns the bytes of [`pinned_digest_previous_hash`]: the digest, with the marker `0xFF` at index 31.
    fn pinned_digest_previous_hash_bytes() -> Vec<u8> {
        let digest = digest_pattern(200);
        [&digest[..31], &[0xFF], &digest[31..]].concat()
    }

    /// Returns the preimage of the digest random seed of [`PINNED_VALUES`] after the previous block hash with
    /// the given bytes.
    fn pinned_preimage(previous_hash: &[u8]) -> Vec<u8> {
        [
            // The block round.
            &[0x51, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00][..],
            // The block height.
            &[0x40, 0x42, 0x0f, 0x00],
            // The cumulative weight.
            &[0x79, 0xdf, 0x0d, 0x86, 0x48, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            // The cumulative proof target.
            &[0xb1, 0x68, 0xde, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            previous_hash,
            // The block timestamp.
            &[0x10, 0x92, 0xd8, 0x66, 0x00, 0x00, 0x00, 0x00],
        ]
        .concat()
    }

    /// Returns the digest random seed of the given values, in the order of `FinalizeGlobalState::new`.
    fn digest_random_seed(values: (u64, u32, i64, u128, u128), previous_hash: BlockHash) -> Result<[u8; 32]> {
        let (round, height, timestamp, cumulative_weight, cumulative_proof_target) = values;
        FinalizeGlobalState::digest_random_seed::<CurrentNetwork>(
            round,
            height,
            timestamp,
            cumulative_weight,
            cumulative_proof_target,
            previous_hash,
        )
    }

    /// Returns the given bytes, encoded as hex.
    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Prints the given bytes under the given name, as the line `VECTOR <name> <hex>`.
    ///
    /// A check outside of these tests reads the lines, which `--nocapture` shows, to recompute the pinned values.
    fn print_vector(name: &str, bytes: &[u8]) {
        println!("VECTOR {name} {}", encode_hex(bytes));
    }

    #[test]
    fn test_new_rejects_digest() {
        let legacy = <CurrentNetwork as Network>::BlockHash::default();
        let digest = <CurrentNetwork as Network>::BlockHash::from_digest([0u8; 64]);
        assert!(FinalizeGlobalState::new::<CurrentNetwork>(1, 1, None, 0, 0, legacy, None, None).is_ok());
        assert!(FinalizeGlobalState::new::<CurrentNetwork>(1, 1, None, 0, 0, digest, None, None).is_err());
    }

    #[test]
    fn test_pinned_digest_random_seed() -> Result<()> {
        for (name, previous_hash, pinned) in [
            ("legacy", pinned_legacy_previous_hash(), PINNED_DIGEST_SEED_AFTER_LEGACY_HEX),
            ("digest", pinned_digest_previous_hash(), PINNED_DIGEST_SEED_AFTER_DIGEST_HEX),
        ] {
            let seed = digest_random_seed(PINNED_VALUES, previous_hash)?;
            assert_eq!(encode_hex(&seed), pinned);

            print_vector(&format!("finalize_seed.previous_hash.{name}"), &previous_hash.to_bytes_le()?);
            print_vector(&format!("finalize_seed.{name}"), &seed);
        }
        Ok(())
    }

    #[test]
    fn test_digest_random_seed_matches_the_definition() -> Result<()> {
        for (previous_hash, previous_hash_bytes, size) in [
            (pinned_legacy_previous_hash(), pinned_legacy_previous_hash_bytes(), 84),
            (pinned_digest_previous_hash(), pinned_digest_previous_hash_bytes(), 117),
        ] {
            assert_eq!(previous_hash.to_bytes_le()?, previous_hash_bytes);

            let preimage = pinned_preimage(&previous_hash_bytes);
            assert_eq!(preimage.len(), size);

            let digest = Blake2b512::hash(&preimage, b"AleoFinalizeSeed");
            assert_eq!(digest_random_seed(PINNED_VALUES, previous_hash)?, digest[..32]);
        }
        Ok(())
    }

    #[test]
    fn test_digest_random_seed_at_the_bounds() -> Result<()> {
        let previous_hashes = [
            BlockHash::default(),
            BlockHash::from_legacy_field(-Field::one()),
            BlockHash::from_digest([0u8; 64]),
            BlockHash::from_digest([0xFFu8; 64]),
        ];
        for values in [
            (0, 0, 0, 0, 0),
            (u64::MAX, u32::MAX, i64::MAX, u128::MAX, u128::MAX),
            (u64::MAX, u32::MAX, i64::MIN, u128::MAX, 0),
            (0, 0, -1, 0, u128::MAX),
        ] {
            let (round, height, timestamp, cumulative_weight, cumulative_proof_target) = values;
            for previous_hash in previous_hashes {
                let preimage = [
                    &round.to_le_bytes()[..],
                    &height.to_le_bytes(),
                    &cumulative_weight.to_le_bytes(),
                    &cumulative_proof_target.to_le_bytes(),
                    &previous_hash.to_bytes_le()?,
                    &timestamp.to_le_bytes(),
                ]
                .concat();
                let digest = Blake2b512::hash(&preimage, b"AleoFinalizeSeed");
                assert_eq!(digest_random_seed(values, previous_hash)?, digest[..32]);
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_random_seed_changes_with_each_input() -> Result<()> {
        let (round, height, timestamp, weight, target) = PINNED_VALUES;
        let legacy = pinned_legacy_previous_hash();

        let inputs = [
            (PINNED_VALUES, legacy),
            ((round + 1, height, timestamp, weight, target), legacy),
            ((round, height + 1, timestamp, weight, target), legacy),
            ((round, height, timestamp + 1, weight, target), legacy),
            ((round, height, timestamp, weight + 1, target), legacy),
            ((round, height, timestamp, weight, target + 1), legacy),
            // The cumulative weight and the cumulative proof target, swapped.
            ((round, height, timestamp, target, weight), legacy),
            (PINNED_VALUES, BlockHash::from_legacy_field(Field::from_u64(1234567891))),
            (PINNED_VALUES, pinned_digest_previous_hash()),
            (PINNED_VALUES, BlockHash::from_digest(digest_pattern(201))),
        ];
        let seeds = inputs
            .into_iter()
            .map(|(values, previous_hash)| digest_random_seed(values, previous_hash))
            .collect::<Result<Vec<_>>>()?;
        for (i, seed) in seeds.iter().enumerate() {
            for other in &seeds[i + 1..] {
                assert_ne!(seed, other);
            }
        }
        Ok(())
    }
}
