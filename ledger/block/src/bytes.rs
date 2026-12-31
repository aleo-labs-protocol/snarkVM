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

impl<N: Network> Block<N> {
    /// Reads the block either with or without checking the data, decoding each compute key of
    /// its authority only if `cache` holds no earlier decode of the same bytes.
    pub fn read_le_with_cache<R: Read>(
        mut reader: R,
        unchecked: bool,
        cache: &mut ComputeKeyCache<N>,
    ) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid block version"));
        }

        // Read the block hash.
        let block_hash: N::BlockHash = FromBytes::read_le_with_unchecked(&mut reader, unchecked)?;
        // Read the previous block hash.
        let previous_hash = FromBytes::read_le_with_unchecked(&mut reader, unchecked)?;
        // Read the header.
        let header: Header<N> = FromBytes::read_le_with_unchecked(&mut reader, unchecked)?;

        // Read the authority.
        let authority = Authority::<N>::read_le_with_cache(&mut reader, unchecked, cache)?;
        if let Authority::Quorum(subdag) = &authority
            && subdag.has_typed_certificate()
            && !N::identities_active(header.height())
        {
            return Err(error("Typed certificates are not active at this height"));
        }

        // Read the ratifications.
        let ratifications = Ratifications::read_le_with_unchecked(&mut reader, unchecked)?;

        // Read the solutions.
        let solutions: Solutions<N> = FromBytes::read_le_with_unchecked(&mut reader, unchecked)?;

        // Read the number of aborted solution IDs.
        let num_aborted_solutions = u32::read_le(&mut reader)?;
        // Ensure the number of aborted solutions IDs is within bounds (this is an early safety check).
        if num_aborted_solutions as usize > Solutions::<N>::max_aborted_solutions() {
            return Err(error("Invalid number of aborted solutions IDs in the block"));
        }
        // Read the aborted solution IDs.
        let mut aborted_solution_ids = Vec::with_capacity(num_aborted_solutions as usize);
        for _ in 0..num_aborted_solutions {
            aborted_solution_ids.push(FromBytes::read_le_with_unchecked(&mut reader, unchecked)?);
        }

        // Read the transactions.
        let transactions = FromBytes::read_le_with_unchecked(&mut reader, unchecked)?;

        // Read the number of aborted transaction IDs.
        let num_aborted_transactions = u32::read_le(&mut reader)?;
        // Ensure the number of aborted transaction IDs is within bounds (this is an early safety check).
        if num_aborted_transactions as usize > Transactions::<N>::max_aborted_transactions() {
            return Err(error("Invalid number of aborted transaction IDs in the block"));
        }
        // Read the aborted transaction IDs.
        let mut aborted_transaction_ids = Vec::with_capacity(num_aborted_transactions as usize);
        for _ in 0..num_aborted_transactions {
            aborted_transaction_ids.push(FromBytes::read_le_with_unchecked(&mut reader, unchecked)?);
        }

        // Construct the block.
        let block = if unchecked {
            Self::from_unchecked(
                block_hash,
                previous_hash,
                header,
                authority,
                ratifications,
                solutions,
                aborted_solution_ids,
                transactions,
                aborted_transaction_ids,
            )
        } else {
            Self::from(
                previous_hash,
                header,
                authority,
                ratifications,
                solutions,
                aborted_solution_ids,
                transactions,
                aborted_transaction_ids,
            )
        }
        .map_err(error)?;

        // Ensure the block hash matches.
        match block_hash == block.hash() {
            true => Ok(block),
            false => Err(error("Mismatching block hash, possible data corruption")),
        }
    }
}

impl<N: Network> FromBytes for Block<N> {
    /// Read the block either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(reader: R, unchecked: bool) -> IoResult<Self> {
        Self::read_le_with_cache(reader, unchecked, &mut ComputeKeyCache::default())
    }

    /// Reads the block from the buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    // Reads the block from the buffer without any checks on the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for Block<N> {
    /// Writes the block to the buffer.
    #[inline]
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        1u8.write_le(&mut writer)?;

        // Write the block hash.
        self.block_hash.write_le(&mut writer)?;
        // Write the previous block hash.
        self.previous_hash.write_le(&mut writer)?;
        // Write the header.
        self.header.write_le(&mut writer)?;

        // Write the authority.
        self.authority.write_le(&mut writer)?;

        // Write the ratifications.
        self.ratifications.write_le(&mut writer)?;

        // Write the solutions.
        self.solutions.write_le(&mut writer)?;

        // Write the aborted solution IDs.
        (u32::try_from(self.aborted_solution_ids.len()).map_err(error))?.write_le(&mut writer)?;
        self.aborted_solution_ids.write_le(&mut writer)?;

        // Write the transactions.
        self.transactions.write_le(&mut writer)?;

        // Write the aborted transaction IDs.
        (u32::try_from(self.aborted_transaction_ids.len()).map_err(error))?.write_le(&mut writer)?;
        self.aborted_transaction_ids.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [crate::test_helpers::sample_genesis_block(rng)].into_iter() {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected, Block::read_le(&expected_bytes[..])?);
            assert_eq!(expected, Block::read_le_unchecked(&expected_bytes[..])?);
        }
        Ok(())
    }

    #[test]
    fn test_genesis_bytes() -> Result<()> {
        // Load the genesis block.
        let Some(genesis_block) = crate::test_helpers::shipped_genesis_block() else { return Ok(()) };

        // Check the byte representation.
        let expected_bytes = genesis_block.to_bytes_le()?;
        assert_eq!(genesis_block, Block::read_le(&expected_bytes[..])?);
        assert_eq!(genesis_block, Block::read_le_unchecked(&expected_bytes[..])?);

        // A cache shared across reads gives the same block in both modes.
        let mut cache = ComputeKeyCache::default();
        for unchecked in [false, true, false, true] {
            let block = Block::read_le_with_cache(&expected_bytes[..], unchecked, &mut cache)?;
            assert_eq!(genesis_block, block);
            assert_eq!(expected_bytes, block.to_bytes_le()?);
        }
        assert_eq!(cache.len(), 1);

        Ok(())
    }

    /// Checks that the shipped genesis block of `N` re-encodes to its shipped bytes, and that its hash and header
    /// root are the pinned values. If the genesis targets reject the block, as under `dev-network`, it checks
    /// nothing.
    fn check_shipped_genesis_block<N: Network>(expected_hash: &str, expected_header_root: &str) -> Result<()> {
        if !crate::test_helpers::has_shipped_genesis_targets::<N>() {
            return Ok(());
        }
        let expected_bytes = N::genesis_bytes();

        // Decode the block in both modes, and re-encode it.
        let block = Block::<N>::read_le(expected_bytes)?;
        assert_eq!(expected_bytes, &block.to_bytes_le()?[..]);
        let unchecked_block = Block::<N>::read_le_unchecked(expected_bytes)?;
        assert_eq!(block, unchecked_block);
        assert_eq!(expected_bytes, &unchecked_block.to_bytes_le()?[..]);

        // Re-encode the block through JSON and bincode.
        assert_eq!(expected_bytes, &Block::<N>::from_str(&block.to_string())?.to_bytes_le()?[..]);
        let bincode_block: Block<N> = bincode::deserialize(&bincode::serialize(&block)?)?;
        assert_eq!(expected_bytes, &bincode_block.to_bytes_le()?[..]);

        // Check the block hash and the header root.
        let hash = block.hash().to_string();
        let header_root = block.header().to_root()?.to_string();
        assert_eq!((expected_hash, expected_header_root), (hash.as_str(), header_root.as_str()));
        Ok(())
    }

    #[test]
    fn test_mainnet_genesis_block_is_pinned() -> Result<()> {
        check_shipped_genesis_block::<console::network::MainnetV0>(
            "ab19dklwl9vp63zu3hwg57wyhvmqf92fx5g8x0t6dr72py8r87pxupqfne5t9",
            "2227386594187512237581951525019978123088085426471246430815004990606438230585field",
        )
    }

    #[test]
    fn test_testnet_genesis_block_is_pinned() -> Result<()> {
        check_shipped_genesis_block::<console::network::TestnetV0>(
            "ab1sm6kyqle2ftg4z8gegafqrjy0jwjhzu6fmy73726dgszrtxhxvfqha0eee",
            "92593686352167609601836635681279536597893866283652194007243150200553356109field",
        )
    }

    /// Checks the encodings of the executions and the fees of the shipped genesis block of `N`: the transaction IDs
    /// are `expected_transaction_ids`, each execution and each fee holds a global state root, and its bytes are a
    /// run of the shipped bytes that starts with the version byte `1`. If the genesis targets reject the block, as
    /// under `dev-network`, it checks nothing.
    fn check_shipped_genesis_executions_and_fees<N: Network>(expected_transaction_ids: &[&str]) -> Result<()> {
        use crate::{Execution, Fee, InclusionRoot};

        if !crate::test_helpers::has_shipped_genesis_targets::<N>() {
            return Ok(());
        }
        let genesis_bytes = N::genesis_bytes();
        let block = Block::<N>::read_le(genesis_bytes)?;

        let transaction_ids: Vec<_> = block.transaction_ids().map(|id| id.to_string()).collect();
        assert_eq!(transaction_ids, expected_transaction_ids);

        // Returns `true` if `bytes` is a run of the shipped bytes.
        let is_shipped = |bytes: &[u8]| genesis_bytes.windows(bytes.len()).any(|window| window == bytes);

        for transaction in block.transactions().iter() {
            let Some(execution) = transaction.execution() else { bail!("Expected an execution") };
            let Some(fee) = transaction.fee_transition() else { bail!("Expected a fee") };

            // The execution.
            let InclusionRoot::State(state_root) = execution.inclusion_root() else {
                bail!("Expected a global state root")
            };
            let bytes = execution.to_bytes_le()?;
            assert_eq!(bytes[0], 1u8);
            assert!(is_shipped(&bytes));
            let value = serde_json::to_value(execution)?;
            assert_eq!(value.get("global_state_root"), Some(&serde_json::Value::String(state_root.to_string())));
            assert!(value.get("commitments_root").is_none());
            assert_eq!(Execution::<N>::from_str(&execution.to_string())?.to_bytes_le()?, bytes);
            assert_eq!(bincode::deserialize::<Execution<N>>(&bincode::serialize(execution)?)?.to_bytes_le()?, bytes);

            // The fee.
            let InclusionRoot::State(state_root) = fee.inclusion_root() else { bail!("Expected a global state root") };
            let bytes = fee.to_bytes_le()?;
            assert_eq!(bytes[0], 1u8);
            assert!(is_shipped(&bytes));
            let value = serde_json::to_value(&fee)?;
            assert_eq!(value.get("global_state_root"), Some(&serde_json::Value::String(state_root.to_string())));
            assert!(value.get("commitments_root").is_none());
            assert_eq!(Fee::<N>::from_str(&fee.to_string())?.to_bytes_le()?, bytes);
            assert_eq!(bincode::deserialize::<Fee<N>>(&bincode::serialize(&fee)?)?.to_bytes_le()?, bytes);
        }
        Ok(())
    }

    #[test]
    fn test_mainnet_genesis_executions_and_fees_are_pinned() -> Result<()> {
        check_shipped_genesis_executions_and_fees::<console::network::MainnetV0>(&[
            "at1uushc49p5ldhdqtkuw0gvfzrednnvzd55yrxkx5uqksjj5cqecpscgavk8",
            "at1qceyjp93pl9tl03tndx267ndmsy467f42yef6777gv4eg7luwv8sqzlmkz",
            "at1z2ng7vesgdja0yst9psgte8xph697c3qygjk622zpa57lk9epsgqfah9yj",
            "at188y6vgzm2dhvy6pygcm4huy4rddaxaj5ls3fp4r9gx7vu3uxl5pqv4jdaw",
        ])
    }

    #[test]
    fn test_testnet_genesis_executions_and_fees_are_pinned() -> Result<()> {
        check_shipped_genesis_executions_and_fees::<console::network::TestnetV0>(&[
            "at13rluumel7k9cnpaulhj7lwcsc8ntqn7wkv509fye848atczwxgpqqh2p43",
            "at18mlaen4hqwy5u80d4p5duvu66tdf8lz7etcr22ktttm5mh3kccqs3egnlw",
            "at15rmcjh39qd8n0af03p3z2zrgppa9lvc9xj3hj8tg4wzsnh5vqqxshwakgg",
            "at15x4tmqnpu3g3cuwes45u94l7pnypq2zpdagd5cdad3g4w5afguxs7kswl8",
        ])
    }

    #[test]
    fn test_bincode() -> Result<()> {
        // Load the genesis block.
        let Some(genesis_block) = crate::test_helpers::shipped_genesis_block() else { return Ok(()) };

        let bincode_data = bincode::serialize(&genesis_block)?;
        let block = bincode::deserialize(&bincode_data)?;

        assert_eq!(genesis_block, block);

        Ok(())
    }
}
