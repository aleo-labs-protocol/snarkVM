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

use crate::{
    BlockMetadataKey,
    BlockStorage,
    ConfirmedTxType,
    TransactionStore,
    TransitionStore,
    block::CommitmentsMapsWrite,
    helpers::{
        memory::{MemoryMap, TransactionMemory, TransitionMemory},
        traits::MapRead,
    },
};
use console::{prelude::*, program::BlockTree, types::Field};
use snarkvm_ledger_authority::Authority;
use snarkvm_ledger_block::{Header, Ratifications, Rejected, Solutions};
use snarkvm_ledger_puzzle::SolutionID;
use snarkvm_synthesizer_program::FinalizeOperation;
use snarkvm_utilities::StorageMode;

/// An in-memory block storage.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct BlockMemory<N: Network> {
    /// The mapping of `block height` to `state root`.
    state_root_map: MemoryMap<u32, N::StateRoot>,
    /// The mapping of `state root` to `block height`.
    reverse_state_root_map: MemoryMap<N::StateRoot, u32>,
    /// The mapping of `block height` to `block hash`.
    id_map: MemoryMap<u32, N::BlockHash>,
    /// The mapping of `block hash` to `block height`.
    reverse_id_map: MemoryMap<N::BlockHash, u32>,
    /// The header map.
    header_map: MemoryMap<N::BlockHash, Header<N>>,
    /// The authority map.
    authority_map: MemoryMap<N::BlockHash, Authority<N>>,
    /// The certificate map.
    certificate_map: MemoryMap<Field<N>, (u32, u64)>,
    /// The ratifications map.
    ratifications_map: MemoryMap<N::BlockHash, Ratifications<N>>,
    /// The solutions map.
    solutions_map: MemoryMap<N::BlockHash, Solutions<N>>,
    /// The solution IDs map.
    solution_ids_map: MemoryMap<SolutionID<N>, u32>,
    /// The aborted solution IDs map.
    aborted_solution_ids_map: MemoryMap<N::BlockHash, Vec<SolutionID<N>>>,
    /// The aborted solution heights map.
    aborted_solution_heights_map: MemoryMap<SolutionID<N>, u32>,
    /// The transactions map.
    transactions_map: MemoryMap<N::BlockHash, Vec<N::TransactionID>>,
    /// The aborted transaction IDs map.
    aborted_transaction_ids_map: MemoryMap<N::BlockHash, Vec<N::TransactionID>>,
    /// The rejected transaction ID or aborted transaction ID map.
    rejected_or_aborted_transaction_id_map: MemoryMap<N::TransactionID, N::BlockHash>,
    /// The confirmed transactions map.
    confirmed_transactions_map:
        MemoryMap<N::TransactionID, (N::BlockHash, ConfirmedTxType<N>, Vec<FinalizeOperation<N>>)>,
    /// The rejected deployment or execution map.
    rejected_deployment_or_execution_map: MemoryMap<Field<N>, Rejected<N>>,
    /// The block metadata map.
    block_metadata_map: MemoryMap<BlockMetadataKey, Vec<u8>>,
    /// The commitment leaf map.
    commitment_leaf_map: MemoryMap<u32, Field<N>>,
    /// The commitment count map.
    commitment_count_map: MemoryMap<u32, u64>,
    /// The commitments root map.
    commitments_root_map: MemoryMap<u32, CommitmentsRoot<N>>,
    /// The reverse commitments root map.
    reverse_commitments_root_map: MemoryMap<CommitmentsRoot<N>, u32>,
    /// The reverse commitment leaf map.
    reverse_commitment_leaf_map: MemoryMap<Field<N>, u32>,
    /// The transaction store.
    transaction_store: TransactionStore<N, TransactionMemory<N>>,
}

impl<N: Network> crate::sealed::Sealed for BlockMemory<N> {}

#[rustfmt::skip]
impl<N: Network> BlockStorage<N> for BlockMemory<N> {
    type StateRootMap = MemoryMap<u32, N::StateRoot>;
    type ReverseStateRootMap = MemoryMap<N::StateRoot, u32>;
    type IDMap = MemoryMap<u32, N::BlockHash>;
    type ReverseIDMap = MemoryMap<N::BlockHash, u32>;
    type HeaderMap = MemoryMap<N::BlockHash, Header<N>>;
    type AuthorityMap = MemoryMap<N::BlockHash, Authority<N>>;
    type CertificateMap = MemoryMap<Field<N>, (u32, u64)>;
    type RatificationsMap = MemoryMap<N::BlockHash, Ratifications<N>>;
    type SolutionsMap = MemoryMap<N::BlockHash, Solutions<N>>;
    type SolutionIDsMap = MemoryMap<SolutionID<N>, u32>;
    type AbortedSolutionIDsMap = MemoryMap<N::BlockHash, Vec<SolutionID<N>>>;
    type AbortedSolutionHeightsMap = MemoryMap<SolutionID<N>, u32>;
    type TransactionsMap = MemoryMap<N::BlockHash, Vec<N::TransactionID>>;
    type AbortedTransactionIDsMap = MemoryMap<N::BlockHash, Vec<N::TransactionID>>;
    type RejectedOrAbortedTransactionIDMap = MemoryMap<N::TransactionID, N::BlockHash>;
    type ConfirmedTransactionsMap = MemoryMap<N::TransactionID, (N::BlockHash, ConfirmedTxType<N>, Vec<FinalizeOperation<N>>)>;
    type RejectedDeploymentOrExecutionMap = MemoryMap<Field<N>, Rejected<N>>;
    type BlockMetadataMap = MemoryMap<BlockMetadataKey, Vec<u8>>;
    type CommitmentLeafMap = MemoryMap<u32, Field<N>>;
    type CommitmentCountMap = MemoryMap<u32, u64>;
    type CommitmentsRootMap = MemoryMap<u32, CommitmentsRoot<N>>;
    type ReverseCommitmentsRootMap = MemoryMap<CommitmentsRoot<N>, u32>;
    type ReverseCommitmentLeafMap = MemoryMap<Field<N>, u32>;
    type TransactionStorage = TransactionMemory<N>;
    type TransitionStorage = TransitionMemory<N>;

    /// Initializes the block storage.
    fn open<S: Into<StorageMode>>(storage: S) -> Result<Self> {
        // Initialize the transition store.
        let transition_store = TransitionStore::<N, TransitionMemory<N>>::open(storage)?;
        // Initialize the transaction store.
        let transaction_store = TransactionStore::<N, TransactionMemory<N>>::open(transition_store)?;
        // Return the block storage.
        Ok(Self {
            state_root_map: MemoryMap::default(),
            reverse_state_root_map: MemoryMap::default(),
            id_map: MemoryMap::default(),
            reverse_id_map: MemoryMap::default(),
            header_map: MemoryMap::default(),
            authority_map: MemoryMap::default(),
            certificate_map: MemoryMap::default(),
            ratifications_map: MemoryMap::default(),
            solutions_map: MemoryMap::default(),
            solution_ids_map: MemoryMap::default(),
            aborted_solution_ids_map: MemoryMap::default(),
            aborted_solution_heights_map: MemoryMap::default(),
            transactions_map: MemoryMap::default(),
            aborted_transaction_ids_map: MemoryMap::default(),
            rejected_or_aborted_transaction_id_map: MemoryMap::default(),
            confirmed_transactions_map: MemoryMap::default(),
            rejected_deployment_or_execution_map: MemoryMap::default(),
            block_metadata_map: MemoryMap::default(),
            commitment_leaf_map: MemoryMap::default(),
            commitment_count_map: MemoryMap::default(),
            commitments_root_map: MemoryMap::default(),
            reverse_commitments_root_map: MemoryMap::default(),
            reverse_commitment_leaf_map: MemoryMap::default(),
            transaction_store,
        })
    }

    /// Returns the state root map.
    fn state_root_map(&self) -> &Self::StateRootMap {
        &self.state_root_map
    }

    /// Returns the reverse state root map.
    fn reverse_state_root_map(&self) -> &Self::ReverseStateRootMap {
        &self.reverse_state_root_map
    }

    /// Returns the ID map.
    fn id_map(&self) -> &Self::IDMap {
        &self.id_map
    }

    /// Returns the reverse ID map.
    fn reverse_id_map(&self) -> &Self::ReverseIDMap {
        &self.reverse_id_map
    }

    /// Returns the header map.
    fn header_map(&self) -> &Self::HeaderMap {
        &self.header_map
    }

    /// Returns the certificate map.
    fn certificate_map(&self) -> &Self::CertificateMap {
        &self.certificate_map
    }

    /// Returns the authority map.
    fn authority_map(&self) -> &Self::AuthorityMap {
        &self.authority_map
    }

    /// Returns the ratifications map.
    fn ratifications_map(&self) -> &Self::RatificationsMap {
        &self.ratifications_map
    }

    /// Returns the solutions map.
    fn solutions_map(&self) -> &Self::SolutionsMap {
        &self.solutions_map
    }

    /// Returns the solution IDs map.
    fn solution_ids_map(&self) -> &Self::SolutionIDsMap {
        &self.solution_ids_map
    }

    /// Returns the aborted solution IDs map.
    fn aborted_solution_ids_map(&self) -> &Self::AbortedSolutionIDsMap {
        &self.aborted_solution_ids_map
    }

    /// Returns the aborted solution heights map.
    fn aborted_solution_heights_map(&self) -> &Self::AbortedSolutionHeightsMap {
        &self.aborted_solution_heights_map
    }

    /// Returns the transactions map.
    fn transactions_map(&self) -> &Self::TransactionsMap {
        &self.transactions_map
    }

    /// Returns the aborted transaction IDs map.
    fn aborted_transaction_ids_map(&self) -> &Self::AbortedTransactionIDsMap {
        &self.aborted_transaction_ids_map
    }

    /// Returns the rejected transaction ID or aborted transaction ID map.
    fn rejected_or_aborted_transaction_id_map(&self) -> &Self::RejectedOrAbortedTransactionIDMap {
        &self.rejected_or_aborted_transaction_id_map
    }

    /// Returns the confirmed transactions map.
    fn confirmed_transactions_map(&self) -> &Self::ConfirmedTransactionsMap {
        &self.confirmed_transactions_map
    }

    /// Returns the rejected deployment or execution map.
    fn rejected_deployment_or_execution_map(&self) -> &Self::RejectedDeploymentOrExecutionMap {
        &self.rejected_deployment_or_execution_map
    }

    /// Returns the block metadata map.
    fn block_metadata_map(&self) -> &Self::BlockMetadataMap {
        &self.block_metadata_map
    }

    /// Returns the commitment leaf map.
    fn commitment_leaf_map(&self) -> &Self::CommitmentLeafMap {
        &self.commitment_leaf_map
    }

    /// Returns the commitment count map.
    fn commitment_count_map(&self) -> &Self::CommitmentCountMap {
        &self.commitment_count_map
    }

    /// Returns the commitments root map.
    fn commitments_root_map(&self) -> &Self::CommitmentsRootMap {
        &self.commitments_root_map
    }

    /// Returns the reverse commitments root map.
    fn reverse_commitments_root_map(&self) -> &Self::ReverseCommitmentsRootMap {
        &self.reverse_commitments_root_map
    }

    /// Returns the reverse commitment leaf map.
    fn reverse_commitment_leaf_map(&self) -> &Self::ReverseCommitmentLeafMap {
        &self.reverse_commitment_leaf_map
    }

    /// Keeps only the certificate rows whose value `retain` accepts.
    fn retain_certificate_indexes(&self, retain: impl Fn(&(u32, u64)) -> bool + Sync) -> Result<(usize, usize)> {
        self.certificate_map.retain_all(retain)
    }

    fn write_commitments_outside_batch(&self, write: CommitmentsMapsWrite<N>) -> Result<()> {
        // The leaves go before their indexes, the counts and the roots, and the watermark last, as in a batch.
        self.commitment_leaf_map.write_outside_batch(write.leaves)?;
        self.reverse_commitment_leaf_map.write_outside_batch(write.leaf_indexes)?;
        self.commitment_count_map.write_outside_batch(write.counts)?;
        self.commitments_root_map.write_outside_batch(write.roots)?;
        self.reverse_commitments_root_map.write_outside_batch(write.first_heights)?;
        self.block_metadata_map.write_outside_batch(write.watermark.map(|value| (BlockMetadataKey::CommitmentsTree, value)))
    }

    /// Returns the transaction store.
    fn transaction_store(&self) -> &TransactionStore<N, Self::TransactionStorage> {
        &self.transaction_store
    }

    /// Stores a database backup at the given location.
    #[cfg(feature = "rocks")]
    fn backup_database<P: AsRef<std::path::Path>>(&self, _path: P) -> Result<(), String> {
        Err("Unavailable in memory-only mode".to_owned())
    }

    /// Catches up with the primary instance; only applicable to secondary instances.
    #[cfg(feature = "rocks")]
    fn catch_up_with_primary(&self) -> Result<()> {
        bail!("Unavailable in memory-only mode")
    }

    /// Creates the block tree based on the contents of the storage.
    fn create_block_tree(&self) -> Result<BlockTree<N>> {
        // Prepare an iterator over the block heights and prepare the leaves of the block tree.
        let hashes = self
            .id_map()
            .iter_confirmed()
            .sorted_unstable_by(|(h1, _), (h2, _)| h1.cmp(h2))
            .map(|(_, hash)| hash.to_bits_le())
            .collect::<Vec<Vec<bool>>>();

        // Construct the block tree.
        N::merkle_tree_bhp(&hashes)
    }
}
