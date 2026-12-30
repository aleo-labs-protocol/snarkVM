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
    TransitionStorage,
    TransitionStore,
    atomic_batch_scope,
    helpers::{Map, MapRead},
};
use console::network::prelude::*;
use snarkvm_ledger_block::{Fee, FeeAuthorization, InclusionRoot};
use snarkvm_utilities::StorageMode;

use anyhow::Result;
use core::marker::PhantomData;

/// A trait for fee storage.
///
/// This trait is sealed. Only snarkVM implements it.
pub trait FeeStorage<N: Network>: crate::sealed::Sealed + Clone + Send + Sync {
    /// The mapping of `transaction ID` to `(fee transition ID, global state root, authorization)`.
    type FeeMap: for<'a> Map<'a, N::TransactionID, (N::TransitionID, N::StateRoot, FeeAuthorization<N>)>;
    /// The mapping of `fee transition ID` to `transaction ID`.
    type ReverseFeeMap: for<'a> Map<'a, N::TransitionID, N::TransactionID>;

    /// The transition storage.
    type TransitionStorage: TransitionStorage<N>;

    /// Initializes the fee storage.
    fn open(transition_store: TransitionStore<N, Self::TransitionStorage>) -> Result<Self>;

    /// Returns the fee map.
    fn fee_map(&self) -> &Self::FeeMap;
    /// Returns the reverse fee map.
    fn reverse_fee_map(&self) -> &Self::ReverseFeeMap;
    /// Returns the transition storage.
    fn transition_store(&self) -> &TransitionStore<N, Self::TransitionStorage>;

    /// Returns the storage mode.
    fn storage_mode(&self) -> &StorageMode {
        self.transition_store().storage_mode()
    }

    /// Starts an atomic batch write operation.
    fn start_atomic(&self) {
        self.fee_map().start_atomic();
        self.reverse_fee_map().start_atomic();
        self.transition_store().start_atomic();
    }

    /// Checks if an atomic batch is in progress.
    fn is_atomic_in_progress(&self) -> bool {
        self.fee_map().is_atomic_in_progress()
            || self.reverse_fee_map().is_atomic_in_progress()
            || self.transition_store().is_atomic_in_progress()
    }

    /// Checkpoints the atomic batch.
    fn atomic_checkpoint(&self) {
        self.fee_map().atomic_checkpoint();
        self.reverse_fee_map().atomic_checkpoint();
        self.transition_store().atomic_checkpoint();
    }

    /// Clears the latest atomic batch checkpoint.
    fn clear_latest_checkpoint(&self) {
        self.fee_map().clear_latest_checkpoint();
        self.reverse_fee_map().clear_latest_checkpoint();
        self.transition_store().clear_latest_checkpoint();
    }

    /// Rewinds the atomic batch to the previous checkpoint.
    fn atomic_rewind(&self) {
        self.fee_map().atomic_rewind();
        self.reverse_fee_map().atomic_rewind();
        self.transition_store().atomic_rewind();
    }

    /// Aborts an atomic batch write operation.
    fn abort_atomic(&self) {
        self.fee_map().abort_atomic();
        self.reverse_fee_map().abort_atomic();
        self.transition_store().abort_atomic();
    }

    /// Finishes an atomic batch write operation.
    fn finish_atomic(&self) -> Result<()> {
        self.fee_map().finish_atomic()?;
        self.reverse_fee_map().finish_atomic()?;
        self.transition_store().finish_atomic()
    }

    /// Marks the storage as one that may hold a fee that a signature authorizes, so that builds which
    /// cannot read such a fee refuse to open it. Storage without a schema version does nothing.
    fn allow_signed_fees(&self) -> Result<()> {
        Ok(())
    }

    /// Stores the given `(transaction ID, fee)` pair into storage.
    ///
    /// The fee map holds a global state root, so this returns an error for a fee that holds a record commitments
    /// root.
    fn insert(&self, transaction_id: N::TransactionID, fee: &Fee<N>) -> Result<()> {
        // Retrieve the global state root.
        let global_state_root = match fee.inclusion_root() {
            InclusionRoot::State(global_state_root) => global_state_root,
            InclusionRoot::Commitments(..) => bail!("Cannot store a fee that holds a record commitments root"),
        };

        // Mark the storage before it holds the first fee that a signature authorizes.
        if fee.authorization().is_signature() {
            self.allow_signed_fees()?;
        }

        atomic_batch_scope!(self, {
            // Store the fee.
            self.fee_map()
                .insert(transaction_id, (*fee.transition_id(), global_state_root, fee.authorization().clone()))?;
            self.reverse_fee_map().insert(*fee.transition_id(), transaction_id)?;

            // Store the fee transition.
            self.transition_store().insert(fee)?;

            Ok(())
        })
    }

    /// Removes the fee for the given `transaction ID`.
    fn remove(&self, transaction_id: &N::TransactionID) -> Result<()> {
        // Retrieve the fee transition ID.
        let Some((transition_id, _, _)) = self.fee_map().get_confirmed(transaction_id)?.map(|x| x.into_owned()) else {
            bail!("Failed to locate the fee transition ID for transaction '{transaction_id}'");
        };

        atomic_batch_scope!(self, {
            // Remove the fee.
            self.fee_map().remove(transaction_id)?;
            self.reverse_fee_map().remove(&transition_id)?;

            // Remove the fee transition.
            self.transition_store().remove(&transition_id)?;

            Ok(())
        })
    }

    /// Returns the transaction ID that contains the given `transition ID`.
    fn find_transaction_id_from_transition_id(
        &self,
        transition_id: &N::TransitionID,
    ) -> Result<Option<N::TransactionID>> {
        Ok(self.reverse_fee_map().get_confirmed(transition_id)?.map(|x| *x))
    }

    /// Returns the ID of the fee transition of the transaction `transaction_id`.
    fn get_fee_transition_id(&self, transaction_id: &N::TransactionID) -> Result<Option<N::TransitionID>> {
        Ok(self.fee_map().get_confirmed(transaction_id)?.map(|fee| fee.0))
    }

    /// Returns the fee for the given `transaction ID`.
    fn get_fee(&self, transaction_id: &N::TransactionID) -> Result<Option<Fee<N>>> {
        // Retrieve the fee transition ID.
        let Some((fee_transition_id, global_state_root, authorization)) =
            self.fee_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
            return Ok(None);
        };
        // Retrieve the fee transition.
        match self.transition_store().get_transition(&fee_transition_id)? {
            Some(transition) => {
                Ok(Some(Fee::from_unchecked(transition, InclusionRoot::State(global_state_root), authorization)))
            }
            None => bail!("Failed to locate the fee transition for transaction '{transaction_id}'"),
        }
    }
}

/// The fee store.
#[derive(Clone)]
pub struct FeeStore<N: Network, F: FeeStorage<N>> {
    /// The fee storage.
    storage: F,
    /// PhantomData.
    _phantom: PhantomData<N>,
}

impl<N: Network, F: FeeStorage<N>> FeeStore<N, F> {
    /// Initializes the fee store.
    pub fn open(transition_store: TransitionStore<N, F::TransitionStorage>) -> Result<Self> {
        // Initialize the fee storage.
        let storage = F::open(transition_store)?;
        // Return the fee store.
        Ok(Self { storage, _phantom: PhantomData })
    }

    /// Initializes a fee store from storage.
    pub fn from(storage: F) -> Self {
        Self { storage, _phantom: PhantomData }
    }

    /// Stores the given `(transaction_id, fee)` into storage.
    pub fn insert(&self, transaction_id: N::TransactionID, fee: &Fee<N>) -> Result<()> {
        self.storage.insert(transaction_id, fee)
    }

    /// Removes the fee for the given `transaction ID`.
    pub fn remove(&self, transaction_id: &N::TransactionID) -> Result<()> {
        self.storage.remove(transaction_id)
    }

    /// Returns the transition store.
    pub fn transition_store(&self) -> &TransitionStore<N, F::TransitionStorage> {
        self.storage.transition_store()
    }

    /// Starts an atomic batch write operation.
    pub fn start_atomic(&self) {
        self.storage.start_atomic();
    }

    /// Checks if an atomic batch is in progress.
    pub fn is_atomic_in_progress(&self) -> bool {
        self.storage.is_atomic_in_progress()
    }

    /// Checkpoints the atomic batch.
    pub fn atomic_checkpoint(&self) {
        self.storage.atomic_checkpoint();
    }

    /// Clears the latest atomic batch checkpoint.
    pub fn clear_latest_checkpoint(&self) {
        self.storage.clear_latest_checkpoint();
    }

    /// Rewinds the atomic batch to the previous checkpoint.
    pub fn atomic_rewind(&self) {
        self.storage.atomic_rewind();
    }

    /// Aborts an atomic batch write operation.
    pub fn abort_atomic(&self) {
        self.storage.abort_atomic();
    }

    /// Finishes an atomic batch write operation.
    pub fn finish_atomic(&self) -> Result<()> {
        self.storage.finish_atomic()
    }

    /// Returns the storage mode.
    pub fn storage_mode(&self) -> &StorageMode {
        self.storage.storage_mode()
    }
}

impl<N: Network, F: FeeStorage<N>> FeeStore<N, F> {
    /// Returns the fee for the given `transaction ID`.
    pub(crate) fn get_fee(&self, transaction_id: &N::TransactionID) -> Result<Option<Fee<N>>> {
        self.storage.get_fee(transaction_id)
    }

    /// Returns the ID of the fee transition of the transaction `transaction_id`.
    pub(crate) fn get_fee_transition_id(&self, transaction_id: &N::TransactionID) -> Result<Option<N::TransitionID>> {
        self.storage.get_fee_transition_id(transaction_id)
    }
}

impl<N: Network, F: FeeStorage<N>> FeeStore<N, F> {
    /// Returns the transaction ID that deployed the given `transition ID`.
    pub fn find_transaction_id_from_transition_id(
        &self,
        transition_id: &N::TransitionID,
    ) -> Result<Option<N::TransactionID>> {
        self.storage.find_transaction_id_from_transition_id(transition_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::memory::FeeMemory;
    use snarkvm_ledger_block::Transaction;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    #[ignore]
    fn test_insert_get_remove() {
        let rng = &mut TestRng::default();

        // Sample the fee transactions.
        let transaction_0 = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let transaction_1 = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let transaction_2 = snarkvm_ledger_test_helpers::sample_fee_public_signature_transaction(rng);
        let transactions = vec![transaction_0, transaction_1, transaction_2];

        for transaction in transactions {
            let (transaction_id, fee) = match transaction {
                Transaction::Fee(id, fee) => (id, fee),
                _ => unreachable!("Invalid transaction type - expected a fee transaction"),
            };

            // Initialize a new transition store.
            let transition_store = TransitionStore::open(StorageMode::Test(None)).unwrap();
            // Initialize a new fee store.
            let fee_store = FeeMemory::open(transition_store).unwrap();

            // Ensure the fee transaction does not exist.
            let candidate = fee_store.get_fee(&transaction_id).unwrap();
            assert_eq!(None, candidate);

            // Insert the fee transaction.
            fee_store.insert(transaction_id, &fee).unwrap();

            // Retrieve the fee.
            let candidate = fee_store.get_fee(&transaction_id).unwrap();
            assert_eq!(Some(fee), candidate);

            // Remove the fee transaction.
            fee_store.remove(&transaction_id).unwrap();

            // Ensure the fee does not exist.
            let candidate = fee_store.get_fee(&transaction_id).unwrap();
            assert_eq!(None, candidate);
        }
    }

    /// A fee of each kind survives a reopen of the RocksDB fee store, and so does its removal.
    #[cfg(feature = "rocks")]
    #[test]
    #[ignore]
    fn test_insert_get_remove_rocksdb() {
        use crate::helpers::rocksdb::{FeeDB, TransitionDB};
        use std::sync::Arc;

        let rng = &mut TestRng::default();

        // Sample the fee transactions.
        let transaction_0 = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let transaction_1 = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let transaction_2 = snarkvm_ledger_test_helpers::sample_fee_public_signature_transaction(rng);
        let transactions = vec![transaction_0, transaction_1, transaction_2];

        for transaction in transactions {
            let (transaction_id, fee) = match transaction {
                Transaction::Fee(id, fee) => (id, fee),
                _ => unreachable!("Invalid transaction type - expected a fee transaction"),
            };

            let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
            let open = || {
                let transition_store = TransitionStore::<_, TransitionDB<_>>::open(storage_mode.clone()).unwrap();
                FeeDB::open(transition_store).unwrap()
            };

            // Insert the fee transaction.
            let fee_store = open();
            assert_eq!(None, fee_store.get_fee(&transaction_id).unwrap());
            fee_store.insert(transaction_id, &fee).unwrap();
            drop(fee_store);

            // Retrieve the fee after a reopen, and remove the fee transaction.
            let fee_store = open();
            assert_eq!(Some(fee), fee_store.get_fee(&transaction_id).unwrap());
            fee_store.remove(&transaction_id).unwrap();
            drop(fee_store);

            // Ensure the fee does not exist after a reopen.
            assert_eq!(None, open().get_fee(&transaction_id).unwrap());
        }
    }

    #[test]
    #[ignore]
    fn test_find_transaction_id() {
        let rng = &mut TestRng::default();

        // Sample the fee transactions.
        let transaction_0 = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let transaction_1 = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let transaction_2 = snarkvm_ledger_test_helpers::sample_fee_public_signature_transaction(rng);
        let transactions = vec![transaction_0, transaction_1, transaction_2];

        for transaction in transactions {
            let (transaction_id, fee) = match transaction {
                Transaction::Fee(id, fee) => (id, fee),
                _ => unreachable!("Invalid transaction type - expected a fee transaction"),
            };
            let fee_transition_id = fee.id();

            // Initialize a new transition store.
            let transition_store = TransitionStore::open(StorageMode::Test(None)).unwrap();
            // Initialize a new fee store.
            let fee_store = FeeMemory::open(transition_store).unwrap();

            // Ensure the fee does not exist.
            let candidate = fee_store.get_fee(&transaction_id).unwrap();
            assert_eq!(None, candidate);

            // Ensure the transaction ID is not found.
            let candidate = fee_store.find_transaction_id_from_transition_id(fee_transition_id).unwrap();
            assert_eq!(None, candidate);

            // Insert the fee transaction.
            fee_store.insert(transaction_id, &fee).unwrap();

            // Find the transaction ID.
            let candidate = fee_store.find_transaction_id_from_transition_id(fee_transition_id).unwrap();
            assert_eq!(Some(transaction_id), candidate);

            // Remove the fee transaction.
            fee_store.remove(&transaction_id).unwrap();

            // Ensure the transaction ID is not found.
            let candidate = fee_store.find_transaction_id_from_transition_id(fee_transition_id).unwrap();
            assert_eq!(None, candidate);
        }
    }

    /// Returns the sample fee of each kind, with the ID of its fee transaction.
    fn sample_fees(rng: &mut TestRng) -> Vec<(<CurrentNetwork as Network>::TransactionID, Fee<CurrentNetwork>)> {
        [
            snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng),
            snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng),
            snarkvm_ledger_test_helpers::sample_fee_public_signature_transaction(rng),
        ]
        .into_iter()
        .map(|transaction| match transaction {
            Transaction::Fee(id, fee) => (id, fee),
            _ => unreachable!("Invalid transaction type - expected a fee transaction"),
        })
        .collect()
    }

    /// Checks that `fee_store` returns an error for `fee` with a record commitments root in place of the global
    /// state root with the same field element, and stores no part of it.
    fn insert_with_commitments_root_fails<F: FeeStorage<CurrentNetwork>>(
        fee_store: &F,
        transaction_id: <CurrentNetwork as Network>::TransactionID,
        fee: &Fee<CurrentNetwork>,
    ) {
        let commitments_root = InclusionRoot::Commitments(fee.inclusion_root().to_field().into());
        let fee = Fee::from(fee.transition().clone(), commitments_root, fee.authorization().clone()).unwrap();

        assert!(fee_store.insert(transaction_id, &fee).is_err());
        assert_eq!(None, fee_store.get_fee(&transaction_id).unwrap());
        assert_eq!(None, fee_store.get_fee_transition_id(&transaction_id).unwrap());
        assert_eq!(None, fee_store.find_transaction_id_from_transition_id(fee.id()).unwrap());
        assert_eq!(None, fee_store.transition_store().get_transition(fee.id()).unwrap());
    }

    /// The fee map holds a global state root only.
    #[test]
    fn test_insert_with_commitments_root_fails() {
        let rng = &mut TestRng::default();

        for (transaction_id, fee) in sample_fees(rng) {
            let transition_store = TransitionStore::open(StorageMode::Test(None)).unwrap();
            let fee_store = FeeMemory::open(transition_store).unwrap();
            insert_with_commitments_root_fails(&fee_store, transaction_id, &fee);
        }
    }

    /// The fee map holds a global state root only, also in RocksDB.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insert_with_commitments_root_fails_rocksdb() {
        use crate::helpers::rocksdb::{FeeDB, TransitionDB};
        use std::sync::Arc;

        let rng = &mut TestRng::default();

        for (transaction_id, fee) in sample_fees(rng) {
            let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
            let open = || {
                let transition_store = TransitionStore::<_, TransitionDB<_>>::open(storage_mode.clone()).unwrap();
                FeeDB::open(transition_store).unwrap()
            };
            insert_with_commitments_root_fails(&open(), transaction_id, &fee);

            // The same fee with its global state root is stored, and survives a reopen.
            open().insert(transaction_id, &fee).unwrap();
            assert_eq!(Some(fee), open().get_fee(&transaction_id).unwrap());
        }
    }
}
