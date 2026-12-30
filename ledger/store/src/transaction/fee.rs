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

/// A row of the fee map: the ID of the fee transition, the inclusion root of the fee, and its authorization.
///
/// The row is the transition ID, the field element of the root, a tag byte, and then the proof, or the signature
/// and `tvk`, of the authorization. The tag is one of `fee_row_tag`, and gives the kind of the root and the
/// variant of the authorization.
///
/// A row with a global state root has the bincode encoding of `(N::TransitionID, N::StateRoot, FeeAuthorization<N>)`.
/// A build that knows only that encoding fails on a tag above `2`, so the store stamps the storage version before
/// it holds a record commitments root: see [`FeeStorage::allow_commitments_roots`].
#[derive(Clone, PartialEq, Eq)]
pub struct FeeRow<N: Network>(pub N::TransitionID, pub InclusionRoot<N>, pub FeeAuthorization<N>);

/// The tag bytes of the rows of the fee map.
///
/// The fee map stores these tags, so a tag keeps its value and its meaning. A new kind of root or a new variant of
/// the authorization takes values that no tag has had.
mod fee_row_tag {
    /// A global state root and no authorization.
    pub(super) const STATE_ROOT: u8 = 0;
    /// A global state root and a proof.
    pub(super) const STATE_ROOT_WITH_PROOF: u8 = 1;
    /// A global state root and a signature.
    pub(super) const STATE_ROOT_WITH_SIGNATURE: u8 = 2;
    /// A record commitments root and no authorization.
    pub(super) const COMMITMENTS_ROOT: u8 = 3;
    /// A record commitments root and a proof.
    pub(super) const COMMITMENTS_ROOT_WITH_PROOF: u8 = 4;
    /// A record commitments root and a signature.
    pub(super) const COMMITMENTS_ROOT_WITH_SIGNATURE: u8 = 5;
}

impl<N: Network> Serialize for FeeRow<N> {
    /// Serializes the row as a tuple without a length.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self(transition_id, inclusion_root, authorization) = self;
        let root = N::StateRoot::from(inclusion_root.to_field());
        let tag = match (inclusion_root, authorization) {
            (InclusionRoot::State(..), FeeAuthorization::None) => fee_row_tag::STATE_ROOT,
            (InclusionRoot::State(..), FeeAuthorization::Proof(..)) => fee_row_tag::STATE_ROOT_WITH_PROOF,
            (InclusionRoot::State(..), FeeAuthorization::Signature(..)) => fee_row_tag::STATE_ROOT_WITH_SIGNATURE,
            (InclusionRoot::Commitments(..), FeeAuthorization::None) => fee_row_tag::COMMITMENTS_ROOT,
            (InclusionRoot::Commitments(..), FeeAuthorization::Proof(..)) => fee_row_tag::COMMITMENTS_ROOT_WITH_PROOF,
            (InclusionRoot::Commitments(..), FeeAuthorization::Signature(..)) => {
                fee_row_tag::COMMITMENTS_ROOT_WITH_SIGNATURE
            }
        };
        match authorization {
            FeeAuthorization::None => (transition_id, root, tag).serialize(serializer),
            FeeAuthorization::Proof(proof) => (transition_id, root, tag, proof).serialize(serializer),
            FeeAuthorization::Signature(signature) => {
                let (signature, tvk) = signature.as_ref();
                (transition_id, root, tag, signature, tvk).serialize(serializer)
            }
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for FeeRow<N> {
    /// Deserializes the row from a tuple without a length.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowVisitor<N: Network>(PhantomData<N>);

        impl<'de, N: Network> Visitor<'de> for RowVisitor<N> {
            type Value = FeeRow<N>;

            fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
                formatter.write_str("a row of the fee map")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let transition_id =
                    seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee transition ID"))?;
                let root: N::StateRoot =
                    seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee inclusion root"))?;
                let tag: u8 = seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee row tag"))?;
                let invalid_tag = || de::Error::custom(format!("Invalid fee row tag '{tag}'"));
                let inclusion_root = match tag {
                    fee_row_tag::STATE_ROOT
                    | fee_row_tag::STATE_ROOT_WITH_PROOF
                    | fee_row_tag::STATE_ROOT_WITH_SIGNATURE => InclusionRoot::State(root),
                    fee_row_tag::COMMITMENTS_ROOT
                    | fee_row_tag::COMMITMENTS_ROOT_WITH_PROOF
                    | fee_row_tag::COMMITMENTS_ROOT_WITH_SIGNATURE => InclusionRoot::Commitments((*root).into()),
                    _ => return Err(invalid_tag()),
                };
                let authorization = match tag {
                    fee_row_tag::STATE_ROOT | fee_row_tag::COMMITMENTS_ROOT => FeeAuthorization::None,
                    fee_row_tag::STATE_ROOT_WITH_PROOF | fee_row_tag::COMMITMENTS_ROOT_WITH_PROOF => {
                        FeeAuthorization::Proof(
                            seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee proof"))?,
                        )
                    }
                    fee_row_tag::STATE_ROOT_WITH_SIGNATURE | fee_row_tag::COMMITMENTS_ROOT_WITH_SIGNATURE => {
                        FeeAuthorization::new_signature(
                            seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee signature"))?,
                            seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee tvk"))?,
                        )
                    }
                    _ => return Err(invalid_tag()),
                };
                Ok(FeeRow(transition_id, inclusion_root, authorization))
            }
        }

        deserializer.deserialize_tuple(5, RowVisitor(PhantomData))
    }
}

/// A trait for fee storage.
///
/// This trait is sealed. Only snarkVM implements it.
pub trait FeeStorage<N: Network>: crate::sealed::Sealed + Clone + Send + Sync {
    /// The mapping of `transaction ID` to `(fee transition ID, inclusion root, authorization)`.
    type FeeMap: for<'a> Map<'a, N::TransactionID, FeeRow<N>>;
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

    /// Marks the storage as one that may hold a fee with a record commitments root, so that builds which
    /// cannot read the row of such a fee refuse to open it. Storage without a schema version does nothing.
    fn allow_commitments_roots(&self) -> Result<()> {
        Ok(())
    }

    /// Stores the given `(transaction ID, fee)` pair into storage.
    fn insert(&self, transaction_id: N::TransactionID, fee: &Fee<N>) -> Result<()> {
        // Mark the storage before it holds the first fee that a signature authorizes.
        if fee.authorization().is_signature() {
            self.allow_signed_fees()?;
        }
        // Mark the storage before it holds the first fee with a record commitments root.
        if fee.inclusion_root().is_commitments() {
            self.allow_commitments_roots()?;
        }

        atomic_batch_scope!(self, {
            // Store the fee.
            self.fee_map().insert(
                transaction_id,
                FeeRow(*fee.transition_id(), fee.inclusion_root(), fee.authorization().clone()),
            )?;
            self.reverse_fee_map().insert(*fee.transition_id(), transaction_id)?;

            // Store the fee transition.
            self.transition_store().insert(fee)?;

            Ok(())
        })
    }

    /// Removes the fee for the given `transaction ID`.
    fn remove(&self, transaction_id: &N::TransactionID) -> Result<()> {
        // Retrieve the fee transition ID.
        let Some(FeeRow(transition_id, _, _)) = self.fee_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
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
        let Some(FeeRow(fee_transition_id, inclusion_root, authorization)) =
            self.fee_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
            return Ok(None);
        };
        // Retrieve the fee transition.
        match self.transition_store().get_transition(&fee_transition_id)? {
            Some(transition) => Ok(Some(Fee::from_unchecked(transition, inclusion_root, authorization))),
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

    /// Checks that `open` returns a store that holds `fee` after an insert and does not after a removal. Each read is
    /// from a store that `open` returns anew, and compares the kind of the root.
    fn insert_get_remove_with<F: FeeStorage<CurrentNetwork>>(
        open: impl Fn() -> F,
        transaction_id: <CurrentNetwork as Network>::TransactionID,
        fee: &Fee<CurrentNetwork>,
    ) {
        assert_eq!(None, open().get_fee(&transaction_id).unwrap());
        open().insert(transaction_id, fee).unwrap();

        let fee_store = open();
        let candidate = fee_store.get_fee(&transaction_id).unwrap().unwrap();
        assert_eq!(*fee, candidate);
        assert_eq!(fee.inclusion_root(), candidate.inclusion_root());
        assert_eq!(Some(*fee.id()), fee_store.get_fee_transition_id(&transaction_id).unwrap());
        assert_eq!(Some(transaction_id), fee_store.find_transaction_id_from_transition_id(fee.id()).unwrap());
        drop(fee_store);

        open().remove(&transaction_id).unwrap();
        let fee_store = open();
        assert_eq!(None, fee_store.get_fee(&transaction_id).unwrap());
        assert_eq!(None, fee_store.get_fee_transition_id(&transaction_id).unwrap());
        assert_eq!(None, fee_store.find_transaction_id_from_transition_id(fee.id()).unwrap());
    }

    /// The store returns a fee of each kind of authorization with the kind of its root.
    #[test]
    fn test_insert_get_remove_with_commitments_root() {
        let rng = &mut TestRng::default();

        for (transaction_id, fee) in sample_fees(rng) {
            for fee in [fee.clone(), snarkvm_ledger_test_helpers::fee_with_flipped_root_kind(&fee)] {
                let transition_store = TransitionStore::open(StorageMode::Test(None)).unwrap();
                let fee_store = FeeMemory::open(transition_store).unwrap();
                insert_get_remove_with(|| fee_store.clone(), transaction_id, &fee);
            }
        }
    }

    /// The rows of RocksDB hold the kind of the root of a fee of each kind of authorization: the store returns it
    /// after a reopen.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insert_get_remove_with_commitments_root_rocksdb() {
        use crate::helpers::rocksdb::{FeeDB, TransitionDB};
        use std::sync::Arc;

        let rng = &mut TestRng::default();

        for (transaction_id, fee) in sample_fees(rng) {
            for fee in [fee.clone(), snarkvm_ledger_test_helpers::fee_with_flipped_root_kind(&fee)] {
                let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
                let open = || {
                    let transition_store = TransitionStore::<_, TransitionDB<_>>::open(storage_mode.clone()).unwrap();
                    FeeDB::open(transition_store).unwrap()
                };
                insert_get_remove_with(open, transaction_id, &fee);
            }
        }
    }

    /// The tuple whose encoding a row with a global state root has.
    type StateRootRow = (
        <CurrentNetwork as Network>::TransitionID,
        <CurrentNetwork as Network>::StateRoot,
        FeeAuthorization<CurrentNetwork>,
    );

    /// Returns the sample fees, with the tags `1`, `1` and `2`, and a fee without an authorization, with the tag `0`.
    fn sample_fees_of_each_authorization(rng: &mut TestRng) -> Vec<Fee<CurrentNetwork>> {
        let mut fees: Vec<_> = sample_fees(rng).into_iter().map(|(_, fee)| fee).collect();
        fees.push(Fee::from_unchecked(fees[1].transition().clone(), fees[1].inclusion_root(), FeeAuthorization::None));
        fees
    }

    /// Returns the row tuple of `fee` with its root as a global state root.
    fn state_root_row(fee: &Fee<CurrentNetwork>) -> StateRootRow {
        (*fee.transition_id(), fee.inclusion_root().to_field().into(), fee.authorization().clone())
    }

    /// Returns the row of `fee`.
    fn fee_row(fee: &Fee<CurrentNetwork>) -> FeeRow<CurrentNetwork> {
        FeeRow(*fee.transition_id(), fee.inclusion_root(), fee.authorization().clone())
    }

    /// Returns the offset of the tag byte in the row of `fee`.
    fn tag_offset(fee: &Fee<CurrentNetwork>) -> usize {
        let (transition_id, state_root, _) = state_root_row(fee);
        bincode::serialize(&(transition_id, state_root)).unwrap().len()
    }

    /// A row with a global state root has the encoding of the row tuple, with the tags `0`, `1` and `2`.
    #[test]
    fn test_row_with_state_root_is_the_tuple() {
        let rng = &mut TestRng::default();

        let fees = sample_fees_of_each_authorization(rng);
        let mut tags = Vec::with_capacity(fees.len());
        for fee in fees {
            assert!(!fee.inclusion_root().is_commitments());
            let tuple_bytes = bincode::serialize(&state_root_row(&fee)).unwrap();
            let row_bytes = bincode::serialize(&fee_row(&fee)).unwrap();
            assert_eq!(tuple_bytes, row_bytes);
            tags.push(row_bytes[tag_offset(&fee)]);

            // Each type reads the bytes of the other.
            assert!(fee_row(&fee) == bincode::deserialize::<FeeRow<CurrentNetwork>>(&tuple_bytes).unwrap());
            assert!(state_root_row(&fee) == bincode::deserialize::<StateRootRow>(&row_bytes).unwrap());
        }
        assert_eq!(tags, [1, 1, 2, 0]);
    }

    /// A row with a record commitments root differs from the row with a global state root of the same field element
    /// in the tag byte alone, which is `3`, `4` or `5`.
    #[test]
    fn test_row_with_commitments_root() {
        let rng = &mut TestRng::default();

        let fees = sample_fees_of_each_authorization(rng);
        let mut tags = Vec::with_capacity(fees.len());
        for fee in fees {
            let state_bytes = bincode::serialize(&fee_row(&fee)).unwrap();
            let commitments_fee = snarkvm_ledger_test_helpers::fee_with_flipped_root_kind(&fee);
            let commitments_bytes = bincode::serialize(&fee_row(&commitments_fee)).unwrap();

            let offset = tag_offset(&fee);
            let mut expected = state_bytes.clone();
            expected[offset] += 3;
            assert_eq!(expected, commitments_bytes);
            tags.push(commitments_bytes[offset]);

            let candidate = bincode::deserialize::<FeeRow<CurrentNetwork>>(&commitments_bytes).unwrap();
            assert!(fee_row(&commitments_fee) == candidate);
            assert!(candidate.1.is_commitments());

            // The row tuple does not read the tag.
            assert!(bincode::deserialize::<StateRootRow>(&commitments_bytes).is_err());
        }
        assert_eq!(tags, [4, 4, 5, 3]);
    }

    /// A row with a tag above `5` is not a row.
    #[test]
    fn test_row_with_unknown_tag_fails() {
        let rng = &mut TestRng::default();

        for (_, fee) in sample_fees(rng) {
            let offset = tag_offset(&fee);
            let mut bytes = bincode::serialize(&fee_row(&fee)).unwrap();
            for tag in 6..=u8::MAX {
                bytes[offset] = tag;
                assert!(bincode::deserialize::<FeeRow<CurrentNetwork>>(&bytes).is_err(), "tag {tag}");
            }
        }
    }

    /// A store reads the rows that the row tuple wrote, and writes rows that the row tuple reads.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_state_root_rows_are_the_tuple_rocksdb() {
        use crate::helpers::rocksdb::{self, DataMap, Database, FeeDB, MapID, TransitionDB};
        use std::sync::Arc;

        const ID: u16 = <CurrentNetwork as Network>::ID;
        type TupleMap = DataMap<<CurrentNetwork as Network>::TransactionID, StateRootRow>;

        let rng = &mut TestRng::default();

        for (transaction_id, fee) in sample_fees(rng) {
            let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir().unwrap())));
            let open = || {
                let transition_store = TransitionStore::<_, TransitionDB<_>>::open(storage_mode.clone()).unwrap();
                FeeDB::open(transition_store).unwrap()
            };
            let open_tuple_map = || -> TupleMap {
                rocksdb::RocksDB::open_map(ID, storage_mode.clone(), MapID::Fee(rocksdb::FeeMap::Fee)).unwrap()
            };

            // The store reads a row that the row tuple wrote.
            let fee_store = open();
            fee_store.transition_store().insert(fee.transition()).unwrap();
            open_tuple_map().insert(transaction_id, state_root_row(&fee)).unwrap();
            assert_eq!(Some(fee.clone()), fee_store.get_fee(&transaction_id).unwrap());
            assert_eq!(Some(*fee.id()), fee_store.get_fee_transition_id(&transaction_id).unwrap());

            // The row tuple reads a row that the store wrote.
            fee_store.remove(&transaction_id).unwrap();
            assert_eq!(None, fee_store.get_fee(&transaction_id).unwrap());
            fee_store.insert(transaction_id, &fee).unwrap();
            drop(fee_store);
            let candidate = open_tuple_map().get_confirmed(&transaction_id).unwrap().unwrap().into_owned();
            assert!(state_root_row(&fee) == candidate);
        }
    }
}
