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
    FeeStorage,
    FeeStore,
    TransitionStore,
    atomic_batch_scope,
    helpers::{Map, MapRead},
};
use console::network::prelude::*;
use snarkvm_ledger_block::{Execution, InclusionRoot, Transaction, Transition};
use snarkvm_synthesizer_snark::Proof;
use snarkvm_utilities::StorageMode;

use anyhow::Result;
use core::marker::PhantomData;
use std::borrow::Cow;

/// A row of the inclusion map: the inclusion root of an execution, and its proof.
///
/// The row is the field element of the root, a tag byte, and then the proof if there is one. The tag is one of
/// `inclusion_row_tag`, and gives the kind of the root and whether a proof follows.
///
/// A row with a global state root has the bincode encoding of `(N::StateRoot, Option<Proof<N>>)`. A build that
/// knows only that encoding fails on a tag above `1`, so the store stamps the storage version before it holds a
/// record commitments root: see [`ExecutionStorage::allow_commitments_roots`].
#[derive(Clone, PartialEq, Eq)]
pub struct InclusionRow<N: Network>(pub InclusionRoot<N>, pub Option<Proof<N>>);

/// The tag bytes of the rows of the inclusion map.
///
/// The inclusion map stores these tags, so a tag keeps its value and its meaning. A new kind of root takes values
/// that no tag has had.
mod inclusion_row_tag {
    /// A global state root and no proof.
    pub(super) const STATE_ROOT: u8 = 0;
    /// A global state root and a proof.
    pub(super) const STATE_ROOT_WITH_PROOF: u8 = 1;
    /// A record commitments root and no proof.
    pub(super) const COMMITMENTS_ROOT: u8 = 2;
    /// A record commitments root and a proof.
    pub(super) const COMMITMENTS_ROOT_WITH_PROOF: u8 = 3;
}

impl<N: Network> Serialize for InclusionRow<N> {
    /// Serializes the row as a tuple without a length.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self(inclusion_root, proof) = self;
        let root = N::StateRoot::from(inclusion_root.to_field());
        let tag = match (inclusion_root, proof) {
            (InclusionRoot::State(..), None) => inclusion_row_tag::STATE_ROOT,
            (InclusionRoot::State(..), Some(..)) => inclusion_row_tag::STATE_ROOT_WITH_PROOF,
            (InclusionRoot::Commitments(..), None) => inclusion_row_tag::COMMITMENTS_ROOT,
            (InclusionRoot::Commitments(..), Some(..)) => inclusion_row_tag::COMMITMENTS_ROOT_WITH_PROOF,
        };
        match proof {
            None => (root, tag).serialize(serializer),
            Some(proof) => (root, tag, proof).serialize(serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for InclusionRow<N> {
    /// Deserializes the row from a tuple without a length.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowVisitor<N: Network>(PhantomData<N>);

        impl<'de, N: Network> Visitor<'de> for RowVisitor<N> {
            type Value = InclusionRow<N>;

            fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
                formatter.write_str("a row of the inclusion map")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let root: N::StateRoot =
                    seq.next_element()?.ok_or_else(|| de::Error::custom("Missing execution inclusion root"))?;
                let tag: u8 = seq.next_element()?.ok_or_else(|| de::Error::custom("Missing inclusion row tag"))?;
                let invalid_tag = || de::Error::custom(format!("Invalid inclusion row tag '{tag}'"));
                let inclusion_root = match tag {
                    inclusion_row_tag::STATE_ROOT | inclusion_row_tag::STATE_ROOT_WITH_PROOF => {
                        InclusionRoot::State(root)
                    }
                    inclusion_row_tag::COMMITMENTS_ROOT | inclusion_row_tag::COMMITMENTS_ROOT_WITH_PROOF => {
                        InclusionRoot::Commitments((*root).into())
                    }
                    _ => return Err(invalid_tag()),
                };
                let proof = match tag {
                    inclusion_row_tag::STATE_ROOT | inclusion_row_tag::COMMITMENTS_ROOT => None,
                    inclusion_row_tag::STATE_ROOT_WITH_PROOF | inclusion_row_tag::COMMITMENTS_ROOT_WITH_PROOF => {
                        Some(seq.next_element()?.ok_or_else(|| de::Error::custom("Missing execution proof"))?)
                    }
                    _ => return Err(invalid_tag()),
                };
                Ok(InclusionRow(inclusion_root, proof))
            }
        }

        deserializer.deserialize_tuple(3, RowVisitor(PhantomData))
    }
}

/// A trait for execution storage.
///
/// This trait is sealed. Only snarkVM implements it.
pub trait ExecutionStorage<N: Network>: crate::sealed::Sealed + Clone + Send + Sync {
    /// The mapping of `transaction ID` to `([transition ID], has_fee)`.
    type IDMap: for<'a> Map<'a, N::TransactionID, (Vec<N::TransitionID>, bool)>;
    /// The mapping of `transition ID` to `transaction ID`.
    type ReverseIDMap: for<'a> Map<'a, N::TransitionID, N::TransactionID>;
    /// The mapping of `transaction ID` to `(inclusion root, (optional) proof)`.
    type InclusionMap: for<'a> Map<'a, N::TransactionID, InclusionRow<N>>;
    /// The fee storage.
    type FeeStorage: FeeStorage<N>;

    /// Initializes the execution storage.
    fn open(fee_store: FeeStore<N, Self::FeeStorage>) -> Result<Self>;

    /// Returns the ID map.
    fn id_map(&self) -> &Self::IDMap;
    /// Returns the reverse ID map.
    fn reverse_id_map(&self) -> &Self::ReverseIDMap;
    /// Returns the inclusion map.
    fn inclusion_map(&self) -> &Self::InclusionMap;
    /// Returns the fee store.
    fn fee_store(&self) -> &FeeStore<N, Self::FeeStorage>;
    /// Returns the transition store.
    fn transition_store(&self) -> &TransitionStore<N, <Self::FeeStorage as FeeStorage<N>>::TransitionStorage> {
        self.fee_store().transition_store()
    }

    /// Returns the storage mode.
    fn storage_mode(&self) -> &StorageMode {
        self.transition_store().storage_mode()
    }

    /// Starts an atomic batch write operation.
    fn start_atomic(&self) {
        self.id_map().start_atomic();
        self.reverse_id_map().start_atomic();
        self.inclusion_map().start_atomic();
        self.fee_store().start_atomic();
    }

    /// Checks if an atomic batch is in progress.
    fn is_atomic_in_progress(&self) -> bool {
        self.id_map().is_atomic_in_progress()
            || self.reverse_id_map().is_atomic_in_progress()
            || self.inclusion_map().is_atomic_in_progress()
            || self.fee_store().is_atomic_in_progress()
    }

    /// Checkpoints the atomic batch.
    fn atomic_checkpoint(&self) {
        self.id_map().atomic_checkpoint();
        self.reverse_id_map().atomic_checkpoint();
        self.inclusion_map().atomic_checkpoint();
        self.fee_store().atomic_checkpoint();
    }

    /// Clears the latest atomic batch checkpoint.
    fn clear_latest_checkpoint(&self) {
        self.id_map().clear_latest_checkpoint();
        self.reverse_id_map().clear_latest_checkpoint();
        self.inclusion_map().clear_latest_checkpoint();
        self.fee_store().clear_latest_checkpoint();
    }

    /// Rewinds the atomic batch to the previous checkpoint.
    fn atomic_rewind(&self) {
        self.id_map().atomic_rewind();
        self.reverse_id_map().atomic_rewind();
        self.inclusion_map().atomic_rewind();
        self.fee_store().atomic_rewind();
    }

    /// Aborts an atomic batch write operation.
    fn abort_atomic(&self) {
        self.id_map().abort_atomic();
        self.reverse_id_map().abort_atomic();
        self.inclusion_map().abort_atomic();
        self.fee_store().abort_atomic();
    }

    /// Finishes an atomic batch write operation.
    fn finish_atomic(&self) -> Result<()> {
        self.id_map().finish_atomic()?;
        self.reverse_id_map().finish_atomic()?;
        self.inclusion_map().finish_atomic()?;
        self.fee_store().finish_atomic()
    }

    /// Marks the storage as one that may hold an execution with a record commitments root, so that builds
    /// which cannot read the row of such an execution refuse to open it. Storage without a schema version does
    /// nothing.
    fn allow_commitments_roots(&self) -> Result<()> {
        Ok(())
    }

    /// Stores the given `execution transaction` pair into storage.
    fn insert(&self, transaction: &Transaction<N>) -> Result<()> {
        // Ensure the transaction is a execution.
        let (transaction_id, execution, fee) = match transaction {
            Transaction::Deploy(..) => bail!("Attempted to insert a deploy transaction into execution storage."),
            Transaction::Execute(transaction_id, _, execution, fee) => (transaction_id, execution, fee),
            Transaction::Fee(..) => bail!("Attempted to insert a fee transaction into execution storage."),
            Transaction::Builtin(..) => bail!("Attempted to insert a built-in transaction into execution storage."),
            Transaction::SignedExecution(..) => {
                bail!("Attempted to insert a signed execution into execution storage.")
            }
        };

        // Retrieve the transitions.
        let transitions = execution.transitions();
        // Retrieve the transition IDs.
        let transition_ids = execution.transitions().map(Transition::id).copied().collect();
        // Retrieve the inclusion root.
        let inclusion_root = execution.inclusion_root();
        // Retrieve the proof.
        let proof = execution.proof().cloned();

        // Mark the storage before it holds the first execution with a record commitments root.
        if inclusion_root.is_commitments() {
            self.allow_commitments_roots()?;
        }

        atomic_batch_scope!(self, {
            // Store the transition IDs.
            self.id_map().insert(*transaction_id, (transition_ids, fee.is_some()))?;

            // Store the execution.
            for transition in transitions {
                // Store the transition ID.
                self.reverse_id_map().insert(*transition.id(), *transaction_id)?;
                // Store the transition.
                self.transition_store().insert(transition)?;
            }

            // Store the inclusion root and proof.
            self.inclusion_map().insert(*transaction_id, InclusionRow(inclusion_root, proof))?;

            // Store the fee.
            if let Some(fee) = fee {
                // Store the fee.
                self.fee_store().insert(*transaction_id, fee)?;
            }

            Ok(())
        })
    }

    /// Removes the execution transaction for the given `transaction ID`.
    fn remove(&self, transaction_id: &N::TransactionID) -> Result<()> {
        // Retrieve the transition IDs and fee boolean.
        let Some((transition_ids, has_fee)) = self.id_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
            bail!("Failed to get the transition IDs for the transaction '{transaction_id}'");
        };

        atomic_batch_scope!(self, {
            // Remove the transition IDs.
            self.id_map().remove(transaction_id)?;

            // Remove the execution.
            for transition_id in transition_ids {
                // Remove the transition ID.
                self.reverse_id_map().remove(&transition_id)?;
                // Remove the transition.
                self.transition_store().remove(&transition_id)?;
            }

            // Remove the inclusion root and proof.
            self.inclusion_map().remove(transaction_id)?;

            // Remove the fee.
            if has_fee {
                // Remove the fee.
                self.fee_store().remove(transaction_id)?;
            }

            Ok(())
        })
    }

    /// Returns the transaction ID that contains the given `transition ID`.
    fn find_transaction_id_from_transition_id(
        &self,
        transition_id: &N::TransitionID,
    ) -> Result<Option<N::TransactionID>> {
        // First, check if the transition ID is in the fee store.
        if let Some(transaction_id) = self.fee_store().find_transaction_id_from_transition_id(transition_id)? {
            return Ok(Some(transaction_id));
        }
        // Otherwise, check if the transition ID is in the reverse ID map.
        Ok(self.reverse_id_map().get_confirmed(transition_id)?.map(|x| *x))
    }

    /// Returns the execution for the given `transaction ID`.
    fn get_execution(&self, transaction_id: &N::TransactionID) -> Result<Option<Execution<N>>> {
        // Retrieve the transition IDs.
        let Some((transition_ids, _)) = self.id_map().get_confirmed(transaction_id)?.map(|x| x.into_owned()) else {
            return Ok(None);
        };

        // Retrieve the inclusion root and proof.
        let Some(InclusionRow(inclusion_root, proof)) =
            self.inclusion_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
            bail!("Failed to get the proof for the transaction '{transaction_id}'");
        };

        // Initialize a vector for the transitions.
        let mut transitions = Vec::new();

        // Retrieve the transitions.
        for transition_id in &transition_ids {
            match self.transition_store().get_transition(transition_id)? {
                Some(transition) => transitions.push(transition),
                None => bail!("Failed to get transition '{transition_id}' for transaction '{transaction_id}'"),
            };
        }

        // Return the execution.
        Ok(Some(Execution::from(transitions.into_iter(), inclusion_root, proof)?))
    }

    /// Returns the transaction for the given `transaction ID`.
    fn get_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<Transaction<N>>> {
        // Retrieve the transition IDs and fee boolean.
        let Some((transition_ids, has_fee)) = self.id_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
            return Ok(None);
        };

        // Retrieve the inclusion root and proof.
        let Some(InclusionRow(inclusion_root, proof)) =
            self.inclusion_map().get_confirmed(transaction_id)?.map(|x| x.into_owned())
        else {
            bail!("Failed to get the proof for the transaction '{transaction_id}'");
        };

        // Initialize a vector for the transitions.
        let mut transitions = Vec::new();

        // Retrieve the transitions.
        for transition_id in &transition_ids {
            match self.transition_store().get_transition(transition_id)? {
                Some(transition) => transitions.push(transition),
                None => bail!("Failed to get transition '{transition_id}' for transaction '{transaction_id}'"),
            };
        }

        // Construct the execution.
        let execution = Execution::from(transitions.into_iter(), inclusion_root, proof)?;

        // Retrieve the fee.
        let fee = match has_fee {
            true => {
                let Some(fee) = self.fee_store().get_fee(transaction_id)? else {
                    bail!("Failed to get the fee for transaction '{transaction_id}'");
                };
                Some(fee)
            }
            false => None,
        };

        // Construct the transaction.
        let execution_id = execution.to_execution_id()?;
        Ok(Some(Transaction::Execute(*transaction_id, execution_id, Box::new(execution), fee)))
    }
}

/// The execution store.
#[derive(Clone)]
pub struct ExecutionStore<N: Network, E: ExecutionStorage<N>> {
    /// The execution storage.
    storage: E,
    /// PhantomData.
    _phantom: PhantomData<N>,
}

impl<N: Network, E: ExecutionStorage<N>> ExecutionStore<N, E> {
    /// Initializes the execution store.
    pub fn open(fee_store: FeeStore<N, E::FeeStorage>) -> Result<Self> {
        // Initialize the execution storage.
        let storage = E::open(fee_store)?;
        // Return the execution store.
        Ok(Self { storage, _phantom: PhantomData })
    }

    /// Initializes an execution store from storage.
    pub fn from(storage: E) -> Self {
        Self { storage, _phantom: PhantomData }
    }

    /// Stores the given `execution transaction` into storage.
    pub fn insert(&self, transaction: &Transaction<N>) -> Result<()> {
        self.storage.insert(transaction)
    }

    /// Removes the transaction for the given `transaction ID`.
    pub fn remove(&self, transaction_id: &N::TransactionID) -> Result<()> {
        self.storage.remove(transaction_id)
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

impl<N: Network, E: ExecutionStorage<N>> ExecutionStore<N, E> {
    /// Returns the transaction for the given `transaction ID`.
    pub fn get_transaction(&self, transaction_id: &N::TransactionID) -> Result<Option<Transaction<N>>> {
        self.storage.get_transaction(transaction_id)
    }

    /// Returns the execution for the given `transaction ID`.
    pub fn get_execution(&self, transaction_id: &N::TransactionID) -> Result<Option<Execution<N>>> {
        self.storage.get_execution(transaction_id)
    }
}

impl<N: Network, E: ExecutionStorage<N>> ExecutionStore<N, E> {
    /// Returns the transaction ID that executed the given `transition ID`.
    pub fn find_transaction_id_from_transition_id(
        &self,
        transition_id: &N::TransitionID,
    ) -> Result<Option<N::TransactionID>> {
        self.storage.find_transaction_id_from_transition_id(transition_id)
    }
}

impl<N: Network, E: ExecutionStorage<N>> ExecutionStore<N, E> {
    /// Returns an iterator over the execution transaction IDs, for all executions.
    pub(crate) fn execution_transaction_ids(&self) -> impl '_ + Iterator<Item = Cow<'_, N::TransactionID>> {
        self.storage.id_map().keys_confirmed()
    }

    /// Returns the IDs of the execution transitions of the transaction `transaction_id`, in order, and
    /// whether it has a fee.
    pub(crate) fn get_transition_ids(
        &self,
        transaction_id: &N::TransactionID,
    ) -> Result<Option<(Vec<N::TransitionID>, bool)>> {
        Ok(self.storage.id_map().get_confirmed(transaction_id)?.map(|ids| ids.into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransitionStore, helpers::memory::ExecutionMemory};

    type CurrentNetwork = console::network::MainnetV0;

    fn insert_get_remove(transaction: Transaction<CurrentNetwork>) -> Result<()> {
        let transaction_id = transaction.id();

        // Initialize a new transition store.
        let transition_store = TransitionStore::open(StorageMode::Test(None))?;
        // Initialize a new fee store.
        let fee_store = FeeStore::open(transition_store).unwrap();
        // Initialize a new execution store.
        let execution_store = ExecutionMemory::open(fee_store)?;

        // Ensure the execution transaction does not exist.
        let candidate = execution_store.get_transaction(&transaction_id)?;
        assert_eq!(None, candidate);

        // Insert the execution transaction.
        execution_store.insert(&transaction)?;

        // Retrieve the execution.
        let candidate = execution_store.get_execution(&transaction_id)?;
        assert_eq!(transaction.execution(), candidate.as_ref());

        // Retrieve the execution transaction.
        let candidate = execution_store.get_transaction(&transaction_id)?;
        assert_eq!(Some(transaction), candidate);

        // Remove the execution.
        execution_store.remove(&transaction_id)?;

        // Ensure the execution transaction does not exist.
        let candidate = execution_store.get_transaction(&transaction_id)?;
        assert_eq!(None, candidate);

        Ok(())
    }

    fn find_transaction_id(transaction: Transaction<CurrentNetwork>) -> Result<()> {
        let transaction_id = transaction.id();

        // Ensure the transaction is an Execution.
        if matches!(transaction, Transaction::Deploy(..)) {
            bail!("Invalid transaction type");
        }

        // Initialize a new transition store.
        let transition_store = TransitionStore::open(StorageMode::Test(None))?;
        // Initialize a new fee store.
        let fee_store = FeeStore::open(transition_store).unwrap();
        // Initialize a new execution store.
        let execution_store = ExecutionMemory::open(fee_store)?;

        // Ensure the execution transaction does not exist.
        let candidate = execution_store.get_transaction(&transaction_id)?;
        assert_eq!(None, candidate);

        for transition_id in transaction.transition_ids() {
            // Ensure the transaction ID is not found.
            let candidate = execution_store.find_transaction_id_from_transition_id(transition_id).unwrap();
            assert_eq!(None, candidate);

            // Insert the execution.
            execution_store.insert(&transaction)?;

            // Find the transaction ID.
            let candidate = execution_store.find_transaction_id_from_transition_id(transition_id).unwrap();
            assert_eq!(Some(transaction_id), candidate);

            // Remove the execution.
            execution_store.remove(&transaction_id)?;

            // Ensure the transaction ID is not found.
            let candidate = execution_store.find_transaction_id_from_transition_id(transition_id).unwrap();
            assert_eq!(None, candidate);
        }

        Ok(())
    }

    #[test]
    fn test_insert_get_remove() {
        let rng = &mut TestRng::default();

        // Sample the execution transaction.
        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        insert_get_remove(transaction).unwrap();

        // Sample the execution transaction.
        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(false, rng, 0);
        insert_get_remove(transaction).unwrap();
    }

    #[test]
    fn test_find_transaction_id() {
        let rng = &mut TestRng::default();

        // Sample the execution transaction.
        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        find_transaction_id(transaction).unwrap();

        // Sample the execution transaction.
        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(false, rng, 0);
        find_transaction_id(transaction).unwrap();
    }

    /// Returns `transaction`, and `transaction` with a record commitments root in its execution, in its fee, and in
    /// both.
    fn with_each_root_kind(transaction: &Transaction<CurrentNetwork>) -> [Transaction<CurrentNetwork>; 4] {
        [(false, false), (true, false), (false, true), (true, true)].map(|(in_execution, in_fee)| {
            snarkvm_ledger_test_helpers::execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee)
        })
    }

    /// Checks that `open` returns a store that holds `transaction` after an insert and does not after a removal. Each
    /// read is from a store that `open` returns anew, and compares the kind of each root.
    fn insert_get_remove_with<E: ExecutionStorage<CurrentNetwork>>(
        open: impl Fn() -> Result<E>,
        transaction: &Transaction<CurrentNetwork>,
    ) -> Result<()> {
        let transaction_id = transaction.id();
        let Transaction::Execute(_, _, execution, Some(fee)) = transaction else {
            bail!("Expected an execution with a fee")
        };

        assert_eq!(None, open()?.get_transaction(&transaction_id)?);
        open()?.insert(transaction)?;

        let execution_store = open()?;
        let Some(candidate) = execution_store.get_transaction(&transaction_id)? else {
            bail!("Expected a transaction")
        };
        assert_eq!(*transaction, candidate);
        let Some(candidate) = execution_store.get_execution(&transaction_id)? else { bail!("Expected an execution") };
        assert_eq!(**execution, candidate);
        assert_eq!(execution.inclusion_root(), candidate.inclusion_root());
        let Some(candidate) = execution_store.fee_store().get_fee(&transaction_id)? else { bail!("Expected a fee") };
        assert_eq!(*fee, candidate);
        assert_eq!(fee.inclusion_root(), candidate.inclusion_root());
        drop(execution_store);

        open()?.remove(&transaction_id)?;
        let execution_store = open()?;
        assert_eq!(None, execution_store.get_transaction(&transaction_id)?);
        assert_eq!(None, execution_store.get_execution(&transaction_id)?);
        assert_eq!(None, execution_store.fee_store().get_fee(&transaction_id)?);
        Ok(())
    }

    /// The store returns a transaction with the kind of the root of its execution and of its fee.
    #[test]
    fn test_insert_get_remove_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        for is_fee_private in [true, false] {
            let transaction =
                snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(is_fee_private, rng, 0);
            for transaction in with_each_root_kind(&transaction) {
                let transition_store = TransitionStore::open(StorageMode::Test(None))?;
                let execution_store = ExecutionMemory::open(FeeStore::open(transition_store)?)?;
                insert_get_remove_with(|| Ok(execution_store.clone()), &transaction)?;
            }
        }
        Ok(())
    }

    /// The rows of RocksDB hold the kind of the root of an execution and of a fee: the store returns it after a
    /// reopen.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_insert_get_remove_with_commitments_root_rocksdb() -> Result<()> {
        use crate::helpers::rocksdb::{ExecutionDB, FeeDB, TransitionDB};
        use std::sync::Arc;

        let rng = &mut TestRng::default();

        for is_fee_private in [true, false] {
            let transaction =
                snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(is_fee_private, rng, 0);
            for transaction in with_each_root_kind(&transaction) {
                let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir()?)));
                let open = || -> Result<ExecutionDB<CurrentNetwork>> {
                    let transition_store = TransitionStore::<_, TransitionDB<_>>::open(storage_mode.clone())?;
                    ExecutionDB::open(FeeStore::<_, FeeDB<_>>::open(transition_store)?)
                };
                insert_get_remove_with(open, &transaction)?;
            }
        }
        Ok(())
    }

    /// The tuple whose encoding a row with a global state root has.
    type StateRootRow = (<CurrentNetwork as Network>::StateRoot, Option<Proof<CurrentNetwork>>);

    /// Returns the execution of `transaction`, with and without its proof.
    fn sample_executions(transaction: &Transaction<CurrentNetwork>) -> Result<Vec<Execution<CurrentNetwork>>> {
        let Transaction::Execute(_, _, execution, _) = transaction else { bail!("Expected an execution") };
        let without_proof = Execution::from(execution.transitions().cloned(), execution.inclusion_root(), None)?;
        Ok(vec![without_proof, (**execution).clone()])
    }

    /// Returns the offset of the tag byte in a row.
    fn tag_offset(execution: &Execution<CurrentNetwork>) -> usize {
        let state_root: <CurrentNetwork as Network>::StateRoot = execution.inclusion_root().to_field().into();
        bincode::serialize(&state_root).unwrap().len()
    }

    /// A row with a global state root has the encoding of the row tuple, with the tags `0` and `1`.
    #[test]
    fn test_row_with_state_root_is_the_tuple() -> Result<()> {
        let rng = &mut TestRng::default();

        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        let mut tags = Vec::with_capacity(2);
        for execution in sample_executions(&transaction)? {
            assert!(!execution.inclusion_root().is_commitments());
            let tuple: StateRootRow = (execution.inclusion_root().to_field().into(), execution.proof().cloned());
            let row = InclusionRow(execution.inclusion_root(), execution.proof().cloned());
            let tuple_bytes = bincode::serialize(&tuple)?;
            let row_bytes = bincode::serialize(&row)?;
            assert_eq!(tuple_bytes, row_bytes);
            tags.push(row_bytes[tag_offset(&execution)]);

            // Each type reads the bytes of the other.
            assert!(row == bincode::deserialize::<InclusionRow<CurrentNetwork>>(&tuple_bytes)?);
            assert!(tuple == bincode::deserialize::<StateRootRow>(&row_bytes)?);
        }
        assert_eq!(tags, [0, 1]);
        Ok(())
    }

    /// A row with a record commitments root differs from the row with a global state root of the same field element
    /// in the tag byte alone, which is `2` or `3`.
    #[test]
    fn test_row_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        let mut tags = Vec::with_capacity(2);
        for execution in sample_executions(&transaction)? {
            let offset = tag_offset(&execution);
            let commitments_root = InclusionRoot::Commitments(execution.inclusion_root().to_field().into());
            let state_bytes =
                bincode::serialize(&InclusionRow(execution.inclusion_root(), execution.proof().cloned()))?;
            let row = InclusionRow(commitments_root, execution.proof().cloned());
            let commitments_bytes = bincode::serialize(&row)?;

            let mut expected = state_bytes.clone();
            expected[offset] += 2;
            assert_eq!(expected, commitments_bytes);
            tags.push(commitments_bytes[offset]);

            let candidate = bincode::deserialize::<InclusionRow<CurrentNetwork>>(&commitments_bytes)?;
            assert!(row == candidate);
            assert!(candidate.0.is_commitments());

            // The row tuple does not read the tag.
            assert!(bincode::deserialize::<StateRootRow>(&commitments_bytes).is_err());
        }
        assert_eq!(tags, [2, 3]);
        Ok(())
    }

    /// A row with a tag above `3` is not a row.
    #[test]
    fn test_row_with_unknown_tag_fails() -> Result<()> {
        let rng = &mut TestRng::default();

        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        for execution in sample_executions(&transaction)? {
            let offset = tag_offset(&execution);
            let mut bytes = bincode::serialize(&InclusionRow(execution.inclusion_root(), execution.proof().cloned()))?;
            for tag in 4..=u8::MAX {
                bytes[offset] = tag;
                assert!(bincode::deserialize::<InclusionRow<CurrentNetwork>>(&bytes).is_err(), "tag {tag}");
            }
        }
        Ok(())
    }

    /// A store reads the rows that the row tuple wrote, and writes rows that the row tuple reads.
    #[cfg(feature = "rocks")]
    #[test]
    fn test_state_root_rows_are_the_tuple_rocksdb() -> Result<()> {
        use crate::helpers::rocksdb::{self, DataMap, Database, ExecutionDB, FeeDB, MapID, TransitionDB};
        use std::sync::Arc;

        const ID: u16 = <CurrentNetwork as Network>::ID;
        type TupleMap = DataMap<<CurrentNetwork as Network>::TransactionID, StateRootRow>;

        let rng = &mut TestRng::default();

        let transaction = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        let transaction_id = transaction.id();
        let Transaction::Execute(_, _, execution, _) = &transaction else { bail!("Expected an execution") };
        let tuple: StateRootRow = (execution.inclusion_root().to_field().into(), execution.proof().cloned());

        let storage_mode = StorageMode::new_test(Some(Arc::new(tempfile::tempdir()?)));
        let open = || -> Result<ExecutionDB<CurrentNetwork>> {
            let transition_store = TransitionStore::<_, TransitionDB<_>>::open(storage_mode.clone())?;
            ExecutionDB::open(FeeStore::<_, FeeDB<_>>::open(transition_store)?)
        };
        let open_tuple_map = || -> Result<TupleMap> {
            rocksdb::RocksDB::open_map(ID, storage_mode.clone(), MapID::Execution(rocksdb::ExecutionMap::Inclusion))
        };

        // The row tuple reads a row that the store wrote.
        let execution_store = open()?;
        execution_store.insert(&transaction)?;
        let tuple_map = open_tuple_map()?;
        let Some(candidate) = tuple_map.get_confirmed(&transaction_id)? else { bail!("Expected a row") };
        assert!(tuple == candidate.into_owned());

        // The store reads a row that the row tuple wrote.
        let other_root: <CurrentNetwork as Network>::StateRoot =
            console::types::Field::<CurrentNetwork>::rand(rng).into();
        tuple_map.insert(transaction_id, (other_root, tuple.1.clone()))?;
        let Some(candidate) = execution_store.get_execution(&transaction_id)? else { bail!("Expected an execution") };
        assert_eq!(InclusionRoot::State(other_root), candidate.inclusion_root());
        assert_eq!(execution.proof(), candidate.proof());
        Ok(())
    }
}
