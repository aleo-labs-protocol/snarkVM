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

#![allow(clippy::type_complexity)]

use super::*;
use crate::helpers::{Map, MapRead};

use snarkvm_utilities::{bytes::unchecked_deserialize, flatten_error};

use core::{fmt, fmt::Debug, hash::Hash, mem};
use indexmap::IndexMap;
use smallvec::SmallVec;
use std::{borrow::Cow, ops::Deref, path::Path, sync::atomic::Ordering, time::Instant};
use tracing::error;

#[derive(Clone)]
pub struct DataMap<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned>(
    pub(super) Arc<InnerDataMap<K, V>>,
);

impl<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned> Deref for DataMap<K, V> {
    type Target = InnerDataMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct InnerDataMap<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned> {
    pub(super) database: RocksDB,
    /// Whether the map is in the column family `BFT_CF` rather than the default one.
    pub(super) in_bft_cf: bool,
    pub(super) context: Vec<u8>,
    /// The tracker for whether a database transaction is in progress.
    pub(super) batch_in_progress: AtomicBool,
    /// Owner of the in-progress atomic batch (`0` = none).
    pub(super) atomic_owner: AtomicU64,
    /// The database transaction.
    pub(super) atomic_batch: Mutex<Vec<(K, Option<V>)>>,
    /// The checkpoint stack for the batched operations within the map.
    pub(super) checkpoints: Mutex<Vec<usize>>,
}

impl<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned> InnerDataMap<K, V> {
    /// Returns the column family that holds the map, unless it is the default one.
    fn cf(&self) -> Option<&rocksdb::ColumnFamily> {
        self.in_bft_cf.then(|| self.database.cf_handle(BFT_CF).expect("The BFT column family is open"))
    }

    /// Fails for a map outside the default column family, which the caller does not support.
    fn ensure_default_cf(&self) -> Result<()> {
        ensure!(!self.in_bft_cf, "This operation is not supported on a map in the BFT column family");
        Ok(())
    }

    /// Writes the entry now, outside the atomic batch.
    fn put_now(&self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<()> {
        match self.cf() {
            Some(cf) => Ok(self.database.put_cf(cf, key, value)?),
            None => Ok(self.database.put(key, value)?),
        }
    }

    /// Deletes the entry now, outside the atomic batch.
    fn delete_now(&self, key: impl AsRef<[u8]>) -> Result<()> {
        match self.cf() {
            Some(cf) => Ok(self.database.delete_cf(cf, key)?),
            None => Ok(self.database.delete(key)?),
        }
    }

    /// Returns a raw iterator over the map's column family.
    fn raw_iterator(&self) -> rocksdb::DBRawIterator<'_> {
        self.raw_iterator_opt(rocksdb::ReadOptions::default())
    }

    /// Returns a raw iterator over the map's column family, with the given options.
    fn raw_iterator_opt(&self, options: rocksdb::ReadOptions) -> rocksdb::DBRawIterator<'_> {
        match self.cf() {
            Some(cf) => self.database.raw_iterator_cf_opt(cf, options),
            None => self.database.raw_iterator_opt(options),
        }
    }

    /// Returns an iterator over the map's entries.
    fn prefix_iterator(&self) -> rocksdb::DBIterator<'_> {
        match self.cf() {
            Some(cf) => self.database.prefix_iterator_cf(cf, &self.context),
            None => self.database.prefix_iterator(&self.context),
        }
    }

    pub fn backup_database<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let checkpoint = rocksdb::checkpoint::Checkpoint::new(&self.database)?;
        checkpoint.create_checkpoint(path).map_err(|e| e.into_string())
    }

    /// Catches up with the primary instance; only applicable to secondary instances.
    pub fn catch_up_with_primary(&self) -> Result<()> {
        self.database
            .try_catch_up_with_primary()
            .map_err(|e| anyhow::anyhow!("Failed to catch up with the primary: {e}"))
    }

    /// Raises the database's schema version. See `schema::raise_storage_version`.
    pub(crate) fn raise_storage_version(&self, version: StorageVersion) -> Result<()> {
        schema::raise_storage_version(&self.database, self.database.network_id, version)
    }

    /// See `RocksDB::background_error_count`.
    pub(crate) fn background_error_count(&self) -> u64 {
        self.database.background_error_count()
    }

    /// See `RocksDB::background_error`.
    pub(crate) fn background_error(&self) -> Option<String> {
        self.database.background_error()
    }

    /// Reads RocksDB internal properties and publishes them to the metrics registry.
    /// Any map can be used since they all share the same underlying `RocksDB` instance.
    #[cfg(feature = "metrics")]
    pub fn export_rocksdb_metrics(&self) {
        self.database.export_rocksdb_metrics();
    }
}

/// An outside crate cannot implement the map traits for a `DataMap` with a key type that the impls below do not cover.
///
/// ```compile_fail,E0277
/// use serde::{Deserialize, Deserializer, Serialize, Serializer};
/// use snarkvm_console::prelude::Result;
/// use snarkvm_ledger_store::helpers::{MapRead, rocksdb::DataMap};
/// use std::{
///     borrow::{Borrow, Cow},
///     hash::Hash,
///     iter::Empty,
/// };
///
/// #[derive(Clone, PartialEq, Eq, Hash)]
/// struct Key;
///
/// impl Serialize for Key {
///     fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
///         serializer.serialize_unit()
///     }
/// }
///
/// impl<'de> Deserialize<'de> for Key {
///     fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
///         <()>::deserialize(deserializer).map(|()| Key)
///     }
/// }
///
/// impl<'a> MapRead<'a, Key, u8> for DataMap<Key, u8> {
///     type PendingIterator = Empty<(Cow<'a, Key>, Option<Cow<'a, u8>>)>;
///     type Iterator = Empty<(Cow<'a, Key>, Cow<'a, u8>)>;
///     type Keys = Empty<Cow<'a, Key>>;
///     type Values = Empty<Cow<'a, u8>>;
///
///     fn len_confirmed(&self) -> usize {
///         0
///     }
///
///     fn contains_key_confirmed<Q>(&self, _key: &Q) -> Result<bool>
///     where
///         Key: Borrow<Q>,
///         Q: PartialEq + Eq + Hash + Serialize + ?Sized,
///     {
///         Ok(false)
///     }
///
///     fn contains_key_speculative<Q>(&self, _key: &Q) -> Result<bool>
///     where
///         Key: Borrow<Q>,
///         Q: PartialEq + Eq + Hash + Serialize + ?Sized,
///     {
///         Ok(false)
///     }
///
///     fn get_confirmed<Q>(&'a self, _key: &Q) -> Result<Option<Cow<'a, u8>>>
///     where
///         Key: Borrow<Q>,
///         Q: PartialEq + Eq + Hash + Serialize + ?Sized,
///     {
///         Ok(None)
///     }
///
///     fn get_pending<Q>(&self, _key: &Q) -> Option<Option<u8>>
///     where
///         Key: Borrow<Q>,
///         Q: PartialEq + Eq + Hash + Serialize + ?Sized,
///     {
///         None
///     }
///
///     fn get_floor_confirmed<Q>(&'a self, _key: &Q) -> Result<Option<(Cow<'a, Key>, Cow<'a, u8>)>>
///     where
///         Key: Borrow<Q>,
///         Q: PartialEq + Eq + Hash + Serialize + ?Sized,
///     {
///         Ok(None)
///     }
///
///     fn iter_pending(&'a self) -> Self::PendingIterator {
///         std::iter::empty()
///     }
///
///     fn iter_confirmed(&'a self) -> Self::Iterator {
///         std::iter::empty()
///     }
///
///     fn keys_confirmed(&'a self) -> Self::Keys {
///         std::iter::empty()
///     }
///
///     fn values_confirmed(&'a self) -> Self::Values {
///         std::iter::empty()
///     }
/// }
/// ```
impl<
    K: Clone + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned + Send + Sync,
    V: Clone + Serialize + DeserializeOwned + Send + Sync,
> crate::sealed::SealedMap<K, V> for DataMap<K, V>
{
}

impl<
    'a,
    K: 'a + Clone + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned + Send + Sync,
    V: 'a + Clone + Serialize + DeserializeOwned + Send + Sync,
> Map<'a, K, V> for DataMap<K, V>
{
    ///
    /// Inserts the given key-value pair into the map.
    ///
    fn insert(&self, key: K, value: V) -> Result<()> {
        // Determine if an atomic batch is in progress.
        match self.is_atomic_in_progress() {
            // If a batch is in progress, add the key-value pair to the batch.
            true => {
                let start = Instant::now();
                self.atomic_batch.lock().push((key, Some(value)));
                crate::helpers::atomic_owner::record_lock_wait(start);
            }
            // Otherwise, insert the key-value pair directly into the map.
            false => {
                // Prepare the prefixed key and serialized value.
                let raw_key = self.create_prefixed_key(&key)?;
                let raw_value = bincode::serialize(&value)?;
                count_put(&self.context, &raw_key, &raw_value);
                self.put_now(raw_key, raw_value)?;
            }
        }

        Ok(())
    }

    ///
    /// Removes the key-value pair for the given key from the map.
    ///
    fn remove(&self, key: &K) -> Result<()> {
        // Determine if an atomic batch is in progress.
        match self.is_atomic_in_progress() {
            // If a batch is in progress, add the key to the batch.
            true => {
                self.atomic_batch.lock().push((key.clone(), None));
            }
            // Otherwise, remove the key-value pair directly from the map.
            false => {
                // Prepare the prefixed key.
                let raw_key = self.create_prefixed_key(key)?;
                self.delete_now(raw_key)?;
            }
        }

        Ok(())
    }

    ///
    /// Begins an atomic operation. Any further calls to `insert` and `remove` will be queued
    /// without an actual write taking place until `finish_atomic` is called.
    ///
    fn start_atomic(&self) {
        // Set the atomic batch flag to `true`.
        self.batch_in_progress.store(true, Ordering::SeqCst);
        crate::helpers::atomic_owner::claim(&self.atomic_owner);
        // Increment the atomic depth index.
        self.database.atomic_depth.fetch_add(1, Ordering::SeqCst);

        // Ensure that the atomic batch is empty.
        assert!(
            self.atomic_batch.lock().is_empty(),
            "Cannot start an atomic batch operation while another one is already in progress"
        );
        // Ensure that the database atomic batch is empty; skip this check if the atomic
        // writes are paused, as there may be pending operations.
        if !self.database.are_atomic_writes_paused() {
            assert!(
                self.database.atomic_batch.lock().is_empty(),
                "Cannot start a database atomic batch operation while another one is already in progress"
            );
        }
    }

    ///
    /// Checks whether an atomic operation is currently in progress. This can be done to ensure
    /// that lower-level operations don't start and finish their individual atomic write batch
    /// if they are already part of a larger one.
    ///
    fn is_atomic_in_progress(&self) -> bool {
        self.batch_in_progress.load(Ordering::SeqCst)
    }

    ///
    /// Saves the current list of pending operations, so that if `atomic_rewind` is called,
    /// we roll back all future operations, and return to the start of this checkpoint.
    ///
    fn atomic_checkpoint(&self) {
        // Push the current length of the atomic batch to the checkpoint stack.
        let batch_len = self.atomic_batch.lock().len();
        self.checkpoints.lock().push(batch_len);
    }

    ///
    /// Removes the latest atomic checkpoint.
    ///
    fn clear_latest_checkpoint(&self) {
        // Removes the latest checkpoint.
        let _ = self.checkpoints.lock().pop();
    }

    ///
    /// Removes all pending operations to the last `atomic_checkpoint`
    /// (or to `start_atomic` if no checkpoints have been created).
    ///
    fn atomic_rewind(&self) {
        // Acquire the write lock on the atomic batch.
        let mut atomic_batch = self.atomic_batch.lock();

        // Retrieve the last checkpoint.
        let checkpoint = self.checkpoints.lock().pop().unwrap_or(0);

        // Remove all operations after the checkpoint.
        atomic_batch.truncate(checkpoint);
    }

    ///
    /// Aborts the current atomic operation.
    ///
    fn abort_atomic(&self) {
        // Clear the atomic batch.
        self.atomic_batch.lock().clear();
        // Clear the checkpoint stack.
        self.checkpoints.lock().clear();
        // Set the atomic batch flag to `false`.
        self.batch_in_progress.store(false, Ordering::SeqCst);
        crate::helpers::atomic_owner::release(&self.atomic_owner);
        // Clear the database-wide atomic batch.
        self.database.atomic_batch.lock().clear();
        // Reset the atomic batch depth.
        self.database.atomic_depth.store(0, Ordering::SeqCst);
    }

    ///
    /// Finishes an atomic operation, performing all the queued writes.
    ///
    fn finish_atomic(&self) -> Result<()> {
        // Retrieve the atomic batch belonging to the map.
        let operations = core::mem::take(&mut *self.atomic_batch.lock());

        if !operations.is_empty() {
            // Insert the operations into an index map to remove any operations that would have been overwritten anyways.
            let operations: IndexMap<_, _> = IndexMap::from_iter(operations);

            // Prepare the key and value for each queued operation.
            //
            // Note: This step is taken to ensure (with 100% certainty) that there will be
            // no chance to fail partway through committing the queued operations.
            //
            // The expected behavior is that either all the operations will be committed
            // or none of them will be.
            let prepared_operations = operations
                .into_iter()
                .map(|(key, value)| match value {
                    Some(value) => Ok((self.create_prefixed_key(&key)?, Some(bincode::serialize(&value)?))),
                    None => Ok((self.create_prefixed_key(&key)?, None)),
                })
                .collect::<Result<Vec<_>>>()?;

            // Enqueue all the operations from the map in the database-wide batch.
            let mut atomic_batch = self.database.atomic_batch.lock();
            let cf = self.cf();
            for (raw_key, raw_value) in prepared_operations {
                if let Some(raw_value) = &raw_value {
                    count_put(&self.context, &raw_key, raw_value);
                }
                match (raw_value, cf) {
                    (Some(raw_value), None) => atomic_batch.put(raw_key, raw_value),
                    (Some(raw_value), Some(cf)) => atomic_batch.put_cf(cf, raw_key, raw_value),
                    (None, None) => atomic_batch.delete(raw_key),
                    (None, Some(cf)) => atomic_batch.delete_cf(cf, raw_key),
                };
            }
        }

        // Clear the checkpoint stack.
        self.checkpoints.lock().clear();
        // Set the atomic batch flag to `false`.
        self.batch_in_progress.store(false, Ordering::SeqCst);
        crate::helpers::atomic_owner::release(&self.atomic_owner);

        // Subtract the atomic depth index.
        let previous_atomic_depth = self.database.atomic_depth.fetch_sub(1, Ordering::SeqCst);

        // Ensure that the value of `atomic_depth` doesn't overflow, meaning that all the
        // calls to `start_atomic` have corresponding calls to `finish_atomic`.
        assert_ne!(
            previous_atomic_depth, 0,
            "Atomic depth underflow: finish_atomic called without corresponding start_atomic"
        );

        // If we're at depth 0, it is the final call to `finish_atomic` and the
        // atomic write batch can be physically executed. This is skipped if the
        // atomic writes are paused.
        if previous_atomic_depth == 1 && !self.database.are_atomic_writes_paused() {
            // Empty the collection of pending operations.
            let batch = mem::take(&mut *self.database.atomic_batch.lock());
            // Execute all the operations atomically.
            self.database.rocksdb.write(batch)?;
            // Ensure that the database atomic batch is empty.
            assert!(
                self.database.atomic_batch.lock().is_empty(),
                "The database atomic batch must be empty when finishing a write batch operation"
            );
        }

        Ok(())
    }

    ///
    /// Once called, the subsequent atomic write batches will be queued instead of being executed
    /// at the end of their scope. `unpause_atomic_writes` needs to be called in order to
    /// restore the usual behavior.
    ///
    fn pause_atomic_writes(&self) -> Result<()> {
        self.database.pause_atomic_writes()
    }

    ///
    /// Executes all of the queued writes as a single atomic operation and restores the usual
    /// behavior of atomic write batches that was altered by calling `pause_atomic_writes`.
    ///
    fn unpause_atomic_writes<const DISCARD_BATCH: bool>(&self) -> Result<()> {
        self.database.unpause_atomic_writes::<DISCARD_BATCH>()
    }
}

impl<
    'a,
    K: 'a + Clone + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned + Send + Sync,
    V: 'a + Clone + Serialize + DeserializeOwned + Send + Sync,
> MapRead<'a, K, V> for DataMap<K, V>
{
    type Iterator = Iter<'a, K, V>;
    type Keys = Keys<'a, K>;
    type PendingIterator =
        core::iter::Map<indexmap::map::IntoIter<K, Option<V>>, fn((K, Option<V>)) -> (Cow<'a, K>, Option<Cow<'a, V>>)>;
    type Values = Values<'a, V>;

    ///
    /// Returns the number of confirmed entries in the map.
    ///
    fn len_confirmed(&self) -> usize {
        // A raw iterator doesn't allocate.
        let mut iter = self.raw_iterator();
        // Find the first key with the map prefix.
        iter.seek(&self.context);

        // Count the number of keys belonging to the map.
        let mut len = 0usize;
        while iter.valid() {
            if let Some(key) = iter.key() {
                // Only compare the map ID - the network ID is guaranteed to
                // remain the same as long as there is more than a single map.
                if key[2..][..2] != self.context[2..][..2] {
                    // If the map ID is different, it's the end of iteration.
                    break;
                }

                // Increment the length and go to the next record.
                len += 1;
                iter.next();
            } else {
                break;
            }
        }

        len
    }

    ///
    /// Returns `true` if the given key exists in the map.
    ///
    fn contains_key_confirmed<Q>(&self, key: &Q) -> Result<bool>
    where
        K: Borrow<Q>,
        Q: PartialEq + Eq + Hash + Serialize + ?Sized,
    {
        self.get_raw(key).map(|v| v.is_some())
    }

    ///
    /// Returns `true` if the given key exists in the map.
    /// This method first checks the atomic batch, and if it does not exist, then checks the map.
    ///
    fn contains_key_speculative<Q>(&self, key: &Q) -> Result<bool>
    where
        K: Borrow<Q>,
        Q: PartialEq + Eq + Hash + Serialize + ?Sized,
    {
        // If this thread owns an in-progress batch, check the atomic batch first.
        if crate::helpers::atomic_owner::consults_atomic_batch(self.is_atomic_in_progress(), &self.atomic_owner) {
            // If the key is present in the atomic batch, then check if the value is 'Some(V)'.
            // We iterate from the back of the `atomic_batch` to find the latest value.
            let start = Instant::now();
            let batch = self.atomic_batch.lock();
            crate::helpers::atomic_owner::record_lock_wait(start);
            if let Some((_, value)) = batch.iter().rev().find(|&(k, _)| k.borrow() == key) {
                // If the value is 'Some(V)', then the key exists.
                // If the value is 'Some(None)', then the key is scheduled to be removed.
                return Ok(value.is_some());
            }
        }

        // Otherwise, check the map for the key.
        self.contains_key_confirmed(key)
    }

    ///
    /// Returns the value for the given key from the map, if it exists.
    ///
    fn get_confirmed<Q>(&'a self, key: &Q) -> Result<Option<Cow<'a, V>>>
    where
        K: Borrow<Q>,
        Q: PartialEq + Eq + Hash + Serialize + ?Sized,
    {
        match self.get_raw(key) {
            Ok(Some(bytes)) => Ok(Some(Cow::Owned(unchecked_deserialize(&bytes)?))),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    ///
    /// Returns the current value for the given key if it is scheduled
    /// to be inserted as part of an atomic batch.
    ///
    /// If the key does not exist, returns `None`.
    /// If the key is removed in the batch, returns `Some(None)`.
    /// If the key is inserted in the batch, returns `Some(Some(value))`.
    ///
    fn get_pending<Q>(&self, key: &Q) -> Option<Option<V>>
    where
        K: Borrow<Q>,
        Q: PartialEq + Eq + Hash + Serialize + ?Sized,
    {
        // Return early if there is no atomic batch in progress on this thread.
        if crate::helpers::atomic_owner::consults_atomic_batch(self.is_atomic_in_progress(), &self.atomic_owner) {
            // We iterate from the back of the `atomic_batch` to find the latest value.
            let start = Instant::now();
            let batch = self.atomic_batch.lock();
            crate::helpers::atomic_owner::record_lock_wait(start);
            batch.iter().rev().find(|&(k, _)| k.borrow() == key).map(|(_, value)| value).cloned()
        } else {
            None
        }
    }

    ///
    /// Returns the (key, value) pair for the greatest confirmed key ≤ the given key,
    /// or `None` if no such entry exists in this map.
    ///
    /// Uses RocksDB `seek_for_prev` for O(log n) performance.
    ///
    fn get_floor_confirmed<Q>(&'a self, key: &Q) -> Result<Option<(Cow<'a, K>, Cow<'a, V>)>>
    where
        K: Borrow<Q>,
        Q: PartialEq + Eq + Hash + Serialize + ?Sized,
    {
        let raw_key = self.create_prefixed_key(key)?;

        let mut iter = self.raw_iterator();
        iter.seek_for_prev(&raw_key);

        if !iter.valid() {
            // An invalid iterator is either before the first key or stopped on a read error.
            iter.status()?;
            return Ok(None);
        }

        let (k_bytes, v_bytes) = match iter.item() {
            Some(item) => item,
            None => return Ok(None),
        };

        // Verify this entry belongs to the same map (compare the map-ID bytes in the context).
        if k_bytes.len() < PREFIX_LEN || k_bytes[2..][..2] != self.context[2..][..2] {
            return Ok(None);
        }

        let k: K = unchecked_deserialize(&k_bytes[PREFIX_LEN..])?;
        let v: V = unchecked_deserialize(v_bytes)?;
        Ok(Some((Cow::Owned(k), Cow::Owned(v))))
    }

    ///
    /// Returns the least confirmed key ≥ the given bound, or `None` if no such key exists in this map.
    ///
    /// Uses RocksDB `seek` for O(log n) performance.
    ///
    fn get_ceiling_key_confirmed<Q>(&'a self, bound: &Q) -> Result<Option<K>>
    where
        Q: Serialize + ?Sized,
    {
        let mut raw_bound = self.context.clone();
        bincode::serialize_into(&mut raw_bound, bound)?;

        let mut iter = self.raw_iterator();
        iter.seek(&raw_bound);

        if !iter.valid() {
            // An invalid iterator is either past the last key or stopped on a read error.
            iter.status()?;
            return Ok(None);
        }

        let Some(k_bytes) = iter.key() else {
            return Ok(None);
        };

        // Verify this entry belongs to the same map (compare the map-ID bytes in the context).
        if k_bytes.len() < PREFIX_LEN || k_bytes[2..][..2] != self.context[2..][..2] {
            return Ok(None);
        }

        Ok(Some(unchecked_deserialize(&k_bytes[PREFIX_LEN..])?))
    }

    ///
    /// Returns an iterator visiting each key-value pair in the atomic batch.
    ///
    fn iter_pending(&'a self) -> Self::PendingIterator {
        let filtered_atomic_batch: IndexMap<_, _> = IndexMap::from_iter(self.atomic_batch.lock().clone());
        filtered_atomic_batch.into_iter().map(|(k, v)| (Cow::Owned(k), v.map(|v| Cow::Owned(v))))
    }

    ///
    /// Returns an iterator visiting each key-value pair in the map.
    ///
    fn iter_confirmed(&'a self) -> Self::Iterator {
        Iter::new(self.prefix_iterator())
    }

    ///
    /// Visits confirmed entries, returning read, decode, or callback errors.
    ///
    fn try_for_each_confirmed<F>(&'a self, mut f: F) -> Result<()>
    where
        F: FnMut((Cow<'a, K>, Cow<'a, V>)) -> Result<()>,
    {
        for entry in self.prefix_iterator() {
            let (key, value) = entry?;
            f((Cow::Owned(unchecked_deserialize(&key[PREFIX_LEN..])?), Cow::Owned(unchecked_deserialize(&value)?)))?;
        }
        Ok(())
    }

    ///
    /// Returns an iterator over each key in the map.
    ///
    fn keys_confirmed(&'a self) -> Self::Keys {
        Keys::new(self.prefix_iterator())
    }

    ///
    /// Returns an iterator over each value in the map.
    ///
    fn values_confirmed(&'a self) -> Self::Values {
        Values::new(self.prefix_iterator())
    }

    ///
    /// Returns the confirmed keys whose serialized form begins with the serialized `prefix`.
    ///
    fn get_keys_confirmed_with_prefix<Q>(&'a self, prefix: &Q) -> Result<Vec<K>>
    where
        Q: Serialize,
    {
        // Build the raw prefix: the map context (network ID + map ID) followed by the serialized prefix.
        let mut raw_prefix = self.context.clone();
        bincode::serialize_into(&mut raw_prefix, prefix)?;

        // Seek to the prefix and collect every key sharing it. The fixed-prefix extractor only spans
        // the map context, so the boundary of the longer prefix is checked explicitly.
        let mut iter = self.raw_iterator();
        iter.seek(&raw_prefix);

        let mut keys = Vec::new();
        while iter.valid() {
            let Some(key) = iter.key() else { break };
            if !key.starts_with(&raw_prefix) {
                break;
            }
            keys.push(unchecked_deserialize(&key[PREFIX_LEN..])?);
            iter.next();
        }
        // The loop also ends when the iterator stops on a read error.
        iter.status()?;
        Ok(keys)
    }
}

/// An iterator over all key-value pairs in a data map.
pub struct Iter<
    'a,
    K: 'a + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned,
    V: 'a + Serialize + DeserializeOwned,
> {
    db_iter: rocksdb::DBRawIterator<'a>,
    _phantom: PhantomData<(K, V)>,
}

impl<'a, K: 'a + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned, V: 'a + Serialize + DeserializeOwned>
    Iter<'a, K, V>
{
    pub(super) fn new(db_iter: rocksdb::DBIterator<'a>) -> Self {
        Self { db_iter: db_iter.into(), _phantom: PhantomData }
    }
}

impl<
    'a,
    K: 'a + Clone + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned,
    V: 'a + Clone + Serialize + DeserializeOwned,
> Iterator for Iter<'a, K, V>
{
    type Item = (Cow<'a, K>, Cow<'a, V>);

    fn next(&mut self) -> Option<Self::Item> {
        if !self.db_iter.valid() {
            return None;
        }

        let (key, value) = self.db_iter.item()?;

        // Deserialize the key and value.
        let key = unchecked_deserialize(&key[PREFIX_LEN..])
            .map_err(|err| {
                let err: anyhow::Error = err.into();
                error!("{}", &flatten_error(err.context("RocksDB Iter deserialize(key) error")));
            })
            .ok()?;
        let value = unchecked_deserialize(value)
            .map_err(|err| {
                let err: anyhow::Error = err.into();
                error!("{}", &flatten_error(err.context("RocksDB Iter deserialize(value) error")));
            })
            .ok()?;

        self.db_iter.next();

        Some((Cow::Owned(key), Cow::Owned(value)))
    }
}

/// An iterator over the keys of a prefix.
pub struct Keys<'a, K: 'a + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned> {
    db_iter: rocksdb::DBRawIterator<'a>,
    _phantom: PhantomData<K>,
}

impl<'a, K: 'a + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned> Keys<'a, K> {
    pub(crate) fn new(db_iter: rocksdb::DBIterator<'a>) -> Self {
        Self { db_iter: db_iter.into(), _phantom: PhantomData }
    }
}

impl<'a, K: 'a + Clone + Debug + PartialEq + Eq + Hash + Serialize + DeserializeOwned> Iterator for Keys<'a, K> {
    type Item = Cow<'a, K>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.db_iter.valid() {
            return None;
        }

        // Deserialize the key.
        let key = unchecked_deserialize(&self.db_iter.key()?[PREFIX_LEN..])
            .map_err(|err| {
                let err: anyhow::Error = err.into();
                error!("{}", &flatten_error(err.context("RocksDB Keys deserialize(key) error")));
            })
            .ok()?;

        self.db_iter.next();

        Some(Cow::Owned(key))
    }
}

/// An iterator over the values of a prefix.
pub struct Values<'a, V: 'a + Serialize + DeserializeOwned> {
    db_iter: rocksdb::DBRawIterator<'a>,
    _phantom: PhantomData<V>,
}

impl<'a, V: 'a + Serialize + DeserializeOwned> Values<'a, V> {
    pub(crate) fn new(db_iter: rocksdb::DBIterator<'a>) -> Self {
        Self { db_iter: db_iter.into(), _phantom: PhantomData }
    }
}

impl<'a, V: 'a + Clone + Serialize + DeserializeOwned> Iterator for Values<'a, V> {
    type Item = Cow<'a, V>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.db_iter.valid() {
            return None;
        }

        // Deserialize the value.
        let value = unchecked_deserialize(self.db_iter.value()?)
            .map_err(|err| {
                let err: anyhow::Error = err.into();
                error!("{}", &flatten_error(err.context("RocksDB Values deserialize(value) error")));
            })
            .ok()?;

        self.db_iter.next();

        Some(Cow::Owned(value))
    }
}

/// The number of key-range slices [`DataMap::retain_all`] works in (see [`slice_bounds`]).
const RETAIN_SLICES: usize = if cfg!(test) { 4 } else { 256 };

/// The number of threads that work on slices concurrently.
const RETAIN_THREADS: usize = if cfg!(test) { 2 } else { 4 };

/// The iterator readahead of a slice scan, in bytes.
const RETAIN_READAHEAD: usize = 4 << 20;

/// The most rows [`DataMap::retain_range`] removes with point deletes, which bounds the memory of
/// its delete batch: 38 bytes per row of a 32-byte key. Unit tests use a few rows.
const POINT_DELETE_MAX_ROWS: usize = if cfg!(test) { 4 } else { 262_144 };

/// A sliced compaction runs one slice per this many live SST files of the map, with at most
/// [`MAX_COMPACTION_SLICES`] slices.
const COMPACTION_FILES_PER_SLICE: usize = 16;
/// The most slices a sliced compaction runs.
pub(crate) const MAX_COMPACTION_SLICES: usize = 256;

/// The number of slices a map of `files` live SST files is compacted in.
fn slices_for_files(files: usize) -> usize {
    (files / COMPACTION_FILES_PER_SLICE).clamp(1, MAX_COMPACTION_SLICES)
}

/// [`slices_for_files`], except that unit tests use a few slices.
fn compaction_slices(files: usize) -> usize {
    if cfg!(test) { 4 } else { slices_for_files(files) }
}

/// The first two key bytes at which slice `i` of `slices` starts and ends (`None`: the map's end).
/// Block hashes and certificate IDs are uniform in their first bytes, so the slices split them evenly.
fn slice_bounds(i: usize, slices: usize) -> ([u8; 2], Option<[u8; 2]>) {
    // `i < slices`, so `i * 65536 / slices < 65536` fits a `u16`.
    let start = |i: usize| u16::try_from(i * 65536 / slices).expect("slice below count").to_be_bytes();
    (start(i), (i + 1 < slices).then(|| start(i + 1)))
}

impl<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned> DataMap<K, V> {
    /// Compacts this map's keys. See `RocksDB::compact_prefix`.
    pub fn compact(&self) -> Result<()> {
        self.ensure_default_cf()?;
        self.database.compact_prefix(self.prefix()?)
    }

    /// Starts a flush of the column family that holds this map, without waiting for it. Deletions reach the
    /// table files, and can free space in compaction, only once their memtable is flushed.
    pub fn start_flush(&self) -> Result<()> {
        let mut options = rocksdb::FlushOptions::default();
        options.set_wait(false);
        match self.cf() {
            Some(cf) => self.database.flush_cf_opt(cf, &options)?,
            None => self.database.flush_opt(&options)?,
        }
        Ok(())
    }

    /// Returns the number of slices (see [`slice_bounds`]) a sliced compaction of this map runs,
    /// from the live SST files that overlap the map after flushing the database.
    pub(crate) fn compaction_slice_count(&self) -> Result<usize> {
        self.ensure_default_cf()?;
        self.database.flush()?;
        // Slice 0 of 1 is the whole map.
        let (lower, end) = self.slice_key_range(0, 1)?;
        let overlaps = |file: &rocksdb::LiveFile| {
            file.start_key.as_deref().is_none_or(|start| start <= end.as_slice())
                && file.end_key.as_deref().is_none_or(|last| last >= lower.as_slice())
        };
        Ok(compaction_slices(self.database.live_files()?.iter().filter(|file| overlaps(file)).count()))
    }

    /// Writes the row now, outside the atomic batch, whether or not one is in progress.
    pub(crate) fn put_outside_batch(&self, key: &K, value: &V) -> Result<()> {
        let raw_key = self.create_prefixed_key(key)?;
        self.put_now(raw_key, bincode::serialize(value)?)
    }

    /// Compacts slice `i` of `slices` of this map's keys (see [`slice_bounds`]), rewriting
    /// bottom-level files too (see `RocksDB::compact_key_range`).
    pub(crate) fn compact_slice(&self, i: usize, slices: usize) -> Result<()> {
        self.ensure_default_cf()?;
        let (lower, end) = self.slice_key_range(i, slices)?;
        self.database.compact_key_range(&lower, &end);
        Ok(())
    }

    /// The raw keys of the first and the last possible row of slice `i` of `slices`, for keys of 32
    /// bytes: the end is the next slice's start less one, padded with `0xff`, or the map's greatest
    /// key for the last slice.
    fn slice_key_range(&self, i: usize, slices: usize) -> Result<(Vec<u8>, Vec<u8>)> {
        let prefix = self.prefix()?;
        let (start, next) = slice_bounds(i, slices);
        let end = match next {
            Some(next) => [&prefix[..], &(u16::from_be_bytes(next) - 1).to_be_bytes(), &[0xff; 30][..]].concat(),
            None => [&prefix[..], &[0xff; 32][..]].concat(),
        };
        Ok(([&prefix[..], &start[..]].concat(), end))
    }

    /// This map's key prefix.
    fn prefix(&self) -> Result<[u8; PREFIX_LEN]> {
        Ok(<[u8; PREFIX_LEN]>::try_from(self.context.as_slice())?)
    }

    /// The raw key bounds of the rows whose keys, after the map prefix, are in `start..end` (`None`:
    /// the map's end).
    fn key_range(&self, start: &[u8], end: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>)> {
        let prefix = self.prefix()?;
        let lower = [&prefix[..], start].concat();
        // Any key under the prefix sorts below the prefix's successor, so the range stays in this map.
        let upper = match end {
            Some(end) => [&prefix[..], end].concat(),
            None => super::prefix_end(prefix)?.to_vec(),
        };
        ensure!(lower < upper, "Empty key range {start:?}..{end:?}");
        Ok((lower, upper))
    }

    /// Keeps only the rows whose value `retain` accepts, in [`RETAIN_SLICES`] key-range slices (see
    /// [`slice_bounds`] and [`Self::retain_range`]) on [`RETAIN_THREADS`] threads, and returns the
    /// numbers of kept and removed rows. Each slice is one write, so an interrupted run leaves every
    /// slice untouched or done, and a rerun changes nothing. Bypasses the atomic batch, so it
    /// refuses to run while one is in progress.
    pub(crate) fn retain_all(&self, retain: impl Fn(&V) -> bool + Sync) -> Result<(usize, usize)>
    where
        K: Send + Sync,
        V: Send + Sync,
    {
        use rayon::iter::{IntoParallelIterator, ParallelIterator};

        #[derive(Default)]
        struct Counts {
            kept: usize,
            removed: usize,
        }
        let progress = Mutex::new((crate::helpers::Progress::new(RETAIN_SLICES), Counts::default()));
        let pool = rayon::ThreadPoolBuilder::new().num_threads(RETAIN_THREADS).build()?;
        pool.install(|| {
            (0..RETAIN_SLICES).into_par_iter().try_for_each(|i| -> Result<()> {
                let (start, end) = slice_bounds(i, RETAIN_SLICES);
                let (kept, removed) = self.retain_range(&start, end.as_ref().map(|end| &end[..]), &retain)?;

                let mut guard = progress.lock();
                let (progress, counts) = &mut *guard;
                counts.kept += kept;
                counts.removed += removed;
                if let Some((elapsed, remaining)) = progress.advance() {
                    tracing::info!(
                        "Scanned {} of {RETAIN_SLICES} slices, kept {} rows, removed {}, in {elapsed:.0} s, about {remaining:.0} s left",
                        progress.done(),
                        counts.kept,
                        counts.removed
                    );
                }
                Ok(())
            })
        })?;

        let counts = &progress.lock().1;
        Ok((counts.kept, counts.removed))
    }

    /// Keeps only the rows whose value `retain` accepts among those whose keys, after the map prefix,
    /// are in `start..end` (`None`: the map's end), in one write, and returns the numbers of kept and
    /// removed rows. A slice that loses at most half its rows, and at most
    /// [`POINT_DELETE_MAX_ROWS`], gets one delete per removed row; any other is rewritten (see
    /// [`Self::rewrite_range`]), which costs less from there on. Writes nothing if no row goes.
    pub(crate) fn retain_range(
        &self,
        start: &[u8],
        end: Option<&[u8]>,
        retain: impl Fn(&V) -> bool,
    ) -> Result<(usize, usize)> {
        ensure!(!self.batch_in_progress.load(Ordering::SeqCst), "retain_range bypasses the atomic batch");
        self.ensure_default_cf()?;
        let (lower, upper) = self.key_range(start, end)?;

        // Collect only the deletes: a slice that turns out to need the rewrite is scanned again,
        // from the page cache. Past the cap the slice is rewritten whatever the rest of it holds,
        // so the scan stops there.
        let mut batch = rocksdb::WriteBatch::default();
        let (mut kept, mut removed) = (0, 0);
        let mut iter = self.range_iterator(&lower, &upper);
        while let Some((key, value)) = iter.item() {
            if retain(&Self::decode_row(value)?) {
                kept += 1;
            } else {
                removed += 1;
                if removed > POINT_DELETE_MAX_ROWS {
                    break;
                }
                batch.delete(key);
            }
            iter.next();
        }
        iter.status()?;
        if removed > POINT_DELETE_MAX_ROWS || removed > kept {
            drop((iter, batch));
            return self.rewrite_range(&lower, &upper, retain);
        }
        if removed > 0 {
            self.database.write(batch)?;
        }
        Ok((kept, removed))
    }

    /// Keeps only the rows in `lower..upper` whose value `retain` accepts, in one write: a range
    /// delete followed by puts of the kept rows. Returns the numbers of kept and removed rows.
    fn rewrite_range(&self, lower: &[u8], upper: &[u8], retain: impl Fn(&V) -> bool) -> Result<(usize, usize)> {
        #[cfg(test)]
        RANGE_REWRITES.with(|count| count.set(count.get() + 1));
        // The range delete applies before the puts that follow it.
        let mut batch = rocksdb::WriteBatch::default();
        batch.delete_range(lower, upper);
        let (mut kept, mut removed) = (0, 0);
        let mut iter = self.range_iterator(lower, upper);
        while let Some((key, value)) = iter.item() {
            if retain(&Self::decode_row(value)?) {
                batch.put(key, value);
                kept += 1;
            } else {
                removed += 1;
            }
            iter.next();
        }
        iter.status()?;
        if removed > 0 {
            self.database.write(batch)?;
        }
        Ok((kept, removed))
    }

    /// An iterator over the rows in `lower..upper`, positioned at the first one.
    fn range_iterator(&self, lower: &[u8], upper: &[u8]) -> rocksdb::DBRawIterator<'_> {
        let mut options = rocksdb::ReadOptions::default();
        options.set_total_order_seek(true);
        options.set_iterate_lower_bound(lower);
        options.set_iterate_upper_bound(upper);
        options.set_readahead_size(RETAIN_READAHEAD);
        // A one-off scan; keep the block cache for the maps the node reads.
        options.fill_cache(false);
        let mut iter = self.raw_iterator_opt(options);
        iter.seek(lower);
        iter
    }

    /// Decodes the value of a row that a range scan read.
    fn decode_row(value: &[u8]) -> Result<V> {
        unchecked_deserialize::<V>(value)
            .map_err(|error| anyhow::anyhow!("Malformed row ({error}): the store is inconsistent. Resync the store."))
    }

    #[inline]
    fn create_prefixed_key<Q>(&self, key: &Q) -> Result<SmallVec<[u8; 64]>>
    where
        K: Borrow<Q>,
        Q: Serialize + ?Sized,
    {
        let mut raw_key: SmallVec<[u8; 64]> = SmallVec::new();
        raw_key.extend_from_slice(&self.context);
        bincode::serialize_into(&mut raw_key, &key)?;
        Ok(raw_key)
    }

    fn get_raw<Q>(&self, key: &Q) -> Result<Option<rocksdb::DBPinnableSlice<'_>>>
    where
        K: Borrow<Q>,
        Q: Serialize + ?Sized,
    {
        let raw_key = self.create_prefixed_key(key)?;
        let options = &self.database.default_readopts;
        match self.cf() {
            Some(cf) => Ok(self.database.get_pinned_cf_opt(cf, &raw_key, options)?),
            None => Ok(self.database.get_pinned_opt(&raw_key, options)?),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The number of slices `DataMap::retain_range` has rewritten on this thread.
    static RANGE_REWRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned> fmt::Debug for DataMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataMap").field("context", &self.context).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FinalizeMode,
        atomic_batch_scope,
        atomic_finalize,
        helpers::rocksdb::{MapID, TestMap},
    };
    use console::{
        account::{Address, FromStr},
        network::MainnetV0,
    };
    use snarkvm_utilities::StorageMode;

    use anyhow::{anyhow, bail};
    use tracing_test::traced_test;

    type CurrentNetwork = MainnetV0;

    // Below are a few objects that mimic the way our DataMaps are organized,
    // in order to provide a more accurate test setup for some scenarios.

    fn open_map_testing_from_db<K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned, T: Into<u16>>(
        database: RocksDB,
        map_id: T,
    ) -> DataMap<K, V> {
        // Combine contexts to create a new scope.
        let mut context = database.network_id.to_le_bytes().to_vec();
        context.extend_from_slice(&(map_id.into()).to_le_bytes());

        // Return the DataMap.
        DataMap(Arc::new(InnerDataMap {
            database,
            in_bft_cf: false,
            context,
            atomic_batch: Default::default(),
            batch_in_progress: Default::default(),
            atomic_owner: Default::default(),
            checkpoints: Default::default(),
        }))
    }

    struct TestStorage {
        own_map: DataMap<usize, String>,
        extra_maps: TestStorage2,
    }

    impl TestStorage {
        fn open() -> Self {
            // Initialize a database.
            let database = RocksDB::open(0, StorageMode::new_test(None)).expect("Failed to open a test database");

            Self {
                own_map: open_map_testing_from_db(database.clone(), MapID::Test(TestMap::Test)),
                extra_maps: TestStorage2::open(database),
            }
        }

        fn start_atomic(&self) {
            self.own_map.start_atomic();
            self.extra_maps.start_atomic();
        }

        fn is_atomic_in_progress(&self) -> bool {
            self.own_map.is_atomic_in_progress() || self.extra_maps.is_atomic_in_progress()
        }

        fn atomic_checkpoint(&self) {
            self.own_map.atomic_checkpoint();
            self.extra_maps.atomic_checkpoint();
        }

        fn clear_latest_checkpoint(&self) {
            self.own_map.clear_latest_checkpoint();
            self.extra_maps.clear_latest_checkpoint();
        }

        fn atomic_rewind(&self) {
            self.own_map.atomic_rewind();
            self.extra_maps.atomic_rewind();
        }

        fn finish_atomic(&self) -> Result<()> {
            self.own_map.finish_atomic()?;
            self.extra_maps.finish_atomic()
        }

        fn abort_atomic(&self) {
            self.own_map.abort_atomic();
            self.extra_maps.abort_atomic();
        }

        // While the methods above mimic the typical snarkVM ones, this method is purely for testing.
        fn is_atomic_in_progress_everywhere(&self) -> bool {
            self.own_map.is_atomic_in_progress()
                && self.extra_maps.own_map1.is_atomic_in_progress()
                && self.extra_maps.own_map1.is_atomic_in_progress()
                && self.extra_maps.extra_maps.own_map.is_atomic_in_progress()
        }
    }

    struct TestStorage2 {
        own_map1: DataMap<usize, String>,
        own_map2: DataMap<usize, String>,
        extra_maps: TestStorage3,
    }

    impl TestStorage2 {
        fn open(database: RocksDB) -> Self {
            Self {
                own_map1: open_map_testing_from_db(database.clone(), MapID::Test(TestMap::Test2)),
                own_map2: open_map_testing_from_db(database.clone(), MapID::Test(TestMap::Test3)),
                extra_maps: TestStorage3::open(database),
            }
        }

        fn start_atomic(&self) {
            self.own_map1.start_atomic();
            self.own_map2.start_atomic();
            self.extra_maps.start_atomic();
        }

        fn is_atomic_in_progress(&self) -> bool {
            self.own_map1.is_atomic_in_progress()
                || self.own_map2.is_atomic_in_progress()
                || self.extra_maps.is_atomic_in_progress()
        }

        fn atomic_checkpoint(&self) {
            self.own_map1.atomic_checkpoint();
            self.own_map2.atomic_checkpoint();
            self.extra_maps.atomic_checkpoint();
        }

        fn clear_latest_checkpoint(&self) {
            self.own_map1.clear_latest_checkpoint();
            self.own_map2.clear_latest_checkpoint();
            self.extra_maps.clear_latest_checkpoint();
        }

        fn atomic_rewind(&self) {
            self.own_map1.atomic_rewind();
            self.own_map2.atomic_rewind();
            self.extra_maps.atomic_rewind();
        }

        fn finish_atomic(&self) -> Result<()> {
            self.own_map1.finish_atomic()?;
            self.own_map2.finish_atomic()?;
            self.extra_maps.finish_atomic()
        }

        fn abort_atomic(&self) {
            self.own_map1.abort_atomic();
            self.own_map2.abort_atomic();
            self.extra_maps.abort_atomic();
        }
    }

    struct TestStorage3 {
        own_map: DataMap<usize, String>,
    }

    impl TestStorage3 {
        fn open(database: RocksDB) -> Self {
            Self { own_map: open_map_testing_from_db(database, MapID::Test(TestMap::Test4)) }
        }

        fn start_atomic(&self) {
            self.own_map.start_atomic();
        }

        fn is_atomic_in_progress(&self) -> bool {
            self.own_map.is_atomic_in_progress()
        }

        fn atomic_checkpoint(&self) {
            self.own_map.atomic_checkpoint();
        }

        fn clear_latest_checkpoint(&self) {
            self.own_map.clear_latest_checkpoint();
        }

        fn atomic_rewind(&self) {
            self.own_map.atomic_rewind();
        }

        fn finish_atomic(&self) -> Result<()> {
            self.own_map.finish_atomic()
        }

        fn abort_atomic(&self) {
            self.own_map.abort_atomic();
        }
    }

    #[test]
    fn test_contains_key_sanity_check() {
        // Initialize an address.
        let address =
            Address::<CurrentNetwork>::from_str("aleo1q6qstg8q8shwqf5m6q5fcenuwsdqsvp4hhsgfnx5chzjm3secyzqt9mxm8")
                .unwrap();

        // Initialize a map.
        let map: DataMap<Address<CurrentNetwork>, ()> =
            RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
                .expect("Failed to open data map");
        map.insert(address, ()).expect("Failed to insert into data map");
        assert!(map.contains_key_confirmed(&address).unwrap());
    }

    #[test]
    #[traced_test]
    fn test_insert_and_get_speculative() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");

        crate::helpers::test_helpers::map::check_insert_and_get_speculative(map);
    }

    #[test]
    #[traced_test]
    fn test_remove_and_get_speculative() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");

        crate::helpers::test_helpers::map::check_remove_and_get_speculative(map);
    }

    #[test]
    #[traced_test]
    fn test_contains_key() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");

        crate::helpers::test_helpers::map::check_contains_key(map);
    }

    #[test]
    #[traced_test]
    fn test_check_iterators_match() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");

        crate::helpers::test_helpers::map::check_iterators_match(map);
    }

    #[test]
    #[traced_test]
    fn test_atomic_writes_are_batched() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");

        crate::helpers::test_helpers::map::check_atomic_writes_are_batched(map);
    }

    #[test]
    #[traced_test]
    fn test_atomic_writes_can_be_aborted() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");

        crate::helpers::test_helpers::map::check_atomic_writes_can_be_aborted(map);
    }

    #[test]
    fn test_checkpoint_and_rewind() {
        // The number of items that will be queued to be inserted into the map.
        const NUM_ITEMS: usize = 10;

        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Start an atomic write batch.
        map.start_atomic();

        {
            // Queue (since a batch is in progress) NUM_ITEMS / 2 insertions.
            for i in 0..NUM_ITEMS / 2 {
                map.insert(i, i.to_string()).unwrap();
            }
            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS / 2 items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);
        }

        // Run the same sequence of checks 3 times.
        for _ in 0..3 {
            // Perform a checkpoint.
            map.atomic_checkpoint();
            // Make sure the checkpoint index is NUM_ITEMS / 2.
            assert_eq!(map.checkpoints.lock().last(), Some(&(NUM_ITEMS / 2)));

            {
                // Queue (since a batch is in progress) another NUM_ITEMS / 2 insertions.
                for i in (NUM_ITEMS / 2)..NUM_ITEMS {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS);
                // Make sure the checkpoint index is NUM_ITEMS / 2.
                assert_eq!(map.checkpoints.lock().last(), Some(&(NUM_ITEMS / 2)));
            }

            // Abort the current atomic write batch.
            map.atomic_rewind();
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            {
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS / 2 items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
                // Make sure the checkpoint index is None.
                assert_eq!(map.checkpoints.lock().last(), None);
            }
        }

        // Finish the atomic batch.
        map.finish_atomic().unwrap();
        // The map should contain NUM_ITEMS / 2.
        assert_eq!(map.iter_confirmed().count(), NUM_ITEMS / 2);
        // The pending batch should contain no items.
        assert!(map.iter_pending().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);
    }

    #[test]
    fn test_nested_atomic_batch_scope() -> Result<()> {
        // The number of items that will be queued to be inserted into the map.
        const NUM_ITEMS: usize = 10;

        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Start a nested atomic batch scope that completes successfully.
        atomic_batch_scope!(map, {
            // Queue (since a batch is in progress) NUM_ITEMS / 2 insertions.
            for i in 0..NUM_ITEMS / 2 {
                map.insert(i, i.to_string()).unwrap();
            }
            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS / 2 items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            // Start a nested atomic batch scope that completes successfully.
            atomic_batch_scope!(map, {
                // Queue (since a batch is in progress) another NUM_ITEMS / 2 insertions.
                for i in (NUM_ITEMS / 2)..NUM_ITEMS {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS);
                // Make sure the checkpoint index is NUM_ITEMS / 2.
                assert_eq!(map.checkpoints.lock().last(), Some(&(NUM_ITEMS / 2)));

                Ok(())
            })?;

            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            Ok(())
        })?;

        // The map should contain NUM_ITEMS.
        assert_eq!(map.iter_confirmed().count(), NUM_ITEMS);
        // The pending batch should contain no items.
        assert!(map.iter_pending().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        Ok(())
    }

    #[test]
    fn test_failed_nested_atomic_batch_scope() {
        // The number of items that will be queued to be inserted into the map.
        const NUM_ITEMS: usize = 10;

        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Start an atomic write batch.
        let run_nested_atomic_batch_scope = || -> Result<()> {
            // Start an atomic batch scope that fails.
            atomic_batch_scope!(map, {
                // Queue (since a batch is in progress) NUM_ITEMS / 2 insertions.
                for i in 0..NUM_ITEMS / 2 {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS / 2 items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
                // Make sure the checkpoint index is None.
                assert_eq!(map.checkpoints.lock().last(), None);

                // Start a nested atomic write batch that completes correctly.
                atomic_batch_scope!(map, {
                    // Queue (since a batch is in progress) another NUM_ITEMS / 2 insertions.
                    for i in (NUM_ITEMS / 2)..NUM_ITEMS {
                        map.insert(i, i.to_string()).unwrap();
                    }
                    // The map should still contain no items.
                    assert!(map.iter_confirmed().next().is_none());
                    // The pending batch should contain NUM_ITEMS items.
                    assert_eq!(map.iter_pending().count(), NUM_ITEMS);
                    // Make sure the checkpoint index is NUM_ITEMS / 2.
                    assert_eq!(map.checkpoints.lock().last(), Some(&(NUM_ITEMS / 2)));

                    bail!("This batch should fail.");
                })?;

                unreachable!("The atomic write batch should fail before reaching this point.")
            })?;

            unreachable!("The atomic write batch should fail before reaching this point.")
        };

        // Ensure that the nested atomic write batch fails.
        assert!(run_nested_atomic_batch_scope().is_err());
    }

    #[test]
    fn test_atomic_finalize() -> Result<()> {
        // The number of items that will be queued to be inserted into the map.
        const NUM_ITEMS: usize = 10;

        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Start an atomic finalize.
        let outcome = atomic_finalize!(map, FinalizeMode::RealRun, {
            // Start a nested atomic batch scope that completes successfully.
            atomic_batch_scope!(map, {
                // Queue (since a batch is in progress) NUM_ITEMS / 2 insertions.
                for i in 0..NUM_ITEMS / 2 {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS / 2 items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
                // Make sure the checkpoint index is 0.
                assert_eq!(map.checkpoints.lock().last(), Some(&0));

                Ok(())
            })
            .unwrap();

            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS / 2 items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            // Start a nested atomic write batch that completes correctly.
            atomic_batch_scope!(map, {
                // Queue (since a batch is in progress) another NUM_ITEMS / 2 insertions.
                for i in (NUM_ITEMS / 2)..NUM_ITEMS {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS);
                // Make sure the checkpoint index is NUM_ITEMS / 2.
                assert_eq!(map.checkpoints.lock().last(), Some(&(NUM_ITEMS / 2)));

                Ok(())
            })
            .unwrap();

            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            Ok(())
        });

        // The atomic finalize should have succeeded.
        assert!(outcome.is_ok());

        // The map should contain NUM_ITEMS.
        assert_eq!(map.iter_confirmed().count(), NUM_ITEMS);
        // The pending batch should contain no items.
        assert!(map.iter_pending().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        Ok(())
    }

    #[test]
    fn test_atomic_finalize_failing_internal_scope() -> Result<()> {
        // The number of items that will be queued to be inserted into the map.
        const NUM_ITEMS: usize = 10;

        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Start an atomic finalize.
        let outcome = atomic_finalize!(map, FinalizeMode::RealRun, {
            // Start a nested atomic batch scope that completes successfully.
            atomic_batch_scope!(map, {
                // Queue (since a batch is in progress) NUM_ITEMS / 2 insertions.
                for i in 0..NUM_ITEMS / 2 {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS / 2 items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
                // Make sure the checkpoint index is 0.
                assert_eq!(map.checkpoints.lock().last(), Some(&0));

                Ok(())
            })
            .unwrap();

            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS / 2 items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            // Start a nested atomic write batch that fails.
            let result: Result<()> = atomic_batch_scope!(map, {
                // Queue (since a batch is in progress) another NUM_ITEMS / 2 insertions.
                for i in (NUM_ITEMS / 2)..NUM_ITEMS {
                    map.insert(i, i.to_string()).unwrap();
                }
                // The map should still contain no items.
                assert!(map.iter_confirmed().next().is_none());
                // The pending batch should contain NUM_ITEMS items.
                assert_eq!(map.iter_pending().count(), NUM_ITEMS);
                // Make sure the checkpoint index is NUM_ITEMS / 2.
                assert_eq!(map.checkpoints.lock().last(), Some(&(NUM_ITEMS / 2)));

                bail!("This batch scope should fail.");
            });

            // Ensure that the batch scope failed.
            assert!(result.is_err());

            // The map should still contain no items.
            assert!(map.iter_confirmed().next().is_none());
            // The pending batch should contain NUM_ITEMS / 2 items.
            assert_eq!(map.iter_pending().count(), NUM_ITEMS / 2);
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            Ok(())
        });

        // The atomic finalize should have succeeded.
        assert!(outcome.is_ok());

        // The map should contain NUM_ITEMS / 2.
        assert_eq!(map.iter_confirmed().count(), NUM_ITEMS / 2);
        // The pending batch should contain no items.
        assert!(map.iter_pending().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        Ok(())
    }

    #[test]
    fn test_atomic_finalize_fails_to_start() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Construct an atomic batch scope.
        let outcome: Result<()> = atomic_batch_scope!(map, {
            // Start an atomic finalize.
            let outcome = atomic_finalize!(map, FinalizeMode::RealRun, { Ok(()) });
            // Ensure that the atomic finalize fails.
            assert!(outcome.is_err());

            unreachable!("The batch scope should fail before we reach this point.");
        });

        // Ensure that the atomic batch scope fails.
        assert!(outcome.is_err());

        // Start an atomic operation.
        map.start_atomic();

        // We need to catch the `atomic_finalize` here, otherwise it will end the test early.
        let outcome = || atomic_finalize!(map, FinalizeMode::RealRun, { Ok(()) });

        // Ensure that the atomic finalize fails if an atomic batch is in progress.
        assert!(outcome().is_err());
    }

    #[test]
    fn test_atomic_checkpoint_truncation() {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Insert the key.
        map.insert(0, "0".to_string()).unwrap();

        // Start an atomic finalize.
        let outcome = atomic_batch_scope!(map, {
            // Insert the key.
            map.insert(0, "1".to_string()).unwrap();

            assert_eq!(map.checkpoints.lock().last(), None);

            // Create a failing atomic batch scope that will reset the checkpoint.
            let result: Result<()> = atomic_batch_scope!(map, {
                // Make sure the checkpoint index is 1.
                assert_eq!(map.checkpoints.lock().last(), Some(&1));

                // Update the key.
                map.insert(0, "2".to_string()).unwrap();

                bail!("This batch scope should fail.")
            });

            // Ensure that the batch scope failed.
            assert!(result.is_err());
            // The map should contain 1 item.
            assert_eq!(map.iter_confirmed().count(), 1);
            // The pending batch should contain 1 item.
            assert_eq!(map.iter_pending().count(), 1);
            // Ensure the pending operations still has the initial insertion.
            assert_eq!(map.get_pending(&0), Some(Some("1".to_string())));
            // Ensure the confirmed value has not changed.
            assert_eq!(*map.iter_confirmed().next().unwrap().1, "0");
            assert_eq!(map.checkpoints.lock().last(), None);

            Ok(())
        });

        assert!(outcome.is_ok());
        // The map should contain 1 item.
        assert_eq!(map.iter_confirmed().count(), 1);
        // The pending batch should contain no items.
        assert!(map.iter_pending().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Ensure that the map value is correct.
        assert_eq!(*map.iter_confirmed().next().unwrap().1, "1");
    }

    #[test]
    fn test_atomic_finalize_with_nested_batch_scope() -> Result<()> {
        // Initialize a map.
        let map: DataMap<usize, String> = RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test))
            .expect("Failed to open data map");
        // Sanity check.
        assert!(map.iter_confirmed().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);

        // Insert the key.
        map.insert(0, "0".to_string()).unwrap();

        // Start an atomic finalize.
        let outcome = atomic_finalize!(map, FinalizeMode::RealRun, {
            // Create an atomic batch scope that will complete correctly.
            // Simulates an accepted transaction.
            let result: Result<()> = atomic_batch_scope!(map, {
                // Make sure the checkpoint index is 0.
                assert_eq!(map.checkpoints.lock().last(), Some(&0));

                // Insert the key.
                map.insert(0, "1".to_string()).unwrap();

                Ok(())
            });

            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);

            // The atomic finalize should have succeeded.
            assert!(result.is_ok());
            // The map should contain 1 item.
            assert_eq!(map.iter_confirmed().count(), 1);
            // The pending batch should contain 1 item.
            assert_eq!(map.iter_pending().count(), 1);
            // Make sure the pending operations is correct.
            assert_eq!(map.get_pending(&0), Some(Some("1".to_string())));

            // Create a failing atomic batch scope that will reset the checkpoint.
            // Simulates a rejected transaction.
            let result: Result<()> = atomic_batch_scope!(map, {
                // Make sure the checkpoint index is 1.
                assert_eq!(map.checkpoints.lock().last(), Some(&1));

                // Simulate an instruction
                let result: Result<()> = atomic_batch_scope!(map, {
                    // Make sure the checkpoint index is 1.
                    assert_eq!(map.checkpoints.lock().last(), Some(&1));

                    // Update the key.
                    map.insert(0, "2".to_string()).unwrap();

                    Ok(())
                });
                assert!(result.is_ok());

                // Make sure the checkpoint index is 1.
                assert_eq!(map.checkpoints.lock().last(), Some(&1));
                // Ensure that the atomic batch length is 2.
                assert_eq!(map.atomic_batch.lock().len(), 2);
                // Ensure that the database atomic batch is empty.
                assert!(map.database.atomic_batch.lock().is_empty());
                // Ensure that the database atomic depth is 1.
                assert_eq!(map.database.atomic_depth.load(Ordering::SeqCst), 1);

                // Simulates an instruction that fails.
                let result: Result<()> = atomic_batch_scope!(map, {
                    // Make sure the checkpoint index is 2.
                    assert_eq!(map.checkpoints.lock().last(), Some(&2));

                    // Update the key.
                    map.insert(0, "3".to_string()).unwrap();

                    Ok(())
                });
                assert!(result.is_ok());

                bail!("This batch scope should fail.")
            });

            // Ensure that the batch scope failed.
            assert!(result.is_err());
            // The map should contain 1 item.
            assert_eq!(map.iter_confirmed().count(), 1);
            // The pending batch should contain 1 item.
            assert_eq!(map.iter_pending().count(), 1);
            // Make sure the pending operations still has the initial insertion.
            assert_eq!(map.get_pending(&0), Some(Some("1".to_string())));
            // Make sure the checkpoint index is None.
            assert_eq!(map.checkpoints.lock().last(), None);
            // Ensure that the atomic batch length is 1.
            assert_eq!(map.atomic_batch.lock().len(), 1);
            // Ensure that the database atomic batch is empty.
            assert!(map.database.atomic_batch.lock().is_empty());
            // Ensure that the database atomic depth is 1.
            assert_eq!(map.database.atomic_depth.load(Ordering::SeqCst), 1);

            Ok(())
        });

        assert!(outcome.is_ok());
        // The map should contain 1 item.
        assert_eq!(map.iter_confirmed().count(), 1);
        // The pending batch should contain no items.
        assert!(map.iter_pending().next().is_none());
        // Make sure the checkpoint index is None.
        assert_eq!(map.checkpoints.lock().last(), None);
        // Ensure that the atomic batch is empty.
        assert!(map.atomic_batch.lock().is_empty());
        // Ensure that the database atomic batch is empty.
        assert!(map.database.atomic_batch.lock().is_empty());
        // Ensure that the database atomic depth is 0.
        assert_eq!(map.database.atomic_depth.load(Ordering::SeqCst), 0);

        // Ensure that the map value is correct.
        assert_eq!(*map.iter_confirmed().next().unwrap().1, "1");

        Ok(())
    }

    #[test]
    #[traced_test]
    fn test_nested_atomic_write_batch_success() -> Result<()> {
        // Initialize a multi-layer test storage.
        let test_storage = TestStorage::open();

        // Sanity check.
        assert!(test_storage.own_map.iter_confirmed().next().is_none());
        assert!(test_storage.extra_maps.own_map1.iter_confirmed().next().is_none());
        assert!(test_storage.extra_maps.own_map2.iter_confirmed().next().is_none());
        assert!(test_storage.extra_maps.extra_maps.own_map.iter_confirmed().next().is_none());

        assert_eq!(test_storage.own_map.checkpoints.lock().last(), None);

        // Note: all the checks going through .database can be performed on any one
        // of the objects, as all of them share the same instance of the database.

        assert!(!test_storage.is_atomic_in_progress_everywhere());

        // Start an atomic write batch.
        atomic_batch_scope!(test_storage, {
            assert!(test_storage.is_atomic_in_progress_everywhere());

            assert_eq!(test_storage.own_map.checkpoints.lock().last(), None);

            // Write an item into the first map.
            test_storage.own_map.insert(0, 0.to_string()).unwrap();

            // Start another atomic write batch.
            atomic_batch_scope!(test_storage.extra_maps.own_map1, {
                assert!(test_storage.is_atomic_in_progress_everywhere());

                // Write an item into the second map.
                test_storage.extra_maps.own_map1.insert(1, 1.to_string()).unwrap();

                // Write an item into the third map.
                test_storage.extra_maps.own_map2.insert(2, 2.to_string()).unwrap();

                // Start another atomic write batch.
                atomic_batch_scope!(test_storage.extra_maps.extra_maps.own_map, {
                    assert!(test_storage.extra_maps.extra_maps.own_map.is_atomic_in_progress());

                    // Write an item into the fourth map.
                    test_storage.extra_maps.extra_maps.own_map.insert(3, 3.to_string()).unwrap();

                    Ok(())
                })?;

                assert!(test_storage.is_atomic_in_progress_everywhere());

                Ok(())
            })?;

            assert!(test_storage.is_atomic_in_progress_everywhere());

            Ok(())
        })?;

        assert!(!test_storage.is_atomic_in_progress_everywhere());

        // Ensure that all the items are present.
        assert_eq!(test_storage.own_map.iter_confirmed().count(), 1);
        assert_eq!(test_storage.own_map.len_confirmed(), 1);
        assert_eq!(test_storage.extra_maps.own_map1.iter_confirmed().count(), 1);
        assert_eq!(test_storage.extra_maps.own_map1.len_confirmed(), 1);
        assert_eq!(test_storage.extra_maps.own_map2.iter_confirmed().count(), 1);
        assert_eq!(test_storage.extra_maps.own_map2.len_confirmed(), 1);
        assert_eq!(test_storage.extra_maps.extra_maps.own_map.iter_confirmed().count(), 1);
        assert_eq!(test_storage.extra_maps.extra_maps.own_map.len_confirmed(), 1);

        // The atomic_write_batch macro uses ?, so the test returns a Result for simplicity.
        Ok(())
    }

    #[test]
    #[traced_test]
    fn test_nested_atomic_write_batch_failure() {
        // We'll want to execute the atomic write batch in its own function, in order to be able to
        // inspect the aftermatch after an error, as opposed to returning from the whole test.
        fn execute_atomic_write_batch(test_storage: &TestStorage) -> Result<()> {
            // Start an atomic write batch.
            atomic_batch_scope!(test_storage, {
                assert!(test_storage.is_atomic_in_progress_everywhere());

                // Write an item into the first map.
                test_storage.own_map.insert(0, 0.to_string()).unwrap();

                // Start another atomic write batch.
                atomic_batch_scope!(test_storage.extra_maps.own_map1, {
                    assert!(test_storage.is_atomic_in_progress_everywhere());

                    // Write an item into the second map.
                    test_storage.extra_maps.own_map1.insert(1, 1.to_string()).unwrap();

                    // Write an item into the third map.
                    test_storage.extra_maps.own_map2.insert(2, 2.to_string()).unwrap();

                    // Start another atomic write batch.
                    let result: Result<()> = atomic_batch_scope!(test_storage.extra_maps.extra_maps.own_map, {
                        assert!(test_storage.is_atomic_in_progress_everywhere());

                        // Write an item into the fourth map.
                        test_storage.extra_maps.extra_maps.own_map.insert(3, 3.to_string()).unwrap();

                        // Rewind the atomic batch via a simulated error.
                        bail!("An error that will trigger a single rewind.");
                    });
                    assert!(result.is_err());

                    assert!(test_storage.is_atomic_in_progress_everywhere());

                    Ok(())
                })?;

                assert!(test_storage.is_atomic_in_progress_everywhere());

                Ok(())
            })?;

            Ok(())
        }

        // Initialize a multi-layer test storage.
        let test_storage = TestStorage::open();

        // Sanity check.
        assert!(test_storage.own_map.iter_confirmed().next().is_none());
        assert!(test_storage.extra_maps.own_map1.iter_confirmed().next().is_none());
        assert!(test_storage.extra_maps.own_map2.iter_confirmed().next().is_none());
        assert!(test_storage.extra_maps.extra_maps.own_map.iter_confirmed().next().is_none());

        // Note: all the checks going through .database can be performed on any one
        // of the objects, as all of them share the same instance of the database.

        assert!(!test_storage.is_atomic_in_progress_everywhere());

        // Perform the atomic operations defined in the free function at the beginning of the test.
        assert!(execute_atomic_write_batch(&test_storage).is_ok());

        assert!(!test_storage.is_atomic_in_progress_everywhere());

        // Ensure that all the items up until the last scope are present.
        assert_eq!(test_storage.own_map.iter_confirmed().count(), 1);
        assert_eq!(test_storage.extra_maps.own_map1.iter_confirmed().count(), 1);
        assert_eq!(test_storage.extra_maps.own_map2.iter_confirmed().count(), 1);
        assert_eq!(test_storage.extra_maps.extra_maps.own_map.iter_confirmed().count(), 0);
    }

    mod retain_range {
        use super::*;
        use crate::helpers::rocksdb::{TestMap, internal::schema::map_prefix};

        type Row = ([u8; 2], u32);

        /// A map with the given rows, plus one raw row in each neighbouring prefix.
        fn setup(rows: &[Row]) -> (DataMap<[u8; 2], u32>, Vec<Vec<u8>>) {
            let map: DataMap<[u8; 2], u32> =
                RocksDB::open_map(0, StorageMode::new_test(None), MapID::Test(TestMap::Test)).unwrap();
            for (key, value) in rows {
                map.insert(*key, *value).unwrap();
            }
            let prefix = u32::from_be_bytes(map_prefix(0, MapID::Test(TestMap::Test)));
            let neighbours: Vec<Vec<u8>> = [prefix - 1, prefix + 1]
                .into_iter()
                .flat_map(|p| {
                    [[&p.to_be_bytes()[..], &[0, 0]].concat(), [&p.to_be_bytes()[..], &[0xff, 0xff]].concat()]
                })
                .collect();
            for key in &neighbours {
                map.database.put(key, b"n").unwrap();
            }
            (map, neighbours)
        }

        fn rows(map: &DataMap<[u8; 2], u32>) -> Vec<Row> {
            map.iter_confirmed().map(|(k, v)| (*k, *v)).collect()
        }

        fn assert_neighbours_intact(map: &DataMap<[u8; 2], u32>, neighbours: &[Vec<u8>]) {
            for key in neighbours {
                assert_eq!(map.database.get(key).unwrap().as_deref(), Some(&b"n"[..]), "{key:?}");
            }
        }

        const ROWS: [Row; 6] =
            [([0, 0], 1), ([0, 1], 9), ([0x7f, 0xff], 1), ([0x80, 0], 9), ([0x80, 1], 1), ([0xff, 0xff], 9)];

        #[test]
        fn test_slice_keeps_retained_and_drops_the_rest() {
            let (map, neighbours) = setup(&ROWS);
            let (kept, removed) = map.retain_range(&[0, 0], Some(&[0x80, 0]), |v| *v > 5).unwrap();
            assert_eq!((kept, removed), (1, 2));
            // The slice `[0,0]..[0x80,0]` is half-open: `[0x80,0]` and above are untouched.
            assert_eq!(rows(&map), vec![([0, 1], 9), ([0x80, 0], 9), ([0x80, 1], 1), ([0xff, 0xff], 9)]);
            assert_neighbours_intact(&map, &neighbours);
        }

        #[test]
        fn test_slice_to_the_map_end_covers_the_last_key() {
            let (map, neighbours) = setup(&ROWS);
            let (kept, removed) = map.retain_range(&[0x80, 0], None, |v| *v > 5).unwrap();
            assert_eq!((kept, removed), (2, 1));
            assert_eq!(rows(&map), vec![
                ([0, 0], 1),
                ([0, 1], 9),
                ([0x7f, 0xff], 1),
                ([0x80, 0], 9),
                ([0xff, 0xff], 9)
            ]);
            assert_neighbours_intact(&map, &neighbours);
        }

        #[test]
        fn test_rerunning_a_slice_changes_nothing() {
            let (map, _) = setup(&ROWS);
            map.retain_range(&[], None, |v| *v > 5).unwrap();
            let after_first = rows(&map);
            assert_eq!(after_first.len(), 3);
            let (kept, removed) = map.retain_range(&[], None, |v| *v > 5).unwrap();
            assert_eq!((kept, removed), (3, 0));
            assert_eq!(rows(&map), after_first);
            // An empty slice is a caller error, not a silent no-op.
            assert!(map.retain_range(&[0x80, 0], Some(&[0x80, 0]), |_| true).is_err());
        }

        /// A slice that loses at most half its rows, and no more than the cap, gets point deletes;
        /// any other is rewritten. Both leave the same rows, and a rerun writes nothing.
        #[test]
        fn test_slice_gets_point_deletes_or_a_rewrite() {
            let rewrites = || RANGE_REWRITES.with(|count| count.get());
            // The slice `[0x10]..[0x11]` holds `total` rows, of which the last `removed` go, so a scan
            // has counted every kept row when it reaches the cap.
            for (total, removed, rewritten) in [
                (8, 0, false),
                (8, 1, false),
                (8, 4, false),
                (7, 4, true),
                (8, 5, true),
                (8, 8, true),
                (20, 4, false),
                (20, 5, true),
            ] {
                let case = format!("{removed} of {total}");
                let in_slice = (0..total).map(|i: u8| ([0x10, i], u32::from(i)));
                // The rows around the slice would go too, if the write reached them.
                let outside = [([0x0f, 0xff], u32::MAX), ([0x11, 0], u32::MAX)];
                let (map, neighbours) = setup(&in_slice.clone().chain(outside).collect::<Vec<Row>>());
                let mut expected: Vec<Row> = in_slice.take(usize::from(total - removed)).chain(outside).collect();
                expected.sort();
                let counts = (usize::from(total - removed), usize::from(removed));

                let before = rewrites();
                let retain = |value: &u32| *value < u32::from(total - removed);
                assert_eq!(map.retain_range(&[0x10], Some(&[0x11]), retain).unwrap(), counts, "{case}");
                assert_eq!(rewrites() - before, usize::from(rewritten), "{case}");
                assert_eq!(rows(&map), expected, "{case}");
                assert_neighbours_intact(&map, &neighbours);

                assert_eq!(map.retain_range(&[0x10], Some(&[0x11]), retain).unwrap(), (counts.0, 0), "{case}");
                assert_eq!(rewrites() - before, usize::from(rewritten), "{case}");
                assert_eq!(rows(&map), expected, "{case}");
            }
        }

        /// Past the cap the first scan of a slice stops, since the slice is rewritten whatever the
        /// rest of it holds.
        #[test]
        fn test_scan_stops_past_the_point_delete_cap() {
            // The rows to remove sort first.
            let removed = POINT_DELETE_MAX_ROWS + 2;
            let all: Vec<Row> = (0..40).map(|i: u8| ([0x10, i], u32::from(usize::from(i) >= removed))).collect();
            let (map, _) = setup(&all);
            let calls = std::cell::Cell::new(0);
            let retain = |value: &u32| {
                calls.set(calls.get() + 1);
                *value > 0
            };
            assert_eq!(map.retain_range(&[], None, retain).unwrap(), (all.len() - removed, removed));
            // The first scan saw one row more than the cap, the rewrite every row.
            assert_eq!(calls.get(), POINT_DELETE_MAX_ROWS + 1 + all.len());
            assert_eq!(rows(&map), all[removed..]);
        }

        #[test]
        fn test_malformed_row_says_to_resync() {
            let (map, _) = setup(&ROWS);
            let prefix = map_prefix(0, MapID::Test(TestMap::Test));
            map.database.put([&prefix[..], &[0x40, 0]].concat(), b"x").unwrap();
            let error = map.retain_range(&[], None, |_| false).unwrap_err();
            assert!(error.to_string().contains("Resync the store"), "{error}");
        }

        /// A healthy database has the background error count, at zero, and no stored error.
        #[test]
        fn test_healthy_database_reports_no_background_error() {
            let (map, _) = setup(&ROWS);
            map.compact_slice(0, 1).unwrap();
            let count = map.database.property_int_value(rocksdb::properties::BACKGROUND_ERRORS).unwrap();
            assert_eq!(count, Some(0));
            assert_eq!(map.background_error_count(), 0);
            assert_eq!(map.background_error(), None);
        }

        /// A write outside the batch lands at once and survives the abort of a batch in progress.
        #[test]
        fn test_put_outside_batch_ignores_the_batch() {
            let (map, _) = setup(&[]);
            map.start_atomic();
            map.insert([0, 1], 1).unwrap();
            map.put_outside_batch(&[0, 2], &2).unwrap();
            assert_eq!(map.get_confirmed(&[0, 2]).unwrap().as_deref(), Some(&2));
            map.abort_atomic();
            assert_eq!(rows(&map), vec![([0, 2], 2)]);
        }

        #[test]
        fn test_slice_count() {
            assert_eq!([0, 15, 16, 32, 5000].map(slices_for_files), [1, 1, 1, 2, 256]);
        }

        #[test]
        fn test_slice_bounds() {
            assert_eq!(slice_bounds(0, 1), ([0, 0], None));
            assert_eq!(slice_bounds(0, 4), ([0, 0], Some([0x40, 0])));
            assert_eq!(slice_bounds(3, 4), ([0xc0, 0], None));
        }

        /// Each slice's inclusive end is below the next slice's start, and the last one stays inside
        /// the map.
        #[test]
        fn test_slice_key_ranges_do_not_overlap() {
            let (map, _) = setup(&[]);
            let ranges: Vec<_> = (0..4).map(|i| map.slice_key_range(i, 4).unwrap()).collect();
            for pair in ranges.windows(2) {
                assert!(pair[0].0 < pair[0].1 && pair[0].1 < pair[1].0, "{pair:?}");
            }
            let prefix = map_prefix(0, MapID::Test(TestMap::Test));
            let (last_lower, last_end) = &ranges[3];
            assert!(last_lower < last_end && last_end.as_slice() < &super::super::prefix_end(prefix).unwrap()[..]);
        }

        /// Compacting every slice leaves every row and its neighbours.
        #[test]
        fn test_compact_slices_keep_rows() {
            let (map, neighbours) = setup(&ROWS);
            for i in 0..4 {
                map.compact_slice(i, 4).unwrap();
            }
            assert_eq!(rows(&map), ROWS.to_vec());
            assert_neighbours_intact(&map, &neighbours);
        }

        /// `retain_all` covers every slice, including rows at the slice boundaries.
        #[test]
        fn test_retain_all_covers_every_slice() {
            let all: Vec<Row> = (0u16..16).map(|i| ((i * 0x1000).to_be_bytes(), u32::from(i % 2) * 9)).collect();
            let expected: Vec<Row> = all.iter().copied().filter(|(_, v)| *v > 5).collect();
            let (map, neighbours) = setup(&all);
            assert_eq!(map.retain_all(|v| *v > 5).unwrap(), (8, 8));
            assert_eq!(rows(&map), expected);
            assert_neighbours_intact(&map, &neighbours);
            // A rerun finds nothing to remove.
            assert_eq!(map.retain_all(|v| *v > 5).unwrap(), (8, 0));
            assert_eq!(rows(&map), expected);
        }

        #[test]
        fn test_slice_boundaries_use_the_key_bytes() {
            let (map, _) = setup(&ROWS);
            // Everything in the first half goes; the second half is not read.
            let (kept, removed) = map.retain_range(&[], Some(&[0x80]), |_| false).unwrap();
            assert_eq!((kept, removed), (0, 3));
            assert_eq!(rows(&map), vec![([0x80, 0], 9), ([0x80, 1], 1), ([0xff, 0xff], 9)]);
        }
    }
}
