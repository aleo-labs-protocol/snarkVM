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

mod id;
pub use id::*;

mod map;
pub use map::*;

mod nested_map;
pub use nested_map::*;

mod schema;
pub use schema::{STORAGE_VERSION, StorageVersion};

#[cfg(test)]
mod tests;

use snarkvm_utilities::{StorageMode, locks::Mutex};

use anyhow::{Result, bail, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    borrow::Borrow,
    collections::HashMap,
    marker::PhantomData,
    mem,
    ops::Deref,
    path::PathBuf,
    sync::{
        Arc,
        LazyLock,
        Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

pub const PREFIX_LEN: usize = 4; // N::ID (u16) + DataID (u16)

/// Sets the minimum value size, in bytes, that RocksDB stores in blob files. Unset: no blob files.
const ENV_BLOB_MIN_SIZE: &str = "PQ_ROCKSDB_BLOB_MIN_SIZE";
/// Set to 1 to garbage-collect blob files during compaction.
const ENV_BLOB_GC: &str = "PQ_ROCKSDB_BLOB_GC";
/// Set to 1 to keep the BFT maps in a column family of their own, whose blob files are set apart from the
/// ledger's. A ledger must keep the value it was created with.
const ENV_BFT_COLUMN_FAMILY: &str = "PQ_ROCKSDB_BFT_COLUMN_FAMILY";
/// `ENV_BLOB_MIN_SIZE` for the BFT column family.
const ENV_BFT_BLOB_MIN_SIZE: &str = "PQ_ROCKSDB_BFT_BLOB_MIN_SIZE";
/// `ENV_BLOB_GC` for the BFT column family.
const ENV_BFT_BLOB_GC: &str = "PQ_ROCKSDB_BFT_BLOB_GC";
/// Sets RocksDB's `max_total_wal_size` in MiB: past it, RocksDB flushes the column families that keep the oldest
/// write-ahead log file alive.
const ENV_MAX_TOTAL_WAL_MIB: &str = "PQ_ROCKSDB_MAX_TOTAL_WAL_MIB";
/// The name of the column family of the BFT maps.
pub(super) const BFT_CF: &str = "bft";
/// Sets the period, in seconds, of RocksDB's stats dump to its `LOG`, and logs a line of write counters
/// with every metrics export.
const ENV_STATS_SECS: &str = "PQ_ROCKSDB_STATS_SECS";

/// Reads a load-test setting from the environment.
fn env_u64(name: &str) -> Result<Option<u64>> {
    match std::env::var(name) {
        Ok(value) => match value.trim().parse() {
            Ok(value) => Ok(Some(value)),
            Err(error) => bail!("Invalid '{name}' value '{value}': {error}"),
        },
        Err(_) => Ok(None),
    }
}

/// Applies the blob-file settings in the given variables to the options of a column family.
fn set_blob_options(options: &mut rocksdb::Options, min_size: &str, gc: &str) -> Result<()> {
    let min_blob_size = env_u64(min_size)?;
    options.set_enable_blob_files(min_blob_size.is_some());
    options.set_min_blob_size(min_blob_size.unwrap_or(0));
    options.set_enable_blob_gc(min_blob_size.is_some() && env_u64(gc)? == Some(1));
    Ok(())
}

/// The key and value bytes put into each map, indexed by `DataID`.
static PUT_BYTES: [AtomicU64; 128] = [const { AtomicU64::new(0) }; 128];

/// Counts a put into the map with the given context (network ID, then `DataID`).
pub(super) fn count_put(context: &[u8], key: &[u8], value: &[u8]) {
    let id = u16::from_le_bytes([context[2], context[3]]);
    if let Some(bytes) = PUT_BYTES.get(usize::from(id)) {
        bytes.fetch_add((key.len() + value.len()) as u64, Ordering::Relaxed);
    }
}

/// Returns the first key after every key that starts with `prefix`.
fn prefix_end(prefix: [u8; PREFIX_LEN]) -> Result<[u8; PREFIX_LEN]> {
    Ok(u32::from_be_bytes(prefix)
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("Map prefix {prefix:?} has no successor"))?
        .to_be_bytes())
}

/// The maximum number of table files RocksDB keeps open for a ledger. A secondary instance keeps all of them open.
///
/// RocksDB also keeps its log, manifest and compaction files open. So a process that opens the ledger needs an
/// open-files limit well above this value, which its sockets and other files share.
pub const MAX_OPEN_FILES: u16 = 8192;

// A static map of database paths to their objects; it's needed in order to facilitate concurrent
// tests involving persistent storage, but it only ever has a single member outside of them.
// TODO: remove the static in favor of improved `open` methods.
static DATABASES: LazyLock<Mutex<HashMap<PathBuf, DatabaseEntry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// A database in `DATABASES`.
enum DatabaseEntry {
    /// A database that stays open until the process exits.
    Persistent(RocksDB),
    /// A test database, held without keeping it open. The database closes, and its temporary
    /// directory is deleted, when its last handle drops.
    Test {
        rocksdb: Weak<rocksdb::DB>,
        network_id: u16,
        /// Once no handle holds `atomic_batch`, the database is closed; see `RocksDB::rocksdb`.
        atomic_batch: Weak<Mutex<rocksdb::WriteBatch>>,
        atomic_depth: Arc<AtomicUsize>,
        atomic_writes_paused: Arc<AtomicBool>,
        #[cfg(feature = "metrics")]
        options: Arc<rocksdb::Options>,
    },
}

impl DatabaseEntry {
    /// Returns the entry for the given newly opened database.
    fn new(database: &RocksDB) -> Self {
        match database.storage_mode {
            StorageMode::Test(_) => Self::Test {
                rocksdb: Arc::downgrade(&database.rocksdb),
                network_id: database.network_id,
                atomic_batch: Arc::downgrade(&database.atomic_batch),
                atomic_depth: database.atomic_depth.clone(),
                atomic_writes_paused: database.atomic_writes_paused.clone(),
                #[cfg(feature = "metrics")]
                options: database.options.clone(),
            },
            _ => Self::Persistent(database.clone()),
        }
    }

    /// Returns `true` if this is a test database that has been closed.
    fn is_closed(&self) -> bool {
        matches!(self, Self::Test { atomic_batch, .. } if atomic_batch.strong_count() == 0)
    }

    /// Returns a new handle to the database, or `None` if it has been closed.
    ///
    /// If another thread is closing the database, this waits until it is closed.
    fn handle(&self, storage: &StorageMode) -> Result<Option<RocksDB>> {
        match self {
            Self::Persistent(database) => Ok(Some(database.clone())),
            Self::Test {
                rocksdb,
                network_id,
                atomic_batch,
                atomic_depth,
                atomic_writes_paused,
                #[cfg(feature = "metrics")]
                options,
            } => {
                ensure!(
                    matches!(storage, StorageMode::Test(_)),
                    "Mismatching network ID or storage mode in the database"
                );
                loop {
                    // A handle that holds `rocksdb` also holds `atomic_batch`, so upgrade `atomic_batch` first.
                    if let Some(atomic_batch) = atomic_batch.upgrade()
                        && let Some(rocksdb) = rocksdb.upgrade()
                    {
                        return Ok(Some(RocksDB {
                            rocksdb,
                            network_id: *network_id,
                            storage_mode: storage.clone(),
                            atomic_batch,
                            atomic_depth: atomic_depth.clone(),
                            atomic_writes_paused: atomic_writes_paused.clone(),
                            default_readopts: Default::default(),
                            #[cfg(feature = "metrics")]
                            options: options.clone(),
                        }));
                    }
                    if self.is_closed() {
                        return Ok(None);
                    }
                    // Another thread is dropping the last handle. RocksDB's lock on the directory
                    // prevents reopening the database until that handle has closed it, and a close
                    // waits for RocksDB's background jobs, so poll without spinning.
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
    }
}

/// A trait for opening the database and its maps.
///
/// This trait is sealed. Only snarkVM implements it.
pub trait Database: crate::sealed::Sealed {
    /// Opens the database.
    fn open<S: Into<StorageMode>>(network_id: u16, storage: S) -> Result<Self>
    where
        Self: Sized;

    /// Opens the map with the given `network_id`, `storage mode`, and `map_id` from storage.
    fn open_map<S: Into<StorageMode>, K: Serialize + DeserializeOwned, V: Serialize + DeserializeOwned, T: Into<u16>>(
        network_id: u16,
        storage: S,
        map_id: T,
    ) -> Result<DataMap<K, V>>;

    /// Opens the nested map with the given `network_id`, `storage mode`, and `map_id` from storage.
    fn open_nested_map<
        S: Into<StorageMode>,
        M: Serialize + DeserializeOwned,
        K: Serialize + DeserializeOwned,
        V: Serialize + DeserializeOwned,
        T: Into<u16>,
    >(
        network_id: u16,
        storage: S,
        map_id: T,
    ) -> Result<NestedDataMap<M, K, V>>;
}

/// An instance of a RocksDB database.
pub struct RocksDB {
    /// The RocksDB instance.
    ///
    /// It must stay declared before `atomic_batch`. Fields drop in declaration order, and
    /// `DATABASES` treats a test database as closed once no handle holds `atomic_batch`.
    rocksdb: Arc<rocksdb::DB>,
    /// The network ID.
    network_id: u16,
    /// The storage mode.
    storage_mode: StorageMode,
    /// The low-level database transaction that gets executed atomically at the end
    /// of a real-run `atomic_finalize` or the outermost `atomic_batch_scope`.
    pub(super) atomic_batch: Arc<Mutex<rocksdb::WriteBatch>>,
    /// The depth of the current atomic write batch; it gets incremented with every call
    /// to `start_atomic` and decremented with each call to `finish_atomic`.
    pub(super) atomic_depth: Arc<AtomicUsize>,
    /// A flag indicating whether the atomic writes are currently paused.
    pub(super) atomic_writes_paused: Arc<AtomicBool>,
    /// This is an optimization that avoids some allocations when querying the database.
    pub(super) default_readopts: rocksdb::ReadOptions,
    /// Options that own the statistics object opened with the database.
    #[cfg(feature = "metrics")]
    options: Arc<rocksdb::Options>,
}

impl Clone for RocksDB {
    fn clone(&self) -> Self {
        Self {
            rocksdb: self.rocksdb.clone(),
            network_id: self.network_id,
            storage_mode: self.storage_mode.clone(),
            atomic_batch: self.atomic_batch.clone(),
            atomic_depth: self.atomic_depth.clone(),
            atomic_writes_paused: self.atomic_writes_paused.clone(),
            default_readopts: Default::default(),
            #[cfg(feature = "metrics")]
            options: Arc::clone(&self.options),
        }
    }
}

impl Deref for RocksDB {
    type Target = Arc<rocksdb::DB>;

    fn deref(&self) -> &Self::Target {
        &self.rocksdb
    }
}

impl RocksDB {
    /// Deletes program mapping history, its recording metadata, and legacy mapping history.
    pub fn delete_mapping_history(&self) -> Result<()> {
        for map in [ProgramMap::ProgramHistory, ProgramMap::MappingHistory, ProgramMap::KeyHistory] {
            let prefix = schema::map_prefix(self.network_id, MapID::Program(map));
            let end = u32::from_be_bytes(prefix)
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("Map prefix {prefix:?} has no successor"))?
                .to_be_bytes();
            let mut batch = rocksdb::WriteBatch::default();
            batch.delete_range(&prefix, &end);
            self.rocksdb.write(batch)?;
            self.rocksdb.compact_range(Some(&prefix), Some(&end));
        }
        self.rocksdb.delete(schema::metadata_key(self.network_id, schema::MetadataKey::ProgramHistory))?;
        self.delete_legacy_mapping_history()
    }

    /// Deletes the mapping-history prefixes written by the compile-time `history` features.
    ///
    /// The rest of the ledger is left in place.
    pub fn delete_legacy_mapping_history(&self) -> Result<()> {
        for map in [ProgramMap::MappingUpdate, ProgramMap::MappingUpdateHeights, ProgramMap::StakingRewards] {
            let prefix = schema::map_prefix(self.network_id, MapID::Program(map));
            let mut batch = rocksdb::WriteBatch::default();
            batch.delete_range(&prefix, &prefix_end(prefix)?);
            self.rocksdb.write(batch)?;
            // `delete_range` hides the keys. Compaction drops the files that held them.
            self.compact_prefix(prefix)?;
        }
        Ok(())
    }

    /// Compacts the keys of one map now, rather than on RocksDB's own schedule, so the files that
    /// hold its deleted entries are rewritten without them.
    pub(crate) fn compact_prefix(&self, prefix: [u8; PREFIX_LEN]) -> Result<()> {
        self.rocksdb.compact_range(Some(&prefix), Some(&prefix_end(prefix)?));
        Ok(())
    }

    /// Compacts the keys in `lower..=end` now, rewriting bottom-level files too, which a plain
    /// `compact_range` skips, so point deletes among live rows are reclaimed. RocksDB reports
    /// compaction errors only in its LOG.
    pub(crate) fn compact_key_range(&self, lower: &[u8], end: &[u8]) {
        let mut options = rocksdb::CompactOptions::default();
        options.set_bottommost_level_compaction(rocksdb::BottommostLevelCompaction::ForceOptimized);
        options.set_exclusive_manual_compaction(false);
        self.rocksdb.compact_range_opt(Some(lower), Some(end), &options);
    }

    /// Returns the number of background flushes and compactions that have failed since the database
    /// opened. The count never falls, so only a rise during a job says that the job failed. A failed
    /// flush can stop the database without raising it.
    pub(crate) fn background_error_count(&self) -> u64 {
        self.rocksdb.property_int_value(rocksdb::properties::BACKGROUND_ERRORS).ok().flatten().unwrap_or(0)
    }

    /// Returns the error RocksDB's background work is stopped on, if one is set now.
    pub(crate) fn background_error(&self) -> Option<String> {
        let mut options = rocksdb::WaitForCompactOptions::default();
        // Without a timeout the call waits for every running job. With one, it returns a stored error
        // at once, and times out while jobs run without one.
        options.set_timeout(1);
        match self.rocksdb.wait_for_compact(&options) {
            Err(error) if error.kind() != rocksdb::ErrorKind::TimedOut => Some(error.to_string()),
            _ => None,
        }
    }
}

impl crate::sealed::Sealed for RocksDB {}

impl Database for RocksDB {
    /// Opens the database.
    ///
    /// In production mode, the database opens directory `~/.aleo/storage/ledger-{network}`.
    /// In development mode, the database opens directory `/path/to/repo/.ledger-{network}-{id}`.
    /// In tests, the database opens an ephemeral directory in the OS temporary folder.
    /// The default storage location can be changed by using `StorageMode::Custom`.
    fn open<S: Into<StorageMode>>(network_id: u16, storage: S) -> Result<Self> {
        let storage = storage.into();

        // Obtain the path to the primary instance.
        let primary_path = snarkvm_utilities::aleo_ledger_dir(network_id, &storage);
        // Obtain the path to the secondary instance, if applicable.
        let secondary_path = snarkvm_utilities::aleo_secondary_ledger_dir(network_id, &storage);
        // A secondary instance is registered under its own path.
        let db_path = secondary_path.as_ref().unwrap_or(&primary_path);

        let mut databases = DATABASES.lock();
        databases.retain(|_, entry| !entry.is_closed());
        let existing = match databases.get(db_path) {
            Some(entry) => entry.handle(&storage)?,
            None => None,
        };
        let database = if let Some(db) = existing {
            db
        } else {
            // Customize database options.
            let mut options = rocksdb::Options::default();
            options.set_compression_type(rocksdb::DBCompressionType::Lz4);
            // A test process can exit with a database still open, e.g. one held by a static, while
            // RocksDB's timer thread is dumping stats, which reads C++ statics that exit has already
            // destroyed. The first dump runs as the database opens, and a test process can exit soon
            // after that.
            if matches!(storage, StorageMode::Test(_)) {
                options.set_stats_dump_period_sec(0);
                // A test database that is never closed, e.g. one held by a static, keeps its directory,
                // so RocksDB does not reserve disk space ahead of writes for it. By default, RocksDB
                // reserves 1.1 times the write buffer size for the write-ahead log, and 4 MiB for the manifest.
                // `get_options_from_string` returns a copy of `options` with the given key changed.
                // The copy does not keep alive the objects that `options` holds for the database,
                // such as caches and environments, so it must run before any of them is set.
                options = options.get_options_from_string("allow_fallocate=false")?;
            }

            // Register the prefix length.
            let prefix_extractor = rocksdb::SliceTransform::create_fixed_prefix(PREFIX_LEN);
            options.set_prefix_extractor(prefix_extractor);

            let rocksdb = if let Some(secondary_path) = &secondary_path {
                // Keep all the files open, so that the ones removed by the primary's compactions
                // remain readable until the next catch-up with the primary.
                options.set_max_open_files(-1);

                Arc::new(rocksdb::DB::open_as_secondary(&options, &primary_path, secondary_path)?)
            } else {
                options.increase_parallelism(2);
                options.set_max_background_jobs(4);
                if let Some(mib) = env_u64(ENV_MAX_TOTAL_WAL_MIB)? {
                    options.set_max_total_wal_size(mib << 20);
                }
                options.create_if_missing(true);
                options.set_max_open_files(i32::from(MAX_OPEN_FILES));
                set_blob_options(&mut options, ENV_BLOB_MIN_SIZE, ENV_BLOB_GC)?;
                if let Some(seconds) = env_u64(ENV_STATS_SECS)? {
                    options.set_stats_dump_period_sec(u32::try_from(seconds)?);
                }
                // Ticker statistics, without histograms or timers.
                #[cfg(feature = "metrics")]
                {
                    options.enable_statistics();
                    options.set_statistics_level(rocksdb::statistics::StatsLevel::ExceptHistogramOrTimers);
                }

                // A ledger keeps the column families it was created with.
                let bft_cf = env_u64(ENV_BFT_COLUMN_FAMILY)? == Some(1);
                if let Ok(names) = rocksdb::DB::list_cf(&options, &primary_path) {
                    ensure!(
                        names.iter().any(|name| name == BFT_CF) == bft_cf,
                        "The ledger at '{}' was created {} a BFT column family: set {ENV_BFT_COLUMN_FAMILY} as it \
                         was then, or start from a fresh ledger",
                        primary_path.display(),
                        if bft_cf { "without" } else { "with" }
                    );
                }
                if bft_cf {
                    let mut bft_options = options.clone();
                    set_blob_options(&mut bft_options, ENV_BFT_BLOB_MIN_SIZE, ENV_BFT_BLOB_GC)?;
                    // BFT entries are deleted about 100 rounds after they are written. Compact a file once half of
                    // any 128 entries in a row are deletions, so the deleted values do not stay on disk.
                    bft_options.add_compact_on_deletion_collector_factory(128, 64, 0.5);
                    options.create_missing_column_families(true);
                    let families = [(rocksdb::DEFAULT_COLUMN_FAMILY_NAME, options.clone()), (BFT_CF, bft_options)]
                        .map(|(name, options)| rocksdb::ColumnFamilyDescriptor::new(name, options));
                    Arc::new(rocksdb::DB::open_cf_descriptors(&options, &primary_path, families)?)
                } else {
                    Arc::new(rocksdb::DB::open(&options, &primary_path)?)
                }
            };
            // A primary completes pending migrations before any map is opened; a secondary refuses them.
            schema::migrate_storage(&rocksdb, network_id, secondary_path.is_some())?;

            let db = RocksDB {
                rocksdb,
                network_id,
                storage_mode: storage.clone(),
                atomic_batch: Default::default(),
                atomic_depth: Default::default(),
                atomic_writes_paused: Default::default(),
                default_readopts: Default::default(),
                #[cfg(feature = "metrics")]
                options: Arc::new(options),
            };

            databases.insert(db_path.clone(), DatabaseEntry::new(&db));

            db
        };

        // Ensure that multiple database instances are possible only when using the test storage
        // mode, and that in such scenarios, all of the instances are only using the test mode.
        if matches!(storage, StorageMode::Test(_)) {
            ensure!(databases.values().all(|entry| matches!(entry, DatabaseEntry::Test { .. })));
        } else {
            ensure!(databases.len() == 1, "There can only be one active rocksDB database when not in test mode.");
        }

        // Ensure the database network ID and storage mode match.
        match database.network_id == network_id && database.storage_mode == storage {
            true => Ok(database),
            false => bail!("Mismatching network ID or storage mode in the database"),
        }
    }

    /// Opens the map with the given `network_id`, `storage mode`, and `map_id` from storage.
    fn open_map<
        S: Into<StorageMode>,
        K: Serialize + DeserializeOwned,
        V: Serialize + DeserializeOwned,
        T: Into<u16>,
    >(
        network_id: u16,
        storage: S,
        map_id: T,
    ) -> Result<DataMap<K, V>> {
        // Open the RocksDB database.
        let database = Self::open(network_id, storage)?;

        // Combine contexts to create a new scope.
        let map_id = map_id.into();
        let mut context = database.network_id.to_le_bytes().to_vec();
        context.extend_from_slice(&map_id.to_le_bytes());

        // A secondary instance opens only the default column family.
        let in_bft_cf = BFTMap::contains(map_id) && env_u64(ENV_BFT_COLUMN_FAMILY)? == Some(1);
        ensure!(!in_bft_cf || database.cf_handle(BFT_CF).is_some(), "This instance did not open the BFT column family");

        // Return the DataMap.
        Ok(DataMap(Arc::new(InnerDataMap {
            database,
            in_bft_cf,
            context,
            batch_in_progress: Default::default(),
            atomic_owner: Default::default(),
            atomic_batch: Default::default(),
            checkpoints: Default::default(),
        })))
    }

    /// Opens the nested map with the given `network_id`, `storage mode`, and `map_id` from storage.
    fn open_nested_map<
        S: Into<StorageMode>,
        M: Serialize + DeserializeOwned,
        K: Serialize + DeserializeOwned,
        V: Serialize + DeserializeOwned,
        T: Into<u16>,
    >(
        network_id: u16,
        storage: S,
        map_id: T,
    ) -> Result<NestedDataMap<M, K, V>> {
        // Open the RocksDB database.
        let database = Self::open(network_id, storage)?;

        // Combine contexts to create a new scope.
        let mut context = database.network_id.to_le_bytes().to_vec();
        context.extend_from_slice(&(map_id.into()).to_le_bytes());

        // Return the DataMap.
        Ok(NestedDataMap {
            database,
            context,
            batch_in_progress: Default::default(),
            atomic_owner: Default::default(),
            atomic_batch: Default::default(),
            checkpoints: Default::default(),
        })
    }
}

impl RocksDB {
    /// Pause the execution of atomic writes for the entire database.
    fn pause_atomic_writes(&self) -> Result<()> {
        // This operation is only intended to be performed before or after
        // atomic batches - never in the middle of them.
        assert_eq!(self.atomic_depth.load(Ordering::SeqCst), 0);

        // Set the flag indicating that the pause is in effect.
        let already_paused = self.atomic_writes_paused.swap(true, Ordering::SeqCst);
        // Make sure that we haven't already paused atomic writes (which would
        // indicate a logic bug).
        assert!(!already_paused);

        Ok(())
    }

    /// Unpause the execution of atomic writes for the entire database; this
    /// executes all the writes that have been queued since they were paused.
    fn unpause_atomic_writes<const DISCARD_BATCH: bool>(&self) -> Result<()> {
        // Ensure the call to unpause is only performed before or after an atomic batch scope
        // - and never in the middle of one (otherwise there is a fundamental logic bug).
        // Note: In production, this `ensure` is a safety-critical invariant that never fails.
        ensure!(self.atomic_depth.load(Ordering::SeqCst) == 0, "Atomic depth must be 0 to unpause atomic writes");

        // https://github.com/rust-lang/rust/issues/98485
        let currently_paused = self.atomic_writes_paused.load(Ordering::SeqCst);
        // Ensure the database is paused (otherwise there is a fundamental logic bug).
        // Note: In production, this `ensure` is a safety-critical invariant that never fails.
        ensure!(currently_paused, "Atomic writes must be paused to unpause them");

        // In order to ensure that all the operations that are intended
        // to be atomic via the usual macro approach are still performed
        // atomically (just as a part of a larger batch), every atomic
        // storage operation that has accumulated from the moment the
        // writes have been paused becomes executed as a single atomic batch.
        let batch = mem::take(&mut *self.atomic_batch.lock());
        // Unset the flag indicating that the pause is in effect, even if the write below fails.
        self.atomic_writes_paused.store(false, Ordering::SeqCst);
        if !DISCARD_BATCH {
            self.rocksdb.write(batch)?;
        }

        Ok(())
    }

    /// Checks whether the atomic writes are currently paused.
    fn are_atomic_writes_paused(&self) -> bool {
        self.atomic_writes_paused.load(Ordering::SeqCst)
    }

    /// Reads key RocksDB internal properties and publishes them to the metrics registry.
    ///
    /// This is a lightweight, synchronous call — properties are read from RocksDB's in-memory
    /// counters with no disk I/O.  Call it from an existing background loop (e.g. the
    /// auto-checkpoint polling loop in snarkOS); there is no need to spawn a dedicated thread.
    #[cfg(feature = "metrics")]
    pub fn export_rocksdb_metrics(&self) {
        use snarkvm_metrics::rocksdb as names;

        /// Read a single integer property; silently skip on error (DB may be closing).
        fn prop(db: &rocksdb::DB, key: &str) -> Option<u64> {
            db.property_int_value(key).ok().flatten()
        }

        let db = &self.rocksdb;

        // Compaction pressure
        if let Some(v) = prop(db, "rocksdb.compaction-pending") {
            snarkvm_metrics::gauge(names::COMPACTION_PENDING, v as f64);
        }
        if let Some(v) = prop(db, "rocksdb.estimate-pending-compaction-bytes") {
            snarkvm_metrics::gauge(names::ESTIMATE_PENDING_COMPACTION_BYTES, v as f64);
        }
        if let Some(v) = prop(db, "rocksdb.num-running-compactions") {
            snarkvm_metrics::gauge(names::NUM_RUNNING_COMPACTIONS, v as f64);
        }
        if let Some(v) = prop(db, "rocksdb.num-running-flushes") {
            snarkvm_metrics::gauge(names::NUM_RUNNING_FLUSHES, v as f64);
        }
        if let Some(v) = prop(db, "rocksdb.mem-table-flush-pending") {
            snarkvm_metrics::gauge(names::MEM_TABLE_FLUSH_PENDING, v as f64);
        }

        // Disk footprint
        if let Some(v) = prop(db, "rocksdb.total-sst-files-size") {
            snarkvm_metrics::gauge(names::TOTAL_SST_FILES_SIZE, v as f64);
        }
        if let Some(v) = prop(db, "rocksdb.live-sst-files-size") {
            snarkvm_metrics::gauge(names::LIVE_SST_FILES_SIZE, v as f64);
        }

        // Cumulative compaction and flush I/O. These reset when the process restarts.
        snarkvm_metrics::counter(
            names::COMPACT_READ_BYTES,
            self.options.get_ticker_count(rocksdb::statistics::Ticker::CompactReadBytes),
        );
        snarkvm_metrics::counter(
            names::COMPACT_WRITE_BYTES,
            self.options.get_ticker_count(rocksdb::statistics::Ticker::CompactWriteBytes),
        );
        snarkvm_metrics::counter(
            names::FLUSH_WRITE_BYTES,
            self.options.get_ticker_count(rocksdb::statistics::Ticker::FlushWriteBytes),
        );
        snarkvm_metrics::counter(
            names::USER_WRITE_BYTES,
            self.options.get_ticker_count(rocksdb::statistics::Ticker::BytesWritten),
        );
        snarkvm_metrics::counter(
            names::WAL_WRITE_BYTES,
            self.options.get_ticker_count(rocksdb::statistics::Ticker::WalFileBytes),
        );
        snarkvm_metrics::counter(
            names::BLOB_WRITE_BYTES,
            self.options.get_ticker_count(rocksdb::statistics::Ticker::BlobDbBlobFileBytesWritten),
        );

        // `rocksdb.estimate-num-keys` is not published.
        // It includes overwritten copies, subtracts each deletion twice, and after a restart it is
        // extrapolated from about 20 sampled files.

        // General state
        if let Some(v) = prop(db, "rocksdb.num-snapshots") {
            snarkvm_metrics::gauge(names::NUM_SNAPSHOTS, v as f64);
        }

        // Per-level SST file counts (levels 0–6)
        for (level, &name) in names::NUM_FILES_AT_LEVEL.iter().enumerate() {
            let key = format!("rocksdb.num-files-at-level{level}");
            if let Some(v) = prop(db, &key) {
                snarkvm_metrics::gauge(name, v as f64);
            }
        }

        if matches!(env_u64(ENV_STATS_SECS), Ok(Some(_))) {
            tracing::info!("{}", self.stats_line());
        }
    }

    /// Returns one line of cumulative write counters, in bytes: RocksDB's tickers, the live file sizes, and
    /// for each map that took at least 1 MiB of puts, by `DataID`, its puts and its approximate size in table files.
    #[cfg(feature = "metrics")]
    fn stats_line(&self) -> String {
        use rocksdb::statistics::Ticker;

        let ticker = |ticker| self.options.get_ticker_count(ticker);
        let prop = |key: &str| self.rocksdb.property_int_value(key).ok().flatten().unwrap_or(0);
        let bft_cf = self.rocksdb.cf_handle(BFT_CF);
        let stored = |id: u16| {
            let network = self.network_id.to_le_bytes();
            let (start, end) = ([network, id.to_le_bytes()].concat(), [network, (id + 1).to_le_bytes()].concat());
            let ranges = [rocksdb::Range::new(&start, &end)];
            match bft_cf.filter(|_| BFTMap::contains(id)) {
                Some(cf) => self.rocksdb.get_approximate_sizes_cf(cf, &ranges)[0],
                None => self.rocksdb.get_approximate_sizes(&ranges)[0],
            }
        };
        // The BFT column family's own figures. RocksDB gives its flush and total write bytes only as text, in GiB.
        let bft = bft_cf.map_or(String::new(), |cf| {
            let prop = |key: &str| self.rocksdb.property_int_value_cf(cf, key).ok().flatten().unwrap_or(0);
            let stats = self.rocksdb.property_value_cf(cf, "rocksdb.cfstats-no-file-histogram").ok().flatten();
            let gib = |label: &str| {
                let after = stats.as_deref().and_then(|stats| stats.split(label).nth(1));
                after.and_then(|rest| rest.split_whitespace().next()).unwrap_or("0").trim_end_matches(',').to_string()
            };
            format!(
                " bft_flush_gib={} bft_write_gib={} bft_live_sst={} bft_live_blob={} bft_blob_garbage={}",
                gib("Flush(GB): cumulative"),
                gib("Cumulative compaction:"),
                prop("rocksdb.live-sst-files-size"),
                prop("rocksdb.live-blob-file-size"),
                prop("rocksdb.live-blob-file-garbage-size"),
            )
        });
        let maps = (0u16..)
            .zip(&PUT_BYTES)
            .map(|(id, bytes)| (id, bytes.load(Ordering::Relaxed)))
            .filter(|(_, bytes)| *bytes >= 1 << 20)
            .map(|(id, bytes)| format!("{id}:{bytes}/{}", stored(id)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "RocksDB writes: user={} wal={} flush={} compact_write={} compact_read={} blob={} blob_gc={} \
             live_sst={} live_blob={} blob_garbage={}{bft} maps(put/stored)={{{maps}}}",
            ticker(Ticker::BytesWritten),
            ticker(Ticker::WalFileBytes),
            ticker(Ticker::FlushWriteBytes),
            ticker(Ticker::CompactWriteBytes),
            ticker(Ticker::CompactReadBytes),
            ticker(Ticker::BlobDbBlobFileBytesWritten),
            ticker(Ticker::BlobDbGcBytesRelocated),
            prop("rocksdb.live-sst-files-size"),
            prop("rocksdb.live-blob-file-size"),
            prop("rocksdb.live-blob-file-garbage-size"),
        )
    }
}

// impl RocksDB {
//     /// Imports a file with the given path to reconstruct storage.
//     fn import<P: AsRef<Path>>(&self, path: P) -> Result<()> {
//         let file = File::open(path)?;
//         let mut reader = BufReader::new(file);
//
//         let len = reader.seek(SeekFrom::End(0))?;
//         reader.rewind()?;
//
//         let mut buf = vec![0u8; 16 * 1024];
//
//         while reader.stream_position()? < len {
//             reader.read_exact(&mut buf[..4])?;
//             let key_len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
//
//             if key_len + 4 > buf.len() {
//                 buf.resize(key_len + 4, 0);
//             }
//
//             reader.read_exact(&mut buf[..key_len + 4])?;
//             let value_len = u32::from_le_bytes(buf[key_len..][..4].try_into().unwrap()) as usize;
//
//             if key_len + value_len > buf.len() {
//                 buf.resize(key_len + value_len, 0);
//             }
//
//             reader.read_exact(&mut buf[key_len..][..value_len])?;
//
//             self.rocksdb.put(&buf[..key_len], &buf[key_len..][..value_len])?;
//         }
//
//         Ok(())
//     }
//
//     /// Exports the current state of storage to a single file at the specified location.
//     fn export<P: AsRef<Path>>(&self, path: P) -> Result<()> {
//         let file = File::create(path)?;
//         let mut writer = BufWriter::new(file);
//
//         let mut iterator = self.rocksdb.raw_iterator();
//         iterator.seek_to_first();
//
//         while iterator.valid() {
//             if let (Some(key), Some(value)) = (iterator.key(), iterator.value()) {
//                 writer.write_all(&(key.len() as u32).to_le_bytes())?;
//                 writer.write_all(key)?;
//
//                 writer.write_all(&(value.len() as u32).to_le_bytes())?;
//                 writer.write_all(value)?;
//             }
//             iterator.next();
//         }
//
//         Ok(())
//     }
// }
