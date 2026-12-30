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

//! The storage schema version recorded in each ledger database.
//!
//! `RocksDB::open` reads the version before anything else uses the database. A version from a
//! newer build is refused.
//!
//! Ledgers written before this record existed have no version key. Those databases are
//! [`StorageVersion::V0`], and so is a new database. A database is stamped with a later version only
//! when it first needs it, so until then the builds that know only the earlier version can open it.

use super::{BlockMap, MapID, MetadataMap, PREFIX_LEN, ProgramMap};

use anyhow::{Result, anyhow, bail, ensure};

/// The on-disk schema versions a ledger can be at.
///
/// `V0` is the version of every database that has no schema record. A database only moves to a
/// later variant, never back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum StorageVersion {
    /// No schema record, or a database that has not needed a later version.
    V0 = 0,
    /// The block metadata map may hold the authority-pruning marker. A database is stamped `V1` when
    /// it is first opened with authority pruning, before anything is pruned, so a `V0` database is
    /// never pruned. `V0` builds refuse this version; builds from before the version record open a
    /// pruned store without noticing.
    V1 = 1,
    /// Program history ranges use a separate prefix from block metadata. Older builds must not
    /// write history ranges into the block metadata map.
    V2 = 2,
    /// The fee map may hold a fee that a signature authorizes, and the transaction maps may hold a
    /// built-in transaction or a signed execution. The fee map, the inclusion map and a rejected
    /// execution may hold a record commitments root. A database is stamped `V3` before it stores
    /// the first of any of them. Older builds read the authorization of a fee as an optional proof,
    /// and would fail on a signature. They do not know the type of a built-in transaction or of a
    /// signed execution. They fail on the tag of a row with a record commitments root, and on the
    /// version of a rejected execution with one.
    V3 = 3,
}

/// The newest storage schema version this build understands.
pub const STORAGE_VERSION: StorageVersion = StorageVersion::V3;

/// The well-known keys of the storage metadata map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum MetadataKey {
    /// The database's [`StorageVersion`], as a little-endian `u32`.
    StorageVersion = 0,
    /// Program history configuration and its last indexed height.
    ProgramHistory = 1,
}

const _: () = assert!(MetadataKey::ProgramHistory as u8 == crate::program::HISTORY_METADATA_KEY);

impl StorageVersion {
    /// Decodes a version this build knows how to open.
    fn from_u32(version: u32) -> Result<Self> {
        match version {
            0 => Ok(Self::V0),
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            version => bail!("Unknown storage schema version {version}"),
        }
    }

    /// Encodes this version for the metadata map.
    fn to_bytes(self) -> [u8; 4] {
        (self as u32).to_le_bytes()
    }
}

/// Returns the raw key prefix under which every entry of the given map is stored.
pub(crate) fn map_prefix(network_id: u16, map_id: MapID) -> [u8; PREFIX_LEN] {
    let mut prefix = [0u8; PREFIX_LEN];
    prefix[..2].copy_from_slice(&network_id.to_le_bytes());
    prefix[2..].copy_from_slice(&u16::from(map_id).to_le_bytes());
    prefix
}

/// Returns the raw database key for a metadata entry.
pub(super) fn metadata_key(network_id: u16, key: MetadataKey) -> Vec<u8> {
    let mut raw = map_prefix(network_id, MapID::Metadata(MetadataMap::Metadata)).to_vec();
    raw.push(key as u8);
    raw
}

/// Reads the stored version as a `u32`. A missing record is `0` ([`StorageVersion::V0`]).
fn read_storage_version(database: &rocksdb::DB, network_id: u16) -> Result<u32> {
    match database.get(metadata_key(network_id, MetadataKey::StorageVersion))? {
        Some(bytes) => {
            let bytes: [u8; 4] =
                bytes.as_slice().try_into().map_err(|_| anyhow!("Malformed storage version record"))?;
            Ok(u32::from_le_bytes(bytes))
        }
        None => Ok(0),
    }
}

/// Reads the storage schema version. A missing record is [`StorageVersion::V0`], and a version newer
/// than this build is an [`IncompatibleStore`](crate::IncompatibleStore) error.
pub(crate) fn get_storage_version(database: &rocksdb::DB, network_id: u16) -> Result<StorageVersion> {
    let version = read_storage_version(database, network_id)?;
    if version > STORAGE_VERSION as u32 {
        return Err(crate::IncompatibleStore(format!(
            "This ledger was written by a newer version of snarkVM (storage schema v{version}; this build understands \
             v{}). Upgrade snarkVM, or resync from genesis.",
            STORAGE_VERSION as u32,
        ))
        .into());
    }
    StorageVersion::from_u32(version)
}

/// Writes the storage schema version.
pub(crate) fn set_storage_version(database: &rocksdb::DB, network_id: u16, version: StorageVersion) -> Result<()> {
    Ok(database.put(metadata_key(network_id, MetadataKey::StorageVersion), version.to_bytes())?)
}

/// Checks the storage version and moves legacy program history ranges in bounded atomic batches.
/// A secondary refuses pending migrations. A primary stamps an unversioned database with `V0`.
pub(crate) fn migrate_storage(database: &rocksdb::DB, network_id: u16, read_only: bool) -> Result<()> {
    let mut version = get_storage_version(database, network_id)?;
    let legacy_prefix = map_prefix(network_id, MapID::Block(BlockMap::Metadata));
    let history_prefix = map_prefix(network_id, MapID::Program(ProgramMap::ProgramHistory));
    let mut iter = database.raw_iterator();
    iter.seek(legacy_prefix);
    let mut batch = rocksdb::WriteBatch::default();
    let mut rows = 0;
    let mut bytes = 0usize;
    while iter.valid() {
        let (key, value) = iter.item().ok_or_else(|| anyhow!("Missing storage migration entry"))?;
        if !key.starts_with(&legacy_prefix) {
            break;
        }
        // Block metadata keys are enum discriminants. History range keys also contain a program ID
        // and a block height, so they cannot have the same length.
        if key.len() == PREFIX_LEN + std::mem::size_of::<u32>() {
            iter.next();
            continue;
        }
        ensure!(key.len() > PREFIX_LEN + std::mem::size_of::<u32>(), "Malformed legacy program history range key");
        if read_only {
            return Err(crate::IncompatibleStore(
                "Program history migration requires opening this ledger as a primary instance".into(),
            )
            .into());
        }
        // The version is durable before a range moves, so older writers cannot reopen a partial migration.
        if version < StorageVersion::V2 {
            raise_storage_version(database, network_id, StorageVersion::V2)?;
            version = StorageVersion::V2;
        }
        let row_bytes = key.len().saturating_mul(2).saturating_add(value.len());
        if rows > 0 && (rows == 1024 || bytes.saturating_add(row_bytes) > 8 * 1024 * 1024) {
            database.write(std::mem::take(&mut batch))?;
            rows = 0;
            bytes = 0;
        }
        let mut destination = Vec::with_capacity(key.len());
        destination.extend_from_slice(&history_prefix);
        destination.extend_from_slice(&key[PREFIX_LEN..]);
        batch.put(destination, value);
        batch.delete(key);
        rows += 1;
        bytes = bytes.saturating_add(row_bytes);
        iter.next();
    }
    iter.status()?;
    if !batch.is_empty() {
        database.write(batch)?;
    }
    if !read_only && database.get(metadata_key(network_id, MetadataKey::StorageVersion))?.is_none() {
        set_storage_version(database, network_id, StorageVersion::V0)?;
    }
    Ok(())
}

/// Stamps `database` with `version` unless it is already at that version or a later one. The stamp
/// is synced to disk before this returns, so no later write can survive a crash that loses it.
pub(crate) fn raise_storage_version(database: &rocksdb::DB, network_id: u16, version: StorageVersion) -> Result<()> {
    if get_storage_version(database, network_id)? < version {
        set_storage_version(database, network_id, version)?;
        database.flush_wal(true)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::rocksdb::{Database, ProgramMap, RocksDB};
    use snarkvm_utilities::StorageMode;

    const NETWORK_ID: u16 = 0;

    /// Returns the stored version record, which is what a `V0` build compares with its own version.
    fn raw_version(db: &RocksDB, network_id: u16) -> Vec<u8> {
        db.get(metadata_key(network_id, MetadataKey::StorageVersion)).unwrap().unwrap()
    }

    #[test]
    fn test_fresh_database_is_stamped_v0() {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None)).unwrap();
        assert_eq!(get_storage_version(&db, NETWORK_ID).unwrap(), StorageVersion::V0);
        assert_eq!(raw_version(&db, NETWORK_ID), 0u32.to_le_bytes());
    }

    #[test]
    fn test_raise_storage_version_never_lowers() {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None)).unwrap();
        raise_storage_version(&db, NETWORK_ID, StorageVersion::V1).unwrap();
        assert_eq!(raw_version(&db, NETWORK_ID), 1u32.to_le_bytes());
        // Neither a lower version nor a later open lowers it.
        raise_storage_version(&db, NETWORK_ID, StorageVersion::V0).unwrap();
        migrate_storage(&db, NETWORK_ID, false).unwrap();
        assert_eq!(get_storage_version(&db, NETWORK_ID).unwrap(), StorageVersion::V1);
    }

    /// Ensures a block store is stamped `V1` only when it is opened with authority pruning, before
    /// anything is pruned, and that a `V1` store opens with pruning off.
    #[test]
    fn test_only_a_pruning_block_store_is_stamped_v1() {
        use crate::{BlockStore, helpers::rocksdb::BlockDB};
        type CurrentNetwork = console::network::MainnetV0;
        const ID: u16 = <CurrentNetwork as console::network::Network>::ID;

        let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
        let open = |retention| {
            BlockStore::<CurrentNetwork, BlockDB<_>>::open_with_authority_retention(storage.clone(), retention).unwrap()
        };
        let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);

        drop(open(None));
        assert_eq!(version(), 0u32.to_le_bytes());

        let block_store = open(Some(100));
        assert_eq!(version(), 1u32.to_le_bytes());
        assert_eq!(block_store.authority_pruned_below().unwrap(), None);
        drop(block_store);

        drop(open(None));
        assert_eq!(version(), 1u32.to_le_bytes());
    }

    /// Ensures a fee store is stamped `V3` when it first stores a fee that a signature authorizes, and
    /// not when it stores a fee that a proof authorizes.
    #[test]
    fn test_only_a_signed_fee_stamps_v3() {
        use crate::{
            FeeStorage,
            TransitionStore,
            helpers::rocksdb::{FeeDB, TransitionDB},
        };
        use snarkvm_ledger_block::Transaction;
        type CurrentNetwork = console::network::MainnetV0;
        const ID: u16 = <CurrentNetwork as console::network::Network>::ID;

        let rng = &mut console::prelude::TestRng::default();
        let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
        let open = || {
            let transition_store = TransitionStore::<CurrentNetwork, TransitionDB<_>>::open(storage.clone()).unwrap();
            FeeDB::open(transition_store).unwrap()
        };
        let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);
        let fee_of = |transaction| match transaction {
            Transaction::Fee(id, fee) => (id, fee),
            _ => unreachable!("Invalid transaction type - expected a fee transaction"),
        };

        let fee_store = open();
        assert_eq!(version(), 0u32.to_le_bytes());

        let (proof_id, proof_fee) = fee_of(snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng));
        fee_store.insert(proof_id, &proof_fee).unwrap();
        assert_eq!(version(), 0u32.to_le_bytes());

        let (signed_id, signed_fee) = fee_of(snarkvm_ledger_test_helpers::sample_fee_public_signature_transaction(rng));
        fee_store.insert(signed_id, &signed_fee).unwrap();
        assert_eq!(version(), 3u32.to_le_bytes());
        drop(fee_store);

        // The stamped store opens again, and holds both fees.
        let fee_store = open();
        assert_eq!(version(), 3u32.to_le_bytes());
        assert_eq!(fee_store.get_fee(&proof_id).unwrap(), Some(proof_fee));
        assert_eq!(fee_store.get_fee(&signed_id).unwrap(), Some(signed_fee));
    }

    /// Ensures a fee store and an execution store are stamped `V3` when they first store a record commitments root,
    /// and not when they store a global state root.
    #[test]
    fn test_only_a_commitments_root_stamps_v3() {
        use crate::{
            ExecutionStorage,
            FeeStorage,
            FeeStore,
            TransitionStore,
            helpers::rocksdb::{ExecutionDB, FeeDB, TransitionDB},
        };
        use snarkvm_ledger_block::{Execution, Fee, InclusionRoot, Transaction};
        type CurrentNetwork = console::network::MainnetV0;
        const ID: u16 = <CurrentNetwork as console::network::Network>::ID;

        let rng = &mut console::prelude::TestRng::default();
        let with_state_roots = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(false, rng, 0);
        // The ID of a transaction does not cover its roots, so the record commitments roots go into another
        // transaction.
        let other = snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 1);
        let Transaction::Execute(_, _, execution, Some(fee)) = &other else {
            unreachable!("Invalid transaction type - expected an execution with a fee")
        };
        let commitments_root = |root: InclusionRoot<CurrentNetwork>| InclusionRoot::Commitments(root.to_field().into());
        let commitments_fee = Fee::from_unchecked(
            fee.transition().clone(),
            commitments_root(fee.inclusion_root()),
            fee.authorization().clone(),
        );
        let commitments_execution = Execution::from(
            execution.transitions().cloned(),
            commitments_root(execution.inclusion_root()),
            execution.proof().cloned(),
        )
        .unwrap();
        let in_fee = Transaction::from_execution((**execution).clone(), Some(commitments_fee.clone())).unwrap();
        let in_execution = Transaction::from_execution(commitments_execution, Some(fee.clone())).unwrap();
        assert_ne!(with_state_roots.id(), other.id());

        // The fee store.
        {
            let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
            let open = || {
                let transition_store =
                    TransitionStore::<CurrentNetwork, TransitionDB<_>>::open(storage.clone()).unwrap();
                FeeDB::open(transition_store).unwrap()
            };
            let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);
            let Transaction::Execute(_, _, _, Some(state_fee)) = &with_state_roots else {
                unreachable!("Invalid transaction type - expected an execution with a fee")
            };

            let fee_store = open();
            fee_store.insert(with_state_roots.id(), state_fee).unwrap();
            assert_eq!(version(), 0u32.to_le_bytes());

            fee_store.insert(in_fee.id(), &commitments_fee).unwrap();
            assert_eq!(version(), 3u32.to_le_bytes());
            drop(fee_store);

            // The stamped store opens again, and holds both fees.
            let fee_store = open();
            assert_eq!(version(), 3u32.to_le_bytes());
            assert_eq!(fee_store.get_fee(&with_state_roots.id()).unwrap().as_ref(), Some(state_fee));
            assert_eq!(fee_store.get_fee(&in_fee.id()).unwrap(), Some(commitments_fee));
        }

        // The execution store, for a record commitments root in the fee and for one in the execution.
        for with_commitments_root in [in_fee, in_execution] {
            let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
            let open = || {
                let transition_store =
                    TransitionStore::<CurrentNetwork, TransitionDB<_>>::open(storage.clone()).unwrap();
                ExecutionDB::open(FeeStore::<_, FeeDB<_>>::open(transition_store).unwrap()).unwrap()
            };
            let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);

            let execution_store = open();
            execution_store.insert(&with_state_roots).unwrap();
            assert_eq!(version(), 0u32.to_le_bytes());

            execution_store.insert(&with_commitments_root).unwrap();
            assert_eq!(version(), 3u32.to_le_bytes());
            drop(execution_store);

            // The stamped store opens again, and holds both transactions.
            let execution_store = open();
            assert_eq!(version(), 3u32.to_le_bytes());
            let candidate = execution_store.get_transaction(&with_state_roots.id()).unwrap();
            assert_eq!(candidate.as_ref(), Some(&with_state_roots));
            let candidate = execution_store.get_transaction(&with_commitments_root.id()).unwrap();
            assert_eq!(candidate, Some(with_commitments_root));
        }
    }

    /// Ensures a block store is stamped `V3` when it first stores a rejected execution with a record commitments
    /// root, and not when it stores a rejected execution with a global state root. The fee of each holds a global
    /// state root, so the fee store does not stamp the database.
    #[test]
    fn test_only_a_rejected_commitments_root_stamps_v3() {
        use crate::{
            BlockStore,
            block::test_chain::{sample_block_with_rejected_execution, with_commitments_root},
            helpers::rocksdb::BlockDB,
        };
        type CurrentNetwork = console::network::MainnetV0;
        const ID: u16 = <CurrentNetwork as console::network::Network>::ID;

        let rng = &mut console::prelude::TestRng::default();
        let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
        let open = || BlockStore::<CurrentNetwork, BlockDB<_>>::open(storage.clone()).unwrap();
        let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);

        let genesis = snarkvm_ledger_test_helpers::sample_genesis_block(rng);
        let rejected = snarkvm_ledger_test_helpers::sample_rejected_execution(rng);
        let public_fee = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng);
        let private_fee = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng);
        let (with_state_root, state_root_id) =
            sample_block_with_rejected_execution(&genesis, public_fee, rejected.clone(), rng);
        let (with_commitments_root, commitments_root_id) =
            sample_block_with_rejected_execution(&with_state_root, private_fee, with_commitments_root(&rejected), rng);

        let block_store = open();
        block_store.insert(&genesis).unwrap();
        block_store.insert(&with_state_root).unwrap();
        assert_eq!(version(), 0u32.to_le_bytes());

        block_store.insert(&with_commitments_root).unwrap();
        assert_eq!(version(), 3u32.to_le_bytes());
        drop(block_store);

        // The stamped store opens again, and holds both rejected executions.
        let block_store = open();
        assert_eq!(version(), 3u32.to_le_bytes());
        let unconfirmed = block_store.get_unconfirmed_transaction(&state_root_id).unwrap().unwrap();
        assert!(!unconfirmed.execution().unwrap().inclusion_root().is_commitments());
        let unconfirmed = block_store.get_unconfirmed_transaction(&commitments_root_id).unwrap().unwrap();
        assert!(unconfirmed.execution().unwrap().inclusion_root().is_commitments());
    }

    /// Ensures a transaction store is stamped `V3` when it first stores a built-in transaction.
    #[test]
    fn test_a_builtin_stamps_v3() {
        use crate::{
            TransactionStore,
            TransitionStore,
            helpers::rocksdb::{TransactionDB, TransitionDB},
        };
        type CurrentNetwork = console::network::MainnetV0;
        const ID: u16 = <CurrentNetwork as console::network::Network>::ID;

        let rng = &mut console::prelude::TestRng::default();
        let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
        let open = || {
            let transition_store = TransitionStore::<CurrentNetwork, TransitionDB<_>>::open(storage.clone()).unwrap();
            TransactionStore::<_, TransactionDB<_>>::open(transition_store).unwrap()
        };
        let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);

        let transaction_store = open();
        assert_eq!(version(), 0u32.to_le_bytes());

        let builtin = snarkvm_ledger_test_helpers::sample_builtin_transaction(rng);
        transaction_store.insert(&builtin).unwrap();
        assert_eq!(version(), 3u32.to_le_bytes());
        drop(transaction_store);

        // The stamped store opens again, and holds the built-in transaction.
        let transaction_store = open();
        assert_eq!(version(), 3u32.to_le_bytes());
        assert_eq!(transaction_store.get_transaction(&builtin.id()).unwrap(), Some(builtin));
    }

    /// Ensures a transaction store is stamped `V3` when it first stores a signed execution.
    #[test]
    fn test_a_signed_execution_stamps_v3() {
        use crate::{
            TransactionStore,
            TransitionStore,
            helpers::rocksdb::{TransactionDB, TransitionDB},
        };
        type CurrentNetwork = console::network::MainnetV0;
        const ID: u16 = <CurrentNetwork as console::network::Network>::ID;

        let rng = &mut console::prelude::TestRng::default();
        let storage = StorageMode::new_test(Some(std::sync::Arc::new(tempfile::tempdir().unwrap())));
        let open = || {
            let transition_store = TransitionStore::<CurrentNetwork, TransitionDB<_>>::open(storage.clone()).unwrap();
            TransactionStore::<_, TransactionDB<_>>::open(transition_store).unwrap()
        };
        let version = || raw_version(&RocksDB::open(ID, storage.clone()).unwrap(), ID);

        let transaction_store = open();
        assert_eq!(version(), 0u32.to_le_bytes());

        let signed_execution = snarkvm_ledger_test_helpers::sample_signed_execution_transaction(rng);
        transaction_store.insert(&signed_execution).unwrap();
        assert_eq!(version(), 3u32.to_le_bytes());
        drop(transaction_store);

        // The stamped store opens again, and holds the signed execution.
        let transaction_store = open();
        assert_eq!(version(), 3u32.to_le_bytes());
        assert_eq!(transaction_store.get_transaction(&signed_execution.id()).unwrap(), Some(signed_execution));
    }

    /// A build that predates `V1` takes this path on a `V1` store: the version is newer than it knows.
    #[test]
    fn test_newer_version_is_refused() {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None)).unwrap();
        let newer = STORAGE_VERSION as u32 + 1;
        db.put(metadata_key(NETWORK_ID, MetadataKey::StorageVersion), newer.to_le_bytes()).unwrap();
        let error = migrate_storage(&db, NETWORK_ID, false).unwrap_err();
        assert!(error.is::<crate::IncompatibleStore>(), "{error}");
        assert!(error.to_string().contains("newer version"), "{error}");
        // A secondary instance only reads the version, and refuses it the same way.
        assert!(get_storage_version(&db, NETWORK_ID).unwrap_err().is::<crate::IncompatibleStore>());
        // `from_bytes` rejects the unknown version, so the raw record is what remains.
        let raw = db.get(metadata_key(NETWORK_ID, MetadataKey::StorageVersion)).unwrap().unwrap();
        assert_eq!(raw, newer.to_le_bytes());
    }

    #[test]
    fn test_delete_legacy_mapping_history_keeps_other_prefixes() {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None)).unwrap();
        let legacy =
            [ProgramMap::MappingUpdate, ProgramMap::MappingUpdateHeights, ProgramMap::StakingRewards].map(|map| {
                let mut key = map_prefix(NETWORK_ID, MapID::Program(map)).to_vec();
                key.push(1);
                db.put(&key, b"old").unwrap();
                key
            });
        let mut kept = map_prefix(NETWORK_ID, MapID::Program(ProgramMap::ProgramID)).to_vec();
        kept.push(1);
        db.put(&kept, b"program").unwrap();

        db.delete_legacy_mapping_history().unwrap();
        for key in &legacy {
            assert!(db.get(key).unwrap().is_none(), "{key:?}");
        }
        assert_eq!(db.get(&kept).unwrap().unwrap(), b"program");
    }

    #[test]
    fn test_delete_mapping_history_keeps_ledger_state() -> Result<()> {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None))?;
        let mut history = Vec::with_capacity(6);
        for map in [
            ProgramMap::MappingUpdate,
            ProgramMap::MappingUpdateHeights,
            ProgramMap::StakingRewards,
            ProgramMap::ProgramHistory,
            ProgramMap::MappingHistory,
            ProgramMap::KeyHistory,
        ] {
            let mut key = map_prefix(NETWORK_ID, MapID::Program(map)).to_vec();
            key.push(1);
            db.put(&key, b"history")?;
            history.push(key);
        }
        let history_metadata = metadata_key(NETWORK_ID, MetadataKey::ProgramHistory);
        db.put(&history_metadata, b"history")?;
        let mut kept = map_prefix(NETWORK_ID, MapID::Program(ProgramMap::ProgramID)).to_vec();
        kept.push(1);
        db.put(&kept, b"program")?;
        let mut kept_value = map_prefix(NETWORK_ID, MapID::Program(ProgramMap::KeyValueID)).to_vec();
        kept_value.push(1);
        db.put(&kept_value, b"value")?;

        db.delete_mapping_history()?;
        for key in &history {
            assert!(db.get(key)?.is_none(), "{key:?}");
        }
        assert!(db.get(&history_metadata)?.is_none());
        assert_eq!(db.get(&kept)?.as_deref(), Some(&b"program"[..]));
        assert_eq!(db.get(&kept_value)?.as_deref(), Some(&b"value"[..]));
        assert!(db.get(metadata_key(NETWORK_ID, MetadataKey::StorageVersion))?.is_some());
        Ok(())
    }

    #[test]
    fn test_program_history_range_prefix_migration() -> Result<()> {
        use crate::{FinalizeStore, helpers::rocksdb::FinalizeDB};
        type CurrentNetwork = console::network::MainnetV0;
        let storage = StorageMode::new_test(None);
        let db = RocksDB::open(NETWORK_ID, storage.clone())?;
        let program = "history.aleo".parse::<console::program::ProgramID<CurrentNetwork>>()?;
        let mut watermark = vec![0, 0, 78, 0];
        watermark.extend_from_slice(&0u32.to_le_bytes());
        db.put(&watermark, b"watermark")?;
        for height in 0u32..1025 {
            let mut key = vec![0, 0, 78, 0];
            key.extend_from_slice(&bincode::serialize(&(program, height.to_be_bytes()))?);
            db.put(key, height.to_le_bytes())?;
        }
        let mapping = "account".parse::<console::program::Identifier<CurrentNetwork>>()?;
        let key = "1u64".parse::<console::program::Plaintext<CurrentNetwork>>()?;
        let value = "7u64".parse::<console::program::Value<CurrentNetwork>>()?;
        let mut mapping_key = vec![0, 0, 79, 0];
        mapping_key.extend_from_slice(&bincode::serialize(&(
            program,
            0u32.to_be_bytes(),
            mapping,
            0u32.to_be_bytes(),
        ))?);
        let mut value_key = vec![0, 0, 80, 0];
        value_key.extend_from_slice(&bincode::serialize(&(
            program,
            0u32.to_be_bytes(),
            mapping,
            &key,
            0u32.to_be_bytes(),
        ))?);
        let serialized_value = bincode::serialize(&Some(&value))?;
        db.put(&mapping_key, bincode::serialize(&true)?)?;
        db.put(&value_key, &serialized_value)?;

        migrate_storage(&db, NETWORK_ID, false)?;

        for height in 0u32..1025 {
            let suffix = bincode::serialize(&(program, height.to_be_bytes()))?;
            let mut old_key = vec![0, 0, 78, 0];
            old_key.extend_from_slice(&suffix);
            let mut new_key = vec![0, 0, 81, 0];
            new_key.extend_from_slice(&suffix);
            assert_eq!(db.get(new_key)?.as_deref(), Some(height.to_le_bytes().as_slice()));
            assert!(db.get(old_key)?.is_none());
        }
        let store = FinalizeStore::<CurrentNetwork, FinalizeDB<_>>::open(storage)?;
        assert_eq!(store.get_program_history_range(&program, 1024)?, Some((1024, 1024)));
        assert_eq!(store.get_value_at_height(program, mapping, &key, 0)?, Some(value));
        assert_eq!(db.get(&watermark)?.as_deref(), Some(b"watermark".as_slice()));
        assert_eq!(db.get(&mapping_key)?.as_deref(), Some([1u8].as_slice()));
        assert_eq!(db.get(&value_key)?.as_deref(), Some(serialized_value.as_slice()));
        migrate_storage(&db, NETWORK_ID, false)?;
        db.delete_mapping_history()?;
        assert_eq!(db.get(&watermark)?.as_deref(), Some(b"watermark".as_slice()));
        assert!(db.get(&mapping_key)?.is_none());
        assert!(db.get(&value_key)?.is_none());
        Ok(())
    }

    #[test]
    fn test_program_history_migration_resumes() -> Result<()> {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None))?;
        let program = "history.aleo".parse::<console::program::ProgramID<console::network::MainnetV0>>()?;
        let suffix = bincode::serialize(&(program, 10u32.to_be_bytes()))?;
        let mut source = vec![0, 0, 78, 0];
        source.extend_from_slice(&suffix);
        let mut destination = vec![0, 0, 81, 0];
        destination.extend_from_slice(&suffix);
        let mut completed = vec![0, 0, 81, 0];
        completed.extend_from_slice(&bincode::serialize(&(program, 0u32.to_be_bytes()))?);
        db.put(&source, 11u32.to_le_bytes())?;
        db.put(&completed, 7u32.to_le_bytes())?;
        db.put(metadata_key(NETWORK_ID, MetadataKey::StorageVersion), 2u32.to_le_bytes())?;

        migrate_storage(&db, NETWORK_ID, false)?;

        assert!(db.get(&source)?.is_none());
        assert_eq!(db.get(destination)?.as_deref(), Some(11u32.to_le_bytes().as_slice()));
        assert_eq!(db.get(completed)?.as_deref(), Some(7u32.to_le_bytes().as_slice()));
        Ok(())
    }

    #[test]
    fn test_program_history_secondary_requires_migration() -> Result<()> {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None))?;
        let program = "history.aleo".parse::<console::program::ProgramID<console::network::MainnetV0>>()?;
        let mut key = vec![0, 0, 78, 0];
        key.extend_from_slice(&bincode::serialize(&(program, 0u32.to_be_bytes()))?);
        db.put(&key, 7u32.to_le_bytes())?;
        let error = migrate_storage(&db, NETWORK_ID, true)
            .err()
            .ok_or_else(|| anyhow!("Accepted a secondary with unmigrated program history"))?;
        assert!(error.is::<crate::IncompatibleStore>(), "{error}");
        assert_eq!(raw_version(&db, NETWORK_ID), 0u32.to_le_bytes());
        assert_eq!(db.get(&key)?.as_deref(), Some(7u32.to_le_bytes().as_slice()));
        migrate_storage(&db, NETWORK_ID, false)?;
        migrate_storage(&db, NETWORK_ID, true)?;
        assert!(db.get(&key)?.is_none());
        Ok(())
    }

    #[test]
    fn test_program_history_writers_stamp_version() -> Result<()> {
        use crate::{FinalizeStore, helpers::rocksdb::FinalizeDB};
        type CurrentNetwork = console::network::MainnetV0;
        for baseline in [true, false] {
            let storage = StorageMode::new_test(None);
            let store = FinalizeStore::<CurrentNetwork, FinalizeDB<_>>::open(storage.clone())?;
            let db = RocksDB::open(NETWORK_ID, storage)?;
            store.prepare_history_baseline(0)?;
            store.prepare_history_baseline(0)?;
            assert_eq!(raw_version(&db, NETWORK_ID), 0u32.to_le_bytes());
            store.set_archival(true);
            if baseline {
                store.prepare_history_baseline(0)?;
            } else {
                store.start_atomic();
                store.record_program_history(0)?;
                store.finish_atomic()?;
            }
            assert_eq!(raw_version(&db, NETWORK_ID), 2u32.to_le_bytes());
        }
        Ok(())
    }

    #[test]
    fn test_absent_version_is_v0() {
        let db = RocksDB::open(NETWORK_ID, StorageMode::new_test(None)).unwrap();
        db.delete(metadata_key(NETWORK_ID, MetadataKey::StorageVersion)).unwrap();
        assert_eq!(get_storage_version(&db, NETWORK_ID).unwrap(), StorageVersion::V0);
        migrate_storage(&db, NETWORK_ID, false).unwrap();
        assert_eq!(get_storage_version(&db, NETWORK_ID).unwrap(), StorageVersion::V0);
        assert_eq!(raw_version(&db, NETWORK_ID), 0u32.to_le_bytes());
    }
}
