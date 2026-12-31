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

use crate::QueryTrait;

use snarkvm_console::{
    network::prelude::*,
    program::{CommitmentsPath, ProgramID, StatePath},
    types::Field,
};
use snarkvm_ledger_block::Transaction;
use snarkvm_ledger_store::{BlockStorage, BlockStore, CommitmentsTreeError};
use snarkvm_synthesizer_program::Program;

use anyhow::{Context, Result};
// ureq re-exports the `http` crate.
use ureq::http;

mod static_;
pub use static_::StaticQuery;

mod rest;
pub use rest::RestQuery;

/// Make the REST error type available public as it can be used for any API endpoint.
pub use rest::RestError;

/// Allows inspecting the state of the blockstain using either local state or a remote endpoint.
#[derive(Clone)]
pub enum Query<N: Network, B: BlockStorage<N>> {
    /// Query state in a local block store.
    VM(BlockStore<N, B>),
    /// Query state using a node's REST API.
    REST(RestQuery<N>),
    // Return static state for testing and performance.
    STATIC(StaticQuery<N>),
}

/// Initialize the `Query` object from a local `BlockStore`.
impl<N: Network, B: BlockStorage<N>> From<BlockStore<N, B>> for Query<N, B> {
    fn from(block_store: BlockStore<N, B>) -> Self {
        Self::VM(block_store)
    }
}

/// Initialize the `Query` object from a local `BlockStore`.
impl<N: Network, B: BlockStorage<N>> From<&BlockStore<N, B>> for Query<N, B> {
    fn from(block_store: &BlockStore<N, B>) -> Self {
        Self::VM(block_store.clone())
    }
}

/// Initialize the `Query` object from an endpoint URL. The URI should point to a snarkOS node's REST API.
impl<N: Network, B: BlockStorage<N>> From<http::Uri> for Query<N, B> {
    fn from(uri: http::Uri) -> Self {
        Self::REST(RestQuery::from(uri))
    }
}

/// Initialize the `Query` object from an endpoint URL (passed as a string). The URI should point to a snarkOS node's REST API.
impl<N: Network, B: BlockStorage<N>> TryFrom<String> for Query<N, B> {
    type Error = anyhow::Error;

    fn try_from(string_representation: String) -> Result<Self> {
        Self::try_from(string_representation.as_str())
    }
}

/// Initialize the `Query` object from an endpoint URL (passed as a string). The URI should point to a snarkOS node's REST API.
impl<N: Network, B: BlockStorage<N>> TryFrom<&String> for Query<N, B> {
    type Error = anyhow::Error;

    fn try_from(string_representation: &String) -> Result<Self> {
        Self::try_from(string_representation.as_str())
    }
}

/// Initialize the `Query` object from an endpoint URL (passed as a string). The URI should point to a snarkOS node's REST API.
impl<N: Network, B: BlockStorage<N>> TryFrom<&str> for Query<N, B> {
    type Error = anyhow::Error;

    fn try_from(str_representation: &str) -> Result<Self> {
        str_representation.parse::<Self>()
    }
}

/// Initialize the `Query` object from an endpoint URL (passed as a string). The URI should point to a snarkOS node's REST API.
impl<N: Network, B: BlockStorage<N>> FromStr for Query<N, B> {
    type Err = anyhow::Error;

    fn from_str(str_representation: &str) -> Result<Self> {
        // A static query is represented as JSON and a valid URI does not start with `}`.
        if str_representation.trim().starts_with('{') {
            let static_query =
                str_representation.parse::<StaticQuery<N>>().with_context(|| "Failed to parse static query")?;
            Ok(Self::STATIC(static_query))
        } else {
            let rest_query = RestQuery::from_str(str_representation).with_context(|| "Failed to parse query")?;
            Ok(Self::REST(rest_query))
        }
    }
}

#[cfg_attr(feature = "async", async_trait::async_trait(?Send))]
impl<N: Network, B: BlockStorage<N>> QueryTrait<N> for Query<N, B> {
    /// Returns the current state root.
    fn current_state_root(&self) -> Result<N::StateRoot> {
        match self {
            Self::VM(block_store) => Ok(block_store.current_state_root()),
            Self::REST(query) => query.current_state_root(),
            Self::STATIC(query) => query.current_state_root(),
        }
    }

    /// Returns the current state root.
    #[cfg(feature = "async")]
    async fn current_state_root_async(&self) -> Result<N::StateRoot> {
        match self {
            Self::VM(block_store) => Ok(block_store.current_state_root()),
            Self::REST(query) => query.current_state_root_async().await,
            Self::STATIC(query) => query.current_state_root_async().await,
        }
    }

    /// Returns a state path for the given `commitment`.
    fn get_state_path_for_commitment(&self, commitment: &Field<N>) -> Result<StatePath<N>> {
        match self {
            Self::VM(block_store) => block_store.get_state_path_for_commitment(commitment),
            Self::REST(query) => query.get_state_path_for_commitment(commitment),
            Self::STATIC(query) => query.get_state_path_for_commitment(commitment),
        }
    }

    /// Returns a state path for the given `commitment`.
    #[cfg(feature = "async")]
    async fn get_state_path_for_commitment_async(&self, commitment: &Field<N>) -> Result<StatePath<N>> {
        match self {
            Self::VM(block_store) => block_store.get_state_path_for_commitment(commitment),
            Self::REST(query) => query.get_state_path_for_commitment_async(commitment).await,
            Self::STATIC(query) => query.get_state_path_for_commitment_async(commitment).await,
        }
    }

    /// Returns a list of state paths for the given list of `commitment`s.
    fn get_state_paths_for_commitments(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        // Return an empty vector if there are no commitments.
        if commitments.is_empty() {
            return Ok(vec![]);
        }

        match self {
            Self::VM(block_store) => block_store.get_state_paths_for_commitments(commitments),
            Self::REST(query) => query.get_state_paths_for_commitments(commitments),
            Self::STATIC(query) => query.get_state_paths_for_commitments(commitments),
        }
    }

    /// Returns a list of state paths for the given list of `commitment`s.
    #[cfg(feature = "async")]
    async fn get_state_paths_for_commitments_async(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        // Return an empty vector if there are no commitments.
        if commitments.is_empty() {
            return Ok(vec![]);
        }

        match self {
            Self::VM(block_store) => block_store.get_state_paths_for_commitments(commitments),
            Self::REST(query) => query.get_state_paths_for_commitments_async(commitments).await,
            Self::STATIC(query) => query.get_state_paths_for_commitments(commitments),
        }
    }

    /// Returns a state path for the given `commitment`.
    fn current_block_height(&self) -> Result<u32> {
        match self {
            Self::VM(block_store) => Ok(block_store.max_height().unwrap_or_default()),
            Self::REST(query) => query.current_block_height(),
            Self::STATIC(query) => query.current_block_height(),
        }
    }

    /// Returns a state path for the given `commitment`.
    #[cfg(feature = "async")]
    async fn current_block_height_async(&self) -> Result<u32> {
        match self {
            Self::VM(block_store) => Ok(block_store.max_height().unwrap_or_default()),
            Self::REST(query) => query.current_block_height_async().await,
            Self::STATIC(query) => query.current_block_height_async().await,
        }
    }

    /// Returns the current record commitments root.
    fn current_commitments_root(&self) -> Result<CommitmentsRoot<N>> {
        match self {
            Self::VM(block_store) => block_store.current_commitments_root().map_err(CommitmentsTreeError::into_anyhow),
            Self::REST(query) => query.current_commitments_root(),
            Self::STATIC(query) => query.current_commitments_root(),
        }
    }

    /// Returns the current record commitments root.
    #[cfg(feature = "async")]
    async fn current_commitments_root_async(&self) -> Result<CommitmentsRoot<N>> {
        match self {
            Self::VM(block_store) => block_store.current_commitments_root().map_err(CommitmentsTreeError::into_anyhow),
            Self::REST(query) => query.current_commitments_root_async().await,
            Self::STATIC(query) => query.current_commitments_root_async().await,
        }
    }

    /// Returns a record commitments root, and the path of each of the given `commitment`s against it.
    fn get_commitment_paths(&self, commitments: &[Field<N>]) -> Result<(CommitmentsRoot<N>, Vec<CommitmentsPath<N>>)> {
        match self {
            Self::VM(block_store) => {
                block_store.get_commitment_paths(commitments).map_err(CommitmentsTreeError::into_anyhow)
            }
            Self::REST(query) => query.get_commitment_paths(commitments),
            Self::STATIC(query) => query.get_commitment_paths(commitments),
        }
    }

    /// Returns a record commitments root, and the path of each of the given `commitment`s against it.
    #[cfg(feature = "async")]
    async fn get_commitment_paths_async(
        &self,
        commitments: &[Field<N>],
    ) -> Result<(CommitmentsRoot<N>, Vec<CommitmentsPath<N>>)> {
        match self {
            Self::VM(block_store) => {
                block_store.get_commitment_paths(commitments).map_err(CommitmentsTreeError::into_anyhow)
            }
            Self::REST(query) => query.get_commitment_paths_async(commitments).await,
            Self::STATIC(query) => query.get_commitment_paths_async(commitments).await,
        }
    }

    /// Returns the number of record commitments in blocks up to and including `N::INCLUSION_UPGRADE_HEIGHT()`.
    fn upgrade_leaf_index(&self) -> Result<u32> {
        match self {
            Self::VM(block_store) => {
                Self::upgrade_leaf_index_from_block_store(block_store).map_err(CommitmentsTreeError::into_anyhow)
            }
            Self::REST(query) => query.upgrade_leaf_index(),
            Self::STATIC(query) => query.upgrade_leaf_index(),
        }
    }

    /// Returns the number of record commitments in blocks up to and including `N::INCLUSION_UPGRADE_HEIGHT()`.
    #[cfg(feature = "async")]
    async fn upgrade_leaf_index_async(&self) -> Result<u32> {
        match self {
            Self::VM(block_store) => {
                Self::upgrade_leaf_index_from_block_store(block_store).map_err(CommitmentsTreeError::into_anyhow)
            }
            Self::REST(query) => query.upgrade_leaf_index_async().await,
            Self::STATIC(query) => query.upgrade_leaf_index_async().await,
        }
    }
}

impl<N: Network, B: BlockStorage<N>> Query<N, B> {
    /// Returns the number of record commitments in the blocks of `block_store` at heights up to and including
    /// `N::INCLUSION_UPGRADE_HEIGHT()`, which is the leaf index of the first record commitment of a later block.
    /// Fails with [`CommitmentsTreeError::Behind`] while the record commitments tree of `block_store` is behind,
    /// and with [`CommitmentsTreeError::NoBlockAtUpgradeHeight`] if `block_store` holds no block at that height.
    pub fn upgrade_leaf_index_from_block_store(block_store: &BlockStore<N, B>) -> Result<u32, CommitmentsTreeError<N>> {
        let height = N::INCLUSION_UPGRADE_HEIGHT()?;
        let Some(count) = block_store.get_commitment_count(height)? else {
            return Err(CommitmentsTreeError::NoBlockAtUpgradeHeight { height });
        };
        u32::try_from(count)
            .map_err(|_| CommitmentsTreeError::Other(anyhow!("The upgrade leaf index {count} does not fit in 32 bits")))
    }

    /// Returns the transaction for the given transaction ID.
    pub fn get_transaction(&self, transaction_id: &N::TransactionID) -> Result<Transaction<N>> {
        match self {
            Self::VM(block_store) => block_store
                .get_transaction(transaction_id)?
                .ok_or_else(|| anyhow!("Missing transaction '{transaction_id}' in block storage")),
            Self::REST(query) => query.get_transaction(transaction_id),
            Self::STATIC(_query) => bail!("get_transaction is not supported by StaticQuery"),
        }
    }

    /// Returns the transaction for the given transaction ID.
    #[cfg(feature = "async")]
    pub async fn get_transaction_async(&self, transaction_id: &N::TransactionID) -> Result<Transaction<N>> {
        match self {
            Self::VM(block_store) => block_store
                .get_transaction(transaction_id)?
                .ok_or_else(|| anyhow!("Missing transaction '{transaction_id}' in block storage")),
            Self::REST(query) => query.get_transaction_async(transaction_id).await,
            Self::STATIC(_query) => bail!("get_transaction is not supported by StaticQuery"),
        }
    }

    /// Returns the program for the given program ID.
    pub fn get_program(&self, program_id: &ProgramID<N>) -> Result<Program<N>> {
        match self {
            Self::VM(block_store) => block_store
                .get_latest_program(program_id)?
                .ok_or_else(|| anyhow!("Program {program_id} not found in storage")),
            Self::REST(query) => query.get_program(program_id),
            Self::STATIC(_query) => bail!("get_program is not supported by StaticQuery"),
        }
    }

    /// Returns the program for the given program ID.
    #[cfg(feature = "async")]
    pub async fn get_program_async(&self, program_id: &ProgramID<N>) -> Result<Program<N>> {
        match self {
            Self::VM(block_store) => block_store
                .get_latest_program(program_id)?
                .with_context(|| format!("Program {program_id} not found in storage")),
            Self::REST(query) => query.get_program_async(program_id).await,
            Self::STATIC(_query) => bail!("get_program_async is not supported by StaticQuery"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use snarkvm_console::network::TestnetV0;
    use snarkvm_ledger_store::{StorageMode, helpers::memory::BlockMemory};

    type CurrentNetwork = TestnetV0;
    type CurrentQuery = Query<CurrentNetwork, BlockMemory<CurrentNetwork>>;

    #[test]
    fn test_static_query_parse() {
        let json = r#"{"state_root": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#
            .to_string();
        let query = CurrentQuery::try_from(json).unwrap();

        assert!(matches!(query, Query::STATIC(_)));
    }

    /// Ensures a failed lookup of the record commitments tree of a block store has its typed cause: the store
    /// returns it as its error, and the query as an `anyhow::Error` of that type.
    #[test]
    fn test_block_store_query_keeps_the_cause_of_a_failed_lookup() -> Result<()> {
        type Cause = CommitmentsTreeError<CurrentNetwork>;
        let store = BlockStore::<CurrentNetwork, BlockMemory<CurrentNetwork>>::open(StorageMode::new_test(None))?;
        let query = CurrentQuery::from(&store);

        // A store without blocks holds no block at the inclusion upgrade height.
        let height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT()?;
        let text = "The block store holds no record commitment count for block";
        let text = format!("{text} {height}, the inclusion upgrade height");
        let error = CurrentQuery::upgrade_leaf_index_from_block_store(&store).unwrap_err();
        assert!(matches!(error, Cause::NoBlockAtUpgradeHeight { .. }), "{error:?}");
        assert_eq!(error.to_string(), text);
        let error = query.upgrade_leaf_index().unwrap_err();
        assert!(matches!(error.downcast_ref(), Some(Cause::NoBlockAtUpgradeHeight { .. })), "{error:?}");
        assert_eq!(error.to_string(), text);

        // Its root is not an anchor.
        let root = store.current_commitments_root()?;
        assert_eq!(query.current_commitments_root()?, root);
        let anchor_height = store.commitments_anchor_height();
        let text = Cause::RootNotAnchor { root, anchor_height }.to_string();
        let error = store.get_commitment_paths(&[Field::from_u64(1)]).unwrap_err();
        assert!(matches!(error, Cause::RootNotAnchor { .. }), "{error:?}");
        assert_eq!(error.to_string(), text);
        let error = query.get_commitment_paths(&[Field::from_u64(1)]).unwrap_err();
        assert!(matches!(error.downcast_ref(), Some(Cause::RootNotAnchor { .. })), "{error:?}");
        assert_eq!(error.to_string(), text);
        Ok(())
    }

    /// Ensures the async lookups of a block store through a query return the typed cause and the text that the
    /// sync lookups return.
    #[cfg(feature = "async")]
    #[test]
    fn test_async_block_store_query_keeps_the_cause_of_a_failed_lookup() -> Result<()> {
        type Cause = CommitmentsTreeError<CurrentNetwork>;
        let store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None))?;
        let query = CurrentQuery::from(&store);
        let commitments = [Field::from_u64(1)];

        tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
            // A store without blocks holds no block at the inclusion upgrade height.
            let error = query.upgrade_leaf_index_async().await.unwrap_err();
            assert!(matches!(error.downcast_ref(), Some(Cause::NoBlockAtUpgradeHeight { .. })), "{error:?}");
            assert_eq!(error.to_string(), query.upgrade_leaf_index().unwrap_err().to_string());

            // Its root is not an anchor.
            assert_eq!(query.current_commitments_root_async().await?, store.current_commitments_root()?);
            let error = query.get_commitment_paths_async(&commitments).await.unwrap_err();
            assert!(matches!(error.downcast_ref(), Some(Cause::RootNotAnchor { .. })), "{error:?}");
            assert_eq!(error.to_string(), query.get_commitment_paths(&commitments).unwrap_err().to_string());
            Ok(())
        })
    }

    #[test]
    fn test_static_query_parse_invalid() {
        let json = r#"{"invalid_key": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#
            .to_string();
        let result = json.parse::<CurrentQuery>();

        assert!(result.is_err());
    }

    #[test]
    fn test_rest_url_parse_invalid_scheme() {
        let str = "ftp://localhost:3030";
        let result = CurrentQuery::try_from(str);

        assert!(result.is_err());
    }

    #[test]
    fn test_rest_url_parse_invalid_host() {
        let str = "http://:3030";
        let result = CurrentQuery::try_from(str);

        assert!(result.is_err());
    }
}
