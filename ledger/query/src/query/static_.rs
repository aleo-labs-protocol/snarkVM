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
    program::{CommitmentsPath, StatePath},
    types::Field,
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{collections::HashMap, str::FromStr};

#[derive(Clone)]
pub struct StaticQuery<N: Network> {
    block_height: u32,
    state_root: N::StateRoot,
    state_paths: HashMap<Field<N>, StatePath<N>>,
    /// The record commitments root, if the query has one.
    commitments_root: Option<CommitmentsRoot<N>>,
    /// The paths of record commitments against `commitments_root`.
    commitment_paths: HashMap<Field<N>, CommitmentsPath<N>>,
    /// The upgrade leaf index, if the query has one.
    upgrade_leaf_index: Option<u32>,
}

impl<N: Network> StaticQuery<N> {
    pub fn new(block_height: u32, state_root: N::StateRoot, state_paths: HashMap<Field<N>, StatePath<N>>) -> Self {
        Self {
            block_height,
            state_root,
            state_paths,
            commitments_root: None,
            commitment_paths: HashMap::new(),
            upgrade_leaf_index: None,
        }
    }

    /// Sets the record commitments root, the paths of record commitments against it, and the upgrade leaf index.
    pub fn with_commitments(
        mut self,
        commitments_root: CommitmentsRoot<N>,
        commitment_paths: HashMap<Field<N>, CommitmentsPath<N>>,
        upgrade_leaf_index: u32,
    ) -> Self {
        self.commitments_root = Some(commitments_root);
        self.commitment_paths = commitment_paths;
        self.upgrade_leaf_index = Some(upgrade_leaf_index);
        self
    }
}

#[derive(Deserialize)]
struct StaticQueryInput {
    state_root: String,
    height: u32,
    #[serde(default)]
    commitments_root: Option<String>,
    #[serde(default)]
    upgrade_leaf_index: Option<u32>,
}

impl<N: Network> FromStr for StaticQuery<N> {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        ensure!(s.trim().starts_with('{'), "Not a static query");

        let input: StaticQueryInput = serde_json::from_str(s).with_context(|| "Invalid JSON format in static query")?;
        let state_root = N::StateRoot::from_str(&input.state_root).map_err(|_| anyhow!("Invalid state root format"))?;
        let commitments_root = input
            .commitments_root
            .map(|root| CommitmentsRoot::from_str(&root).map_err(|_| anyhow!("Invalid commitments root format")))
            .transpose()?;

        Ok(Self {
            state_root,
            block_height: input.height,
            state_paths: HashMap::new(),
            commitments_root,
            commitment_paths: HashMap::new(),
            upgrade_leaf_index: input.upgrade_leaf_index,
        })
    }
}

#[cfg_attr(feature = "async", async_trait::async_trait(?Send))]
impl<N: Network> QueryTrait<N> for StaticQuery<N> {
    /// Returns the current state root.
    fn current_state_root(&self) -> Result<N::StateRoot> {
        Ok(self.state_root)
    }

    /// Returns the current state root (async version).
    #[cfg(feature = "async")]
    async fn current_state_root_async(&self) -> Result<N::StateRoot> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.current_state_root()
    }

    /// Returns a state path for the given `commitment`.
    fn get_state_path_for_commitment(&self, commitment: &Field<N>) -> Result<StatePath<N>> {
        match self.state_paths.get(commitment) {
            Some(state_path) => Ok(state_path.clone()),
            None => bail!("Could not find state path for commitment '{commitment}'"),
        }
    }

    /// Returns a state path for the given `commitment` (async version).
    #[cfg(feature = "async")]
    async fn get_state_path_for_commitment_async(&self, commitment: &Field<N>) -> Result<StatePath<N>> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.get_state_path_for_commitment(commitment)
    }

    /// Returns a list of state paths for the given list of `commitment`s.
    fn get_state_paths_for_commitments(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        commitments
            .iter()
            .map(|commitment| self.get_state_path_for_commitment(commitment))
            .collect::<Result<Vec<StatePath<N>>>>()
    }

    /// Returns a list of state paths for the given list of `commitment`s (async version).
    #[cfg(feature = "async")]
    async fn get_state_paths_for_commitments_async(&self, commitments: &[Field<N>]) -> Result<Vec<StatePath<N>>> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.get_state_paths_for_commitments(commitments)
    }

    /// Returns the current block height.
    fn current_block_height(&self) -> Result<u32> {
        Ok(self.block_height)
    }

    /// Returns the current block height (async version).
    #[cfg(feature = "async")]
    async fn current_block_height_async(&self) -> Result<u32> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.current_block_height()
    }

    /// Returns the record commitments root.
    fn current_commitments_root(&self) -> Result<CommitmentsRoot<N>> {
        self.commitments_root.ok_or_else(|| anyhow!("The static query has no record commitments root"))
    }

    /// Returns the record commitments root (async version).
    #[cfg(feature = "async")]
    async fn current_commitments_root_async(&self) -> Result<CommitmentsRoot<N>> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.current_commitments_root()
    }

    /// Returns the record commitments root, and the path of each of the given `commitment`s against it.
    fn get_commitment_paths(&self, commitments: &[Field<N>]) -> Result<(CommitmentsRoot<N>, Vec<CommitmentsPath<N>>)> {
        let paths = commitments
            .iter()
            .map(|commitment| match self.commitment_paths.get(commitment) {
                Some(path) => Ok(path.clone()),
                None => bail!("Could not find a commitment path for commitment '{commitment}'"),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((self.current_commitments_root()?, paths))
    }

    /// Returns the record commitments root, and the path of each of the given `commitment`s against it (async version).
    #[cfg(feature = "async")]
    async fn get_commitment_paths_async(
        &self,
        commitments: &[Field<N>],
    ) -> Result<(CommitmentsRoot<N>, Vec<CommitmentsPath<N>>)> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.get_commitment_paths(commitments)
    }

    /// Returns the number of record commitments in blocks up to and including `N::INCLUSION_UPGRADE_HEIGHT()`.
    fn upgrade_leaf_index(&self) -> Result<u32> {
        self.upgrade_leaf_index.ok_or_else(|| anyhow!("The static query has no upgrade leaf index"))
    }

    /// Returns the number of record commitments in blocks up to and including `N::INCLUSION_UPGRADE_HEIGHT()` (async version).
    #[cfg(feature = "async")]
    async fn upgrade_leaf_index_async(&self) -> Result<u32> {
        // There is no I/O in StaticQuery, so the sync version is identical.
        self.upgrade_leaf_index()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console::network::TestnetV0;

    #[test]
    fn test_static_query_parse() {
        let json = r#"{"state_root": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#
            .to_string();
        let query: Result<StaticQuery<TestnetV0>> = json.parse();
        assert!(query.is_ok());
    }

    #[test]
    fn test_static_query_parse_commitments() -> Result<()> {
        const ROOT: &str = "cr10vqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqcdy385";
        let json = |commitments_root: &str| {
            format!(
                r#"{{"state_root": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14,
                "commitments_root": "{commitments_root}", "upgrade_leaf_index": 7}}"#
            )
        };
        let root = CommitmentsRoot::<TestnetV0>::from(Field::from_str("123field")?);
        assert_eq!(root.to_string(), ROOT);
        let query: StaticQuery<TestnetV0> = json(ROOT).parse()?;
        assert_eq!(query.current_commitments_root()?, root);
        assert_eq!(query.upgrade_leaf_index()?, 7);
        assert_eq!(query.get_commitment_paths(&[])?, (root, vec![]));
        assert!(query.get_commitment_paths(&[Field::from_str("1field")?]).is_err());

        // A commitments root as a field, or with the prefix of a state root, is rejected.
        for other in ["123field", "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg"] {
            let error = json(other).parse::<StaticQuery<TestnetV0>>().err().unwrap();
            assert!(error.to_string().contains("Invalid commitments root format"), "{error}");
        }

        // A static query without them has neither.
        let json = r#"{"state_root": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#;
        let query: StaticQuery<TestnetV0> = json.parse()?;
        assert!(query.current_commitments_root().is_err());
        assert!(query.upgrade_leaf_index().is_err());
        Ok(())
    }

    #[test]
    fn test_static_query_parse_invalid() {
        let json = r#"{"invalid_key": "sr1dz06ur5spdgzkguh4pr42mvft6u3nwsg5drh9rdja9v8jpcz3czsls9geg", "height": 14}"#
            .to_string();
        let query: Result<StaticQuery<TestnetV0>> = json.parse();
        assert!(query.is_err());
    }
}
