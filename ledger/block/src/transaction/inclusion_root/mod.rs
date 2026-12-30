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

use console::{
    network::{CommitmentsRoot, prelude::*},
    types::Field,
};

/// The root that an execution or a fee holds. Its inclusion proof proves the record inputs against this root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InclusionRoot<N: Network> {
    /// A global state root.
    State(N::StateRoot),
    /// A record commitments root.
    ///
    /// The bytes, the JSON and the storage rows of an `Execution` and a `Fee` hold a global state root, and do not
    /// record the kind of the root. Their writers and the execution and fee stores return an error for this
    /// variant: written in the place of the global state root, this root reads back as `State`. `Display` and `Debug`
    /// return that error too, so `to_string` and `format!` panic for an `Execution`, a `Fee` or a `Transaction` that
    /// holds this variant.
    Commitments(CommitmentsRoot<N>),
}

impl<N: Network> InclusionRoot<N> {
    /// Returns the root as a field element.
    pub fn to_field(&self) -> Field<N> {
        match self {
            Self::State(root) => **root,
            Self::Commitments(root) => **root,
        }
    }

    /// Returns `true` if the root is zero.
    pub fn is_zero(&self) -> bool {
        self.to_field().is_zero()
    }
}

impl<N: Network> Default for InclusionRoot<N> {
    /// Returns the zero global state root.
    fn default() -> Self {
        Self::State(N::StateRoot::default())
    }
}

impl<N: Network> Display for InclusionRoot<N> {
    /// Displays the root as the global state root or the record commitments root that it holds.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Self::State(root) => Display::fmt(root, f),
            Self::Commitments(root) => Display::fmt(root, f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_to_field() {
        let rng = &mut TestRng::default();

        let field = Field::<CurrentNetwork>::rand(rng);
        assert_eq!(InclusionRoot::<CurrentNetwork>::State(field.into()).to_field(), field);
        assert_eq!(InclusionRoot::<CurrentNetwork>::Commitments(field.into()).to_field(), field);
    }

    #[test]
    fn test_is_zero() {
        let rng = &mut TestRng::default();

        let zero = Field::<CurrentNetwork>::zero();
        assert!(InclusionRoot::<CurrentNetwork>::State(zero.into()).is_zero());
        assert!(InclusionRoot::<CurrentNetwork>::Commitments(zero.into()).is_zero());

        // A random field element is zero with negligible probability.
        let field = Field::<CurrentNetwork>::rand(rng);
        assert!(!InclusionRoot::<CurrentNetwork>::State(field.into()).is_zero());
        assert!(!InclusionRoot::<CurrentNetwork>::Commitments(field.into()).is_zero());
    }

    #[test]
    fn test_default_is_the_zero_state_root() {
        let default = InclusionRoot::<CurrentNetwork>::default();
        assert_eq!(default, InclusionRoot::State(Default::default()));
        assert!(default.is_zero());
    }

    /// Two roots of different kinds are different roots, also when they hold the same field element.
    #[test]
    fn test_equality_covers_the_kind() {
        let rng = &mut TestRng::default();

        let field = Field::<CurrentNetwork>::rand(rng);
        let other_field = Field::<CurrentNetwork>::rand(rng);
        let state = InclusionRoot::<CurrentNetwork>::State(field.into());
        let commitments = InclusionRoot::<CurrentNetwork>::Commitments(field.into());
        assert_eq!(state, InclusionRoot::State(field.into()));
        assert_eq!(commitments, InclusionRoot::Commitments(field.into()));
        assert_ne!(state, commitments);
        assert_ne!(state, InclusionRoot::State(other_field.into()));
        assert_ne!(commitments, InclusionRoot::Commitments(other_field.into()));
    }

    /// A set of roots keeps two roots of different kinds apart, also when they hold the same field element.
    #[test]
    fn test_hash_set_covers_the_kind() {
        let rng = &mut TestRng::default();

        let field = Field::<CurrentNetwork>::rand(rng);
        let state = InclusionRoot::<CurrentNetwork>::State(field.into());
        let commitments = InclusionRoot::<CurrentNetwork>::Commitments(field.into());

        let roots = std::collections::HashSet::from([state, commitments, state]);
        assert_eq!(roots.len(), 2);
        assert!(roots.contains(&state));
        assert!(roots.contains(&commitments));
        assert!(!std::collections::HashSet::from([state]).contains(&commitments));
    }

    /// A root displays as the root that it holds: `sr1…` for a global state root, `cr1…` for a record commitments
    /// root.
    #[test]
    fn test_display() {
        let rng = &mut TestRng::default();

        let field = Field::<CurrentNetwork>::rand(rng);
        let state_root = <CurrentNetwork as Network>::StateRoot::from(field);
        let commitments_root = CommitmentsRoot::<CurrentNetwork>::from(field);

        let state = InclusionRoot::<CurrentNetwork>::State(state_root).to_string();
        assert_eq!(state, state_root.to_string());
        assert!(state.starts_with("sr1"));

        let commitments = InclusionRoot::<CurrentNetwork>::Commitments(commitments_root).to_string();
        assert_eq!(commitments, commitments_root.to_string());
        assert!(commitments.starts_with("cr1"));
    }
}
