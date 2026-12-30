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

    /// Returns `true` if the root is a record commitments root.
    pub const fn is_commitments(&self) -> bool {
        matches!(self, Self::Commitments(..))
    }
}

impl<N: Network> InclusionRoot<N> {
    /// The version of the bytes of an execution or a fee that holds a record commitments root.
    const COMMITMENTS_VERSION: u8 = 2;
    /// The version of the bytes of an execution or a fee that holds a global state root.
    const STATE_VERSION: u8 = 1;

    /// Returns `true` if `version` is a version of the bytes of an execution or a fee.
    pub(crate) const fn is_version(version: u8) -> bool {
        matches!(version, Self::STATE_VERSION | Self::COMMITMENTS_VERSION)
    }

    /// Returns the version of the bytes of an execution or a fee that holds this root. The version is the only
    /// record of the kind of the root in those bytes.
    pub(crate) const fn version(&self) -> u8 {
        match self {
            Self::State(..) => Self::STATE_VERSION,
            Self::Commitments(..) => Self::COMMITMENTS_VERSION,
        }
    }

    /// Reads the root of an execution or a fee whose bytes have the given version.
    pub(crate) fn read_le_for_version<R: Read>(reader: R, version: u8) -> IoResult<Self> {
        match version {
            Self::STATE_VERSION => Ok(Self::State(FromBytes::read_le(reader)?)),
            Self::COMMITMENTS_VERSION => Ok(Self::Commitments(FromBytes::read_le(reader)?)),
            _ => Err(error(format!("Invalid version '{version}' for an inclusion root"))),
        }
    }

    /// Writes the root without its kind: the bytes of its field element.
    pub(crate) fn write_root_le<W: Write>(&self, writer: W) -> IoResult<()> {
        match self {
            Self::State(root) => root.write_le(writer),
            Self::Commitments(root) => root.write_le(writer),
        }
    }
}

impl<N: Network> InclusionRoot<N> {
    /// The member of the JSON of an execution or a fee that holds a record commitments root.
    const COMMITMENTS_MEMBER: &'static str = "commitments_root";
    /// The member of the JSON of an execution or a fee that holds a global state root.
    const STATE_MEMBER: &'static str = "global_state_root";

    /// Serializes the root as the `global_state_root` or the `commitments_root` field of a human-readable struct. The
    /// name of the field is the only record of the kind of the root in the JSON of an execution or a fee.
    pub(crate) fn serialize_field<S: SerializeStruct>(&self, serializer: &mut S) -> Result<(), S::Error> {
        match self {
            Self::State(root) => serializer.serialize_field(Self::STATE_MEMBER, root),
            Self::Commitments(root) => serializer.serialize_field(Self::COMMITMENTS_MEMBER, root),
        }
    }

    /// Takes the root from the `global_state_root` or the `commitments_root` member of a human-readable value, which
    /// must hold exactly one of the two. A `null` member is a member.
    pub(crate) fn take_from_value<'de, D: Deserializer<'de>>(value: &mut serde_json::Value) -> Result<Self, D::Error> {
        let has_state_root = value.get(Self::STATE_MEMBER).is_some();
        let has_commitments_root = value.get(Self::COMMITMENTS_MEMBER).is_some();
        match (has_state_root, has_commitments_root) {
            (true, false) => Ok(Self::State(DeserializeExt::take_from_value::<D>(value, Self::STATE_MEMBER)?)),
            (false, true) => {
                Ok(Self::Commitments(DeserializeExt::take_from_value::<D>(value, Self::COMMITMENTS_MEMBER)?))
            }
            (true, true) => Err(de::Error::custom(format!(
                "The \"{}\" and \"{}\" fields cannot both be present",
                Self::STATE_MEMBER,
                Self::COMMITMENTS_MEMBER
            ))),
            (false, false) => Err(de::Error::custom(format!(
                "The \"{}\" or \"{}\" field is missing",
                Self::STATE_MEMBER,
                Self::COMMITMENTS_MEMBER
            ))),
        }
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
    fn test_is_commitments() {
        let rng = &mut TestRng::default();

        let field = Field::<CurrentNetwork>::rand(rng);
        assert!(!InclusionRoot::<CurrentNetwork>::State(field.into()).is_commitments());
        assert!(InclusionRoot::<CurrentNetwork>::Commitments(field.into()).is_commitments());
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
