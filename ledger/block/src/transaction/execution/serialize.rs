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

use super::*;

impl<N: Network> Serialize for Execution<N> {
    /// Serializes the execution into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut execution = serializer.serialize_struct("Execution", 2 + self.proof.is_some() as usize)?;
                execution
                    .serialize_field("transitions", &self.transitions.values().collect::<Vec<&Transition<N>>>())?;
                self.inclusion_root.serialize_field(&mut execution)?;
                if let Some(proof) = &self.proof {
                    execution.serialize_field("proof", proof)?;
                }
                execution.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Execution<N> {
    /// Deserializes the execution from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                // Parse the execution from a string into a value.
                let mut execution = serde_json::Value::deserialize(deserializer)?;
                // Retrieve the transitions.
                let transitions: Vec<_> = DeserializeExt::take_from_value::<D>(&mut execution, "transitions")?;
                // Retrieve the inclusion root.
                let inclusion_root = InclusionRoot::take_from_value::<D>(&mut execution)?;
                // Retrieve the proof.
                let proof =
                    serde_json::from_value(execution.get_mut("proof").unwrap_or(&mut serde_json::Value::Null).take())
                        .map_err(de::Error::custom)?;
                // Recover the execution.
                Self::from(transitions.into_iter(), inclusion_root, proof).map_err(de::Error::custom)
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "execution"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::CommitmentsRoot;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the execution.
        let expected = crate::transaction::execution::test_helpers::sample_execution(rng, 0);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Execution::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the execution.
        let expected = crate::transaction::execution::test_helpers::sample_execution(rng, 0);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Execution::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        Ok(())
    }

    /// The JSON of an execution with a global state root is the members `transitions`, `global_state_root` and
    /// `proof`, in this order. The global state root is its `sr1…` string.
    #[test]
    fn test_serde_json_with_state_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let InclusionRoot::State(state_root) = execution.inclusion_root() else {
            bail!("Expected a global state root")
        };
        let Some(proof) = execution.proof() else { bail!("Expected a proof") };
        assert!(state_root.to_string().starts_with("sr1"));

        let expected_string = format!(
            r#"{{"transitions":{},"global_state_root":"{state_root}","proof":"{proof}"}}"#,
            serde_json::to_string(&execution.transitions().collect::<Vec<_>>())?,
        );
        assert_eq!(serde_json::to_string(&execution)?, expected_string);
        assert_eq!(execution.to_string(), expected_string);
        // The JSON reads back as a global state root.
        assert_eq!(
            Execution::<CurrentNetwork>::from_str(&expected_string)?.inclusion_root(),
            InclusionRoot::State(state_root)
        );
        Ok(())
    }

    /// The JSON of an execution with a record commitments root is the members `transitions`, `commitments_root` and
    /// `proof`, in this order. The record commitments root is its `cr1…` string.
    #[test]
    fn test_serde_json_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let state_execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let execution = crate::transaction::execution::test_helpers::with_commitments_root(&state_execution);
        let commitments_root = CommitmentsRoot::<CurrentNetwork>::from(state_execution.inclusion_root().to_field());
        let Some(proof) = execution.proof() else { bail!("Expected a proof") };
        assert!(commitments_root.to_string().starts_with("cr1"));

        let expected_string = format!(
            r#"{{"transitions":{},"commitments_root":"{commitments_root}","proof":"{proof}"}}"#,
            serde_json::to_string(&execution.transitions().collect::<Vec<_>>())?,
        );
        assert_eq!(serde_json::to_string(&execution)?, expected_string);
        assert_eq!(execution.to_string(), expected_string);
        assert_eq!(format!("{execution:?}"), expected_string);
        // The JSON reads back as a record commitments root.
        for candidate in [Execution::from_str(&expected_string)?, serde_json::from_str(&expected_string)?] {
            assert_eq!(candidate, execution);
            assert_eq!(candidate.inclusion_root(), InclusionRoot::Commitments(commitments_root));
            assert_ne!(candidate, state_execution);
        }
        Ok(())
    }

    /// The bincode encoding of an execution with a record commitments root is the size of its bytes, and then its
    /// bytes.
    #[test]
    fn test_bincode_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let execution = crate::transaction::execution::test_helpers::with_commitments_root(
            &crate::transaction::execution::test_helpers::sample_execution(rng, 0),
        );
        let bytes = execution.to_bytes_le()?;
        let bytes_with_size_encoding = bincode::serialize(&execution)?;
        assert_eq!(&bytes[..], &bytes_with_size_encoding[8..]);
        assert_eq!(execution, bincode::deserialize(&bytes_with_size_encoding[..])?);
        Ok(())
    }

    /// The JSON of an execution holds exactly one of the members `global_state_root` and `commitments_root`, and the
    /// string of the member has the prefix of its kind.
    #[test]
    fn test_serde_json_root_members() -> Result<()> {
        let rng = &mut TestRng::default();

        let execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let field = execution.inclusion_root().to_field();
        let state_root = serde_json::to_value(<CurrentNetwork as Network>::StateRoot::from(field))?;
        let commitments_root = serde_json::to_value(CommitmentsRoot::<CurrentNetwork>::from(field))?;

        // Returns the result of reading the JSON of `execution` with the given root members.
        let read = |global_state_root: Option<&serde_json::Value>, commitments_root: Option<&serde_json::Value>| {
            let mut value = serde_json::to_value(&execution)?;
            let Some(object) = value.as_object_mut() else { bail!("Expected a JSON object") };
            object.remove("global_state_root");
            if let Some(root) = global_state_root {
                object.insert("global_state_root".to_string(), root.clone());
            }
            if let Some(root) = commitments_root {
                object.insert("commitments_root".to_string(), root.clone());
            }
            Execution::<CurrentNetwork>::from_str(&value.to_string())
        };

        assert_eq!(read(Some(&state_root), None)?.inclusion_root(), InclusionRoot::State(field.into()));
        assert_eq!(read(None, Some(&commitments_root))?.inclusion_root(), InclusionRoot::Commitments(field.into()));
        // No root, and two roots.
        assert!(read(None, None).is_err());
        assert!(read(Some(&state_root), Some(&commitments_root)).is_err());
        // A `null` member is a member.
        assert!(read(Some(&state_root), Some(&serde_json::Value::Null)).is_err());
        assert!(read(Some(&serde_json::Value::Null), Some(&commitments_root)).is_err());
        // A root of the other kind.
        assert!(read(Some(&commitments_root), None).is_err());
        assert!(read(None, Some(&state_root)).is_err());
        Ok(())
    }
}
