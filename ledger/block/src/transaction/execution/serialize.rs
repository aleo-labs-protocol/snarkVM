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
                // Retrieve the global state root.
                let global_state_root = match &self.inclusion_root {
                    InclusionRoot::State(global_state_root) => global_state_root,
                    InclusionRoot::Commitments(..) => {
                        return Err(ser::Error::custom(
                            "Cannot serialize an execution that holds a record commitments root",
                        ));
                    }
                };
                let mut execution = serializer.serialize_struct("Execution", 2 + self.proof.is_some() as usize)?;
                execution
                    .serialize_field("transitions", &self.transitions.values().collect::<Vec<&Transition<N>>>())?;
                execution.serialize_field("global_state_root", global_state_root)?;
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
                // Retrieve the global state root.
                let global_state_root = DeserializeExt::take_from_value::<D>(&mut execution, "global_state_root")?;
                // Retrieve the proof.
                let proof =
                    serde_json::from_value(execution.get_mut("proof").unwrap_or(&mut serde_json::Value::Null).take())
                        .map_err(de::Error::custom)?;
                // Recover the execution.
                Self::from(transitions.into_iter(), InclusionRoot::State(global_state_root), proof)
                    .map_err(de::Error::custom)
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

    /// The JSON and the bincode encoding of an execution hold a global state root only, so the serializers and
    /// `Display` return an error for a record commitments root.
    #[test]
    fn test_serde_with_commitments_root_fails() -> Result<()> {
        use core::fmt::Write;

        let rng = &mut TestRng::default();

        let execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let commitments_root = CommitmentsRoot::from(execution.inclusion_root().to_field());
        let execution = Execution::<CurrentNetwork>::from(
            execution.transitions().cloned(),
            InclusionRoot::Commitments(commitments_root),
            execution.proof().cloned(),
        )?;

        assert!(serde_json::to_string(&execution).is_err());
        assert!(serde_json::to_value(&execution).is_err());
        assert!(bincode::serialize(&execution).is_err());
        let mut string = String::new();
        assert!(write!(string, "{execution}").is_err());
        assert!(string.is_empty());
        Ok(())
    }
}
