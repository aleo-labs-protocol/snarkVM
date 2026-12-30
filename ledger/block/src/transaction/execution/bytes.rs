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

impl<N: Network> FromBytes for Execution<N> {
    /// Reads the execution from a buffer, either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid execution version"));
        }
        // Read the number of transitions.
        let num_transitions = u8::read_le(&mut reader)?;
        // Ensure the number of transitions is nonzero.
        if num_transitions == 0 {
            return Err(error("Execution (from 'read_le') has no transitions"));
        }
        // Ensure the number of transitions is within bounds.
        if num_transitions as usize > Transaction::<N>::MAX_TRANSITIONS {
            return Err(error(format!(
                "Execution (from 'read_le') has too many transitions ({} > {})",
                num_transitions,
                Transaction::<N>::MAX_TRANSITIONS
            )));
        }
        // Read the transitions.
        let transitions = (0..num_transitions)
            .map(|_| Transition::read_le_with_unchecked(&mut reader, unchecked))
            .collect::<IoResult<Vec<_>>>()?;
        // Read the global state root.
        let global_state_root = N::StateRoot::read_le(&mut reader)?;
        // Read the proof variant.
        let proof_variant = u8::read_le(&mut reader)?;
        // Read the proof.
        let proof = match proof_variant {
            0 => None,
            1 => Some(Proof::read_le_with_unchecked(&mut reader, unchecked)?),
            _ => return Err(error(format!("Invalid proof variant '{proof_variant}'"))),
        };
        // Return the new `Execution` instance.
        Self::from(transitions.into_iter(), InclusionRoot::State(global_state_root), proof)
            .map_err(|e| error(e.to_string()))
    }

    /// Reads the execution from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the execution from a buffer without checking the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for Execution<N> {
    /// Writes the execution to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Retrieve the global state root.
        let global_state_root = match &self.inclusion_root {
            InclusionRoot::State(global_state_root) => global_state_root,
            InclusionRoot::Commitments(..) => {
                return Err(error("Cannot write an execution that holds a record commitments root"));
            }
        };
        // Write the version.
        1u8.write_le(&mut writer)?;
        // Write the number of transitions.
        (u8::try_from(self.transitions.len()).map_err(|e| error(e.to_string()))?).write_le(&mut writer)?;
        // Write the transitions.
        for transition in self.transitions.values() {
            transition.write_le(&mut writer)?;
        }
        // Write the global state root.
        global_state_root.write_le(&mut writer)?;
        // Write the proof.
        match self.proof {
            None => 0u8.write_le(&mut writer)?,
            Some(ref proof) => {
                1u8.write_le(&mut writer)?;
                proof.write_le(&mut writer)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::CommitmentsRoot;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        // Construct a new execution.
        let expected = crate::transaction::execution::test_helpers::sample_execution(rng, 0);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Execution::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Execution::read_le_unchecked(&expected_bytes[..])?);
        Ok(())
    }

    /// An execution with a global state root is the version byte `1`, the number of transitions, the transitions,
    /// the 32 bytes of the global state root, the proof variant byte, and the proof.
    #[test]
    fn test_bytes_with_state_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let InclusionRoot::State(state_root) = execution.inclusion_root() else {
            bail!("Expected a global state root")
        };
        let Some(proof) = execution.proof() else { bail!("Expected a proof") };

        let mut expected_bytes = vec![1u8, u8::try_from(execution.len())?];
        for transition in execution.transitions() {
            transition.write_le(&mut expected_bytes)?;
        }
        let root_bytes = state_root.to_bytes_le()?;
        assert_eq!(root_bytes.len(), 32);
        assert_eq!(root_bytes, execution.inclusion_root().to_field().to_bytes_le()?);
        expected_bytes.extend_from_slice(&root_bytes);
        expected_bytes.push(1u8);
        proof.write_le(&mut expected_bytes)?;

        let bytes = execution.to_bytes_le()?;
        assert_eq!(bytes, expected_bytes);
        // The bytes read back as a global state root.
        assert_eq!(
            Execution::<CurrentNetwork>::read_le(&bytes[..])?.inclusion_root(),
            InclusionRoot::State(state_root)
        );
        Ok(())
    }

    /// The bytes of an execution hold a global state root only, so the writer returns an error for a record
    /// commitments root, and writes nothing.
    #[test]
    fn test_bytes_with_commitments_root_fails() -> Result<()> {
        let rng = &mut TestRng::default();

        let execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let commitments_root = CommitmentsRoot::from(execution.inclusion_root().to_field());
        let execution = Execution::<CurrentNetwork>::from(
            execution.transitions().cloned(),
            InclusionRoot::Commitments(commitments_root),
            execution.proof().cloned(),
        )?;

        let mut bytes = Vec::new();
        assert!(execution.write_le(&mut bytes).is_err());
        assert!(bytes.is_empty());
        assert!(execution.to_bytes_le().is_err());
        assert!(execution.size_in_bytes().is_err());
        Ok(())
    }
}
