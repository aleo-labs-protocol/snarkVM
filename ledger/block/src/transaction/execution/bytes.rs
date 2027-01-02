// Copyright (c) 2019-2027 Provable Inc.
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
        // Read the version, which names the kind of the inclusion root.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if !InclusionRoot::<N>::is_version(version) {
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
        // Read the inclusion root.
        let inclusion_root = InclusionRoot::read_le_for_version(&mut reader, version)?;
        // Read the proof variant.
        let proof_variant = u8::read_le(&mut reader)?;
        // Read the proof.
        let proof = match proof_variant {
            0 => None,
            1 => Some(Proof::read_le_with_unchecked(&mut reader, unchecked)?),
            _ => return Err(error(format!("Invalid proof variant '{proof_variant}'"))),
        };
        // Return the new `Execution` instance.
        Self::from(transitions.into_iter(), inclusion_root, proof).map_err(|e| error(e.to_string()))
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
        // Write the version, which names the kind of the inclusion root.
        self.inclusion_root.version().write_le(&mut writer)?;
        // Write the number of transitions.
        (u8::try_from(self.transitions.len()).map_err(|e| error(e.to_string()))?).write_le(&mut writer)?;
        // Write the transitions.
        for transition in self.transitions.values() {
            transition.write_le(&mut writer)?;
        }
        // Write the inclusion root.
        self.inclusion_root.write_root_le(&mut writer)?;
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

    /// An execution with a record commitments root is the version byte `2`, and then the bytes of the same
    /// execution with a global state root of the same field element.
    #[test]
    fn test_bytes_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let state_execution = crate::transaction::execution::test_helpers::sample_execution(rng, 0);
        let execution = crate::transaction::execution::test_helpers::with_commitments_root(&state_execution);
        let commitments_root = CommitmentsRoot::from(state_execution.inclusion_root().to_field());
        assert_eq!(execution.inclusion_root(), InclusionRoot::Commitments(commitments_root));

        let state_bytes = state_execution.to_bytes_le()?;
        let bytes = execution.to_bytes_le()?;
        assert_eq!(state_bytes[0], 1u8);
        assert_eq!(bytes[0], 2u8);
        assert_eq!(bytes[1..], state_bytes[1..]);
        assert_eq!(execution.size_in_bytes()?, state_execution.size_in_bytes()?);

        // The bytes read back as a record commitments root, and the execution is not the one with the global
        // state root.
        for candidate in [Execution::read_le(&bytes[..])?, Execution::read_le_unchecked(&bytes[..])?] {
            assert_eq!(candidate, execution);
            assert_eq!(candidate.inclusion_root(), InclusionRoot::Commitments(commitments_root));
            assert_ne!(candidate, state_execution);
            assert_eq!(candidate.to_bytes_le()?, bytes);
        }
        Ok(())
    }

    /// A reader rejects every version byte other than `1` and `2`.
    #[test]
    fn test_bytes_with_unknown_version_fails() -> Result<()> {
        let rng = &mut TestRng::default();

        let mut bytes = crate::transaction::execution::test_helpers::sample_execution(rng, 0).to_bytes_le()?;
        for version in (0..=u8::MAX).filter(|version| !matches!(version, 1 | 2)) {
            bytes[0] = version;
            assert!(Execution::<CurrentNetwork>::read_le(&bytes[..]).is_err());
            assert!(Execution::<CurrentNetwork>::read_le_unchecked(&bytes[..]).is_err());
        }
        Ok(())
    }
}
