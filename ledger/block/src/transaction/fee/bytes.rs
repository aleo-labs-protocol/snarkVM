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

impl<N: Network> FromBytes for FeeAuthorization<N> {
    /// Reads the authorization from a buffer, either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the variant.
        let variant = u8::read_le(&mut reader)?;
        // Read the authorization.
        match variant {
            0 => Ok(Self::None),
            1 => Ok(Self::Proof(Box::new(Proof::read_le_with_unchecked(&mut reader, unchecked)?))),
            2 => {
                let signature = Signature::read_le(&mut reader)?;
                let tvk = Field::read_le(&mut reader)?;
                Ok(Self::new_signature(signature, tvk))
            }
            _ => Err(error(format!("Invalid proof variant '{variant}'"))),
        }
    }

    /// Reads the authorization from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the authorization from a buffer without checking the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for FeeAuthorization<N> {
    /// Writes the authorization to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::None => 0u8.write_le(&mut writer),
            Self::Proof(proof) => {
                1u8.write_le(&mut writer)?;
                proof.write_le(&mut writer)
            }
            Self::Signature(signature) => {
                let (signature, tvk) = signature.as_ref();
                2u8.write_le(&mut writer)?;
                signature.write_le(&mut writer)?;
                tvk.write_le(&mut writer)
            }
        }
    }
}

impl<N: Network> FromBytes for Fee<N> {
    /// Reads the fee from a buffer, either with or without checking the data.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version, which names the kind of the inclusion root.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if !InclusionRoot::<N>::is_version(version) {
            return Err(error("Invalid fee version"));
        }
        // Read the transition.
        let transition = Transition::read_le_with_unchecked(&mut reader, unchecked)?;
        // Read the inclusion root.
        let inclusion_root = InclusionRoot::read_le_for_version(&mut reader, version)?;
        // Read the authorization.
        let authorization = FeeAuthorization::read_le_with_unchecked(&mut reader, unchecked)?;
        // Return the new `Fee` instance.
        Self::from(transition, inclusion_root, authorization).map_err(|e| error(e.to_string()))
    }

    /// Reads the fee from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the fee from a buffer without checking the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for Fee<N> {
    /// Writes the fee to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version, which names the kind of the inclusion root.
        self.inclusion_root.version().write_le(&mut writer)?;
        // Write the transition.
        self.transition.write_le(&mut writer)?;
        // Write the inclusion root.
        self.inclusion_root.write_root_le(&mut writer)?;
        // Write the authorization.
        self.authorization.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::CommitmentsRoot;
    use snarkvm_utilities::to_bytes_le;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        // Construct a new private fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Fee::read_le_unchecked(&expected_bytes[..])?);

        // Construct a new public fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Fee::read_le_unchecked(&expected_bytes[..])?);

        // Construct a new public fee authorized by a signature.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, Fee::read_le_unchecked(&expected_bytes[..])?);

        Ok(())
    }

    /// The authorization follows the transition and the global state root, with a variant byte of `0` for none,
    /// `1` for a proof and `2` for a signature.
    #[test]
    fn test_authorization_variant_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        let proof_fee = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);
        let signature_fee = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);

        for (fee, variant) in [(&proof_fee, 1u8), (&signature_fee, 2u8)] {
            let prefix = to_bytes_le![1u8, fee.transition(), fee.inclusion_root().to_field()]?;
            let bytes = fee.to_bytes_le()?;
            assert_eq!(&bytes[..prefix.len()], &prefix[..]);
            assert_eq!(bytes[prefix.len()], variant);
            assert_eq!(&bytes[prefix.len() + 1..], &fee.authorization().to_bytes_le()?[1..]);
        }

        // The signature kind carries the signature and then `tvk`.
        let Some((signature, tvk)) = signature_fee.signature() else { bail!("Expected a signature") };
        assert_eq!(signature_fee.authorization().to_bytes_le()?, to_bytes_le![2u8, signature, tvk]?);

        // An unknown variant is refused.
        let mut bytes = to_bytes_le![1u8, proof_fee.transition(), proof_fee.inclusion_root().to_field()]?;
        bytes.push(3u8);
        assert!(Fee::<CurrentNetwork>::read_le(&bytes[..]).is_err());
        assert!(FeeAuthorization::<CurrentNetwork>::read_le(&[3u8][..]).is_err());

        Ok(())
    }

    /// A fee with a global state root is the version byte `1`, the transition, the 32 bytes of the global state
    /// root, and the authorization.
    #[test]
    fn test_bytes_with_state_root() -> Result<()> {
        let rng = &mut TestRng::default();

        for fee in [
            crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng),
        ] {
            let InclusionRoot::State(state_root) = fee.inclusion_root() else { bail!("Expected a global state root") };

            let mut expected_bytes = vec![1u8];
            fee.transition().write_le(&mut expected_bytes)?;
            let root_bytes = state_root.to_bytes_le()?;
            assert_eq!(root_bytes.len(), 32);
            assert_eq!(root_bytes, fee.inclusion_root().to_field().to_bytes_le()?);
            expected_bytes.extend_from_slice(&root_bytes);
            fee.authorization().write_le(&mut expected_bytes)?;

            let bytes = fee.to_bytes_le()?;
            assert_eq!(bytes, expected_bytes);
            // The bytes read back as a global state root.
            assert_eq!(Fee::<CurrentNetwork>::read_le(&bytes[..])?.inclusion_root(), InclusionRoot::State(state_root));
        }
        Ok(())
    }

    /// A fee with a record commitments root is the version byte `2`, and then the bytes of the same fee with a
    /// global state root of the same field element.
    #[test]
    fn test_bytes_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        for state_fee in [
            crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng),
        ] {
            let fee = crate::transaction::fee::test_helpers::with_commitments_root(&state_fee);
            let commitments_root = CommitmentsRoot::from(state_fee.inclusion_root().to_field());
            assert_eq!(fee.inclusion_root(), InclusionRoot::Commitments(commitments_root));

            let state_bytes = state_fee.to_bytes_le()?;
            let bytes = fee.to_bytes_le()?;
            assert_eq!(state_bytes[0], 1u8);
            assert_eq!(bytes[0], 2u8);
            assert_eq!(bytes[1..], state_bytes[1..]);

            // The bytes read back as a record commitments root, and the fee is not the one with the global state
            // root.
            for candidate in [Fee::read_le(&bytes[..])?, Fee::read_le_unchecked(&bytes[..])?] {
                assert_eq!(candidate, fee);
                assert_eq!(candidate.inclusion_root(), InclusionRoot::Commitments(commitments_root));
                assert_ne!(candidate, state_fee);
                assert_eq!(candidate.to_bytes_le()?, bytes);
            }
        }
        Ok(())
    }

    /// A reader rejects every version byte other than `1` and `2`.
    #[test]
    fn test_bytes_with_unknown_version_fails() -> Result<()> {
        let rng = &mut TestRng::default();

        let mut bytes = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng).to_bytes_le()?;
        for version in (0..=u8::MAX).filter(|version| !matches!(version, 1 | 2)) {
            bytes[0] = version;
            assert!(Fee::<CurrentNetwork>::read_le(&bytes[..]).is_err());
            assert!(Fee::<CurrentNetwork>::read_le_unchecked(&bytes[..]).is_err());
        }
        Ok(())
    }
}
