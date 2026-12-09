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
use crate::pq_padding::{PaddingDecode, config, read_padding};

impl<N: Network> FromBytes for Proof<N> {
    /// Reads the proof from a buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_decode(reader, true, config().decode)
    }

    /// Reads the proof from a buffer, without checking the Varuna proof. The padding's decode check
    /// still runs, as decoding a proof into field elements is needed to use it, checked or not.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_decode(reader, false, config().decode)
    }
}

impl<N: Network> Proof<N> {
    /// Reads the proof from a buffer, decoding a version 2 proof's padding as `decode` says.
    fn read_le_with_decode<R: Read>(mut reader: R, checked: bool, decode: PaddingDecode) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 && version != 2 {
            return Err(error("Invalid proof version"));
        }
        // Read the proof.
        let proof = match checked {
            true => FromBytes::read_le(&mut reader)?,
            false => FromBytes::read_le_unchecked(&mut reader)?,
        };
        // Read the padding of a version 2 proof: a little-endian `u32` length, then the blob.
        let padding = match version {
            2 => {
                let length = usize::try_from(u32::read_le(&mut reader)?).map_err(error)?;
                Some(read_padding::<N, R>(reader, length, decode)?)
            }
            _ => None,
        };
        // Return the proof.
        Ok(Self { proof, padding })
    }
}

impl<N: Network> ToBytes for Proof<N> {
    /// Writes the proof to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match &self.padding {
            None => {
                // Write the version.
                1u8.write_le(&mut writer)?;
                // Write the bytes.
                self.proof.write_le(&mut writer)
            }
            Some(padding) => {
                // Write the version.
                2u8.write_le(&mut writer)?;
                // Write the bytes.
                self.proof.write_le(&mut writer)?;
                // Write the padding, prefixed by its length.
                u32::try_from(padding.len()).map_err(error)?.write_le(&mut writer)?;
                writer.write_all(padding)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_padding::PaddingKind;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_bytes() -> Result<()> {
        // Sample the proof.
        let expected = crate::test_helpers::sample_proof();

        // Check the byte representation.
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(expected, Proof::read_le(&expected_bytes[..])?);

        Ok(())
    }

    #[test]
    fn test_bytes_version_2() -> Result<()> {
        let rng = &mut TestRng::default();
        let unpadded = crate::test_helpers::sample_proof();
        let unpadded_bytes = unpadded.to_bytes_le()?;
        assert_eq!(unpadded_bytes[0], 1);
        assert_eq!(unpadded.padding_size_in_bytes(), 0);

        for kind in [PaddingKind::Field, PaddingKind::Bytes] {
            let padded = unpadded.clone().padded_to_size(10_000, kind, rng)?;
            let padded_bytes = padded.to_bytes_le()?;
            // The layout is the version, the Varuna proof, the length prefix, then the blob.
            assert_eq!(padded_bytes[0], 2);
            assert_eq!(padded_bytes[1..unpadded_bytes.len()], unpadded_bytes[1..]);
            let blob = padded.padding().unwrap();
            let prefix = &padded_bytes[unpadded_bytes.len()..unpadded_bytes.len() + PADDING_LENGTH_PREFIX_SIZE];
            assert_eq!(u32::from_le_bytes(prefix.try_into()?) as usize, blob.len());
            assert_eq!(&padded_bytes[unpadded_bytes.len() + PADDING_LENGTH_PREFIX_SIZE..], blob);
            assert_eq!(padded_bytes.len(), unpadded_bytes.len() + padded.padding_size_in_bytes());
            assert!(padded_bytes.len() <= 10_000 && padded_bytes.len() > 10_000 - 32);
            // The proof round trips, checked and unchecked, and keeps its padding.
            assert_eq!(padded, Proof::read_le(&padded_bytes[..])?);
            assert_eq!(padded, Proof::read_le_unchecked(&padded_bytes[..])?);
            // The Varuna proof is unchanged.
            assert_eq!(*padded, *unpadded);
            assert_eq!(padded.clone().without_padding(), unpadded);
        }

        // An empty blob is a valid version 2 proof.
        let empty = unpadded.clone().with_padding(vec![]);
        let empty_bytes = empty.to_bytes_le()?;
        assert_eq!(empty_bytes.len(), unpadded_bytes.len() + PADDING_LENGTH_PREFIX_SIZE);
        assert_eq!(empty, Proof::read_le(&empty_bytes[..])?);

        // A target the unpadded proof already reaches leaves it unpadded.
        assert_eq!(unpadded.clone().padded_to_size(10, PaddingKind::Field, rng)?, unpadded);

        // A truncated blob fails, and so does an unknown version.
        let padded_bytes = unpadded.clone().padded_to_size(2_000, PaddingKind::Field, rng)?.to_bytes_le()?;
        assert!(Proof::<CurrentNetwork>::read_le(&padded_bytes[..padded_bytes.len() - 1]).is_err());
        let mut bad_version = padded_bytes.clone();
        bad_version[0] = 3;
        assert!(Proof::<CurrentNetwork>::read_le(&bad_version[..]).is_err());
        Ok(())
    }

    #[test]
    fn test_field_decode_rejects_malformed_padding() -> Result<()> {
        let rng = &mut TestRng::default();
        let unpadded = crate::test_helpers::sample_proof();
        let read = |bytes: &[u8], decode| Proof::<CurrentNetwork>::read_le_with_decode(bytes, true, decode);

        // Field-element padding passes both modes.
        let field = unpadded.clone().padded_to_size(5_000, PaddingKind::Field, rng)?;
        let field_bytes = field.to_bytes_le()?;
        assert_eq!(read(&field_bytes, PaddingDecode::Field)?, field);
        assert_eq!(read(&field_bytes, PaddingDecode::None)?, field);

        // One element at or above the modulus fails `field` mode, checked or not, and passes `none`.
        let mut blob = field.padding().unwrap().to_vec();
        blob[32..64].copy_from_slice(&[0xFF; 32]);
        let malformed = unpadded.clone().with_padding(blob);
        let malformed_bytes = malformed.to_bytes_le()?;
        assert!(read(&malformed_bytes, PaddingDecode::Field).is_err());
        assert!(
            Proof::<CurrentNetwork>::read_le_with_decode(&malformed_bytes[..], false, PaddingDecode::Field).is_err()
        );
        assert_eq!(read(&malformed_bytes, PaddingDecode::None)?, malformed);

        // A blob that is not a whole number of elements fails `field` mode.
        let ragged = unpadded.clone().with_padding(vec![0u8; 33]);
        assert!(read(&ragged.to_bytes_le()?, PaddingDecode::Field).is_err());
        assert_eq!(read(&ragged.to_bytes_le()?, PaddingDecode::None)?, ragged);

        // Random bytes fail `field` mode.
        let bytes = unpadded.padded_to_size(5_000, PaddingKind::Bytes, rng)?;
        assert!(read(&bytes.to_bytes_le()?, PaddingDecode::Field).is_err());
        Ok(())
    }

    #[test]
    fn test_string_and_bincode_version_2() -> Result<()> {
        let rng = &mut TestRng::default();
        let padded = crate::test_helpers::sample_proof().padded_to_size(50_000, PaddingKind::Field, rng)?;
        // The bech32m string, as used in JSON.
        assert_eq!(padded, Proof::from_str(&padded.to_string())?);
        assert_eq!(padded, serde_json::from_str::<Proof<CurrentNetwork>>(&serde_json::to_string(&padded)?)?);
        // Bincode, as used in storage.
        assert_eq!(padded, bincode::deserialize::<Proof<CurrentNetwork>>(&bincode::serialize(&padded)?)?);
        Ok(())
    }
}
