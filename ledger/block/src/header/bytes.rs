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

impl<N: Network> FromBytes for Header<N> {
    /// Reads the block header from the buffer.
    #[inline]
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 && version != 2 {
            return Err(error("Invalid header version"));
        }

        // Read from the buffer.
        let previous_state_root = N::StateRoot::read_le(&mut reader)?;
        let transactions_root = Field::<N>::read_le(&mut reader)?;
        let finalize_root = Field::<N>::read_le(&mut reader)?;
        let ratifications_root = Field::<N>::read_le(&mut reader)?;
        let solutions_root = Field::<N>::read_le(&mut reader)?;
        let subdag_root = Field::<N>::read_le(&mut reader)?;
        let metadata = Metadata::read_le(&mut reader)?;
        // A version 2 header ends with the commitments root.
        let commitments_root = match version {
            2 => Some(Field::<N>::read_le(&mut reader)?),
            _ => None,
        };

        // Construct the block header.
        Self::from(
            previous_state_root,
            transactions_root,
            finalize_root,
            ratifications_root,
            solutions_root,
            subdag_root,
            commitments_root,
            metadata,
        )
        .map_err(|e| error(format!("{e:#?}")))
    }
}

impl<N: Network> ToBytes for Header<N> {
    /// Writes the block header to the buffer.
    #[inline]
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        self.version().write_le(&mut writer)?;

        // Write to the buffer.
        self.previous_state_root.write_le(&mut writer)?;
        self.transactions_root.write_le(&mut writer)?;
        self.finalize_root.write_le(&mut writer)?;
        self.ratifications_root.write_le(&mut writer)?;
        self.solutions_root.write_le(&mut writer)?;
        self.subdag_root.write_le(&mut writer)?;
        self.metadata.write_le(&mut writer)?;
        // A version 2 header ends with the commitments root.
        if let Some(commitments_root) = &self.commitments_root {
            commitments_root.write_le(&mut writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [
            crate::header::test_helpers::sample_block_header(rng),
            crate::header::test_helpers::pinned_v1_header(),
            crate::header::test_helpers::sample_block_header_v2(rng),
        ]
        .into_iter()
        {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected, Header::read_le(&expected_bytes[..])?);
            assert!(Header::<CurrentNetwork>::read_le(&expected_bytes[1..]).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_v2_bytes_extend_v1_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        let header_v2 = crate::header::test_helpers::sample_block_header_v2(rng);
        let header_v1 = crate::header::test_helpers::with_commitments_root(&header_v2, None)?;
        let commitments_root = header_v2.commitments_root().unwrap();
        assert_eq!(header_v1.version(), 1);
        assert_eq!(header_v2.version(), 2);

        // The version 2 bytes are the version 1 bytes, with version byte 2 and the commitments root appended.
        let mut expected_bytes = header_v1.to_bytes_le()?;
        expected_bytes[0] = 2;
        expected_bytes.extend(commitments_root.to_bytes_le()?);
        assert_eq!(expected_bytes, header_v2.to_bytes_le()?);
        assert_eq!(header_v1.to_bytes_le()?.len() + Field::<CurrentNetwork>::size_in_bytes(), expected_bytes.len());
        Ok(())
    }

    #[test]
    fn test_invalid_bytes_are_rejected() -> Result<()> {
        let rng = &mut TestRng::default();

        let v1_bytes = crate::header::test_helpers::pinned_v1_header().to_bytes_le()?;
        let v2_bytes = crate::header::test_helpers::sample_block_header_v2(rng).to_bytes_le()?;

        // Reject a version 2 header with a zero commitments root.
        let mut bytes = v1_bytes.clone();
        bytes[0] = 2;
        bytes.extend(Field::<CurrentNetwork>::zero().to_bytes_le()?);
        let error = Header::<CurrentNetwork>::read_le(&bytes[..]).unwrap_err();
        assert!(error.to_string().contains("Commitments root cannot be zero"), "{error}");

        // Reject a version 2 header without its commitments root, or with a truncated one.
        let mut bytes = v1_bytes.clone();
        bytes[0] = 2;
        assert!(Header::<CurrentNetwork>::read_le(&bytes[..]).is_err());
        assert!(Header::<CurrentNetwork>::read_le(&v2_bytes[..v2_bytes.len() - 1]).is_err());

        // Reject unknown versions.
        for version in [0u8, 3, u8::MAX] {
            for valid_bytes in [&v1_bytes, &v2_bytes] {
                let mut bytes = valid_bytes.clone();
                bytes[0] = version;
                let error = Header::<CurrentNetwork>::read_le(&bytes[..]).unwrap_err();
                assert!(error.to_string().contains("Invalid header version"), "{error}");
            }
        }
        Ok(())
    }

    #[test]
    fn test_pinned_v1_bytes() -> Result<()> {
        use crate::header::test_helpers::{PINNED_V1_HEADER_HEX, decode_hex, pinned_v1_header};

        let expected_bytes = decode_hex(PINNED_V1_HEADER_HEX);
        let header = pinned_v1_header();

        // Check the decoded fields, and that the header re-encodes to the pinned bytes.
        assert_eq!(expected_bytes[0], 1);
        assert_eq!(header.height(), 1_000_000);
        assert_eq!(header.round(), 1_000_017);
        assert_eq!(header.timestamp(), CurrentNetwork::GENESIS_TIMESTAMP + 7_200);
        assert_eq!(expected_bytes, header.to_bytes_le()?);
        Ok(())
    }
}
