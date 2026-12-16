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
    /// Reads a version 1 block header from the buffer. Rejects every other version.
    #[inline]
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid header version"));
        }
        // Read the block header.
        Self::read_le_version_1(reader)
    }
}

impl<N: Network> Header<N> {
    /// Reads a version 1 or a version 2 block header from the buffer.
    ///
    /// `FromBytes::read_le` rejects a version 2 header. Call this reader only where a version 2 header is
    /// valid, because it accepts bytes that `FromBytes::read_le` rejects.
    pub fn read_le_any_version<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Read the block header.
        match version {
            1 => Self::read_le_version_1(reader),
            2 => Self::read_le_version_2(reader),
            _ => Err(error("Invalid header version")),
        }
    }

    /// Reads a version 1 block header from the buffer, after its version.
    fn read_le_version_1<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read from the buffer.
        let previous_state_root = N::StateRoot::read_le(&mut reader)?;
        let transactions_root = Field::<N>::read_le(&mut reader)?;
        let finalize_root = Field::<N>::read_le(&mut reader)?;
        let ratifications_root = Field::<N>::read_le(&mut reader)?;
        let solutions_root = Field::<N>::read_le(&mut reader)?;
        let subdag_root = Field::<N>::read_le(&mut reader)?;
        let metadata = Metadata::read_le(&mut reader)?;

        // Construct the block header.
        Self::from(
            previous_state_root,
            transactions_root,
            finalize_root,
            ratifications_root,
            solutions_root,
            subdag_root,
            metadata,
        )
        .map_err(|e| error(format!("{e:#?}")))
    }

    /// Reads a version 2 block header from the buffer, after its version.
    fn read_le_version_2<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read from the buffer.
        let previous_state_root = N::StateRoot::read_le(&mut reader)?;
        let transactions_root = <[u8; DIGEST_ROOT_SIZE_IN_BYTES]>::read_le(&mut reader)?;
        let finalize_root = <[u8; DIGEST_ROOT_SIZE_IN_BYTES]>::read_le(&mut reader)?;
        let ratifications_root = <[u8; DIGEST_ROOT_SIZE_IN_BYTES]>::read_le(&mut reader)?;
        let solutions_root = <[u8; DIGEST_ROOT_SIZE_IN_BYTES]>::read_le(&mut reader)?;
        let subdag_root = <[u8; DIGEST_ROOT_SIZE_IN_BYTES]>::read_le(&mut reader)?;
        let commitments_root = <[u8; COMMITMENTS_ROOT_SIZE_IN_BYTES]>::read_le(&mut reader)?;
        let metadata = Metadata::read_le(&mut reader)?;

        // Construct the block header.
        Self::from_digest_roots(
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
        match &self.roots {
            HeaderRoots::V1 { transactions_root, finalize_root, ratifications_root, solutions_root, subdag_root } => {
                transactions_root.write_le(&mut writer)?;
                finalize_root.write_le(&mut writer)?;
                ratifications_root.write_le(&mut writer)?;
                solutions_root.write_le(&mut writer)?;
                subdag_root.write_le(&mut writer)?;
            }
            HeaderRoots::V2 {
                transactions_root,
                finalize_root,
                ratifications_root,
                solutions_root,
                subdag_root,
                commitments_root,
            } => {
                transactions_root.write_le(&mut writer)?;
                finalize_root.write_le(&mut writer)?;
                ratifications_root.write_le(&mut writer)?;
                solutions_root.write_le(&mut writer)?;
                subdag_root.write_le(&mut writer)?;
                commitments_root.write_le(&mut writer)?;
            }
        }
        self.metadata.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    /// Returns the bytes of a version 1 header, written from its parts.
    fn version_1_bytes(header: &Header<CurrentNetwork>) -> Result<Vec<u8>> {
        let mut bytes = vec![1u8];
        header.previous_state_root().write_le(&mut bytes)?;
        header.transactions_root().to_legacy_field()?.write_le(&mut bytes)?;
        header.finalize_root().to_legacy_field()?.write_le(&mut bytes)?;
        header.ratifications_root().to_legacy_field()?.write_le(&mut bytes)?;
        header.solutions_root().to_legacy_field()?.write_le(&mut bytes)?;
        header.subdag_root().to_legacy_field()?.write_le(&mut bytes)?;
        header.metadata().write_le(&mut bytes)?;
        Ok(bytes)
    }

    /// Returns the message of the error in the result of a reader.
    fn error_of(result: IoResult<Header<CurrentNetwork>>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [crate::header::test_helpers::sample_block_header(rng)].into_iter() {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected, Header::read_le(&expected_bytes[..])?);
            assert!(Header::<CurrentNetwork>::read_le(&expected_bytes[1..]).is_err());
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

    #[test]
    fn test_version_1_bytes() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, sample_block_header, sample_block_header_v1};

        let rng = &mut TestRng::default();

        let mut headers = vec![sample_block_header(rng), pinned_v1_header()];
        headers.extend((0..100).map(|_| sample_block_header_v1(rng)));

        for expected in headers {
            // The bytes are the version 1 layout.
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected_bytes, version_1_bytes(&expected)?);
            assert_eq!(expected_bytes.len(), 280);

            // Both readers read the header, and take all of the bytes.
            let (mut reader, mut any_version_reader) = (&expected_bytes[..], &expected_bytes[..]);
            assert_eq!(expected, Header::read_le(&mut reader)?);
            assert_eq!(expected, Header::read_le_any_version(&mut any_version_reader)?);
            assert!(reader.is_empty() && any_version_reader.is_empty());
            assert_eq!(expected, Header::read_le_unchecked(&expected_bytes[..])?);

            // Both readers reject a truncated header.
            assert!(Header::<CurrentNetwork>::read_le(&expected_bytes[..279]).is_err());
            assert!(Header::<CurrentNetwork>::read_le_any_version(&expected_bytes[..279]).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_version_2_bytes() -> Result<()> {
        use crate::header::test_helpers::{V2_HEADER_SIZE_IN_BYTES, pinned_v2_header, sample_block_header_v2};

        let rng = &mut TestRng::default();

        let mut headers = vec![pinned_v2_header()];
        headers.extend((0..100).map(|_| sample_block_header_v2(rng)));

        for expected in headers {
            // The byte form has a fixed length, and starts with the version.
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected_bytes.len(), V2_HEADER_SIZE_IN_BYTES);
            assert_eq!(expected_bytes[0], 2);

            // The explicit reader reads the header, and takes all of the bytes.
            let mut reader = &expected_bytes[..];
            assert_eq!(expected, Header::read_le_any_version(&mut reader)?);
            assert!(reader.is_empty());

            // The explicit reader rejects a truncated header, and a header without its version.
            assert!(
                Header::<CurrentNetwork>::read_le_any_version(&expected_bytes[..V2_HEADER_SIZE_IN_BYTES - 1]).is_err()
            );
            assert!(Header::<CurrentNetwork>::read_le_any_version(&expected_bytes[1..]).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_pinned_v2_bytes() -> Result<()> {
        use crate::header::test_helpers::{
            PINNED_V1_HEADER_HEX,
            PINNED_V2_HEADER_HEX,
            V2_HEADER_SIZE_IN_BYTES,
            byte_pattern,
            decode_hex,
            pinned_v2_header,
        };

        let expected_bytes = decode_hex(PINNED_V2_HEADER_HEX);
        let header = pinned_v2_header();
        assert_eq!(expected_bytes.len(), V2_HEADER_SIZE_IN_BYTES);
        assert_eq!(expected_bytes, header.to_bytes_le()?);
        assert_eq!(header, Header::read_le_any_version(&expected_bytes[..])?);

        // The layout is the version, the previous state root, the five roots, the commitments root and the
        // metadata. The pinned version 1 header has the same previous state root and metadata.
        let v1_bytes = decode_hex(PINNED_V1_HEADER_HEX);
        let mut layout = vec![2u8];
        layout.extend_from_slice(&v1_bytes[1..33]);
        layout.extend_from_slice(&byte_pattern::<64>(0x00, 1));
        layout.extend_from_slice(&byte_pattern::<64>(0x40, 1));
        layout.extend_from_slice(&byte_pattern::<64>(0x80, 1));
        layout.extend_from_slice(&byte_pattern::<64>(0xc0, 1));
        layout.extend_from_slice(&byte_pattern::<64>(0xff, 0xff));
        layout.extend_from_slice(&byte_pattern::<32>(0x01, 3));
        layout.extend_from_slice(&v1_bytes[193..]);
        assert_eq!(expected_bytes, layout);
        Ok(())
    }

    #[test]
    fn test_read_le_rejects_every_version_but_1() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, pinned_v2_header, sample_block_header_v2};

        let rng = &mut TestRng::default();

        // `FromBytes` rejects a version 2 header, by its version.
        for header in [pinned_v2_header(), sample_block_header_v2(rng)] {
            let bytes = header.to_bytes_le()?;
            assert_eq!(error_of(Header::read_le(&bytes[..])), "Invalid header version");
            assert_eq!(error_of(Header::read_le_unchecked(&bytes[..])), "Invalid header version");
            assert_eq!(error_of(Header::read_le_with_unchecked(&bytes[..], true)), "Invalid header version");
            assert!(Header::<CurrentNetwork>::from_bytes_le(&bytes).is_err());
        }

        // `FromBytes` reads the version, and rejects every version but 1 without reading more.
        let v1_bytes = pinned_v1_header().to_bytes_le()?;
        let v2_bytes = pinned_v2_header().to_bytes_le()?;
        for version in 0..=u8::MAX {
            for bytes in [&v1_bytes, &v2_bytes] {
                let mut bytes = bytes.clone();
                bytes[0] = version;
                for input in [&bytes[..], &bytes[..1]] {
                    let mut reader = input;
                    let result = Header::<CurrentNetwork>::read_le(&mut reader);
                    match version == 1 {
                        true => assert_eq!(result.is_ok(), input.len() == 280),
                        false => {
                            assert_eq!(error_of(result), "Invalid header version");
                            assert_eq!(reader.len(), input.len() - 1);
                        }
                    }
                }
            }
        }

        // The explicit reader rejects every version but 1 and 2.
        for version in (0..=u8::MAX).filter(|version| ![1, 2].contains(version)) {
            for bytes in [&v1_bytes, &v2_bytes] {
                let mut bytes = bytes.clone();
                bytes[0] = version;
                assert_eq!(error_of(Header::read_le_any_version(&bytes[..])), "Invalid header version");
            }
        }
        Ok(())
    }

    #[test]
    fn test_read_le_any_version_reads_version_1_as_read_le() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, sample_block_header};

        let rng = &mut TestRng::default();

        // Returns the outcome of the reader as a comparable value.
        let outcome = |result: IoResult<Header<CurrentNetwork>>| result.map_err(|error| error.to_string());

        for header in [sample_block_header(rng), pinned_v1_header()] {
            let bytes = header.to_bytes_le()?;
            // Set each byte after the version to each of a few values. Many of the headers are malformed.
            for index in 1..bytes.len() {
                for value in [0x00, 0x01, 0x7f, 0xff, bytes[index] ^ 0x10] {
                    let mut bytes = bytes.clone();
                    bytes[index] = value;
                    assert_eq!(outcome(Header::read_le(&bytes[..])), outcome(Header::read_le_any_version(&bytes[..])));
                }
            }
            // Zero each root, and all of them.
            for range in [1..33, 33..65, 65..97, 97..129, 129..161, 161..193, 1..193] {
                let mut bytes = bytes.clone();
                bytes[range].fill(0);
                assert_eq!(outcome(Header::read_le(&bytes[..])), outcome(Header::read_le_any_version(&bytes[..])));
            }
            // Truncate the header at each length.
            for length in 0..bytes.len() {
                assert_eq!(
                    outcome(Header::read_le(&bytes[..length])),
                    outcome(Header::read_le_any_version(&bytes[..length]))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn test_read_le_any_version_rejects_malformed_version_2_headers() -> Result<()> {
        use crate::header::test_helpers::pinned_v2_header;

        let bytes = pinned_v2_header().to_bytes_le()?;

        // A zero previous state root, transactions root, finalize root or ratifications root is rejected.
        for range in [1..33, 33..97, 97..161, 161..225] {
            let mut bytes = bytes.clone();
            bytes[range].fill(0);
            assert!(Header::<CurrentNetwork>::read_le_any_version(&bytes[..]).is_err());
        }
        // A zero solutions root, subdag root or commitments root is accepted.
        for range in [225..289, 289..353, 353..385] {
            let mut bytes = bytes.clone();
            bytes[range].fill(0);
            assert!(Header::<CurrentNetwork>::read_le_any_version(&bytes[..]).is_ok());
        }
        // A previous state root that is not a field element is rejected.
        let mut invalid = bytes.clone();
        invalid[1..33].fill(0xff);
        assert!(Header::<CurrentNetwork>::read_le_any_version(&invalid[..]).is_err());

        // A version 2 header with the metadata of a genesis header is rejected.
        let mut genesis = bytes[..385].to_vec();
        Metadata::<CurrentNetwork>::genesis()?.write_le(&mut genesis)?;
        assert_eq!(genesis.len(), bytes.len());
        assert!(Header::<CurrentNetwork>::read_le_any_version(&genesis[..]).is_err());
        Ok(())
    }
}
