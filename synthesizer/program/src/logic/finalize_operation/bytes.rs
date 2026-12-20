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

impl<N: Network> FromBytes for FinalizeOperation<N> {
    /// Reads the finalize operation from buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the variant.
        let variant = u8::read_le(&mut reader)?;
        // Read the finalize operation.
        Self::read_le_legacy_form(variant, reader)
    }
}

impl<N: Network> FinalizeOperation<N> {
    /// Reads a legacy or a digest finalize operation from buffer.
    ///
    /// `FromBytes::read_le` rejects a digest finalize operation. Call this reader only where a digest finalize
    /// operation is valid, because it accepts bytes that `FromBytes::read_le` rejects.
    pub fn read_le_any_form<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the variant.
        let variant = u8::read_le(&mut reader)?;
        // Read the finalize operation.
        match variant {
            0..=5 => Self::read_le_legacy_form(variant, reader),
            6 => {
                // Read the mapping ID.
                let mapping_id = <[u8; 64]>::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::InitializeMappingDigest(mapping_id))
            }
            7 => {
                // Read the mapping ID.
                let mapping_id = <[u8; 64]>::read_le(&mut reader)?;
                // Read the key ID.
                let key_id = <[u8; 64]>::read_le(&mut reader)?;
                // Read the value ID.
                let value_id = <[u8; 64]>::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::InsertKeyValueDigest(mapping_id, key_id, value_id))
            }
            8 => {
                // Read the mapping ID.
                let mapping_id = <[u8; 64]>::read_le(&mut reader)?;
                // Read the key ID.
                let key_id = <[u8; 64]>::read_le(&mut reader)?;
                // Read the value ID.
                let value_id = <[u8; 64]>::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::UpdateKeyValueDigest(mapping_id, key_id, value_id))
            }
            9 => {
                // Read the mapping ID.
                let mapping_id = <[u8; 64]>::read_le(&mut reader)?;
                // Read the key ID.
                let key_id = <[u8; 64]>::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::RemoveKeyValueDigest(mapping_id, key_id))
            }
            10 => {
                // Read the mapping ID.
                let mapping_id = <[u8; 64]>::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::ReplaceMappingDigest(mapping_id))
            }
            11 => {
                // Read the mapping ID.
                let mapping_id = <[u8; 64]>::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::RemoveMappingDigest(mapping_id))
            }
            12.. => Err(error(format!("Failed to decode finalize operation variant {variant}"))),
        }
    }

    /// Reads a legacy finalize operation from buffer, after its variant. Rejects the variant of a digest
    /// finalize operation.
    fn read_le_legacy_form<R: Read>(variant: u8, mut reader: R) -> IoResult<Self> {
        match variant {
            0 => {
                // Read the mapping ID.
                let mapping_id = Field::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::InitializeMapping(mapping_id))
            }
            1 => {
                // Read the mapping ID.
                let mapping_id = Field::read_le(&mut reader)?;
                // Read the key ID.
                let key_id = Field::read_le(&mut reader)?;
                // Read the value ID.
                let value_id = Field::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::InsertKeyValue(mapping_id, key_id, value_id))
            }
            2 => {
                // Read the mapping ID.
                let mapping_id = Field::read_le(&mut reader)?;
                // Read the key ID.
                let key_id = Field::read_le(&mut reader)?;
                // Read the value ID.
                let value_id = Field::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::UpdateKeyValue(mapping_id, key_id, value_id))
            }
            3 => {
                // Read the mapping ID.
                let mapping_id = Field::read_le(&mut reader)?;
                // Read the key ID.
                let key_id = Field::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::RemoveKeyValue(mapping_id, key_id))
            }
            4 => {
                // Read the mapping ID.
                let mapping_id = Field::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::ReplaceMapping(mapping_id))
            }
            5 => {
                // Read the mapping ID.
                let mapping_id = Field::read_le(&mut reader)?;
                // Return the finalize operation.
                Ok(Self::RemoveMapping(mapping_id))
            }
            6.. => Err(error(format!("Failed to decode finalize operation variant {variant}"))),
        }
    }
}

impl<N: Network> ToBytes for FinalizeOperation<N> {
    /// Writes the finalize operation to buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::InitializeMapping(mapping_id) => {
                // Write the variant.
                0u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
            }
            Self::InsertKeyValue(mapping_id, key_id, value_id) => {
                // Write the variant.
                1u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
                // Write the key ID.
                key_id.write_le(&mut writer)?;
                // Write the value ID.
                value_id.write_le(&mut writer)?;
            }
            Self::UpdateKeyValue(mapping_id, key_id, value_id) => {
                // Write the variant.
                2u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
                // Write the key ID.
                key_id.write_le(&mut writer)?;
                // Write the value ID.
                value_id.write_le(&mut writer)?;
            }
            Self::RemoveKeyValue(mapping_id, key_id) => {
                // Write the variant.
                3u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
                // Write the key ID.
                key_id.write_le(&mut writer)?;
            }
            Self::ReplaceMapping(mapping_id) => {
                // Write the variant.
                4u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
            }
            Self::RemoveMapping(mapping_id) => {
                // Write the variant.
                5u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
            }
            Self::InitializeMappingDigest(mapping_id) => {
                // Write the variant.
                6u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
            }
            Self::InsertKeyValueDigest(mapping_id, key_id, value_id) => {
                // Write the variant.
                7u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
                // Write the key ID.
                key_id.write_le(&mut writer)?;
                // Write the value ID.
                value_id.write_le(&mut writer)?;
            }
            Self::UpdateKeyValueDigest(mapping_id, key_id, value_id) => {
                // Write the variant.
                8u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
                // Write the key ID.
                key_id.write_le(&mut writer)?;
                // Write the value ID.
                value_id.write_le(&mut writer)?;
            }
            Self::RemoveKeyValueDigest(mapping_id, key_id) => {
                // Write the variant.
                9u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
                // Write the key ID.
                key_id.write_le(&mut writer)?;
            }
            Self::ReplaceMappingDigest(mapping_id) => {
                // Write the variant.
                10u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
            }
            Self::RemoveMappingDigest(mapping_id) => {
                // Write the variant.
                11u8.write_le(&mut writer)?;
                // Write the mapping ID.
                mapping_id.write_le(&mut writer)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logic::finalize_operation::test_helpers::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_bytes() {
        for expected in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, FinalizeOperation::read_le(&expected_bytes[..]).unwrap());
        }
    }

    #[test]
    fn test_digest_bytes() -> Result<()> {
        let (mapping_id, key_id, value_id) = (digest_id_pattern(10), digest_id_pattern(20), digest_id_pattern(30));
        let ids = [&mapping_id[..], &key_id, &value_id];

        let operations = digest_finalize_operations(mapping_id, key_id, value_id);
        let sizes = [65, 193, 193, 129, 65, 65];
        for ((variant, size), (operation, num_ids)) in
            (6u8..12).zip_eq(sizes).zip_eq(operations.into_iter().zip_eq(NUM_IDS))
        {
            // The byte form is the variant, then each ID.
            let expected_bytes = [&[variant][..], &ids[..num_ids].concat()].concat();
            assert_eq!(expected_bytes.len(), size);
            assert_eq!(operation.to_bytes_le()?, expected_bytes);

            // The any-form reader reads the operation, and no more than the operation.
            let mut reader = &[&expected_bytes[..], &[0xAA]].concat()[..];
            assert_eq!(operation, FinalizeOperation::read_le_any_form(&mut reader)?);
            assert_eq!(reader, [0xAA]);
            assert!(
                FinalizeOperation::<CurrentNetwork>::read_le_any_form(&expected_bytes[..expected_bytes.len() - 1])
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn test_digest_bytes_mirror_legacy_bytes() -> Result<()> {
        let field = |i: u64| Field::<CurrentNetwork>::from_u64(i);
        let legacy = legacy_finalize_operations(field(1), field(2), field(3));
        let digest = digest_finalize_operations(digest_id_pattern(10), digest_id_pattern(20), digest_id_pattern(30));
        for (variant, ((legacy, digest), num_ids)) in (0u8..6).zip_eq(legacy.into_iter().zip_eq(digest).zip_eq(NUM_IDS))
        {
            let (legacy_bytes, digest_bytes) = (legacy.to_bytes_le()?, digest.to_bytes_le()?);
            assert_eq!(legacy_bytes[0], variant);
            assert_eq!(digest_bytes[0], legacy_bytes[0] + 6);
            assert_eq!(legacy_bytes.len(), 1 + 32 * num_ids);
            assert_eq!(digest_bytes.len(), 1 + 64 * num_ids);
        }
        Ok(())
    }

    #[test]
    fn test_read_le_rejects_digest() -> Result<()> {
        for expected in sample_digest_finalize_operations() {
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected, FinalizeOperation::read_le_any_form(&expected_bytes[..])?);

            let error = FinalizeOperation::<CurrentNetwork>::read_le(&expected_bytes[..]).unwrap_err();
            let variant = expected_bytes[0];
            assert_eq!(error.to_string(), format!("Failed to decode finalize operation variant {variant}"));
        }
        Ok(())
    }

    #[test]
    fn test_read_le_any_form_reads_legacy_as_read_le() -> Result<()> {
        let outcome = |result: IoResult<FinalizeOperation<CurrentNetwork>>| result.map_err(|error| error.to_string());

        for expected in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected, FinalizeOperation::read_le_any_form(&expected_bytes[..])?);
            // Both readers reject each truncated form, and a field element that is not canonical.
            for length in 0..expected_bytes.len() {
                assert!(FinalizeOperation::<CurrentNetwork>::read_le(&expected_bytes[..length]).is_err());
                assert!(FinalizeOperation::<CurrentNetwork>::read_le_any_form(&expected_bytes[..length]).is_err());
            }
            let mut invalid = expected_bytes.clone();
            invalid[1..33].fill(0xFF);
            assert!(FinalizeOperation::<CurrentNetwork>::read_le(&invalid[..]).is_err());
            assert_eq!(
                outcome(FinalizeOperation::read_le(&invalid[..])),
                outcome(FinalizeOperation::read_le_any_form(&invalid[..]))
            );
        }

        // Neither reader reads a variant above the digest variants.
        for variant in 12..=u8::MAX {
            let bytes = [&[variant][..], &[0u8; 192]].concat();
            let expected = format!("Failed to decode finalize operation variant {variant}");
            assert_eq!(outcome(FinalizeOperation::read_le(&bytes[..])), Err(expected.clone()));
            assert_eq!(outcome(FinalizeOperation::read_le_any_form(&bytes[..])), Err(expected));
        }
        Ok(())
    }
}
