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

impl<N: Network> FromBits for FinalizeOperation<N> {
    /// Reads `Self` from a boolean array in little-endian order.
    fn from_bits_le(bits: &[bool]) -> Result<Self> {
        let mut bits = bits.iter().cloned();

        // Helper function to get the next n bits as a slice.
        let mut next_bits = |n: usize| -> Result<Vec<bool>> {
            let bits: Vec<_> = bits.by_ref().take(n).collect();
            if bits.len() < n {
                bail!("Insufficient bits");
            }
            Ok(bits)
        };

        // Read the variant.
        let variant = u8::from_bits_le(&next_bits(8)?)?;

        // Parse the operation.
        match variant {
            0 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::InitializeMapping(mapping_id))
            }
            1 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the key ID.
                let key_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the value ID.
                let value_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::InsertKeyValue(mapping_id, key_id, value_id))
            }
            2 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the key ID.
                let key_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the value ID.
                let value_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::UpdateKeyValue(mapping_id, key_id, value_id))
            }
            3 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the key ID.
                let key_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::RemoveKeyValue(mapping_id, key_id))
            }
            4 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::ReplaceMapping(mapping_id))
            }
            5 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_le(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::RemoveMapping(mapping_id))
            }
            6.. => bail!("Invalid finalize operation variant '{variant}'"),
        }
    }

    /// Reads `Self` from a boolean array in big-endian order.
    fn from_bits_be(bits: &[bool]) -> Result<Self> {
        let mut bits = bits.iter().cloned();

        // Helper function to get the next n bits as a slice.
        let mut next_bits = |n: usize| -> Result<Vec<bool>> {
            let bits: Vec<_> = bits.by_ref().take(n).collect();
            if bits.len() < n {
                bail!("Insufficient bits");
            }
            Ok(bits)
        };

        // Read the variant.
        let variant = u8::from_bits_be(&next_bits(8)?)?;

        // Parse the operation.
        match variant {
            0 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::InitializeMapping(mapping_id))
            }
            1 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the key ID.
                let key_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the value ID.
                let value_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::InsertKeyValue(mapping_id, key_id, value_id))
            }
            2 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the key ID.
                let key_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the value ID.
                let value_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::UpdateKeyValue(mapping_id, key_id, value_id))
            }
            3 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Read the key ID.
                let key_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::RemoveKeyValue(mapping_id, key_id))
            }
            4 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::ReplaceMapping(mapping_id))
            }
            5 => {
                // Read the mapping ID.
                let mapping_id = Field::from_bits_be(&next_bits(Field::<N>::size_in_bits())?)?;
                // Return the finalize operation.
                Ok(Self::RemoveMapping(mapping_id))
            }
            6.. => bail!("Invalid finalize operation variant '{variant}'"),
        }
    }
}

impl<N: Network> ToBits for FinalizeOperation<N> {
    /// Returns the little-endian bits of the finalize operation.
    fn write_bits_le(&self, vec: &mut Vec<bool>) {
        match self {
            Self::InitializeMapping(mapping_id) => {
                // Write the variant.
                0u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
            }
            Self::InsertKeyValue(mapping_id, key_id, value_id) => {
                // Write the variant.
                1u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
                // Write the key ID.
                key_id.write_bits_le(vec);
                // Write the value ID.
                value_id.write_bits_le(vec);
            }
            Self::UpdateKeyValue(mapping_id, key_id, value_id) => {
                // Write the variant.
                2u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
                // Write the key ID.
                key_id.write_bits_le(vec);
                // Write the value ID.
                value_id.write_bits_le(vec);
            }
            Self::RemoveKeyValue(mapping_id, key_id) => {
                // Write the variant.
                3u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
                // Write the key ID.
                key_id.write_bits_le(vec);
            }
            Self::ReplaceMapping(mapping_id) => {
                // Write the variant.
                4u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
            }
            Self::RemoveMapping(mapping_id) => {
                // Write the variant.
                5u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
            }
            Self::InitializeMappingDigest(mapping_id) => {
                // Write the variant.
                6u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
            }
            Self::InsertKeyValueDigest(mapping_id, key_id, value_id) => {
                // Write the variant.
                7u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
                // Write the key ID.
                key_id.write_bits_le(vec);
                // Write the value ID.
                value_id.write_bits_le(vec);
            }
            Self::UpdateKeyValueDigest(mapping_id, key_id, value_id) => {
                // Write the variant.
                8u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
                // Write the key ID.
                key_id.write_bits_le(vec);
                // Write the value ID.
                value_id.write_bits_le(vec);
            }
            Self::RemoveKeyValueDigest(mapping_id, key_id) => {
                // Write the variant.
                9u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
                // Write the key ID.
                key_id.write_bits_le(vec);
            }
            Self::ReplaceMappingDigest(mapping_id) => {
                // Write the variant.
                10u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
            }
            Self::RemoveMappingDigest(mapping_id) => {
                // Write the variant.
                11u8.write_bits_le(vec);
                // Write the mapping ID.
                mapping_id.write_bits_le(vec);
            }
        }
    }

    /// Returns the big-endian bits of the finalize operation.
    fn write_bits_be(&self, vec: &mut Vec<bool>) {
        match self {
            Self::InitializeMapping(mapping_id) => {
                // Write the variant.
                0u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
            }
            Self::InsertKeyValue(mapping_id, key_id, value_id) => {
                // Write the variant.
                1u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
                // Write the key ID.
                key_id.write_bits_be(vec);
                // Write the value ID.
                value_id.write_bits_be(vec);
            }
            Self::UpdateKeyValue(mapping_id, key_id, value_id) => {
                // Write the variant.
                2u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
                // Write the key ID.
                key_id.write_bits_be(vec);
                // Write the value ID.
                value_id.write_bits_be(vec);
            }
            Self::RemoveKeyValue(mapping_id, key_id) => {
                // Write the variant.
                3u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
                // Write the key ID.
                key_id.write_bits_be(vec);
            }
            Self::ReplaceMapping(mapping_id) => {
                // Write the variant.
                4u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
            }
            Self::RemoveMapping(mapping_id) => {
                // Write the variant.
                5u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
            }
            Self::InitializeMappingDigest(mapping_id) => {
                // Write the variant.
                6u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
            }
            Self::InsertKeyValueDigest(mapping_id, key_id, value_id) => {
                // Write the variant.
                7u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
                // Write the key ID.
                key_id.write_bits_be(vec);
                // Write the value ID.
                value_id.write_bits_be(vec);
            }
            Self::UpdateKeyValueDigest(mapping_id, key_id, value_id) => {
                // Write the variant.
                8u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
                // Write the key ID.
                key_id.write_bits_be(vec);
                // Write the value ID.
                value_id.write_bits_be(vec);
            }
            Self::RemoveKeyValueDigest(mapping_id, key_id) => {
                // Write the variant.
                9u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
                // Write the key ID.
                key_id.write_bits_be(vec);
            }
            Self::ReplaceMappingDigest(mapping_id) => {
                // Write the variant.
                10u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
            }
            Self::RemoveMappingDigest(mapping_id) => {
                // Write the variant.
                11u8.write_bits_be(vec);
                // Write the mapping ID.
                mapping_id.write_bits_be(vec);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logic::finalize_operation::test_helpers::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_bits_le() {
        for expected in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            // Check the bit representation.
            let expected_bits = expected.to_bits_le();
            assert_eq!(expected, FinalizeOperation::from_bits_le(&expected_bits[..]).unwrap());
        }
    }

    #[test]
    fn test_bits_be() {
        for expected in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            // Check the bit representation.
            let expected_bits = expected.to_bits_be();
            assert_eq!(expected, FinalizeOperation::from_bits_be(&expected_bits[..]).unwrap());
        }
    }

    #[test]
    fn test_digest_bits() {
        let (mapping_id, key_id, value_id) = (digest_id_pattern(10), digest_id_pattern(20), digest_id_pattern(30));
        let ids = [&mapping_id[..], &key_id, &value_id];

        let operations = digest_finalize_operations(mapping_id, key_id, value_id);
        for (variant, (operation, num_ids)) in (6u8..12).zip_eq(operations.into_iter().zip_eq(NUM_IDS)) {
            // The bits are the bits of the variant, then the bits of each byte of each ID.
            let bytes = [&[variant][..], &ids[..num_ids].concat()].concat();
            assert_eq!(operation.to_bits_le(), bytes.to_bits_le());
            assert_eq!(operation.to_bits_be(), bytes.to_bits_be());
            assert_eq!(operation.to_bits_le().len(), 8 * (1 + 64 * num_ids));
        }
    }

    #[test]
    fn test_from_bits_rejects_digest() {
        for expected in sample_digest_finalize_operations() {
            let variant = expected.to_bytes_le().unwrap()[0];
            let expected_error = format!("Invalid finalize operation variant '{variant}'");

            let error = FinalizeOperation::<CurrentNetwork>::from_bits_le(&expected.to_bits_le()).unwrap_err();
            assert_eq!(error.to_string(), expected_error);
            let error = FinalizeOperation::<CurrentNetwork>::from_bits_be(&expected.to_bits_be()).unwrap_err();
            assert_eq!(error.to_string(), expected_error);
        }
    }
}
