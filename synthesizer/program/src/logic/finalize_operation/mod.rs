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

mod bits;
mod bytes;
mod serialize;
mod string;

use console::{
    algorithms::Blake2b512,
    network::{KEY_ID_PERSONALIZATION, MAPPING_ID_PERSONALIZATION, VALUE_ID_PERSONALIZATION, error, prelude::*},
    program::{Identifier, Plaintext, ProgramID, Value},
    types::Field,
};

/// The digits of lowercase hex.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Returns the lowercase hex string of the given bytes.
fn to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        hex.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    hex
}

/// Returns the bytes that the given string encodes, if it is `2 * SIZE` characters of lowercase hex.
fn from_hex<const SIZE: usize>(hex: &str) -> Option<[u8; SIZE]> {
    let hex = hex.as_bytes();
    if hex.len() != 2 * SIZE {
        return None;
    }
    let digit = |character: u8| match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'a'..=b'f' => Some(character - b'a' + 10),
        _ => None,
    };
    let mut bytes = [0u8; SIZE];
    for (byte, pair) in bytes.iter_mut().zip_eq(hex.chunks_exact(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(bytes)
}

/// Enum to represent the allowed set of Merkle tree operations.
///
/// An operation has a legacy form, whose IDs are field elements, and a digest form, whose IDs are 64-byte
/// digests. The six digest variants mirror the six legacy variants. The variant of the byte form of a legacy
/// operation is 0 to 5. The variant of the byte form of a digest operation is 6 to 11, in the same order. The
/// JSON-string of a digest operation holds each ID as lowercase hex.
///
/// `FromBytes`, `FromBits`, `FromStr` and `Deserialize` read a legacy operation only. They reject a digest
/// operation, because they read data from peers, and a node that accepts a digest operation there disagrees
/// with a node that rejects it. [`FinalizeOperation::read_le_any_form`] and
/// [`FinalizeOperation::from_str_any_form`] read both forms. `ToBytes`, `ToBits`, `Display` and `Serialize`
/// write both forms.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum FinalizeOperation<N: Network> {
    /// Appends a mapping to the program tree, as (`mapping ID`).
    InitializeMapping(Field<N>),
    /// Inserts a key-value leaf into the mapping tree,
    /// as (`mapping ID`, `key ID`, `value ID`).
    InsertKeyValue(Field<N>, Field<N>, Field<N>),
    /// Updates the key-value leaf in the mapping tree,
    /// as (`mapping ID`, `key ID`, `value ID`).
    UpdateKeyValue(Field<N>, Field<N>, Field<N>),
    /// Removes the key-value leaf in the mapping tree,
    /// as (`mapping ID`, `key ID`).
    RemoveKeyValue(Field<N>, Field<N>),
    /// Replaces a mapping from the program tree, as (`mapping ID`).
    ReplaceMapping(Field<N>),
    /// Removes a mapping from the program tree, as (`mapping ID`).
    RemoveMapping(Field<N>),
    /// Appends a mapping to the program tree, as (`digest mapping ID`).
    InitializeMappingDigest([u8; 64]),
    /// Inserts a key-value leaf into the mapping tree,
    /// as (`digest mapping ID`, `digest key ID`, `digest value ID`).
    InsertKeyValueDigest([u8; 64], [u8; 64], [u8; 64]),
    /// Updates the key-value leaf in the mapping tree,
    /// as (`digest mapping ID`, `digest key ID`, `digest value ID`).
    UpdateKeyValueDigest([u8; 64], [u8; 64], [u8; 64]),
    /// Removes the key-value leaf in the mapping tree,
    /// as (`digest mapping ID`, `digest key ID`).
    RemoveKeyValueDigest([u8; 64], [u8; 64]),
    /// Replaces a mapping from the program tree, as (`digest mapping ID`).
    ReplaceMappingDigest([u8; 64]),
    /// Removes a mapping from the program tree, as (`digest mapping ID`).
    RemoveMappingDigest([u8; 64]),
}

impl<N: Network> FinalizeOperation<N> {
    /// Returns the digest mapping ID of the given mapping: the BLAKE2b-512 digest, under
    /// `MAPPING_ID_PERSONALIZATION`, of the program ID and the mapping name, in that order.
    pub fn digest_mapping_id(program_id: &ProgramID<N>, mapping_name: &Identifier<N>) -> Result<[u8; 64]> {
        let mut hasher = Blake2b512::new(&MAPPING_ID_PERSONALIZATION);
        program_id.write_le(&mut hasher)?;
        mapping_name.write_le(&mut hasher)?;
        Ok(hasher.finalize())
    }

    /// Returns the digest key ID of the given key of the given mapping: the BLAKE2b-512 digest, under
    /// `KEY_ID_PERSONALIZATION`, of the program ID, the mapping name and the key, in that order.
    pub fn digest_key_id(
        program_id: &ProgramID<N>,
        mapping_name: &Identifier<N>,
        key: &Plaintext<N>,
    ) -> Result<[u8; 64]> {
        let mut hasher = Blake2b512::new(&KEY_ID_PERSONALIZATION);
        program_id.write_le(&mut hasher)?;
        mapping_name.write_le(&mut hasher)?;
        key.write_le(&mut hasher)?;
        Ok(hasher.finalize())
    }

    /// Returns the digest value ID of the given value at the key with the given digest key ID: the BLAKE2b-512
    /// digest, under `VALUE_ID_PERSONALIZATION`, of the digest key ID and the value, in that order.
    pub fn digest_value_id(key_id: &[u8; 64], value: &Value<N>) -> Result<[u8; 64]> {
        let mut hasher = Blake2b512::new(&VALUE_ID_PERSONALIZATION);
        key_id.write_le(&mut hasher)?;
        value.write_le(&mut hasher)?;
        Ok(hasher.finalize())
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    /// Samples a random `InitializeMapping`.
    pub(crate) fn sample_initialize_mapping(rng: &mut TestRng) -> FinalizeOperation<CurrentNetwork> {
        FinalizeOperation::InitializeMapping(Uniform::rand(rng))
    }

    /// Samples a random `InsertKeyValue`.
    pub(crate) fn sample_insert_key_value(rng: &mut TestRng) -> FinalizeOperation<CurrentNetwork> {
        FinalizeOperation::InsertKeyValue(Uniform::rand(rng), Uniform::rand(rng), Uniform::rand(rng))
    }

    /// Samples a random `UpdateKeyValue`.
    pub(crate) fn sample_update_key_value(rng: &mut TestRng) -> FinalizeOperation<CurrentNetwork> {
        FinalizeOperation::UpdateKeyValue(Uniform::rand(rng), Uniform::rand(rng), Uniform::rand(rng))
    }

    /// Samples a random `RemoveKeyValue`.
    pub(crate) fn sample_remove_key_value(rng: &mut TestRng) -> FinalizeOperation<CurrentNetwork> {
        FinalizeOperation::RemoveKeyValue(Uniform::rand(rng), Uniform::rand(rng))
    }

    /// Samples a random `ReplaceMapping`.
    pub(crate) fn sample_replace_mapping(rng: &mut TestRng) -> FinalizeOperation<CurrentNetwork> {
        FinalizeOperation::ReplaceMapping(Uniform::rand(rng))
    }

    /// Samples a random `RemoveMapping`.
    pub(crate) fn sample_remove_mapping(rng: &mut TestRng) -> FinalizeOperation<CurrentNetwork> {
        FinalizeOperation::RemoveMapping(Uniform::rand(rng))
    }

    /// Samples a random digest ID.
    fn sample_digest_id(rng: &mut TestRng) -> [u8; 64] {
        core::array::from_fn(|_| Uniform::rand(rng))
    }

    /// Returns the digest ID whose byte `i` is `start + 3 * i`, modulo 256.
    pub(crate) fn digest_id_pattern(start: u8) -> [u8; 64] {
        let mut digest_id = [0u8; 64];
        let mut value = start;
        for byte in digest_id.iter_mut() {
            *byte = value;
            value = value.wrapping_add(3);
        }
        digest_id
    }

    /// Returns the digest finalize operation of each variant, in the order of the variants, with the given
    /// mapping ID, key ID and value ID.
    pub(crate) fn digest_finalize_operations(
        mapping_id: [u8; 64],
        key_id: [u8; 64],
        value_id: [u8; 64],
    ) -> [FinalizeOperation<CurrentNetwork>; 6] {
        [
            FinalizeOperation::InitializeMappingDigest(mapping_id),
            FinalizeOperation::InsertKeyValueDigest(mapping_id, key_id, value_id),
            FinalizeOperation::UpdateKeyValueDigest(mapping_id, key_id, value_id),
            FinalizeOperation::RemoveKeyValueDigest(mapping_id, key_id),
            FinalizeOperation::ReplaceMappingDigest(mapping_id),
            FinalizeOperation::RemoveMappingDigest(mapping_id),
        ]
    }

    /// Returns the legacy finalize operation of each variant, in the order of the variants, with the given
    /// mapping ID, key ID and value ID.
    pub(crate) fn legacy_finalize_operations(
        mapping_id: Field<CurrentNetwork>,
        key_id: Field<CurrentNetwork>,
        value_id: Field<CurrentNetwork>,
    ) -> [FinalizeOperation<CurrentNetwork>; 6] {
        [
            FinalizeOperation::InitializeMapping(mapping_id),
            FinalizeOperation::InsertKeyValue(mapping_id, key_id, value_id),
            FinalizeOperation::UpdateKeyValue(mapping_id, key_id, value_id),
            FinalizeOperation::RemoveKeyValue(mapping_id, key_id),
            FinalizeOperation::ReplaceMapping(mapping_id),
            FinalizeOperation::RemoveMapping(mapping_id),
        ]
    }

    /// The number of IDs in the finalize operation of each variant, in the order of the variants.
    pub(crate) const NUM_IDS: [usize; 6] = [1, 3, 3, 2, 1, 1];

    /// Samples a list of random digest `FinalizeOperation`, with each variant twice, in the order of the variants.
    pub(crate) fn sample_digest_finalize_operations() -> Vec<FinalizeOperation<CurrentNetwork>> {
        let rng = &mut TestRng::default();

        (0..2)
            .flat_map(|_| {
                digest_finalize_operations(sample_digest_id(rng), sample_digest_id(rng), sample_digest_id(rng))
            })
            .collect()
    }

    /// Samples a list of random `FinalizeOperation`.
    pub(crate) fn sample_finalize_operations() -> Vec<FinalizeOperation<CurrentNetwork>> {
        let rng = &mut TestRng::default();

        vec![
            sample_initialize_mapping(rng),
            sample_insert_key_value(rng),
            sample_update_key_value(rng),
            sample_remove_key_value(rng),
            sample_replace_mapping(rng),
            sample_remove_mapping(rng),
            sample_initialize_mapping(rng),
            sample_insert_key_value(rng),
            sample_update_key_value(rng),
            sample_remove_key_value(rng),
            sample_replace_mapping(rng),
            sample_remove_mapping(rng),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    /// The program ID and the mapping name of the pinned IDs.
    const PINNED_PROGRAM_ID: &str = "lottery.aleo";
    const PINNED_MAPPING_NAME: &str = "tickets";
    /// The keys of the pinned key IDs: a literal and a struct.
    const PINNED_KEYS: [&str; 2] = ["9876543210u64", "{ a: 1u8, b: 17field }"];
    /// The values of the pinned value IDs: a literal at the first key and a struct at the second key.
    const PINNED_VALUES: [&str; 2] = ["17field", "{ a: 1u8, b: 17field }"];

    /// The digest mapping ID of the pinned mapping, encoded as hex.
    const PINNED_MAPPING_ID_HEX: &str = "d8ed50c9438cfe5c80b917c9d63a8c39efa65ebaf4fccf570254d1260323befc734dfb60a41777b030055315daef5bf6f354942776e048e0dae710c8889e44ed";
    /// The digest key ID of each of [`PINNED_KEYS`] in the pinned mapping, encoded as hex.
    const PINNED_KEY_ID_HEX: [&str; 2] = [
        "632a3fbe0e2fb39d5b0189216ef0bdecb0d0c4d0e31826ace3e6c15e5110f50653cf3412c7c2ba56d65d2e359fcc84fc1360bda72901e69b83c60b09d79fc06c",
        "011691d55adefe995883c65430b106edd3d8d85c0ee39c3637dac9ba2946edd92bfca480c2b4ca041d784e957168c0e2f324f7055b9443ce1ad1622a9c4de6d7",
    ];
    /// The digest value ID of each of [`PINNED_VALUES`] at the key of the same index, encoded as hex.
    const PINNED_VALUE_ID_HEX: [&str; 2] = [
        "aa5750ecc72b36efdf368ab6b4cdf4932fd535ac5625484bb9c1612f5cb9b5afa44d0fdbb77348b6f2cbdea8332d7e60323f59123b2ed57f8745d445c2619e6b",
        "3991d19cfe1c6eaf98c1b38a29412679973dc840de8ab5d75a8c775fbf4ba2db978bf22ce3b74c0ada1c5d28ba23ffc5aee5747bc9abb17409e49dd9966b7426",
    ];

    /// The bytes of the pinned program ID and mapping name: the program name, the network and the mapping
    /// name, each after its length.
    const PINNED_MAPPING_BYTES: &[u8] = b"\x07lottery\x04aleo\x07tickets";

    fn program_id() -> Result<ProgramID<CurrentNetwork>> {
        ProgramID::from_str(PINNED_PROGRAM_ID)
    }

    fn mapping_name() -> Result<Identifier<CurrentNetwork>> {
        Identifier::from_str(PINNED_MAPPING_NAME)
    }

    /// Returns the digest mapping ID of the given mapping.
    fn mapping_id(program_id: &str, mapping_name: &str) -> Result<[u8; 64]> {
        FinalizeOperation::<CurrentNetwork>::digest_mapping_id(
            &ProgramID::from_str(program_id)?,
            &Identifier::from_str(mapping_name)?,
        )
    }

    /// Returns the digest key ID of the given key of the given mapping.
    fn key_id(program_id: &str, mapping_name: &str, key: &str) -> Result<[u8; 64]> {
        FinalizeOperation::<CurrentNetwork>::digest_key_id(
            &ProgramID::from_str(program_id)?,
            &Identifier::from_str(mapping_name)?,
            &Plaintext::from_str(key)?,
        )
    }

    /// Returns the digest value ID of the given value at the given digest key ID.
    fn value_id(key_id: &[u8; 64], value: &str) -> Result<[u8; 64]> {
        FinalizeOperation::<CurrentNetwork>::digest_value_id(key_id, &Value::from_str(value)?)
    }

    /// Returns the bytes of the plaintexts of [`PINNED_KEYS`] and [`PINNED_VALUES`]: a literal `u64`, a literal
    /// `field` and the struct.
    ///
    /// A literal is the variant of a literal plaintext, the variant of the literal type and the bytes of the
    /// literal. The struct is the variant of a struct plaintext and the number of members, then for each member
    /// its name after the length of the name, and its plaintext after the number of bytes in the plaintext.
    fn pinned_plaintext_bytes() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let literal_u64 = vec![0x00, 0x0c, 0x00, 0xea, 0x16, 0xb0, 0x4c, 0x02, 0x00, 0x00, 0x00];
        let mut literal_field = vec![0x00, 0x02, 0x00, 0x11];
        literal_field.resize(3 + 32, 0x00);
        let mut struct_ = vec![0x01, 0x02];
        struct_.extend(b"\x01a\x04\x00\x00\x09\x00\x01");
        struct_.extend(b"\x01b\x23\x00");
        struct_.extend(&literal_field);
        (literal_u64, literal_field, struct_)
    }

    /// Returns the bytes of each of [`PINNED_KEYS`].
    fn pinned_key_bytes() -> [Vec<u8>; 2] {
        let (literal_u64, _, struct_) = pinned_plaintext_bytes();
        [literal_u64, struct_]
    }

    /// Returns the bytes of each of [`PINNED_VALUES`]: the variant of a plaintext value, then the plaintext.
    fn pinned_value_bytes() -> [Vec<u8>; 2] {
        let (_, literal_field, struct_) = pinned_plaintext_bytes();
        [[&[0x00], &literal_field[..]].concat(), [&[0x00], &struct_[..]].concat()]
    }

    /// Returns the given bytes, encoded as hex.
    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Prints the given bytes under the given name, as the line `VECTOR <name> <hex>`.
    ///
    /// A check outside of these tests reads the lines, which `--nocapture` shows, to recompute the pinned values.
    fn print_vector(name: &str, bytes: &[u8]) {
        println!("VECTOR {name} {}", encode_hex(bytes));
    }

    #[test]
    fn test_pinned_digest_ids() -> Result<()> {
        let mapping_id = mapping_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME)?;
        assert_eq!(encode_hex(&mapping_id), PINNED_MAPPING_ID_HEX);
        print_vector("finalize_operation.mapping_id", &mapping_id);

        for (i, (key, value)) in PINNED_KEYS.into_iter().zip_eq(PINNED_VALUES).enumerate() {
            let key_id = key_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, key)?;
            assert_eq!(encode_hex(&key_id), PINNED_KEY_ID_HEX[i]);
            print_vector(&format!("finalize_operation.key_id.{i}"), &key_id);

            let value_id = value_id(&key_id, value)?;
            assert_eq!(encode_hex(&value_id), PINNED_VALUE_ID_HEX[i]);
            print_vector(&format!("finalize_operation.value_id.{i}"), &value_id);
        }
        Ok(())
    }

    #[test]
    fn test_digest_ids_match_the_definition() -> Result<()> {
        // The byte forms that the definition relies on.
        assert_eq!([program_id()?.to_bytes_le()?, mapping_name()?.to_bytes_le()?].concat(), PINNED_MAPPING_BYTES);
        for (key, bytes) in PINNED_KEYS.into_iter().zip_eq(pinned_key_bytes()) {
            assert_eq!(Plaintext::<CurrentNetwork>::from_str(key)?.to_bytes_le()?, bytes);
        }
        for (value, bytes) in PINNED_VALUES.into_iter().zip_eq(pinned_value_bytes()) {
            assert_eq!(Value::<CurrentNetwork>::from_str(value)?.to_bytes_le()?, bytes);
        }

        // The mapping ID.
        assert_eq!(PINNED_MAPPING_BYTES.len(), 21);
        assert_eq!(
            mapping_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME)?,
            Blake2b512::hash(PINNED_MAPPING_BYTES, b"AleoMappingID000")
        );

        let sizes = [(32, 100), (70, 114)];
        for (i, (key_bytes, value_bytes)) in pinned_key_bytes().into_iter().zip_eq(pinned_value_bytes()).enumerate() {
            // The key ID.
            let preimage = [PINNED_MAPPING_BYTES, &key_bytes].concat();
            assert_eq!(preimage.len(), sizes[i].0);
            let key_id = Blake2b512::hash(&preimage, b"AleoKeyID0000000");
            assert_eq!(self::key_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, PINNED_KEYS[i])?, key_id);

            // The value ID.
            let preimage = [&key_id[..], &value_bytes].concat();
            assert_eq!(preimage.len(), sizes[i].1);
            let value_id = Blake2b512::hash(&preimage, b"AleoValueID00000");
            assert_eq!(self::value_id(&key_id, PINNED_VALUES[i])?, value_id);
        }
        Ok(())
    }

    #[test]
    fn test_digest_ids_use_their_own_personalization() -> Result<()> {
        let personalizations = [MAPPING_ID_PERSONALIZATION, KEY_ID_PERSONALIZATION, VALUE_ID_PERSONALIZATION];

        // The same bytes have three different digests.
        let digests = personalizations.map(|personalization| Blake2b512::hash(PINNED_MAPPING_BYTES, &personalization));
        assert_ne!(digests[0], digests[1]);
        assert_ne!(digests[0], digests[2]);
        assert_ne!(digests[1], digests[2]);

        // Each ID is the digest of its preimage under its own personalization only.
        let key_id = key_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, PINNED_KEYS[0])?;
        let preimages = [
            PINNED_MAPPING_BYTES.to_vec(),
            [PINNED_MAPPING_BYTES, &pinned_key_bytes()[0]].concat(),
            [&key_id[..], &pinned_value_bytes()[0]].concat(),
        ];
        let ids = [mapping_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME)?, key_id, value_id(&key_id, PINNED_VALUES[0])?];
        for (i, (id, preimage)) in ids.iter().zip_eq(&preimages).enumerate() {
            for (j, personalization) in personalizations.iter().enumerate() {
                assert_eq!(*id == Blake2b512::hash(preimage, personalization), i == j);
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_ids_bind_each_input() -> Result<()> {
        // The mapping ID binds the program ID and the mapping name, and the boundary between them.
        let mapping_id = mapping_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME)?;
        for (program_id, mapping_name) in [
            ("lotterx.aleo", PINNED_MAPPING_NAME),
            (PINNED_PROGRAM_ID, "ticket"),
            (PINNED_PROGRAM_ID, "ticketz"),
            ("lotteryt.aleo", "ickets"),
            ("tickets.aleo", "lottery"),
        ] {
            assert_ne!(mapping_id, self::mapping_id(program_id, mapping_name)?);
        }

        // The key ID binds the program ID, the mapping name and the key.
        let key_id = key_id(PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, PINNED_KEYS[0])?;
        for (program_id, mapping_name, key) in [
            ("lotterx.aleo", PINNED_MAPPING_NAME, PINNED_KEYS[0]),
            (PINNED_PROGRAM_ID, "ticketz", PINNED_KEYS[0]),
            ("lotteryt.aleo", "ickets", PINNED_KEYS[0]),
            (PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, "9876543211u64"),
            (PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, "9876543210u128"),
            (PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, "9876543210field"),
            (PINNED_PROGRAM_ID, PINNED_MAPPING_NAME, PINNED_KEYS[1]),
        ] {
            assert_ne!(key_id, self::key_id(program_id, mapping_name, key)?);
        }

        // The value ID binds the key ID and the value.
        let value_id = value_id(&key_id, PINNED_VALUES[0])?;
        let mut other_key_id = key_id;
        other_key_id[63] ^= 1;
        assert_ne!(value_id, self::value_id(&other_key_id, PINNED_VALUES[0])?);
        other_key_id = key_id;
        other_key_id[0] ^= 1;
        assert_ne!(value_id, self::value_id(&other_key_id, PINNED_VALUES[0])?);
        for value in ["18field", "17u64", "17scalar", PINNED_VALUES[1]] {
            assert_ne!(value_id, self::value_id(&key_id, value)?);
        }
        Ok(())
    }
}
