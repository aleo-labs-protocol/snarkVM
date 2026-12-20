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

use crate::prelude::*;

use anyhow::Result;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// The number of bytes in a digest.
const DIGEST_SIZE_IN_BYTES: usize = 64;
/// The number of bytes in the byte form of a legacy ID.
const LEGACY_FORM_SIZE_IN_BYTES: usize = 32;
/// The index of the byte that tells the two byte forms apart. In the legacy form it is the top byte of the field.
const MARKER_INDEX: usize = LEGACY_FORM_SIZE_IN_BYTES - 1;
/// The value at `MARKER_INDEX` in the byte form of a digest ID. No canonical field has this top byte.
const DIGEST_MARKER: u8 = 0xFF;
/// The number of characters in the prefix and the separator of a bech32m string.
const PREFIX_STRING_LENGTH: usize = 3;
/// The number of characters in the checksum of a bech32m string.
const CHECKSUM_STRING_LENGTH: usize = 6;

/// The BLAKE2b personalization of the digest ID of a transaction.
pub const TRANSACTION_ID_PERSONALIZATION: [u8; 16] = *b"AleoTransaction0";
/// The BLAKE2b personalization of the digest hash of a block.
pub const BLOCK_HASH_PERSONALIZATION: [u8; 16] = *b"AleoBlockHash000";
/// The BLAKE2b personalization of the digest Merkle tree for the transactions in a block.
pub const TRANSACTIONS_ROOT_PERSONALIZATION: [u8; 16] = *b"AleoTxsRoot00000";
/// The BLAKE2b personalization of the digest of the rejected deployment or execution of a rejected transaction.
pub const REJECTED_DIGEST_PERSONALIZATION: [u8; 16] = *b"AleoRejectedTx00";
/// The BLAKE2b personalization of the digest Merkle tree for the finalize IDs in a block.
pub const FINALIZE_ROOT_PERSONALIZATION: [u8; 16] = *b"AleoFinalizeRt00";
/// The BLAKE2b personalization of the digest Merkle tree for the finalize operations in a transaction.
pub const FINALIZE_ID_PERSONALIZATION: [u8; 16] = *b"AleoFinOpsRoot00";
/// The BLAKE2b personalization of the digest Merkle tree for the ratifications in a block.
pub const RATIFICATIONS_ROOT_PERSONALIZATION: [u8; 16] = *b"AleoRatifyRoot00";
/// The BLAKE2b personalization of the digest root of the solutions in a block.
pub const SOLUTIONS_ROOT_PERSONALIZATION: [u8; 16] = *b"AleoSolutionsRt0";
/// The BLAKE2b personalization of the digest Merkle tree for the subdag certificates in a block.
pub const SUBDAG_ROOT_PERSONALIZATION: [u8; 16] = *b"AleoSubdagRoot00";
/// The BLAKE2b personalization of the digest of a batch header.
pub const BATCH_DIGEST_PERSONALIZATION: [u8; 16] = *b"AleoBatchDigest0";
/// The BLAKE2b personalization of the digest random seed of the finalize global state of a block.
pub const FINALIZE_SEED_PERSONALIZATION: [u8; 16] = *b"AleoFinalizeSeed";
/// The BLAKE2b personalization of the digest seed of a `rand.chacha` command.
pub const RAND_CHACHA_PERSONALIZATION: [u8; 16] = *b"AleoRandChaCha00";
/// The BLAKE2b personalization of the digest ID of a mapping in a finalize operation.
pub const MAPPING_ID_PERSONALIZATION: [u8; 16] = *b"AleoMappingID000";
/// The BLAKE2b personalization of the digest ID of a mapping key in a finalize operation.
pub const KEY_ID_PERSONALIZATION: [u8; 16] = *b"AleoKeyID0000000";
/// The BLAKE2b personalization of the digest ID of a mapping value in a finalize operation.
pub const VALUE_ID_PERSONALIZATION: [u8; 16] = *b"AleoValueID00000";

/// An ID that is either a field element or a 64-byte digest, with a bech32m string form.
///
/// `FromBytes`, `FromStr` and `Deserialize` read a legacy ID only. They reject a digest, because they read
/// data from peers, and a node that accepts a digest there disagrees with a node that rejects it.
/// `ToBytes`, `Display` and `Serialize` write both forms.
pub trait Bech32ChainID<F: FieldTrait>:
    Uniform
    + Copy
    + Clone
    + Default
    + Debug
    + Display
    + FromStr
    + ToBytes
    + FromBytes
    + Serialize
    + DeserializeOwned
    + PartialEq
    + Eq
    + PartialOrd
    + Ord
    + core::hash::Hash
    + Sync
    + Send
{
    /// Returns the bech32m prefix.
    fn prefix() -> String;

    /// Returns the legacy ID that holds the given field element.
    fn from_legacy_field(field: F) -> Self;

    /// Returns the ID that holds the given digest.
    fn from_digest(digest: [u8; 64]) -> Self;

    /// Returns the field element of a legacy ID. Returns an error if the ID holds a digest.
    fn to_legacy_field(&self) -> Result<F>;

    /// Reads a legacy ID or a digest from its byte form.
    ///
    /// `FromBytes::read_le` rejects the byte form of a digest. Call this reader only where a digest is a
    /// valid ID, because it accepts bytes that `FromBytes::read_le` rejects.
    fn read_le_any_form<R: Read>(reader: R) -> IoResult<Self>;

    /// Reads a legacy ID or a digest from its bech32m string.
    ///
    /// `FromStr::from_str` rejects the string of a digest. Call this reader only where a digest is a valid
    /// ID, because it accepts strings that `FromStr::from_str` rejects.
    fn from_str_any_form(string: &str) -> Result<Self>;
}

/// An ID that is either a field element or a 64-byte digest.
///
/// The byte form of `Legacy` is the bytes of the field. The byte form of `Digest` is 65 bytes:
/// `digest[0..31] ‖ 0xFF ‖ digest[31..64]`. For a field with a 32-byte form whose top byte is never `0xFF`,
/// byte 31 tells the forms apart, so the byte form needs no length prefix.
///
/// The string form is bech32m over the field's bytes, or over the digest's 64 bytes.
///
/// `FromBytes`, `FromStr` and `Deserialize` read `Legacy` only, as an `AleoID` does, and reject the forms of
/// `Digest`. `Bech32ChainID::read_le_any_form` and `Bech32ChainID::from_str_any_form` read both.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainID<F: FieldTrait, const PREFIX: u16> {
    /// A field element.
    Legacy(F),
    /// A 64-byte digest.
    Digest([u8; DIGEST_SIZE_IN_BYTES]),
}

impl<F: FieldTrait, const PREFIX: u16> Bech32ChainID<F> for ChainID<F, PREFIX> {
    #[inline]
    fn prefix() -> String {
        // Each network builds `PREFIX` with `hrp2!` from a two-byte `&str`, so its bytes are valid UTF-8.
        // A `PREFIX` whose little-endian bytes are not valid UTF-8 panics here, in `Display`, and in `Debug`.
        String::from_utf8(PREFIX.to_le_bytes().to_vec()).expect("Failed to convert prefix to string")
    }

    #[inline]
    fn from_legacy_field(field: F) -> Self {
        Self::Legacy(field)
    }

    #[inline]
    fn from_digest(digest: [u8; DIGEST_SIZE_IN_BYTES]) -> Self {
        Self::Digest(digest)
    }

    #[inline]
    fn to_legacy_field(&self) -> Result<F> {
        match self {
            Self::Legacy(field) => Ok(*field),
            Self::Digest(..) => bail!("The ID '{self}' is a digest, not a field element"),
        }
    }

    #[inline]
    fn read_le_any_form<R: Read>(mut reader: R) -> IoResult<Self> {
        // The marker is at the index of the top byte of a 32-byte field.
        if Self::legacy_size_in_bytes() != LEGACY_FORM_SIZE_IN_BYTES {
            return Err(error(format!("An ID needs a {LEGACY_FORM_SIZE_IN_BYTES}-byte field")));
        }
        // Read the legacy form, or the start of the digest form.
        let mut head = [0u8; LEGACY_FORM_SIZE_IN_BYTES];
        reader.read_exact(&mut head)?;
        match head[MARKER_INDEX] == DIGEST_MARKER {
            true => {
                let mut digest = [0u8; DIGEST_SIZE_IN_BYTES];
                digest[..MARKER_INDEX].copy_from_slice(&head[..MARKER_INDEX]);
                reader.read_exact(&mut digest[MARKER_INDEX..])?;
                Ok(Self::Digest(digest))
            }
            false => Ok(Self::Legacy(F::read_le(&head[..])?)),
        }
    }

    #[inline]
    fn from_str_any_form(string: &str) -> Result<Self> {
        // The length of the string selects the form. `from_str` rejects every length but the legacy one.
        if string.len() != Self::string_length(DIGEST_SIZE_IN_BYTES) {
            return Self::from_str(string);
        }
        match <[u8; DIGEST_SIZE_IN_BYTES]>::try_from(Self::decode(string)?) {
            Ok(digest) => Ok(Self::Digest(digest)),
            Err(data) => bail!("Invalid data size for a bech32m hash: {} bytes", data.len()),
        }
    }
}

impl<F: FieldTrait, const PREFIX: u16> ChainID<F, PREFIX> {
    /// Returns the number of bytes in the byte form of a legacy ID.
    #[inline]
    fn legacy_size_in_bytes() -> usize {
        F::size_in_bits().div_ceil(8)
    }

    /// Returns the number of characters in a bech32m string over the given number of bytes.
    #[inline]
    const fn string_length(size_in_bytes: usize) -> usize {
        PREFIX_STRING_LENGTH + (size_in_bytes * 8).div_ceil(5) + CHECKSUM_STRING_LENGTH
    }

    /// Returns the data of the given bech32m string. Rejects a wrong checksum, a wrong prefix and empty data.
    fn decode(string: &str) -> Result<Vec<u8>> {
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<LongBech32m>(string)?;
        let hrp = checked.hrp();
        let data: Vec<u8> = checked.byte_iter().collect();
        if hrp.as_bytes() != PREFIX.to_le_bytes() {
            bail!("Invalid prefix for a bech32m hash: {hrp}")
        };
        if data.is_empty() {
            bail!("Bech32m hash data is empty")
        }
        Ok(data)
    }
}

impl<F: FieldTrait, const PREFIX: u16> Default for ChainID<F, PREFIX> {
    #[inline]
    fn default() -> Self {
        Self::Legacy(F::zero())
    }
}

impl<F: FieldTrait, const PREFIX: u16> FromBytes for ChainID<F, PREFIX> {
    /// Reads a legacy ID. Rejects the byte form of a digest, which is not a canonical field element.
    #[inline]
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        Ok(Self::Legacy(F::read_le(&mut reader)?))
    }
}

impl<F: FieldTrait, const PREFIX: u16> ToBytes for ChainID<F, PREFIX> {
    /// Writes the data to a buffer.
    #[inline]
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(field) => field.write_le(&mut writer),
            Self::Digest(digest) => {
                writer.write_all(&digest[..MARKER_INDEX])?;
                writer.write_all(&[DIGEST_MARKER])?;
                writer.write_all(&digest[MARKER_INDEX..])
            }
        }
    }
}

impl<F: FieldTrait, const PREFIX: u16> FromStr for ChainID<F, PREFIX> {
    type Err = Error;

    /// Reads the bech32m string of a legacy ID. Rejects the string of a digest, which has another length.
    #[inline]
    fn from_str(string: &str) -> Result<Self, Self::Err> {
        if string.len() != Self::string_length(Self::legacy_size_in_bytes()) {
            bail!("Invalid byte size for a bech32m hash: {} bytes", string.len())
        }
        Ok(Self::Legacy(F::read_le(&*Self::decode(string)?)?))
    }
}

impl<F: FieldTrait, const PREFIX: u16> Display for ChainID<F, PREFIX> {
    #[inline]
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let hrp = bech32::Hrp::parse_unchecked(&Self::prefix());
        match self {
            Self::Legacy(field) => {
                // Writing a field element into a `Vec<u8>` cannot fail.
                let bytes = field.to_bytes_le().expect("Failed to write data as bytes");
                bech32::encode_to_fmt::<LongBech32m, _>(f, hrp, &bytes)
            }
            Self::Digest(digest) => bech32::encode_to_fmt::<LongBech32m, _>(f, hrp, digest),
        }
        .map_err(|_| fmt::Error)
    }
}

impl<F: FieldTrait, const PREFIX: u16> Debug for ChainID<F, PREFIX> {
    #[inline]
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Self::Legacy(field) => write!(f, "AleoLocator {{ hrp: {:?}, data: {:?} }}", &Self::prefix(), field),
            Self::Digest(..) => Display::fmt(self, f),
        }
    }
}

impl<F: FieldTrait, const PREFIX: u16> Serialize for ChainID<F, PREFIX> {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => serializer.collect_str(self),
            false => ToBytesSerializer::serialize(self, serializer),
        }
    }
}

impl<'de, F: FieldTrait, const PREFIX: u16> Deserialize<'de> for ChainID<F, PREFIX> {
    /// Reads a legacy ID. Rejects both forms of a digest, as `FromStr` and `FromBytes` do.
    #[inline]
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => FromStr::from_str(&String::deserialize(deserializer)?).map_err(de::Error::custom),
            false => {
                FromBytesDeserializer::<Self>::deserialize(deserializer, &Self::prefix(), Self::legacy_size_in_bytes())
            }
        }
    }
}

impl<F: FieldTrait, const PREFIX: u16> Distribution<ChainID<F, PREFIX>> for StandardUniform {
    #[inline]
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> ChainID<F, PREFIX> {
        ChainID::Legacy(Uniform::rand(rng))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;
    use snarkvm_console_types::Field;

    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
    };

    type F = Field<MainnetV0>;
    type BlockID = ChainID<F, { hrp2!("ab") }>;
    type TransactionID = ChainID<F, { hrp2!("at") }>;
    type LegacyBlockID = AleoID<F, { hrp2!("ab") }>;
    type LegacyTransactionID = AleoID<F, { hrp2!("at") }>;

    const ITERATIONS: usize = 1000;

    #[test]
    fn test_personalizations_are_pinned_and_distinct() {
        let personalizations = [
            (TRANSACTION_ID_PERSONALIZATION, "AleoTransaction0"),
            (BLOCK_HASH_PERSONALIZATION, "AleoBlockHash000"),
            (TRANSACTIONS_ROOT_PERSONALIZATION, "AleoTxsRoot00000"),
            (REJECTED_DIGEST_PERSONALIZATION, "AleoRejectedTx00"),
            (FINALIZE_ROOT_PERSONALIZATION, "AleoFinalizeRt00"),
            (FINALIZE_ID_PERSONALIZATION, "AleoFinOpsRoot00"),
            (RATIFICATIONS_ROOT_PERSONALIZATION, "AleoRatifyRoot00"),
            (SOLUTIONS_ROOT_PERSONALIZATION, "AleoSolutionsRt0"),
            (SUBDAG_ROOT_PERSONALIZATION, "AleoSubdagRoot00"),
            (BATCH_DIGEST_PERSONALIZATION, "AleoBatchDigest0"),
            (FINALIZE_SEED_PERSONALIZATION, "AleoFinalizeSeed"),
            (RAND_CHACHA_PERSONALIZATION, "AleoRandChaCha00"),
            (MAPPING_ID_PERSONALIZATION, "AleoMappingID000"),
            (KEY_ID_PERSONALIZATION, "AleoKeyID0000000"),
            (VALUE_ID_PERSONALIZATION, "AleoValueID00000"),
        ];
        for (i, (personalization, expected)) in personalizations.iter().enumerate() {
            assert_eq!(personalization, expected.as_bytes());
            for (other, _) in &personalizations[i + 1..] {
                assert_ne!(personalization, other);
            }
        }
    }

    /// Returns the bech32m string over the given bytes.
    fn bech32m(prefix: &str, bytes: &[u8]) -> String {
        bech32::encode::<LongBech32m>(bech32::Hrp::parse_unchecked(prefix), bytes).unwrap()
    }

    /// Returns the bech32m string over the given bytes, with `padding` set in the unused low bits of the last
    /// data character.
    fn bech32m_with_padding(prefix: &str, bytes: &[u8], padding: u8) -> String {
        use bech32::{
            Fe32,
            primitives::iter::{ByteIterExt, Fe32IterExt},
        };

        let hrp = bech32::Hrp::parse_unchecked(prefix);
        let mut fes: Vec<Fe32> = bytes.iter().copied().bytes_to_fes().collect();
        let last = fes.last_mut().unwrap();
        *last = Fe32::try_from(last.to_u8() | padding).unwrap();
        fes.into_iter().with_checksum::<LongBech32m>(&hrp).chars().collect()
    }

    /// Returns the hash of the given value.
    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    /// Returns a random digest.
    fn sample_digest(rng: &mut TestRng) -> [u8; 64] {
        let mut digest = [0u8; 64];
        digest.iter_mut().for_each(|byte| *byte = rng.random());
        digest
    }

    /// Returns the bytes of the field modulus, which is the smallest value that is not a canonical field element.
    fn modulus_bytes() -> Vec<u8> {
        let mut bytes = (-F::one()).to_bytes_le().unwrap();
        bytes[0] += 1;
        bytes
    }

    /// Checks that the ID and the `AleoID` read the same field, or fail with the same message.
    /// Returns `true` if they read a field.
    fn same_outcome<E1: Display, E2: Display>(result: Result<BlockID, E1>, oracle: Result<LegacyBlockID, E2>) -> bool {
        match (result, oracle) {
            (Ok(id), Ok(oracle)) => {
                assert_eq!(id, ChainID::Legacy(*oracle));
                true
            }
            (Err(error), Err(oracle)) => {
                assert_eq!(error.to_string(), oracle.to_string());
                false
            }
            (Ok(id), Err(oracle)) => panic!("Read {id:?}, but an `AleoID` fails with '{oracle}'"),
            (Err(error), Ok(oracle)) => panic!("Failed with '{error}', but an `AleoID` reads {oracle:?}"),
        }
    }

    /// Checks that `FromBytes` and binary `Deserialize` treat the bytes as an `AleoID` does, and take as many
    /// of them. Returns `true` if they read a field.
    fn from_bytes_matches_aleo_id(bytes: &[u8]) -> bool {
        let (mut reader, mut oracle_reader) = (bytes, bytes);
        let accepted = same_outcome(BlockID::read_le(&mut reader), LegacyBlockID::read_le(&mut oracle_reader));
        assert_eq!(reader.len(), oracle_reader.len());

        let (mut reader, mut oracle_reader) = (bytes, bytes);
        let unchecked = (BlockID::read_le_unchecked(&mut reader), LegacyBlockID::read_le_unchecked(&mut oracle_reader));
        assert_eq!(same_outcome(unchecked.0, unchecked.1), accepted);
        assert_eq!(reader.len(), oracle_reader.len());

        let bincode = (bincode::deserialize::<BlockID>(bytes), bincode::deserialize::<LegacyBlockID>(bytes));
        assert_eq!(same_outcome(bincode.0, bincode.1), accepted);

        // In a tuple, the next value starts at the same byte.
        type Pair<T> = (T, u8);
        match (bincode::deserialize::<Pair<BlockID>>(bytes), bincode::deserialize::<Pair<LegacyBlockID>>(bytes)) {
            (Ok((id, next)), Ok((oracle, oracle_next))) => {
                assert_eq!(id, ChainID::Legacy(*oracle));
                assert_eq!(next, oracle_next);
            }
            (Err(error), Err(oracle)) => assert_eq!(error.to_string(), oracle.to_string()),
            (result, oracle) => panic!("Read {result:?}, but an `AleoID` reads {oracle:?}"),
        }
        accepted
    }

    /// Checks that `FromStr` and human-readable `Deserialize` treat the string as an `AleoID` does.
    /// Returns `true` if they read a field.
    fn from_str_matches_aleo_id(string: &str) -> bool {
        let accepted = same_outcome(BlockID::from_str(string), LegacyBlockID::from_str(string));

        let json = serde_json::to_string(string).unwrap();
        let serde = (serde_json::from_str::<BlockID>(&json), serde_json::from_str::<LegacyBlockID>(&json));
        assert_eq!(same_outcome(serde.0, serde.1), accepted);
        accepted
    }

    /// Checks that a legacy ID has the bytes, string, JSON and bincode of the `AleoID` with the same field.
    fn check_legacy_matches_aleo_id<const PREFIX: u16>(field: F) -> Result<()> {
        let id = ChainID::<F, PREFIX>::from_legacy_field(field);
        let oracle = AleoID::<F, PREFIX>::from(field);
        assert_eq!(id.to_legacy_field()?, field);

        // Bytes.
        let bytes = id.to_bytes_le()?;
        assert_eq!(bytes, oracle.to_bytes_le()?);
        assert_eq!(bytes.len(), 32);
        assert_eq!(ChainID::<F, PREFIX>::from_bytes_le(&bytes)?, id);
        assert_eq!(ChainID::<F, PREFIX>::read_le_any_form(&bytes[..])?, id);

        // String.
        let string = id.to_string();
        assert_eq!(string, oracle.to_string());
        assert_eq!(string.len(), 61);
        assert_eq!(ChainID::<F, PREFIX>::from_str(&string)?, id);
        assert_eq!(ChainID::<F, PREFIX>::from_str_any_form(&string)?, id);
        assert_eq!(format!("{id:?}"), format!("{oracle:?}"));

        // JSON.
        let json = serde_json::to_string(&id)?;
        assert_eq!(json, serde_json::to_string(&oracle)?);
        assert_eq!(serde_json::from_str::<ChainID<F, PREFIX>>(&json)?, id);

        // Bincode.
        let bincode = bincode::serialize(&id)?;
        assert_eq!(bincode, bincode::serialize(&oracle)?);
        assert_eq!(bincode, bytes);
        assert_eq!(bincode::deserialize::<ChainID<F, PREFIX>>(&bincode)?, id);
        Ok(())
    }

    #[test]
    fn test_field_size() {
        assert_eq!(F::size_in_bytes(), LEGACY_FORM_SIZE_IN_BYTES);
        assert_eq!(Field::<TestnetV0>::size_in_bytes(), LEGACY_FORM_SIZE_IN_BYTES);
        assert_eq!(BlockID::legacy_size_in_bytes(), LegacyBlockID::size_in_bytes());
        // The top byte of the largest field element is below the marker.
        assert!((-F::one()).to_bytes_le().unwrap()[MARKER_INDEX] < DIGEST_MARKER);
    }

    #[test]
    fn test_prefix() {
        assert_eq!(BlockID::prefix(), LegacyBlockID::prefix());
        assert_eq!(TransactionID::prefix(), LegacyTransactionID::prefix());
    }

    #[test]
    fn test_default_is_legacy_zero() -> Result<()> {
        assert_eq!(BlockID::default(), BlockID::from_legacy_field(F::zero()));
        assert_eq!(BlockID::default().to_bytes_le()?, LegacyBlockID::default().to_bytes_le()?);
        assert_eq!(BlockID::default().to_string(), LegacyBlockID::default().to_string());
        Ok(())
    }

    #[test]
    fn test_uniform_is_legacy() {
        let mut rng = TestRng::default();
        for _ in 0..ITERATIONS {
            let id: BlockID = Uniform::rand(&mut rng);
            assert!(matches!(id, ChainID::Legacy(..)));
        }
        // The same random stream gives the same field as for an `AleoID`.
        let id: BlockID = Uniform::rand(&mut TestRng::fixed(7));
        let oracle: LegacyBlockID = Uniform::rand(&mut TestRng::fixed(7));
        assert_eq!(id.to_legacy_field().unwrap(), *oracle);
    }

    #[test]
    fn test_legacy_matches_aleo_id() -> Result<()> {
        let mut rng = TestRng::default();
        for field in [F::zero(), F::one(), -F::one()] {
            check_legacy_matches_aleo_id::<{ hrp2!("ab") }>(field)?;
            check_legacy_matches_aleo_id::<{ hrp2!("at") }>(field)?;
        }
        for _ in 0..ITERATIONS {
            check_legacy_matches_aleo_id::<{ hrp2!("ab") }>(Uniform::rand(&mut rng))?;
            check_legacy_matches_aleo_id::<{ hrp2!("at") }>(Uniform::rand(&mut rng))?;
        }
        Ok(())
    }

    #[test]
    fn test_from_bytes_matches_aleo_id() {
        let mut rng = TestRng::default();

        // Random fields, with more bytes after them.
        for _ in 0..ITERATIONS {
            let mut bytes = F::rand(&mut rng).to_bytes_le().unwrap();
            bytes.extend(sample_digest(&mut rng));
            assert!(from_bytes_matches_aleo_id(&bytes));
            assert!(from_bytes_matches_aleo_id(&bytes[..32]));
        }

        // Every value of byte 31, with the other bytes fixed. The buffer is as long as the byte form of a digest.
        for _ in 0..10 {
            let mut bytes = F::rand(&mut rng).to_bytes_le().unwrap();
            bytes.extend(sample_digest(&mut rng).iter().take(33));
            assert_eq!(bytes.len(), 65);

            let mut num_accepted = 0;
            for top in 0..=u8::MAX {
                bytes[31] = top;
                let accepted = from_bytes_matches_aleo_id(&bytes);
                assert_eq!(from_bytes_matches_aleo_id(&bytes[..32]), accepted);
                num_accepted += usize::from(accepted);
                // The marker of a digest is rejected.
                assert!(top != DIGEST_MARKER || !accepted);
            }
            // The top byte of the modulus is `0x12`.
            assert!((0x12..=0x13).contains(&num_accepted), "Accepted {num_accepted} values of byte 31");
        }

        // Values that are not canonical field elements.
        let mut all_ones_below_marker = [0xFFu8; 32];
        all_ones_below_marker[31] = 0xFE;
        for bytes in [modulus_bytes(), vec![0xFFu8; 32], all_ones_below_marker.to_vec()] {
            assert!(!from_bytes_matches_aleo_id(&bytes));
        }

        // Inputs that stop early.
        let bytes = F::rand(&mut rng).to_bytes_le().unwrap();
        for length in 0..bytes.len() {
            assert!(!from_bytes_matches_aleo_id(&bytes[..length]));
        }
    }

    #[test]
    fn test_from_str_matches_aleo_id() {
        let mut rng = TestRng::default();

        let field: F = Uniform::rand(&mut rng);
        let bytes = field.to_bytes_le().unwrap();
        let digest = sample_digest(&mut rng);
        let string = bech32m("ab", &bytes);

        // The string of a field, with any value in its 4 unused bits.
        assert!(from_str_matches_aleo_id(&string));
        for padding in 1..16 {
            let padded = bech32m_with_padding("ab", &bytes, padding);
            assert_eq!(padded.len(), 61);
            assert_ne!(padded, string);
            assert!(from_str_matches_aleo_id(&padded));
        }

        // Data of every size from 0 to 80 bytes. The top bits are clear, so that 32 bytes are a canonical field.
        let random: Vec<u8> = (0..80).map(|_| rng.random()).collect();
        for size in 0..=random.len() {
            let mut data = random[..size].to_vec();
            if let Some(top) = data.get_mut(31) {
                *top &= 0x0F;
            }
            assert_eq!(from_str_matches_aleo_id(&bech32m("ab", &data)), size == 32, "For {size} bytes of data");
        }

        // The strings of a digest.
        let digest_id = BlockID::from_digest(digest);
        assert_eq!(digest_id.to_string().len(), 112);
        assert!(!from_str_matches_aleo_id(&digest_id.to_string()));
        assert!(!from_str_matches_aleo_id(&bech32m("ab", &digest_id.to_bytes_le().unwrap())));
        assert!(!from_str_matches_aleo_id(&bech32m("ab", &digest_id.to_bytes_le().unwrap()[..32])));

        // Values that are not canonical field elements.
        assert!(!from_str_matches_aleo_id(&bech32m("ab", &modulus_bytes())));
        assert!(!from_str_matches_aleo_id(&bech32m("ab", &[0xFFu8; 32])));

        // Other prefixes, in strings of the legacy length and of the digest length.
        assert!(!from_str_matches_aleo_id(&bech32m("at", &bytes)));
        assert!(!from_str_matches_aleo_id(&bech32m("at", &digest)));
        for (size, length) in [(33, 61), (65, 112)] {
            let short_prefix = bech32m("a", &vec![0u8; size]);
            assert_eq!(short_prefix.len(), length);
            assert!(!from_str_matches_aleo_id(&short_prefix));
        }

        // Malformed strings.
        let mut wrong_checksum = string.clone().into_bytes();
        wrong_checksum[60] = if wrong_checksum[60] == b'q' { b'p' } else { b'q' };
        let mixed_case = string.replacen("ab", "Ab", 1);
        assert_ne!(mixed_case, string);
        for malformed in [
            String::new(),
            string[..60].to_string(),
            format!("{string}q"),
            format!(" {}", &string[1..]),
            string.replacen('1', "2", 1),
            String::from_utf8(wrong_checksum).unwrap(),
            mixed_case,
            "é".repeat(30) + "q",
        ] {
            assert!(!from_str_matches_aleo_id(&malformed), "Accepted '{malformed}'");
        }
        // An uppercase string gets the same outcome, whatever that is.
        from_str_matches_aleo_id(&string.to_ascii_uppercase());
    }

    #[test]
    fn test_digest_round_trip() -> Result<()> {
        let mut rng = TestRng::default();
        let mut digests = vec![[0u8; 64], [0xFFu8; 64]];
        digests.extend((0..ITERATIONS).map(|_| sample_digest(&mut rng)));

        for digest in digests {
            let id = TransactionID::from_digest(digest);
            assert_eq!(id, ChainID::Digest(digest));
            assert!(id.to_legacy_field().is_err());

            // Bytes.
            let bytes = id.to_bytes_le()?;
            assert_eq!(bytes.len(), 65);
            assert_eq!(bytes[31], 0xFF);
            assert_eq!(bytes[..31], digest[..31]);
            assert_eq!(bytes[32..], digest[31..]);
            assert_eq!(TransactionID::read_le_any_form(&bytes[..])?, id);

            // String.
            let string = id.to_string();
            assert_eq!(string.len(), 112);
            assert!(string.starts_with("at1"));
            assert_eq!(string, bech32m("at", &digest));
            assert_eq!(TransactionID::from_str_any_form(&string)?, id);
            assert_eq!(BlockID::from_digest(digest).to_string(), bech32m("ab", &digest));

            // JSON.
            let json = serde_json::to_string(&id)?;
            assert_eq!(json, format!("\"{string}\""));
            assert_eq!(TransactionID::from_str_any_form(&serde_json::from_str::<String>(&json)?)?, id);

            // Bincode.
            let bincode = bincode::serialize(&id)?;
            assert_eq!(bincode, bytes);
            assert_eq!(TransactionID::read_le_any_form(&bincode[..])?, id);
        }
        Ok(())
    }

    #[test]
    fn test_standard_readers_reject_digest() -> Result<()> {
        let mut rng = TestRng::default();
        let mut digests = vec![[0u8; 64], [0xFFu8; 64]];
        digests.extend((0..ITERATIONS).map(|_| sample_digest(&mut rng)));

        for digest in digests {
            let id = TransactionID::from_digest(digest);

            // Bytes. The reader takes the first 32 bytes, and no byte of the rest of the digest.
            let bytes = id.to_bytes_le()?;
            let mut reader = &bytes[..];
            assert!(TransactionID::read_le(&mut reader).is_err());
            assert_eq!(reader, &bytes[32..]);
            let mut reader = &bytes[..];
            assert!(TransactionID::read_le_unchecked(&mut reader).is_err());
            assert_eq!(reader, &bytes[32..]);
            assert!(TransactionID::from_bytes_le(&bytes).is_err());
            assert!(TransactionID::from_bytes_le(&bytes[..32]).is_err());

            // String.
            let string = id.to_string();
            assert!(TransactionID::from_str(&string).is_err());

            // JSON.
            let json = serde_json::to_string(&id)?;
            assert!(serde_json::from_str::<TransactionID>(&json).is_err());

            // Bincode.
            let bincode = bincode::serialize(&id)?;
            assert!(bincode::deserialize::<TransactionID>(&bincode).is_err());
            assert!(bincode::deserialize::<TransactionID>(&bincode[..32]).is_err());
            assert!(bincode::deserialize::<(TransactionID, u8)>(&bincode::serialize(&(id, 0u8))?).is_err());
            assert!(bincode::deserialize::<Vec<TransactionID>>(&bincode::serialize(&vec![id])?).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_debug_of_digest() {
        let mut rng = TestRng::default();
        let id = BlockID::from_digest(sample_digest(&mut rng));
        assert_eq!(format!("{id:?}"), id.to_string());
    }

    #[test]
    fn test_read_le_any_form_rejects_non_canonical_field() {
        assert!(BlockID::read_le_any_form(&modulus_bytes()[..]).is_err());

        // All bits set, except in the marker byte.
        let mut bytes = [0xFFu8; 32];
        bytes[31] = 0xFE;
        assert!(BlockID::read_le_any_form(&bytes[..]).is_err());
    }

    #[test]
    fn test_read_le_any_form_rejects_truncated_forms() {
        let mut rng = TestRng::default();

        let legacy = BlockID::from_legacy_field(Uniform::rand(&mut rng)).to_bytes_le().unwrap();
        for length in 0..legacy.len() {
            assert!(BlockID::read_le_any_form(&legacy[..length]).is_err());
        }

        let digest = BlockID::from_digest(sample_digest(&mut rng)).to_bytes_le().unwrap();
        for length in 0..digest.len() {
            assert!(BlockID::read_le_any_form(&digest[..length]).is_err());
        }
    }

    #[test]
    fn test_read_le_any_form_selects_the_form_by_byte_31() {
        let mut rng = TestRng::default();

        for _ in 0..10 {
            let field: F = Uniform::rand(&mut rng);
            let mut bytes = field.to_bytes_le().unwrap();
            bytes.extend(sample_digest(&mut rng).iter().take(33));
            assert_eq!(bytes.len(), 65);

            for top in 0..=u8::MAX {
                bytes[31] = top;
                let oracle = LegacyBlockID::from_bytes_le(&bytes[..32]);
                let mut reader = &bytes[..];
                match (top, BlockID::read_le_any_form(&mut reader)) {
                    // The marker selects the digest form, which takes all 65 bytes.
                    (0xFF, Ok(ChainID::Digest(digest))) => {
                        assert!(oracle.is_err());
                        assert_eq!(digest[..31], bytes[..31]);
                        assert_eq!(digest[31..], bytes[32..]);
                        assert!(reader.is_empty());
                    }
                    // Any other byte selects the legacy form, which takes the first 32 bytes.
                    (_, Ok(ChainID::Legacy(field))) => {
                        assert_ne!(top, 0xFF);
                        assert_eq!(field, *oracle.unwrap());
                        assert_eq!(reader.len(), 33);
                    }
                    (_, Err(_)) => {
                        assert_ne!(top, 0xFF);
                        assert!(oracle.is_err());
                    }
                    (top, Ok(id)) => panic!("Byte 31 is {top}, but the ID is {id:?}"),
                }
                // The legacy form alone is a digest form that stops early.
                if top == 0xFF {
                    assert!(BlockID::read_le_any_form(&bytes[..32]).is_err());
                }
            }
        }
    }

    #[test]
    fn test_read_back_to_back() -> Result<()> {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            let legacy = BlockID::from_legacy_field(Uniform::rand(&mut rng));
            let digest = BlockID::from_digest(sample_digest(&mut rng));

            for (first, second) in [(legacy, digest), (digest, legacy), (legacy, legacy), (digest, digest)] {
                let mut buffer = first.to_bytes_le()?;
                second.write_le(&mut buffer)?;
                // A trailing byte shows that the second read stops at the right place.
                buffer.push(0xA5);

                let mut reader = &buffer[..];
                assert_eq!(BlockID::read_le_any_form(&mut reader)?, first);
                assert_eq!(reader.len(), second.to_bytes_le()?.len() + 1);
                assert_eq!(BlockID::read_le_any_form(&mut reader)?, second);
                assert_eq!(reader, [0xA5]);

                // Bincode writes the same bytes.
                let bincode = bincode::serialize(&(first, second, 0xA5u8))?;
                assert_eq!(bincode, buffer);

                // The standard readers read two legacy IDs, and reject a pair that has a digest.
                let mut reader = &buffer[..];
                let pair = BlockID::read_le(&mut reader).and_then(|first| Ok((first, BlockID::read_le(&mut reader)?)));
                match (first, second) == (legacy, legacy) {
                    true => {
                        assert_eq!(pair?, (first, second));
                        assert_eq!(reader, [0xA5]);
                        assert_eq!(bincode::deserialize::<(BlockID, BlockID, u8)>(&bincode)?, (first, second, 0xA5));
                    }
                    false => {
                        assert!(pair.is_err());
                        assert!(bincode::deserialize::<(BlockID, BlockID, u8)>(&bincode).is_err());
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_from_str_any_form_rejects_wrong_prefix() {
        let mut rng = TestRng::default();
        let field: F = Uniform::rand(&mut rng);
        let digest = sample_digest(&mut rng);

        // The other ID's prefix.
        assert!(BlockID::from_str_any_form(&TransactionID::from_legacy_field(field).to_string()).is_err());
        assert!(BlockID::from_str_any_form(&TransactionID::from_digest(digest).to_string()).is_err());
        assert!(TransactionID::from_str_any_form(&BlockID::from_legacy_field(field).to_string()).is_err());
        assert!(TransactionID::from_str_any_form(&BlockID::from_digest(digest).to_string()).is_err());

        // A shorter prefix, in a string of an accepted length.
        for (size, length) in [(33, 61), (65, 112)] {
            let string = bech32m("a", &vec![0u8; size]);
            assert_eq!(string.len(), length);
            assert!(BlockID::from_str_any_form(&string).is_err());
        }
    }

    #[test]
    fn test_from_str_any_form_rejects_wrong_lengths() {
        let mut rng = TestRng::default();
        let bytes: Vec<u8> = (0..80).map(|_| rng.random()).collect();

        for size in 0..=bytes.len() {
            // Clear the top bits, so that a 32-byte prefix is a canonical field element.
            let mut data = bytes[..size].to_vec();
            if let Some(top) = data.get_mut(31) {
                *top &= 0x0F;
            }
            let string = bech32m("ab", &data);
            match size {
                32 => assert!(matches!(BlockID::from_str_any_form(&string), Ok(ChainID::Legacy(..)))),
                64 => assert!(matches!(BlockID::from_str_any_form(&string), Ok(ChainID::Digest(..)))),
                _ => assert!(BlockID::from_str_any_form(&string).is_err(), "Accepted {size} bytes of data"),
            }
        }

        // A string that stops early, and a string with an extra character.
        for string in [
            BlockID::from_legacy_field(Uniform::rand(&mut rng)).to_string(),
            BlockID::from_digest(sample_digest(&mut rng)).to_string(),
        ] {
            assert!(BlockID::from_str_any_form(&string[..string.len() - 1]).is_err());
            assert!(BlockID::from_str_any_form(&format!("{string}q")).is_err());
            assert!(BlockID::from_str_any_form("").is_err());
        }
    }

    #[test]
    fn test_from_str_any_form_rejects_non_canonical_field() {
        let mut rng = TestRng::default();

        // The modulus.
        let string = bech32m("ab", &modulus_bytes());
        assert_eq!(string.len(), 61);
        assert!(BlockID::from_str_any_form(&string).is_err());

        // The first 32 bytes of the byte form of a digest.
        let bytes = BlockID::from_digest(sample_digest(&mut rng)).to_bytes_le().unwrap();
        let string = bech32m("ab", &bytes[..32]);
        assert_eq!(string.len(), 61);
        assert!(BlockID::from_str_any_form(&string).is_err());

        // The whole byte form of a digest is not a string form.
        assert!(BlockID::from_str_any_form(&bech32m("ab", &bytes)).is_err());
    }

    #[test]
    fn test_from_str_any_form_ignores_padding_bits() -> Result<()> {
        let mut rng = TestRng::default();

        // A legacy string has 4 unused bits.
        let field: F = Uniform::rand(&mut rng);
        let bytes = field.to_bytes_le()?;
        assert_eq!(bech32m_with_padding("ab", &bytes, 0), BlockID::from_legacy_field(field).to_string());
        for padding in 1..16 {
            let string = bech32m_with_padding("ab", &bytes, padding);
            assert_eq!(string.len(), 61);
            assert_eq!(BlockID::from_str_any_form(&string)?, BlockID::from_legacy_field(field));
        }

        // A digest string has 3 unused bits.
        let digest = sample_digest(&mut rng);
        assert_eq!(bech32m_with_padding("ab", &digest, 0), BlockID::from_digest(digest).to_string());
        for padding in 1..8 {
            let string = bech32m_with_padding("ab", &digest, padding);
            assert_eq!(string.len(), 112);
            assert_ne!(string, bech32m("ab", &digest));
            assert_eq!(BlockID::from_str_any_form(&string)?, BlockID::from_digest(digest));
        }
        Ok(())
    }

    #[test]
    fn test_eq_ord_hash() {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            let field_a: F = Uniform::rand(&mut rng);
            let field_b: F = Uniform::rand(&mut rng);
            let digest_a = sample_digest(&mut rng);
            let digest_b = sample_digest(&mut rng);

            let ids = [
                BlockID::from_legacy_field(field_a),
                BlockID::from_legacy_field(field_b),
                BlockID::from_digest(digest_a),
                BlockID::from_digest(digest_b),
            ];
            // The same values, made again.
            let copies = [
                BlockID::from_legacy_field(field_a),
                BlockID::from_legacy_field(field_b),
                BlockID::from_digest(digest_a),
                BlockID::from_digest(digest_b),
            ];

            for (i, a) in ids.iter().enumerate() {
                for (j, b) in copies.iter().enumerate() {
                    assert_eq!(a == b, i == j);
                    assert_eq!(a.cmp(b) == Ordering::Equal, i == j);
                    assert_eq!(a.partial_cmp(b), Some(a.cmp(b)));
                    assert_eq!(a.cmp(b), b.cmp(a).reverse());
                    if i == j {
                        assert_eq!(hash_of(a), hash_of(b));
                    }
                }
            }
            // Legacy IDs keep the order of their fields.
            assert_eq!(ids[0].cmp(&ids[1]), field_a.cmp(&field_b));
        }
    }

    #[test]
    fn test_legacy_never_equals_digest() {
        // A legacy ID and a digest whose bytes agree as far as they can.
        let legacy = BlockID::from_legacy_field(F::zero());
        let digest = BlockID::from_digest([0u8; 64]);
        assert_ne!(legacy, digest);
        assert_ne!(legacy.cmp(&digest), Ordering::Equal);
        assert_ne!(legacy.to_bytes_le().unwrap(), digest.to_bytes_le().unwrap());
        assert_ne!(legacy.to_string(), digest.to_string());
    }
}
