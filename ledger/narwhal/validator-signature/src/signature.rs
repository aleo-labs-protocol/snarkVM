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

use crate::{ActiveScheme, ValidatorSignatureScheme, read_exact_vec};
use console::prelude::*;

use core::fmt;

/// A signature on a batch ID, in the encoding of [`ActiveScheme`].
///
/// It holds the encoded bytes and decodes nothing on a read: a malformed signature is caught when
/// it is verified.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ValidatorSignature(Box<[u8]>);

impl ValidatorSignature {
    /// Returns the size of a signature, in bytes.
    pub const fn size_in_bytes() -> usize {
        ActiveScheme::SIGNATURE_SIZE
    }

    /// Wraps the encoded `bytes` of a signature.
    pub fn from_encoded(bytes: Vec<u8>) -> Result<Self> {
        ensure!(
            bytes.len() == Self::size_in_bytes(),
            "A validator signature must be {} bytes, found {}",
            Self::size_in_bytes(),
            bytes.len()
        );
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// Returns the encoded bytes of the signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl FromBytes for ValidatorSignature {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Ok(Self(read_exact_vec(reader, Self::size_in_bytes())?.into_boxed_slice()))
    }
}

impl ToBytes for ValidatorSignature {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(&self.0)
    }
}

impl FromStr for ValidatorSignature {
    type Err = Error;

    /// Parses a signature from its hex encoding.
    fn from_str(string: &str) -> Result<Self> {
        Self::from_encoded(hex::decode(string)?)
    }
}

impl Display for ValidatorSignature {
    /// Writes the signature in hex.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

impl Debug for ValidatorSignature {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ValidatorSignature({}..)", hex::encode(&self.0[..8]))
    }
}

impl Serialize for ValidatorSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => serializer.collect_str(self),
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ValidatorSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => FromStr::from_str(&String::deserialize(deserializer)?).map_err(de::Error::custom),
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "validator signature"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ValidatorSigningKey;
    use console::{network::MainnetV0, types::Field};

    type CurrentNetwork = MainnetV0;

    fn sample_signature(rng: &mut TestRng) -> ValidatorSignature {
        let signing_key = ValidatorSigningKey::from_seed(rng.random());
        signing_key.sign_batch_id(Field::<CurrentNetwork>::rand(rng), rng).unwrap()
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();
        let expected = sample_signature(rng);
        let bytes = expected.to_bytes_le().unwrap();
        assert_eq!(bytes.len(), ValidatorSignature::size_in_bytes());
        assert_eq!(expected, ValidatorSignature::read_le(&bytes[..]).unwrap());
        assert!(ValidatorSignature::read_le(&bytes[1..]).is_err());
    }

    #[test]
    fn test_string_and_serde() {
        let rng = &mut TestRng::default();
        let expected = sample_signature(rng);
        assert_eq!(expected, ValidatorSignature::from_str(&expected.to_string()).unwrap());
        let json = serde_json::to_string(&expected).unwrap();
        assert_eq!(expected, serde_json::from_str(&json).unwrap());
        let bincode = bincode::serialize(&expected).unwrap();
        assert_eq!(expected, bincode::deserialize(&bincode).unwrap());
        assert!(ValidatorSignature::from_str(&expected.to_string()[2..]).is_err());
    }
}
