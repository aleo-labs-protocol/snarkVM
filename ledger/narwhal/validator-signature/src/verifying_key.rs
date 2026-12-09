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

/// The verifying key of a validator, in the encoding of [`ActiveScheme`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ValidatorVerifyingKey(Box<[u8]>);

impl ValidatorVerifyingKey {
    /// Returns the size of a verifying key, in bytes.
    pub const fn size_in_bytes() -> usize {
        ActiveScheme::VERIFYING_KEY_SIZE
    }

    /// Wraps the encoded `bytes` of a verifying key.
    pub fn from_encoded(bytes: Vec<u8>) -> Result<Self> {
        ensure!(
            bytes.len() == Self::size_in_bytes(),
            "A validator verifying key must be {} bytes, found {}",
            Self::size_in_bytes(),
            bytes.len()
        );
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// Returns the encoded bytes of the verifying key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl FromBytes for ValidatorVerifyingKey {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Ok(Self(read_exact_vec(reader, Self::size_in_bytes())?.into_boxed_slice()))
    }
}

impl ToBytes for ValidatorVerifyingKey {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(&self.0)
    }
}

impl FromStr for ValidatorVerifyingKey {
    type Err = Error;

    /// Parses a verifying key from its hex encoding.
    fn from_str(string: &str) -> Result<Self> {
        Self::from_encoded(hex::decode(string)?)
    }
}

impl Display for ValidatorVerifyingKey {
    /// Writes the verifying key in hex.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

impl Debug for ValidatorVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ValidatorVerifyingKey({}..)", hex::encode(&self.0[..8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ValidatorSigningKey;

    #[test]
    fn test_bytes_and_string() {
        let expected = ValidatorSigningKey::from_seed([3; 32]).verifying_key().clone();
        let bytes = expected.to_bytes_le().unwrap();
        assert_eq!(bytes.len(), ValidatorVerifyingKey::size_in_bytes());
        assert_eq!(expected, ValidatorVerifyingKey::read_le(&bytes[..]).unwrap());
        assert_eq!(expected, ValidatorVerifyingKey::from_str(&expected.to_string()).unwrap());
        assert!(ValidatorVerifyingKey::from_encoded(bytes[1..].to_vec()).is_err());
    }
}
