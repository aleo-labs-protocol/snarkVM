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

impl<N: Network> FromStr for Header<N> {
    type Err = Error;

    /// Initializes a version 1 header from a JSON-string. Rejects a version 2 header.
    fn from_str(header: &str) -> Result<Self, Self::Err> {
        Ok(serde_json::from_str(header)?)
    }
}

impl<N: Network> Header<N> {
    /// Initializes a version 1 or a version 2 header from a JSON-string.
    ///
    /// `FromStr::from_str` rejects a version 2 header. Call this reader only where a version 2 header is
    /// valid, because it accepts strings that `FromStr::from_str` rejects.
    pub fn from_str_any_version(header: &str) -> Result<Self> {
        let mut header = serde_json::from_str::<serde_json::Value>(header)?;
        // A digest as the transactions root selects version 2. `Deserialize` rejects such a header, because
        // the hex string of a digest is not the string of a field element.
        if get_hex::<DIGEST_ROOT_SIZE_IN_BYTES>(&header, "transactions_root").is_err() {
            return Ok(serde_json::from_value(header)?);
        }
        Self::from_digest_roots(
            DeserializeExt::take_from_value::<serde_json::Value>(&mut header, "previous_state_root")?,
            get_hex(&header, "transactions_root")?,
            get_hex(&header, "finalize_root")?,
            get_hex(&header, "ratifications_root")?,
            get_hex(&header, "solutions_root")?,
            get_hex(&header, "subdag_root")?,
            get_hex(&header, "commitments_root")?,
            DeserializeExt::take_from_value::<serde_json::Value>(&mut header, "metadata")?,
        )
    }
}

/// Returns the given field of the JSON object as `SIZE` bytes, if it is a string of lowercase hex.
fn get_hex<const SIZE: usize>(value: &serde_json::Value, field: &str) -> Result<[u8; SIZE]> {
    let Some(string) = value.get(field) else { bail!("The \"{field}\" field is missing") };
    match string.as_str().and_then(from_hex) {
        Some(bytes) => Ok(bytes),
        None => bail!("The \"{field}\" field is not {SIZE} bytes of lowercase hex"),
    }
}

impl<N: Network> Debug for HeaderRoot<N> {
    /// Prints the root as a field element, or as lowercase hex.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for HeaderRoot<N> {
    /// Displays the root as a field element, or as lowercase hex.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Self::Legacy(field) => Display::fmt(field, f),
            Self::Digest(digest) => f.write_str(&to_hex(digest)),
        }
    }
}

impl<N: Network> Debug for Header<N> {
    /// Prints the header as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for Header<N> {
    /// Displays the header as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", serde_json::to_string(self).map_err::<fmt::Error, _>(ser::Error::custom)?)
    }
}
