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

impl<N: Network> FromStr for FinalizeOperation<N> {
    type Err = Error;

    /// Initializes a legacy finalize operation from a JSON-string. Rejects a digest finalize operation.
    fn from_str(status: &str) -> Result<Self, Self::Err> {
        Ok(serde_json::from_str(status)?)
    }
}

impl<N: Network> FinalizeOperation<N> {
    /// Initializes a legacy or a digest finalize operation from a JSON-string.
    ///
    /// `FromStr::from_str` rejects a digest finalize operation. Call this reader only where a digest finalize
    /// operation is valid, because it accepts strings that `FromStr::from_str` rejects.
    pub fn from_str_any_form(operation: &str) -> Result<Self> {
        let operation = serde_json::from_str::<serde_json::Value>(operation)?;
        // A digest as the mapping ID selects the digest form. `Deserialize` rejects such an operation, because
        // the hex string of a digest is not the string of a field element.
        if get_hex(&operation, "mapping_id").is_err() {
            return Ok(serde_json::from_value(operation)?);
        }
        match operation.get("type").and_then(|t| t.as_str()) {
            Some("initialize_mapping") => Ok(Self::InitializeMappingDigest(get_hex(&operation, "mapping_id")?)),
            Some("insert_key_value") => Ok(Self::InsertKeyValueDigest(
                get_hex(&operation, "mapping_id")?,
                get_hex(&operation, "key_id")?,
                get_hex(&operation, "value_id")?,
            )),
            Some("update_key_value") => Ok(Self::UpdateKeyValueDigest(
                get_hex(&operation, "mapping_id")?,
                get_hex(&operation, "key_id")?,
                get_hex(&operation, "value_id")?,
            )),
            Some("remove_key_value") => {
                Ok(Self::RemoveKeyValueDigest(get_hex(&operation, "mapping_id")?, get_hex(&operation, "key_id")?))
            }
            Some("replace_mapping") => Ok(Self::ReplaceMappingDigest(get_hex(&operation, "mapping_id")?)),
            Some("remove_mapping") => Ok(Self::RemoveMappingDigest(get_hex(&operation, "mapping_id")?)),
            _ => bail!("Invalid finalize operation type"),
        }
    }
}

/// Returns the given field of the JSON object as a digest ID, if it is a string of lowercase hex.
fn get_hex(value: &serde_json::Value, field: &str) -> Result<[u8; 64]> {
    let Some(string) = value.get(field) else { bail!("The \"{field}\" field is missing") };
    match string.as_str().and_then(from_hex) {
        Some(bytes) => Ok(bytes),
        None => bail!("The \"{field}\" field is not 64 bytes of lowercase hex"),
    }
}

impl<N: Network> Debug for FinalizeOperation<N> {
    /// Prints the finalize operation as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for FinalizeOperation<N> {
    /// Displays the finalize operation as a JSON-string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", serde_json::to_string(self).map_err::<fmt::Error, _>(ser::Error::custom)?)
    }
}
