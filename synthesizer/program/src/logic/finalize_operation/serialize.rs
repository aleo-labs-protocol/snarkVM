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

impl<N: Network> Serialize for FinalizeOperation<N> {
    /// Serializes the finalize operations to a JSON-string or buffer.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                // Serialize the components.
                match self {
                    Self::InitializeMapping(mapping_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 2)?;
                        operation.serialize_field("type", "initialize_mapping")?;
                        operation.serialize_field("mapping_id", mapping_id)?;
                        operation.end()
                    }
                    Self::InsertKeyValue(mapping_id, key_id, value_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 4)?;
                        operation.serialize_field("type", "insert_key_value")?;
                        operation.serialize_field("mapping_id", mapping_id)?;
                        operation.serialize_field("key_id", key_id)?;
                        operation.serialize_field("value_id", value_id)?;
                        operation.end()
                    }
                    Self::UpdateKeyValue(mapping_id, key_id, value_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 4)?;
                        operation.serialize_field("type", "update_key_value")?;
                        operation.serialize_field("mapping_id", mapping_id)?;
                        operation.serialize_field("key_id", key_id)?;
                        operation.serialize_field("value_id", value_id)?;
                        operation.end()
                    }
                    Self::RemoveKeyValue(mapping_id, key_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 3)?;
                        operation.serialize_field("type", "remove_key_value")?;
                        operation.serialize_field("mapping_id", mapping_id)?;
                        operation.serialize_field("key_id", key_id)?;
                        operation.end()
                    }
                    Self::ReplaceMapping(mapping_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 2)?;
                        operation.serialize_field("type", "replace_mapping")?;
                        operation.serialize_field("mapping_id", mapping_id)?;
                        operation.end()
                    }
                    Self::RemoveMapping(mapping_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 2)?;
                        operation.serialize_field("type", "remove_mapping")?;
                        operation.serialize_field("mapping_id", mapping_id)?;
                        operation.end()
                    }
                    Self::InitializeMappingDigest(mapping_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 2)?;
                        operation.serialize_field("type", "initialize_mapping")?;
                        operation.serialize_field("mapping_id", &to_hex(mapping_id))?;
                        operation.end()
                    }
                    Self::InsertKeyValueDigest(mapping_id, key_id, value_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 4)?;
                        operation.serialize_field("type", "insert_key_value")?;
                        operation.serialize_field("mapping_id", &to_hex(mapping_id))?;
                        operation.serialize_field("key_id", &to_hex(key_id))?;
                        operation.serialize_field("value_id", &to_hex(value_id))?;
                        operation.end()
                    }
                    Self::UpdateKeyValueDigest(mapping_id, key_id, value_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 4)?;
                        operation.serialize_field("type", "update_key_value")?;
                        operation.serialize_field("mapping_id", &to_hex(mapping_id))?;
                        operation.serialize_field("key_id", &to_hex(key_id))?;
                        operation.serialize_field("value_id", &to_hex(value_id))?;
                        operation.end()
                    }
                    Self::RemoveKeyValueDigest(mapping_id, key_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 3)?;
                        operation.serialize_field("type", "remove_key_value")?;
                        operation.serialize_field("mapping_id", &to_hex(mapping_id))?;
                        operation.serialize_field("key_id", &to_hex(key_id))?;
                        operation.end()
                    }
                    Self::ReplaceMappingDigest(mapping_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 2)?;
                        operation.serialize_field("type", "replace_mapping")?;
                        operation.serialize_field("mapping_id", &to_hex(mapping_id))?;
                        operation.end()
                    }
                    Self::RemoveMappingDigest(mapping_id) => {
                        let mut operation = serializer.serialize_struct("FinalizeOperation", 2)?;
                        operation.serialize_field("type", "remove_mapping")?;
                        operation.serialize_field("mapping_id", &to_hex(mapping_id))?;
                        operation.end()
                    }
                }
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for FinalizeOperation<N> {
    /// Deserializes a legacy finalize operation from a JSON-string or buffer. Rejects a digest finalize operation.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                let mut operation = serde_json::Value::deserialize(deserializer)?;
                // Recover the operation.
                let finalize_operation = match operation.get("type").and_then(|t| t.as_str()) {
                    Some("initialize_mapping") => {
                        // Deserialize the mapping ID.
                        let mapping_id = DeserializeExt::take_from_value::<D>(&mut operation, "mapping_id")?;
                        // Return the operation.
                        Self::InitializeMapping(mapping_id)
                    }
                    Some("insert_key_value") => {
                        // Deserialize the mapping ID.
                        let mapping_id = DeserializeExt::take_from_value::<D>(&mut operation, "mapping_id")?;
                        // Deserialize the key ID.
                        let key_id = DeserializeExt::take_from_value::<D>(&mut operation, "key_id")?;
                        // Deserialize the value ID.
                        let value_id = DeserializeExt::take_from_value::<D>(&mut operation, "value_id")?;
                        // Return the operation.
                        Self::InsertKeyValue(mapping_id, key_id, value_id)
                    }
                    Some("update_key_value") => {
                        // Deserialize the mapping ID.
                        let mapping_id = DeserializeExt::take_from_value::<D>(&mut operation, "mapping_id")?;
                        // Deserialize the key ID.
                        let key_id = DeserializeExt::take_from_value::<D>(&mut operation, "key_id")?;
                        // Deserialize the value ID.
                        let value_id = DeserializeExt::take_from_value::<D>(&mut operation, "value_id")?;
                        // Return the operation.
                        Self::UpdateKeyValue(mapping_id, key_id, value_id)
                    }
                    Some("remove_key_value") => {
                        // Deserialize the mapping ID.
                        let mapping_id = DeserializeExt::take_from_value::<D>(&mut operation, "mapping_id")?;
                        // Deserialize the key ID.
                        let key_id = DeserializeExt::take_from_value::<D>(&mut operation, "key_id")?;
                        // Return the operation.
                        Self::RemoveKeyValue(mapping_id, key_id)
                    }
                    Some("replace_mapping") => {
                        // Deserialize the mapping ID.
                        let mapping_id = DeserializeExt::take_from_value::<D>(&mut operation, "mapping_id")?;
                        // Return the operation.
                        Self::ReplaceMapping(mapping_id)
                    }
                    Some("remove_mapping") => {
                        // Deserialize the mapping ID.
                        let mapping_id = DeserializeExt::take_from_value::<D>(&mut operation, "mapping_id")?;
                        // Return the operation.
                        Self::RemoveMapping(mapping_id)
                    }
                    _ => return Err(de::Error::custom("Invalid finalize operation type")),
                };
                // Return the operation.
                Ok(finalize_operation)
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "finalize operations"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logic::finalize_operation::test_helpers::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    fn check_serde_json<
        T: Serialize + for<'a> Deserialize<'a> + Debug + Display + PartialEq + Eq + FromStr + ToBytes + FromBytes,
    >(
        expected: T,
    ) {
        // Serialize
        let expected_string = expected.to_string();
        let candidate_string = serde_json::to_string(&expected).unwrap();
        let candidate = serde_json::from_str::<T>(&candidate_string).unwrap();
        assert_eq!(expected, candidate);
        assert_eq!(expected_string, candidate_string);
        assert_eq!(expected_string, candidate.to_string());

        // Deserialize
        assert_eq!(expected, T::from_str(&expected_string).unwrap_or_else(|_| panic!("FromStr: {expected_string}")));
        assert_eq!(expected, serde_json::from_str(&candidate_string).unwrap());
    }

    fn check_bincode<
        T: Serialize + for<'a> Deserialize<'a> + Debug + Display + PartialEq + Eq + FromStr + ToBytes + FromBytes,
    >(
        expected: T,
    ) {
        // Serialize
        let expected_bytes = expected.to_bytes_le().unwrap();
        let expected_bytes_with_size_encoding = bincode::serialize(&expected).unwrap();
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, T::read_le(&expected_bytes[..]).unwrap());
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..]).unwrap());
    }

    #[test]
    fn test_serde_json() {
        for finalize in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            check_serde_json(finalize);
        }
    }

    #[test]
    fn test_bincode() {
        for finalize in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            check_bincode(finalize);
        }
    }

    /// The JSON-string of the digest `UpdateKeyValue` operation whose mapping ID, key ID and value ID are
    /// `digest_id_pattern` of 10, 20 and 30.
    const PINNED_DIGEST_UPDATE_KEY_VALUE_JSON: &str = concat!(
        r#"{"type":"update_key_value","#,
        r#""mapping_id":"0a0d101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d707376797c7f8285888b8e9194979a9da0a3a6a9acafb2b5b8bbbec1c4c7","#,
        r#""key_id":"14171a1d202326292c2f3235383b3e4144474a4d505356595c5f6265686b6e7174777a7d808386898c8f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1","#,
        r#""value_id":"1e2124272a2d303336393c3f4245484b4e5154575a5d606366696c6f7275787b7e8184878a8d909396999c9fa2a5a8abaeb1b4b7babdc0c3c6c9cccfd2d5d8db"}"#,
    );

    /// Returns the legacy and the digest finalize operation of each variant, in the order of the variants.
    fn mirrored_finalize_operations() -> Vec<(FinalizeOperation<CurrentNetwork>, FinalizeOperation<CurrentNetwork>)> {
        let field = |i: u64| Field::<CurrentNetwork>::from_u64(i);
        let legacy = legacy_finalize_operations(field(1), field(2), field(3));
        let digest = digest_finalize_operations(digest_id_pattern(10), digest_id_pattern(20), digest_id_pattern(30));
        legacy.into_iter().zip_eq(digest).collect()
    }

    #[test]
    fn test_pinned_digest_json() -> Result<()> {
        let operation = FinalizeOperation::<CurrentNetwork>::UpdateKeyValueDigest(
            digest_id_pattern(10),
            digest_id_pattern(20),
            digest_id_pattern(30),
        );
        assert_eq!(operation.to_string(), PINNED_DIGEST_UPDATE_KEY_VALUE_JSON);
        assert_eq!(serde_json::to_string(&operation)?, PINNED_DIGEST_UPDATE_KEY_VALUE_JSON);
        assert_eq!(format!("{operation:?}"), PINNED_DIGEST_UPDATE_KEY_VALUE_JSON);
        assert_eq!(operation, FinalizeOperation::from_str_any_form(PINNED_DIGEST_UPDATE_KEY_VALUE_JSON)?);
        Ok(())
    }

    #[test]
    fn test_digest_json_mirrors_legacy_json() -> Result<()> {
        let hex = |digest_id: [u8; 64]| digest_id.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let digest_ids = [("mapping_id", 10), ("key_id", 20), ("value_id", 30)];

        for ((legacy, digest), num_ids) in mirrored_finalize_operations().into_iter().zip_eq(NUM_IDS) {
            let legacy = serde_json::to_value(legacy)?;
            let digest = serde_json::to_value(digest)?;
            let (legacy, digest) = (legacy.as_object().unwrap(), digest.as_object().unwrap());

            // The digest form has the same type and the same fields in the same order. Each ID is lowercase hex.
            assert_eq!(digest["type"], legacy["type"]);
            assert_eq!(digest.keys().collect::<Vec<_>>(), legacy.keys().collect::<Vec<_>>());
            assert_eq!(digest.len(), 1 + num_ids);
            for (name, start) in &digest_ids[..num_ids] {
                assert_eq!(digest[*name], hex(digest_id_pattern(*start)));
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_serde_json() -> Result<()> {
        for expected in sample_digest_finalize_operations() {
            let expected_string = expected.to_string();
            assert_eq!(expected_string, serde_json::to_string(&expected)?);
            // The any-form reader reads the operation.
            assert_eq!(expected, FinalizeOperation::from_str_any_form(&expected_string)?);
            // The standard readers reject the operation.
            assert!(FinalizeOperation::<CurrentNetwork>::from_str(&expected_string).is_err());
            assert!(serde_json::from_str::<FinalizeOperation<CurrentNetwork>>(&expected_string).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_digest_bincode() -> Result<()> {
        for expected in sample_digest_finalize_operations() {
            // The buffer form is the bytes after their size.
            let expected_bytes = expected.to_bytes_le()?;
            let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
            assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);
            // The standard reader rejects the operation.
            assert!(
                bincode::deserialize::<FinalizeOperation<CurrentNetwork>>(&expected_bytes_with_size_encoding).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn test_from_str_any_form_reads_legacy_as_from_str() -> Result<()> {
        let outcome = |result: Result<FinalizeOperation<CurrentNetwork>>| result.map_err(|error| error.to_string());

        for expected in crate::logic::finalize_operation::test_helpers::sample_finalize_operations() {
            let string = expected.to_string();
            assert_eq!(expected, FinalizeOperation::from_str_any_form(&string)?);

            // Both readers give the same result for a JSON-string without one of the fields.
            let json = serde_json::from_str::<serde_json::Value>(&string)?;
            for field in json.as_object().unwrap().keys() {
                let mut json = json.clone();
                json.as_object_mut().unwrap().remove(field);
                let string = json.to_string();
                let standard = outcome(FinalizeOperation::from_str(&string));
                assert!(standard.is_err(), "{string}");
                assert_eq!(standard, outcome(FinalizeOperation::from_str_any_form(&string)), "{string}");
            }
        }
        for string in
            ["", "{}", "[]", r#"{"type":"initialize_mapping"}"#, r#"{"type":"unknown","mapping_id":"1field"}"#]
        {
            let standard = outcome(FinalizeOperation::from_str(string));
            assert!(standard.is_err(), "{string}");
            assert_eq!(standard, outcome(FinalizeOperation::from_str_any_form(string)), "{string}");
        }
        Ok(())
    }

    #[test]
    fn test_from_str_any_form_rejects_malformed_digest_operations() -> Result<()> {
        for (legacy, digest) in mirrored_finalize_operations() {
            let (legacy, digest) = (serde_json::to_value(legacy)?, serde_json::to_value(digest)?);
            let fields = digest.as_object().unwrap().keys().filter(|field| *field != "type").collect::<Vec<_>>();

            let rejects = |json: &serde_json::Value| {
                let string = json.to_string();
                assert!(FinalizeOperation::<CurrentNetwork>::from_str_any_form(&string).is_err(), "{string}");
                assert!(FinalizeOperation::<CurrentNetwork>::from_str(&string).is_err(), "{string}");
            };

            for field in &fields {
                let hex = digest[*field].as_str().unwrap();

                // A digest operation without one of its IDs.
                let mut json = digest.clone();
                json.as_object_mut().unwrap().remove(*field);
                rejects(&json);

                // An ID that is not 64 bytes of lowercase hex.
                for invalid in [
                    hex.to_uppercase(),
                    hex[2..].to_string(),
                    format!("{hex}00"),
                    format!("0x{}", &hex[2..]),
                    format!("{}g", &hex[1..]),
                    String::new(),
                ] {
                    let mut json = digest.clone();
                    json[*field] = serde_json::Value::String(invalid);
                    rejects(&json);
                }
                let mut json = digest.clone();
                json[*field] = serde_json::Value::Null;
                rejects(&json);

                // An operation that holds legacy IDs and digest IDs.
                if fields.len() > 1 {
                    let mut json = digest.clone();
                    json[*field] = legacy[*field].clone();
                    rejects(&json);
                    let mut json = legacy.clone();
                    json[*field] = digest[*field].clone();
                    rejects(&json);
                }
            }

            // A digest operation with an unknown type, or without a type.
            let mut json = digest.clone();
            json["type"] = serde_json::Value::String("unknown".to_string());
            rejects(&json);
            json.as_object_mut().unwrap().remove("type");
            rejects(&json);
        }
        Ok(())
    }
}
