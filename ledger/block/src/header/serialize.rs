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

impl<N: Network> Serialize for Header<N> {
    /// Serializes the header to a JSON-string or buffer.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => match &self.roots {
                HeaderRoots::V1 {
                    transactions_root,
                    finalize_root,
                    ratifications_root,
                    solutions_root,
                    subdag_root,
                } => {
                    let mut header = serializer.serialize_struct("Header", 7)?;
                    header.serialize_field("previous_state_root", &self.previous_state_root)?;
                    header.serialize_field("transactions_root", transactions_root)?;
                    header.serialize_field("finalize_root", finalize_root)?;
                    header.serialize_field("ratifications_root", ratifications_root)?;
                    header.serialize_field("solutions_root", solutions_root)?;
                    header.serialize_field("subdag_root", subdag_root)?;
                    header.serialize_field("metadata", &self.metadata)?;
                    header.end()
                }
                HeaderRoots::V2 {
                    transactions_root,
                    finalize_root,
                    ratifications_root,
                    solutions_root,
                    subdag_root,
                    commitments_root,
                } => {
                    let mut header = serializer.serialize_struct("Header", 8)?;
                    header.serialize_field("previous_state_root", &self.previous_state_root)?;
                    header.serialize_field("transactions_root", &to_hex(transactions_root))?;
                    header.serialize_field("finalize_root", &to_hex(finalize_root))?;
                    header.serialize_field("ratifications_root", &to_hex(ratifications_root))?;
                    header.serialize_field("solutions_root", &to_hex(solutions_root))?;
                    header.serialize_field("subdag_root", &to_hex(subdag_root))?;
                    header.serialize_field("commitments_root", &to_hex(commitments_root))?;
                    header.serialize_field("metadata", &self.metadata)?;
                    header.end()
                }
            },
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Header<N> {
    /// Deserializes a version 1 header from a JSON-string or buffer. Rejects a version 2 header.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                let mut header = serde_json::Value::deserialize(deserializer)?;
                Ok(Self::from(
                    DeserializeExt::take_from_value::<D>(&mut header, "previous_state_root")?,
                    DeserializeExt::take_from_value::<D>(&mut header, "transactions_root")?,
                    DeserializeExt::take_from_value::<D>(&mut header, "finalize_root")?,
                    DeserializeExt::take_from_value::<D>(&mut header, "ratifications_root")?,
                    DeserializeExt::take_from_value::<D>(&mut header, "solutions_root")?,
                    DeserializeExt::take_from_value::<D>(&mut header, "subdag_root")?,
                    DeserializeExt::take_from_value::<D>(&mut header, "metadata")?,
                )
                .map_err(de::Error::custom)?)
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "block header"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// The names of the fields of a version 1 header, in the order of its JSON-string.
    const V1_FIELDS: [&str; 7] = [
        "previous_state_root",
        "transactions_root",
        "finalize_root",
        "ratifications_root",
        "solutions_root",
        "subdag_root",
        "metadata",
    ];

    /// The names of the fields of a version 2 header, in the order of its JSON-string.
    const V2_FIELDS: [&str; 8] = [
        "previous_state_root",
        "transactions_root",
        "finalize_root",
        "ratifications_root",
        "solutions_root",
        "subdag_root",
        "commitments_root",
        "metadata",
    ];

    /// The names of the five roots that have a field in version 1 and a digest in version 2.
    const ROOTS: [&str; 5] =
        ["transactions_root", "finalize_root", "ratifications_root", "solutions_root", "subdag_root"];

    /// Returns the JSON-string of a version 1 header, written from its parts.
    fn version_1_json(header: &Header<CurrentNetwork>) -> Result<String> {
        Ok(format!(
            r#"{{"previous_state_root":"{}","transactions_root":"{}","finalize_root":"{}","ratifications_root":"{}","solutions_root":"{}","subdag_root":"{}","metadata":{}}}"#,
            header.previous_state_root(),
            header.transactions_root().to_legacy_field()?,
            header.finalize_root().to_legacy_field()?,
            header.ratifications_root().to_legacy_field()?,
            header.solutions_root().to_legacy_field()?,
            header.subdag_root().to_legacy_field()?,
            serde_json::to_string(header.metadata())?,
        ))
    }

    /// Returns the names of the fields of the JSON object, in order.
    fn fields_of(json: &serde_json::Value) -> Vec<&str> {
        json.as_object().unwrap().keys().map(String::as_str).collect()
    }

    /// Checks that every standard reader rejects the JSON-string.
    fn check_standard_readers_reject(json: &str) {
        assert!(Header::<CurrentNetwork>::from_str(json).is_err());
        assert!(serde_json::from_str::<Header<CurrentNetwork>>(json).is_err());
        let value = serde_json::from_str::<serde_json::Value>(json).unwrap();
        assert!(serde_json::from_value::<Header<CurrentNetwork>>(value).is_err());
    }

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [crate::header::test_helpers::sample_block_header(rng)].into_iter() {
            // Serialize
            let expected_string = &expected.to_string();
            let candidate_string = serde_json::to_string(&expected)?;

            // Deserialize
            assert_eq!(expected, Header::from_str(expected_string)?);
            assert_eq!(expected, serde_json::from_str(&candidate_string)?);
        }
        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [crate::header::test_helpers::sample_block_header(rng)].into_iter() {
            // Serialize
            let expected_bytes = expected.to_bytes_le()?;
            let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
            assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

            // Deserialize
            assert_eq!(expected, Header::read_le(&expected_bytes[..])?);
            assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);
        }
        Ok(())
    }

    #[test]
    fn test_version_1_serde_json() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, sample_block_header, sample_block_header_v1};

        let rng = &mut TestRng::default();

        let mut headers = vec![sample_block_header(rng), pinned_v1_header()];
        headers.extend((0..100).map(|_| sample_block_header_v1(rng)));

        for expected in headers {
            // The JSON-string is the version 1 shape.
            let expected_string = version_1_json(&expected)?;
            assert_eq!(expected_string, expected.to_string());
            assert_eq!(expected_string, format!("{expected:?}"));
            assert_eq!(expected_string, serde_json::to_string(&expected)?);
            assert_eq!(fields_of(&serde_json::to_value(expected)?), V1_FIELDS);

            // Every reader reads the header.
            assert_eq!(expected, Header::from_str(&expected_string)?);
            assert_eq!(expected, serde_json::from_str(&expected_string)?);
            assert_eq!(expected, Header::from_str_any_version(&expected_string)?);

            // The bincode form is the bytes with their length.
            let expected_bytes = expected.to_bytes_le()?;
            let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
            assert_eq!(&280u64.to_le_bytes()[..], &expected_bytes_with_size_encoding[..8]);
            assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);
            assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);
        }
        Ok(())
    }

    #[test]
    fn test_pinned_v1_json() -> Result<()> {
        use crate::header::test_helpers::{PINNED_V1_HEADER_JSON, pinned_v1_header};

        let header = pinned_v1_header();
        assert_eq!(PINNED_V1_HEADER_JSON, header.to_string());
        assert_eq!(header, Header::from_str(PINNED_V1_HEADER_JSON)?);
        assert_eq!(header, Header::from_str_any_version(PINNED_V1_HEADER_JSON)?);
        Ok(())
    }

    #[test]
    fn test_version_2_serde_json() -> Result<()> {
        use crate::header::test_helpers::{pinned_v2_header, sample_block_header_v2};

        let rng = &mut TestRng::default();

        let mut headers = vec![pinned_v2_header()];
        headers.extend((0..100).map(|_| sample_block_header_v2(rng)));

        for expected in headers {
            // Serialize
            let expected_string = expected.to_string();
            assert_eq!(expected_string, format!("{expected:?}"));
            assert_eq!(expected_string, serde_json::to_string(&expected)?);

            // The fields are those of version 1, and the commitments root before the metadata.
            let json = serde_json::to_value(expected)?;
            assert_eq!(fields_of(&json), V2_FIELDS);
            assert_eq!(json["previous_state_root"], serde_json::to_value(expected.previous_state_root())?);
            assert_eq!(json["transactions_root"], to_hex(&expected.transactions_root().to_digest()?));
            assert_eq!(json["finalize_root"], to_hex(&expected.finalize_root().to_digest()?));
            assert_eq!(json["ratifications_root"], to_hex(&expected.ratifications_root().to_digest()?));
            assert_eq!(json["solutions_root"], to_hex(&expected.solutions_root().to_digest()?));
            assert_eq!(json["subdag_root"], to_hex(&expected.subdag_root().to_digest()?));
            assert_eq!(json["commitments_root"], to_hex(&expected.commitments_root().unwrap()));
            assert_eq!(json["metadata"], serde_json::to_value(expected.metadata())?);
            for root in ROOTS {
                assert_eq!(json[root].as_str().unwrap().len(), 128);
            }
            assert_eq!(json["commitments_root"].as_str().unwrap().len(), 128);

            // The explicit reader reads the header.
            assert_eq!(expected, Header::from_str_any_version(&expected_string)?);
        }
        Ok(())
    }

    #[test]
    fn test_pinned_v2_json() -> Result<()> {
        use crate::header::test_helpers::{PINNED_V2_HEADER_JSON, pinned_v2_header};

        let header = pinned_v2_header();
        assert_eq!(PINNED_V2_HEADER_JSON, header.to_string());
        assert_eq!(header, Header::from_str_any_version(PINNED_V2_HEADER_JSON)?);
        Ok(())
    }

    #[test]
    fn test_standard_readers_reject_version_2() -> Result<()> {
        use crate::header::test_helpers::{pinned_v2_header, sample_block_header_v2};

        let rng = &mut TestRng::default();

        let mut headers = vec![pinned_v2_header()];
        headers.extend((0..100).map(|_| sample_block_header_v2(rng)));

        for header in headers {
            // `FromStr` and `Deserialize` reject the JSON-string.
            check_standard_readers_reject(&header.to_string());

            // `Deserialize` rejects the bincode form, by the version of the header.
            let bytes_with_size_encoding = bincode::serialize(&header)?;
            assert_eq!(&bytes_with_size_encoding[8..], &header.to_bytes_le()?[..]);
            let error = bincode::deserialize::<Header<CurrentNetwork>>(&bytes_with_size_encoding[..]).unwrap_err();
            assert!(error.to_string().contains("Invalid header version"), "{error}");
        }
        Ok(())
    }

    #[test]
    fn test_mixed_forms_are_rejected() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, pinned_v2_header};

        let header_v1 = pinned_v1_header();
        let header_v2 = pinned_v2_header();
        let json_v1 = serde_json::to_value(header_v1)?;
        let json_v2 = serde_json::to_value(header_v2)?;

        // Checks that every reader rejects the JSON value.
        let check_rejected = |json: &serde_json::Value| {
            let string = json.to_string();
            check_standard_readers_reject(&string);
            assert!(Header::<CurrentNetwork>::from_str_any_version(&string).is_err(), "{string}");
        };

        // A header with a field for one root and digests for the others is rejected, and so is the opposite.
        for root in ROOTS {
            let mut json = json_v2.clone();
            json[root] = json_v1[root].clone();
            check_rejected(&json);

            let mut json = json_v1.clone();
            json[root] = json_v2[root].clone();
            check_rejected(&json);

            // The same holds if the header with one digest also has a commitments root.
            json["commitments_root"] = json_v2["commitments_root"].clone();
            check_rejected(&json);
        }

        // A header with digests and no commitments root is rejected.
        let mut json = json_v2.clone();
        json.as_object_mut().unwrap().remove("commitments_root");
        check_rejected(&json);
        json["commitments_root"] = serde_json::Value::Null;
        check_rejected(&json);

        // A header with digests is rejected if a root or the commitments root is not lowercase hex of its size.
        for (field, size) in ROOTS.into_iter().map(|root| (root, 128)).chain([("commitments_root", 128)]) {
            let hex = json_v2[field].as_str().unwrap().to_string();
            assert_eq!(hex.len(), size);
            let invalid_values = [
                serde_json::Value::String(hex[2..].to_string()),
                serde_json::Value::String(format!("{hex}00")),
                serde_json::Value::String(format!("0x{hex}")),
                serde_json::Value::String(format!("zz{}", &hex[2..])),
                serde_json::Value::String(hex.to_uppercase().replace('0', "A")),
                serde_json::Value::String(String::new()),
                serde_json::to_value(vec![0u8; size / 2])?,
                serde_json::to_value(1u8)?,
                serde_json::Value::Null,
            ];
            for invalid_value in invalid_values {
                let mut json = json_v2.clone();
                json[field] = invalid_value;
                check_rejected(&json);
            }
            // The header without the field is rejected.
            let mut json = json_v2.clone();
            json.as_object_mut().unwrap().remove(field);
            check_rejected(&json);
        }

        // A header with digests is rejected without its previous state root or its metadata.
        for field in ["previous_state_root", "metadata"] {
            let mut json = json_v2.clone();
            json.as_object_mut().unwrap().remove(field);
            check_rejected(&json);
        }

        // The control is accepted by the explicit reader only.
        check_standard_readers_reject(&json_v2.to_string());
        assert_eq!(header_v2, Header::from_str_any_version(&json_v2.to_string())?);
        Ok(())
    }

    #[test]
    fn test_from_str_any_version_reads_version_1_as_from_str() -> Result<()> {
        use crate::header::test_helpers::{pinned_v1_header, pinned_v2_header, sample_block_header};

        let rng = &mut TestRng::default();

        // Checks that both readers return the same header, or the same error.
        let check_same_outcome = |string: &str| {
            let standard = Header::<CurrentNetwork>::from_str(string).map_err(|error| error.to_string());
            let any_version = Header::<CurrentNetwork>::from_str_any_version(string).map_err(|error| error.to_string());
            assert_eq!(standard, any_version, "{string}");
            standard.is_ok()
        };

        let json_v2 = serde_json::to_value(pinned_v2_header())?;
        for header in [sample_block_header(rng), pinned_v1_header()] {
            let json = serde_json::to_value(header)?;
            assert!(check_same_outcome(&json.to_string()));

            // Both readers ignore a field that a version 1 header does not have.
            for (field, value) in [("commitments_root", json_v2["commitments_root"].clone()), ("extra", 1u8.into())] {
                let mut json = json.clone();
                json[field] = value;
                assert!(check_same_outcome(&json.to_string()));
                assert_eq!(header, Header::from_str_any_version(&json.to_string())?);
            }

            // Both readers reject a header without one of its fields, and a header with an invalid field.
            for field in V1_FIELDS {
                let mut without = json.clone();
                without.as_object_mut().unwrap().remove(field);
                assert!(!check_same_outcome(&without.to_string()));

                for invalid_value in [serde_json::Value::Null, 1u8.into(), "".into(), "0field".into(), "1".into()] {
                    let mut json = json.clone();
                    json[field] = invalid_value;
                    check_same_outcome(&json.to_string());
                }
            }
        }

        // Both readers reject a string that is not a JSON object with the fields of a header.
        for string in ["", "{}", "[]", "null", "1", "\"\"", "{\"transactions_root\":1}", "{", "not JSON"] {
            assert!(!check_same_outcome(string));
        }
        Ok(())
    }
}
