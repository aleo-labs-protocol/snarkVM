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
            true => {
                let len = match self.commitments_root {
                    None => 7,
                    Some(_) => 8,
                };
                let mut header = serializer.serialize_struct("Header", len)?;
                header.serialize_field("previous_state_root", &self.previous_state_root)?;
                header.serialize_field("transactions_root", &self.transactions_root)?;
                header.serialize_field("finalize_root", &self.finalize_root)?;
                header.serialize_field("ratifications_root", &self.ratifications_root)?;
                header.serialize_field("solutions_root", &self.solutions_root)?;
                header.serialize_field("subdag_root", &self.subdag_root)?;
                if let Some(commitments_root) = &self.commitments_root {
                    header.serialize_field("commitments_root", &hex::encode(commitments_root))?;
                }
                header.serialize_field("metadata", &self.metadata)?;
                header.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Header<N> {
    /// Deserializes the header from a JSON-string or buffer.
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
                    // Retrieve the commitments root, if it exists.
                    match header.get_mut("commitments_root").map(serde_json::Value::take) {
                        None | Some(serde_json::Value::Null) => None,
                        Some(serde_json::Value::String(string)) => {
                            let mut commitments_root = [0u8; 32];
                            hex::decode_to_slice(string, &mut commitments_root)
                                .map_err(|error| de::Error::custom(format!("Invalid commitments root: {error}")))?;
                            Some(commitments_root)
                        }
                        Some(_) => return Err(de::Error::custom("Invalid commitments root: expected a hex string")),
                    },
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

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [
            crate::header::test_helpers::sample_block_header(rng),
            crate::header::test_helpers::pinned_v1_header(),
            crate::header::test_helpers::sample_block_header_v2(rng),
        ]
        .into_iter()
        {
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

        for expected in [
            crate::header::test_helpers::sample_block_header(rng),
            crate::header::test_helpers::pinned_v1_header(),
            crate::header::test_helpers::sample_block_header_v2(rng),
        ]
        .into_iter()
        {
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
    fn test_serde_json_commitments_root_key() -> Result<()> {
        let rng = &mut TestRng::default();

        let header_v1 = crate::header::test_helpers::pinned_v1_header();
        let header_v2 = crate::header::test_helpers::with_commitments_root(&header_v1, Some(rng.random()))?;

        // A version 1 header has exactly the seven keys of a header without a commitments root.
        let json_v1 = serde_json::to_value(header_v1)?;
        let keys_v1 = json_v1.as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(keys_v1, [
            "previous_state_root",
            "transactions_root",
            "finalize_root",
            "ratifications_root",
            "solutions_root",
            "subdag_root",
            "metadata"
        ]);

        // A version 2 header also has the commitments root.
        let json_v2 = serde_json::to_value(header_v2)?;
        let commitments_root_hex = hex::encode(header_v2.commitments_root().unwrap());
        assert_eq!(commitments_root_hex.len(), 64);
        assert_eq!(json_v2["commitments_root"], serde_json::Value::String(commitments_root_hex.clone()));
        assert_eq!(json_v2.as_object().unwrap().len(), 8);

        // A missing or null commitments root parses as none.
        let mut json = json_v2.clone();
        json.as_object_mut().unwrap().remove("commitments_root");
        assert_eq!(header_v1, serde_json::from_value(json.clone())?);
        json["commitments_root"] = serde_json::Value::Null;
        assert_eq!(header_v1, serde_json::from_value(json.clone())?);

        // A commitments root that is not a hex string of 32 bytes is rejected.
        let invalid_roots = [
            serde_json::Value::String(commitments_root_hex[2..].to_string()),
            serde_json::Value::String(format!("{commitments_root_hex}00")),
            serde_json::Value::String(format!("zz{}", &commitments_root_hex[2..])),
            serde_json::Value::String(String::new()),
            serde_json::to_value(header_v2.commitments_root().unwrap())?,
            serde_json::to_value(1u8)?,
        ];
        for invalid_root in invalid_roots {
            json["commitments_root"] = invalid_root;
            let error = serde_json::from_value::<Header<console::network::MainnetV0>>(json.clone()).unwrap_err();
            assert!(error.to_string().contains("Invalid commitments root"), "{error}");
        }

        // The same header with its own root is accepted.
        json["commitments_root"] = json_v2["commitments_root"].clone();
        assert_eq!(header_v2, serde_json::from_value(json)?);
        Ok(())
    }
}
