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

impl<N: Network> Serialize for BatchHeader<N> {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let genesis = self.genesis_hash();
                let mut header = serializer.serialize_struct("BatchHeader", if genesis.is_some() { 10 } else { 8 })?;
                if let Some(genesis) = genesis {
                    header.serialize_field("version", &2u8)?;
                    header.serialize_field("genesis", &genesis)?;
                }
                header.serialize_field("batch_id", &self.batch_id)?;
                header.serialize_field("author", &self.author)?;
                header.serialize_field("round", &self.round)?;
                header.serialize_field("timestamp", &self.timestamp)?;
                header.serialize_field("committee_id", &self.committee_id)?;
                header.serialize_field("transmission_ids", &self.transmission_ids)?;
                header.serialize_field("previous_certificate_ids", &self.previous_certificate_ids)?;
                if let Some(signature) = self.signature() {
                    header.serialize_field("signature", signature)?;
                } else if let ValidatorSignature::Transparent(signature) = &self.signature {
                    header.serialize_field("signature", &signature.to_string())?;
                }
                header.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for BatchHeader<N> {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                let mut header = serde_json::Value::deserialize(deserializer)?;
                let batch_id: Field<N> = DeserializeExt::take_from_value::<D>(&mut header, "batch_id")?;

                let author = DeserializeExt::take_from_value::<D>(&mut header, "author")?;
                let round = DeserializeExt::take_from_value::<D>(&mut header, "round")?;
                let timestamp = DeserializeExt::take_from_value::<D>(&mut header, "timestamp")?;
                let committee_id = DeserializeExt::take_from_value::<D>(&mut header, "committee_id")?;
                let batch_header = if header.get("version").is_some() {
                    let version: u8 = DeserializeExt::take_from_value::<D>(&mut header, "version")?;
                    if version != 2 {
                        return Err(de::Error::custom("Invalid batch header version"));
                    }
                    let genesis = DeserializeExt::take_from_value::<D>(&mut header, "genesis")?;
                    let transmissions: Vec<_> = DeserializeExt::take_from_value::<D>(&mut header, "transmission_ids")?;
                    let parents: Vec<_> =
                        DeserializeExt::take_from_value::<D>(&mut header, "previous_certificate_ids")?;
                    let (num_transmissions, num_parents) = (transmissions.len(), parents.len());
                    let transmissions: IndexSet<_> = transmissions.into_iter().collect();
                    let parents: IndexSet<_> = parents.into_iter().collect();
                    if transmissions.len() != num_transmissions || parents.len() != num_parents {
                        return Err(de::Error::custom("Duplicate ID in batch header"));
                    }
                    let text: String = DeserializeExt::take_from_value::<D>(&mut header, "signature")?;
                    let signature = ValidatorSignature::Transparent(text.parse().map_err(de::Error::custom)?);
                    Self::from_transparent(
                        author,
                        genesis,
                        round,
                        timestamp,
                        committee_id,
                        transmissions,
                        parents,
                        signature,
                    )
                } else {
                    Self::from(
                        author.legacy().map_err(de::Error::custom)?,
                        round,
                        timestamp,
                        committee_id,
                        DeserializeExt::take_from_value::<D>(&mut header, "transmission_ids")?,
                        DeserializeExt::take_from_value::<D>(&mut header, "previous_certificate_ids")?,
                        DeserializeExt::take_from_value::<D>(&mut header, "signature")?,
                    )
                }
                .map_err(de::Error::custom)?;

                // Ensure that the batch ID matches the recovered header.
                match batch_id == batch_header.batch_id() {
                    true => Ok(batch_header),
                    false => Err(de::Error::custom(error(format!(
                        "Batch ID mismatch: expected {batch_id}, got {}",
                        batch_header.batch_id()
                    )))),
                }
            }
            false => FromBytesUncheckedDeserializer::<BatchFrame<Self>>::deserialize_with_size_encoding(
                deserializer,
                "batch header",
            )
            .map(|frame| frame.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_serde_json<
        T: Serialize + for<'a> Deserialize<'a> + Debug + Display + PartialEq + Eq + FromStr + ToBytes + FromBytes,
    >(
        expected: T,
    ) {
        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected).unwrap();
        assert_eq!(expected_string, &serde_json::Value::from_str(&candidate_string).unwrap().to_string());

        // Deserialize
        assert_eq!(expected, T::from_str(expected_string).unwrap_or_else(|_| panic!("FromStr: {expected_string}")));
        assert_eq!(expected, serde_json::from_str(&candidate_string).unwrap());
    }

    fn check_bincode<T: Serialize + for<'a> Deserialize<'a> + Debug + PartialEq + Eq + ToBytes + FromBytes>(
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
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_headers(rng) {
            check_serde_json(expected);
        }
    }

    #[test]
    fn test_bincode() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_headers(rng) {
            check_bincode(expected);
        }
    }
}
