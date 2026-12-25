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

impl<N: Network> Serialize for Committee<N> {
    /// Serializes the committee to a JSON-string or buffer.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut certificate = serializer.serialize_struct("Committee", 4)?;
                certificate.serialize_field("id", &self.id)?;
                certificate.serialize_field("starting_round", &self.starting_round)?;
                certificate.serialize_field("members", &self.members)?;
                certificate.serialize_field("total_stake", &self.total_stake)?;
                certificate.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Committee<N> {
    /// Deserializes the committee from a JSON-string or buffer.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                let mut value = serde_json::Value::deserialize(deserializer)?;
                let id: Field<N> = DeserializeExt::take_from_value::<D>(&mut value, "id")?;
                let total_stake: u64 = DeserializeExt::take_from_value::<D>(&mut value, "total_stake")?;
                let committee = Self::new(
                    DeserializeExt::take_from_value::<D>(&mut value, "starting_round")?,
                    DeserializeExt::take_from_value::<D>(&mut value, "members")?,
                )
                .map_err(de::Error::custom)?;

                if committee.id != id {
                    return Err(de::Error::custom("committee ID mismatch"));
                }
                match committee.total_stake == total_stake {
                    true => Ok(committee),
                    false => Err(de::Error::custom("total stake mismatch")),
                }
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "committee"),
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
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_committees(rng) {
            check_serde_json(expected);
        }
    }

    #[test]
    fn test_bincode() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_committees(rng) {
            check_bincode(expected);
        }
    }

    #[test]
    fn test_committee_json_is_pinned() {
        let expected_string = r#"{"id":"4605387627982638778007332259288311795419752317099590382722403088176722583900field","starting_round":2,"members":{"aleo1zjgm6uwrc692cgml69f7uqfqagvwlph40ptx5j8kvtdms76geqxs2g6suk":[10000000000000,true,0],"aleo1emmkf6u6h5ghpulfv3l3l5sqphj8wh5rzsqsjkn6swas6wevxgfq5063jl":[10000000000001,false,100],"aleo1uw05e74m9k6drj5v4k3awxznnz76d7uy0kej3wfwz2cjd2y4tvpq043jk4":[20000000000000,true,5]},"total_stake":40000000000001}"#;
        let committee = crate::to_id::tests::pinned_committee();
        assert_eq!(committee.to_string(), expected_string);
        assert_eq!(serde_json::to_string(&committee).unwrap(), expected_string);
        assert_eq!(committee, Committee::from_str(expected_string).unwrap());
    }
}
