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

use console::prelude::ser::SerializeTuple;

impl<N: Network> FeeAuthorization<N> {
    /// Returns the number of fields the authorization adds to a human-readable fee.
    const fn num_fields(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Proof(..) => 1,
            Self::Signature(..) => 2,
        }
    }

    /// Serializes the authorization as the `proof`, or the `signature` and `tvk`, fields of a human-readable struct.
    fn serialize_fields<S: SerializeStruct>(&self, serializer: &mut S) -> Result<(), S::Error> {
        match self {
            Self::None => Ok(()),
            Self::Proof(proof) => serializer.serialize_field("proof", proof),
            Self::Signature(signature) => {
                let (signature, tvk) = signature.as_ref();
                serializer.serialize_field("signature", signature)?;
                serializer.serialize_field("tvk", tvk)
            }
        }
    }

    /// Takes the authorization from the `proof`, or the `signature` and `tvk`, members of a human-readable value.
    /// A `null` member is absent: JSON of a fee without a proof may carry `"proof": null`.
    fn take_from_value<'de, D: Deserializer<'de>>(value: &mut serde_json::Value) -> Result<Self, D::Error> {
        let is_present = |key: &str| value.get(key).is_some_and(|member| !member.is_null());
        let has_proof = is_present("proof");
        let has_signature = is_present("signature");
        match (has_proof, has_signature) {
            (false, false) => Ok(Self::None),
            (true, false) => Ok(Self::Proof(DeserializeExt::take_from_value::<D>(value, "proof")?)),
            (false, true) => Ok(Self::new_signature(
                DeserializeExt::take_from_value::<D>(value, "signature")?,
                DeserializeExt::take_from_value::<D>(value, "tvk")?,
            )),
            (true, true) => Err(de::Error::custom("A fee cannot carry both a proof and a signature")),
        }
    }
}

impl<N: Network> Serialize for FeeAuthorization<N> {
    /// Serializes the authorization into string or bytes.
    ///
    /// The byte encoding of the `None` and `Proof` kinds equals that of an `Option<Proof<N>>`: a variant byte,
    /// then the proof. The fee store wrote that type before the signature kind existed, and reads both.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut authorization = serializer.serialize_struct("FeeAuthorization", self.num_fields())?;
                self.serialize_fields(&mut authorization)?;
                authorization.end()
            }
            false => match self {
                Self::None => {
                    let mut tuple = serializer.serialize_tuple(1)?;
                    tuple.serialize_element(&0u8)?;
                    tuple.end()
                }
                Self::Proof(proof) => {
                    let mut tuple = serializer.serialize_tuple(2)?;
                    tuple.serialize_element(&1u8)?;
                    tuple.serialize_element(proof)?;
                    tuple.end()
                }
                Self::Signature(signature) => {
                    let (signature, tvk) = signature.as_ref();
                    let mut tuple = serializer.serialize_tuple(3)?;
                    tuple.serialize_element(&2u8)?;
                    tuple.serialize_element(signature)?;
                    tuple.serialize_element(tvk)?;
                    tuple.end()
                }
            },
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for FeeAuthorization<N> {
    /// Deserializes the authorization from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                let mut value = serde_json::Value::deserialize(deserializer)?;
                // A value that is not an object has no members, and would read as an absent authorization.
                if !value.is_object() {
                    return Err(de::Error::custom("A fee authorization must be a JSON object"));
                }
                Self::take_from_value::<D>(&mut value)
            }
            false => {
                use core::marker::PhantomData;

                struct AuthorizationVisitor<N: Network>(PhantomData<N>);

                impl<'de, N: Network> Visitor<'de> for AuthorizationVisitor<N> {
                    type Value = FeeAuthorization<N>;

                    fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
                        formatter.write_str("a fee authorization")
                    }

                    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                        let variant: u8 = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::custom("Missing fee authorization variant"))?;
                        match variant {
                            0 => Ok(FeeAuthorization::None),
                            1 => {
                                let proof =
                                    seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee proof"))?;
                                Ok(FeeAuthorization::Proof(proof))
                            }
                            2 => {
                                let signature =
                                    seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee signature"))?;
                                let tvk = seq.next_element()?.ok_or_else(|| de::Error::custom("Missing fee tvk"))?;
                                Ok(FeeAuthorization::new_signature(signature, tvk))
                            }
                            _ => Err(de::Error::custom(format!("Invalid fee authorization variant '{variant}'"))),
                        }
                    }
                }

                deserializer.deserialize_tuple(3, AuthorizationVisitor(PhantomData))
            }
        }
    }
}

impl<N: Network> Serialize for Fee<N> {
    /// Serializes the fee into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let mut fee = serializer.serialize_struct("Fee", 2 + self.authorization.num_fields())?;
                fee.serialize_field("transition", &self.transition)?;
                self.inclusion_root.serialize_field(&mut fee)?;
                self.authorization.serialize_fields(&mut fee)?;
                fee.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Fee<N> {
    /// Deserializes the fee from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                // Parse the fee from a string into a value.
                let mut fee = serde_json::Value::deserialize(deserializer)?;
                // Retrieve the transitions.
                let transition = DeserializeExt::take_from_value::<D>(&mut fee, "transition")?;
                // Retrieve the inclusion root.
                let inclusion_root = InclusionRoot::take_from_value::<D>(&mut fee)?;
                // Retrieve the authorization.
                let authorization = FeeAuthorization::take_from_value::<D>(&mut fee)?;
                // Recover the fee.
                Self::from(transition, inclusion_root, authorization).map_err(de::Error::custom)
            }
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "fee"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::CommitmentsRoot;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the private fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Fee::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Sample the public fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Fee::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Sample the public fee authorized by a signature.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);

        // Serialize
        let expected_string = &expected.to_string();
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Deserialize
        assert_eq!(expected, Fee::from_str(expected_string)?);
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        Ok(())
    }

    /// A signed fee serializes its signature and `tvk` as fields beside the transition, and no proof.
    #[test]
    fn test_serde_json_fields() -> Result<()> {
        let rng = &mut TestRng::default();

        let fee = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);
        let Some((signature, tvk)) = fee.signature() else { bail!("Expected a signature") };
        let value: serde_json::Value = serde_json::from_str(&fee.to_string())?;
        assert_eq!(value.get("signature").and_then(|v| v.as_str()), Some(signature.to_string().as_str()));
        assert_eq!(value.get("tvk").and_then(|v| v.as_str()), Some(tvk.to_string().as_str()));
        assert!(value.get("proof").is_none());

        let fee = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);
        let value: serde_json::Value = serde_json::from_str(&fee.to_string())?;
        assert!(value.get("proof").is_some());
        assert!(value.get("signature").is_none());
        assert!(value.get("tvk").is_none());

        Ok(())
    }

    /// A `null` proof or signature member reads as an absent member.
    #[test]
    fn test_serde_json_null_members() -> Result<()> {
        let rng = &mut TestRng::default();

        let proof_fee = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);
        let signature_fee = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);
        let unsigned_fee =
            Fee::from(proof_fee.transition().clone(), proof_fee.inclusion_root(), FeeAuthorization::None)?;

        // Returns the JSON of `fee`, with its member `key` set to `member`.
        let with = |fee: &Fee<CurrentNetwork>, key: &str, member: serde_json::Value| -> Result<String> {
            let mut value: serde_json::Value = serde_json::from_str(&fee.to_string())?;
            let Some(object) = value.as_object_mut() else { bail!("Expected a JSON object") };
            object.insert(key.to_string(), member);
            Ok(value.to_string())
        };
        let null = serde_json::Value::Null;

        // An unsigned fee reads the same with its proof omitted or `null`, and with a `null` signature.
        let unsigned_json = unsigned_fee.to_string();
        assert!(serde_json::from_str::<serde_json::Value>(&unsigned_json)?.get("proof").is_none());
        assert_eq!(Fee::from_str(&unsigned_json)?, unsigned_fee);
        assert_eq!(Fee::from_str(&with(&unsigned_fee, "proof", null.clone())?)?, unsigned_fee);
        assert_eq!(Fee::from_str(&with(&unsigned_fee, "signature", null.clone())?)?, unsigned_fee);

        // A signed fee reads the same with a `null` proof, and a proof fee with a `null` signature.
        assert_eq!(Fee::from_str(&with(&signature_fee, "proof", null.clone())?)?, signature_fee);
        assert_eq!(Fee::from_str(&with(&proof_fee, "signature", null)?)?, proof_fee);

        // A fee that carries both a proof and a signature is refused.
        let Some(proof) = proof_fee.proof() else { bail!("Expected a proof") };
        let both = with(&signature_fee, "proof", serde_json::to_value(proof)?)?;
        assert!(Fee::<CurrentNetwork>::from_str(&both).is_err());

        Ok(())
    }

    /// A standalone authorization is a JSON object. An empty object is an absent authorization, and a value of
    /// another type is refused.
    #[test]
    fn test_serde_json_authorization_is_an_object() -> Result<()> {
        let rng = &mut TestRng::default();

        for fee in [
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng),
        ] {
            let string = serde_json::to_string(fee.authorization())?;
            assert_eq!(serde_json::from_str::<FeeAuthorization<CurrentNetwork>>(&string)?, *fee.authorization());
        }
        assert_eq!(serde_json::to_string(&FeeAuthorization::<CurrentNetwork>::None)?, "{}");
        assert_eq!(serde_json::from_str::<FeeAuthorization<CurrentNetwork>>("{}")?, FeeAuthorization::None);

        for malformed in ["[]", "42", "null", "\"proof\"", "true"] {
            let error = serde_json::from_str::<FeeAuthorization<CurrentNetwork>>(malformed).unwrap_err();
            assert!(error.to_string().contains("must be a JSON object"), "{malformed}: {error}");
        }
        Ok(())
    }

    /// The byte encoding of a proof or absent authorization equals the encoding of `Option<Proof<N>>` the fee store
    /// wrote before the signature kind existed.
    #[test]
    fn test_bincode_matches_option_proof() -> Result<()> {
        let rng = &mut TestRng::default();

        let fee = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);
        let Some(proof) = fee.proof() else { bail!("Expected a proof") };

        let proof_bytes = bincode::serialize(&Some(proof.clone()))?;
        assert_eq!(bincode::serialize(fee.authorization())?, proof_bytes);
        assert_eq!(bincode::deserialize::<FeeAuthorization<CurrentNetwork>>(&proof_bytes)?, *fee.authorization());

        let none_bytes = bincode::serialize(&Option::<Proof<CurrentNetwork>>::None)?;
        assert_eq!(bincode::serialize(&FeeAuthorization::<CurrentNetwork>::None)?, none_bytes);
        assert_eq!(bincode::deserialize::<FeeAuthorization<CurrentNetwork>>(&none_bytes)?, FeeAuthorization::None);

        let fee = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);
        let signature_bytes = bincode::serialize(fee.authorization())?;
        assert_eq!(signature_bytes[0], 2u8);
        assert_eq!(bincode::deserialize::<FeeAuthorization<CurrentNetwork>>(&signature_bytes)?, *fee.authorization());

        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let rng = &mut TestRng::default();

        // Sample the private fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        // Sample the public fee.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        // Sample the public fee authorized by a signature.
        let expected = crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
        assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

        // Deserialize
        assert_eq!(expected, Fee::read_le(&expected_bytes[..])?);
        assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);

        Ok(())
    }

    /// The JSON of a fee with a global state root starts with the members `transition` and `global_state_root`, in
    /// this order, and the members of the authorization follow. The global state root is its `sr1…` string.
    #[test]
    fn test_serde_json_with_state_root() -> Result<()> {
        let rng = &mut TestRng::default();

        for fee in [
            crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng),
        ] {
            let InclusionRoot::State(state_root) = fee.inclusion_root() else { bail!("Expected a global state root") };
            assert!(state_root.to_string().starts_with("sr1"));

            let authorization = match fee.authorization() {
                FeeAuthorization::None => bail!("Expected an authorization"),
                FeeAuthorization::Proof(proof) => format!(r#""proof":"{proof}""#),
                FeeAuthorization::Signature(signature) => {
                    let (signature, tvk) = signature.as_ref();
                    format!(r#""signature":"{signature}","tvk":"{tvk}""#)
                }
            };
            let expected_string = format!(
                r#"{{"transition":{},"global_state_root":"{state_root}",{authorization}}}"#,
                serde_json::to_string(fee.transition())?,
            );
            assert_eq!(serde_json::to_string(&fee)?, expected_string);
            assert_eq!(fee.to_string(), expected_string);
            // The JSON reads back as a global state root.
            assert_eq!(
                Fee::<CurrentNetwork>::from_str(&expected_string)?.inclusion_root(),
                InclusionRoot::State(state_root)
            );
        }
        Ok(())
    }

    /// The JSON of a fee with a record commitments root starts with the members `transition` and `commitments_root`,
    /// in this order, and the members of the authorization follow. The record commitments root is its `cr1…` string.
    #[test]
    fn test_serde_json_with_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        for state_fee in [
            crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng),
            crate::transaction::fee::test_helpers::sample_fee_public_signature_hardcoded(rng),
        ] {
            let fee = crate::transaction::fee::test_helpers::with_commitments_root(&state_fee);
            let commitments_root = CommitmentsRoot::<CurrentNetwork>::from(state_fee.inclusion_root().to_field());
            assert!(commitments_root.to_string().starts_with("cr1"));

            let authorization = match fee.authorization() {
                FeeAuthorization::None => bail!("Expected an authorization"),
                FeeAuthorization::Proof(proof) => format!(r#""proof":"{proof}""#),
                FeeAuthorization::Signature(signature) => {
                    let (signature, tvk) = signature.as_ref();
                    format!(r#""signature":"{signature}","tvk":"{tvk}""#)
                }
            };
            let expected_string = format!(
                r#"{{"transition":{},"commitments_root":"{commitments_root}",{authorization}}}"#,
                serde_json::to_string(fee.transition())?,
            );
            assert_eq!(serde_json::to_string(&fee)?, expected_string);
            assert_eq!(fee.to_string(), expected_string);
            assert_eq!(format!("{fee:?}"), expected_string);
            // The JSON reads back as a record commitments root.
            for candidate in [Fee::from_str(&expected_string)?, serde_json::from_str(&expected_string)?] {
                assert_eq!(candidate, fee);
                assert_eq!(candidate.inclusion_root(), InclusionRoot::Commitments(commitments_root));
                assert_ne!(candidate, state_fee);
            }

            // The bincode encoding is the size of the bytes, and then the bytes.
            let bytes = fee.to_bytes_le()?;
            let bytes_with_size_encoding = bincode::serialize(&fee)?;
            assert_eq!(&bytes[..], &bytes_with_size_encoding[8..]);
            assert_eq!(fee, bincode::deserialize(&bytes_with_size_encoding[..])?);
        }
        Ok(())
    }

    /// The JSON of a fee holds exactly one of the members `global_state_root` and `commitments_root`, and the string
    /// of the member has the prefix of its kind.
    #[test]
    fn test_serde_json_root_members() -> Result<()> {
        let rng = &mut TestRng::default();

        let fee = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);
        let field = fee.inclusion_root().to_field();
        let state_root = serde_json::to_value(<CurrentNetwork as Network>::StateRoot::from(field))?;
        let commitments_root = serde_json::to_value(CommitmentsRoot::<CurrentNetwork>::from(field))?;

        // Returns the result of reading the JSON of `fee` with the given root members.
        let read = |global_state_root: Option<&serde_json::Value>, commitments_root: Option<&serde_json::Value>| {
            let mut value = serde_json::to_value(&fee)?;
            let Some(object) = value.as_object_mut() else { bail!("Expected a JSON object") };
            object.remove("global_state_root");
            if let Some(root) = global_state_root {
                object.insert("global_state_root".to_string(), root.clone());
            }
            if let Some(root) = commitments_root {
                object.insert("commitments_root".to_string(), root.clone());
            }
            Fee::<CurrentNetwork>::from_str(&value.to_string())
        };

        assert_eq!(read(Some(&state_root), None)?.inclusion_root(), InclusionRoot::State(field.into()));
        assert_eq!(read(None, Some(&commitments_root))?.inclusion_root(), InclusionRoot::Commitments(field.into()));
        // No root, and two roots.
        assert!(read(None, None).is_err());
        assert!(read(Some(&state_root), Some(&commitments_root)).is_err());
        // A `null` member is a member.
        assert!(read(Some(&state_root), Some(&serde_json::Value::Null)).is_err());
        assert!(read(Some(&serde_json::Value::Null), Some(&commitments_root)).is_err());
        // A root of the other kind.
        assert!(read(Some(&commitments_root), None).is_err());
        assert!(read(None, Some(&state_root)).is_err());
        Ok(())
    }
}
