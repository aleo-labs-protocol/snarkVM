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

use super::{bytes::FramedConfirmedTransaction, *};
use crate::transaction::{TransactionJson, check_fields};

impl<N: Network> Serialize for ConfirmedTransaction<N> {
    /// Serializes the confirmed transaction into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => {
                let kind = match self {
                    Self::AcceptedDeploy(..) | Self::RejectedDeploy(..) => "deploy",
                    Self::AcceptedExecute(..) | Self::RejectedExecute(..) => "execute",
                    Self::AcceptedProoflessExecution(..) | Self::RejectedProoflessExecution(..) => {
                        "proofless_execution"
                    }
                    Self::AcceptedBuiltin(..) | Self::RejectedBuiltin(..) => "builtin",
                };
                let rejected = self.to_rejected();
                let mut object =
                    serializer.serialize_struct("ConfirmedTransaction", 5 + usize::from(rejected.is_some()))?;
                object.serialize_field("status", if self.is_accepted() { "accepted" } else { "rejected" })?;
                object.serialize_field("type", kind)?;
                object.serialize_field("index", &self.index())?;
                object.serialize_field("transaction", self.transaction())?;
                if let Some(rejected) = rejected {
                    object.serialize_field("rejected", rejected)?;
                }
                object.serialize_field("finalize", self.finalize_operations())?;
                object.end()
            }
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for ConfirmedTransaction<N> {
    /// Deserializes the confirmed transaction from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => {
                // Parse the confirmed transaction from a string into a value.
                let TransactionJson { value: mut object, duplicate } =
                    TransactionJson::deserialize_receipt(deserializer)?;

                // Parse the index.
                let index: u32 = DeserializeExt::take_from_value::<D>(&mut object, "index")?;
                // Parse the transaction.
                let transaction: Transaction<N> = DeserializeExt::take_from_value::<D>(&mut object, "transaction")?;

                if transaction.is_proofless() {
                    if let Some(duplicate) = duplicate {
                        return Err(de::Error::custom(format!("Duplicate built-in receipt field '{duplicate}'")));
                    }
                    check_fields::<D::Error>(&object, |field| {
                        matches!(field, "status" | "type" | "index" | "transaction" | "finalize")
                    })?;
                }

                // Parse the status and type.
                let status = object.get("status").and_then(|t| t.as_str());
                let type_ = object.get("type").and_then(|t| t.as_str());

                // Recover the confirmed transaction.
                match (status, type_) {
                    (Some("accepted"), Some("deploy")) => {
                        // Parse the finalize operations.
                        let finalize: Vec<_> = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        // Return the accepted deploy transaction.
                        Self::accepted_deploy(index, transaction, finalize).map_err(de::Error::custom)
                    }
                    (Some("accepted"), Some("execute")) => {
                        // Parse the finalize operations.
                        let finalize: Vec<_> = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        // Return the accepted execute transaction.
                        Self::accepted_execute(index, transaction, finalize).map_err(de::Error::custom)
                    }
                    (Some("rejected"), Some("deploy")) => {
                        // Parse the rejected deployment.
                        let rejected: Rejected<N> = DeserializeExt::take_from_value::<D>(&mut object, "rejected")?;
                        // Parse the finalize operations.
                        let finalize: Vec<_> = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        // Return the rejected deploy transaction.
                        Self::rejected_deploy(index, transaction, rejected, finalize).map_err(de::Error::custom)
                    }
                    (Some("rejected"), Some("execute")) => {
                        // Parse the rejected execution.
                        let rejected: Rejected<N> = DeserializeExt::take_from_value::<D>(&mut object, "rejected")?;
                        // Parse the finalize operations.
                        let finalize: Vec<_> = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        // Return the rejected execute transaction.
                        Self::rejected_execute(index, transaction, rejected, finalize).map_err(de::Error::custom)
                    }
                    (Some("accepted"), Some("builtin")) => {
                        let finalize = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        Self::accepted_builtin(index, transaction, finalize).map_err(de::Error::custom)
                    }
                    (Some("rejected"), Some("builtin")) => {
                        let finalize = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        Self::rejected_builtin(index, transaction, finalize).map_err(de::Error::custom)
                    }
                    (Some("accepted"), Some("proofless_execution")) => {
                        let finalize = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        Self::accepted_proofless_execution(index, transaction, finalize).map_err(de::Error::custom)
                    }
                    (Some("rejected"), Some("proofless_execution")) => {
                        let finalize = DeserializeExt::take_from_value::<D>(&mut object, "finalize")?;
                        Self::rejected_proofless_execution(index, transaction, finalize).map_err(de::Error::custom)
                    }
                    _ => Err(de::Error::custom("Invalid confirmed transaction type")),
                }
            }
            false => FromBytesDeserializer::<FramedConfirmedTransaction<N>>::deserialize_with_size_encoding(
                deserializer,
                "confirmed transaction",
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
        for transaction in crate::transactions::confirmed::test_helpers::sample_confirmed_transactions() {
            check_serde_json(transaction);
        }
    }

    #[test]
    fn test_bincode() {
        for transaction in crate::transactions::confirmed::test_helpers::sample_confirmed_transactions() {
            check_bincode(transaction);
        }
    }
}
