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

impl<N: Network> Serialize for Transaction<N> {
    /// Serializes the transaction to a JSON-string or buffer.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Note: We purposefully do not write out the deployment or execution ID,
        // and instead recompute it when reconstructing the transaction, to ensure there was no malleability.
        match serializer.is_human_readable() {
            true => match self {
                Self::Deploy(id, _, owner, deployment, fee) => {
                    let mut transaction = serializer.serialize_struct("Transaction", 5)?;
                    transaction.serialize_field("type", "deploy")?;
                    transaction.serialize_field("id", &id)?;
                    transaction.serialize_field("owner", &owner)?;
                    transaction.serialize_field("deployment", &deployment)?;
                    transaction.serialize_field("fee", &fee)?;
                    transaction.end()
                }
                Self::Execute(id, _, execution, fee) => {
                    let mut transaction = serializer.serialize_struct("Transaction", 3 + fee.is_some() as usize)?;
                    transaction.serialize_field("type", "execute")?;
                    transaction.serialize_field("id", &id)?;
                    transaction.serialize_field("execution", &execution)?;
                    if let Some(fee) = fee {
                        transaction.serialize_field("fee", &fee)?;
                    }
                    transaction.end()
                }
                Self::Fee(id, fee) => {
                    let mut transaction = serializer.serialize_struct("Transaction", 3)?;
                    transaction.serialize_field("type", "fee")?;
                    transaction.serialize_field("id", &id)?;
                    transaction.serialize_field("fee", &fee)?;
                    transaction.end()
                }
                Self::Builtin(id, signed) => {
                    let mut transaction = serializer.serialize_struct("Transaction", 3)?;
                    transaction.serialize_field("type", "builtin")?;
                    transaction.serialize_field("id", &id)?;
                    transaction.serialize_field("builtin", &signed.to_json().map_err(ser::Error::custom)?)?;
                    transaction.end()
                }
                Self::SignedExecution(id, signed) => {
                    let mut transaction = serializer.serialize_struct("Transaction", 3)?;
                    transaction.serialize_field("type", "signed_execution")?;
                    transaction.serialize_field("id", &id)?;
                    transaction.serialize_field("signed_execution", &signed.to_json().map_err(ser::Error::custom)?)?;
                    transaction.end()
                }
            },
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Transaction<N> {
    /// Deserializes the transaction from a JSON-string or buffer.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            // Deserialize the transaction into a JSON value.
            let TransactionJson { value: mut transaction, duplicate } = TransactionJson::deserialize(deserializer)?;
            if (transaction["type"] == "builtin" || transaction["type"] == "signed_execution")
                && let Some(duplicate) = duplicate
            {
                return Err(de::Error::custom(format!("Duplicate signed intent field '{duplicate}'")));
            }
            // Retrieve the transaction ID.
            let id: N::TransactionID = DeserializeExt::take_from_value::<D>(&mut transaction, "id")
                .map_err(|err| de::Error::custom(format!("Failed to parse transaction ID: {err}")))?;

            // Recover the transaction.
            let transaction = match transaction
                .get("type")
                .ok_or_else(|| de::Error::custom("The \"type\" field is missing"))?
                .as_str()
            {
                Some("deploy") => {
                    // Retrieve the owner.
                    let owner = DeserializeExt::take_from_value::<D>(&mut transaction, "owner")?;
                    // Retrieve the deployment.
                    let deployment = DeserializeExt::take_from_value::<D>(&mut transaction, "deployment")?;
                    // Retrieve the fee.
                    let fee = DeserializeExt::take_from_value::<D>(&mut transaction, "fee")?;
                    // Construct the transaction.
                    Transaction::from_deployment(owner, deployment, fee).map_err(de::Error::custom)?
                }
                Some("execute") => {
                    // Retrieve the execution.
                    let execution = DeserializeExt::take_from_value::<D>(&mut transaction, "execution")?;
                    // Retrieve the fee, if it exists.
                    let fee = serde_json::from_value(
                        transaction.get_mut("fee").unwrap_or(&mut serde_json::Value::Null).take(),
                    )
                    .map_err(de::Error::custom)?;
                    // Construct the transaction.
                    Transaction::from_execution(execution, fee).map_err(de::Error::custom)?
                }
                Some("fee") => {
                    // Retrieve the fee.
                    let fee = DeserializeExt::take_from_value::<D>(&mut transaction, "fee")?;
                    // Construct the transaction.
                    Transaction::from_fee(fee).map_err(de::Error::custom)?
                }
                Some("builtin") => {
                    // Refuse fields that the built-in encoding does not define.
                    check_fields::<D::Error>(&transaction, |field| matches!(field, "type" | "id" | "builtin"))?;
                    // Retrieve the built-in transaction.
                    let signed = SignedBuiltin::from_json::<D>(DeserializeExt::take_from_value::<D>(
                        &mut transaction,
                        "builtin",
                    )?)?;
                    // Construct the transaction.
                    Transaction::from_builtin(signed).map_err(de::Error::custom)?
                }
                Some("signed_execution") => {
                    // Refuse fields that the signed execution encoding does not define.
                    check_fields::<D::Error>(&transaction, |field| {
                        matches!(field, "type" | "id" | "signed_execution")
                    })?;
                    // Retrieve the signed execution.
                    let signed = SignedExecution::from_json::<D>(DeserializeExt::take_from_value::<D>(
                        &mut transaction,
                        "signed_execution",
                    )?)?;
                    // Construct the transaction.
                    Transaction::from_signed_execution(signed).map_err(de::Error::custom)?
                }
                _ => return Err(de::Error::custom("Invalid transaction type")),
            };

            // Ensure the transaction ID matches.
            match id == transaction.id() {
                true => Ok(transaction),
                false => Err(de::Error::custom(error("Mismatching transaction ID, possible data corruption"))),
            }
        } else {
            FromBytesUncheckedDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "transaction")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, false, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            crate::transaction::test_helpers::sample_builtin_transaction(rng),
            crate::transaction::test_helpers::sample_signed_execution_transaction(rng),
        ]
        .into_iter()
        {
            // Serialize
            let expected_string = &expected.to_string();
            let candidate_string = serde_json::to_string(&expected)?;

            // Deserialize
            assert_eq!(expected, Transaction::from_str(expected_string)?);
            assert_eq!(expected, serde_json::from_str(&candidate_string)?);
        }
        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, false, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            crate::transaction::test_helpers::sample_builtin_transaction(rng),
            crate::transaction::test_helpers::sample_signed_execution_transaction(rng),
        ]
        .into_iter()
        {
            // Serialize
            let expected_bytes = expected.to_bytes_le()?;
            let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
            assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

            // Deserialize
            assert_eq!(expected, Transaction::read_le(&expected_bytes[..])?);
            assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);
        }
        Ok(())
    }
    #[test]
    fn test_bincode_with_trailing_bytes() -> Result<()> {
        use snarkvm_utilities::bytes::unchecked_deserialize;

        let rng = &mut TestRng::default();

        // Returns the bincode form of the bytes of `transaction` and one more byte: the length, then the payload.
        let with_trailing_byte = |transaction: &Transaction<CurrentNetwork>| -> Result<Vec<u8>> {
            let mut payload = transaction.to_bytes_le()?;
            payload.push(0);
            let mut bytes = (payload.len() as u64).to_le_bytes().to_vec();
            bytes.extend_from_slice(&payload);
            Ok(bytes)
        };

        // A deployment, an execution and a fee transaction decode from a payload that holds one more byte.
        for expected in [
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            crate::transaction::test_helpers::sample_fee_public_transaction(rng),
        ] {
            let bytes = with_trailing_byte(&expected)?;
            assert_eq!(expected, bincode::deserialize(&bytes[..])?);
            assert_eq!(expected, unchecked_deserialize(&bytes[..])?);
        }

        // A built-in transaction and a signed execution do not, checked or not.
        for (expected, trailing) in [
            (
                crate::transaction::test_helpers::sample_builtin_transaction(rng),
                "Trailing bytes in built-in transaction",
            ),
            (
                crate::transaction::test_helpers::sample_signed_execution_transaction(rng),
                "Trailing bytes in signed execution transaction",
            ),
        ] {
            let exact = bincode::serialize(&expected)?;
            assert_eq!(expected, bincode::deserialize(&exact[..])?);
            assert_eq!(expected, unchecked_deserialize(&exact[..])?);
            let bytes = with_trailing_byte(&expected)?;
            assert_eq!(bytes[8..bytes.len() - 1], exact[8..]);
            for result in [
                bincode::deserialize::<Transaction<CurrentNetwork>>(&bytes[..]),
                unchecked_deserialize::<Transaction<CurrentNetwork>>(&bytes[..]),
            ] {
                let error = result.unwrap_err().to_string();
                assert!(error.contains(trailing), "{error}");
            }
        }
        Ok(())
    }
}
