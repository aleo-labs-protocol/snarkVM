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
use serde_json::{Value, json};

/// Returns an error if `value` is not an object or holds a field that `allowed` refuses.
pub(in crate::transaction) fn check_fields<E: de::Error>(
    value: &Value,
    allowed: impl Fn(&str) -> bool,
) -> Result<(), E> {
    let fields = value.as_object().ok_or_else(|| E::custom("Expected a proof-less execution JSON object"))?;
    if let Some(field) = fields.keys().find(|field| !allowed(field)) {
        return Err(E::custom(format!("Unexpected proof-less execution field '{field}'")));
    }
    Ok(())
}

/// Removes `field` from the JSON object `value` and deserializes it.
fn take<'de, D: Deserializer<'de>, T: de::DeserializeOwned>(value: &mut Value, field: &str) -> Result<T, D::Error> {
    let entry = value.as_object_mut().and_then(|fields| fields.remove(field));
    let entry = entry.ok_or_else(|| de::Error::custom(format!("The \"{field}\" field is missing")))?;
    serde_json::from_value(entry).map_err(de::Error::custom)
}

/// Returns an error if `value` is not an object or still holds a field, after each expected field is taken out of it.
fn ensure_consumed<E: de::Error>(value: &Value) -> Result<(), E> {
    check_fields(value, |_| false)
}

/// Parses the string in `field` and refuses a spelling other than its canonical one.
fn canonical<'de, D: Deserializer<'de>, T: FromStr + Display>(fields: &mut Value, field: &str) -> Result<T, D::Error>
where
    T::Err: Display,
{
    let encoded: String = take::<D, _>(fields, field)?;
    canonical_str::<D::Error, T>(&encoded, field)
}

/// Parses `encoded` and refuses a spelling other than its canonical one. The error names `field`.
fn canonical_str<E: de::Error, T: FromStr + Display>(encoded: &str, field: &str) -> Result<T, E>
where
    T::Err: Display,
{
    let value: T = encoded.parse().map_err(de::Error::custom)?;
    if value.to_string() != encoded {
        return Err(de::Error::custom(format!("Noncanonical proof-less execution value in '{field}'")));
    }
    Ok(value)
}

impl<N: Network> ProoflessExecution<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        let mut authorization = Vec::with_capacity(LEGACY_AUTHORIZATION_SIZE);
        self.authorization.write_le(&body.signer, &mut authorization)?;
        let fields = json!({
            "program": body.call.program_id,
            "edition": body.call.edition,
            "function": body.call.function_name,
            "inputs": body.call.inputs,
            "network": body.network,
            "genesis": body.genesis,
            "state_root": body.state_root,
            "expires_at": body.expires_at,
            "base_fee": body.base_fee,
            "priority_fee": body.priority_fee,
            "salt": body.salt,
            "signer": body.signer,
        });
        Ok(json!({ "body": fields, "authorization": authorization }))
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = take::<D, _>(&mut value, "body")?;
        let program_id = canonical::<D, ProgramID<N>>(&mut fields, "program")?;
        let edition = take::<D, _>(&mut fields, "edition")?;
        let function_name = canonical::<D, Identifier<N>>(&mut fields, "function")?;
        let inputs: Vec<String> = take::<D, _>(&mut fields, "inputs")?;
        let inputs = inputs
            .iter()
            .map(|input| canonical_str::<D::Error, Plaintext<N>>(input, "inputs"))
            .collect::<Result<Vec<_>, _>>()?;
        let body = ProoflessBody {
            network: take::<D, _>(&mut fields, "network")?,
            genesis: take::<D, _>(&mut fields, "genesis")?,
            state_root: take::<D, _>(&mut fields, "state_root")?,
            expires_at: take::<D, _>(&mut fields, "expires_at")?,
            base_fee: take::<D, _>(&mut fields, "base_fee")?,
            priority_fee: take::<D, _>(&mut fields, "priority_fee")?,
            salt: take::<D, _>(&mut fields, "salt")?,
            signer: canonical::<D, Address<N>>(&mut fields, "signer")?,
            call: ProoflessCall::new(program_id, edition, function_name, inputs).map_err(de::Error::custom)?,
        };
        ensure_consumed::<D::Error>(&fields)?;
        let bytes: Vec<u8> = take::<D, _>(&mut value, "authorization")?;
        ensure_consumed::<D::Error>(&value)?;
        if bytes.len() != LEGACY_AUTHORIZATION_SIZE {
            return Err(de::Error::custom("Invalid proof-less execution authorization size"));
        }
        let authorization = IntentAuthorization::read_le(&body.signer, bytes.as_slice()).map_err(de::Error::custom)?;
        Ok(Self { body, authorization })
    }
}
