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
    let fields = value.as_object().ok_or_else(|| E::custom("Expected a proof-less transaction JSON object"))?;
    if let Some(field) = fields.keys().find(|field| !allowed(field)) {
        return Err(E::custom(format!("Unexpected proof-less transaction field '{field}'")));
    }
    Ok(())
}

/// Removes `field` from the JSON object `value` and deserializes it.
pub(in crate::transaction) fn take<'de, D: Deserializer<'de>, T: de::DeserializeOwned>(
    value: &mut Value,
    field: &str,
) -> Result<T, D::Error> {
    let entry = value.as_object_mut().and_then(|fields| fields.remove(field));
    let entry = entry.ok_or_else(|| de::Error::custom(format!("The \"{field}\" field is missing")))?;
    serde_json::from_value(entry).map_err(de::Error::custom)
}

/// Returns an error if `value` is not an object or still holds a field, after each expected field is taken out of it.
pub(in crate::transaction) fn ensure_consumed<E: de::Error>(value: &Value) -> Result<(), E> {
    check_fields(value, |_| false)
}

/// Parses the string in `field` and refuses a spelling other than its canonical one.
pub(in crate::transaction) fn canonical<'de, D: Deserializer<'de>, T: FromStr + Display>(
    fields: &mut Value,
    field: &str,
) -> Result<T, D::Error>
where
    T::Err: Display,
{
    let encoded: String = take::<D, _>(fields, field)?;
    canonical_str::<D::Error, T>(&encoded, field)
}

/// Parses `encoded` and refuses a spelling other than its canonical one. The error names `field`.
pub(in crate::transaction) fn canonical_str<E: de::Error, T: FromStr + Display>(
    encoded: &str,
    field: &str,
) -> Result<T, E>
where
    T::Err: Display,
{
    let value: T = encoded.parse().map_err(de::Error::custom)?;
    if value.to_string() != encoded {
        return Err(de::Error::custom(format!("Noncanonical proof-less transaction value in '{field}'")));
    }
    Ok(value)
}

impl<N: Network> IntentHeader<N> {
    /// Returns the JSON object of a body: the fields of the JSON object `payload`, then the fields of
    /// the header.
    pub(in crate::transaction) fn body_to_json(&self, mut payload: Value) -> Result<Value> {
        let header = json!({
            "network": self.network,
            "genesis": self.genesis,
            "state_root": self.state_root,
            "expires_at": self.expires_at,
            "base_fee": self.base_fee,
            "priority_fee": self.priority_fee,
            "salt": self.salt,
            "signer": self.signer,
        });
        match (payload.as_object_mut(), header) {
            (Some(fields), Value::Object(header)) => fields.extend(header),
            _ => bail!("The payload of a proof-less transaction is not a JSON object"),
        }
        Ok(payload)
    }

    /// Takes the fields of the header out of the JSON object `fields` of a body. The signer must be in
    /// its canonical spelling.
    pub(in crate::transaction) fn take_from_json<'de, D: Deserializer<'de>>(
        fields: &mut Value,
    ) -> Result<Self, D::Error> {
        Ok(Self {
            network: take::<D, _>(fields, "network")?,
            genesis: take::<D, _>(fields, "genesis")?,
            state_root: take::<D, _>(fields, "state_root")?,
            expires_at: take::<D, _>(fields, "expires_at")?,
            base_fee: take::<D, _>(fields, "base_fee")?,
            priority_fee: take::<D, _>(fields, "priority_fee")?,
            salt: take::<D, _>(fields, "salt")?,
            signer: canonical::<D, Address<N>>(fields, "signer")?,
        })
    }
}

impl<N: Network> IntentAuthorization<N> {
    /// Returns the JSON object of a signed proof-less transaction: the JSON object `body` and the
    /// bytes of the authorization.
    pub(in crate::transaction) fn signed_to_json(&self, signer: &Address<N>, body: Value) -> Result<Value> {
        let mut authorization = Vec::with_capacity(LEGACY_AUTHORIZATION_SIZE);
        self.write_le(signer, &mut authorization)?;
        Ok(json!({ "body": body, "authorization": authorization }))
    }

    /// Takes the authorization of `signer` out of the JSON object `value` of a signed proof-less
    /// transaction, and refuses any field that is left in `value`. The caller takes the body first.
    pub(in crate::transaction) fn take_from_json<'de, D: Deserializer<'de>>(
        signer: &Address<N>,
        value: &mut Value,
    ) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = take::<D, _>(value, "authorization")?;
        ensure_consumed::<D::Error>(value)?;
        if bytes.len() != LEGACY_AUTHORIZATION_SIZE {
            return Err(de::Error::custom("Invalid proof-less transaction authorization size"));
        }
        Self::read_le(signer, bytes.as_slice()).map_err(de::Error::custom)
    }
}
