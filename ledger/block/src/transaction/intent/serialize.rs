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
use serde_json::{Map, Value, json};
/// Tracks duplicate fields in the receipt, transaction, built-in envelope, and built-in body.
pub(crate) struct TransactionJson {
    pub(crate) value: Value,
    pub(crate) duplicate: Option<String>,
}

impl TransactionJson {
    pub(crate) fn deserialize_receipt<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(TransactionObject::Receipt)
    }
}

enum TransactionObject {
    Receipt,
    Transaction,
    Builtin,
    Body,
    Vote,
}

impl<'de> Deserialize<'de> for TransactionJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(TransactionObject::Transaction)
    }
}

impl<'de> de::DeserializeSeed<'de> for TransactionObject {
    type Value = TransactionJson;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TransactionObject {
    type Value = TransactionJson;

    fn expecting(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("a transaction JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields = Map::new();
        let mut duplicate = None;
        while let Some(key) = map.next_key::<String>()? {
            let nested = match (&self, key.as_str()) {
                (Self::Receipt, "transaction") => Some(Self::Transaction),
                (Self::Transaction, "builtin" | "proofless_execution") => Some(Self::Builtin),
                (Self::Builtin, "body") => Some(Self::Body),
                (Self::Body, "vote") => Some(Self::Vote),
                _ => None,
            };
            let value = if let Some(nested) = nested {
                let field = map.next_value_seed(nested)?;
                duplicate = duplicate.or(field.duplicate);
                field.value
            } else if matches!(self, Self::Body) && key == "signatures" {
                let entries = map.next_value::<Vec<TransactionJson>>()?;
                let mut signatures = Vec::with_capacity(entries.len());
                for entry in entries {
                    duplicate = duplicate.or(entry.duplicate);
                    signatures.push(entry.value);
                }
                Value::Array(signatures)
            } else {
                map.next_value()?
            };
            if fields.contains_key(&key) {
                duplicate.get_or_insert_with(|| key.clone());
            }
            fields.insert(key, value);
        }
        Ok(TransactionJson { value: Value::Object(fields), duplicate })
    }
}

/// Returns an error if `value` is not an object or holds a field that `allowed` refuses.
pub(crate) fn check_fields<E: de::Error>(value: &Value, allowed: impl Fn(&str) -> bool) -> Result<(), E> {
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
            "signer": self.signer.to_string(),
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
            signer: canonical::<D, BuiltinAddress<N>>(fields, "signer")?,
        })
    }
}

impl<N: Network> IntentAuthorization<N> {
    /// Returns the JSON object of a signed proof-less transaction: the JSON object `body` and the
    /// bytes of the authorization.
    pub(in crate::transaction) fn signed_to_json(&self, signer: &BuiltinAddress<N>, body: Value) -> Result<Value> {
        let mut authorization = Vec::with_capacity(self.scheme().authorization_size());
        self.write_le(signer, &mut authorization)?;
        Ok(json!({ "body": body, "authorization": authorization }))
    }

    /// Takes the authorization of `signer` out of the JSON object `value` of a signed proof-less
    /// transaction, and refuses any field that is left in `value`. The caller takes the body first.
    pub(in crate::transaction) fn take_from_json<'de, D: Deserializer<'de>>(
        signer: &BuiltinAddress<N>,
        value: &mut Value,
    ) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = take::<D, _>(value, "authorization")?;
        ensure_consumed::<D::Error>(value)?;
        let mut remaining = bytes.as_slice();
        let auth = Self::read_le(signer, &mut remaining).map_err(de::Error::custom)?;
        if !remaining.is_empty() {
            return Err(de::Error::custom("Invalid proof-less transaction authorization size"));
        }
        Ok(auth)
    }
}
