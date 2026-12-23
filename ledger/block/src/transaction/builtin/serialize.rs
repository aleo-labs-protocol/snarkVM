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
    let fields = value.as_object().ok_or_else(|| E::custom("Expected a built-in JSON object"))?;
    if let Some(field) = fields.keys().find(|field| !allowed(field)) {
        return Err(E::custom(format!("Unexpected built-in field '{field}'")));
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

/// Parses an address and refuses a spelling other than its canonical one.
fn canonical_address<'de, D: Deserializer<'de>, N: Network>(
    fields: &mut Value,
    field: &str,
) -> Result<Address<N>, D::Error> {
    let encoded: String = take::<D, _>(fields, field)?;
    let address: Address<N> = encoded.parse().map_err(de::Error::custom)?;
    if address.to_string() != encoded {
        return Err(de::Error::custom(format!("Noncanonical built-in address in '{field}'")));
    }
    Ok(address)
}

impl<N: Network> SignedBuiltin<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        let mut authorization = Vec::with_capacity(LEGACY_AUTHORIZATION_SIZE);
        self.authorization.write_le(&body.signer, &mut authorization)?;
        let mut fields = json!({
            "function": body.function_name(),
            "network": body.network,
            "genesis": body.genesis,
            "state_root": body.state_root,
            "expires_at": body.expires_at,
            "base_fee": body.base_fee,
            "priority_fee": body.priority_fee,
            "salt": body.salt,
            "signer": body.signer,
        });
        match &body.action {
            BuiltinAction::BondValidator { withdrawal, amount, commission } => {
                fields["withdrawal"] = json!(withdrawal);
                fields["amount"] = json!(amount);
                fields["commission"] = json!(commission);
            }
            BuiltinAction::BondPublic { validator, withdrawal, amount } => {
                fields["validator"] = json!(validator);
                fields["withdrawal"] = json!(withdrawal);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::UnbondPublic { staker, amount } => {
                fields["staker"] = json!(staker);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::ClaimUnbondPublic { staker } => {
                fields["staker"] = json!(staker);
            }
            BuiltinAction::SetValidatorState { is_open } => {
                fields["is_open"] = json!(is_open);
            }
            BuiltinAction::TransferPublic { recipient, amount } => {
                fields["recipient"] = json!(recipient);
                fields["amount"] = json!(amount);
            }
            BuiltinAction::ProtocolVote(vote) => {
                fields["vote"] = match vote.vote {
                    ProtocolVoteMessage::DeploymentFreeze(FreezeVote {
                        network_id,
                        action,
                        duration,
                        nonce,
                        expires,
                    }) => json!({
                        "network_id": network_id,
                        "action": action,
                        "duration": duration,
                        "nonce": nonce,
                        "expires": expires,
                    }),
                    ProtocolVoteMessage::ProofSwitch(ProofSwitchVote {
                        network_id,
                        system,
                        action,
                        nonce,
                        expires,
                    }) => {
                        json!({
                            "network_id": network_id,
                            "system": system.name(),
                            "action": action,
                            "nonce": nonce,
                            "expires": expires,
                        })
                    }
                };
                fields["signatures"] = vote
                    .entries
                    .iter()
                    .map(|(address, signature)| {
                        json!({ "kind": LEGACY_SIGNER_KIND, "address": address, "signature": signature })
                    })
                    .collect();
            }
        }
        Ok(json!({ "body": fields, "authorization": authorization }))
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = take::<D, _>(&mut value, "body")?;
        let function: String = take::<D, _>(&mut fields, "function")?;
        let action = BuiltinAction::from_json::<D>(&function, &mut fields)?;
        let body = BuiltinBody {
            network: take::<D, _>(&mut fields, "network")?,
            genesis: take::<D, _>(&mut fields, "genesis")?,
            state_root: take::<D, _>(&mut fields, "state_root")?,
            expires_at: take::<D, _>(&mut fields, "expires_at")?,
            base_fee: take::<D, _>(&mut fields, "base_fee")?,
            priority_fee: take::<D, _>(&mut fields, "priority_fee")?,
            salt: take::<D, _>(&mut fields, "salt")?,
            signer: canonical_address::<D, N>(&mut fields, "signer")?,
            action,
        };
        ensure_consumed::<D::Error>(&fields)?;
        let bytes: Vec<u8> = take::<D, _>(&mut value, "authorization")?;
        ensure_consumed::<D::Error>(&value)?;
        if bytes.len() != LEGACY_AUTHORIZATION_SIZE {
            return Err(de::Error::custom("Invalid built-in authorization size"));
        }
        let authorization = BuiltinAuthorization::read_le(&body.signer, bytes.as_slice()).map_err(de::Error::custom)?;
        Ok(Self { body, authorization })
    }
}

impl<N: Network> BuiltinAction<N> {
    /// Takes the arguments of `function` out of `fields`.
    fn from_json<'de, D: Deserializer<'de>>(function: &str, fields: &mut Value) -> Result<Self, D::Error> {
        match function {
            "bond_validator" => Ok(Self::BondValidator {
                withdrawal: canonical_address::<D, N>(fields, "withdrawal")?,
                amount: take::<D, _>(fields, "amount")?,
                commission: take::<D, _>(fields, "commission")?,
            }),
            "bond_public" => Ok(Self::BondPublic {
                validator: canonical_address::<D, N>(fields, "validator")?,
                withdrawal: canonical_address::<D, N>(fields, "withdrawal")?,
                amount: take::<D, _>(fields, "amount")?,
            }),
            "unbond_public" => Ok(Self::UnbondPublic {
                staker: canonical_address::<D, N>(fields, "staker")?,
                amount: take::<D, _>(fields, "amount")?,
            }),
            "claim_unbond_public" => {
                Ok(Self::ClaimUnbondPublic { staker: canonical_address::<D, N>(fields, "staker")? })
            }
            "set_validator_state" => Ok(Self::SetValidatorState { is_open: take::<D, _>(fields, "is_open")? }),
            "transfer_public" => Ok(Self::TransferPublic {
                recipient: canonical_address::<D, N>(fields, "recipient")?,
                amount: take::<D, _>(fields, "amount")?,
            }),
            "protocol_vote" => {
                let mut vote: Value = take::<D, _>(fields, "vote")?;
                // A proof switch vote names its system. A vote without that member is a deployment freeze vote.
                let message = match vote.get("system").is_some() {
                    true => {
                        let system: String = take::<D, _>(&mut vote, "system")?;
                        ProtocolVoteMessage::ProofSwitch(ProofSwitchVote {
                            network_id: take::<D, _>(&mut vote, "network_id")?,
                            system: ProofSystem::from_name(&system).map_err(de::Error::custom)?,
                            action: take::<D, _>(&mut vote, "action")?,
                            nonce: take::<D, _>(&mut vote, "nonce")?,
                            expires: take::<D, _>(&mut vote, "expires")?,
                        })
                    }
                    false => ProtocolVoteMessage::DeploymentFreeze(FreezeVote {
                        network_id: take::<D, _>(&mut vote, "network_id")?,
                        action: take::<D, _>(&mut vote, "action")?,
                        duration: take::<D, _>(&mut vote, "duration")?,
                        nonce: take::<D, _>(&mut vote, "nonce")?,
                        expires: take::<D, _>(&mut vote, "expires")?,
                    }),
                };
                ensure_consumed::<D::Error>(&vote)?;
                let signatures: Vec<Value> = take::<D, _>(fields, "signatures")?;
                let entries = signatures
                    .into_iter()
                    .map(|mut entry| {
                        let kind: u8 = take::<D, _>(&mut entry, "kind")?;
                        if kind != LEGACY_SIGNER_KIND {
                            return Err(de::Error::custom("Invalid protocol vote signer kind"));
                        }
                        let address = canonical_address::<D, N>(&mut entry, "address")?;
                        let signature: Signature<N> = take::<D, _>(&mut entry, "signature")?;
                        ensure_consumed::<D::Error>(&entry)?;
                        Ok((address, signature))
                    })
                    .collect::<Result<Vec<_>, D::Error>>()?;
                let vote = ProtocolVote::new(message, entries).map_err(de::Error::custom)?;
                Ok(Self::ProtocolVote(Box::new(vote)))
            }
            _ => Err(de::Error::custom("Invalid built-in function")),
        }
    }
}
