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

use super::{
    intent::serialize::{canonical, ensure_consumed, take},
    *,
};
use console::account::{ValidatorIdentity, ValidatorSignature};
use serde_json::{Value, json};

impl<N: Network> SignedBuiltin<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        // The name of the action and the fields of the header, then the arguments of the action.
        let mut fields = body.header.body_to_json(json!({ "function": body.function_name() }))?;
        match &body.action {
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
                    .map(|(address, sig)| match sig {
                        ValidatorSignature::Legacy(s) => json!({"kind":0,"address":address,"signature":s}),
                        ValidatorSignature::Transparent(s) => {
                            json!({"kind":1,"address":address,"signature":s.to_string()})
                        }
                    })
                    .collect();
            }
        }
        self.authorization.signed_to_json(&body.header.signer, fields)
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = take::<D, _>(&mut value, "body")?;
        let function: String = take::<D, _>(&mut fields, "function")?;
        let header = IntentHeader::take_from_json::<D>(&mut fields)?;
        let action = BuiltinAction::from_json::<D>(&function, &mut fields)?;
        ensure_consumed::<D::Error>(&fields)?;
        let authorization = IntentAuthorization::take_from_json::<D>(&header.signer, &mut value)?;
        Ok(Self { body: BuiltinBody { header, action }, authorization })
    }
}

impl<N: Network> BuiltinAction<N> {
    /// Takes the arguments of the action that `function` names out of the JSON object `fields` of a body.
    fn from_json<'de, D: Deserializer<'de>>(function: &str, fields: &mut Value) -> Result<Self, D::Error> {
        match function {
            "protocol_vote" => {
                let mut vote: Value = take::<D, _>(fields, "vote")?;
                // Each message has a member that the other lacks: a proof switch vote names its system,
                // and a deployment freeze vote carries a duration.
                let message = match (vote.get("system").is_some(), vote.get("duration").is_some()) {
                    (true, _) => {
                        let system: String = take::<D, _>(&mut vote, "system")?;
                        ProtocolVoteMessage::ProofSwitch(ProofSwitchVote {
                            network_id: take::<D, _>(&mut vote, "network_id")?,
                            system: ProofSystem::from_name(&system).map_err(de::Error::custom)?,
                            action: take::<D, _>(&mut vote, "action")?,
                            nonce: take::<D, _>(&mut vote, "nonce")?,
                            expires: take::<D, _>(&mut vote, "expires")?,
                        })
                    }
                    (false, true) => ProtocolVoteMessage::DeploymentFreeze(FreezeVote {
                        network_id: take::<D, _>(&mut vote, "network_id")?,
                        action: take::<D, _>(&mut vote, "action")?,
                        duration: take::<D, _>(&mut vote, "duration")?,
                        nonce: take::<D, _>(&mut vote, "nonce")?,
                        expires: take::<D, _>(&mut vote, "expires")?,
                    }),
                    (false, false) => return Err(de::Error::custom("Unknown protocol vote")),
                };
                ensure_consumed::<D::Error>(&vote)?;
                let signatures: Vec<Value> = take::<D, _>(fields, "signatures")?;
                if signatures.len() > MAX_PROTOCOL_VOTE_ENTRIES {
                    return Err(de::Error::custom("Too many vote entries"));
                }
                let mut entries = Vec::with_capacity(signatures.len());
                for mut entry in signatures {
                    let kind: u8 = take::<D, _>(&mut entry, "kind")?;
                    let address = canonical::<D, BuiltinAddress<N>>(&mut entry, "address")?;
                    entries.push(match (kind, address) {
                        (0, BuiltinAddress::Legacy(a)) => (
                            ValidatorIdentity::Legacy(a),
                            ValidatorSignature::Legacy(canonical::<D, _>(&mut entry, "signature")?),
                        ),
                        (1, BuiltinAddress::Transparent(a)) => (
                            ValidatorIdentity::Transparent(a),
                            ValidatorSignature::Transparent(canonical::<D, _>(&mut entry, "signature")?),
                        ),
                        _ => return Err(de::Error::custom("Invalid protocol vote signer kind")),
                    });
                    ensure_consumed::<D::Error>(&entry)?;
                }
                let vote = ProtocolVote::new(message, entries).map_err(de::Error::custom)?;
                Ok(Self::ProtocolVote(Box::new(vote)))
            }
            _ => Err(de::Error::custom("Invalid built-in action")),
        }
    }
}
