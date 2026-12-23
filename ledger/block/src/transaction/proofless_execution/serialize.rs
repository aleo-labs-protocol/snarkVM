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
    intent::serialize::{canonical, canonical_str, ensure_consumed, take},
    *,
};
use serde_json::{Value, json};

impl<N: Network> ProoflessExecution<N> {
    pub(in crate::transaction) fn to_json(&self) -> Result<Value> {
        let body = &self.body;
        let call = json!({
            "program": body.call.program_id,
            "edition": body.call.edition,
            "function": body.call.function_name,
            "inputs": body.call.inputs,
        });
        self.authorization.signed_to_json(&body.header.signer, body.header.body_to_json(call)?)
    }

    pub(in crate::transaction) fn from_json<'de, D: Deserializer<'de>>(mut value: Value) -> Result<Self, D::Error> {
        let mut fields: Value = take::<D, _>(&mut value, "body")?;
        let program_id = canonical::<D, ProgramID<N>>(&mut fields, "program")?;
        let edition = take::<D, _>(&mut fields, "edition")?;
        let function_name = canonical::<D, Identifier<N>>(&mut fields, "function")?;
        let inputs: Vec<String> = take::<D, _>(&mut fields, "inputs")?;
        if inputs.len() > N::MAX_INPUTS {
            return Err(de::Error::custom(format!("A proof-less call holds at most {} inputs", N::MAX_INPUTS)));
        }
        let inputs = inputs
            .iter()
            .map(|input| canonical_str::<D::Error, Plaintext<N>>(input, "inputs"))
            .collect::<Result<Vec<_>, _>>()?;
        let call = ProoflessCall::new(program_id, edition, function_name, inputs).map_err(de::Error::custom)?;
        let header = IntentHeader::take_from_json::<D>(&mut fields)?;
        ensure_consumed::<D::Error>(&fields)?;
        let authorization = IntentAuthorization::take_from_json::<D>(&header.signer, &mut value)?;
        Ok(Self { body: ProoflessBody { header, call }, authorization })
    }
}
