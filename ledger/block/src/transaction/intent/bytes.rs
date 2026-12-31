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

impl<N: Network> IntentHeader<N> {
    /// Writes the body of a signed transaction: the version byte, the network ID and the genesis
    /// hash, then `payload`, then the salt, the state root, the expiry height, the fees and the signer
    /// after its kind byte.
    pub(in crate::transaction) fn write_body<P: ToBytes, W: Write>(&self, payload: &P, mut writer: W) -> IoResult<()> {
        BODY_VERSION.write_le(&mut writer)?;
        self.network.write_le(&mut writer)?;
        self.genesis.write_le(&mut writer)?;
        payload.write_le(&mut writer)?;
        self.salt.write_le(&mut writer)?;
        self.state_root.write_le(&mut writer)?;
        self.expires_at.write_le(&mut writer)?;
        self.base_fee.write_le(&mut writer)?;
        self.priority_fee.write_le(&mut writer)?;
        self.signer.write_le(writer)
    }

    /// Reads the body of a signed transaction, as `write_body` writes it, and returns the header
    /// and the payload. Another version byte or signer kind has no encoding.
    pub(in crate::transaction) fn read_body<P: FromBytes, R: Read>(mut reader: R) -> IoResult<(Self, P)> {
        if u8::read_le(&mut reader)? != BODY_VERSION {
            return Err(error("Invalid signed transaction version"));
        }
        let network = u16::read_le(&mut reader)?;
        let genesis = N::BlockHash::read_le(&mut reader)?;
        let payload = P::read_le(&mut reader)?;
        let salt = <[u8; 32]>::read_le(&mut reader)?;
        let state_root = N::StateRoot::read_le(&mut reader)?;
        let expires_at = u32::read_le(&mut reader)?;
        let base_fee = u64::read_le(&mut reader)?;
        let priority_fee = u64::read_le(&mut reader)?;
        let signer = Identity::read_le(reader)?;
        Ok((Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer }, payload))
    }
}

impl<N: Network> IntentAuthorization<N> {
    pub(in crate::transaction) fn read_le<R: Read>(signer: &Identity<N>, mut reader: R) -> IoResult<Self> {
        if Identity::read_le(&mut reader)? != *signer {
            return Err(error("Authorization address does not match the signer"));
        }
        Ok(Self(Self::read_signature(signer, reader)?))
    }

    pub(in crate::transaction) fn write_le<W: Write>(&self, signer: &Identity<N>, writer: W) -> IoResult<()> {
        Self::write_entry(signer, &self.0, writer)
    }

    /// A payer or voter has one kind byte. The signature follows its identity without another tag.
    pub(in crate::transaction) fn read_signature<R: Read>(
        signer: &Identity<N>,
        reader: R,
    ) -> IoResult<AccountSignature<N>> {
        match signer {
            Identity::Old(_) => Signature::read_le(reader).map(AccountSignature::Old),
            Identity::New(_) => IdentitySignature::read_le(reader).map(AccountSignature::New),
        }
    }

    pub(in crate::transaction) fn write_entry<W: Write>(
        signer: &Identity<N>,
        signature: &AccountSignature<N>,
        mut writer: W,
    ) -> IoResult<()> {
        match (signer, signature) {
            (Identity::Old(_), AccountSignature::Old(signature)) => {
                signer.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            (Identity::New(_), AccountSignature::New(signature)) => {
                signer.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            _ => Err(error("Signature kind does not match the signer")),
        }
    }
}

impl<N: Network> ToBytes for IntentAction<N> {
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        match self {
            Self::Call(call) => call.write_le(writer),
            Self::ProtocolVote(vote) => vote.write_action(writer),
        }
    }
}

impl<N: Network> ToBytes for IntentBody<N> {
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.header().write_body(&self.action, writer)
    }
}

impl<N: Network> IntentBody<N> {
    pub fn from_body_bytes(domain: IntentDomain, bytes: &[u8]) -> Result<Self> {
        let (header, action) = match domain {
            IntentDomain::Execution => {
                let body = SignedExecutionBody::from_bytes_le(bytes)?;
                (body.header, IntentAction::Call(body.call))
            }
            IntentDomain::Builtin => {
                let body = BuiltinBody::from_bytes_le(bytes)?;
                let BuiltinAction::ProtocolVote(vote) = body.action;
                (body.header, IntentAction::ProtocolVote(vote))
            }
        };
        let IntentHeader { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer } = header;
        Ok(Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer, action })
    }
}

impl<N: Network> ToBytes for SignedIntent<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.body.write_le(&mut writer)?;
        self.authorization.write_le(&self.body.signer, writer)
    }
}
