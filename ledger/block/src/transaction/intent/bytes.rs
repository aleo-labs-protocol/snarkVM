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
    /// Writes the body of a proof-less transaction: the version byte, the network ID and the genesis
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
        self.signer.kind().write_le(&mut writer)?;
        self.signer.write_identity(writer)
    }

    /// Reads the body of a proof-less transaction, as `write_body` writes it, and returns the header
    /// and the payload. Another version byte or signer kind has no encoding.
    pub(in crate::transaction) fn read_body<P: FromBytes, R: Read>(mut reader: R) -> IoResult<(Self, P)> {
        if u8::read_le(&mut reader)? != BODY_VERSION {
            return Err(error("Invalid proof-less transaction version"));
        }
        let network = u16::read_le(&mut reader)?;
        let genesis = N::BlockHash::read_le(&mut reader)?;
        let payload = P::read_le(&mut reader)?;
        let salt = <[u8; 32]>::read_le(&mut reader)?;
        let state_root = N::StateRoot::read_le(&mut reader)?;
        let expires_at = u32::read_le(&mut reader)?;
        let base_fee = u64::read_le(&mut reader)?;
        let priority_fee = u64::read_le(&mut reader)?;
        let signer = BuiltinAddress::read_identity(u8::read_le(&mut reader)?, reader)?;
        Ok((Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer }, payload))
    }
}

impl<N: Network> BuiltinAddress<N> {
    fn read_identity<R: Read>(kind: u8, reader: R) -> IoResult<Self> {
        match kind {
            0 => Ok(Self::Legacy(Address::read_le(reader)?)),
            1 => Ok(Self::Transparent(TAddress::read_le(reader)?)),
            _ => Err(error("Invalid built-in address kind")),
        }
    }

    fn write_identity<W: Write>(&self, writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(address) => address.write_le(writer),
            Self::Transparent(address) => address.write_le(writer),
        }
    }

    const fn kind(self) -> u8 {
        match self {
            Self::Legacy(_) => 0,
            Self::Transparent(_) => 1,
        }
    }
}

impl<N: Network> IntentAuthorization<N> {
    pub(in crate::transaction) fn read_le<R: Read>(signer: &BuiltinAddress<N>, mut reader: R) -> IoResult<Self> {
        let tag = u8::read_le(&mut reader)?;
        match (tag, *signer) {
            (0, BuiltinAddress::Legacy(address)) => {
                if Address::read_le(&mut reader)? != address {
                    return Err(error("Legacy authorization address does not match the signer"));
                }
                Ok(Self::Legacy(Signature::read_le(reader)?))
            }
            (1, BuiltinAddress::Transparent(address)) => {
                if TAddress::read_le(&mut reader)? != address {
                    return Err(error("New authorization address does not match the signer"));
                }
                Ok(Self::Transparent(IdentitySignature::read_le(reader)?))
            }
            _ => Err(error("Invalid built-in authorization tag for the signer")),
        }
    }

    pub(in crate::transaction) fn write_le<W: Write>(&self, signer: &BuiltinAddress<N>, mut writer: W) -> IoResult<()> {
        match (self, signer) {
            (Self::Legacy(signature), BuiltinAddress::Legacy(address)) => {
                0u8.write_le(&mut writer)?;
                address.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            (Self::Transparent(sig), BuiltinAddress::Transparent(address)) => {
                1u8.write_le(&mut writer)?;
                address.write_le(&mut writer)?;
                sig.write_le(writer)
            }
            _ => Err(error("Built-in authorization does not match the signer")),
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
    pub fn from_body_bytes(domain: ProoflessDomain, bytes: &[u8]) -> Result<Self> {
        let (header, action) = match domain {
            ProoflessDomain::Execution => {
                let body = ProoflessBody::from_bytes_le(bytes)?;
                (body.header, IntentAction::Call(body.call))
            }
            ProoflessDomain::Builtin => {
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
