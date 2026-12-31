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

impl<N: Network> ToBytes for BuiltinAction<N> {
    /// Writes the tag of the action, then its arguments.
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        match self {
            Self::ProtocolVote(vote) => vote.write_action(writer),
        }
    }
}

impl<N: Network> ProtocolVote<N> {
    pub(in crate::transaction) fn write_action<W: Write>(&self, mut writer: W) -> IoResult<()> {
        PROTOCOL_VOTE_TAG.write_le(&mut writer)?;
        self.write_arguments(writer)
    }
}

impl<N: Network> FromBytes for BuiltinAction<N> {
    /// Reads the tag of the action, then its arguments. A tag of no action has no encoding.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        match u8::read_le(&mut reader)? {
            PROTOCOL_VOTE_TAG => Ok(Self::ProtocolVote(Box::new(ProtocolVote::read_arguments(reader)?))),
            _ => Err(error("Invalid built-in action tag")),
        }
    }
}

impl<N: Network> ToBytes for BuiltinBody<N> {
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.header.write_body(&self.action, writer)
    }
}

impl<N: Network> FromBytes for BuiltinBody<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        let (header, action) = IntentHeader::read_body(reader)?;
        Ok(Self { header, action })
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let body = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in built-in body");
        Ok(body)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> SignedBuiltin<N> {
    /// Reads the body and authorization without checking the signature.
    pub(in crate::transaction) fn read_unverified<R: Read>(mut reader: R) -> IoResult<Self> {
        let body = BuiltinBody::read_le(&mut reader)?;
        let authorization = IntentAuthorization::read_le(&body.header.signer, reader)?;
        Ok(Self { body, authorization })
    }
}

impl<N: Network> FromBytes for SignedBuiltin<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        let signed = Self::read_unverified(reader)?;
        signed.verify().map_err(|e| error(e.to_string()))?;
        Ok(signed)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let signed = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing bytes in built-in transaction");
        Ok(signed)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ToBytes for SignedBuiltin<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.body.write_le(&mut writer)?;
        self.authorization.write_le(&self.body.header.signer, writer)
    }
}
