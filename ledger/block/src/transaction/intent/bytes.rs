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
        LEGACY_SIGNER_KIND.write_le(&mut writer)?;
        self.signer.write_le(writer)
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
        if u8::read_le(&mut reader)? != LEGACY_SIGNER_KIND {
            return Err(error("Invalid proof-less transaction signer kind"));
        }
        let signer = Address::read_le(reader)?;
        Ok((Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer }, payload))
    }
}

impl<N: Network> IntentAuthorization<N> {
    /// Reads the authorization that follows the body of `signer`.
    pub(in crate::transaction) fn read_le<R: Read>(signer: &Address<N>, mut reader: R) -> IoResult<Self> {
        if u8::read_le(&mut reader)? != LEGACY_SIGNER_KIND {
            return Err(error("Invalid proof-less transaction authorization tag"));
        }
        if Address::read_le(&mut reader)? != *signer {
            return Err(error("Legacy authorization address does not match the signer"));
        }
        Ok(Self::Legacy(Signature::read_le(reader)?))
    }

    /// Writes the authorization that follows the body of `signer`.
    pub(in crate::transaction) fn write_le<W: Write>(&self, signer: &Address<N>, mut writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(signature) => {
                LEGACY_SIGNER_KIND.write_le(&mut writer)?;
                signer.write_le(&mut writer)?;
                signature.write_le(writer)
            }
        }
    }
}
