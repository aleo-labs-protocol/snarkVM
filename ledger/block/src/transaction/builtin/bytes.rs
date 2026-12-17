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

impl<N: Network> ToBytes for BuiltinBody<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        CALL_VERSION.write_le(&mut writer)?;
        self.network.write_le(&mut writer)?;
        self.genesis.write_le(&mut writer)?;
        self.action.tag().write_le(&mut writer)?;
        self.action.write_arguments(&mut writer)?;
        self.salt.write_le(&mut writer)?;
        self.state_root.write_le(&mut writer)?;
        self.expires_at.write_le(&mut writer)?;
        self.base_fee.write_le(&mut writer)?;
        self.priority_fee.write_le(&mut writer)?;
        LEGACY_SIGNER_KIND.write_le(&mut writer)?;
        self.signer.write_le(writer)
    }
}

impl<N: Network> FromBytes for BuiltinBody<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        if u8::read_le(&mut reader)? != CALL_VERSION {
            return Err(error("Invalid built-in call version"));
        }
        let network = u16::read_le(&mut reader)?;
        let genesis = N::BlockHash::read_le(&mut reader)?;
        let tag = u8::read_le(&mut reader)?;
        let action = BuiltinAction::read_arguments(tag, &mut reader)?;
        let salt = <[u8; 32]>::read_le(&mut reader)?;
        let state_root = N::StateRoot::read_le(&mut reader)?;
        let expires_at = u32::read_le(&mut reader)?;
        let base_fee = u64::read_le(&mut reader)?;
        let priority_fee = u64::read_le(&mut reader)?;
        if u8::read_le(&mut reader)? != LEGACY_SIGNER_KIND {
            return Err(error("Invalid built-in signer kind"));
        }
        let signer = Address::read_le(reader)?;
        Ok(Self { network, genesis, state_root, expires_at, base_fee, priority_fee, salt, signer, action })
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

impl<N: Network> BuiltinAction<N> {
    fn write_arguments<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::BondValidator { withdrawal, amount, commission } => {
                write_address(withdrawal, &mut writer)?;
                amount.write_le(&mut writer)?;
                commission.write_le(writer)
            }
            Self::BondPublic { validator, withdrawal, amount } => {
                write_address(validator, &mut writer)?;
                write_address(withdrawal, &mut writer)?;
                amount.write_le(writer)
            }
            Self::UnbondPublic { staker, amount } => {
                write_address(staker, &mut writer)?;
                amount.write_le(writer)
            }
            Self::ClaimUnbondPublic { staker } => write_address(staker, writer),
            Self::SetValidatorState { is_open } => is_open.write_le(writer),
            Self::TransferPublic { recipient, amount } => {
                write_address(recipient, &mut writer)?;
                amount.write_le(writer)
            }
            Self::ProtocolVote(vote) => vote.write_arguments(writer),
        }
    }

    fn read_arguments<R: Read>(tag: u8, mut reader: R) -> IoResult<Self> {
        match tag {
            BOND_VALIDATOR_TAG => Ok(Self::BondValidator {
                withdrawal: read_address(&mut reader)?,
                amount: u64::read_le(&mut reader)?,
                commission: u8::read_le(reader)?,
            }),
            BOND_PUBLIC_TAG => Ok(Self::BondPublic {
                validator: read_address(&mut reader)?,
                withdrawal: read_address(&mut reader)?,
                amount: u64::read_le(reader)?,
            }),
            UNBOND_PUBLIC_TAG => {
                Ok(Self::UnbondPublic { staker: read_address(&mut reader)?, amount: u64::read_le(reader)? })
            }
            CLAIM_UNBOND_PUBLIC_TAG => Ok(Self::ClaimUnbondPublic { staker: read_address(reader)? }),
            SET_VALIDATOR_STATE_TAG => Ok(Self::SetValidatorState { is_open: bool::read_le(reader)? }),
            TRANSFER_PUBLIC_TAG => {
                Ok(Self::TransferPublic { recipient: read_address(&mut reader)?, amount: u64::read_le(reader)? })
            }
            PROTOCOL_VOTE_TAG => Ok(Self::ProtocolVote(Box::new(ProtocolVote::read_arguments(reader)?))),
            _ => Err(error("Invalid built-in function tag")),
        }
    }
}

/// Writes an address argument: the kind byte of an account address, then the address.
fn write_address<N: Network, W: Write>(address: &Address<N>, mut writer: W) -> IoResult<()> {
    LEGACY_SIGNER_KIND.write_le(&mut writer)?;
    address.write_le(writer)
}

/// Reads an address argument, and refuses a kind byte other than that of an account address.
fn read_address<N: Network, R: Read>(mut reader: R) -> IoResult<Address<N>> {
    if u8::read_le(&mut reader)? != LEGACY_SIGNER_KIND {
        return Err(error("Invalid built-in address kind"));
    }
    Address::read_le(reader)
}

impl<N: Network> BuiltinAuthorization<N> {
    pub(super) fn read_le<R: Read>(signer: &Address<N>, mut reader: R) -> IoResult<Self> {
        if u8::read_le(&mut reader)? != LEGACY_SIGNER_KIND {
            return Err(error("Invalid built-in authorization tag"));
        }
        if Address::read_le(&mut reader)? != *signer {
            return Err(error("Legacy authorization address does not match the signer"));
        }
        Ok(Self::Legacy(Signature::read_le(reader)?))
    }

    pub(super) fn write_le<W: Write>(&self, signer: &Address<N>, mut writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(signature) => {
                LEGACY_SIGNER_KIND.write_le(&mut writer)?;
                signer.write_le(&mut writer)?;
                signature.write_le(writer)
            }
        }
    }
}

impl<N: Network> SignedBuiltin<N> {
    /// Reads the body and authorization without checking the signature.
    pub(in crate::transaction) fn read_unverified<R: Read>(mut reader: R) -> IoResult<Self> {
        let body = BuiltinBody::read_le(&mut reader)?;
        let authorization = BuiltinAuthorization::read_le(&body.signer, reader)?;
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
        ensure!(bytes.is_empty(), "Trailing bytes in signed built-in call");
        Ok(signed)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ToBytes for SignedBuiltin<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.body.write_le(&mut writer)?;
        self.authorization.write_le(&self.body.signer, writer)
    }
}
