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

use crate::{
    Address,
    ComputeKeyCache,
    Field,
    IdentitySignature,
    KemBinding,
    MlDsa65SigningKey,
    P521SigningKey,
    PrivateKey,
    Signature,
    TAddress,
    ZSigningKey,
};

use crate::{Deserialize, Deserializer, Display, Formatter, Serialize, Serializer, de};
use snarkvm_console_network::prelude::*;
use std::io;

const LEGACY: u8 = 0;
const ML_DSA_65: u8 = 1;
const P521: u8 = 2;

/// The account that is authorized to sign as a validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValidatorIdentity<N: Network> {
    Legacy(Address<N>),
    Transparent(TAddress),
}

impl<N: Network> From<Address<N>> for ValidatorIdentity<N> {
    fn from(address: Address<N>) -> Self {
        Self::Legacy(address)
    }
}

impl<N: Network> ToBytes for ValidatorIdentity<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(address) => {
                0u8.write_le(&mut writer)?;
                address.write_le(writer)
            }
            Self::Transparent(address) => {
                1u8.write_le(&mut writer)?;
                address.write_le(writer)
            }
        }
    }
}

impl<N: Network> FromBytes for ValidatorIdentity<N> {
    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let identity = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing validator identity bytes");
        Ok(identity)
    }

    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        match u8::read_le(&mut reader)? {
            0 => Ok(Self::Legacy(Address::read_le(reader)?)),
            1 => Ok(Self::Transparent(TAddress::read_le(reader)?)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unsupported validator identity")),
        }
    }
}

impl<N: Network> Display for ValidatorIdentity<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Legacy(a) => Display::fmt(a, f),
            Self::Transparent(a) => Display::fmt(a, f),
        }
    }
}

impl<N: Network> Serialize for ValidatorIdentity<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize_with_size_encoding(self, serializer)
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for ValidatorIdentity<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !deserializer.is_human_readable() {
            return FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "validator identity");
        }
        let text = String::deserialize(deserializer)?;
        if text.len() == TAddress::TEXT_LENGTH {
            text.parse().map(Self::Transparent).map_err(de::Error::custom)
        } else {
            text.parse().map(Self::Legacy).map_err(de::Error::custom)
        }
    }
}

impl<N: Network> ValidatorIdentity<N> {
    pub fn legacy(self) -> Result<Address<N>> {
        match self {
            Self::Legacy(address) => Ok(address),
            Self::Transparent(_) => bail!("Expected a legacy validator"),
        }
    }
}

/// The private key used to authorize a validator's consensus messages.
pub enum ValidatorSigningKey<N: Network> {
    Legacy(PrivateKey<N>),
    P521(Box<P521SigningKey>, KemBinding),
    MlDsa65(Box<MlDsa65SigningKey>, KemBinding),
}

/// An authorization for one consensus message.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidatorSignature<N: Network> {
    Legacy(Signature<N>),
    Transparent(IdentitySignature),
}

/// The role determines the personalization of a validator signature.
pub enum ValidatorSigningContext<'a, N: Network> {
    BatchAuthor { batch_id: Field<N> },
    BatchEndorsement { batch_id: Field<N> },
    PeerAuth { binding: &'a [u8] },
    P2pPeer { binding: &'a [u8] },
}

impl<N: Network> ValidatorSigningContext<'_, N> {
    fn domain(&self) -> &'static [u8; 16] {
        match self {
            Self::BatchAuthor { .. } => b"Aleo_Sig_Propose",
            Self::BatchEndorsement { .. } => b"Aleo_Sig_Endorse",
            Self::PeerAuth { .. } => b"Aleo_Sig_BftPeer",
            Self::P2pPeer { .. } => b"Aleo_Sig_P2pPeer",
        }
    }

    fn transparent_message(&self) -> Result<Vec<u8>> {
        match self {
            Self::BatchAuthor { batch_id } | Self::BatchEndorsement { batch_id } => batch_id.to_bytes_le(),
            Self::PeerAuth { binding } | Self::P2pPeer { binding } => Ok(binding.to_vec()),
        }
    }
}

impl<N: Network> ValidatorSigningKey<N> {
    /// Returns the public identity bound to this signing key.
    pub fn identity(&self) -> Result<ValidatorIdentity<N>> {
        Ok(match self {
            Self::Legacy(key) => ValidatorIdentity::Legacy(Address::try_from(key)?),
            Self::P521(key, kem) => ValidatorIdentity::Transparent(TAddress::from_signer(ZSigningKey::P521(key), *kem)),
            Self::MlDsa65(key, kem) => {
                ValidatorIdentity::Transparent(TAddress::from_signer(ZSigningKey::MlDsa65(key), *kem))
            }
        })
    }

    /// Signs a consensus message with this validator's key.
    pub fn sign<R: Rng + CryptoRng>(
        &self,
        context: &ValidatorSigningContext<'_, N>,
        rng: &mut R,
    ) -> Result<ValidatorSignature<N>> {
        Ok(match self {
            Self::Legacy(key) => ValidatorSignature::Legacy(match context {
                ValidatorSigningContext::BatchAuthor { batch_id, .. }
                | ValidatorSigningContext::BatchEndorsement { batch_id, .. } => key.sign(&[*batch_id], rng)?,
                ValidatorSigningContext::PeerAuth { binding, .. }
                | ValidatorSigningContext::P2pPeer { binding, .. } => key.sign_bytes(binding, rng)?,
            }),
            Self::P521(key, kem) => ValidatorSignature::Transparent(IdentitySignature::sign(
                ZSigningKey::P521(key),
                *kem,
                context.domain(),
                &context.transparent_message()?,
            )?),
            Self::MlDsa65(key, kem) => ValidatorSignature::Transparent(IdentitySignature::sign_validator_ml_dsa(
                key,
                *kem,
                context.domain(),
                &context.transparent_message()?,
                rng,
            )?),
        })
    }
}

impl<N: Network> ValidatorSignature<N> {
    /// Derives the claimed identity from the public key. Verification authenticates the claim.
    pub fn identity(&self) -> Result<ValidatorIdentity<N>> {
        Ok(match self {
            Self::Legacy(signature) => ValidatorIdentity::Legacy(signature.to_address()),
            Self::Transparent(sig) => ValidatorIdentity::Transparent(sig.identity()),
        })
    }

    /// Checks the signature and returns the authenticated validator identity.
    pub fn verify(&self, context: &ValidatorSigningContext<'_, N>) -> Result<ValidatorIdentity<N>> {
        match self {
            Self::Legacy(signature) => {
                let address = match context {
                    ValidatorSigningContext::BatchAuthor { batch_id, .. }
                    | ValidatorSigningContext::BatchEndorsement { batch_id, .. } => signature
                        .verify_and_recover_signer(&[*batch_id])
                        .ok_or_else(|| anyhow!("Invalid legacy batch signature"))?,
                    ValidatorSigningContext::PeerAuth { binding, .. }
                    | ValidatorSigningContext::P2pPeer { binding, .. } => {
                        let address = signature.to_address();
                        ensure!(signature.verify_bytes(&address, binding), "Invalid legacy peer signature");
                        address
                    }
                };
                Ok(ValidatorIdentity::Legacy(address))
            }
            Self::Transparent(sig) => {
                sig.verify(context.domain(), &context.transparent_message()?)?;
                Ok(ValidatorIdentity::Transparent(sig.identity()))
            }
        }
    }

    /// Verifies the message and its binding to an expected validator identity.
    pub fn verify_for(&self, identity: &ValidatorIdentity<N>, context: &ValidatorSigningContext<'_, N>) -> Result<()> {
        ensure!(self.verify(context)? == *identity, "Validator signature does not match the expected identity");
        Ok(())
    }

    /// Returns the unwrapped signature in the legacy scheme.
    pub const fn as_legacy(&self) -> Option<&Signature<N>> {
        match self {
            Self::Legacy(signature) => Some(signature),
            _ => None,
        }
    }

    /// Reads a signed envelope using the supplied cache for any legacy compute key.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        Self::read_envelope(reader, |reader| Signature::read_le_with_cache(reader, unchecked, cache))
    }

    fn read_envelope<R: Read>(mut reader: R, read_legacy: impl FnOnce(R) -> IoResult<Signature<N>>) -> IoResult<Self> {
        match u8::read_le(&mut reader)? {
            LEGACY => Ok(Self::Legacy(read_legacy(reader)?)),
            tag @ (ML_DSA_65 | P521) => Ok(Self::Transparent(IdentitySignature::read_tagged(tag, reader)?)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unknown validator signature scheme")),
        }
    }
}

impl<N: Network> FromBytes for ValidatorSignature<N> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_envelope(reader, Signature::read_le)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let signature = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Unexpected bytes after validator signature");
        Ok(signature)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl<N: Network> ToBytes for ValidatorSignature<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::Legacy(signature) => {
                LEGACY.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            Self::Transparent(sig) => sig.write_le(writer),
        }
    }
}
