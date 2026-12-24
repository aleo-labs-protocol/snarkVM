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
    IdentitySigningKey,
    MlDsa65SigningKey,
    P521SigningKey,
    PrivateKey,
    ReceiveHash,
    ShortIdentity,
    Signature,
    identity::{BFT_PEER_DOMAIN, ENDORSE_DOMAIN, LEGACY, ML_DSA_65, P2P_PEER_DOMAIN, P521, PROPOSE_DOMAIN},
};

use crate::{AccountSignature, Identity};
use snarkvm_console_network::prelude::*;
use std::io;

/// The private key used to authorize a validator's consensus messages.
pub enum ValidatorSigningKey<N: Network> {
    Legacy(PrivateKey<N>),
    P521(Box<P521SigningKey>, ReceiveHash),
    MlDsa65(Box<MlDsa65SigningKey>, ReceiveHash),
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
            Self::BatchAuthor { .. } => PROPOSE_DOMAIN,
            Self::BatchEndorsement { .. } => ENDORSE_DOMAIN,
            Self::PeerAuth { .. } => BFT_PEER_DOMAIN,
            Self::P2pPeer { .. } => P2P_PEER_DOMAIN,
        }
    }

    fn identity_message(&self) -> Result<Vec<u8>> {
        match self {
            Self::BatchAuthor { batch_id } | Self::BatchEndorsement { batch_id } => batch_id.to_bytes_le(),
            Self::PeerAuth { binding } | Self::P2pPeer { binding } => Ok(binding.to_vec()),
        }
    }
}

impl<N: Network> ValidatorSigningKey<N> {
    /// Returns the public identity bound to this signing key.
    pub fn identity(&self) -> Result<Identity<N>> {
        Ok(match self {
            Self::Legacy(key) => Identity::Old(Address::try_from(key)?),
            Self::P521(key, kem) => Identity::New(ShortIdentity::from_signer(IdentitySigningKey::P521(key), *kem)),
            Self::MlDsa65(key, kem) => {
                Identity::New(ShortIdentity::from_signer(IdentitySigningKey::MlDsa65(key), *kem))
            }
        })
    }

    /// Signs a consensus message with this validator's key.
    pub fn sign<R: Rng + CryptoRng>(
        &self,
        context: &ValidatorSigningContext<'_, N>,
        rng: &mut R,
    ) -> Result<AccountSignature<N>> {
        Ok(match self {
            Self::Legacy(key) => AccountSignature::Old(match context {
                ValidatorSigningContext::BatchAuthor { batch_id, .. }
                | ValidatorSigningContext::BatchEndorsement { batch_id, .. } => key.sign(&[*batch_id], rng)?,
                ValidatorSigningContext::PeerAuth { binding, .. }
                | ValidatorSigningContext::P2pPeer { binding, .. } => key.sign_bytes(binding, rng)?,
            }),
            Self::P521(key, kem) => AccountSignature::New(IdentitySignature::sign(
                IdentitySigningKey::P521(key),
                *kem,
                context.domain(),
                &context.identity_message()?,
            )?),
            Self::MlDsa65(key, kem) => AccountSignature::New(IdentitySignature::sign_validator_ml_dsa(
                key,
                *kem,
                context.domain(),
                &context.identity_message()?,
                rng,
            )?),
        })
    }
}

impl<N: Network> AccountSignature<N> {
    /// Derives the claimed identity from the public key. Verification authenticates the claim.
    pub fn identity(&self) -> Result<Identity<N>> {
        Ok(match self {
            Self::Old(signature) => Identity::Old(signature.to_address()),
            Self::New(sig) => Identity::New(sig.identity()),
        })
    }

    /// Checks the signature and returns the authenticated validator identity.
    pub fn verify(&self, context: &ValidatorSigningContext<'_, N>) -> Result<Identity<N>> {
        match self {
            Self::Old(signature) => {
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
                Ok(Identity::Old(address))
            }
            Self::New(sig) => {
                sig.verify(context.domain(), &context.identity_message()?)?;
                Ok(Identity::New(sig.identity()))
            }
        }
    }

    /// Verifies the message and its binding to an expected validator identity.
    pub fn verify_for(&self, identity: &Identity<N>, context: &ValidatorSigningContext<'_, N>) -> Result<()> {
        ensure!(self.verify(context)? == *identity, "Validator signature does not match the expected identity");
        Ok(())
    }

    /// Returns the unwrapped signature in the legacy scheme.
    pub const fn as_legacy(&self) -> Option<&Signature<N>> {
        match self {
            Self::Old(signature) => Some(signature),
            _ => None,
        }
    }

    /// Reads a signed envelope using the supplied cache for any legacy compute key.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        Self::read_envelope(reader, |reader| Signature::read_le_with_cache(reader, unchecked, cache))
    }

    fn read_envelope<R: Read>(mut reader: R, read_legacy: impl FnOnce(R) -> IoResult<Signature<N>>) -> IoResult<Self> {
        match u8::read_le(&mut reader)? {
            LEGACY => Ok(Self::Old(read_legacy(reader)?)),
            tag @ (ML_DSA_65 | P521) => Ok(Self::New(IdentitySignature::read_tagged(tag, reader)?)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unknown validator signature scheme")),
        }
    }
}

impl<N: Network> FromBytes for AccountSignature<N> {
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

impl<N: Network> ToBytes for AccountSignature<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::Old(signature) => {
                LEGACY.write_le(&mut writer)?;
                signature.write_le(writer)
            }
            Self::New(sig) => sig.write_le(writer),
        }
    }
}
