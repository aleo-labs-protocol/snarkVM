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

use std::io::{Error as IoError, ErrorKind};

use ml_dsa::{MlDsa65, Signature as MlDsaSignature, SigningKey};
pub use p521::ecdsa::SigningKey as P521SigningKey;
use p521::ecdsa::{Signature as P521Signature, VerifyingKey as P521VerifyingKey, signature::MultipartSigner};
use snarkvm_console_network::{Blake2b512, ECDSAP521Sha512, MLDSA65, Network};

use crate::{
    Address,
    Deserialize,
    Deserializer,
    Display,
    Error,
    Formatter,
    FromBytes,
    FromBytesDeserializer,
    FromStr,
    IoResult,
    Itertools,
    LongBech32m,
    Read,
    Result,
    Serialize,
    Serializer,
    Signature,
    ToBytes,
    ToBytesSerializer,
    Write,
    anyhow,
    bail,
    bech32,
    de,
    ensure,
    fmt,
};

const ID_VERSION: u8 = 1;
const SHORT_IDENTITY_BYTES: usize = 1 + 64;
const SHORT_IDENTITY_TEXT_LENGTH: usize = 115;
const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleo");
pub(super) const LEGACY: u8 = 0;
pub(super) const ML_DSA_65: u8 = 1;
pub(super) const P521: u8 = 2;
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
const P521_PUBLIC_KEY_BYTES: usize = 67;
const P521_SIGNATURE_BYTES: usize = 132;
const ML_KEM_768_KEY_BYTES: usize = 1184;

const SPEND_DOMAIN: &[u8; 16] = b"Aleo_Id_SpendKey";
const RECEIVE_DOMAIN: &[u8; 16] = b"Aleo_Id_RecvKeys";
const IDENTITY_DOMAIN: &[u8; 16] = b"Aleo_Id_Identity";
const KEYLESS_DOMAIN: &[u8; 16] = b"Aleo_Id_NoSigner";
const EXECUTION_DOMAIN: &[u8; 16] = b"Aleo_Sig_PubCall";
const BUILTIN_CALL_DOMAIN: &[u8; 16] = b"Aleo_Sig_BuiltIn";
const VOTE_DOMAIN: &[u8; 16] = b"Aleo_Sig_VoteMsg";
pub(super) const PROPOSE_DOMAIN: &[u8; 16] = b"Aleo_Sig_Propose";
pub(super) const ENDORSE_DOMAIN: &[u8; 16] = b"Aleo_Sig_Endorse";
pub(super) const BFT_PEER_DOMAIN: &[u8; 16] = b"Aleo_Sig_BftPeer";
pub(super) const P2P_PEER_DOMAIN: &[u8; 16] = b"Aleo_Sig_P2pPeer";

/// An old address or the short form of a new identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Identity<N: Network> {
    Old(Address<N>),
    New(ShortIdentity),
}

impl<N: Network> crate::Ternary for Identity<N> {
    type Boolean = snarkvm_console_types::Boolean<N>;
    type Output = Self;

    fn ternary(condition: &Self::Boolean, first: &Self, second: &Self) -> Self {
        if **condition { *first } else { *second }
    }
}

impl<N: Network> From<Address<N>> for Identity<N> {
    fn from(address: Address<N>) -> Self {
        Self::Old(address)
    }
}

impl<N: Network> ToBytes for Identity<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        match self {
            Self::Old(address) => {
                0u8.write_le(&mut writer)?;
                address.write_le(writer)
            }
            Self::New(address) => {
                1u8.write_le(&mut writer)?;
                address.write_le(writer)
            }
        }
    }
}

impl<N: Network> FromBytes for Identity<N> {
    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let identity = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing identity bytes");
        Ok(identity)
    }

    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        match u8::read_le(&mut reader)? {
            0 => Ok(Self::Old(Address::read_le(reader)?)),
            1 => Ok(Self::New(ShortIdentity::read_le(reader)?)),
            _ => Err(IoError::new(ErrorKind::InvalidData, "Unsupported identity")),
        }
    }
}

impl<N: Network> Display for Identity<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Old(a) => Display::fmt(a, f),
            Self::New(a) => Display::fmt(a, f),
        }
    }
}

impl<N: Network> FromStr for Identity<N> {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if text.len() == ShortIdentity::TEXT_LENGTH { text.parse().map(Self::New) } else { text.parse().map(Self::Old) }
    }
}

impl<N: Network> Serialize for Identity<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize_with_size_encoding(self, serializer)
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for Identity<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !deserializer.is_human_readable() {
            return FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "identity");
        }
        String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
    }
}

impl<N: Network> Identity<N> {
    pub fn legacy(self) -> Result<Address<N>> {
        match self {
            Self::Old(address) => Ok(address),
            Self::New(_) => bail!("Expected an old address"),
        }
    }
}

/// A signature from an old account or a new identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AccountSignature<N: Network> {
    Old(Signature<N>),
    New(IdentitySignature),
}

fn personalized(domain: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = Blake2b512::new(domain);
    for part in parts {
        // The in-memory hasher consumes the complete slice and always returns Ok.
        hash.write_all(part).expect("Writing to the BLAKE2b state cannot fail");
    }
    hash.finalize()
}

/// A borrowed signing credential for a new identity.
#[derive(Clone, Copy)]
pub enum IdentitySigningKey<'a> {
    P521(&'a P521SigningKey),
    MlDsa65(&'a MlDsa65SigningKey),
}

/// An ML-DSA-65 signing key derived from a FIPS 204 key-generation seed.
pub struct MlDsa65SigningKey(SigningKey<MlDsa65>);

impl MlDsa65SigningKey {
    /// Derives a signing key from a 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_seed(seed.into()))
    }

    /// Returns the canonical 1,952-byte FIPS 204 public key.
    pub fn public_key(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_BYTES] {
        self.0.as_ref().encode().into()
    }
}

/// Returns the canonical 67-byte compressed SEC1 public key.
pub fn p521_builtin_public_key(key: &P521SigningKey) -> [u8; P521_PUBLIC_KEY_BYTES] {
    let point = key.verifying_key().to_sec1_point(true);
    let mut public_key = [0; P521_PUBLIC_KEY_BYTES];
    public_key.copy_from_slice(point.as_bytes());
    public_key
}

fn parse_p521_public_key(public_key: &[u8]) -> Result<P521VerifyingKey> {
    ensure!(
        public_key.len() == P521_PUBLIC_KEY_BYTES && matches!(public_key[0], 0x02 | 0x03),
        "Expected a compressed 67-byte P-521 public key"
    );
    Ok(P521VerifyingKey::from_sec1_bytes(public_key)?)
}

fn parse_p521_signature(signature: &[u8]) -> Result<P521Signature> {
    Ok(P521Signature::from_slice(signature)?)
}

fn parse_ml_dsa_65_signature(signature: &[u8]) -> Result<MlDsaSignature<MlDsa65>> {
    MlDsaSignature::try_from(signature).map_err(|_| anyhow!("Invalid ML-DSA-65 signature encoding"))
}

/// The receiving hash. Its preimage includes the encryption scheme, which is hidden from verifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReceiveHash([u8; 64]);

impl ReceiveHash {
    /// The public-only receiving hash with the all-zero tag.
    pub const ZERO_TAG: Self = Self([
        33, 249, 213, 24, 134, 149, 0, 169, 77, 233, 199, 75, 107, 132, 177, 1, 217, 191, 55, 190, 133, 46, 192, 1, 41,
        20, 96, 61, 72, 106, 120, 152, 57, 108, 74, 247, 70, 15, 177, 62, 43, 215, 12, 230, 157, 238, 109, 118, 34,
        124, 149, 239, 217, 28, 77, 64, 68, 38, 199, 81, 100, 249, 55, 13,
    ]);

    pub fn public_only(tag: [u8; 64]) -> Self {
        Self(personalized(RECEIVE_DOMAIN, &[&[0], &tag]))
    }

    /// Commits to a public nk commitment and a wallet-validated ML-KEM-768 encapsulation key.
    pub fn from_receiving_keys(ek: &[u8; ML_KEM_768_KEY_BYTES], nk_pub: [u8; 64]) -> Self {
        Self(personalized(RECEIVE_DOMAIN, &[&[1], &nk_pub, ek]))
    }

    /// Wraps a wallet-supplied receive hash without validating a receiving bundle.
    pub fn from_digest(digest: [u8; 64]) -> Self {
        Self(digest)
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl FromBytes for ReceiveHash {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Ok(Self(<[u8; 64]>::read_le(reader)?))
    }
}

impl ToBytes for ReceiveHash {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(&self.0)
    }
}

/// A short account identity. Its version is independent of both key schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShortIdentity([u8; SHORT_IDENTITY_BYTES]);

impl ShortIdentity {
    /// Reserved for identities without a signing key. No such identity is issued in version 1.
    pub const KEYLESS_DOMAIN: &'static [u8; 16] = KEYLESS_DOMAIN;
    /// The size of the canonical binary address in bytes.
    pub const SIZE_IN_BYTES: usize = SHORT_IDENTITY_BYTES;
    pub const TEXT_LENGTH: usize = SHORT_IDENTITY_TEXT_LENGTH;

    /// Derives an address from the FIPS 204 encoding of an ML-DSA-65 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8]) -> Result<Self> {
        Self::from_ml_dsa_65_public_key_with_binding(public_key, ReceiveHash::ZERO_TAG)
    }

    /// Derives the identity for an explicit receiving commitment.
    pub fn from_ml_dsa_65_public_key_with_binding(public_key: &[u8], binding: ReceiveHash) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        Ok(Self::from_spend(&Self::spend_hash(ML_DSA_65, public_key), binding))
    }

    /// Derives an account address from the canonical compressed SEC1 encoding of a P-521 public key.
    pub fn from_p521_public_key(public_key: &[u8]) -> Result<Self> {
        Self::from_p521_public_key_with_binding(public_key, ReceiveHash::ZERO_TAG)
    }

    /// Derives the identity for an explicit receiving commitment.
    pub fn from_p521_public_key_with_binding(public_key: &[u8], binding: ReceiveHash) -> Result<Self> {
        parse_p521_public_key(public_key)?;
        Ok(Self::from_spend(&Self::spend_hash(P521, public_key), binding))
    }

    /// Returns the 64 bytes an external signer signs for the ARC-54 context and canonical message.
    pub fn signing_digest(&self, context: &[u8; 16], message: &[u8]) -> [u8; 64] {
        personalized(context, &[self.as_bytes(), message])
    }

    pub(super) fn spend_hash(scheme: u8, key: &[u8]) -> [u8; 64] {
        personalized(SPEND_DOMAIN, &[&[scheme], key])
    }

    pub fn from_spend(spend: &[u8; 64], kem: ReceiveHash) -> Self {
        let digest = personalized(IDENTITY_DOMAIN, &[spend, &kem.0]);
        let mut bytes = [0; SHORT_IDENTITY_BYTES];
        bytes[0] = ID_VERSION;
        bytes[1..].copy_from_slice(&digest);
        Self(bytes)
    }

    pub fn from_signer(key: IdentitySigningKey<'_>, kem: ReceiveHash) -> Self {
        let spend = match key {
            IdentitySigningKey::MlDsa65(key) => Self::spend_hash(ML_DSA_65, &key.public_key()),
            IdentitySigningKey::P521(key) => Self::spend_hash(P521, &p521_builtin_public_key(key)),
        };
        Self::from_spend(&spend, kem)
    }

    /// Returns the canonical binary address used as the account key.
    pub const fn as_bytes(&self) -> &[u8; SHORT_IDENTITY_BYTES] {
        &self.0
    }
}

impl TryFrom<[u8; SHORT_IDENTITY_BYTES]> for ShortIdentity {
    type Error = Error;

    fn try_from(bytes: [u8; SHORT_IDENTITY_BYTES]) -> Result<Self> {
        ensure!(bytes[0] == ID_VERSION, "Unsupported identity version: {}", bytes[0]);
        Ok(Self(bytes))
    }
}

impl Display for ShortIdentity {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        bech32::encode_lower_to_fmt::<bech32::Bech32m, _>(f, HRP, self.as_bytes()).map_err(|_| fmt::Error)
    }
}

impl FromStr for ShortIdentity {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.bytes().all(|b| !b.is_ascii_uppercase()), "Expected a lowercase identity");
        ensure!(
            text.len() == SHORT_IDENTITY_TEXT_LENGTH,
            "Expected a {SHORT_IDENTITY_TEXT_LENGTH}-character short identity"
        );
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32m>(text)?;
        ensure!(checked.hrp() == HRP, "Invalid short identity prefix");
        checked.validate_segwit_padding()?;
        let bytes = checked
            .byte_iter()
            .collect_array()
            .ok_or_else(|| anyhow!("Expected {SHORT_IDENTITY_BYTES} short identity bytes"))?;
        Self::try_from(bytes)
    }
}

impl ToBytes for ShortIdentity {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(self.as_bytes())
    }
}

impl FromBytes for ShortIdentity {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let mut bytes = [0; SHORT_IDENTITY_BYTES];
        reader.read_exact(&mut bytes)?;
        Self::try_from(bytes).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Self::try_from(<[u8; SHORT_IDENTITY_BYTES]>::try_from(bytes)?)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl Serialize for ShortIdentity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize(self, serializer)
        }
    }
}

impl<'de> Deserialize<'de> for ShortIdentity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
        } else {
            FromBytesDeserializer::<Self>::deserialize(deserializer, "short identity", SHORT_IDENTITY_BYTES)
        }
    }
}

/// A canonical identity signature. The encoding is scheme, public key, KEM binding and signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentitySignature(Box<[u8]>);

impl IdentitySignature {
    /// Provisional text prefix for CLI exchange. ARC-54 specifies the binary signature.
    const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("signid");
    pub const ML_DSA_SIZE: usize = 1 + ML_DSA_65_PUBLIC_KEY_BYTES + 64 + ML_DSA_65_SIGNATURE_BYTES;
    pub const P521_SIZE: usize = 1 + P521_PUBLIC_KEY_BYTES + 64 + P521_SIGNATURE_BYTES;

    pub fn sign_execution(key: IdentitySigningKey<'_>, kem: ReceiveHash, body: &[u8]) -> Result<Self> {
        Self::sign(key, kem, EXECUTION_DOMAIN, body)
    }

    pub fn verify_execution(&self, address: ShortIdentity, body: &[u8]) -> Result<()> {
        ensure!(address == self.identity(), "Mismatched signing identity");
        self.verify(EXECUTION_DOMAIN, body)
    }

    pub fn sign_builtin(key: IdentitySigningKey<'_>, kem: ReceiveHash, body: &[u8]) -> Result<Self> {
        Self::sign(key, kem, BUILTIN_CALL_DOMAIN, body)
    }

    pub(super) fn sign(
        key: IdentitySigningKey<'_>,
        kem: ReceiveHash,
        domain: &[u8; 16],
        message: &[u8],
    ) -> Result<Self> {
        let digest = ShortIdentity::from_signer(key, kem).signing_digest(domain, message);
        match key {
            IdentitySigningKey::P521(k) => {
                let sig: P521Signature = k.try_multipart_sign(&[&digest])?;
                Ok(Self::encode(P521, &p521_builtin_public_key(k), kem, &sig.normalize_s().to_bytes()))
            }
            IdentitySigningKey::MlDsa65(k) => {
                let sig =
                    k.0.expanded_key()
                        .sign_deterministic(&digest, &[])
                        .map_err(|_| anyhow!("Failed to sign with ML-DSA-65"))?;
                Ok(Self::encode(ML_DSA_65, &k.public_key(), kem, &sig.encode()))
            }
        }
    }

    fn encode(scheme: u8, public_key: &[u8], receive: ReceiveHash, signature: &[u8]) -> Self {
        Self([&[scheme][..], public_key, receive.as_bytes(), signature].concat().into_boxed_slice())
    }

    /// Constructs a canonical signature from an external signer. The caller verifies the message separately.
    pub fn from_parts(scheme: u8, public_key: &[u8], receive: ReceiveHash, signature: &[u8]) -> Result<Self> {
        match scheme {
            ML_DSA_65 => {
                ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Invalid ML-DSA-65 key size");
                parse_ml_dsa_65_signature(signature)?;
            }
            P521 => {
                parse_p521_public_key(public_key)?;
                parse_p521_signature(signature)?;
            }
            _ => return Err(anyhow!("Unknown signature scheme")),
        }
        Ok(Self::encode(scheme, public_key, receive, signature))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(super) fn sign_validator_ml_dsa<R: crate::Rng + crate::CryptoRng>(
        key: &MlDsa65SigningKey,
        kem: ReceiveHash,
        domain: &[u8; 16],
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let address = ShortIdentity::from_signer(IdentitySigningKey::MlDsa65(key), kem);
        let digest = address.signing_digest(domain, message);
        let signature = key
            .0
            .expanded_key()
            .sign_randomized(&digest, &[], rng)
            .map_err(|_| anyhow!("Failed to sign validator message"))?;
        Ok(Self::encode(ML_DSA_65, &key.public_key(), kem, &signature.encode()))
    }

    pub fn is_ml_dsa_65(&self) -> bool {
        self.0[0] == ML_DSA_65
    }

    /// Returns the public key, receive hash and raw signature for the scheme.
    pub fn parts(&self) -> (&[u8], ReceiveHash, &[u8]) {
        let (key, tail) =
            self.0[1..].split_at(if self.is_ml_dsa_65() { ML_DSA_65_PUBLIC_KEY_BYTES } else { P521_PUBLIC_KEY_BYTES });
        // Both constructors and the decoder enforce a 64-byte binding between the key and signature.
        let (kem, sig) = tail.split_first_chunk::<64>().expect("Identity signatures have a fixed-size KEM binding");
        (key, ReceiveHash(*kem), sig)
    }

    /// Signs the function tag and the compact vote bytes under the identity vote domain.
    pub fn sign_vote(key: IdentitySigningKey<'_>, kem: ReceiveHash, fields: &[u8]) -> Result<Self> {
        Self::sign(key, kem, VOTE_DOMAIN, fields)
    }

    pub fn verify_vote(&self, identity: ShortIdentity, fields: &[u8]) -> bool {
        self.identity() == identity && self.verify(VOTE_DOMAIN, fields).is_ok()
    }

    pub fn receive_hash(&self) -> ReceiveHash {
        self.parts().1
    }

    pub fn identity(&self) -> ShortIdentity {
        let (key, kem, _) = self.parts();
        ShortIdentity::from_spend(&ShortIdentity::spend_hash(self.0[0], key), kem)
    }

    pub fn verify_builtin(&self, address: ShortIdentity, body: &[u8]) -> Result<()> {
        ensure!(address == self.identity(), "Mismatched signing identity");
        self.verify(BUILTIN_CALL_DOMAIN, body)
    }

    pub(super) fn verify(&self, domain: &[u8; 16], message: &[u8]) -> Result<()> {
        let (key, _, sig) = self.parts();
        let digest = self.identity().signing_digest(domain, message);
        if self.is_ml_dsa_65() {
            ensure!(MLDSA65::verify(sig, key, &digest, &[]), "Invalid ML-DSA-65 signature");
        } else {
            ensure!(ECDSAP521Sha512::verify(sig, key, &digest), "Invalid P-521 signature");
        }
        Ok(())
    }

    pub fn read_tagged<R: Read>(tag: u8, mut reader: R) -> IoResult<Self> {
        let size = match tag {
            P521 => Self::P521_SIZE,
            ML_DSA_65 => Self::ML_DSA_SIZE,
            _ => return Err(IoError::new(ErrorKind::InvalidData, "Unknown signature scheme")),
        };
        let mut bytes = vec![tag; size];
        reader.read_exact(&mut bytes[1..])?;
        let value = Self(bytes.into_boxed_slice());
        let (key, _, sig) = value.parts();
        let invalid = |e| IoError::new(ErrorKind::InvalidData, e);
        if tag == P521 {
            parse_p521_public_key(key).map_err(invalid)?;
            parse_p521_signature(sig).map_err(invalid)?;
        } else {
            parse_ml_dsa_65_signature(sig).map_err(invalid)?;
        }
        Ok(value)
    }
}

impl FromBytes for IdentitySignature {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        Self::read_tagged(u8::read_le(&mut reader)?, reader)
    }

    fn from_bytes_le(mut bytes: &[u8]) -> Result<Self> {
        let sig = Self::read_le(&mut bytes)?;
        ensure!(bytes.is_empty(), "Trailing identity signature bytes");
        Ok(sig)
    }
}

impl ToBytes for IdentitySignature {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(&self.0)
    }
}

impl Display for IdentitySignature {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        bech32::encode_lower_to_fmt::<LongBech32m, _>(f, Self::HRP, self.as_bytes()).map_err(|_| fmt::Error)
    }
}

impl FromStr for IdentitySignature {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.len() <= 13 + (Self::ML_DSA_SIZE * 8).div_ceil(5), "Oversized identity signature");
        ensure!(!text.bytes().any(|b| b.is_ascii_uppercase()), "Expected a lowercase identity signature");
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<LongBech32m>(text)?;
        ensure!(checked.hrp() == Self::HRP, "Invalid identity signature prefix");
        checked.validate_segwit_padding()?;
        Self::from_bytes_le(&checked.byte_iter().collect::<Vec<_>>())
    }
}

#[test]
fn personalization_strings_are_distinct() {
    let domains = [
        SPEND_DOMAIN,
        RECEIVE_DOMAIN,
        IDENTITY_DOMAIN,
        KEYLESS_DOMAIN,
        EXECUTION_DOMAIN,
        BUILTIN_CALL_DOMAIN,
        VOTE_DOMAIN,
        PROPOSE_DOMAIN,
        ENDORSE_DOMAIN,
        BFT_PEER_DOMAIN,
        P2P_PEER_DOMAIN,
    ];
    assert!(domains.into_iter().all_unique());
}
