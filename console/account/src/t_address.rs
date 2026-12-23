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

use blake2::{Blake2b512, Digest, digest::CustomizedInit};
use ml_dsa::{MlDsa65, Signature as MlDsaSignature, SigningKey};
pub use p521::ecdsa::SigningKey as P521SigningKey;
use p521::ecdsa::{Signature as P521Signature, VerifyingKey as P521VerifyingKey, signature::MultipartSigner};

use crate::{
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
    ToBytes,
    ToBytesSerializer,
    Write,
    ZSigningKey,
    anyhow,
    bech32,
    de,
    ensure,
    fmt,
};

const ID_VERSION: u8 = 1;
const T_ADDRESS_BYTES: usize = 1 + 64;
const T_ADDRESS_TEXT_LENGTH: usize = 115;
const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleo");
pub(super) const ML_DSA_65: u8 = 0x01;
pub(super) const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub(super) const P521: u8 = 0x02;
/// Personalization for a variant-4 program call authorized by a short identity.
const PROOFLESS_CALL_DOMAIN: &[u8; 16] = b"Aleo_Sig_PubCall";
const BUILTIN_CALL_DOMAIN: &[u8; 16] = b"Aleo_Sig_BuiltIn";

pub(super) fn personalized(domain: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = Blake2b512::new_customized(domain);
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// An ML-DSA-65 signing key derived from a FIPS 204 key-generation seed.
pub struct MlDsa65SigningKey(SigningKey<MlDsa65>);

impl MlDsa65SigningKey {
    /// Derives a signing key from a 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_seed(seed.into()))
    }

    /// Returns the canonical 1,952-byte FIPS 204 public key.
    pub fn public_key(&self) -> [u8; 1952] {
        self.0.as_ref().encode().into()
    }
}

/// Signs the personalized built-in digest with empty-context pure ML-DSA-65.
pub fn sign_ml_dsa_65_builtin_call(key: &MlDsa65SigningKey, unsigned_body: &[u8]) -> Result<[u8; 3309]> {
    sign_ml_dsa_65_builtin_call_with_binding(key, KemBinding::NONE, unsigned_body)
}

/// Signs for the identity selected by the key and receiving commitment.
pub fn sign_ml_dsa_65_builtin_call_with_binding(
    key: &MlDsa65SigningKey,
    binding: KemBinding,
    unsigned_body: &[u8],
) -> Result<[u8; 3309]> {
    sign_ml_dsa_65_with_context(
        key,
        &TAddress::from_signer(ZSigningKey::MlDsa65(key), binding).transcript(unsigned_body),
        BUILTIN_CALL_DOMAIN,
    )
}

pub(super) fn sign_ml_dsa_65_with_context(
    key: &MlDsa65SigningKey,
    message: &[u8],
    context: &[u8; 16],
) -> Result<[u8; 3309]> {
    let signature = key
        .0
        .expanded_key()
        .sign_deterministic(&personalized(context, &[message]), &[])
        .map_err(|_| anyhow!("Failed to sign with ML-DSA-65"))?;
    Ok(signature.encode().into())
}

/// Returns the canonical 67-byte compressed SEC1 public key.
pub fn p521_builtin_public_key(key: &P521SigningKey) -> [u8; 67] {
    let point = key.verifying_key().to_sec1_point(true);
    let mut public_key = [0; 67];
    public_key.copy_from_slice(point.as_bytes());
    public_key
}

/// Signs the personalized built-in digest with ECDSA P-521/SHA-512.
/// The result is the fixed-width, big-endian concatenation of r and low-s (66 bytes each).
pub fn sign_p521_builtin_call(key: &P521SigningKey, unsigned_body: &[u8]) -> Result<[u8; 132]> {
    sign_p521_builtin_call_with_binding(key, KemBinding::NONE, unsigned_body)
}

/// Signs for the identity selected by the key and receiving commitment.
pub fn sign_p521_builtin_call_with_binding(
    key: &P521SigningKey,
    binding: KemBinding,
    unsigned_body: &[u8],
) -> Result<[u8; 132]> {
    sign_p521_with_domain(
        key,
        &TAddress::from_signer(ZSigningKey::P521(key), binding).transcript(unsigned_body),
        BUILTIN_CALL_DOMAIN,
    )
}

pub(super) fn sign_p521_with_domain(key: &P521SigningKey, message: &[u8], domain: &[u8; 16]) -> Result<[u8; 132]> {
    let signature: P521Signature = key.try_multipart_sign(&[&personalized(domain, &[message])])?;
    Ok(signature.normalize_s().to_bytes().into())
}

pub(super) fn parse_p521_public_key(public_key: &[u8]) -> Result<P521VerifyingKey> {
    ensure!(
        public_key.len() == 67 && matches!(public_key[0], 0x02 | 0x03),
        "Expected a compressed 67-byte P-521 public key"
    );
    Ok(P521VerifyingKey::from_sec1_bytes(public_key)?)
}

pub(super) fn parse_p521_signature(signature: &[u8]) -> Result<P521Signature> {
    Ok(P521Signature::from_slice(signature)?)
}

pub(super) fn parse_ml_dsa_65_signature(signature: &[u8]) -> Result<MlDsaSignature<MlDsa65>> {
    MlDsaSignature::try_from(signature).map_err(|_| anyhow!("Invalid ML-DSA-65 signature encoding"))
}

pub(super) fn verify_ml_dsa_65_signature(
    public_key: &[u8],
    message: &[u8],
    context: &[u8; 16],
    signature: &[u8],
) -> Result<()> {
    ensure!(
        snarkvm_console_network::MLDSA65::verify(signature, public_key, &personalized(context, &[message]), &[]),
        "Invalid ML-DSA-65 signature"
    );
    Ok(())
}

pub(super) fn verify_p521_signature(
    public_key: &[u8],
    message: &[u8],
    domain: &[u8; 16],
    signature: &[u8],
) -> Result<()> {
    ensure!(
        snarkvm_console_network::ECDSAP521Sha512::verify(signature, public_key, &personalized(domain, &[message])),
        "Invalid P-521 signature"
    );
    Ok(())
}

/// The receiving hash. Its preimage includes the encryption scheme, which is hidden from verifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemBinding([u8; 64]);

impl KemBinding {
    /// The public-only receiving hash with the all-zero tag.
    pub const NONE: Self = Self([
        33, 249, 213, 24, 134, 149, 0, 169, 77, 233, 199, 75, 107, 132, 177, 1, 217, 191, 55, 190, 133, 46, 192, 1, 41,
        20, 96, 61, 72, 106, 120, 152, 57, 108, 74, 247, 70, 15, 177, 62, 43, 215, 12, 230, 157, 238, 109, 118, 34,
        124, 149, 239, 217, 28, 77, 64, 68, 38, 199, 81, 100, 249, 55, 13,
    ]);
    pub const RECEIVE_DOMAIN: &'static [u8; 16] = b"Aleo_Id_RecvKeys";

    pub fn public_only(tag: [u8; 64]) -> Self {
        Self(personalized(Self::RECEIVE_DOMAIN, &[&[0], &tag]))
    }

    /// Wraps a wallet-supplied receive hash without validating a receiving bundle.
    pub fn ml_kem_768(digest: [u8; 64]) -> Self {
        Self(digest)
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl FromBytes for KemBinding {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Ok(Self(<[u8; 64]>::read_le(reader)?))
    }
}

impl ToBytes for KemBinding {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(&self.0)
    }
}

/// A short account identity. Its version is independent of both key schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TAddress([u8; T_ADDRESS_BYTES]);

impl TAddress {
    /// Reserved for identities without a signing key. No such identity is issued in version 1.
    pub const KEYLESS_DOMAIN: &'static [u8; 16] = b"Aleo_Id_NoSigner";
    /// The size of the canonical binary address in bytes.
    pub const SIZE_IN_BYTES: usize = T_ADDRESS_BYTES;
    pub const TEXT_LENGTH: usize = T_ADDRESS_TEXT_LENGTH;

    /// Derives an address from the FIPS 204 encoding of an ML-DSA-65 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8]) -> Result<Self> {
        Self::from_ml_dsa_65_public_key_with_binding(public_key, KemBinding::NONE)
    }

    /// Derives the identity for an explicit receiving commitment.
    pub fn from_ml_dsa_65_public_key_with_binding(public_key: &[u8], binding: KemBinding) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        Ok(Self::from_spend(&Self::spend_hash(ML_DSA_65, public_key), binding))
    }

    /// Verifies a pure ML-DSA-65 built-in-call signature against this account address.
    pub fn verify_ml_dsa_65_builtin_call(
        &self,
        public_key: &[u8],
        unsigned_body: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.verify_ml_dsa_65_builtin_call_with_binding(public_key, KemBinding::NONE, unsigned_body, signature)
    }

    /// Checks the receiving commitment and public key before verifying the call.
    pub fn verify_ml_dsa_65_builtin_call_with_binding(
        &self,
        public_key: &[u8],
        binding: KemBinding,
        unsigned_body: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        ensure!(
            *self == Self::from_ml_dsa_65_public_key_with_binding(public_key, binding)?,
            "ML-DSA-65 key does not match the t-address"
        );
        verify_ml_dsa_65_signature(public_key, &self.transcript(unsigned_body), BUILTIN_CALL_DOMAIN, signature)
    }

    /// Derives an account address from the canonical compressed SEC1 encoding of a P-521 public key.
    pub fn from_p521_public_key(public_key: &[u8]) -> Result<Self> {
        Self::from_p521_public_key_with_binding(public_key, KemBinding::NONE)
    }

    /// Derives the identity for an explicit receiving commitment.
    pub fn from_p521_public_key_with_binding(public_key: &[u8], binding: KemBinding) -> Result<Self> {
        parse_p521_public_key(public_key)?;
        Ok(Self::from_spend(&Self::spend_hash(P521, public_key), binding))
    }

    /// Verifies a fixed-width P-521 built-in-call signature against this account address.
    /// The caller supplies the canonical unsigned body, including its network and genesis binding.
    pub fn verify_p521_builtin_call(&self, public_key: &[u8], unsigned_body: &[u8], signature: &[u8]) -> Result<()> {
        self.verify_p521_builtin_call_with_binding(public_key, KemBinding::NONE, unsigned_body, signature)
    }

    /// Checks the receiving commitment and public key before verifying the call.
    pub fn verify_p521_builtin_call_with_binding(
        &self,
        public_key: &[u8],
        binding: KemBinding,
        unsigned_body: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        ensure!(
            *self == Self::from_spend(&Self::spend_hash(P521, public_key), binding),
            "P-521 key does not match the t-address"
        );
        verify_p521_signature(public_key, &self.transcript(unsigned_body), BUILTIN_CALL_DOMAIN, signature)
    }

    fn transcript(&self, message: &[u8]) -> Vec<u8> {
        [self.as_bytes().as_slice(), message].concat()
    }

    pub(super) fn spend_hash(scheme: u8, key: &[u8]) -> [u8; 64] {
        personalized(b"Aleo_Id_SpendKey", &[&[scheme], key])
    }

    pub fn from_spend(spend: &[u8; 64], kem: KemBinding) -> Self {
        let digest = personalized(b"Aleo_Id_Identity", &[spend, &kem.0]);
        let mut bytes = [0; T_ADDRESS_BYTES];
        bytes[0] = ID_VERSION;
        bytes[1..].copy_from_slice(&digest);
        Self(bytes)
    }

    pub fn from_signer(key: ZSigningKey<'_>, kem: KemBinding) -> Self {
        let spend = match key {
            ZSigningKey::MlDsa65(key) => Self::spend_hash(ML_DSA_65, &key.public_key()),
            ZSigningKey::P521(key) => Self::spend_hash(P521, &p521_builtin_public_key(key)),
        };
        Self::from_spend(&spend, kem)
    }

    /// Returns the canonical binary address used as the transparent account key.
    pub const fn as_bytes(&self) -> &[u8; T_ADDRESS_BYTES] {
        &self.0
    }
}

impl TryFrom<[u8; T_ADDRESS_BYTES]> for TAddress {
    type Error = Error;

    fn try_from(bytes: [u8; T_ADDRESS_BYTES]) -> Result<Self> {
        ensure!(bytes[0] == ID_VERSION, "Unsupported identity version: {}", bytes[0]);
        Ok(Self(bytes))
    }
}

impl Display for TAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        bech32::encode_lower_to_fmt::<bech32::Bech32m, _>(f, HRP, self.as_bytes()).map_err(|_| fmt::Error)
    }
}

impl FromStr for TAddress {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.bytes().all(|b| !b.is_ascii_uppercase()), "Expected a lowercase identity");
        ensure!(text.len() == T_ADDRESS_TEXT_LENGTH, "Expected a {T_ADDRESS_TEXT_LENGTH}-character t-address");
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32m>(text)?;
        ensure!(checked.hrp() == HRP, "Invalid t-address prefix");
        checked.validate_segwit_padding()?;
        let bytes =
            checked.byte_iter().collect_array().ok_or_else(|| anyhow!("Expected {T_ADDRESS_BYTES} t-address bytes"))?;
        Self::try_from(bytes)
    }
}

impl ToBytes for TAddress {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        writer.write_all(self.as_bytes())
    }
}

impl FromBytes for TAddress {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let mut bytes = [0; T_ADDRESS_BYTES];
        reader.read_exact(&mut bytes)?;
        Self::try_from(bytes).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Self::try_from(<[u8; T_ADDRESS_BYTES]>::try_from(bytes)?)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl Serialize for TAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize(self, serializer)
        }
    }
}

impl<'de> Deserialize<'de> for TAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
        } else {
            FromBytesDeserializer::<Self>::deserialize(deserializer, "t-address", T_ADDRESS_BYTES)
        }
    }
}

/// A canonical identity signature. The encoding is scheme, public key, KEM binding and signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentitySignature(Box<[u8]>);

impl IdentitySignature {
    const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("signid");
    pub const ML_DSA_SIZE: usize = 1 + 1952 + 64 + 3309;
    pub const P521_SIZE: usize = 1 + 67 + 64 + 132;

    pub fn sign_proofless_execution(key: ZSigningKey<'_>, kem: KemBinding, body: &[u8]) -> Result<Self> {
        Self::sign(key, kem, PROOFLESS_CALL_DOMAIN, body)
    }

    pub fn verify_proofless_execution(&self, address: TAddress, body: &[u8]) -> Result<()> {
        ensure!(address == self.identity(), "Mismatched signing identity");
        self.verify(PROOFLESS_CALL_DOMAIN, body)
    }

    pub fn sign_builtin(key: ZSigningKey<'_>, kem: KemBinding, body: &[u8]) -> Result<Self> {
        Self::sign(key, kem, BUILTIN_CALL_DOMAIN, body)
    }

    pub(super) fn sign(key: ZSigningKey<'_>, kem: KemBinding, domain: &[u8; 16], message: &[u8]) -> Result<Self> {
        let message = TAddress::from_signer(key, kem).transcript(message);
        let bytes = match key {
            ZSigningKey::P521(k) => {
                let sig = sign_p521_with_domain(k, &message, domain)?;
                [&[P521][..], &p521_builtin_public_key(k), kem.as_bytes(), &sig].concat()
            }
            ZSigningKey::MlDsa65(k) => {
                let sig = sign_ml_dsa_65_with_context(k, &message, domain)?;
                [&[ML_DSA_65][..], &k.public_key(), kem.as_bytes(), &sig].concat()
            }
        };
        Ok(Self(bytes.into_boxed_slice()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(super) fn sign_validator_ml_dsa<R: crate::Rng + crate::CryptoRng>(
        key: &MlDsa65SigningKey,
        kem: KemBinding,
        domain: &[u8; 16],
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let address = TAddress::from_signer(ZSigningKey::MlDsa65(key), kem);
        let digest = personalized(domain, &[address.as_bytes(), message]);
        let signature = key
            .0
            .expanded_key()
            .sign_randomized(&digest, &[], rng)
            .map_err(|_| anyhow!("Failed to sign validator message"))?;
        let bytes = [&[ML_DSA_65][..], &key.public_key(), kem.as_bytes(), signature.encode().as_slice()].concat();
        Ok(Self(bytes.into_boxed_slice()))
    }

    pub fn is_ml_dsa_65(&self) -> bool {
        self.0[0] == ML_DSA_65
    }

    fn parts(&self) -> (&[u8], KemBinding, &[u8]) {
        let (key, tail) = self.0[1..].split_at(if self.is_ml_dsa_65() { 1952 } else { 67 });
        // Both constructors and the decoder enforce a 64-byte binding between the key and signature.
        let (kem, sig) = tail.split_first_chunk::<64>().expect("Identity signatures have a fixed-size KEM binding");
        (key, KemBinding(*kem), sig)
    }

    /// Signs the function tag and the compact vote bytes under the identity vote domain.
    pub fn sign_vote(key: ZSigningKey<'_>, kem: KemBinding, fields: &[u8]) -> Result<Self> {
        Self::sign(key, kem, b"Aleo_Sig_VoteMsg", fields)
    }

    pub fn verify_vote(&self, identity: TAddress, fields: &[u8]) -> bool {
        self.identity() == identity && self.verify(b"Aleo_Sig_VoteMsg", fields).is_ok()
    }

    pub fn kem_binding(&self) -> KemBinding {
        self.parts().1
    }

    pub fn identity(&self) -> TAddress {
        let (key, kem, _) = self.parts();
        TAddress::from_spend(&TAddress::spend_hash(self.0[0], key), kem)
    }

    pub fn verify_builtin(&self, address: TAddress, body: &[u8]) -> Result<()> {
        ensure!(address == self.identity(), "Mismatched signing identity");
        self.verify(BUILTIN_CALL_DOMAIN, body)
    }

    pub(super) fn verify(&self, domain: &[u8; 16], message: &[u8]) -> Result<()> {
        let (key, _, sig) = self.parts();
        let message = self.identity().transcript(message);
        if self.is_ml_dsa_65() {
            verify_ml_dsa_65_signature(key, &message, domain, sig)
        } else {
            verify_p521_signature(key, &message, domain, sig)
        }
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
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<LongBech32m>(text)?;
        ensure!(checked.hrp() == Self::HRP, "Invalid identity signature prefix");
        checked.validate_segwit_padding()?;
        Self::from_bytes_le(&checked.byte_iter().collect::<Vec<_>>())
    }
}
