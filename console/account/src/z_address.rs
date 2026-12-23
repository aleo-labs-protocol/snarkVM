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

use blake2::{Blake2b512, Digest};
use ml_kem::{
    Generate,
    KeyExport,
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CryptoRng,
    Deserialize,
    Deserializer,
    Display,
    Error,
    Formatter,
    FromBytes,
    FromBytesDeserializer,
    FromStr,
    IoResult,
    KemBinding,
    LongBech32m,
    MlDsa65SigningKey,
    P521SigningKey,
    Read,
    Result,
    Rng,
    Serialize,
    Serializer,
    TAddress,
    ToBytes,
    ToBytesSerializer,
    Write,
    anyhow,
    bech32,
    de,
    ensure,
    fmt,
    p521_builtin_public_key,
    t_address::{ML_DSA_65, ML_DSA_65_PUBLIC_KEY_BYTES, P521, parse_p521_public_key},
};

const HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("aleo");
const ML_KEM_768: u8 = 1;
const VIEW_KEY_BYTES: usize = 1184;

/// The wallet key for decrypting incoming notes and tracking their serial numbers.
pub struct ZViewKey(DecapsulationKey, Option<Zeroizing<[u8; 64]>>);

impl ZViewKey {
    pub const SERIAL_DOMAIN: &'static [u8; 16] = b"Aleo_Id_NkCommit";

    /// Generates an independent view key using a cryptographically secure RNG.
    pub fn generate<R: Rng + CryptoRng>(rng: &mut R) -> Self {
        Self(DecapsulationKey::generate_from_rng(rng), None)
    }

    /// Restores a view key from its uniformly random 64-byte FIPS 203 seed.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        Self(DecapsulationKey::from_seed((*seed).into()), None)
    }

    /// Exports secret backup material. Anyone with this seed can decrypt incoming records.
    pub fn to_seed(&self) -> Result<Zeroizing<[u8; 64]>> {
        let mut seed = self.0.to_seed().ok_or_else(|| anyhow!("Missing ML-KEM seed"))?;
        let backup = Zeroizing::new(seed.into());
        seed.as_mut_slice().zeroize();
        Ok(backup)
    }

    /// Selects a distinct identity sharing this encryption key. Back up the separate secret too.
    pub fn with_serial_key(mut self, key: &[u8; 64]) -> Self {
        self.1 = Some(Zeroizing::new(*key));
        self
    }

    fn serial_key(&self) -> Result<Zeroizing<[u8; 64]>> {
        if let Some(key) = &self.1 {
            return Ok(key.clone());
        }
        Ok(Zeroizing::new(crate::t_address::personalized(b"Aleo_Wlt_NkDeriv", &[self.to_seed()?.as_slice()])))
    }

    /// Restores a backup made with the prefix-based v1 wallet derivation.
    pub fn from_legacy_seed(seed: &[u8; 64]) -> Self {
        let mut material = Blake2b512::new().chain_update(b"aleo/z/serial-key/v1").chain_update(seed).finalize();
        let key = Zeroizing::new(material.into());
        material.as_mut_slice().zeroize();
        Self::from_seed(seed).with_serial_key(&key)
    }

    pub fn serial_commitment(&self) -> Result<[u8; 64]> {
        Ok(crate::t_address::personalized(Self::SERIAL_DOMAIN, &[self.serial_key()?.as_slice()]))
    }

    /// Returns the complete FIPS 203 encapsulation key.
    pub fn public_key(&self) -> [u8; VIEW_KEY_BYTES] {
        self.0.encapsulation_key().to_bytes().into()
    }
}

/// A self-contained private destination. The signing algorithm is committed inside the spend hash.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZAddress {
    identity: TAddress,
    kem: KemBinding,
    spend: [u8; 64],
    serial: [u8; 64],
    view: [u8; VIEW_KEY_BYTES],
}

impl ZAddress {
    pub const SIZE_IN_BYTES: usize = 65 + 64 + 1 + 64 + VIEW_KEY_BYTES;
    pub const TEXT_LENGTH: usize = 5 + (Self::SIZE_IN_BYTES * 8).div_ceil(5) + 6;

    /// Combines a compressed SEC1 P-521 public key with the recipient's ML-KEM-768 public key.
    pub fn from_p521_public_key(public_key: &[u8], view: &[u8; VIEW_KEY_BYTES], serial: [u8; 64]) -> Result<Self> {
        parse_p521_public_key(public_key)?;
        Self::new(TAddress::spend_hash(P521, public_key), *view, serial)
    }

    /// Combines a FIPS 204 ML-DSA-65 public key with the recipient's ML-KEM-768 public key.
    pub fn from_ml_dsa_65_public_key(public_key: &[u8], view: &[u8; VIEW_KEY_BYTES], serial: [u8; 64]) -> Result<Self> {
        ensure!(public_key.len() == ML_DSA_65_PUBLIC_KEY_BYTES, "Expected a 1952-byte ML-DSA-65 public key");
        Self::new(TAddress::spend_hash(ML_DSA_65, public_key), *view, serial)
    }

    pub const fn identity(&self) -> TAddress {
        self.identity
    }

    pub const fn kem_binding(&self) -> KemBinding {
        self.kem
    }

    fn new(spend: [u8; 64], view: [u8; VIEW_KEY_BYTES], serial: [u8; 64]) -> Result<Self> {
        let kem = KemBinding::from_receiving_keys(&view, serial);
        let address = Self { identity: TAddress::from_spend(&spend, kem), kem, spend, serial, view };
        address.encapsulation_key()?;
        Ok(address)
    }

    pub const fn serial_commitment(&self) -> [u8; 64] {
        self.serial
    }

    fn encapsulation_key(&self) -> Result<EncapsulationKey> {
        EncapsulationKey::new((&self.view).into()).map_err(|_| anyhow!("Invalid ML-KEM-768 encapsulation key"))
    }

    /// Returns the domain-separated BLAKE2b-512 commitment to the signing public key.
    pub const fn spend_public_key(&self) -> &[u8; 64] {
        &self.spend
    }

    /// Returns the full ML-KEM-768 public key for offline encryption.
    pub const fn view_public_key(&self) -> &[u8; VIEW_KEY_BYTES] {
        &self.view
    }
}

impl Display for ZAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let bytes = self.to_bytes_le().map_err(|_| fmt::Error)?;
        bech32::encode_lower_to_fmt::<LongBech32m, _>(f, HRP, &bytes).map_err(|_| fmt::Error)
    }
}

impl FromStr for ZAddress {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        ensure!(text.bytes().all(|b| !b.is_ascii_uppercase()), "Expected a lowercase receiving address");
        ensure!(text.len() == Self::TEXT_LENGTH, "Invalid z-address length");
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<LongBech32m>(text)?;
        ensure!(checked.hrp() == HRP, "Invalid z-address prefix");
        checked.validate_segwit_padding()?;
        Self::from_bytes_le(&checked.byte_iter().collect::<Vec<_>>())
    }
}

impl ToBytes for ZAddress {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.identity.write_le(&mut writer)?;
        writer.write_all(&self.spend)?;
        writer.write_all(&[ML_KEM_768])?;
        writer.write_all(&self.serial)?;
        writer.write_all(&self.view)
    }
}

impl FromBytes for ZAddress {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let identity = TAddress::read_le(&mut reader)?;
        let mut spend = [0; 64];
        reader.read_exact(&mut spend)?;
        if u8::read_le(&mut reader)? != ML_KEM_768 {
            return Err(IoError::new(ErrorKind::InvalidData, "Unsupported z-address view scheme"));
        }
        let serial = <[u8; 64]>::read_le(&mut reader)?;
        let mut view = [0; VIEW_KEY_BYTES];
        reader.read_exact(&mut view)?;
        let address = Self::new(spend, view, serial).map_err(|err| IoError::new(ErrorKind::InvalidData, err))?;
        if address.identity != identity {
            return Err(IoError::new(ErrorKind::InvalidData, "Encryption key does not match identity"));
        }
        Ok(address)
    }

    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == Self::SIZE_IN_BYTES, "Invalid z-address size");
        Ok(Self::read_le(bytes)?)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_le(bytes)
    }
}

impl Serialize for ZAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_str(self)
        } else {
            ToBytesSerializer::serialize(self, serializer)
        }
    }
}

impl<'de> Deserialize<'de> for ZAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
        } else {
            FromBytesDeserializer::<Self>::deserialize(deserializer, "z-address", Self::SIZE_IN_BYTES)
        }
    }
}

impl KemBinding {
    /// The receiving hash commits to the serial commitment followed by the full ML-KEM key.
    pub fn from_receiving_keys(ek: &[u8; VIEW_KEY_BYTES], serial: [u8; 64]) -> Self {
        Self::ml_kem_768(crate::t_address::personalized(Self::RECEIVE_DOMAIN, &[&[ML_KEM_768], &serial, ek]))
    }
}

/// Signing credential for a short identity with or without receiving keys.
#[derive(Clone, Copy)]
pub enum ZSigningKey<'a> {
    P521(&'a P521SigningKey),
    MlDsa65(&'a MlDsa65SigningKey),
}

impl ZSigningKey<'_> {
    /// Derives a private destination from independent spend and view keys.
    pub fn address(&self, view: &ZViewKey) -> Result<ZAddress> {
        match self {
            Self::P521(key) => ZAddress::from_p521_public_key(
                &p521_builtin_public_key(key),
                &view.public_key(),
                view.serial_commitment()?,
            ),
            Self::MlDsa65(key) => {
                ZAddress::from_ml_dsa_65_public_key(&key.public_key(), &view.public_key(), view.serial_commitment()?)
            }
        }
    }
}
