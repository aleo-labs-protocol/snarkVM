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

#[cfg(test)]
mod tests;

use super::*;

use p521::{
    NistP521,
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
    elliptic_curve::{Curve, array::typenum::Unsigned},
};
use sha2::{Digest, Sha512};

/// ECDSA signature verification over NIST P-521 with SHA-512, as specified in FIPS 186-5.
///
/// A signature is the fixed-width encoding `r || s`, where each scalar is big-endian.
/// A verifying key is a compressed SEC1 point.
///
/// The value of `s` is not normalized: if `(r, s)` is a valid signature, then so is `(r, n - s)`.
/// A signature therefore does not identify the message it signs.
pub struct ECDSAP521Sha512;

impl ECDSAP521Sha512 {
    /// The size of a P-521 scalar in bytes.
    pub const SCALAR_SIZE_IN_BYTES: usize = <NistP521 as Curve>::FieldBytesSize::USIZE;
    /// The size of a signature `r || s` in bytes.
    pub const SIGNATURE_SIZE_IN_BYTES: usize = 2 * Self::SCALAR_SIZE_IN_BYTES;
    /// The size of a compressed verifying key in bytes (a one-byte tag and the x-coordinate).
    pub const VERIFYING_KEY_SIZE_IN_BYTES: usize = Self::SCALAR_SIZE_IN_BYTES + 1;

    /// Parses a verifying key from a compressed SEC1 point.
    ///
    /// The point must be on the curve, and must not be the identity.
    pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey> {
        ensure!(
            bytes.len() == Self::VERIFYING_KEY_SIZE_IN_BYTES,
            "Expected a {}-byte verifying key, found {} bytes",
            Self::VERIFYING_KEY_SIZE_IN_BYTES,
            bytes.len()
        );
        ensure!(matches!(bytes.first(), Some(0x02 | 0x03)), "Expected a compressed verifying key");
        VerifyingKey::from_sec1_bytes(bytes).map_err(|e| anyhow!("Failed to parse verifying key: {e:?}"))
    }

    /// Parses a signature `r || s`, where `0 < r < n` and `0 < s < n`.
    pub fn signature_from_bytes(bytes: &[u8]) -> Result<Signature> {
        ensure!(
            bytes.len() == Self::SIGNATURE_SIZE_IN_BYTES,
            "Expected a {}-byte signature, found {} bytes",
            Self::SIGNATURE_SIZE_IN_BYTES,
            bytes.len()
        );
        Signature::from_slice(bytes).map_err(|e| anyhow!("Failed to parse signature: {e:?}"))
    }

    /// Verifies `signature` on the SHA-512 digest of `message` under `verifying_key`.
    ///
    /// Returns an error if the verifying key or the signature does not parse, or if the signature is invalid.
    pub fn verify(verifying_key: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
        let verifying_key = Self::verifying_key_from_bytes(verifying_key)?;
        let signature = Self::signature_from_bytes(signature)?;
        let digest = Sha512::digest(message);
        verifying_key
            .verify_prehash(digest.as_slice(), &signature)
            .map_err(|e| anyhow!("Failed to verify signature: {e:?}"))
    }
}
