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

use p521::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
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
    /// Parses a verifying key from a compressed SEC1 point.
    ///
    /// The point must be on the curve, and must not be the identity. SEC1 parsing checks the length against the tag.
    fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey> {
        ensure!(matches!(bytes.first(), Some(0x02 | 0x03)), "Expected a compressed verifying key");
        VerifyingKey::from_sec1_bytes(bytes).map_err(|e| anyhow!("Failed to parse verifying key: {e:?}"))
    }

    /// Parses a signature `r || s` of exactly 132 bytes, where `0 < r < n` and `0 < s < n`.
    fn signature_from_bytes(bytes: &[u8]) -> Result<Signature> {
        Signature::from_slice(bytes).map_err(|e| anyhow!("Failed to parse signature: {e:?}"))
    }

    /// Returns `true` if `signature` is valid on the SHA-512 digest of `message` under `public_key`.
    ///
    /// A public key or signature that does not parse returns `false`.
    pub fn verify(signature: &[u8], public_key: &[u8], message: &[u8]) -> bool {
        let (Ok(signature), Ok(public_key)) =
            (Self::signature_from_bytes(signature), Self::verifying_key_from_bytes(public_key))
        else {
            return false;
        };
        public_key.verify_prehash(Sha512::digest(message).as_slice(), &signature).is_ok()
    }
}
