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

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

/// ML-DSA-65 signature verification, as specified in FIPS 204.
pub struct MLDSA65;

impl MLDSA65 {
    /// Returns `true` if `signature` is a valid ML-DSA-65 signature on `message` under `public_key`,
    /// with the context string `context`.
    ///
    /// This is `ML-DSA.Verify` (FIPS 204, Algorithm 3); it is not HashML-DSA.
    /// A key or signature of the wrong length, a signature that does not decode, or a context of more than 255 bytes
    /// returns `false`.
    pub fn verify(signature: &[u8], public_key: &[u8], message: &[u8], context: &[u8]) -> bool {
        // `Signature::try_from` checks the length and rejects encodings that `sigDecode` maps to `⊥`.
        let (Ok(signature), Ok(public_key)) =
            (Signature::<MlDsa65>::try_from(signature), EncodedVerifyingKey::<MlDsa65>::try_from(public_key))
        else {
            return false;
        };
        // Every byte string of the right length decodes to a verifying key (FIPS 204, Algorithm 23).
        VerifyingKey::<MlDsa65>::decode(&public_key).verify_with_context(message, context, &signature)
    }
}

/// Returns the hex-decoded NIST ACVP vector called `name` from `resources/acvp_vectors.txt`.
///
/// It is a helper for tests. It is not part of the API, and semver does not cover it.
#[cfg(any(test, feature = "test-helpers"))]
pub fn mldsa65_acvp_vector(name: &str) -> Vec<u8> {
    let line = include_str!("resources/acvp_vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing test vector '{name}'"));
    hex::decode(line).unwrap()
}
