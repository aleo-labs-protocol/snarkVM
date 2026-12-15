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
    /// The size of an encoded ML-DSA-65 signature in bytes.
    pub const SIGNATURE_SIZE_IN_BYTES: usize = 3309;
    /// The size of an encoded ML-DSA-65 verifying key in bytes.
    pub const VERIFYING_KEY_SIZE_IN_BYTES: usize = 1952;

    /// Returns `true` if `signature` is a valid ML-DSA-65 signature on `message` under `verifying_key`.
    ///
    /// This is `ML-DSA.Verify` (FIPS 204, Algorithm 3) with an empty context string; it is not HashML-DSA.
    /// A key or signature of the wrong length, or a signature that does not decode, returns `false`.
    pub fn verify(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(encoded_verifying_key) = EncodedVerifyingKey::<MlDsa65>::try_from(verifying_key) else {
            return false;
        };
        // `Signature::try_from` checks the length and rejects encodings that `sigDecode` maps to `⊥`.
        let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        // Every byte string of the right length decodes to a verifying key (FIPS 204, Algorithm 23).
        VerifyingKey::<MlDsa65>::decode(&encoded_verifying_key).verify_with_context(message, &[], &signature)
    }
}
