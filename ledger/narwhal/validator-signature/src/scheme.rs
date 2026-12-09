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

use console::prelude::{Result, anyhow, ensure};
use libcrux_ml_dsa::ml_dsa_44;

/// A signature scheme for batch IDs.
///
/// Signatures and verifying keys have the fixed sizes given here, and a key pair derives
/// deterministically from a 32-byte seed.
pub trait ValidatorSignatureScheme: 'static + Send + Sync {
    /// The name of the scheme, as the key registry file records it.
    const NAME: &'static str;
    /// The size of a signature, in bytes.
    const SIGNATURE_SIZE: usize;
    /// The size of a verifying key, in bytes.
    const VERIFYING_KEY_SIZE: usize;

    /// The signing key.
    type SigningKey: Clone + Send + Sync;

    /// Returns the key pair that `seed` derives: the signing key and the encoded verifying key.
    fn key_pair_from_seed(seed: [u8; 32]) -> (Self::SigningKey, Vec<u8>);

    /// Signs `message` under `context`. The signature depends on `randomness` as well as on the key and the message.
    fn sign(signing_key: &Self::SigningKey, message: &[u8], context: &[u8], randomness: [u8; 32]) -> Result<Vec<u8>>;

    /// Returns `true` if `signature` is a valid signature on `message` under `context` for `verifying_key`.
    ///
    /// A verifying key or signature of the wrong size is invalid.
    fn verify(verifying_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool;
}

/// ML-DSA-44 (FIPS 204), with hedged signing.
pub struct MlDsa44;

impl MlDsa44 {
    const SIGNATURE_BYTES: usize = 2420;
    const VERIFYING_KEY_BYTES: usize = 1312;
}

impl ValidatorSignatureScheme for MlDsa44 {
    type SigningKey = Box<ml_dsa_44::MLDSA44SigningKey>;

    const NAME: &'static str = "ML-DSA-44";
    const SIGNATURE_SIZE: usize = Self::SIGNATURE_BYTES;
    const VERIFYING_KEY_SIZE: usize = Self::VERIFYING_KEY_BYTES;

    fn key_pair_from_seed(seed: [u8; 32]) -> (Self::SigningKey, Vec<u8>) {
        let key_pair = ml_dsa_44::generate_key_pair(seed);
        (Box::new(key_pair.signing_key), key_pair.verification_key.as_slice().to_vec())
    }

    fn sign(signing_key: &Self::SigningKey, message: &[u8], context: &[u8], randomness: [u8; 32]) -> Result<Vec<u8>> {
        let signature = ml_dsa_44::sign(signing_key, message, context, randomness)
            .map_err(|error| anyhow!("ML-DSA-44 signing failed: {error:?}"))?;
        ensure!(
            signature.as_slice().len() == Self::SIGNATURE_BYTES,
            "ML-DSA-44 returned a signature of the wrong size"
        );
        Ok(signature.as_slice().to_vec())
    }

    fn verify(verifying_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let Ok(verifying_key) = <[u8; Self::VERIFYING_KEY_BYTES]>::try_from(verifying_key) else {
            return false;
        };
        let Ok(signature) = <[u8; Self::SIGNATURE_BYTES]>::try_from(signature) else {
            return false;
        };
        ml_dsa_44::verify(
            &ml_dsa_44::MLDSA44VerificationKey::new(verifying_key),
            message,
            context,
            &ml_dsa_44::MLDSA44Signature::new(signature),
        )
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sizes_match_the_library() {
        assert_eq!(MlDsa44::SIGNATURE_SIZE, ml_dsa_44::MLDSA44Signature::len());
        assert_eq!(MlDsa44::VERIFYING_KEY_SIZE, ml_dsa_44::MLDSA44VerificationKey::len());
    }

    #[test]
    fn test_sign_and_verify() {
        let (signing_key, verifying_key) = MlDsa44::key_pair_from_seed([7; 32]);
        let signature = MlDsa44::sign(&signing_key, b"message", b"context", [1; 32]).unwrap();
        assert!(MlDsa44::verify(&verifying_key, b"message", b"context", &signature));
        // Hedged signing gives a different signature for different randomness.
        let other = MlDsa44::sign(&signing_key, b"message", b"context", [2; 32]).unwrap();
        assert_ne!(signature, other);
        assert!(MlDsa44::verify(&verifying_key, b"message", b"context", &other));
        // The message, the context, the key, and every byte of the signature are bound.
        assert!(!MlDsa44::verify(&verifying_key, b"massage", b"context", &signature));
        assert!(!MlDsa44::verify(&verifying_key, b"message", b"contest", &signature));
        let (_, other_key) = MlDsa44::key_pair_from_seed([8; 32]);
        assert!(!MlDsa44::verify(&other_key, b"message", b"context", &signature));
        for position in [0, 31, 32, 1000, MlDsa44::SIGNATURE_SIZE - 1] {
            let mut tampered = signature.clone();
            tampered[position] ^= 1;
            assert!(!MlDsa44::verify(&verifying_key, b"message", b"context", &tampered), "position {position}");
        }
        // Wrong sizes are invalid rather than a panic.
        assert!(!MlDsa44::verify(&verifying_key[1..], b"message", b"context", &signature));
        assert!(!MlDsa44::verify(&verifying_key, b"message", b"context", &signature[1..]));
    }

    #[test]
    fn test_key_pair_is_deterministic() {
        let (_, first) = MlDsa44::key_pair_from_seed([9; 32]);
        let (_, second) = MlDsa44::key_pair_from_seed([9; 32]);
        assert_eq!(first, second);
        assert_eq!(first.len(), MlDsa44::VERIFYING_KEY_SIZE);
    }
}
