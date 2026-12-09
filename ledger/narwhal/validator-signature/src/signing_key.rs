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
    ActiveScheme,
    BATCH_ID_SIGNATURE_CONTEXT,
    ValidatorSignature,
    ValidatorSignatureScheme,
    ValidatorVerifyingKey,
    batch_id_message,
};
use console::{account::PrivateKey, prelude::*, types::Field};

use core::fmt;
use sha2::{Digest, Sha256};

/// The domain separator of the hash that derives a validator signing key from an Aleo private key.
const PRIVATE_KEY_DERIVATION_DOMAIN: &[u8] = b"aleo/devnet/validator-signing-key-from-account-seed/v1";

/// The signing key of a validator, with its verifying key.
#[derive(Clone)]
pub struct ValidatorSigningKey {
    signing_key: <ActiveScheme as ValidatorSignatureScheme>::SigningKey,
    verifying_key: ValidatorVerifyingKey,
}

impl ValidatorSigningKey {
    /// Returns the key pair that `seed` derives.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (signing_key, verifying_key) = ActiveScheme::key_pair_from_seed(seed);
        // The scheme returns a verifying key of its own fixed size.
        let verifying_key = ValidatorVerifyingKey::from_encoded(verifying_key)
            .expect("the scheme returns a verifying key of the size it declares");
        Self { signing_key, verifying_key }
    }

    /// Derives the signing key of the validator with the given Aleo private key.
    ///
    /// Hazard: this is for development networks only. Anyone who holds the Aleo private key can
    /// derive this key, so the two keys share one compromise. The hash input is the account seed and
    /// not `sk_sig`, because a quantum adversary can solve for `sk_sig` from the public address but
    /// cannot invert the hash that derives `sk_sig` from the seed.
    ///
    /// Hazard: with the `test-helpers` feature, every derivation also registers the verifying key in
    /// the process-wide [`crate::ValidatorKeyRegistry`], so tests can verify signatures from keys they
    /// sample. A node must not rely on that: it registers keys explicitly.
    pub fn from_private_key<N: Network>(private_key: &PrivateKey<N>) -> Result<Self> {
        let mut hasher = Sha256::new();
        hasher.update((PRIVATE_KEY_DERIVATION_DOMAIN.len() as u64).to_le_bytes());
        hasher.update(PRIVATE_KEY_DERIVATION_DOMAIN);
        hasher.update(N::ID.to_le_bytes());
        hasher.update(private_key.seed().to_bytes_le()?);
        let key = Self::from_seed(hasher.finalize().into());

        #[cfg(feature = "test-helpers")]
        crate::ValidatorKeyRegistry::<N>::global()
            .insert(console::account::Address::try_from(private_key)?, key.verifying_key.clone())?;

        Ok(key)
    }

    /// Returns the verifying key.
    pub const fn verifying_key(&self) -> &ValidatorVerifyingKey {
        &self.verifying_key
    }

    /// Signs `batch_id`.
    pub fn sign_batch_id<N: Network, R: Rng + CryptoRng>(
        &self,
        batch_id: Field<N>,
        rng: &mut R,
    ) -> Result<ValidatorSignature> {
        let message = batch_id_message(batch_id)?;
        let signature = ActiveScheme::sign(&self.signing_key, &message, BATCH_ID_SIGNATURE_CONTEXT, rng.random())?;
        ValidatorSignature::from_encoded(signature)
    }
}

impl Debug for ValidatorSigningKey {
    /// Writes the verifying key only.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("ValidatorSigningKey").field("verifying_key", &self.verifying_key).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::{MainnetV0, TestnetV0};

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_derivation_is_deterministic_and_separated() {
        let rng = &mut TestRng::default();
        let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let first = ValidatorSigningKey::from_private_key(&private_key).unwrap();
        let second = ValidatorSigningKey::from_private_key(&private_key).unwrap();
        assert_eq!(first.verifying_key(), second.verifying_key());

        // Another account, and the same seed on another network, derive other keys.
        let other = ValidatorSigningKey::from_private_key(&PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        assert_ne!(first.verifying_key(), other.verifying_key());
        let testnet_seed = Field::<TestnetV0>::from_bytes_le(&private_key.seed().to_bytes_le().unwrap()).unwrap();
        let testnet_key = PrivateKey::<TestnetV0>::try_from(testnet_seed).unwrap();
        let testnet = ValidatorSigningKey::from_private_key(&testnet_key).unwrap();
        assert_ne!(first.verifying_key(), testnet.verifying_key());
    }

    #[test]
    fn test_debug_omits_the_signing_key() {
        let key = ValidatorSigningKey::from_seed([5; 32]);
        let debug = format!("{key:?}");
        assert!(debug.starts_with("ValidatorSigningKey { verifying_key: ValidatorVerifyingKey("));
    }
}
