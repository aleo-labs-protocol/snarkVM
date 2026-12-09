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
use console::{account::Address, prelude::*, types::Field};

use snarkvm_utilities::locks::RwLock;
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    path::Path,
    sync::{Arc, OnceLock},
};

/// The size of an encoded address, in bytes.
const ADDRESS_SIZE: usize = 32;

/// The verifying keys of validators, by address.
///
/// Each process has one registry per network, which [`Self::global`] returns. The reads of batch
/// headers and batch certificates verify their signatures against it, and they resolve each
/// signer's address through it from its encoded bytes, which decodes no curve point. A checked
/// read fails if a signer is not registered.
///
/// The registry only grows. Registering a key for an address that has another key is an error,
/// and registering the same key again does nothing.
pub struct ValidatorKeyRegistry<N: Network> {
    entries: RwLock<HashMap<[u8; ADDRESS_SIZE], Arc<RegistryEntry<N>>>>,
}

struct RegistryEntry<N: Network> {
    address: Address<N>,
    verifying_key: ValidatorVerifyingKey,
}

impl<N: Network> ValidatorKeyRegistry<N> {
    /// Returns the registry of the process for the network `N`.
    pub fn global() -> &'static Self {
        type Registries = RwLock<HashMap<TypeId, &'static (dyn Any + Send + Sync)>>;
        static REGISTRIES: OnceLock<Registries> = OnceLock::new();

        let registries = REGISTRIES.get_or_init(|| RwLock::new(HashMap::new()));
        // The read guard is dropped before the write lock is taken.
        let existing = registries.read().get(&TypeId::of::<N>()).copied();
        let registry = match existing {
            Some(registry) => registry,
            None => *registries
                .write()
                .entry(TypeId::of::<N>())
                .or_insert_with(|| Box::leak(Box::new(Self { entries: RwLock::new(HashMap::new()) }))),
        };
        registry.downcast_ref::<Self>().expect("each registry is stored under the type ID of its network")
    }

    /// Registers `verifying_key` for `address`.
    pub fn insert(&self, address: Address<N>, verifying_key: ValidatorVerifyingKey) -> Result<()> {
        let bytes = Self::address_bytes(&address)?;
        let mut entries = self.entries.write();
        match entries.get(&bytes) {
            Some(entry) if entry.verifying_key == verifying_key => Ok(()),
            Some(_) => bail!("Validator '{address}' already has a different verifying key in the registry"),
            None => {
                entries.insert(bytes, Arc::new(RegistryEntry { address, verifying_key }));
                Ok(())
            }
        }
    }

    /// Returns the number of registered validators.
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// Returns `true` if no validator is registered.
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    /// Returns the verifying key registered for `address`.
    pub fn verifying_key(&self, address: &Address<N>) -> Option<ValidatorVerifyingKey> {
        self.entry(&Self::address_bytes(address).ok()?).map(|entry| entry.verifying_key.clone())
    }

    /// Returns the registered address whose encoding is `bytes`.
    pub fn resolve_address(&self, bytes: &[u8; ADDRESS_SIZE]) -> Option<Address<N>> {
        self.entry(bytes).map(|entry| entry.address)
    }

    /// Reads an address from `reader`, resolving it through this registry.
    ///
    /// An address that is not registered is decoded instead, with or without checks as `unchecked`
    /// says.
    pub fn read_address<R: Read>(&self, mut reader: R, unchecked: bool) -> IoResult<Address<N>> {
        let mut bytes = [0u8; ADDRESS_SIZE];
        reader.read_exact(&mut bytes)?;
        match self.resolve_address(&bytes) {
            Some(address) => Ok(address),
            None => Address::read_le_with_unchecked(&bytes[..], unchecked),
        }
    }

    /// Ensures that `signature` is a valid signature on `batch_id` by the validator at `signer`.
    pub fn verify_batch_id(
        &self,
        signer: &Address<N>,
        batch_id: Field<N>,
        signature: &ValidatorSignature,
    ) -> Result<()> {
        let entry = self
            .entry(&Self::address_bytes(signer)?)
            .ok_or_else(|| anyhow!("Validator '{signer}' has no verifying key in the registry"))?;
        let message = batch_id_message(batch_id)?;
        ensure!(
            ActiveScheme::verify(
                entry.verifying_key.as_bytes(),
                &message,
                BATCH_ID_SIGNATURE_CONTEXT,
                signature.as_bytes()
            ),
            "Invalid signature from validator '{signer}' for batch '{batch_id}'"
        );
        Ok(())
    }

    /// Registers every key in the registry file at `path`, and returns the number of keys in the file.
    pub fn load_file(&self, path: &Path) -> Result<usize> {
        let contents = std::fs::read_to_string(path)
            .map_err(|error| anyhow!("Failed to read the validator key registry '{}': {error}", path.display()))?;
        self.load_json(&contents)
    }

    /// Registers every key in `json`, a registry file's contents, and returns the number of keys in it.
    ///
    /// Nothing is registered if any entry is invalid.
    pub fn load_json(&self, json: &str) -> Result<usize> {
        let entries = Self::parse_json(json)?;
        let count = entries.len();
        for (address, verifying_key) in entries {
            self.insert(address, verifying_key)?;
        }
        Ok(count)
    }

    /// Returns the entries of a registry file's contents.
    ///
    /// The file is a JSON object: `{"scheme": "<scheme name>", "keys": {"<address>": "<hex verifying key>", ...}}`.
    pub fn parse_json(json: &str) -> Result<Vec<(Address<N>, ValidatorVerifyingKey)>> {
        let value: serde_json::Value = serde_json::from_str(json)?;
        let scheme = value.get("scheme").and_then(|scheme| scheme.as_str()).unwrap_or_default();
        ensure!(
            scheme == ActiveScheme::NAME,
            "The validator key registry is for scheme '{scheme}', expected '{}'",
            ActiveScheme::NAME
        );
        let keys = value
            .get("keys")
            .and_then(|keys| keys.as_object())
            .ok_or_else(|| anyhow!("The validator key registry has no 'keys' object"))?;
        keys.iter()
            .map(|(address, verifying_key)| {
                let verifying_key = verifying_key
                    .as_str()
                    .ok_or_else(|| anyhow!("The verifying key of '{address}' is not a string"))?;
                Ok((Address::from_str(address)?, ValidatorVerifyingKey::from_str(verifying_key)?))
            })
            .collect()
    }

    /// Returns the registry file contents that list `entries`.
    pub fn to_json<'a>(entries: impl IntoIterator<Item = (Address<N>, &'a ValidatorVerifyingKey)>) -> Result<String> {
        let keys = entries
            .into_iter()
            .map(|(address, verifying_key)| (address.to_string(), serde_json::Value::String(verifying_key.to_string())))
            .collect::<serde_json::Map<_, _>>();
        Ok(serde_json::to_string_pretty(&serde_json::json!({ "scheme": ActiveScheme::NAME, "keys": keys }))?)
    }

    fn entry(&self, bytes: &[u8; ADDRESS_SIZE]) -> Option<Arc<RegistryEntry<N>>> {
        self.entries.read().get(bytes).cloned()
    }

    fn address_bytes(address: &Address<N>) -> Result<[u8; ADDRESS_SIZE]> {
        let mut bytes = [0u8; ADDRESS_SIZE];
        address.write_le(&mut bytes[..])?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ValidatorSigningKey;
    use console::{account::PrivateKey, network::MainnetV0};

    type CurrentNetwork = MainnetV0;

    /// Returns a fresh address and a key pair that is not registered.
    fn sample_unregistered(rng: &mut TestRng) -> (Address<CurrentNetwork>, ValidatorSigningKey) {
        let address = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        (address, ValidatorSigningKey::from_seed(rng.random()))
    }

    #[test]
    fn test_verify_needs_a_registered_matching_key() {
        let rng = &mut TestRng::default();
        let registry = ValidatorKeyRegistry::<CurrentNetwork>::global();
        let (address, key) = sample_unregistered(rng);
        let batch_id = Field::rand(rng);
        let signature = key.sign_batch_id(batch_id, rng).unwrap();

        // An unregistered signer is rejected.
        assert!(registry.verify_batch_id(&address, batch_id, &signature).is_err());

        registry.insert(address, key.verifying_key().clone()).unwrap();
        registry.verify_batch_id(&address, batch_id, &signature).unwrap();
        // Another batch ID, or another signer's signature, is rejected.
        assert!(registry.verify_batch_id(&address, batch_id + Field::one(), &signature).is_err());
        let (_, other_key) = sample_unregistered(rng);
        let forged = other_key.sign_batch_id(batch_id, rng).unwrap();
        assert!(registry.verify_batch_id(&address, batch_id, &forged).is_err());
    }

    #[test]
    fn test_insert_is_idempotent_and_rejects_conflicts() {
        let rng = &mut TestRng::default();
        let registry = ValidatorKeyRegistry::<CurrentNetwork>::global();
        let (address, key) = sample_unregistered(rng);
        registry.insert(address, key.verifying_key().clone()).unwrap();
        registry.insert(address, key.verifying_key().clone()).unwrap();
        let (_, other_key) = sample_unregistered(rng);
        assert!(registry.insert(address, other_key.verifying_key().clone()).is_err());
        assert_eq!(registry.verifying_key(&address).as_ref(), Some(key.verifying_key()));
    }

    #[test]
    fn test_resolve_address() {
        let rng = &mut TestRng::default();
        let registry = ValidatorKeyRegistry::<CurrentNetwork>::global();
        let (address, key) = sample_unregistered(rng);
        let bytes: [u8; ADDRESS_SIZE] = address.to_bytes_le().unwrap().try_into().unwrap();
        assert_eq!(registry.resolve_address(&bytes), None);
        // An unregistered address is decoded instead.
        assert_eq!(registry.read_address(&bytes[..], false).unwrap(), address);
        registry.insert(address, key.verifying_key().clone()).unwrap();
        assert_eq!(registry.resolve_address(&bytes), Some(address));
        assert_eq!(registry.read_address(&bytes[..], false).unwrap(), address);
    }

    #[test]
    fn test_json_round_trip() {
        let rng = &mut TestRng::default();
        let entries = (0..3).map(|_| sample_unregistered(rng)).collect::<Vec<_>>();
        let json = ValidatorKeyRegistry::<CurrentNetwork>::to_json(
            entries.iter().map(|(address, key)| (*address, key.verifying_key())),
        )
        .unwrap();
        let parsed = ValidatorKeyRegistry::<CurrentNetwork>::parse_json(&json).unwrap();
        assert_eq!(parsed.len(), 3);
        for ((address, key), (parsed_address, parsed_key)) in entries.iter().zip(&parsed) {
            assert_eq!(address, parsed_address);
            assert_eq!(key.verifying_key(), parsed_key);
        }
        assert_eq!(ValidatorKeyRegistry::<CurrentNetwork>::global().load_json(&json).unwrap(), 3);

        // A registry for another scheme is rejected.
        let other_scheme = json.replace(ActiveScheme::NAME, "FN-DSA-512");
        assert!(ValidatorKeyRegistry::<CurrentNetwork>::parse_json(&other_scheme).is_err());
    }
}
