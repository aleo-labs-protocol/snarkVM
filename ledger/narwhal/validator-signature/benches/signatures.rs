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

//! Compares one ML-DSA-44 batch ID signature with one Schnorr signature over the same batch ID:
//! signing, verifying, and reading from bytes.

#[macro_use]
extern crate criterion;

use snarkvm_console::{
    account::{Address, PrivateKey, Signature},
    network::MainnetV0,
    prelude::*,
    types::Field,
};
use snarkvm_ledger_narwhal_validator_signature::{
    ActiveScheme,
    BATCH_ID_SIGNATURE_CONTEXT,
    ValidatorKeyRegistry,
    ValidatorSignature,
    ValidatorSignatureScheme,
    ValidatorSigningKey,
    batch_id_message,
};

use criterion::{BatchSize, Criterion};

type CurrentNetwork = MainnetV0;

fn schnorr(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let address = Address::try_from(&private_key).unwrap();
    let batch_id = Field::<CurrentNetwork>::rand(rng);
    let signature = private_key.sign(&[batch_id], rng).unwrap();
    let bytes = signature.to_bytes_le().unwrap();

    c.bench_function("schnorr/sign", |b| b.iter(|| private_key.sign(&[batch_id], rng).unwrap()));
    c.bench_function("schnorr/verify", |b| b.iter(|| assert!(signature.verify(&address, &[batch_id]))));
    c.bench_function("schnorr/verify_and_recover_signer", |b| {
        b.iter(|| assert_eq!(signature.verify_and_recover_signer(&[batch_id]), Some(address)))
    });
    c.bench_function("schnorr/read_le", |b| b.iter(|| Signature::<CurrentNetwork>::read_le(&bytes[..]).unwrap()));
    c.bench_function("schnorr/read_le_unchecked", |b| {
        b.iter(|| Signature::<CurrentNetwork>::read_le_unchecked(&bytes[..]).unwrap())
    });
    let address_bytes = address.to_bytes_le().unwrap();
    c.bench_function("address/read_le", |b| b.iter(|| Address::<CurrentNetwork>::read_le(&address_bytes[..]).unwrap()));
}

fn ml_dsa_44(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
    let address = Address::try_from(&private_key).unwrap();
    let signing_key = ValidatorSigningKey::from_private_key(&private_key).unwrap();
    let registry = ValidatorKeyRegistry::<CurrentNetwork>::global();
    registry.insert(address, signing_key.verifying_key().clone()).unwrap();
    let batch_id = Field::<CurrentNetwork>::rand(rng);
    let signature = signing_key.sign_batch_id(batch_id, rng).unwrap();
    let bytes = signature.to_bytes_le().unwrap();
    let message = batch_id_message(batch_id).unwrap();
    let address_bytes: [u8; 32] = address.to_bytes_le().unwrap().try_into().unwrap();

    c.bench_function("ml_dsa_44/derive_key", |b| {
        b.iter(|| ValidatorSigningKey::from_private_key(&private_key).unwrap())
    });
    c.bench_function("ml_dsa_44/sign", |b| b.iter(|| signing_key.sign_batch_id(batch_id, rng).unwrap()));
    c.bench_function("ml_dsa_44/verify", |b| {
        b.iter(|| {
            assert!(ActiveScheme::verify(
                signing_key.verifying_key().as_bytes(),
                &message,
                BATCH_ID_SIGNATURE_CONTEXT,
                signature.as_bytes()
            ))
        })
    });
    c.bench_function("ml_dsa_44/verify_via_registry", |b| {
        b.iter(|| registry.verify_batch_id(&address, batch_id, &signature).unwrap())
    });
    c.bench_function("ml_dsa_44/read_le", |b| b.iter(|| ValidatorSignature::read_le(&bytes[..]).unwrap()));
    c.bench_function("ml_dsa_44/resolve_signer_address", |b| {
        b.iter(|| registry.read_address(&address_bytes[..], false).unwrap())
    });
    // A batch of verifications on fresh signatures, so caching in the library cannot help.
    c.bench_function("ml_dsa_44/verify_fresh_signature", |b| {
        b.iter_batched(
            || signing_key.sign_batch_id(batch_id, rng).unwrap(),
            |signature| registry.verify_batch_id(&address, batch_id, &signature).unwrap(),
            BatchSize::SmallInput,
        )
    });
}

criterion_group! {
    name = signatures;
    config = Criterion::default().sample_size(100);
    targets = schnorr, ml_dsa_44
}

criterion_main!(signatures);
