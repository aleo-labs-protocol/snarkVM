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

//! Compares ML-DSA-65 verification with the secp256k1 ECDSA verification behind `ecdsa.verify.keccak256.raw`.
//! Both measurements parse the key and signature from bytes, as the finalize opcodes do.

#[macro_use]
extern crate criterion;

use snarkvm_console_algorithms::{ECDSASignature, Keccak256, MLDSA65};
use snarkvm_console_types::prelude::*;
use snarkvm_utilities::{TestRng, Uniform};

use k256::{
    ecdsa::{SigningKey, VerifyingKey},
    elliptic_curve::Generate,
};

use criterion::Criterion;

/// Returns the hex-decoded NIST ACVP vector called `name`.
fn vector(name: &str) -> Vec<u8> {
    let line = include_str!("../src/mldsa65/resources/acvp_vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing test vector '{name}'"));
    hex::decode(line).unwrap()
}

fn ecdsa_keccak256_from_bytes(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let hasher = Keccak256::default();

    let signing_key = SigningKey::generate_from_rng(rng);
    let verifying_key = VerifyingKey::from(&signing_key).to_sec1_point(true).as_bytes().to_vec();

    for message_size in [32, 3310] {
        let message: Vec<u8> = (0..message_size).map(|_| u8::rand(rng)).collect();
        let message_bits = message.to_bits_le();
        let signature = ECDSASignature::sign(&signing_key, &hasher, &message_bits).unwrap().to_bytes_le().unwrap();

        c.bench_function(&format!("ECDSA (Keccak256) verify from bytes - input size {message_size}"), |b| {
            b.iter(|| {
                let signature = ECDSASignature::from_bytes_le(&signature).unwrap();
                let verifying_key = ECDSASignature::verifying_key_from_bytes(&verifying_key).unwrap();
                signature.verify(&verifying_key, &hasher, &message_bits).unwrap()
            })
        });
    }
}

fn mldsa65_from_bytes(c: &mut Criterion) {
    let verifying_key = vector("valid_public_key");
    let signature = vector("valid_signature");
    let message = vector("valid_message");
    // The vector's signature is on a 3310-byte message. The 32-byte case does not verify, but does the same work.
    for message in [&message[..32], &message[..]] {
        c.bench_function(&format!("ML-DSA-65 verify from bytes - input size {}", message.len()), |b| {
            b.iter(|| MLDSA65::verify(&verifying_key, message, &signature))
        });
    }
}

criterion_group! {
    name = mldsa65;
    config = Criterion::default().sample_size(200);
    targets = ecdsa_keccak256_from_bytes, mldsa65_from_bytes
}

criterion_main!(mldsa65);
