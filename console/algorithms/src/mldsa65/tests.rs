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

use super::*;
use ml_dsa::{EncodedSignature, KeySizeUser};

/// Returns the hex-decoded vector called `name` from `resources/acvp_vectors.txt`.
fn vector(name: &str) -> Vec<u8> {
    let line = include_str!("resources/acvp_vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing test vector '{name}'"));
    hex::decode(line).unwrap()
}

/// Returns a copy of `bytes` with bit `bit` flipped.
fn flip_bit(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[bit / 8] ^= 1 << (bit % 8);
    bytes
}

#[test]
fn test_sizes_match_ml_dsa() {
    assert_eq!(MLDSA65::VERIFYING_KEY_SIZE_IN_BYTES, <VerifyingKey<MlDsa65> as KeySizeUser>::key_size());
    assert_eq!(MLDSA65::SIGNATURE_SIZE_IN_BYTES, EncodedSignature::<MlDsa65>::default().len());
}

#[test]
fn test_acvp_valid_signature() {
    let (key, message, signature) = (vector("valid_public_key"), vector("valid_message"), vector("valid_signature"));
    assert!(MLDSA65::verify(&key, &message, &signature));
}

#[test]
fn test_acvp_invalid_signature() {
    let (key, message, signature) =
        (vector("invalid_public_key"), vector("invalid_message"), vector("invalid_signature"));
    assert!(!MLDSA65::verify(&key, &message, &signature));
}

#[test]
fn test_flipped_bit_is_rejected() {
    let (key, message, signature) = (vector("valid_public_key"), vector("valid_message"), vector("valid_signature"));

    // Flip a bit at the start, middle and end of each input.
    for bit in [0, message.len() * 4, message.len() * 8 - 1] {
        assert!(!MLDSA65::verify(&key, &flip_bit(&message, bit), &signature), "message bit {bit}");
    }
    // The signature holds the commitment hash (bytes 0..48), the response `z`, and the hint (the last 61 bytes).
    for bit in [0, 48 * 8, signature.len() * 4, signature.len() * 8 - 1] {
        assert!(!MLDSA65::verify(&key, &message, &flip_bit(&signature, bit)), "signature bit {bit}");
    }
    // The key holds the seed `rho` (bytes 0..32) and `t1`.
    for bit in [0, 32 * 8, key.len() * 4, key.len() * 8 - 1] {
        assert!(!MLDSA65::verify(&flip_bit(&key, bit), &message, &signature), "key bit {bit}");
    }
    // A longer or shorter message is rejected.
    assert!(!MLDSA65::verify(&key, &message[1..], &signature));
    assert!(!MLDSA65::verify(&key, &[message.as_slice(), &[0]].concat(), &signature));
}

#[test]
fn test_malformed_key_or_signature_is_rejected() {
    let (key, message, signature) = (vector("valid_public_key"), vector("valid_message"), vector("valid_signature"));

    // Keys of the wrong length.
    for key in [&[][..], &key[1..], &[key.as_slice(), &[0]].concat()] {
        assert!(!MLDSA65::verify(key, &message, &signature), "key of length {}", key.len());
    }
    // Garbage keys of the right length.
    for byte in [0x00, 0xff] {
        assert!(!MLDSA65::verify(&[byte; MLDSA65::VERIFYING_KEY_SIZE_IN_BYTES], &message, &signature));
    }

    // Signatures of the wrong length.
    for signature in [&[][..], &signature[1..], &[signature.as_slice(), &[0]].concat()] {
        assert!(!MLDSA65::verify(&key, &message, signature), "signature of length {}", signature.len());
    }
    // Garbage signatures of the right length. An all-`0xff` signature does not decode, since its hint is malformed.
    for byte in [0x00, 0xff] {
        assert!(!MLDSA65::verify(&key, &message, &[byte; MLDSA65::SIGNATURE_SIZE_IN_BYTES]));
    }
    assert!(Signature::<MlDsa65>::try_from(&[0xff; MLDSA65::SIGNATURE_SIZE_IN_BYTES][..]).is_err());
}
