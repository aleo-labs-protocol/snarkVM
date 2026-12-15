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

use p521::{
    Scalar,
    ecdsa::{SigningKey, signature::Signer},
    elliptic_curve::Generate,
};
use serde::Deserialize;

const ITERATIONS: usize = 20;

type Ecdsa = ECDSAP521Sha512;

/// Returns the order `n` of the P-521 group as a big-endian scalar.
fn order() -> Vec<u8> {
    let order = <NistP521 as Curve>::ORDER.to_be_bytes();
    // The order has 521 bits, so the leading bytes of the 576-bit integer are zero.
    let (zeros, order) = order.split_at(order.len() - Ecdsa::SCALAR_SIZE_IN_BYTES);
    assert!(zeros.iter().all(|byte| *byte == 0));
    order.to_vec()
}

/// Returns `a + b` for big-endian integers of equal length, discarding the final carry.
fn add_be(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut carry = 0u16;
    let mut sum = vec![0u8; a.len()];
    for i in (0..a.len()).rev() {
        let value = u16::from(a[i]) + u16::from(b[i]) + carry;
        sum[i] = value.to_le_bytes()[0];
        carry = value >> 8;
    }
    sum
}

/// Returns a valid signature with `n - s` in place of `s`.
fn high_s_form(signature: &[u8]) -> Vec<u8> {
    let parsed = Ecdsa::signature_from_bytes(signature).unwrap();
    let (r, s) = parsed.split_scalars();
    let negated: Scalar = -*s.as_ref();
    let flipped = Signature::from_scalars(r.to_bytes(), negated.to_bytes()).unwrap();
    flipped.to_bytes().to_vec()
}

/// Samples a signing key, a message of `num_bytes` bytes, and a signature on the message.
fn sample(num_bytes: usize, rng: &mut TestRng) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let signing_key = SigningKey::generate_from_rng(rng);
    let message: Vec<u8> = (0..num_bytes).map(|_| rng.random()).collect();
    let signature: Signature = signing_key.sign(&message);
    let verifying_key = signing_key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    (verifying_key, message, signature.to_bytes().to_vec())
}

/// Returns `bytes` with bit `bit` flipped.
fn flip_bit(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    flipped[bit / 8] ^= 1 << (bit % 8);
    flipped
}

#[test]
fn test_sizes() {
    assert_eq!(Ecdsa::SCALAR_SIZE_IN_BYTES, 66);
    assert_eq!(Ecdsa::SIGNATURE_SIZE_IN_BYTES, 132);
    assert_eq!(Ecdsa::VERIFYING_KEY_SIZE_IN_BYTES, 67);
}

#[test]
fn test_sign_and_verify() {
    let rng = &mut TestRng::default();
    for i in 0..ITERATIONS {
        let (verifying_key, message, signature) = sample(i * 7, rng);
        Ecdsa::verify(&verifying_key, &signature, &message).unwrap();

        // The signer does not normalize `s`, so the signature and its high-s form must both verify.
        let other = high_s_form(&signature);
        assert_ne!(signature, other);
        Ecdsa::verify(&verifying_key, &other, &message).unwrap();

        // A flipped bit in any input invalidates the signature.
        for bit in [0, 7, 8 * message.len().saturating_sub(1)] {
            if !message.is_empty() {
                assert!(Ecdsa::verify(&verifying_key, &signature, &flip_bit(&message, bit)).is_err());
            }
        }
        for bit in [7, 8, 8 * 66 + 7, 8 * 131] {
            assert!(Ecdsa::verify(&verifying_key, &flip_bit(&signature, bit), &message).is_err());
        }
        for bit in [8 * 66, 8 * 40 + 3, 8 * 66 + 7] {
            assert!(Ecdsa::verify(&flip_bit(&verifying_key, bit), &signature, &message).is_err());
        }
        // Flipping the low bit of the tag selects the other point with the same x-coordinate.
        assert!(Ecdsa::verify(&flip_bit(&verifying_key, 0), &signature, &message).is_err());
        // A longer message is a different message.
        assert!(Ecdsa::verify(&verifying_key, &signature, &[message.as_slice(), &[0]].concat()).is_err());
    }
}

#[test]
fn test_out_of_range_scalars() {
    let rng = &mut TestRng::default();
    let (verifying_key, message, signature) = sample(32, rng);
    let (r, s) = signature.split_at(Ecdsa::SCALAR_SIZE_IN_BYTES);
    let zero = vec![0u8; Ecdsa::SCALAR_SIZE_IN_BYTES];
    let n = order();
    let n_plus_r = add_be(&n, r);
    let max = vec![0xFFu8; Ecdsa::SCALAR_SIZE_IN_BYTES];

    // `r` and `s` must each lie in `[1, n - 1]`.
    for (r, s) in [
        (zero.as_slice(), s),
        (r, zero.as_slice()),
        (zero.as_slice(), zero.as_slice()),
        (n.as_slice(), s),
        (r, n.as_slice()),
        (n_plus_r.as_slice(), s),
        (max.as_slice(), s),
        (r, max.as_slice()),
    ] {
        let candidate = [r, s].concat();
        assert!(Ecdsa::signature_from_bytes(&candidate).is_err());
        assert!(Ecdsa::verify(&verifying_key, &candidate, &message).is_err());
    }

    // `n - 1` is in range.
    let mut n_minus_one = n.clone();
    *n_minus_one.last_mut().unwrap() -= 1;
    Ecdsa::signature_from_bytes(&[r, n_minus_one.as_slice()].concat()).unwrap();

    // Signatures must be exactly 132 bytes.
    for length in [0, 131, 133, 139] {
        let mut candidate = signature.clone();
        candidate.resize(length, 0);
        assert!(Ecdsa::verify(&verifying_key, &candidate, &message).is_err());
    }
}

#[test]
fn test_invalid_verifying_keys() {
    let rng = &mut TestRng::default();
    let signing_key = SigningKey::generate_from_rng(rng);
    let message = b"message";
    let signature: Signature = signing_key.sign(message);
    let signature = signature.to_bytes().to_vec();
    let compressed = signing_key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    let uncompressed = signing_key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    Ecdsa::verify(&compressed, &signature, message).unwrap();

    // The uncompressed encoding of the same key is rejected.
    assert_eq!(uncompressed.len(), 133);
    assert!(Ecdsa::verify(&uncompressed, &signature, message).is_err());
    // A 67-byte prefix of the uncompressed encoding has the uncompressed tag.
    assert!(Ecdsa::verify(&uncompressed[..67], &signature, message).is_err());

    // The SEC1 encoding of the identity, and a zero tag padded to 67 bytes, are rejected.
    assert!(Ecdsa::verify(&[0u8], &signature, message).is_err());
    assert!(Ecdsa::verify(&[0u8; 67], &signature, message).is_err());

    // A compressed key with any other tag is rejected.
    for tag in [0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xFF] {
        let mut candidate = compressed.clone();
        candidate[0] = tag;
        assert!(Ecdsa::verify(&candidate, &signature, message).is_err());
    }

    // An x-coordinate that is not reduced modulo p is rejected.
    let mut unreduced = vec![0xFFu8; 67];
    unreduced[0] = 0x02;
    assert!(Ecdsa::verifying_key_from_bytes(&unreduced).is_err());

    // An x-coordinate with no point on the curve is rejected.
    let mut candidate = compressed.clone();
    let mut found = false;
    for _ in 0..64 {
        let last = candidate.len() - 1;
        candidate[last] = candidate[last].wrapping_add(1);
        if Ecdsa::verifying_key_from_bytes(&candidate).is_err() {
            found = true;
            break;
        }
    }
    assert!(found, "Failed to find an x-coordinate that is not on the curve");
    assert!(Ecdsa::verify(&candidate, &signature, message).is_err());

    // Keys must be exactly 67 bytes.
    for length in [0, 33, 66, 68] {
        let mut candidate = compressed.clone();
        candidate.resize(length, 0);
        assert!(Ecdsa::verify(&candidate, &signature, message).is_err());
    }
}

#[derive(Deserialize)]
struct WycheproofFile {
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    groups: Vec<WycheproofGroup>,
}

#[derive(Deserialize)]
struct WycheproofGroup {
    compressed: String,
    uncompressed: String,
    tests: Vec<WycheproofTest>,
}

#[derive(Deserialize)]
struct WycheproofTest {
    #[serde(rename = "tcId")]
    tc_id: usize,
    flags: Vec<String>,
    msg: String,
    sig: String,
    encoding: String,
    result: String,
}

/// Runs every test of Wycheproof `ecdsa_secp521r1_sha512_test.json` through `ECDSAP521Sha512::verify`.
///
/// The resource file holds each test with its key in compressed form. A DER signature that encodes
/// `0 <= r, s < 2^528` strictly is converted to its fixed-width form `r || s` (encoding `fixed`).
/// Every other signature has no fixed-width form, keeps its DER bytes (encoding `der`), and must be rejected.
///
/// The file has no `acceptable` tests. If a future version adds one, this test fails, so that its
/// expected result is decided explicitly.
#[test]
fn test_wycheproof() {
    let file: WycheproofFile =
        serde_json::from_str(include_str!("./resources/wycheproof_ecdsa_secp521r1_sha512.json")).unwrap();

    let (mut num_tests, mut num_valid, mut num_invalid, mut num_der, mut num_valid_high_s) = (0, 0, 0, 0, 0);
    for group in &file.groups {
        let compressed = hex::decode(&group.compressed).unwrap();
        let uncompressed = hex::decode(&group.uncompressed).unwrap();
        // The compressed key is the uncompressed key's x-coordinate and the parity of its y-coordinate.
        assert_eq!(compressed[0], 0x02 | (uncompressed[132] & 1));
        assert_eq!(compressed[1..], uncompressed[1..67]);

        for test in &group.tests {
            num_tests += 1;
            let message = hex::decode(&test.msg).unwrap();
            let signature = hex::decode(&test.sig).unwrap();
            let expected = match test.result.as_str() {
                "valid" => {
                    num_valid += 1;
                    true
                }
                "invalid" => {
                    num_invalid += 1;
                    false
                }
                result => panic!("Test {} has result '{result}', which has no expected outcome", test.tc_id),
            };
            match test.encoding.as_str() {
                "fixed" => assert_eq!(signature.len(), Ecdsa::SIGNATURE_SIZE_IN_BYTES),
                "der" => {
                    num_der += 1;
                    assert!(!expected, "Test {} is valid but has no fixed-width signature", test.tc_id);
                }
                encoding => panic!("Test {} has unknown encoding '{encoding}'", test.tc_id),
            }

            let result = Ecdsa::verify(&compressed, &signature, &message);
            assert_eq!(result.is_ok(), expected, "Test {} ({:?}): {result:?}", test.tc_id, test.flags);
            if expected {
                let parsed = Ecdsa::signature_from_bytes(&signature).unwrap();
                num_valid_high_s += usize::from(parsed.normalize_s() != parsed);
            }

            // The uncompressed key is never accepted.
            assert!(Ecdsa::verify(&uncompressed, &signature, &message).is_err());
        }
    }
    assert_eq!(num_tests, file.number_of_tests);
    assert_eq!((num_tests, num_valid, num_invalid, num_der), (542, 232, 310, 228));
    // The valid tests include signatures with a high `s`.
    assert_eq!(num_valid_high_s, 107);
}
