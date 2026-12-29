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

use super::{mldsa65_acvp_vector as vector, *};
use ml_dsa::{EncodedSignature, ExpandedSigningKey, KeySizeUser, Seed};
use serde::Deserialize;

/// The size of an encoded ML-DSA-65 signature in bytes.
const SIGNATURE_SIZE_IN_BYTES: usize = 3309;
/// The size of an encoded ML-DSA-65 verifying key in bytes.
const VERIFYING_KEY_SIZE_IN_BYTES: usize = 1952;

/// Returns a copy of `bytes` with bit `bit` flipped.
fn flip_bit(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[bit / 8] ^= 1 << (bit % 8);
    bytes
}

#[test]
fn test_sizes_match_ml_dsa() {
    assert_eq!(VERIFYING_KEY_SIZE_IN_BYTES, <VerifyingKey<MlDsa65> as KeySizeUser>::key_size());
    assert_eq!(SIGNATURE_SIZE_IN_BYTES, EncodedSignature::<MlDsa65>::default().len());
}

#[test]
fn test_acvp_valid_signature() {
    let (key, message, signature) = (vector("valid_public_key"), vector("valid_message"), vector("valid_signature"));
    assert!(MLDSA65::verify(&signature, &key, &message, &[]));
}

#[test]
fn test_acvp_invalid_signature() {
    let (key, message, signature) =
        (vector("invalid_public_key"), vector("invalid_message"), vector("invalid_signature"));
    assert!(!MLDSA65::verify(&signature, &key, &message, &[]));
}

#[test]
fn test_acvp_signature_with_context() {
    let (key, message) = (vector("context_public_key"), vector("context_message"));
    let (context, signature) = (vector("context_context"), vector("context_signature"));
    assert!(MLDSA65::verify(&signature, &key, &message, &context));

    // Another context is rejected, and so is the empty one.
    for context in [&[][..], &context[1..], &flip_bit(&context, 0), &[context.as_slice(), &[0]].concat()] {
        assert!(!MLDSA65::verify(&signature, &key, &message, context), "context {context:?}");
    }
    // The context is not a prefix of the message.
    assert!(!MLDSA65::verify(&signature, &key, &[context, message].concat(), &[]));
}

#[test]
fn test_context_length() {
    let signing_key = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from([7u8; 32]));
    let key = signing_key.verifying_key().encode();
    // A context of 255 bytes is the longest one.
    let signature = signing_key.sign_deterministic(b"message", &[1; 255]).unwrap().encode();
    assert!(MLDSA65::verify(&signature, &key, b"message", &[1; 255]));
    assert!(!MLDSA65::verify(&signature, &key, b"message", &[1; 256]));
}

#[test]
fn test_flipped_bit_is_rejected() {
    let (key, message, signature) = (vector("valid_public_key"), vector("valid_message"), vector("valid_signature"));

    // Flip a bit at the start, middle and end of each input.
    for bit in [0, message.len() * 4, message.len() * 8 - 1] {
        assert!(!MLDSA65::verify(&signature, &key, &flip_bit(&message, bit), &[]), "message bit {bit}");
    }
    // The signature holds the commitment hash (bytes 0..48), the response `z`, and the hint (the last 61 bytes).
    for bit in [0, 48 * 8, signature.len() * 4, signature.len() * 8 - 1] {
        assert!(!MLDSA65::verify(&flip_bit(&signature, bit), &key, &message, &[]), "signature bit {bit}");
    }
    // The key holds the seed `rho` (bytes 0..32) and `t1`.
    for bit in [0, 32 * 8, key.len() * 4, key.len() * 8 - 1] {
        assert!(!MLDSA65::verify(&signature, &flip_bit(&key, bit), &message, &[]), "key bit {bit}");
    }
    // A longer or shorter message is rejected.
    assert!(!MLDSA65::verify(&signature, &key, &message[1..], &[]));
    assert!(!MLDSA65::verify(&signature, &key, &[message.as_slice(), &[0]].concat(), &[]));
}

#[test]
fn test_malformed_key_or_signature_is_rejected() {
    let (key, message, signature) = (vector("valid_public_key"), vector("valid_message"), vector("valid_signature"));

    // Keys of the wrong length.
    for key in [&[][..], &key[1..], &[key.as_slice(), &[0]].concat()] {
        assert!(!MLDSA65::verify(&signature, key, &message, &[]), "key of length {}", key.len());
    }
    // Garbage keys of the right length.
    for byte in [0x00, 0xff] {
        assert!(!MLDSA65::verify(&signature, &[byte; VERIFYING_KEY_SIZE_IN_BYTES], &message, &[]));
    }

    // Signatures of the wrong length.
    for signature in [&[][..], &signature[1..], &[signature.as_slice(), &[0]].concat()] {
        assert!(!MLDSA65::verify(signature, &key, &message, &[]), "signature of length {}", signature.len());
    }
    // Garbage signatures of the right length. An all-`0xff` signature does not decode, since its hint is malformed.
    for byte in [0x00, 0xff] {
        assert!(!MLDSA65::verify(&[byte; SIGNATURE_SIZE_IN_BYTES], &key, &message, &[]));
    }
    assert!(Signature::<MlDsa65>::try_from(&[0xff; SIGNATURE_SIZE_IN_BYTES][..]).is_err());
}

#[derive(Deserialize)]
struct WycheproofFile {
    algorithm: String,
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    test_groups: Vec<WycheproofGroup>,
}

#[derive(Deserialize)]
struct WycheproofGroup {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "publicKey")]
    public_key: String,
    tests: Vec<WycheproofTest>,
}

#[derive(Deserialize)]
struct WycheproofTest {
    #[serde(rename = "tcId")]
    tc_id: usize,
    comment: String,
    flags: Vec<String>,
    msg: String,
    #[serde(default)]
    ctx: String,
    sig: String,
    result: String,
}

/// Runs every test of Wycheproof `mldsa_65_verify_test.json` through `MLDSA65::verify`.
///
/// A test without a `ctx` has the empty context. The file also holds keys and signatures of the wrong
/// length and contexts of 256 bytes, which `MLDSA65::verify` must reject.
///
/// The file has no `acceptable` tests. If a future version adds one, this test fails, so that its
/// expected result is decided explicitly.
#[test]
fn test_mldsa65_wycheproof() {
    let file: WycheproofFile =
        serde_json::from_str(include_str!("./resources/wycheproof_mldsa_65_verify_test.json")).unwrap();
    assert_eq!(file.algorithm, "ML-DSA-65");

    let (mut num_tests, mut num_valid, mut num_invalid) = (0, 0, 0);
    let mut mismatches = Vec::new();
    for group in &file.test_groups {
        assert_eq!(group.kind, "MlDsaVerify");
        let key = hex::decode(&group.public_key).unwrap();
        for test in &group.tests {
            num_tests += 1;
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
            let (message, context, signature) =
                (hex::decode(&test.msg).unwrap(), hex::decode(&test.ctx).unwrap(), hex::decode(&test.sig).unwrap());
            let result = MLDSA65::verify(&signature, &key, &message, &context);
            if result != expected {
                mismatches.push((test.tc_id, &test.comment, &test.flags, result, expected));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "Tests with an unexpected result (tcId, comment, flags, result, expected): {mismatches:#?}"
    );
    assert_eq!(num_tests, file.number_of_tests);
    assert_eq!((num_tests, num_valid, num_invalid), (210, 79, 131));
}

#[derive(Deserialize)]
struct AcvpFile {
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    groups: Vec<AcvpGroup>,
}

#[derive(Deserialize)]
struct AcvpGroup {
    tests: Vec<AcvpTest>,
}

#[derive(Deserialize)]
struct AcvpTest {
    #[serde(rename = "tcId")]
    tc_id: usize,
    pk: String,
    message: String,
    context: String,
    signature: String,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    #[serde(default)]
    reason: String,
}

/// Runs every pure ML-DSA-65 sigVer test of NIST ACVP over the external interface through `MLDSA65::verify`.
/// See `resources/NOTICE.md`.
#[test]
fn test_mldsa65_acvp() {
    let file: AcvpFile = serde_json::from_str(include_str!("./resources/acvp_mldsa_65_pure.json")).unwrap();

    let (mut num_tests, mut num_valid) = (0, 0);
    let mut mismatches = Vec::new();
    for test in file.groups.iter().flat_map(|group| &group.tests) {
        num_tests += 1;
        num_valid += usize::from(test.test_passed);
        let (key, message) = (hex::decode(&test.pk).unwrap(), hex::decode(&test.message).unwrap());
        let (context, signature) = (hex::decode(&test.context).unwrap(), hex::decode(&test.signature).unwrap());
        let result = MLDSA65::verify(&signature, &key, &message, &context);
        if result != test.test_passed {
            mismatches.push((test.tc_id, &test.reason, result, test.test_passed));
        }
    }
    assert!(mismatches.is_empty(), "Tests with an unexpected result (tcId, reason, result, expected): {mismatches:#?}");
    assert_eq!(num_tests, file.number_of_tests);
    assert_eq!((num_tests, num_valid), (15, 3));
}
