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

use crate::helpers::sample::shared_process;

use console::{
    algorithms::ECDSAP521Sha512,
    network::MainnetV0,
    prelude::*,
    program::{Identifier, Literal, Plaintext, Register, Value},
    types::{Boolean, U8, U16},
};
use snarkvm_synthesizer_process::{FinalizeRegisters, Stack};
use snarkvm_synthesizer_program::{
    ECDSAVerifyP521Sha512,
    FinalizeGlobalState,
    Operand,
    Program,
    RegistersTrait as _,
    evaluate_ecdsa_p521_sha512_verification,
};

type CurrentNetwork = MainnetV0;

// Wycheproof `ecdsa_secp521r1_sha512_test.json`, test group 1, test 3: the message "123400".
// Its `s` is above `n / 2`, so it is the high-s form of the signature.
const PUBLIC_KEY: &str = "02012a908bfc5b70e17bdfae74294994808bf2a42dab59af8b0523a026d640a2a3d6d344520b62177e2cfa339ca42fb0883ec425904fbda2833a3b5b0a9a00811365d8";
const MESSAGE: &str = "313233343030";
const SIGNATURE_HIGH_S: &str = "014141e4d94a58c1e747cbd9ee6670a41eac3c26fb4db3248e45d583179076e6b19a8e2003657a108f91f9a103157edff9b37df2b436a77dc112927d907ac9ba25870108afa91b34bd904c680471e943af336fb90c5fb2b91401a58c9b1f467bf81af8049965dd8b45f12e152f4f7fd3780e3492f31ed2680d4777fbe655fe779ad897ab";
// The same signature with `n - s` in place of `s`.
const SIGNATURE_LOW_S: &str = "014141e4d94a58c1e747cbd9ee6670a41eac3c26fb4db3248e45d583179076e6b19a8e2003657a108f91f9a103157edff9b37df2b436a77dc112927d907ac9ba258700f75056e4cb426fb397fb8e16bc50cc9046f3a04d46ebfe5a7364e0b98407e507f5b820a9f8793e6856507c81757efb713d4896f7507c54cfb2d519b8a6f65fcc5e";
// The order `n` of the P-521 group.
const ORDER: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

fn decode_hex(string: &str) -> Vec<u8> {
    // The test constants are well-formed hex strings.
    (0..string.len()).step_by(2).map(|i| u8::from_str_radix(&string[i..i + 2], 16).unwrap()).collect()
}

fn byte_array(bytes: &[u8]) -> Plaintext<CurrentNetwork> {
    Plaintext::Array(
        bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
        Default::default(),
    )
}

/// Returns a program whose function `run` passes its inputs to `ecdsa.verify.p521.sha512` in its finalize scope.
fn program(signature_type: &str, key_type: &str, message_type: &str) -> Result<Program<CurrentNetwork>> {
    Program::from_str(&format!(
        "program testing.aleo;
            function run:
                input r0 as {signature_type}.public;
                input r1 as {key_type}.public;
                input r2 as {message_type}.public;
                async run r0 r1 r2 into r3;
                output r3 as testing.aleo/run.future;
            finalize run:
                input r0 as {signature_type}.public;
                input r1 as {key_type}.public;
                input r2 as {message_type}.public;
                ecdsa.verify.p521.sha512 r0 r1 r2 into r3;"
    ))
}

/// Runs the opcode in the finalize scope of `stack`, and returns its output.
fn finalize(
    stack: &Stack<CurrentNetwork>,
    signature: &[u8],
    public_key: &[u8],
    message: Plaintext<CurrentNetwork>,
) -> Result<bool> {
    let function_name = Identifier::from_str("run")?;
    let mut registers = FinalizeRegisters::<CurrentNetwork>::new(
        FinalizeGlobalState::from(1, 1, None, [0; 32], None, None),
        Some(<CurrentNetwork as Network>::TransitionID::default()),
        function_name,
        stack.get_finalize_types(&function_name)?.clone(),
        Some(0u64),
    );
    registers.store(stack, &Register::Locator(0), Value::Plaintext(byte_array(signature)))?;
    registers.store(stack, &Register::Locator(1), Value::Plaintext(byte_array(public_key)))?;
    registers.store(stack, &Register::Locator(2), Value::Plaintext(message))?;

    let operands = (0..3).map(|locator| Operand::Register(Register::Locator(locator))).collect();
    let operation = ECDSAVerifyP521Sha512::new(operands, Register::Locator(3))?;
    operation.finalize(stack, None, &mut registers)?;
    match registers.load(stack, &Operand::Register(Register::Locator(3)))? {
        Value::Plaintext(Plaintext::Literal(Literal::Boolean(output), _)) => Ok(*output),
        output => bail!("Unexpected output '{output}'"),
    }
}

fn flip_bit(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    flipped[bit / 8] ^= 1 << (bit % 8);
    flipped
}

#[test]
fn test_ecdsa_p521_sha512_known_answers() -> Result<()> {
    let stack = Stack::new(shared_process(), &program("[u8; 132u32]", "[u8; 67u32]", "[u8; 6u32]")?)?;
    let key = decode_hex(PUBLIC_KEY);
    let message = decode_hex(MESSAGE);
    let high_s = decode_hex(SIGNATURE_HIGH_S);
    let low_s = decode_hex(SIGNATURE_LOW_S);
    let order = decode_hex(ORDER);
    let run = |signature: &[u8], key: &[u8], message: &[u8]| finalize(&stack, signature, key, byte_array(message));

    // Both forms of the signature verify.
    assert!(run(&high_s, &key, &message)?);
    assert!(run(&low_s, &key, &message)?);

    // A flipped bit in the message, the signature, or the key produces `false`.
    for bit in [0, 9, 47] {
        assert!(!run(&high_s, &key, &flip_bit(&message, bit))?);
    }
    for bit in [0, 7, 8 * 65 + 7, 8 * 66, 8 * 131 + 3] {
        assert!(!run(&flip_bit(&high_s, bit), &key, &message)?);
    }
    for bit in [0, 1, 8 * 66, 8 * 30 + 5] {
        assert!(!run(&high_s, &flip_bit(&key, bit), &message)?);
    }

    // `r` and `s` out of range produce `false`.
    let (r, s) = high_s.split_at(66);
    let zero = [0u8; 66];
    for (r, s) in [(&zero[..], s), (r, &zero[..]), (&order[..], s), (r, &order[..]), (&[0xFF; 66][..], s)] {
        assert!(!run(&[r, s].concat(), &key, &message)?);
    }

    // An x-coordinate that is not reduced modulo p, the identity, and a key with the uncompressed tag produce `false`.
    let mut unreduced = vec![0xFFu8; 67];
    unreduced[0] = 0x02;
    let mut uncompressed_tag = key.clone();
    uncompressed_tag[0] = 0x04;
    for key in [unreduced, vec![0u8; 67], uncompressed_tag] {
        assert!(!run(&high_s, &key, &message)?);
    }

    // An x-coordinate with no point on the curve produces `false`.
    let mut invalid_point = key.clone();
    while ECDSAP521Sha512::verifying_key_from_bytes(&invalid_point).is_ok() {
        *invalid_point.last_mut().unwrap() += 1;
    }
    assert!(!run(&high_s, &invalid_point, &message)?);

    Ok(())
}

#[test]
fn test_ecdsa_p521_sha512_hashes_raw_bits_of_any_plaintext() -> Result<()> {
    // The raw bits of `[u16; 3u32]` with these values are the bytes of "123400".
    let stack = Stack::new(shared_process(), &program("[u8; 132u32]", "[u8; 67u32]", "[u16; 3u32]")?)?;
    let message = Plaintext::Array(
        [0x3231u16, 0x3433, 0x3030].into_iter().map(|value| Plaintext::from(Literal::U16(U16::new(value)))).collect(),
        Default::default(),
    );
    assert!(finalize(&stack, &decode_hex(SIGNATURE_HIGH_S), &decode_hex(PUBLIC_KEY), message.clone())?);

    // The Leo interpreter helper agrees.
    let evaluate = |signature: &str, message: &Plaintext<CurrentNetwork>| {
        evaluate_ecdsa_p521_sha512_verification(
            &Value::Plaintext(byte_array(&decode_hex(signature))),
            &Value::Plaintext(byte_array(&decode_hex(PUBLIC_KEY))),
            &Value::Plaintext(message.clone()),
        )
    };
    assert!(evaluate(SIGNATURE_LOW_S, &message)?);
    assert!(evaluate(SIGNATURE_LOW_S, &byte_array(&decode_hex(MESSAGE)))?);
    assert!(!evaluate(SIGNATURE_LOW_S, &byte_array(&decode_hex("313233343031")))?);

    // A message whose raw bits are not byte-aligned is an error.
    assert!(evaluate(SIGNATURE_LOW_S, &Plaintext::from(Literal::Boolean(Boolean::new(true)))).is_err());

    // An uncompressed key does not fit the operand type, and is an error.
    let uncompressed = Value::Plaintext(byte_array(&[0x04; 133]));
    let signature = Value::Plaintext(byte_array(&decode_hex(SIGNATURE_LOW_S)));
    assert!(evaluate_ecdsa_p521_sha512_verification(&signature, &uncompressed, &Value::Plaintext(message)).is_err());
    Ok(())
}

#[test]
fn test_ecdsa_p521_sha512_operand_types() -> Result<()> {
    // The opcode type-checks in a finalize scope with the expected operand types.
    for message_type in ["[u8; 6u32]", "u8", "u128", "i64", "[u16; 3u32]", "[[u8; 2u32]; 3u32]"] {
        Stack::new(shared_process(), &program("[u8; 132u32]", "[u8; 67u32]", message_type)?)?;
    }

    // Any other shape of the signature or the key is rejected.
    for (signature_type, key_type) in [
        ("[u8; 131u32]", "[u8; 67u32]"),
        ("[u8; 133u32]", "[u8; 67u32]"),
        ("[[u8; 1u32]; 132u32]", "[u8; 67u32]"),
        ("[[u8; 2u32]; 66u32]", "[u8; 67u32]"),
        ("[i8; 132u32]", "[u8; 67u32]"),
        ("[u8; 65u32]", "[u8; 33u32]"),
        ("[u8; 132u32]", "[u8; 66u32]"),
        ("[u8; 132u32]", "[u8; 133u32]"),
        ("[u8; 132u32]", "[[u8; 1u32]; 67u32]"),
        ("[u8; 132u32]", "field"),
    ] {
        let Err(error) = Stack::new(shared_process(), &program(signature_type, key_type, "[u8; 6u32]")?) else {
            panic!("'{signature_type}' and '{key_type}' should be rejected");
        };
        assert!(error.to_string().contains("ecdsa.verify.p521.sha512"), "Unexpected error: {error}");
    }

    // A message whose raw bits are not byte-aligned is rejected.
    for message_type in ["boolean", "[boolean; 3u32]", "field", "scalar", "group", "address"] {
        let Err(error) = Stack::new(shared_process(), &program("[u8; 132u32]", "[u8; 67u32]", message_type)?) else {
            panic!("'{message_type}' should be rejected");
        };
        assert!(error.to_string().contains("multiple of 8 bits"), "Unexpected error: {error}");
    }
    Ok(())
}

#[test]
fn test_ecdsa_p521_sha512_is_finalize_only() -> Result<()> {
    let function = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
            function run:
                input r0 as [u8; 132u32].public;
                input r1 as [u8; 67u32].public;
                input r2 as [u8; 6u32].public;
                ecdsa.verify.p521.sha512 r0 r1 r2 into r3;
                output r3 as boolean.public;",
    )?;
    let closure = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
            closure check:
                input r0 as [u8; 132u32];
                input r1 as [u8; 67u32];
                input r2 as [u8; 6u32];
                ecdsa.verify.p521.sha512 r0 r1 r2 into r3;
                output r3 as boolean;
            function run:
                input r0 as u8.public;
                output r0 as u8.public;",
    )?;
    for program in [function, closure] {
        let Err(error) = Stack::new(shared_process(), &program) else { panic!("'{program}' should be rejected") };
        assert!(error.to_string().contains("Forbidden operation"), "Unexpected error: {error}");
    }

    // The same instruction is accepted in a finalize scope.
    Stack::new(shared_process(), &program("[u8; 132u32]", "[u8; 67u32]", "[u8; 6u32]")?)?;
    Ok(())
}
