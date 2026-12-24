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

//! The edge cases of P-521 verification itself are covered by the Wycheproof test in `console/algorithms`.

use crate::helpers::sample::{byte_array, has_cached_bits, sample_finalize_registers, shared_process};

use console::{
    account::{IdentitySignature, IdentitySigningKey, P521SigningKey, ReceiveHash, p521_builtin_public_key},
    network::MainnetV0,
    prelude::*,
    program::{Argument, Future, Identifier, Literal, Plaintext, ProgramID, Register, Value},
    types::U16,
};
use snarkvm_synthesizer_process::{FinalizeRegisters, Process, Stack};
use snarkvm_synthesizer_program::{
    Command,
    ECDSAVerifyP521Sha512,
    FinalizeGlobalState,
    Operand,
    Program,
    RegistersTrait as _,
    StackTrait as _,
};

type CurrentNetwork = MainnetV0;

// Wycheproof `ecdsa_secp521r1_sha512_test.json`, test group 1, test 3: the message "123400".
// Its `s` is above `n / 2`, so it is the high-s form of the signature.
const PUBLIC_KEY: &str = "02012a908bfc5b70e17bdfae74294994808bf2a42dab59af8b0523a026d640a2a3d6d344520b62177e2cfa339ca42fb0883ec425904fbda2833a3b5b0a9a00811365d8";
const MESSAGE: &str = "313233343030";
const SIGNATURE_HIGH_S: &str = "014141e4d94a58c1e747cbd9ee6670a41eac3c26fb4db3248e45d583179076e6b19a8e2003657a108f91f9a103157edff9b37df2b436a77dc112927d907ac9ba25870108afa91b34bd904c680471e943af336fb90c5fb2b91401a58c9b1f467bf81af8049965dd8b45f12e152f4f7fd3780e3492f31ed2680d4777fbe655fe779ad897ab";
// The same signature with `n - s` in place of `s`.
const SIGNATURE_LOW_S: &str = "014141e4d94a58c1e747cbd9ee6670a41eac3c26fb4db3248e45d583179076e6b19a8e2003657a108f91f9a103157edff9b37df2b436a77dc112927d907ac9ba258700f75056e4cb426fb397fb8e16bc50cc9046f3a04d46ebfe5a7364e0b98407e507f5b820a9f8793e6856507c81757efb713d4896f7507c54cfb2d519b8a6f65fcc5e";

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

/// Runs the opcode in the finalize scope of a program whose message has type `message_type`, and returns its output.
fn finalize(
    message_type: &str,
    signature: &[u8],
    public_key: &[u8],
    message: Plaintext<CurrentNetwork>,
) -> Result<bool> {
    let stack = Stack::new(shared_process(), &program("[u8; 132u32]", "[u8; 67u32]", message_type)?)?;
    let inputs = [byte_array(signature), byte_array(public_key), message];
    let mut registers = sample_finalize_registers(&stack, &Identifier::from_str("run")?, &inputs)?;

    let operands = (0..3).map(|locator| Operand::Register(Register::Locator(locator))).collect();
    ECDSAVerifyP521Sha512::new(operands, Register::Locator(3))?.finalize(&stack, None, &mut registers)?;
    match registers.load(&stack, &Operand::Register(Register::Locator(3)))? {
        Value::Plaintext(Plaintext::Literal(Literal::Boolean(output), _)) => Ok(*output),
        output => bail!("Unexpected output '{output}'"),
    }
}

#[test]
fn test_ecdsa_p521_sha512_finalize() -> Result<()> {
    let public_key = hex::decode(PUBLIC_KEY)?;
    let low_s = hex::decode(SIGNATURE_LOW_S)?;
    let message = byte_array(&hex::decode(MESSAGE)?);
    // The signature verifies, and so does its high-s form.
    assert!(finalize("[u8; 6u32]", &low_s, &public_key, message.clone())?);
    assert!(finalize("[u8; 6u32]", &hex::decode(SIGNATURE_HIGH_S)?, &public_key, message)?);
    // Another message does not verify.
    assert!(!finalize("[u8; 6u32]", &low_s, &public_key, byte_array(b"123401"))?);
    Ok(())
}

#[test]
fn test_ecdsa_p521_sha512_hashes_raw_bits_of_any_plaintext() -> Result<()> {
    // The raw bits of `[u16; 3u32]` with these values are the bytes of "123400".
    let message = Plaintext::Array(
        [0x3231u16, 0x3433, 0x3030].into_iter().map(|value| Plaintext::from(Literal::U16(U16::new(value)))).collect(),
        Default::default(),
    );
    assert!(finalize("[u16; 3u32]", &hex::decode(SIGNATURE_LOW_S)?, &hex::decode(PUBLIC_KEY)?, message)?);
    Ok(())
}

#[test]
fn test_ecdsa_p521_sha512_verifies_short_identity_transcript() -> Result<()> {
    let mut scalar = [0u8; 66];
    scalar[65] = 1;
    let key = P521SigningKey::from_slice(&scalar)?;
    let public_key = p521_builtin_public_key(&key);
    let body = b"123400";
    let envelope = IdentitySignature::sign_builtin(IdentitySigningKey::P521(&key), ReceiveHash::ZERO_TAG, body)?;
    let (_, _, signature) = envelope.parts();
    // BLAKE2b-512 with Aleo_Sig_BuiltIn personalization over the public-only identity and body.
    let transcript = hex::decode(
        "eb50a735b3c65217a44276315509620804016875617445e98136689158e4a1a489588b32884f0d65225ca605707522d8699f30dcd46516842b7ef2372caf8ba0",
    )?;
    let message_type = format!("[u8; {}u32]", transcript.len());

    assert!(finalize(&message_type, signature, &public_key, byte_array(&transcript))?);
    assert!(!finalize("[u8; 6u32]", signature, &public_key, byte_array(body))?);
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
        ("[[u8; 1u32]; 132u32]", "[u8; 67u32]"),
        ("[i8; 132u32]", "[u8; 67u32]"),
        ("[u8; 65u32]", "[u8; 33u32]"),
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
    for message_type in ["boolean", "[boolean; 3u32]", "field", "address"] {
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
    Ok(())
}

/// Runs the instructions of the finalize scope `run` of `stack` on `registers`, and returns the output of the last one.
/// It checks that the instructions leave no cached bits in the plaintexts that the registers hold.
fn run_finalize(stack: &Stack<CurrentNetwork>, registers: &mut FinalizeRegisters<CurrentNetwork>) -> Result<bool> {
    let function = stack.get_function_ref(&Identifier::from_str("run")?)?;
    let mut destination = None;
    for command in function.finalize_logic().unwrap().commands() {
        // An `await` only marks its future as awaited.
        if let Command::Instruction(instruction) = command {
            instruction.finalize(stack, None, registers)?;
            destination = instruction.destinations().pop();
        }
    }
    let destination = destination.unwrap();
    for locator in 0..destination.locator() {
        if let Value::Plaintext(plaintext) = registers.load(stack, &Operand::Register(Register::Locator(locator)))? {
            assert!(!has_cached_bits(&plaintext), "'r{locator}' holds cached bits");
        }
    }
    match registers.load(stack, &Operand::Register(destination))? {
        Value::Plaintext(Plaintext::Literal(Literal::Boolean(output), _)) => Ok(*output),
        output => bail!("Unexpected output '{output}'"),
    }
}

#[test]
fn test_ecdsa_p521_sha512_reads_members_and_future_arguments() -> Result<()> {
    let function_name = Identifier::from_str("run")?;
    let inputs = |message: &[u8]| {
        Ok::<_, Error>([
            byte_array(&hex::decode(SIGNATURE_LOW_S)?),
            byte_array(&hex::decode(PUBLIC_KEY)?),
            byte_array(message),
        ])
    };
    let messages = [(hex::decode(MESSAGE)?, true), (b"123401".to_vec(), false)];

    // The operands are the members of a struct that the finalize scope builds.
    let members = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
            struct signed:
                sig as [u8; 132u32];
                pk as [u8; 67u32];
                msg as [u8; 6u32];
            function run:
                input r0 as [u8; 132u32].public;
                input r1 as [u8; 67u32].public;
                input r2 as [u8; 6u32].public;
                async run r0 r1 r2 into r3;
                output r3 as testing.aleo/run.future;
            finalize run:
                input r0 as [u8; 132u32].public;
                input r1 as [u8; 67u32].public;
                input r2 as [u8; 6u32].public;
                cast r0 r1 r2 into r3 as signed;
                ecdsa.verify.p521.sha512 r3.sig r3.pk r3.msg into r4;",
    )?;
    let stack = Stack::new(shared_process(), &members)?;
    for (message, expected) in &messages {
        let mut registers = sample_finalize_registers(&stack, &function_name, &inputs(message)?)?;
        assert_eq!(run_finalize(&stack, &mut registers)?, *expected);
    }

    // The operands are the arguments of the future of another program.
    let process = Process::<CurrentNetwork>::load()?;
    let child = program("[u8; 132u32]", "[u8; 67u32]", "[u8; 6u32]")?.to_string().replace("testing.aleo", "child.aleo");
    process.lock().add_program(&Program::from_str(&child)?)?;
    let parent = Program::<CurrentNetwork>::from_str(
        "import child.aleo;
            program testing.aleo;
            function run:
                input r0 as [u8; 132u32].public;
                input r1 as [u8; 67u32].public;
                input r2 as [u8; 6u32].public;
                call child.aleo/run r0 r1 r2 into r3;
                async run r3 into r4;
                output r4 as testing.aleo/run.future;
            finalize run:
                input r0 as child.aleo/run.future;
                await r0;
                ecdsa.verify.p521.sha512 r0[0u32] r0[1u32] r0[2u32] into r1;",
    )?;
    let stack = Stack::new(&process, &parent)?;
    for (message, expected) in &messages {
        let arguments = inputs(message)?.into_iter().map(Argument::Plaintext).collect();
        let future = Future::new(ProgramID::from_str("child.aleo")?, function_name, arguments);
        let mut registers = FinalizeRegisters::<CurrentNetwork>::new(
            FinalizeGlobalState::from(1, 1, None, [0; 32], None, None),
            Some(<CurrentNetwork as Network>::TransitionID::default()),
            function_name,
            stack.get_finalize_types(&function_name)?,
            Some(0u64),
            Default::default(),
        );
        registers.store(&stack, &Register::Locator(0), Value::Future(future))?;
        assert_eq!(run_finalize(&stack, &mut registers)?, *expected);
    }
    Ok(())
}
