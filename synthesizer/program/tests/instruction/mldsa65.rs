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

//! The edge cases of ML-DSA-65 verification itself are covered by the tests in `console/algorithms`.

use crate::helpers::sample::{byte_array, nested_byte_array, sample_finalize_registers, shared_process};

use console::{
    account::{IdentitySignature, IdentitySigningKey, MlDsa65SigningKey, ReceiveHash},
    algorithms::mldsa65_acvp_vector as vector,
    network::MainnetV0,
    prelude::*,
    program::{Identifier, Literal, Plaintext, Register, Value},
};
use snarkvm_synthesizer_process::Stack;
use snarkvm_synthesizer_program::{MLDSA65Verify, MLDSA65VerifyCtx, Operand, Program, RegistersTrait as _};

type CurrentNetwork = MainnetV0;

/// Returns a program whose `run` finalize scope calls `mldsa65.verify` on inputs of the given types.
fn program(signature_type: &str, public_key_type: &str, message_type: &str) -> Result<Program<CurrentNetwork>> {
    Program::from_str(&format!(
        "program testing.aleo;
function run:
    input r0 as {signature_type}.public;
    input r1 as {public_key_type}.public;
    input r2 as {message_type}.public;
    async run r0 r1 r2 into r3;
    output r3 as testing.aleo/run.future;
finalize run:
    input r0 as {signature_type}.public;
    input r1 as {public_key_type}.public;
    input r2 as {message_type}.public;
    mldsa65.verify r0 r1 r2 into r3;"
    ))
}

/// Runs the opcode in the finalize scope of a program whose message has type `message_type`, and returns its output.
fn finalize(message_type: &str, message: Plaintext<CurrentNetwork>) -> Result<bool> {
    finalize_signature(message_type, &vector("valid_signature"), &vector("valid_public_key"), message)
}

fn finalize_signature(
    message_type: &str,
    signature: &[u8],
    key: &[u8],
    message: Plaintext<CurrentNetwork>,
) -> Result<bool> {
    let stack = Stack::new(shared_process(), &program("[u8; 3309u32]", "[u8; 1952u32]", message_type)?)?;
    let inputs = [byte_array(signature), byte_array(key), message];
    let mut registers = sample_finalize_registers(&stack, &Identifier::from_str("run")?, &inputs)?;

    let operands = (0..3).map(|locator| Operand::Register(Register::Locator(locator))).collect();
    MLDSA65Verify::new(operands, Register::Locator(3))?.finalize(&stack, None, &mut registers)?;
    match registers.load(&stack, &Operand::Register(Register::Locator(3)))? {
        Value::Plaintext(Plaintext::Literal(Literal::Boolean(output), _)) => Ok(*output),
        output => bail!("Unexpected output '{output}'"),
    }
}

#[test]
fn test_mldsa65_verify_finalize() -> Result<()> {
    let message = vector("valid_message");
    // The NIST ACVP signature verifies, whatever the shape of the array that holds its message.
    assert!(finalize("[u8; 3310u32]", byte_array(&message))?);
    assert!(finalize("[[u8; 1655u32]; 2u32]", nested_byte_array(&message, 2))?);

    // Another message does not verify.
    let mut flipped = message;
    flipped[0] ^= 1;
    assert!(!finalize("[u8; 3310u32]", byte_array(&flipped))?);
    Ok(())
}

#[test]
fn test_mldsa65_verify_operand_types() -> Result<()> {
    let (signature_type, key_type) = ("[u8; 3309u32]", "[u8; 1952u32]");

    // The opcode type-checks in a finalize scope with the expected operand types.
    for message_type in ["u8", "u128", "[u8; 32u32]", "[[u8; 662u32]; 5u32]", "[boolean; 8u32]", "[u16; 3u32]"] {
        Stack::new(shared_process(), &program(signature_type, key_type, message_type)?)?;
    }

    // The opcode type-checks in a constructor, on values read from mappings.
    let constructor = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
mapping keys:
    key as u8.public;
    value as [u8; 1952u32].public;
mapping signatures:
    key as u8.public;
    value as [u8; 3309u32].public;
function dummy:
constructor:
    get keys[0u8] into r0;
    get signatures[0u8] into r1;
    mldsa65.verify r1 r0 0u8 into r2;
    assert.eq r2 true;",
    )?;
    Stack::new(shared_process(), &constructor)?;

    // Any other shape of the signature or the key is rejected.
    for (signature_type, key_type) in [
        ("[u8; 3308u32]", key_type),
        ("[u8; 3310u32]", key_type),
        ("[i8; 3309u32]", key_type),
        ("[[u8; 1103u32]; 3u32]", key_type),
        (signature_type, "[u8; 1951u32]"),
        (signature_type, "[i8; 1952u32]"),
        (signature_type, "[[u8; 976u32]; 2u32]"),
    ] {
        let Err(error) = Stack::new(shared_process(), &program(signature_type, key_type, "u8")?) else {
            panic!("'{signature_type}' and '{key_type}' should be rejected");
        };
        assert!(error.to_string().contains("mldsa65.verify"), "Unexpected error: {error}");
    }

    // A message whose raw bits are not byte-aligned is rejected.
    for message_type in ["boolean", "[boolean; 7u32]", "field"] {
        let Err(error) = Stack::new(shared_process(), &program(signature_type, key_type, message_type)?) else {
            panic!("'{message_type}' should be rejected");
        };
        assert!(error.to_string().contains("multiple of 8 bits"), "Unexpected error: {error}");
    }
    Ok(())
}

#[test]
fn test_mldsa65_verify_is_finalize_only() -> Result<()> {
    let function = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
function run:
    input r0 as [u8; 3309u32].public;
    input r1 as [u8; 1952u32].public;
    input r2 as u8.public;
    mldsa65.verify r0 r1 r2 into r3;
    output r3 as boolean.public;",
    )?;
    let closure = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
closure run:
    input r0 as [u8; 3309u32];
    input r1 as [u8; 1952u32];
    input r2 as u8;
    mldsa65.verify r0 r1 r2 into r3;
    output r3 as boolean;
function dummy:",
    )?;
    for program in [function, closure] {
        let Err(error) = Stack::new(shared_process(), &program) else { panic!("'{program}' should be rejected") };
        assert!(error.to_string().contains("Forbidden operation"), "Unexpected error: {error}");
    }
    Ok(())
}

/// Returns a program whose `run` finalize scope calls `mldsa65.verify.ctx` with a context of the given type.
fn program_with_context(context_type: &str, message_len: usize) -> Result<Program<CurrentNetwork>> {
    let inputs = format!(
        "    input r0 as [u8; 3309u32].public;
    input r1 as [u8; 1952u32].public;
    input r2 as [u8; {message_len}u32].public;
    input r3 as {context_type}.public;"
    );
    Program::from_str(&format!(
        "program testing.aleo;
function run:
{inputs}
    async run r0 r1 r2 r3 into r4;
    output r4 as testing.aleo/run.future;
finalize run:
{inputs}
    mldsa65.verify.ctx r0 r1 r2 r3 into r4;"
    ))
}

fn finalize_with_context(signature: &[u8], public_key: &[u8], message: &[u8], context: &[u8]) -> Result<bool> {
    let program = program_with_context(&format!("[u8; {}u32]", context.len()), message.len())?;
    let stack = Stack::new(shared_process(), &program)?;
    let inputs = [byte_array(signature), byte_array(public_key), byte_array(message), byte_array(context)];
    let mut registers = sample_finalize_registers(&stack, &Identifier::from_str("run")?, &inputs)?;

    let operands = (0..4).map(|locator| Operand::Register(Register::Locator(locator))).collect();
    MLDSA65VerifyCtx::new(operands, Register::Locator(4))?.finalize(&stack, None, &mut registers)?;
    match registers.load(&stack, &Operand::Register(Register::Locator(4)))? {
        Value::Plaintext(Plaintext::Literal(Literal::Boolean(output), _)) => Ok(*output),
        output => bail!("Unexpected output '{output}'"),
    }
}

#[test]
fn test_mldsa65_verify_ctx_finalize() -> Result<()> {
    // The NIST ACVP signature verifies with its context, and with no other.
    let signature = vector("context_signature");
    let public_key = vector("context_public_key");
    let message = vector("context_message");
    let context = vector("context_context");
    assert!(finalize_with_context(&signature, &public_key, &message, &context)?);
    let mut flipped = context.clone();
    flipped[0] ^= 1;
    assert!(!finalize_with_context(&signature, &public_key, &message, &flipped)?);
    assert!(!finalize_with_context(&signature, &public_key, &message, &context[1..])?);
    Ok(())
}

#[test]
fn test_mldsa65_verify_short_identity_transcript() -> Result<()> {
    let key = MlDsa65SigningKey::from_seed(&[42; 32]);
    let public_key = key.public_key();
    let body = b"123400";
    let envelope = IdentitySignature::sign_builtin(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, body)?;
    let (_, _, signature) = envelope.parts();

    // BLAKE2b-512 with Aleo_Sig_BuiltIn personalization over the public-only identity and body.
    let digest = hex::decode(
        "ef92f2a75e5128445951e7460ff4dab1ebdadce87d2bedd16a5d8bf59d4c9653249644e6acfc37abb94af20be7fa9c7f00471feb319771871dd0506abdd4e19b",
    )?;
    assert!(finalize_signature("[u8; 64u32]", signature, &public_key, byte_array(&digest))?);
    assert!(!finalize_signature("[u8; 6u32]", signature, &public_key, byte_array(body))?);
    assert!(!finalize_with_context(signature, &public_key, &digest, b"Aleo_Sig_BuiltIn")?);
    Ok(())
}

#[test]
fn test_mldsa65_verify_ctx_operand_types() -> Result<()> {
    for context_type in ["[u8; 1u32]", "[u8; 255u32]"] {
        Stack::new(shared_process(), &program_with_context(context_type, 565)?)?;
    }
    for context_type in ["[u8; 256u32]", "[i8; 5u32]", "[[u8; 5u32]; 1u32]", "u8"] {
        let Err(error) = Stack::new(shared_process(), &program_with_context(context_type, 565)?) else {
            panic!("'{context_type}' should be rejected");
        };
        assert!(error.to_string().contains("expects the fourth input"), "Unexpected error: {error}");
    }
    Ok(())
}
