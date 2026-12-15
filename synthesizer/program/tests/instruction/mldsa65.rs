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

use crate::helpers::sample::{sample_finalize_registers, shared_process};

use console::{
    network::MainnetV0,
    prelude::*,
    program::{Identifier, Literal, Plaintext, Register, Value},
    types::U8,
};
use snarkvm_synthesizer_process::Stack;
use snarkvm_synthesizer_program::{Instruction, MLDSA65Verify, Operand, Program, RegistersTrait as _};

type CurrentNetwork = MainnetV0;

/// Returns the hex-decoded NIST ACVP vector called `name`.
fn vector(name: &str) -> Vec<u8> {
    let vectors = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../console/algorithms/src/mldsa65/resources/acvp_vectors.txt"
    ));
    let line = vectors
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing test vector '{name}'"));
    hex::decode(line).unwrap()
}

/// Returns `bytes` as a `[u8; N]` plaintext.
fn byte_array(bytes: &[u8]) -> Plaintext<CurrentNetwork> {
    Plaintext::Array(
        bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
        Default::default(),
    )
}

/// Returns `bytes` as a `[[u8; bytes.len() / parts]; parts]` plaintext.
fn nested_byte_array(bytes: &[u8], parts: usize) -> Plaintext<CurrentNetwork> {
    Plaintext::Array(bytes.chunks(bytes.len() / parts).map(byte_array).collect(), Default::default())
}

/// Returns a program whose `run` finalize scope calls `mldsa65.verify` on inputs of the given types.
fn finalize_program(
    signature_type: &str,
    public_key_type: &str,
    message_type: &str,
) -> Result<Program<CurrentNetwork>> {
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
    mldsa65.verify r0 r1 r2 into r3;
    assert.eq r3 r3;"
    ))
}

/// Returns the result of `mldsa65.verify` in the finalize scope of a program built by `finalize_program`.
fn finalize(
    message_type: &str,
    signature: Plaintext<CurrentNetwork>,
    public_key: Plaintext<CurrentNetwork>,
    message: Plaintext<CurrentNetwork>,
) -> Result<bool> {
    let program = finalize_program("[[u8; 1103u32]; 3u32]", "[u8; 1952u32]", message_type)?;
    let stack = Stack::new(shared_process(), &program)?;
    let function_name = Identifier::from_str("run")?;
    let mut registers = sample_finalize_registers(&stack, &function_name, &[signature, public_key, message])?;

    let finalize = program.get_function_ref(&function_name)?.finalize_logic().unwrap().clone();
    let instruction = finalize
        .commands()
        .iter()
        .find_map(|command| match command {
            snarkvm_synthesizer_program::Command::Instruction(Instruction::MLDSA65Verify(instruction)) => {
                Some(instruction.clone())
            }
            _ => None,
        })
        .unwrap();
    instruction.finalize(&stack, None, &mut registers)?;
    match registers.load(&stack, &Operand::Register(Register::Locator(3)))? {
        Value::Plaintext(Plaintext::Literal(Literal::Boolean(output), _)) => Ok(*output),
        output => bail!("Unexpected output '{output}'"),
    }
}

/// Returns the error from building a stack for `program`.
fn stack_error(program: &Program<CurrentNetwork>) -> String {
    match Stack::new(shared_process(), program) {
        Ok(_) => panic!("expected an error for program:\n{program}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn test_finalize_acvp_vectors() -> Result<()> {
    let key = vector("valid_public_key");
    let message = vector("valid_message");
    let signature = vector("valid_signature");
    let message_type = "[[u8; 662u32]; 5u32]";

    // The valid vector gives `true`.
    assert!(finalize(
        message_type,
        nested_byte_array(&signature, 3),
        byte_array(&key),
        nested_byte_array(&message, 5)
    )?);

    // A flipped bit in the message, signature or key gives `false`.
    let flip = |bytes: &[u8], index: usize| {
        let mut bytes = bytes.to_vec();
        bytes[index] ^= 0x80;
        bytes
    };
    let bad_message = nested_byte_array(&flip(&message, message.len() - 1), 5);
    assert!(!finalize(message_type, nested_byte_array(&signature, 3), byte_array(&key), bad_message)?);
    let bad_signature = nested_byte_array(&flip(&signature, 2000), 3);
    assert!(!finalize(message_type, bad_signature, byte_array(&key), nested_byte_array(&message, 5))?);
    let bad_key = byte_array(&flip(&key, 1000));
    assert!(!finalize(message_type, nested_byte_array(&signature, 3), bad_key, nested_byte_array(&message, 5))?);

    // A garbage key or a signature that does not decode gives `false`, not an error.
    let zero_key = byte_array(&[0; 1952]);
    assert!(!finalize(message_type, nested_byte_array(&signature, 3), zero_key, nested_byte_array(&message, 5))?);
    let undecodable_signature = nested_byte_array(&[0xff; 3309], 3);
    assert!(!finalize(message_type, undecodable_signature, byte_array(&key), nested_byte_array(&message, 5))?);

    // The NIST invalid vector gives `false`.
    let (key, message, signature) =
        (vector("invalid_public_key"), vector("invalid_message"), vector("invalid_signature"));
    assert!(!finalize("[u8; 909u32]", nested_byte_array(&signature, 3), byte_array(&key), byte_array(&message))?);
    Ok(())
}

#[test]
fn test_rejected_in_function_scope() -> Result<()> {
    let program = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
function run:
    input r0 as [[u8; 1103u32]; 3u32].public;
    input r1 as [u8; 1952u32].public;
    input r2 as u8.public;
    mldsa65.verify r0 r1 r2 into r3;
    output r3 as boolean.public;",
    )?;
    let error = stack_error(&program);
    assert!(error.contains("cannot invoke command 'mldsa65.verify'"), "{error}");

    let program = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
closure run:
    input r0 as [[u8; 1103u32]; 3u32];
    input r1 as [u8; 1952u32];
    input r2 as u8;
    mldsa65.verify r0 r1 r2 into r3;
    output r3 as boolean;
function dummy:",
    )?;
    let error = stack_error(&program);
    assert!(error.contains("cannot invoke command 'mldsa65.verify'"), "{error}");
    Ok(())
}

#[test]
fn test_accepted_in_finalize_and_constructor() -> Result<()> {
    for message_type in ["u8", "u128", "[u8; 32u32]", "[[u8; 662u32]; 5u32]", "[boolean; 8u32]", "[u16; 3u32]"] {
        let program = finalize_program("[[u8; 1103u32]; 3u32]", "[u8; 1952u32]", message_type)?;
        Stack::new(shared_process(), &program)
            .unwrap_or_else(|error| panic!("message type '{message_type}' should be accepted: {error}"));
    }

    let program = Program::<CurrentNetwork>::from_str(
        "program testing.aleo;
mapping keys:
    key as u8.public;
    value as [u8; 1952u32].public;
mapping signatures:
    key as u8.public;
    value as [[u8; 1103u32]; 3u32].public;
function dummy:
constructor:
    get keys[0u8] into r0;
    get signatures[0u8] into r1;
    mldsa65.verify r1 r0 0u8 into r2;
    assert.eq r2 true;",
    )?;
    Stack::new(shared_process(), &program)?;
    Ok(())
}

#[test]
fn test_wrong_operand_shapes_are_rejected() -> Result<()> {
    let valid_signature = "[[u8; 1103u32]; 3u32]";
    let valid_key = "[u8; 1952u32]";

    for signature_type in [
        "[[u8; 3u32]; 1103u32]",
        "[[u8; 1104u32]; 3u32]",
        "[[u8; 1103u32]; 4u32]",
        "[[i8; 1103u32]; 3u32]",
        "[[[u8; 1103u32]; 1u32]; 3u32]",
        "[[u16; 1103u32]; 3u32]",
        "[u8; 2048u32]",
    ] {
        let program = finalize_program(signature_type, valid_key, "u8")?;
        let error = stack_error(&program);
        assert!(error.contains("expects the first input"), "signature type '{signature_type}': {error}");
    }

    for key_type in ["[u8; 1951u32]", "[u8; 1953u32]", "[i8; 1952u32]", "[[u8; 976u32]; 2u32]", "[[u8; 1952u32]; 1u32]"]
    {
        let program = finalize_program(valid_signature, key_type, "u8")?;
        let error = stack_error(&program);
        assert!(error.contains("expects the second input"), "key type '{key_type}': {error}");
    }

    // The message must be a whole number of bytes in its raw bits.
    for message_type in ["boolean", "[boolean; 7u32]", "field"] {
        let program = finalize_program(valid_signature, valid_key, message_type)?;
        let error = stack_error(&program);
        assert!(error.contains("Expected a multiple of 8 bits"), "message type '{message_type}': {error}");
    }
    Ok(())
}

#[test]
fn test_opcode() {
    assert_eq!(*MLDSA65Verify::<CurrentNetwork>::opcode(), "mldsa65.verify");
    assert!(Instruction::<CurrentNetwork>::is_reserved_opcode("mldsa65.verify"));
}
