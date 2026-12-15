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

//! Benchmarks the signature verification opcodes as a finalize scope runs them: each iteration runs the
//! instruction of a program on a `Stack` and its `FinalizeRegisters`, so it includes loading the operands from
//! the registers and storing the output.

#[macro_use]
extern crate criterion;

use snarkvm_console::{
    algorithms::{ECDSASignature, Keccak256, RecoveryID},
    network::{MainnetV0, prelude::*},
    program::{Argument, Future, Identifier, Literal, Plaintext, PlaintextType, ProgramID, Register, Value},
    types::{Boolean, U8},
};
use snarkvm_synthesizer_process::{FinalizeRegisters, Process, Stack};
use snarkvm_synthesizer_program::{Command, FinalizeGlobalState, Operand, Program, RegistersTrait, StackTrait};
use snarkvm_utilities::TestRng;

use criterion::{BatchSize, Criterion};
use k256::{
    ecdsa::{SigningKey, VerifyingKey, signature::hazmat::PrehashSigner},
    elliptic_curve::Generate,
};
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};
use p521::ecdsa::{Signature as P521Signature, SigningKey as P521SigningKey, signature::Signer};

type CurrentNetwork = MainnetV0;

const MLDSA65_SIGNATURE_TYPE: &str = "[[u8; 1103u32]; 3u32]";
const MLDSA65_PUBLIC_KEY_TYPE: &str = "[u8; 1952u32]";
/// A single array of `u8`s is too long to pass as an input from 1,311 elements, so the long message is nested.
const LONG_MESSAGE_TYPE: &str = "[[u8; 662u32]; 5u32]";
const LONG_MESSAGE_SIZE: usize = 3310;

/// Returns `bytes` as a `[u8; bytes.len()]` value.
fn byte_array(bytes: &[u8]) -> Value<CurrentNetwork> {
    let elements = bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect();
    Value::Plaintext(Plaintext::Array(elements, Default::default()))
}

/// Returns `bytes` as a `[[u8; bytes.len() / parts]; parts]` value.
fn nested_byte_array(bytes: &[u8], parts: usize) -> Value<CurrentNetwork> {
    let elements = bytes.chunks(bytes.len() / parts).map(|chunk| match byte_array(chunk) {
        Value::Plaintext(plaintext) => plaintext,
        _ => unreachable!("A byte array is a plaintext"),
    });
    Value::Plaintext(Plaintext::Array(elements.collect(), Default::default()))
}

/// Returns `size` random bytes.
fn random_bytes(size: usize, rng: &mut TestRng) -> Vec<u8> {
    (0..size).map(|_| u8::rand(rng)).collect()
}

/// Returns a program whose finalize scope `run` takes inputs of the given types and runs `commands`.
fn program(input_types: &[&str], structs: &str, commands: &str) -> Program<CurrentNetwork> {
    let inputs: String = input_types
        .iter()
        .enumerate()
        .map(|(i, input_type)| format!("    input r{i} as {input_type}.public;\n"))
        .collect();
    let registers = (0..input_types.len()).map(|i| format!("r{i}")).collect::<Vec<_>>().join(" ");
    let future = input_types.len();
    Program::from_str(&format!(
        "program testing.aleo;
{structs}
function run:
{inputs}    async run {registers} into r{future};
    output r{future} as testing.aleo/run.future;
finalize run:
{inputs}{commands}"
    ))
    .unwrap()
}

/// Benchmarks the last command of the finalize scope `run` of `program`, on registers that hold `inputs` and
/// the outputs of the commands before it. The command must be a signature verification that outputs `true`.
fn bench_last_command(
    c: &mut Criterion,
    name: &str,
    process: &Process<CurrentNetwork>,
    program: &Program<CurrentNetwork>,
    inputs: &[Value<CurrentNetwork>],
) {
    let stack = Stack::new(process, program).unwrap();
    let function_name = Identifier::from_str("run").unwrap();
    let function = stack.get_function_ref(&function_name).unwrap();
    let commands = function.finalize_logic().unwrap().commands();
    // The callee's finalize scope, which an `await` runs, writes nothing to these registers, so `await`s are skipped.
    let instructions: Vec<_> = commands
        .iter()
        .filter_map(|command| match command {
            Command::Instruction(instruction) => Some(instruction),
            _ => None,
        })
        .collect();
    let (instruction, setup) = instructions.split_last().unwrap();

    // Run the finalize scope at the height of the latest consensus version.
    let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::latest()).unwrap();
    let mut registers = FinalizeRegisters::<CurrentNetwork>::new(
        FinalizeGlobalState::from(1, height, None, [0; 32], None, None),
        Some(<CurrentNetwork as Network>::TransitionID::default()),
        function_name,
        stack.get_finalize_types(&function_name).unwrap(),
        Some(0),
    );
    for (index, input) in inputs.iter().enumerate() {
        registers.store(&stack, &Register::Locator(index as u64), input.clone()).unwrap();
    }
    for instruction in setup {
        instruction.finalize(&stack, None, &mut registers).unwrap();
    }

    // Check that the signature verifies.
    let mut checked = registers.clone();
    instruction.finalize(&stack, None, &mut checked).unwrap();
    let output = checked.load(&stack, &Operand::Register(instruction.destinations()[0].clone())).unwrap();
    assert_eq!(output, Value::Plaintext(Plaintext::from(Literal::Boolean(Boolean::new(true)))), "{name}");

    // The registers accept one write to the destination, so each iteration runs on its own copy of them.
    // The copy is made just before its iteration, as a finalize scope stores its inputs just before it runs,
    // and it is made, and dropped, outside the measurement.
    c.bench_function(name, |b| {
        b.iter_batched_ref(
            || registers.clone(),
            |registers| instruction.finalize(&stack, None, registers).unwrap(),
            BatchSize::PerIteration,
        )
    });
}

/// Benchmarks `opcode` on a signature, a public key and a message that are the inputs of the finalize scope.
fn bench_opcode(
    c: &mut Criterion,
    name: &str,
    process: &Process<CurrentNetwork>,
    opcode: &str,
    input_types: [&str; 3],
    inputs: &[Value<CurrentNetwork>; 3],
) {
    let program = program(&input_types, "", &format!("    {opcode} r0 r1 r2 into r3;"));
    bench_last_command(c, name, process, &program, inputs);
}

fn ecdsa_verify(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load().unwrap();

    let digest = random_bytes(32, rng);
    let signing_key = SigningKey::generate_from_rng(rng);
    let (signature, recovery_id) = signing_key.sign_prehash(&digest).unwrap();
    let signature = ECDSASignature { signature, recovery_id: RecoveryID { recovery_id, chain_id: None } };
    let signature = signature.to_bytes_le().unwrap();
    let public_key = VerifyingKey::from(&signing_key).to_sec1_point(true).as_bytes().to_vec();

    let input_types = ["[u8; 65u32]", "[u8; 33u32]", "[u8; 32u32]"];
    let inputs = [byte_array(&signature), byte_array(&public_key), byte_array(&digest)];
    bench_opcode(c, "ecdsa.verify.digest | 32-byte digest", &process, "ecdsa.verify.digest", input_types, &inputs);

    // The opcode hashes the raw bits of a long message.
    let message = nested_byte_array(&random_bytes(LONG_MESSAGE_SIZE, rng), 5);
    let signature = ECDSASignature::sign(&signing_key, &Keccak256::default(), &message.to_bits_raw_le()).unwrap();
    let input_types = ["[u8; 65u32]", "[u8; 33u32]", LONG_MESSAGE_TYPE];
    let inputs = [byte_array(&signature.to_bytes_le().unwrap()), byte_array(&public_key), message];
    let opcode = "ecdsa.verify.keccak256.raw";
    bench_opcode(c, "ecdsa.verify.keccak256.raw | 3310-byte message", &process, opcode, input_types, &inputs);
}

fn ecdsa_verify_p521_sha512(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load().unwrap();

    let message = random_bytes(32, rng);
    let signing_key = P521SigningKey::generate_from_rng(rng);
    let signature: P521Signature = signing_key.sign(&message);
    let public_key = signing_key.verifying_key().to_sec1_point(true).as_bytes().to_vec();

    let input_types = ["[u8; 132u32]", "[u8; 67u32]", "[u8; 32u32]"];
    let inputs = [byte_array(&signature.to_bytes()), byte_array(&public_key), byte_array(&message)];
    let opcode = "ecdsa.verify.p521.sha512";
    bench_opcode(c, "ecdsa.verify.p521.sha512 | 32-byte message", &process, opcode, input_types, &inputs);
}

/// Returns an ML-DSA-65 signature, its public key, and the signed message of `message_size` bytes, as values of
/// the types that `mldsa65.verify` takes. A long message is nested, as `LONG_MESSAGE_TYPE`.
fn sample_mldsa65(message_size: usize, rng: &mut TestRng) -> [Value<CurrentNetwork>; 3] {
    let message = random_bytes(message_size, rng);
    let signing_key = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from([7u8; 32]));
    let signature = signing_key.sign_deterministic(&message, &[]).unwrap().encode();
    let message = match message_size == LONG_MESSAGE_SIZE {
        true => nested_byte_array(&message, 5),
        false => byte_array(&message),
    };
    [nested_byte_array(&signature, 3), byte_array(&signing_key.verifying_key().encode()), message]
}

fn mldsa65_verify(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load().unwrap();

    // The operands are the inputs of the finalize scope.
    let short_types = [MLDSA65_SIGNATURE_TYPE, MLDSA65_PUBLIC_KEY_TYPE, "[u8; 32u32]"];
    let long_types = [MLDSA65_SIGNATURE_TYPE, MLDSA65_PUBLIC_KEY_TYPE, LONG_MESSAGE_TYPE];
    let short_inputs = sample_mldsa65(32, rng);
    let long_inputs = sample_mldsa65(LONG_MESSAGE_SIZE, rng);
    bench_opcode(c, "mldsa65.verify | 32-byte message", &process, "mldsa65.verify", short_types, &short_inputs);
    bench_opcode(c, "mldsa65.verify | 3310-byte message", &process, "mldsa65.verify", long_types, &long_inputs);

    // The operands are the members of a struct that the finalize scope builds.
    let structs = format!(
        "struct signed:
    sig as {MLDSA65_SIGNATURE_TYPE};
    pk as {MLDSA65_PUBLIC_KEY_TYPE};
    msg as {LONG_MESSAGE_TYPE};"
    );
    let commands = "    cast r0 r1 r2 into r3 as signed;
    mldsa65.verify r3.sig r3.pk r3.msg into r4;";
    let name = "mldsa65.verify | 3310-byte message | operands are struct members";
    bench_last_command(c, name, &process, &program(&long_types, &structs, commands), &long_inputs);

    // The operands are the arguments of the future of another program.
    let child =
        Program::from_str(&program(&long_types, "", "    assert.eq r0 r0;").to_string().replace("testing", "child"))
            .unwrap();
    process.lock().add_program(&child).unwrap();
    let parent = Program::from_str(&format!(
        "import child.aleo;
program testing.aleo;
function run:
    input r0 as {MLDSA65_SIGNATURE_TYPE}.public;
    input r1 as {MLDSA65_PUBLIC_KEY_TYPE}.public;
    input r2 as {LONG_MESSAGE_TYPE}.public;
    call child.aleo/run r0 r1 r2 into r3;
    async run r3 into r4;
    output r4 as testing.aleo/run.future;
finalize run:
    input r0 as child.aleo/run.future;
    await r0;
    mldsa65.verify r0[0u32] r0[1u32] r0[2u32] into r1;"
    ))
    .unwrap();
    let arguments = long_inputs.iter().map(|input| match input {
        Value::Plaintext(plaintext) => Argument::Plaintext(plaintext.clone()),
        _ => unreachable!("The inputs are plaintexts"),
    });
    let future = Future::new(
        ProgramID::from_str("child.aleo").unwrap(),
        Identifier::from_str("run").unwrap(),
        arguments.collect(),
    );
    let name = "mldsa65.verify | 3310-byte message | operands are future arguments";
    bench_last_command(c, name, &process, &parent, &[Value::Future(future)]);
}

/// Benchmarks the parts of a register load on the three operands of `mldsa65.verify` with a 3310-byte message:
/// a copy of the values, and the check of each value against its type.
fn mldsa65_operands(c: &mut Criterion) {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load().unwrap();

    let types = [MLDSA65_SIGNATURE_TYPE, MLDSA65_PUBLIC_KEY_TYPE, LONG_MESSAGE_TYPE];
    let stack = Stack::new(&process, &program(&types, "", "    mldsa65.verify r0 r1 r2 into r3;")).unwrap();
    let types = types.map(|plaintext_type| PlaintextType::<CurrentNetwork>::from_str(plaintext_type).unwrap());
    let inputs = sample_mldsa65(LONG_MESSAGE_SIZE, rng);

    // Each iteration drops its copy, as an instruction does, so the next one reuses its memory.
    c.bench_function("mldsa65.verify operands | clone and drop", |b| b.iter(|| inputs.clone()));

    // The copy is slower when the values hold the bits that `to_bits_le` caches in them.
    let cached = inputs.clone();
    cached.iter().for_each(|input| drop(input.to_bits_le()));
    c.bench_function("mldsa65.verify operands | clone and drop, with cached bits", |b| b.iter(|| cached.clone()));

    c.bench_function("mldsa65.verify operands | matches_plaintext", |b| {
        b.iter(|| {
            for (input, plaintext_type) in inputs.iter().zip_eq(&types) {
                let Value::Plaintext(plaintext) = input else { unreachable!("The inputs are plaintexts") };
                stack.matches_plaintext(plaintext, plaintext_type).unwrap();
            }
        })
    });
}

criterion_group! {
    name = finalize_signature_verify;
    config = Criterion::default().sample_size(100);
    targets = ecdsa_verify, ecdsa_verify_p521_sha512, mldsa65_verify, mldsa65_operands
}

criterion_main!(finalize_signature_verify);
