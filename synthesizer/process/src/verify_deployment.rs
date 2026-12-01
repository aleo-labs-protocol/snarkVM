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

use snarkvm_synthesizer_program::CallOperator;

impl<N: Network> Process<N> {
    /// Verifies the given deployment is ordered.
    #[inline]
    pub fn verify_deployment<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        consensus_version: ConsensusVersion,
        deployment: &Deployment<N>,
        rng: &mut R,
    ) -> Result<()> {
        let timer = timing_span!("Process::verify_deployment").entered();

        // Retrieve the program ID.
        let program_id = deployment.program().id();
        // Retrieve the maximum number of mappings for the consensus version.
        let max_mappings = consensus_config_value_by_version!(N, MAX_MAPPINGS, consensus_version)
            .ok_or_else(|| anyhow!("Missing consensus config value: MAX_MAPPINGS"))?;
        // Ensure the program does not exceed the maximum number of mappings.
        ensure!(
            deployment.program().mappings().len() <= max_mappings,
            "Program '{program_id}' exceeds the maximum number of mappings ({max_mappings}) for {consensus_version}"
        );
        // Check if this deployment is an amendment.
        let version = deployment.version()?;
        let is_amendment = matches!(version, DeploymentVersion::V3);
        // If the deployment is an amendment, verify that the program exists.
        // If the edition is zero (and not an amendment), verify that the program does not exist.
        // Otherwise, verify that the program exists.
        if is_amendment {
            ensure!(
                self.contains_program(program_id),
                "Program '{program_id}' does not exist, but amendment requires an existing program"
            );
        } else {
            match deployment.edition().is_zero() {
                true => ensure!(
                    !self.contains_program(program_id),
                    "Program '{program_id}' already exists, but the deployment edition is zero"
                ),
                false => ensure!(
                    self.contains_program(program_id),
                    "Program '{program_id}' does not exist, but the deployment edition is non-zero"
                ),
            }
        }

        // Ensure the program is well-formed, by computing the stack.
        // Note: The program owner is intentionally not set, since `program_owner` is an operand
        //   that is only available in a finalize scope.
        let stack = if is_amendment {
            // For amendments, use the existing edition instead of incrementing.
            // Note: `Stack::new` cannot be used here because it would increment the edition.
            // Amendments must preserve the existing edition. Validity is verified by `initialize_and_check`.
            let existing_stack = self.get_stack(program_id)?;
            if consensus_version >= ConsensusVersion::V23 {
                // Note: The checksums are compared, because `ProgramCore::eq` does not compare constructor bodies.
                ensure!(
                    *existing_stack.program_checksum() == deployment.program().to_checksum()
                        && *existing_stack.program_edition() == deployment.edition(),
                    "An amendment must preserve the program and edition of '{program_id}'"
                );
            }
            let stack = Stack::new_raw(self, deployment.program(), *existing_stack.program_edition())?;
            stack.initialize_and_check(self)?;
            stack
        } else {
            Stack::new(self, deployment.program())?
        };
        timing_event!("Compute the stack");

        if consensus_version >= ConsensusVersion::V23 {
            ensure_no_static_calls_to_constant_outputs(&stack)?;
            // Amendments preserve all code. On upgrades, `Stack::new` checks that the constructor is unchanged.
            if !is_amendment {
                stack.check_ecdsa_operand_types(stack.program_edition().is_zero())?;
            }
        }

        // Ensure the verifying keys are well-formed and the certificates are valid.
        let verification = stack.verify_deployment::<A, R>(consensus_version, deployment, rng);
        timing_event!("Verify the deployment");

        drop(timer);
        verification
    }
}

/// Ensures that no function in the program of `stack` makes a static `call` to a function with a constant output.
///
/// Synthesis does not build the callee of a static call. It uses placeholders for the outputs, and a constant output
/// enters the caller's circuit as a constant.
fn ensure_no_static_calls_to_constant_outputs<N: Network>(stack: &Stack<N>) -> Result<()> {
    let program = stack.program();
    for function in program.functions().values() {
        for instruction in function.instructions() {
            let Instruction::Call(call) = instruction else { continue };
            // Retrieve the program that declares the callee.
            let external_stack;
            let (callee_program, callee_name) = match call.operator() {
                CallOperator::Locator(locator) => {
                    external_stack = stack.get_external_stack(locator.program_id())?;
                    (external_stack.program(), locator.resource())
                }
                CallOperator::Resource(resource) => (program, resource),
            };
            // Closure and view outputs have no visibility, so only a function can have a constant output.
            let Some(callee) = callee_program.functions().get(callee_name) else { continue };
            ensure!(
                !callee.outputs().iter().any(|output| matches!(output.value_type(), ValueType::Constant(_))),
                "Function '{}/{}' calls '{}', which has a constant output. A static call cannot return a constant output.",
                program.id(),
                function.name(),
                call.operator()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::test_utils::{check_deployment_assignment, execution_assignment, shared_process};
    use snarkvm_utilities::{VmHalt, try_vm_runtime};
    use std::ops::Deref;

    type CurrentAleo = circuit::network::AleoV0;
    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_deployment_checks_intermediate_plaintext_size_from_v23() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::<CurrentNetwork>::load()?;
        // Only the second cast exceeds the plaintext size limit. The function input and output both use u8.
        let program = Program::from_str(&format!(
            "program check_intermediate.aleo;
             function run:
                 input r0 as u8.private;
                 cast {} into r1 as [field; 64u32];
                 cast {} into r2 as [[field; 64u32]; 65u32];
                 add r0 1u8 into r3;
                 output r3 as u8.private;",
            "0field ".repeat(64),
            "r1 ".repeat(65),
        ))?;
        let mut deployment = process.deploy::<CurrentAleo, _>(&program, rng)?;
        let verify = |deployment: &Deployment<CurrentNetwork>, rng: &mut TestRng| -> Result<()> {
            process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V22, deployment, rng)?;
            let error = process
                .verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, deployment, rng)
                .expect_err("V23 must reject the oversized destination.");
            assert!(error.to_string().contains("exceeds the maximum allowed size in bits"), "{error}");
            Ok(())
        };
        verify(&deployment, rng)?;

        // A key-only amendment verifies the same function again.
        process.load_deployment(&deployment)?;
        deployment.set_program_owner_raw(None);
        verify(&deployment, rng)
    }

    #[test]
    fn test_deployment_register_size_limit() -> Result<()> {
        let process = Process::<CurrentNetwork>::load()?;
        for (body, size) in [
            (
                "function run:
                 input r0 as u8.public;
                 call.dynamic 'callee' 'aleo' 'sample' with r0 (as u8.public) into r1 (as [u8; 3u32].public);
                 output r0 as u8.public;",
                24,
            ),
            (
                "function run:
                 input r0 as dynamic.record;
                 get.record.dynamic r0.amount into r1 as u16;
                 output 0u8 as u8.public;",
                16,
            ),
            (
                "closure local:
                 input r0 as u8;
                 add 1u32 2u32 into r1;
                 output r0 as u8;
             function run:
                 input r0 as u8.public;
                 call local r0 into r1;
                 output r1 as u8.public;",
                32,
            ),
        ] {
            let program = Program::from_str(&format!("program check_types.aleo; {body}"))?;
            let stack = Stack::new(&process, &program)?;
            stack.check_deployment_register_sizes(size)?;
            let error =
                stack.check_deployment_register_sizes(size - 1).expect_err("The destination exceeds the limit.");
            assert!(error.to_string().contains("exceeds the maximum allowed size in bits"), "{error}");
        }
        Ok(())
    }

    #[test]
    fn test_deployment_register_size_imports() -> Result<()> {
        let process = Process::<CurrentNetwork>::load()?;
        process.lock().add_program(&Program::from_str(
            "program shared_types.aleo;
             struct item:
                 amount as u32;
             function run:
                 input r0 as u32.public;
                 output r0 as u32.public;",
        )?)?;
        process.lock().add_program(&Program::from_str(
            "import shared_types.aleo;
             program helper.aleo;
             closure read:
                 input r0 as dynamic.record;
                 get.record.dynamic r0.amount into r1 as u64;
                 output 0u8 as u8;
             function make:
                 input r0 as u32.public;
                 cast r0 into r1 as shared_types.aleo/item;
                 output r1 as shared_types.aleo/item.public;",
        )?)?;
        let build = |instruction| -> Result<_> {
            let program = Program::from_str(&format!(
                "import helper.aleo;
                 program reader.aleo;
                 closure unused:
                     input r0 as u8;
                     add 1u128 2u128 into r1;
                     output r0 as u8;
                 function run:
                     input r0 as dynamic.record;
                     {instruction}
                     output 0u8 as u8.public;"
            ))?;
            Stack::new(&process, &program)
        };
        let stack = build("call helper.aleo/make 0u32 into r1;")?;
        stack.check_deployment_register_sizes(32)?;
        assert!(stack.check_deployment_register_sizes(31).is_err());
        let stack = build("call helper.aleo/read r0 into r1;")?;
        stack.check_deployment_register_sizes(64)?;
        assert!(stack.check_deployment_register_sizes(63).is_err());
        Ok(())
    }

    /// Returns a program that casts `x` to a group with `op`, as a non-constant value, whatever its input.
    fn cast_program(op: &str, index: usize, x: &str) -> Program<CurrentNetwork> {
        Program::from_str(&format!(
            "program off_curve_cast_{index}.aleo;\n\nfunction f:\n    input r0 as field.private;\n    is.eq r0 r0 into r1;\n    ternary r1 {x}field 1field into r2;\n    {op} r2 into r3 as group;\n    output r3 as group.private;\n\nconstructor:\n    assert.eq edition 0u16;\n"
        ))
        .unwrap()
    }

    /// Returns a deployment of `program` with the verifying keys of `keys_program`.
    fn deployment_with_keys_of(
        process: &Process<CurrentNetwork>,
        program: &Program<CurrentNetwork>,
        keys_program: &Program<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Deployment<CurrentNetwork> {
        let keys = process.deploy::<CurrentAleo, _>(keys_program, rng).unwrap();
        Deployment::new(
            0,
            program.clone(),
            keys.verifying_keys().clone(),
            Some(program.to_checksum()),
            Some(console::types::Address::zero()),
        )
        .unwrap()
    }

    /// A deployment that casts a field with no group element is made and accepted at every version: without values,
    /// the cast does not compute a point.
    #[test]
    fn test_verify_deployment_off_curve_cast_verdicts() {
        let rng = &mut TestRng::default();

        // `2` has a group element, and the others do not.
        for (index, (op, x)) in [
            ("cast", "2"),
            ("cast", "1"),
            ("cast", "993836843171880604782108004137850162404213406205532410908816984011375463874"),
            ("cast", "7647702037709885229845698841124471395615470129800647510314961670563126650261"),
            ("cast.lossy", "2"),
            ("cast.lossy", "1646887550125418539688483748007992615780454861634823357515367456465219956426"),
            ("cast.lossy", "8118073244815719018718382245642935365868859196959840368889557166795111106598"),
        ]
        .into_iter()
        .enumerate()
        {
            let program = cast_program(op, index, x);
            let deployment = Process::load().unwrap().deploy::<CurrentAleo, _>(&program, rng).unwrap();
            let process = Process::load().unwrap();
            for consensus_version in [ConsensusVersion::V22, ConsensusVersion::V23] {
                process.verify_deployment::<CurrentAleo, _>(consensus_version, &deployment, rng).unwrap();
            }
        }
    }

    /// The target of the `call.dynamic` is a closure or a function, depending on a bit of `self.signer`. Deployment
    /// verification does not resolve a computed target, so it accepts each such deployment.
    #[test]
    fn test_verify_deployment_accepts_computed_dynamic_target() {
        let rng = &mut TestRng::default();
        for i in 0..4 {
            let program = Program::<CurrentNetwork>::from_str(&format!(
                "program computed_target_{i}.aleo;\n\nclosure some_closure:\n    input r0 as field;\n    add r0 r0 into r1;\n    output r1 as field;\n\nfunction some_function:\n    input r0 as field.public;\n    serialize.bits.raw self.signer (address) into r1 ([boolean; 253u32]);\n    cast 'some_closure' into r2 as field;\n    cast 'some_function' into r3 as field;\n    ternary r1[0u32] r2 r3 into r4;\n    call.dynamic 'computed_target_{i}' 'aleo' r4 with r0 (as field.public) into r5 (as field.public);\n    output r5 as field.public;\n\nconstructor:\n    assert.eq true true;\n"
            ))
            .unwrap();
            let deployment = Process::load().unwrap().deploy::<CurrentAleo, _>(&program, rng).unwrap();
            let process = Process::load().unwrap();
            for consensus_version in [ConsensusVersion::V22, ConsensusVersion::V23] {
                process.verify_deployment::<CurrentAleo, _>(consensus_version, &deployment, rng).unwrap();
            }
        }
    }

    /// `off_curve_cast.deployment` is the output of `deploy` for this program on snarkVM v4.12.1, with its original keys
    /// and certificate. A circuit change that breaks existing deployments fails here, even when `deploy` and
    /// `verify_deployment` still agree with each other.
    #[test]
    fn test_verify_deployment_saved_off_curve_cast() {
        let rng = &mut TestRng::default();

        let bytes = include_bytes!("./resources/off_curve_cast.deployment");
        let deployment = Deployment::<CurrentNetwork>::read_le(&bytes[..]).unwrap();
        let x = "993836843171880604782108004137850162404213406205532410908816984011375463874";
        assert_eq!(deployment.program(), &cast_program("cast", 0, x));

        for consensus_version in [ConsensusVersion::V22, ConsensusVersion::V23] {
            Process::load().unwrap().verify_deployment::<CurrentAleo, _>(consensus_version, &deployment, rng).unwrap();
        }
    }

    /// Returns a program that calls an external function, and then casts its field input to a group.
    fn call_then_cast_programs() -> (Program<CurrentNetwork>, Program<CurrentNetwork>) {
        let child = Program::from_str(
            "program call_then_cast_child.aleo;\n\nfunction g:\n    input r0 as field.private;\n    add r0 r0 into r1;\n    output r1 as field.private;\n",
        )
        .unwrap();
        let parent = Program::from_str(
            "import call_then_cast_child.aleo;\n\nprogram call_then_cast.aleo;\n\nfunction f:\n    input r0 as field.private;\n    call call_then_cast_child.aleo/g r0 into r1;\n    cast r0 into r2 as group;\n    output r2 as group.private;\n",
        )
        .unwrap();
        (child, parent)
    }

    /// Synthesis without values gives the circuits that the verifying keys of a deployment were made for,
    /// including after a function call.
    #[test]
    fn test_verify_deployment_without_values_after_call() {
        let rng = &mut TestRng::default();

        let (child, parent) = call_then_cast_programs();
        let process = Process::load().unwrap();
        let deployment = process.deploy::<CurrentAleo, _>(&child, rng).unwrap();
        let stack = Stack::new(&process, &child).unwrap();
        stack.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &deployment, rng).unwrap();

        process.lock().add_program(&child).unwrap();
        let deployment = process.deploy::<CurrentAleo, _>(&parent, rng).unwrap();
        let stack = Stack::new(&process, &parent).unwrap();
        stack.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &deployment, rng).unwrap();
    }

    /// Key synthesis, which is without values, gives the verifying keys that `credits.aleo` ships with.
    #[test]
    fn test_synthesize_key_matches_credits_keys() {
        let rng = &mut TestRng::default();
        let shipped = shared_process().get_stack("credits.aleo").unwrap();
        let process = Process::<CurrentNetwork>::setup::<CurrentAleo, _>(rng).unwrap();
        let stack = process.get_stack("credits.aleo").unwrap();
        let record_name = Identifier::from_str("credits").unwrap();
        for name in stack.program().functions().keys().chain([&record_name]) {
            // The two differ in `num_variables`, which is not part of the circuit verifying key.
            assert_eq!(*stack.get_verifying_key(name).unwrap(), *shipped.get_verifying_key(name).unwrap(), "{name}");
        }
    }

    /// The deployment check of a function gives the constraints of an execution, including after a function call. An
    /// input that halts the execution does not affect the deployment check.
    #[test]
    fn test_check_deployment_without_values_after_call() {
        let (child, parent) = call_then_cast_programs();
        let process = Process::load().unwrap();
        process.lock().add_program(&child).unwrap();
        process.lock().add_program(&parent).unwrap();
        let stack = process.get_stack(parent.id()).unwrap();
        let f = Identifier::from_str("f").unwrap();

        // `2` has a group element. This value has none, and is one where the off-curve witness panics.
        let x = "796759711718485194403126097657075135760429205353416317620271785354282588780";
        compare_with_execution(&stack, &f, &[&format!("{x}field")]).unwrap_err();
        compare_with_execution(&stack, &f, &["2field"]).unwrap();
    }

    /// Executes a function on the given inputs, synthesizes its `CheckDeployment` circuit, and returns an error that
    /// describes how the two differ. `{signer}` in an input stands for the address of the signer.
    fn compare_with_execution(
        stack: &Stack<CurrentNetwork>,
        function_name: &Identifier<CurrentNetwork>,
        inputs: &[&str],
    ) -> Result<(), String> {
        let rng = &mut TestRng::fixed(0);
        let private_key = PrivateKey::new(rng).unwrap();
        let signer = console::types::Address::<CurrentNetwork>::try_from(&private_key).unwrap().to_string();
        let inputs = inputs
            .iter()
            .map(|input| Value::from_str(&input.replace("{signer}", &signer)).unwrap())
            .collect::<Vec<_>>();
        let expected = try_vm_runtime(|| {
            execution_assignment::<_, CurrentAleo>(stack, &private_key, *function_name, &inputs, rng)
        })
        .map_err(|_| anyhow!("halted"))
        .and_then(|result| result);
        let candidate = try_vm_runtime(|| check_deployment_assignment::<_, CurrentAleo>(stack, *function_name))
            .map_err(|_| anyhow!("halted"));
        compare_outcomes(expected, candidate)
            .map(|_| ())
            .map_err(|error| format!("{}/{function_name}: {error}", stack.program_id()))
    }

    /// Compares the outcomes of a synthesis with and without values, and returns both assignments if both succeed with
    /// the same constraints.
    fn compare_outcomes(
        expected: Result<circuit::Assignment<<CurrentNetwork as Environment>::Field>>,
        candidate: Result<circuit::Assignment<<CurrentNetwork as Environment>::Field>>,
    ) -> Result<[circuit::Assignment<<CurrentNetwork as Environment>::Field>; 2], String> {
        match (expected, candidate) {
            (Ok(expected), Ok(candidate)) => match circuit::environment::compare_constraints(&expected, &candidate) {
                Ok(()) => Ok([expected, candidate]),
                Err(error) => Err(error.to_string()),
            },
            (Ok(_), Err(error)) => Err(format!("only the synthesis without values fails: {error}")),
            (Err(error), Ok(_)) => Err(format!("only the synthesis with values fails: {error}")),
            (Err(error), Err(_)) => Err(format!("both syntheses fail: {error}")),
        }
    }

    /// Synthesizes the translation circuit of a record on a sampled assignment, with and without values, and returns
    /// both assignments, or an error that describes how they differ.
    #[allow(clippy::type_complexity)]
    fn compare_translation_modes(
        stack: &Stack<CurrentNetwork>,
        record_name: &Identifier<CurrentNetwork>,
    ) -> Result<[circuit::Assignment<<CurrentNetwork as Environment>::Field>; 2], String> {
        let error = |error: String| format!("{}/{record_name} (translation): {error}", stack.program_id());
        let (translation_index, assignment) = stack
            .sample_translation_assignment(record_name, &mut TestRng::fixed(0))
            .map_err(|e| error(e.to_string()))?;
        let [expected, candidate] =
            [circuit::SynthesisMode::Full, circuit::SynthesisMode::WithoutValues].map(|synthesis_mode| {
                try_vm_runtime(|| {
                    assignment.to_circuit_assignment_with_mode::<CurrentAleo>(
                        translation_index,
                        None,
                        None,
                        None,
                        synthesis_mode,
                    )
                })
                .map_err(|_| anyhow!("halted"))
                .and_then(|result| result)
            });
        compare_outcomes(expected, candidate).map_err(error)
    }

    /// Returns a program with records of several shapes.
    fn records_program() -> Program<CurrentNetwork> {
        Program::from_str(
            "program translation_shapes.aleo;\n\nstruct point:\n    x as field;\n    y as [u8; 3u32];\n\nrecord fish:\n    owner as address.private;\n    age as u16.private;\n\nrecord mixed:\n    owner as address.public;\n    name as identifier.private;\n    at as point.private;\n    g as group.public;\n    s as scalar.private;\n    flags as [boolean; 2u32].public;\n\nfunction f:\n    input r0 as fish.record;\n    output r0.age as u16.private;\n",
        )
        .unwrap()
    }

    /// Without values, the translation circuit of a record has the same constraints as with values, and computes
    /// no witness values.
    #[test]
    fn test_translation_without_values() {
        let process = Process::load().unwrap();
        process.lock().add_program(&records_program()).unwrap();
        let mut records = vec![(ProgramID::credits(), Identifier::from_str("credits").unwrap())];
        records.extend(records_program().records().keys().map(|name| (*records_program().id(), *name)));
        for (program_id, record_name) in records {
            let stack = process.get_stack(program_id).unwrap();
            let [expected, candidate] = compare_translation_modes(&stack, &record_name).unwrap();
            assert!(expected.private_inputs() != candidate.private_inputs(), "{program_id}/{record_name}");
        }
    }

    /// Without values, translation circuits give the circuits that the translation verifying keys of a deployment
    /// were made for.
    #[test]
    fn test_verify_deployment_without_values_translation() {
        let rng = &mut TestRng::default();
        let program = records_program();
        let process = Process::load().unwrap();
        let deployment = process.deploy::<CurrentAleo, _>(&program, rng).unwrap();
        assert_eq!(deployment.translation_verifying_keys().map(|keys| keys.len()), Some(2));
        let stack = Stack::new(&process, &program).unwrap();
        stack.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &deployment, rng).unwrap();
    }

    /// Without values, a `call` whose input is an identifier derived from placeholder bits synthesizes as an execution.
    #[test]
    fn test_check_deployment_without_values_call_with_identifier() {
        let child = Program::from_str(
            "program identifier_child.aleo;\n\nfunction g:\n    input r0 as identifier.private;\n    output r0 as identifier.private;\n",
        )
        .unwrap();
        let parent = Program::from_str(
            "import identifier_child.aleo;\n\nprogram identifier_parent.aleo;\n\nfunction f:\n    input r0 as identifier.private;\n    cast r0 into r1 as field;\n    is.eq r1 r1 into r2;\n    ternary r2 r1 r1 into r3;\n    cast r3 into r4 as identifier;\n    call identifier_child.aleo/g r4 into r5;\n    output r5 as identifier.private;\n",
        )
        .unwrap();
        let process = Process::load().unwrap();
        process.lock().add_program(&child).unwrap();
        process.lock().add_program(&parent).unwrap();
        let stack = process.get_stack(parent.id()).unwrap();
        compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &["'abc'"]).unwrap();
    }

    /// Without values, `get.record.dynamic` on a record cast to a dynamic record synthesizes as an execution.
    #[test]
    fn test_check_deployment_without_values_get_record_dynamic() {
        let program = Program::from_str(
            "program dynamic_fish.aleo;\n\nrecord fish:\n    owner as address.private;\n    age as u16.private;\n\nfunction f:\n    input r0 as fish.record;\n    cast r0 into r1 as dynamic.record;\n    get.record.dynamic r1.age into r2 as u16;\n    output r2 as u16.public;\n",
        )
        .unwrap();
        let process = Process::load().unwrap();
        process.lock().add_program(&program).unwrap();
        let stack = process.get_stack(program.id()).unwrap();
        let fish = "{ owner: {signer}.private, age: 3u16.private, _nonce: 0group.public, _version: 1u8.public }";
        compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &[fish]).unwrap();
    }

    /// Without values, a record cast to a dynamic record carries no data, so `get.record.dynamic` does not check its
    /// entry against that record. Deployment verification accepts each such deployment, and an execution fails.
    #[test]
    fn test_verify_deployment_accepts_unchecked_dynamic_record_entry() {
        let rng = &mut TestRng::default();
        let fish = "{ owner: {signer}.private, age: 3u16.private, _nonce: 0group.public, _version: 1u8.public }";

        // The record has no such entry, the entry has another type, and the entry has another visibility.
        for (index, (entry, entry_type, visibility, expected_error)) in [
            ("missing", "u16", "", "does not contain entry"),
            ("age", "u64", "", "Type mismatch"),
            ("age", "u16", ".public", "Visibility mismatch"),
        ]
        .into_iter()
        .enumerate()
        {
            let program = Program::<CurrentNetwork>::from_str(&format!(
                "program unchecked_entry_{index}.aleo;\n\nrecord fish:\n    owner as address.private;\n    age as u16.private;\n\nfunction f:\n    input r0 as fish.record;\n    cast r0 into r1 as dynamic.record;\n    get.record.dynamic r1.{entry} into r2 as {entry_type}{visibility};\n    output r2 as {entry_type}.private;\n\nconstructor:\n    assert.eq true true;\n"
            ))
            .unwrap();
            let deployment = Process::load().unwrap().deploy::<CurrentAleo, _>(&program, rng).unwrap();
            let process = Process::load().unwrap();
            process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &deployment, rng).unwrap();

            process.lock().add_program(&program).unwrap();
            let stack = process.get_stack(program.id()).unwrap();
            let error = compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &[fish]).unwrap_err();
            assert!(error.contains("only the synthesis with values fails"), "{error}");
            assert!(error.contains(expected_error), "{error}");
        }
    }

    /// Without values, casting an identifier derived from a witness into a struct, an array and a record synthesizes
    /// as an execution.
    #[test]
    fn test_check_deployment_without_values_cast_identifier() {
        let program = Program::from_str(
            "program cast_identifier.aleo;\n\nstruct named:\n    name as identifier;\n\nrecord tagged:\n    owner as address.private;\n    name as identifier.private;\n\nfunction f:\n    input r0 as identifier.private;\n    cast r0 into r1 as field;\n    is.eq r1 r1 into r2;\n    ternary r2 r1 r1 into r3;\n    cast r3 into r4 as identifier;\n    cast r4 into r5 as named;\n    cast r4 r4 into r6 as [identifier; 2u32];\n    cast self.signer r4 into r7 as tagged.record;\n    output r5 as named.private;\n    output r6 as [identifier; 2u32].private;\n    output r7 as tagged.record;\n",
        )
        .unwrap();
        let process = Process::load().unwrap();
        process.lock().add_program(&program).unwrap();
        let stack = process.get_stack(program.id()).unwrap();
        compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &["'abc'"]).unwrap();
    }

    /// Without values, casting a record whose identifier entry derives from a witness into a dynamic record
    /// synthesizes as an execution.
    #[test]
    fn test_check_deployment_without_values_cast_identifier_record_to_dynamic() {
        let program = Program::from_str(
            "program dynamic_identifier.aleo;\n\nrecord tagged:\n    owner as address.private;\n    name as identifier.private;\n\nfunction f:\n    input r0 as identifier.private;\n    cast r0 into r1 as field;\n    is.eq r1 r1 into r2;\n    ternary r2 r1 r1 into r3;\n    cast r3 into r4 as identifier;\n    cast self.signer r4 into r5 as tagged.record;\n    cast r5 into r6 as dynamic.record;\n    get.record.dynamic r6.name into r7 as identifier;\n    output r6 as dynamic.record;\n    output r7 as identifier.private;\n",
        )
        .unwrap();
        let process = Process::load().unwrap();
        process.lock().add_program(&program).unwrap();
        let stack = process.get_stack(program.id()).unwrap();
        compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &["'abc'"]).unwrap();
    }

    /// The value of a constant entry of a record input does not change the circuit.
    #[test]
    fn test_check_deployment_without_values_constant_record_entry() {
        let program = Program::from_str(
            "program constant_entry.aleo;\n\nrecord token:\n    owner as address.private;\n    amount as u64.constant;\n\nfunction f:\n    input r0 as token.record;\n    add r0.amount 1u64 into r1;\n    is.eq r0.amount 5u64 into r2;\n    cast r0.owner r1 into r3 as token.record;\n    output r1 as u64.private;\n    output r2 as boolean.private;\n    output r3 as token.record;\n",
        )
        .unwrap();
        let process = Process::load().unwrap();
        process.lock().add_program(&program).unwrap();
        let stack = process.get_stack(program.id()).unwrap();
        for amount in [0u64, 5, 7] {
            let token = format!(
                "{{ owner: {{signer}}.private, amount: {amount}u64.constant, _nonce: 0group.public, _version: 1u8.public }}"
            );
            compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &[&token]).unwrap();
        }
    }

    /// Returns a program whose function `f` dynamically calls the closure `c`. Its function name is `{name}`.
    fn dynamic_closure_call_program(index: usize, name: &str) -> Program<CurrentNetwork> {
        let program = format!("dynamic_closure_{index}.aleo");
        let program_field =
            Identifier::<CurrentNetwork>::from_str(&format!("dynamic_closure_{index}")).unwrap().to_field().unwrap();
        let network_field = Identifier::<CurrentNetwork>::from_str("aleo").unwrap().to_field().unwrap();
        Program::from_str(&format!(
            "program {program};\n\nclosure c:\n    input r0 as u8;\n    add r0 r0 into r1;\n    output r1 as u8;\n\nfunction f:\n    input r0 as u8.private;\n    input r1 as field.private;\n    is.eq r1 r1 into r2;\n    ternary r2 {name} 0field into r3;\n    call.dynamic {program_field} {network_field} {name_operand} with r0 (as u8.private) into r4 (as u8.private);\n    output r4 as u8.private;\n",
            name = Identifier::<CurrentNetwork>::from_str("c").unwrap().to_field().unwrap(),
            name_operand = name,
        ))
        .unwrap()
    }

    /// A `call.dynamic` target from constant operands is resolved with and without values, so a closure target is
    /// rejected in both. A target from non-constant operands is resolved only with values. Without values, the circuit
    /// does not depend on the target, so the call synthesizes.
    #[test]
    fn test_check_deployment_without_values_dynamic_closure_target() {
        let c = Identifier::<CurrentNetwork>::from_str("c").unwrap().to_field().unwrap().to_string();
        for (index, (name_operand, rejected_without_values)) in
            [(c.as_str(), true), ("r3", false)].into_iter().enumerate()
        {
            let program = dynamic_closure_call_program(index, name_operand);
            let process = Process::load().unwrap();
            process.lock().add_program(&program).unwrap();
            let stack = process.get_stack(program.id()).unwrap();
            let error =
                compare_with_execution(&stack, &Identifier::from_str("f").unwrap(), &["1u8", "5field"]).unwrap_err();
            let expected = match rejected_without_values {
                true => "both syntheses fail",
                false => "only the synthesis with values fails",
            };
            assert!(error.contains(expected), "{error}");
        }
    }

    /// Verifies the deployment transactions of a corpus of programs, each at the consensus version of its block.
    /// A transaction from a chain can hold keys that were made with values, and they match the circuits without values.
    /// `DEPLOYMENTS_DIR/<program_id>.json` holds a deployment transaction, and
    /// `CORPUS_DIR/programs/<program_id>/meta.json` gives its block height as `latest_deployment_height`. Run it with
    /// `CORPUS_DIR=<dir> DEPLOYMENTS_DIR=<dir> cargo test --release -p snarkvm-synthesizer-process --lib -- --ignored --nocapture corpus`.
    #[ignore]
    #[test]
    fn test_verify_deployment_corpus() {
        use snarkvm_ledger_block::Transaction;
        use std::collections::HashMap;

        type Deployments = HashMap<ProgramID<CurrentNetwork>, (Deployment<CurrentNetwork>, u32)>;

        let corpus = std::path::PathBuf::from(std::env::var("CORPUS_DIR").expect("Set CORPUS_DIR"));
        let dir = std::path::PathBuf::from(std::env::var("DEPLOYMENTS_DIR").expect("Set DEPLOYMENTS_DIR"));
        let mut deployments = Deployments::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let transaction: Transaction<CurrentNetwork> =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let deployment = transaction.deployment().expect("The transaction is a deployment").clone();
            let id = *deployment.program_id();
            let meta = corpus.join("programs").join(id.to_string()).join("meta.json");
            let meta: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(meta).unwrap()).unwrap();
            let height = u32::try_from(meta["latest_deployment_height"].as_u64().unwrap()).unwrap();
            deployments.insert(id, (deployment, height));
        }

        // Verifies a deployment after its imports, then adds its program to the process.
        fn visit(
            process: &Process<CurrentNetwork>,
            id: &ProgramID<CurrentNetwork>,
            deployments: &Deployments,
            failures: &mut Vec<String>,
        ) {
            if process.contains_program(id) {
                return;
            }
            let Some((deployment, height)) = deployments.get(id) else {
                failures.push(format!("{id}: missing"));
                return;
            };
            for import in deployment.program().imports().keys() {
                visit(process, import, deployments, failures);
            }
            let version = CurrentNetwork::CONSENSUS_VERSION(*height).unwrap();
            // `Process::verify_deployment` expects the earlier edition of an upgrade, so verify on a new stack.
            match try_vm_runtime(|| {
                let stack = Stack::new(process, deployment.program())?;
                stack.verify_deployment::<CurrentAleo, _>(version, deployment, &mut TestRng::fixed(0))
            }) {
                Ok(Ok(())) => {}
                Ok(Err(error)) => failures.push(format!("{id} ({version}, height {height}): {error}")),
                Err(_) => failures.push(format!("{id} ({version}, height {height}): halted")),
            }
            // A program that fails to load shows up again as a failure of each program that imports it.
            let _ = process.lock().add_program(deployment.program());
        }

        let process = Process::<CurrentNetwork>::load().unwrap();
        let mut ids = deployments.keys().copied().collect::<Vec<_>>();
        ids.sort();
        let mut failures = Vec::new();
        for id in &ids {
            visit(&process, id, &deployments, &mut failures);
        }

        println!("{} deployments", deployments.len());
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// A halt in deployment synthesis on a rayon worker does not reach the host's panic hook.
    #[test]
    fn test_verify_deployment_halt_on_worker_skips_host_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        const CHILD_PROCESS_ENV: &str = "SNARKVM_DEPLOYMENT_HALT_HOOK_CHILD";
        const TEST_NAME: &str = "verify_deployment::tests::test_verify_deployment_halt_on_worker_skips_host_hook";

        if std::env::var_os(CHILD_PROCESS_ENV).is_none() {
            // Run this test in a fresh process because panic hooks are process-global.
            let output =
                std::process::Command::new(std::env::current_exe().expect("Failed to locate the test executable"))
                    .args([TEST_NAME, "--exact", "--nocapture"])
                    .env(CHILD_PROCESS_ENV, "1")
                    .output()
                    .expect("Failed to launch the child test process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "Child test failed.\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let host_hook_calls = Arc::new(AtomicUsize::new(0));
        let host_hook_calls_ = host_hook_calls.clone();
        std::panic::set_hook(Box::new(move |_| {
            host_hook_calls_.fetch_add(1, Ordering::SeqCst);
        }));

        // Each function of `program` has more variables than the keys of `keys_program` allow, so its synthesis halts
        // at the variable limit. Rayon runs a loop over one item on the calling thread, so the program has two functions.
        let program_with = |instruction: &str| {
            let functions = ["f", "g"].map(|function| {
                format!(
                    "function {function}:\n    input r0 as field.private;\n    {instruction};\n    output r1 as field.private;\n\n"
                )
            });
            Program::<CurrentNetwork>::from_str(&format!(
                "program halt_on_worker.aleo;\n\n{}constructor:\n    assert.eq edition 0u16;\n",
                functions.concat()
            ))
            .expect("The program should parse")
        };
        let program = program_with("hash.bhp256 r0 into r1 as field");
        let keys_program = program_with("add r0 r0 into r1");
        let rng = &mut TestRng::default();
        let process = Process::load().unwrap();
        let deployment = deployment_with_keys_of(&process, &program, &keys_program, rng);

        // This thread is not a rayon worker, so the synthesis jobs run on workers of the global pool.
        assert!(rayon::current_thread_index().is_none());
        let result = try_vm_runtime(|| {
            process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::latest(), &deployment, rng)
        });
        let payload = result.expect_err("the deployment must be rejected by a halt during synthesis");
        let halt = payload.downcast_ref::<VmHalt>().expect("the panic must be a VM halt");
        assert!(halt.message().starts_with("Surpassed the"), "unexpected halt message: {halt}");
        assert_eq!(host_hook_calls.load(Ordering::SeqCst), 0, "the halt must not reach the host hook");
    }

    /// Sets the claimed variable count on the first verifying key of `deployment`.
    fn with_claimed_variables<N: Network>(deployment: &Deployment<N>, num_variables: u64) -> Deployment<N> {
        let (function_id, (vk, certificate)) = &deployment.verifying_keys()[0];
        let tampered_vks =
            vec![(*function_id, (VerifyingKey::new(Arc::new(vk.deref().clone()), num_variables), certificate.clone()))];
        Deployment::new(
            deployment.edition(),
            deployment.program().clone(),
            tampered_vks,
            deployment.program_checksum(),
            deployment.program_owner(),
        )
        .unwrap()
    }

    /// Sets the claimed constraint count on the first verifying key of `deployment`.
    fn with_claimed_constraints<N: Network>(deployment: &Deployment<N>, num_constraints: usize) -> Deployment<N> {
        with_claimed_circuit_vk(deployment, |vk| vk.circuit_info.num_constraints = num_constraints)
    }

    /// Edits the circuit verifying key, and so the claimed counts, on the first verifying key of `deployment`.
    fn with_claimed_circuit_vk<N: Network>(
        deployment: &Deployment<N>,
        edit: impl FnOnce(&mut snarkvm_algorithms::snark::varuna::CircuitVerifyingKey<N::PairingCurve>),
    ) -> Deployment<N> {
        let (function_id, (vk, certificate)) = &deployment.verifying_keys()[0];
        let mut circuit_vk = vk.deref().clone();
        edit(&mut circuit_vk);
        let tampered_vks =
            vec![(*function_id, (VerifyingKey::new(Arc::new(circuit_vk), vk.num_variables()), certificate.clone()))];
        Deployment::new(
            deployment.edition(),
            deployment.program().clone(),
            tampered_vks,
            deployment.program_checksum(),
            deployment.program_owner(),
        )
        .unwrap()
    }

    fn program_with_mappings(num_mappings: usize) -> Result<Program<CurrentNetwork>> {
        let mut program = String::new();
        program.push_str("program mappings.aleo;\n\n");
        for i in 0..num_mappings {
            program
                .push_str(&format!("mapping mapping_{i}:\n    key as field.public;\n    value as field.public;\n\n"));
        }
        program.push_str("function foo:\n    add 0u8 1u8 into r0;\n");
        Program::from_str(&program)
    }

    #[test]
    fn test_mapping_limits_by_consensus_version() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;

        let program_with_31_mappings = program_with_mappings(31)?;
        let deployment_with_31_mappings = process.deploy::<CurrentAleo, _>(&program_with_31_mappings, rng)?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V21, &deployment_with_31_mappings, rng)?;

        let program_with_32_mappings = program_with_mappings(32)?;
        let deployment_with_32_mappings = process.deploy::<CurrentAleo, _>(&program_with_32_mappings, rng)?;
        assert!(
            process
                .verify_deployment::<CurrentAleo, _>(ConsensusVersion::V21, &deployment_with_32_mappings, rng)
                .unwrap_err()
                .to_string()
                .contains("exceeds the maximum number of mappings (31) for V21")
        );
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V22, &deployment_with_32_mappings, rng)?;

        let program_with_128_mappings = program_with_mappings(128)?;
        let deployment_with_128_mappings = process.deploy::<CurrentAleo, _>(&program_with_128_mappings, rng)?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V22, &deployment_with_128_mappings, rng)?;

        Ok(())
    }

    #[test]
    fn test_fixed_digest_type_by_consensus_version() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;
        for (opcode, key_length, signature_type, message_type, valid_at_v23) in [
            ("ecdsa.verify.digest", 33, "[u8; 65u32]", "[u8; 32u32]", true),
            ("ecdsa.verify.digest", 33, "[u8; 65u32]", "[[u8; 2u32]; 32u32]", false),
            ("ecdsa.verify.digest.eth", 20, "[u8; 65u32]", "[u8; 32u32]", true),
            ("ecdsa.verify.digest.eth", 20, "[u8; 65u32]", "[[u8; 2u32]; 32u32]", false),
            ("ecdsa.verify.digest", 33, "[[u8; 1u32]; 65u32]", "[u8; 32u32]", false),
            ("ecdsa.verify.keccak256.raw", 33, "[[u8; 1u32]; 65u32]", "u8", false),
            ("ecdsa.verify.keccak256.raw", 33, "[u8; 65u32]", "[[u8; 2u32]; 32u32]", true),
        ] {
            let program = Program::<CurrentNetwork>::from_str(&format!(
                "program check_digest.aleo;
                     function identity:
                         input r0 as field.private;
                         output r0 as field.private;
                     view check:
                         input r0 as {signature_type}.public;
                         input r1 as [u8; {key_length}u32].public;
                         input r2 as {message_type}.public;
                         {opcode} r0 r1 r2 into r3;
                         output r3 as boolean.public;"
            ))?;
            let deployment = process.deploy::<CurrentAleo, _>(&program, rng)?;
            process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V22, &deployment, rng)?;
            let result = process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &deployment, rng);
            if valid_at_v23 {
                result?;
            } else {
                let error = result.unwrap_err();
                assert!(error.to_string().contains("one-dimensional"), "Unexpected error: {error}");
            }
        }
        Ok(())
    }

    #[test]
    fn test_fixed_digest_upgrade_and_amendment() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;
        let program_with_view = |body: &str| {
            Program::<CurrentNetwork>::from_str(&format!(
                r"
program legacy_digest.aleo;

struct arguments:
    sig as [u8; 65u32];
    eth as [u8; 20u32];
    digest as [[u8; 2u32]; 32u32];

mapping arguments_by_id:
    key as u8.public;
    value as arguments.public;

function identity:
    input r0 as field.private;
    output r0 as field.private;

constructor:
    branch.eq true true to done;
    get arguments_by_id[0u8] into r0;
    ecdsa.verify.digest.eth r0.sig r0.eth r0.digest into r1;
    position done;

view check:
    input r0 as arguments.public;
    {body}"
            ))
        };
        let program =
            program_with_view("ecdsa.verify.digest.eth r0.sig r0.eth r0.digest into r1; output r1 as boolean.public;")?;
        let repaired = program_with_view("output false as boolean.public;")?;
        let first = process.deploy::<CurrentAleo, _>(&repaired, rng)?;
        let error = process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &first, rng).unwrap_err();
        assert!(error.to_string().contains("one-dimensional"), "Unexpected error: {error}");
        let original = process.deploy::<CurrentAleo, _>(&program, rng)?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V22, &original, rng)?;
        process.load_deployment(&original)?;

        // A key-only amendment preserves both the edition and all program code.
        let amendment = Deployment::new(
            original.edition(),
            program.clone(),
            original.verifying_keys().clone(),
            original.program_checksum(),
            None,
        )?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &amendment, rng)?;

        // An amendment cannot change the constructor.
        let source = program.to_string();
        assert!(source.contains("branch.eq true true to done;"));
        let reconstructed = Program::<CurrentNetwork>::from_str(
            &source.replace("branch.eq true true to done;", "branch.eq false false to done;"),
        )?;

        for (edition, candidate) in
            [(original.edition() + 1, &program), (original.edition(), &repaired), (original.edition(), &reconstructed)]
        {
            let changed = Deployment::new(
                edition,
                candidate.clone(),
                original.verifying_keys().clone(),
                Some(candidate.to_checksum()),
                None,
            )?;
            assert!(process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &changed, rng).is_err());
        }

        // An upgrade can repair the view while preserving the immutable constructor.
        let upgrade = process.deploy::<CurrentAleo, _>(&program, rng)?;
        let error = process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &upgrade, rng).unwrap_err();
        assert!(error.to_string().contains("one-dimensional"), "Unexpected error: {error}");
        let upgrade = process.deploy::<CurrentAleo, _>(&repaired, rng)?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &upgrade, rng)
    }

    /// A program whose `constant_output` function returns its input as a `.constant` output, and whose
    /// `private_output` function returns its input as a `.private` output.
    const CONSTANT_OUTPUT_CALLEE: &str = r"
program constant_callee.aleo;

function constant_output:
    input r0 as boolean.private;
    output r0 as boolean.constant;

function private_output:
    input r0 as boolean.private;
    output r0 as boolean.private;";

    /// The error that `verify_deployment` returns for a static call to `constant_callee.aleo/constant_output`.
    const CONSTANT_OUTPUT_REJECTION: &str = "calls 'constant_callee.aleo/constant_output', which has a constant output";

    /// Returns a program that calls `constant_callee.aleo/{callee}`.
    fn program_calling(name: &str, callee: &str) -> Result<Program<CurrentNetwork>> {
        Program::from_str(&format!(
            "import constant_callee.aleo;\n\nprogram {name}.aleo;\n\nfunction foo:\n    input r0 as boolean.private;\n    call constant_callee.aleo/{callee} r0 into r1;\n    ternary r1 1u8 0u8 into r2;\n    output r2 as u8.private;\n"
        ))
    }

    #[test]
    fn test_static_call_to_constant_output_by_consensus_version() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;
        process.lock().add_program(&Program::from_str(CONSTANT_OUTPUT_CALLEE)?)?;

        // Before V23, the caller's circuit depends on the value of the constant output. Key synthesis and the
        // deployment check both use the placeholder `false`, so the deployment is accepted.
        let program = program_calling("calls_constant", "constant_output")?;
        let deployment = process.deploy::<CurrentAleo, _>(&program, rng)?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V22, &deployment, rng)?;

        // From V23, the same deployment is rejected.
        for consensus_version in [ConsensusVersion::V23, ConsensusVersion::latest()] {
            let error = process
                .verify_deployment::<CurrentAleo, _>(consensus_version, &deployment, rng)
                .unwrap_err()
                .to_string();
            assert!(error.contains(CONSTANT_OUTPUT_REJECTION), "unexpected error: {error}");
        }

        // A call to a function without constant outputs is accepted at every consensus version.
        let program = program_calling("calls_private", "private_output")?;
        let deployment = process.deploy::<CurrentAleo, _>(&program, rng)?;
        for consensus_version in [ConsensusVersion::V22, ConsensusVersion::V23, ConsensusVersion::latest()] {
            process.verify_deployment::<CurrentAleo, _>(consensus_version, &deployment, rng)?;
        }

        Ok(())
    }

    /// Per-transaction variable and constraint limits are enforced before V18 and from V19,
    /// using the v2 limits from V19. V18 skips these checks in favor of a block-wide synthesis limit.
    #[test]
    fn test_deployment_variable_and_constraint_limits_by_consensus_version() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;

        let program = Program::from_str(
            r"
program testing.aleo;
function foo:
    add 0u8 1u8 into r0;",
        )?;
        let deployment = process.deploy::<CurrentAleo, _>(&program, rng)?;

        let over_v1_variables = with_claimed_variables(&deployment, CurrentNetwork::MAX_DEPLOYMENT_VARIABLES + 1);
        let over_v2_variables = with_claimed_variables(&deployment, CurrentNetwork::MAX_DEPLOYMENT_VARIABLES_V2 + 1);
        let over_v1_constraints =
            with_claimed_constraints(&deployment, usize::try_from(CurrentNetwork::MAX_DEPLOYMENT_CONSTRAINTS + 1)?);
        let over_v2_constraints =
            with_claimed_constraints(&deployment, usize::try_from(CurrentNetwork::MAX_DEPLOYMENT_CONSTRAINTS_V2 + 1)?);

        // V16 enforces the original per-transaction limits.
        assert!(
            process
                .verify_deployment::<CurrentAleo, _>(ConsensusVersion::V16, &over_v1_variables, rng)
                .unwrap_err()
                .to_string()
                .contains("combined variables exceeds the deployment limit")
        );
        assert!(
            process
                .verify_deployment::<CurrentAleo, _>(ConsensusVersion::V16, &over_v1_constraints, rng)
                .unwrap_err()
                .to_string()
                .contains("combined constraints exceeds the deployment limit")
        );

        // V18 skips per-transaction variable/constraint limits.
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V18, &over_v1_variables, rng)?;
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V18, &over_v2_variables, rng)?;

        // V19 enforces the v2 per-transaction limits.
        process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V19, &over_v1_variables, rng)?;
        assert!(
            process
                .verify_deployment::<CurrentAleo, _>(ConsensusVersion::V19, &over_v2_variables, rng)
                .unwrap_err()
                .to_string()
                .contains("combined variables exceeds the deployment limit")
        );
        assert!(
            process
                .verify_deployment::<CurrentAleo, _>(ConsensusVersion::V19, &over_v2_constraints, rng)
                .unwrap_err()
                .to_string()
                .contains("combined constraints exceeds the deployment limit")
        );

        Ok(())
    }

    /// A program whose functions return a field, a record and a future.
    const LIMITS_CALLEE: &str = r"
program limits_callee.aleo;

record token:
    owner as address.private;
    amount as u64.private;

function f:
    input r0 as field.private;
    output r0 as field.private;

function mint:
    input r0 as u64.private;
    cast self.caller r0 into r1 as token.record;
    output r1 as token.record;

function bump:
    input r0 as u64.public;
    async bump r0 into r1;
    output r1 as limits_callee.aleo/bump.future;

finalize bump:
    input r0 as u64.public;
    assert.eq r0 r0;";

    /// A program whose function synthesizes after calls that return a record, a future and a field.
    const CALLS_RETURNING_RECORDS_AND_FUTURES: &str = r"
import limits_callee.aleo;

program calls_records_and_futures.aleo;

function foo:
    input r0 as u64.private;
    call limits_callee.aleo/mint r0 into r1;
    call limits_callee.aleo/bump 1u64 into r2;
    call limits_callee.aleo/f 1field into r3;
    hash.bhp256 r3 into r4 as field;
    async foo r2 r4 into r5;
    output r1 as limits_callee.aleo/token.record;
    output r5 as calls_records_and_futures.aleo/foo.future;

finalize foo:
    input r0 as limits_callee.aleo/bump.future;
    input r1 as field.public;
    await r0;";

    /// Returns a program whose function `foo` runs `first` and then hashes eight times.
    fn program_hashing(name: &str, import: &str, first: &str) -> Result<Program<CurrentNetwork>> {
        let hashes: String = (1..9).map(|i| format!("    hash.bhp256 r{i} into r{} as field;\n", i + 1)).collect();
        Program::from_str(&format!(
            "{import}program {name}.aleo;\n\nfunction foo:\n    input r0 as field.private;\n    {first}\n{hashes}    output r9 as field.private;\n"
        ))
    }

    /// The off-curve `cast` deployment is accepted without a panic, so nothing reaches the host's panic hook.
    #[test]
    fn test_verify_deployment_off_curve_cast_skips_host_hook() {
        use std::sync::Mutex;

        const CHILD_PROCESS_ENV: &str = "SNARKVM_DEPLOYMENT_CAST_HOOK_CHILD";
        const TEST_NAME: &str = "verify_deployment::tests::test_verify_deployment_off_curve_cast_skips_host_hook";

        if std::env::var_os(CHILD_PROCESS_ENV).is_none() {
            // Run this test in a fresh process because panic hooks are process-global.
            let output =
                std::process::Command::new(std::env::current_exe().expect("Failed to locate the test executable"))
                    .args([TEST_NAME, "--exact", "--nocapture"])
                    .env(CHILD_PROCESS_ENV, "1")
                    .output()
                    .expect("Failed to launch the child test process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "Child test failed.\nstdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        // The host hook records the location, payload and rayon worker index of each panic it sees.
        let host_hook_calls = Arc::new(Mutex::new(Vec::new()));
        let host_hook_calls_ = host_hook_calls.clone();
        std::panic::set_hook(Box::new(move |info| {
            let payload = match info.payload().downcast_ref::<VmHalt>() {
                Some(halt) => format!("VmHalt({halt})"),
                None => format!("not a VmHalt: {:?}", snarkvm_utilities::panic_message(info.payload())),
            };
            let location = info.location().map(|location| location.to_string());
            let worker = rayon::current_thread_index();
            host_hook_calls_
                .lock()
                .expect("The hook does not panic while it holds the lock")
                .push(format!("{location:?}, {payload}, rayon worker {worker:?}"));
        }));

        // The same deployment as in `test_verify_deployment_off_curve_cast_verdicts`.
        let x = "7647702037709885229845698841124471395615470129800647510314961670563126650261";
        let program = cast_program("cast", 0, x);
        let rng = &mut TestRng::default();
        let deployment = Process::load().unwrap().deploy::<CurrentAleo, _>(&program, rng).unwrap();
        let process = Process::load().unwrap();
        assert!(
            host_hook_calls.lock().expect("The hook does not panic while it holds the lock").is_empty(),
            "the setup must not panic"
        );

        // Without values, the cast does not compute a point.
        let result = process.verify_deployment::<CurrentAleo, _>(ConsensusVersion::V23, &deployment, rng);
        // Restore the default hook, so that the assertions below print their messages.
        drop(std::panic::take_hook());
        result.expect("the deployment must be accepted");
        let host_hook_calls = host_hook_calls.lock().expect("The hook does not panic while it holds the lock");
        assert!(host_hook_calls.is_empty(), "no panic may reach the host hook: {host_hook_calls:#?}");
    }

    /// Returns the outcome of `verify_deployment`, with a halt as `Err`.
    fn verify_deployment_outcome(
        process: &Process<CurrentNetwork>,
        consensus_version: ConsensusVersion,
        deployment: &Deployment<CurrentNetwork>,
    ) -> Result<(), String> {
        match try_vm_runtime(|| {
            process.verify_deployment::<CurrentAleo, _>(consensus_version, deployment, &mut TestRng::default())
        }) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(payload) => Err(payload
                .downcast_ref::<VmHalt>()
                .map(|halt| halt.message().to_string())
                .unwrap_or_else(|| format!("unexpected panic payload: {payload:?}"))),
        }
    }

    /// From V23, a function's synthesis limits hold after it calls another function.
    #[test]
    fn test_synthesis_limits_after_call_by_consensus_version() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;
        process.lock().add_program(&Program::from_str(LIMITS_CALLEE)?)?;

        let field = |name: &str| Identifier::<CurrentNetwork>::from_str(name)?.to_field();
        let dynamic_call = format!(
            "call.dynamic {} {} {} with r0 (as field.private) into r1 (as field.private);",
            field("limits_callee")?,
            field("aleo")?,
            field("f")?
        );
        let programs = [
            (false, program_hashing("hashes_without_call", "", "add r0 1field into r1;")?),
            (
                true,
                program_hashing(
                    "hashes_after_static_call",
                    "import limits_callee.aleo;\n\n",
                    "call limits_callee.aleo/f r0 into r1;",
                )?,
            ),
            (true, program_hashing("hashes_after_dynamic_call", "", &dynamic_call)?),
        ];

        // An honest deployment whose function makes several calls, with record and future outputs, is accepted.
        let deployment =
            process.deploy::<CurrentAleo, _>(&Program::from_str(CALLS_RETURNING_RECORDS_AND_FUTURES)?, rng)?;
        for consensus_version in [ConsensusVersion::V22, ConsensusVersion::V23] {
            verify_deployment_outcome(&process, consensus_version, &deployment).map_err(|error| anyhow!(error))?;
        }

        for (calls, program) in programs {
            let deployment = process.deploy::<CurrentAleo, _>(&program, rng)?;
            let vk = &deployment.verifying_keys()[0].1.0;
            let fewer_variables = with_claimed_variables(&deployment, vk.num_variables() / 2);
            let fewer_constraints = with_claimed_constraints(&deployment, vk.circuit_info.num_constraints / 2);
            let fewer_non_zeros = with_claimed_circuit_vk(&deployment, |vk| vk.circuit_info.num_non_zero_a /= 2);

            for consensus_version in [ConsensusVersion::V22, ConsensusVersion::V23] {
                verify_deployment_outcome(&process, consensus_version, &deployment).map_err(|error| anyhow!(error))?;

                let variables = verify_deployment_outcome(&process, consensus_version, &fewer_variables);
                let constraints = verify_deployment_outcome(&process, consensus_version, &fewer_constraints);
                let non_zeros = verify_deployment_outcome(&process, consensus_version, &fewer_non_zeros);
                if calls && consensus_version < ConsensusVersion::V23 {
                    // Before V23, the limits stop at the call. The eight hashes after the call use more than half of
                    // the variables, so the halved variable count is reached only after the call.
                    assert_eq!(variables, Ok(()));
                    assert!(matches!(&constraints, Err(error) if error.contains("certificate")), "{constraints:?}");
                    assert!(matches!(&non_zeros, Err(error) if error.contains("certificate")), "{non_zeros:?}");
                } else {
                    assert!(
                        matches!(&variables, Err(error) if error.contains("Surpassed the variable limit")),
                        "{variables:?}"
                    );
                    assert!(
                        matches!(&constraints, Err(error) if error.contains("Surpassed the constraint limit")),
                        "{constraints:?}"
                    );
                    assert!(
                        matches!(&non_zeros, Err(error) if error.contains("Surpassed the circuit density limit")),
                        "{non_zeros:?}"
                    );
                }
            }
        }
        Ok(())
    }
}
