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

use crate::Stack;
use console::{
    prelude::{Network, cfg_iter},
    program::{EntryType, FinalizeType, Identifier, Locator, PlaintextType, RegisterType, ValueType},
};
use snarkvm_synthesizer_program::{Program, StackTrait};

use anyhow::{Result, anyhow, bail, ensure};

use std::collections::HashMap;

use rayon::prelude::*;

/// Verifies that the existing output register indices are not changed in a new version of the program.
// Note. This function is public so that depednent crates can cleanly surface this error to users.
pub fn check_output_register_indices_unchanged<N: Network>(
    old_program: &Program<N>,
    new_program: &Program<N>,
) -> Result<()> {
    for (id, function) in old_program.functions() {
        // Get the corresponding function in the new program.
        let Ok(new_function) = new_program.get_function(id) else { bail!("Missing function '{id}'") };
        // Ensure the record output registers match.
        let existing_output_registers =
            function.outputs().iter().filter(|output| matches!(output.value_type(), ValueType::Record(_)));
        let new_output_registers =
            new_function.outputs().iter().filter(|output| matches!(output.value_type(), ValueType::Record(_)));
        ensure!(
            existing_output_registers.eq(new_output_registers),
            "Function '{id}' has mismatched record output registers"
        );
    }
    Ok(())
}

// TODO (raychu86): Unify this logic with other usages of `size_in_bits`.
/// Checks that all future argument bit sizes in the program do not exceed the specified maximum.
pub fn check_future_argument_bit_size<N: Network>(
    program: &Program<N>,
    stack: &Stack<N>,
    max_future_argument_bit_size: usize,
) -> Result<()> {
    // Helper to get a struct declaration.
    let get_struct = |id: &Identifier<N>| program.get_struct(id).cloned();

    // Helper to get an external struct declaration.
    let get_external_struct = |locator: &Locator<N>| {
        stack.get_external_stack(locator.program_id())?.program().get_struct(locator.resource()).cloned()
    };

    // A helper to get the argument types of a future.
    let get_future = |locator: &Locator<N>| {
        Ok(match stack.program_id() == locator.program_id() {
            true => stack
                .program()
                .get_function_ref(locator.resource())?
                .finalize_logic()
                .ok_or_else(|| anyhow!("'{locator}' does not have a finalize scope"))?
                .input_types(),
            false => stack
                .get_external_stack(locator.program_id())?
                .program()
                .get_function_ref(locator.resource())?
                .finalize_logic()
                .ok_or_else(|| anyhow!("Failed to find function '{locator}'"))?
                .input_types(),
        })
    };

    // Check each function's finalize inputs in parallel.
    cfg_iter!(program.functions()).try_for_each(|(_, function)| {
        // If there is no finalize logic, skip.
        let Some(finalize) = function.finalize_logic() else { return Ok(()) };

        // Check each input type.
        let input_types = finalize.input_types();
        let program_id = program.id();
        let function_name = *function.name();
        cfg_iter!(input_types).enumerate().try_for_each(|(i, input_type)| {
            // If the finalize type is a future, check the argument sizes.
            let argument_num_bits =
                input_type.size_in_bits_internal(&get_struct, &get_external_struct, &get_future, 0)?;
            ensure!(
                        argument_num_bits <= max_future_argument_bit_size,
                        "Future argument {i} in {program_id}/{function_name} exceeds the maximum allowed size in bits ({argument_num_bits} > {max_future_argument_bit_size})."
                    );
            Ok(())
        })
    })
}

/// Checks that every `PlaintextType` declared in the program does not exceed the specified maximum size in bits.
pub fn check_program_plaintext_sizes<N: Network>(
    program: &Program<N>,
    stack: &Stack<N>,
    max_bits: usize,
    identities: bool,
    previous: Option<&Program<N>>,
) -> Result<()> {
    // Track the `(size, height)` of the `(program, struct)` pairs that have already been sized. This is shared by
    // every `check` below, since the declarations walked here overlap heavily; see `plaintext_size_in_bits_raw`.
    let mut memoized = HashMap::new();

    // Stack::new requires upgrades to preserve all existing interfaces and struct layouts.
    // The raw size limit applies to every declaration. Only new declarations need the
    // additional bound for the largest identity-bearing encoding.
    let mut encoded = HashMap::new();
    let mut check = |pt: &PlaintextType<N>, inherited: bool| -> Result<()> {
        stack.check_plaintext_type_size(pt, max_bits, &mut memoized)?;
        if identities && !inherited {
            stack.check_public_encoding(pt, false, &mut encoded)?;
        }
        Ok(())
    };

    // Check function inputs, outputs, and finalize arguments.
    for (name, function) in program.functions() {
        let inherited = previous.is_some_and(|old| old.functions().contains_key(name));
        for input in function.inputs() {
            if let ValueType::Constant(pt) | ValueType::Public(pt) | ValueType::Private(pt) = input.value_type() {
                check(pt, inherited)?;
            }
        }
        for output in function.outputs() {
            if let ValueType::Constant(pt) | ValueType::Public(pt) | ValueType::Private(pt) = output.value_type() {
                check(pt, inherited)?;
            }
        }
        if let Some(finalize) = function.finalize_logic() {
            for input in finalize.inputs() {
                if let FinalizeType::Plaintext(pt) = input.finalize_type() {
                    check(pt, inherited)?;
                }
            }
        }
    }

    // Check view inputs and outputs.
    for (name, view) in program.views() {
        let inherited = previous.is_some_and(|old| old.views().contains_key(name));
        for input in view.inputs() {
            if let FinalizeType::Plaintext(pt) = input.finalize_type() {
                check(pt, inherited)?;
            }
        }
        for output in view.outputs() {
            if let FinalizeType::Plaintext(pt) = output.finalize_type() {
                check(pt, inherited)?;
            }
        }
    }

    // Check each record entry.
    for (name, record) in program.records() {
        let inherited = previous.is_some_and(|old| old.records().contains_key(name));
        for (_, entry) in record.entries() {
            match entry {
                EntryType::Constant(pt) | EntryType::Public(pt) | EntryType::Private(pt) => check(pt, inherited)?,
            }
        }
    }

    // Check each mapping key and value.
    for (name, mapping) in program.mappings() {
        let inherited = previous.is_some_and(|old| old.mappings().contains_key(name));
        check(mapping.key().plaintext_type(), inherited)?;
        check(mapping.value().plaintext_type(), inherited)?;
    }

    // Check closure inputs and outputs.
    for (name, closure) in program.closures() {
        let inherited = previous.is_some_and(|old| old.closures().contains_key(name));
        for input in closure.inputs() {
            if let RegisterType::Plaintext(pt) = input.register_type() {
                check(pt, inherited)?;
            }
        }
        for output in closure.outputs() {
            if let RegisterType::Plaintext(pt) = output.register_type() {
                check(pt, inherited)?;
            }
        }
    }

    for (name, struct_) in program.structs() {
        let inherited = previous.is_some_and(|old| old.structs().contains_key(name));
        for (_, pt) in struct_.members() {
            stack.check_plaintext_type_size(pt, max_bits, &mut memoized)?;
            if identities && !inherited {
                stack.check_public_encoding(pt, true, &mut encoded)?;
            }
        }
    }

    Ok(())
}
