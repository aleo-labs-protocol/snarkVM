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

use crate::{Assignments, CallStack, CheckDeploymentSettings, Process, Stack};
use circuit::{Assignment, network::AleoV0};
use console::{
    account::{Address, PrivateKey},
    network::{MainnetV0, prelude::*},
    program::{Identifier, Request, Value},
    types::Field,
};
use snarkvm_synthesizer_program::StackTrait;

use std::sync::OnceLock;

pub type CurrentNetwork = MainnetV0;
pub type CurrentAleo = AleoV0;

/// The circuit counts and limits on this thread.
pub type CircuitSnapshot = ((u64, u64, u64, u64, (u64, u64, u64)), Option<u64>, Option<u64>, Option<(u64, u64, u64)>);

/// Returns the circuit counts and limits on this thread.
pub fn circuit_snapshot() -> CircuitSnapshot {
    use circuit::Environment as _;

    (
        CurrentAleo::count(),
        CurrentAleo::get_variable_limit(),
        CurrentAleo::get_constraint_limit(),
        CurrentAleo::get_non_zero_limit(),
    )
}

/// Leaves a caller part way through its own synthesis on this thread, and returns its snapshot.
pub fn start_callers_synthesis() -> CircuitSnapshot {
    use circuit::{Environment as _, Inject as _};

    let a = circuit::Field::<CurrentAleo>::new(circuit::Mode::Private, console::types::Field::from_u64(3));
    CurrentAleo::assert_eq(&a, &a).unwrap();
    CurrentAleo::set_variable_limit(Some(1 << 30));
    CurrentAleo::set_constraint_limit(Some(1 << 31));
    CurrentAleo::set_non_zero_limit(Some((1 << 32, 1 << 33, 1 << 34)));
    circuit_snapshot()
}

/// Returns a process loaded once and shared by every later caller in the same test process.
/// Only use it where the test never mutates the process, e.g. via `add_program` or `execute`.
pub fn shared_process() -> &'static Process<CurrentNetwork> {
    static PROCESS: OnceLock<Process<CurrentNetwork>> = OnceLock::new();
    PROCESS.get_or_init(|| Process::load().unwrap())
}

/// Returns a `CheckDeployment` call stack for one root call to `function_name`, and its assignments.
pub fn check_deployment_call_stack<N: Network>(
    stack: &Stack<N>,
    function_name: Identifier<N>,
    settings: CheckDeploymentSettings,
) -> (CallStack<N>, Assignments<N>) {
    // Retrieve the input types.
    let input_types = stack.program().get_function(&function_name).unwrap().input_types();
    // Compute the root request from placeholders, as in deployment verification.
    let request = Request::placeholder(
        Address::zero(),
        *stack.program_id(),
        function_name,
        stack.placeholder_inputs(&input_types).unwrap(),
        &input_types,
        false,
    )
    .unwrap();
    let private_key = PrivateKey::try_from(Field::zero()).unwrap();
    let assignments = Assignments::<N>::default();
    (CallStack::CheckDeployment(vec![request], private_key, assignments.clone(), settings), assignments)
}

/// Synthesizes the `CheckDeployment` circuit of `function_name`, and returns its assignment.
pub fn check_deployment_assignment<N: Network, A: circuit::Aleo<Network = N>>(
    stack: &Stack<N>,
    function_name: Identifier<N>,
) -> Assignment<N::Field> {
    let settings = CheckDeploymentSettings { limits_hold_after_calls: true, ..Default::default() };
    let (call_stack, assignments) = check_deployment_call_stack(stack, function_name, settings);
    stack.execute_function::<A, _>(call_stack, None, None, &mut TestRng::default()).unwrap();
    assignments.write().pop().unwrap().0
}

/// Executes `function_name` on the given inputs in `PackageRun` mode, and returns the assignment of its circuit.
pub fn execution_assignment<N: Network, A: circuit::Aleo<Network = N>>(
    stack: &Stack<N>,
    private_key: &PrivateKey<N>,
    function_name: Identifier<N>,
    inputs: &[Value<N>],
    rng: &mut TestRng,
) -> Result<Assignment<N::Field>> {
    // Retrieve the input types.
    let input_types = stack.program().get_function(&function_name)?.input_types();
    // Retrieve the program checksum, if the program has a constructor.
    let program_checksum = match stack.program().contains_constructor() {
        true => Some(stack.program_checksum_as_field()?),
        false => None,
    };
    let request = Request::sign(
        private_key,
        *stack.program_id(),
        function_name,
        inputs.iter(),
        &input_types,
        None,
        true,
        program_checksum,
        false,
        rng,
    )?;
    let assignments = Assignments::<N>::default();
    let call_stack = CallStack::PackageRun(vec![request], *private_key, assignments.clone());
    stack.execute_function::<A, _>(call_stack, None, None, rng)?;
    // The root call finishes last.
    let (assignment, _) = assignments.write().pop().ok_or_else(|| anyhow!("Missing the assignment"))?;
    Ok(assignment)
}
