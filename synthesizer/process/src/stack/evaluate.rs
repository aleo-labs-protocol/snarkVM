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
use snarkvm_synthesizer_error::*;
use snarkvm_utilities::try_vm_runtime;

use std::sync::OnceLock;

impl<N: Network> Stack<N> {
    /// Evaluates a program closure on the given inputs.
    ///
    /// # Errors
    /// This method will halt if the given inputs are not the same length as the input statements.
    pub fn evaluate_closure<A: circuit::Aleo<Network = N>>(
        &self,
        closure: &Closure<N>,
        inputs: &[Value<N>],
        call_stack: CallStack<N>,
        signer: Address<N>,
        caller: Address<N>,
        tvk: Field<N>,
    ) -> Result<Vec<Value<N>>, StackEvalError> {
        let timer = timing_span!("Stack::evaluate_closure").entered();

        // Ensure the number of inputs matches the number of input statements.
        if closure.inputs().len() != inputs.len() {
            return Err(anyhow!("Expected {} inputs, found {}", closure.inputs().len(), inputs.len()).into());
        }

        // Initialize the registers.
        let mut registers =
            Registers::<N, A>::new(call_stack.clone(), self.get_register_types(closure.name())?.clone());
        // Set the transition signer.
        registers.set_signer(signer);
        // Set the transition caller.
        registers.set_caller(caller);
        // Set the transition view key.
        registers.set_tvk(tvk);
        timing_event!("Initialize the registers");

        // Store the inputs.
        closure.inputs().iter().map(|i| i.register()).zip_eq(inputs).try_for_each(|(register, input)| {
            // Assign the input value to the register.
            registers.store(self, register, input.clone())
        })?;
        timing_event!("Store the inputs");

        // Evaluate the instructions.
        for (ix, instruction) in closure.instructions().iter().enumerate() {
            // If the evaluation fails, bail and return the error.
            if let Err(error) = instruction.evaluate(self, &mut registers) {
                return Err(IndexedInstructionError::new(ix, format!("{instruction}"), error.into()).into());
            }
        }
        timing_event!("Evaluate the instructions");

        // Load the outputs.
        let outputs = closure
            .outputs()
            .iter()
            .map(|output| -> Result<_> {
                match output.operand() {
                    // If the operand is a literal, use the literal directly.
                    Operand::Literal(literal) => Ok(Value::Plaintext(Plaintext::from(literal))),
                    // If the operand is a register, retrieve the stack value from the register.
                    Operand::Register(register) => registers.load(self, &Operand::Register(register.clone())),
                    // If the operand is the program ID, convert the program ID into an address.
                    Operand::ProgramID(program_id) => {
                        Ok(Value::Plaintext(Plaintext::from(Literal::from(program_id.to_address()?))))
                    }
                    // If the operand is the signer, retrieve the signer from the registers.
                    Operand::Signer => Ok(Value::Plaintext(Plaintext::from(Literal::Address(
                        console::account::Identity::Old(registers.signer()?),
                    )))),
                    // If the operand is the caller, retrieve the caller from the registers.
                    Operand::Caller => Ok(Value::Plaintext(Plaintext::from(Literal::Address(
                        console::account::Identity::Old(registers.caller()?),
                    )))),
                    // If the operand is the generator, retrieve the Aleo generator.
                    Operand::AleoGenerator => N::g_powers()
                        .first()
                        .map(|element| Value::Plaintext(Plaintext::from(Literal::Group(*element))))
                        .ok_or_else(|| anyhow!("Failed to retrieve the Aleo generator.")),
                    // If the operand is the generator powers, retrieve the generator powers or the indexed group.
                    Operand::AleoGeneratorPowers(index) => match index {
                        None => Ok(Value::Plaintext(Plaintext::Array(
                            N::g_powers().iter().map(|element| Plaintext::from(Literal::Group(*element))).collect(),
                            OnceLock::new(),
                        ))),
                        Some(index) => N::g_powers()
                            .get(**index as usize)
                            .map(|element| Value::Plaintext(Plaintext::from(Literal::Group(*element))))
                            .ok_or_else(|| anyhow!("Index {index} out of bounds for Aleo generator")),
                    },
                    // If the operand is the block height, throw an error.
                    Operand::BlockHeight => bail!("Cannot retrieve the block height from a closure scope."),
                    // If the operand is the block timestamp, throw an error.
                    Operand::BlockTimestamp => bail!("Cannot retrieve the block timestamp from a closure scope."),
                    // If the operand is the network id, throw an error.
                    Operand::NetworkID => bail!("Cannot retrieve the network ID from a closure scope."),
                    // If the operand is the program checksum, throw an error.
                    Operand::Checksum(_) => bail!("Cannot retrieve the program checksum from a closure scope."),
                    // If the operand is the program edition, throw an error.
                    Operand::Edition(_) => bail!("Cannot retrieve the edition from a closure scope."),
                    // If the operand is the program owner, throw an error.
                    Operand::ProgramOwner(_) => bail!("Cannot retrieve the program owner from a closure scope."),
                    // If the operand is the component checksum, throw an error.
                    Operand::ComponentChecksum(..) => {
                        bail!("Cannot retrieve the component checksum from a closure scope.")
                    }
                }
            })
            .map(|res| res.map_err(StackEvalError::from))
            .collect();
        timing_event!("Load the outputs");

        drop(timer);
        outputs
    }

    /// Evaluates the body of the function `function_name` for a call by `signer` that no request
    /// authorizes and no proof covers, and returns the future that the body creates for its finalize
    /// scope. The caller of this method is responsible for the authorization of `signer`.
    ///
    /// `inputs` holds the inputs of the function in order, each public. The call is a root call:
    /// `self.signer` and `self.caller` are `signer`. The registers hold no transition view key, so an
    /// instruction that reads it fails.
    ///
    /// This refuses a function that cannot run this way: one with an input or an output that is not
    /// public (its future aside), with a `call` or a `call.dynamic` instruction, without a finalize
    /// scope, or without exactly one `async` instruction.
    ///
    /// An error is either such a refusal, inputs that do not match the inputs of the function in
    /// number, order or type, or an instruction that fails or halts, such as an assertion or an overflow.
    pub fn evaluate_function_without_request<A: circuit::Aleo<Network = N>>(
        &self,
        function_name: &Identifier<N>,
        signer: Plaintext<N>,
        inputs: &[Plaintext<N>],
    ) -> Result<Future<N>, StackEvalError> {
        let timer = timing_span!("Stack::evaluate_function_without_request").entered();

        let program_id = self.program.id();
        let function = self.get_function_ref(function_name)?;

        // Ensure the function has a finalize scope: the effect of a call without a transition is its finalize.
        if function.finalize_logic().is_none() {
            return Err(anyhow!("Function '{program_id}/{function_name}' has no finalize scope").into());
        }
        // Ensure the inputs are public and match the input types, in number, order and type.
        let input_types = function.input_types();
        if input_types.len() != inputs.len() {
            return Err(anyhow!(
                "Function '{program_id}/{function_name}' expects {} inputs, but {} were provided.",
                input_types.len(),
                inputs.len()
            )
            .into());
        }
        for (index, (input, input_type)) in inputs.iter().zip_eq(&input_types).enumerate() {
            let ValueType::Public(plaintext_type) = input_type else {
                return Err(anyhow!(
                    "Function '{program_id}/{function_name}' takes input {index} as '{input_type}', which is not public"
                )
                .into());
            };
            self.matches_plaintext(input, plaintext_type).map_err(|error| {
                anyhow!("Function '{program_id}/{function_name}' expects input {index} as '{input_type}': {error}")
            })?;
        }
        // Ensure each output is public, or is the future of the function.
        if let Some(output_type) = function
            .output_types()
            .into_iter()
            .find(|output_type| !matches!(output_type, ValueType::Public(_) | ValueType::Future(_)))
        {
            return Err(anyhow!(
                "Function '{program_id}/{function_name}' has the output '{output_type}', which is not public"
            )
            .into());
        }
        // Ensure the body calls no function, and creates exactly one future.
        let mut futures = Vec::with_capacity(1);
        for instruction in function.instructions() {
            match instruction {
                Instruction::Call(_) | Instruction::CallDynamic(_) => {
                    return Err(anyhow!("Function '{program_id}/{function_name}' calls another function").into());
                }
                Instruction::Async(async_) => futures.extend(async_.destinations()),
                _ => (),
            }
        }
        let [future] = futures.as_slice() else {
            return Err(anyhow!(
                "Function '{program_id}/{function_name}' has {} 'async' instructions, and must have one",
                futures.len()
            )
            .into());
        };
        timing_event!("Check the function and the inputs");

        // Initialize the registers. No instruction of a function without a call reads the call stack.
        let call_stack = CallStack::Evaluate(Authorization::try_from((vec![], vec![]))?);
        let mut registers = Registers::<N, A>::new(call_stack, self.get_register_types(function.name())?.clone());
        self.matches_plaintext(&signer, &PlaintextType::Literal(console::program::LiteralType::Address))?;
        registers.public_signer = Some(signer);

        // Store the inputs.
        function
            .inputs()
            .iter()
            .map(|i| i.register())
            .zip_eq(inputs)
            .try_for_each(|(register, input)| registers.store(self, register, Value::Plaintext(input.clone())))?;

        // Evaluate the instructions. A console operation halts by panicking, for example on an overflow. No
        // request was checked against a circuit here, so a halt is an error of the call, as a failed instruction is.
        for (ix, instruction) in function.instructions().iter().enumerate() {
            match try_vm_runtime(|| instruction.evaluate(self, &mut registers)) {
                Ok(Ok(())) => (),
                Ok(Err(error)) => {
                    return Err(IndexedInstructionError::new(ix, format!("{instruction}"), error.into()).into());
                }
                Err(_) => return Err(anyhow!("Instruction ({instruction}) at index {ix} halted").into()),
            }
        }
        timing_event!("Evaluate the instructions");

        // Load the future that the `async` instruction stored.
        let result = match registers.load(self, &Operand::Register(future.clone()))? {
            Value::Future(future) => Ok(future),
            _ => Err(anyhow!("Function '{program_id}/{function_name}' did not create a future").into()),
        };
        drop(timer);
        result
    }

    /// Evaluates a program function on the given inputs.
    ///
    /// # Errors
    /// This method will halt if the given inputs are not the same length as the input statements.
    pub fn evaluate_function<A: circuit::Aleo<Network = N>, R: CryptoRng + Rng>(
        &self,
        mut call_stack: CallStack<N>,
        caller: Option<ProgramID<N>>,
        root_tvk: Option<Field<N>>,
        rng: &mut R,
    ) -> Result<Response<N>, StackEvalError> {
        let timer = timing_span!("Stack::evaluate_function").entered();

        // Retrieve the next request, based on the call stack mode.
        let (request, call_stack) =
            match &mut call_stack {
                CallStack::Authorize(..) => (call_stack.pop()?, call_stack),
                CallStack::AuthorizeMocked(..) => (call_stack.pop()?, call_stack),
                CallStack::AuthorizeRequests(requests, current_index, _) => {
                    let request = requests.get(*current_index.read()).ok_or_else(|| anyhow!("Attempted to recover request at index {}, but the AuthorizeRequests call stack only contains {} request(s)", *current_index.read(), requests.len()))?;
                    (request.clone(), call_stack)
                }
                CallStack::Evaluate(authorization) => (authorization.next()?, call_stack),
                // If the evaluation is performed in the `Execute` mode, create a new `Evaluate` mode.
                // This is done to ensure that evaluation during execution is performed consistently.
                CallStack::Execute(authorization, _, _) => {
                    // Note: We need to replicate the authorization, so that 'execute' can call 'authorization.next()?'.
                    // This way, the authorization remains unmodified in this 'evaluate' scope.
                    let authorization = authorization.replicate();
                    let request = authorization.next()?;
                    let call_stack = CallStack::Evaluate(authorization);
                    (request, call_stack)
                }
                _ => return Err(anyhow!(
                    "Illegal operation: call stack must be `Authorize`, `Evaluate`, `Execute` or `AuthorizeMocked` or `AuthorizeRequests` in `evaluate_function`."
                )
                .into()),
            };
        timing_event!("Retrieve the next request");

        // Ensure the network ID matches.
        if **request.network_id() != N::ID {
            return Err(anyhow!("Network ID mismatch. Expected {}, but found {}", N::ID, request.network_id()).into());
        }

        // Retrieve the function, inputs, and transition view key.
        let function = self.get_function(request.function_name())?;
        let inputs = request.inputs();
        let signer = *request.signer();
        let (is_root, caller) = match caller {
            // If a caller is provided, then this is an evaluation of a child function.
            Some(caller) => (false, caller.to_address()?),
            // If no caller is provided, then this is an evaluation of a top-level function.
            None => (true, signer),
        };
        let tvk = *request.tvk();
        // Retrieve the program checksum, if the program has a constructor.
        let program_checksum = match self.program().contains_constructor() {
            true => Some(self.program_checksum_as_field()?),
            false => None,
        };

        // Ensure the number of inputs matches.
        if function.inputs().len() != inputs.len() {
            return Err(anyhow!(
                "Function '{}' in the program '{}' expects {} inputs, but {} were provided.",
                function.name(),
                self.program.id(),
                function.inputs().len(),
                inputs.len()
            )
            .into());
        }
        timing_event!("Perform input checks");

        // Ensure the request is well-formed (unless it has been mocked).
        if !matches!(call_stack, CallStack::AuthorizeMocked(..))
            && !request.verify(&function.input_types(), is_root, program_checksum)
        {
            return Err(anyhow!("[Evaluate] Request is invalid").into());
        }
        timing_event!("Verify the request");

        // In AuthorizeMocked mode, capture the index of the request currently being evaluated,
        // which is necessary to populate the record-tracking machinery. Note the same value is
        // used below when processing the outputs.
        let current_request_index = match &call_stack {
            CallStack::AuthorizeMocked(_, _, authorization, _, _) => authorization.len() - 1,
            _ => 0,
        };

        // In AuthorizeMocked mode, detect whether any input static, external or dynamic records
        // have been minted by other requests in the transaction and track them.
        if let CallStack::AuthorizeMocked(_, _, _, _, input_records) = &call_stack {
            let mut input_records = input_records.write();

            for (input_index, input) in inputs.iter().enumerate() {
                match input {
                    Value::Record(record) => {
                        input_records
                            .entry(record.nonce().to_x_coordinate())
                            .or_default()
                            .push((current_request_index, input_index));
                    }
                    Value::DynamicRecord(dynamic_record) => {
                        input_records
                            .entry(dynamic_record.nonce().to_x_coordinate())
                            .or_default()
                            .push((current_request_index, input_index));
                    }
                    _ => {}
                }
            }
        }

        // Initialize the registers.
        let mut registers = Registers::<N, A>::new(call_stack, self.get_register_types(function.name())?.clone());
        // Set the transition signer.
        registers.set_signer(signer);
        // Set the transition caller.
        registers.set_caller(caller);
        // Set the transition view key.
        registers.set_tvk(tvk);
        // Set the root tvk.
        if let Some(root_tvk) = root_tvk {
            registers.set_root_tvk(root_tvk);
        } else {
            registers.set_root_tvk(tvk);
        }
        timing_event!("Initialize the registers");

        // Store the inputs.
        function.inputs().iter().map(|i| i.register()).zip_eq(inputs).try_for_each(|(register, input)| {
            // Assign the input value to the register.
            registers.store(self, register, input.clone())
        })?;
        timing_event!("Store the inputs");

        // Evaluate the instructions.
        // Note: We handle the `call` instruction separately, as it requires special handling.
        for (ix, instruction) in function.instructions().iter().enumerate() {
            // Evaluate the instruction.
            let result = match instruction {
                // If the instruction is a `call` instruction, we need to handle it separately.
                Instruction::Call(call) => CallTrait::evaluate(call, self, &mut registers, rng)
                    .map_err(|e| InstructionEvalError::Call(Box::new(e))),
                // If the instruction is a `call.dynamic` instruction, we need to handle it separately.
                Instruction::CallDynamic(call_dynamic) => CallTrait::evaluate(call_dynamic, self, &mut registers, rng)
                    .map_err(|e| InstructionEvalError::Call(Box::new(e))),
                // Otherwise, evaluate the instruction normally.
                _ => instruction.evaluate(self, &mut registers).map_err(Into::into),
            };
            // If the evaluation fails, bail and return the error.
            if let Err(error) = result {
                return Err(IndexedInstructionError::new(ix, format!("{instruction}"), error).into());
            }
        }
        timing_event!("Evaluate the instructions");

        // Retrieve the output operands.
        let output_operands = &function.outputs().iter().map(|output| output.operand()).collect::<Vec<_>>();
        timing_event!("Retrieve the output operands");

        // Load the outputs.
        let outputs = output_operands
            .iter()
            .map(|operand| {
                match operand {
                    // If the operand is a literal, use the literal directly.
                    Operand::Literal(literal) => Ok(Value::Plaintext(Plaintext::from(literal))),
                    // If the operand is a register, retrieve the stack value from the register.
                    Operand::Register(register) => registers.load(self, &Operand::Register(register.clone())),
                    // If the operand is the program ID, convert the program ID into an address.
                    Operand::ProgramID(program_id) => {
                        Ok(Value::Plaintext(Plaintext::from(Literal::from(program_id.to_address()?))))
                    }
                    // If the operand is the signer, retrieve the signer from the registers.
                    Operand::Signer => Ok(Value::Plaintext(Plaintext::from(Literal::Address(
                        console::account::Identity::Old(registers.signer()?),
                    )))),
                    // If the operand is the caller, retrieve the caller from the registers.
                    Operand::Caller => Ok(Value::Plaintext(Plaintext::from(Literal::Address(
                        console::account::Identity::Old(registers.caller()?),
                    )))),
                    // If the operand is the generator, retrieve the Aleo generator.
                    Operand::AleoGenerator => N::g_powers()
                        .first()
                        .map(|element| Value::Plaintext(Plaintext::from(Literal::Group(*element))))
                        .ok_or_else(|| anyhow!("Failed to retrieve the Aleo generator.")),
                    // If the operand is the generator powers, retrieve the generator powers or the indexed group.
                    Operand::AleoGeneratorPowers(index) => match index {
                        None => Ok(Value::Plaintext(Plaintext::Array(
                            N::g_powers().iter().map(|element| Plaintext::from(Literal::Group(*element))).collect(),
                            OnceLock::new(),
                        ))),
                        Some(index) => N::g_powers()
                            .get(**index as usize)
                            .map(|element| Value::Plaintext(Plaintext::from(Literal::Group(*element))))
                            .ok_or_else(|| anyhow!("Index {index} out of bounds for Aleo generator")),
                    },
                    // If the operand is the block height, throw an error.
                    Operand::BlockHeight => bail!("Cannot retrieve the block height from a function scope."),
                    // If the operand is the block timestamp, throw an error.
                    Operand::BlockTimestamp => bail!("Cannot retrieve the block timestamp from a function scope."),
                    // If the operand is the network id, throw an error.
                    Operand::NetworkID => bail!("Cannot retrieve the network ID from a function scope."),
                    // If the operand is the program checksum, throw an error.
                    Operand::Checksum(_) => bail!("Cannot retrieve the program checksum from a function scope."),
                    // If the operand is the program edition, throw an error.
                    Operand::Edition(_) => bail!("Cannot retrieve the edition from a function scope."),
                    // If the operand is the program owner, throw an error.
                    Operand::ProgramOwner(_) => bail!("Cannot retrieve the program owner from a function scope."),
                    // If the operand is the component checksum, throw an error.
                    Operand::ComponentChecksum(..) => {
                        bail!("Cannot retrieve the component checksum from a function scope.")
                    }
                }
            })
            .collect::<Result<Vec<_>>>()?;
        timing_event!("Load the outputs");

        // In AuthorizeMocked mode, track the minting of static records.
        if let CallStack::AuthorizeMocked(_, _, _, minted_static_records, _) = &mut registers.call_stack_ref() {
            let mut minted_static_records = minted_static_records.write();

            for ((output, output_type), operand) in outputs.iter().zip(&function.output_types()).zip(output_operands) {
                // The output type is needed to distinguish static Records from ExternalRecords
                // (which also appear as Value::Record at this point)
                if let Value::Record(record) = output
                    && let ValueType::Record(_) = output_type
                    && let Operand::Register(register) = operand
                {
                    // Insert into the minted-record tracker, returning an error if the nonce is
                    // already present (two static records which the same nonce cannot be minted.)
                    if minted_static_records
                        .insert(record.nonce().to_x_coordinate(), (current_request_index, register.locator()))
                        .is_some()
                    {
                        return Err(anyhow!("Duplicate output-record nonce found in CallStack::AuthorizeMocked. Ensure the program is correct and rerun with a different RNG state.").into());
                    }
                }
            }
        }

        // Map the output operands to registers.
        let output_registers = output_operands
            .iter()
            .map(|operand| match operand {
                Operand::Register(register) => Some(register.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        timing_event!("Loaded the output registers");

        // Compute the response.
        let response = Response::new(
            request.signer(),
            request.network_id(),
            self.program.id(),
            function.name(),
            request.inputs().len(),
            request.tvk(),
            request.tcm(),
            outputs,
            &function.output_types(),
            &output_registers,
        )?;
        drop(timer);

        // If the circuit is in `Authorize`, `AuthorizeMocked` or `AuthorizeRequests` mode, then save the transition.
        if let CallStack::Authorize(_, _, authorization) | CallStack::AuthorizeRequests(_, _, authorization) =
            registers.call_stack_ref()
        {
            // Construct the transition.
            let transition = Transition::from(&request, &response, &function.output_types(), &output_registers)?;
            // Add the transition to the authorization.
            authorization.insert_transition(transition)?;
            timing_event!("Save the transition");
        }
        if let CallStack::AuthorizeMocked(_, _, authorization, _, _) = registers.call_stack_ref() {
            // Construct the transition without checking correctness of input IDs.
            let transition =
                Transition::from_unchecked(&request, &response, &function.output_types(), &output_registers)?;
            // Add the transition to the authorization.
            authorization.insert_transition(transition)?;
            timing_event!("Save the mocked transition");
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::account::PrivateKey;

    type CurrentNetwork = console::network::MainnetV0;
    type CurrentAleo = circuit::network::AleoV0;

    /// A program whose functions are each of one kind that `Stack::evaluate_function_without_request` accepts
    /// or refuses.
    const PROGRAM: &str = r"
program evaluate_without_request.aleo;

record token:
    owner as address.private;
    amount as u64.private;

closure twice:
    input r0 as u64;
    add r0 r0 into r1;
    output r1 as u64;

function accepted:
    input r0 as address.public;
    input r1 as u64.public;
    assert.neq self.signer r0;
    gte r1 10u64 into r2;
    assert.eq r2 true;
    add r1 1u64 into r3;
    async accepted self.signer self.caller r0 r3 into r4;
    output r3 as u64.public;
    output r4 as evaluate_without_request.aleo/accepted.future;
finalize accepted:
    input r0 as address.public;
    input r1 as address.public;
    input r2 as address.public;
    input r3 as u64.public;
    assert.eq r0 r1;

function private_input:
    input r0 as u64.private;
    async private_input r0 into r1;
    output r1 as evaluate_without_request.aleo/private_input.future;
finalize private_input:
    input r0 as u64.public;
    assert.eq r0 r0;

function record_input:
    input r0 as token.record;
    async record_input r0.amount into r1;
    output r1 as evaluate_without_request.aleo/record_input.future;
finalize record_input:
    input r0 as u64.public;
    assert.eq r0 r0;

function record_output:
    input r0 as u64.public;
    cast self.signer r0 into r1 as token.record;
    async record_output r0 into r2;
    output r1 as token.record;
    output r2 as evaluate_without_request.aleo/record_output.future;
finalize record_output:
    input r0 as u64.public;
    assert.eq r0 r0;

function private_output:
    input r0 as u64.public;
    async private_output r0 into r1;
    output r0 as u64.private;
    output r1 as evaluate_without_request.aleo/private_output.future;
finalize private_output:
    input r0 as u64.public;
    assert.eq r0 r0;

function with_closure_call:
    input r0 as u64.public;
    call twice r0 into r1;
    async with_closure_call r1 into r2;
    output r2 as evaluate_without_request.aleo/with_closure_call.future;
finalize with_closure_call:
    input r0 as u64.public;
    assert.eq r0 r0;

function without_finalize:
    input r0 as u64.public;
    add r0 r0 into r1;
    output r1 as u64.public;
";

    /// A program with a function that calls a function of another program.
    const CALLER_PROGRAM: &str = r"
import credits.aleo;

program evaluate_with_call.aleo;

function with_call:
    input r0 as address.public;
    input r1 as u64.public;
    call credits.aleo/transfer_public r0 r1 into r2;
    async with_call r2 into r3;
    output r3 as evaluate_with_call.aleo/with_call.future;
finalize with_call:
    input r0 as credits.aleo/transfer_public.future;
    await r0;
";

    fn u64_input(value: u64) -> Plaintext<CurrentNetwork> {
        Plaintext::from(Literal::U64(console::types::U64::new(value)))
    }

    fn address_input(address: Address<CurrentNetwork>) -> Plaintext<CurrentNetwork> {
        Plaintext::from(Literal::from(address))
    }

    #[test]
    fn test_evaluate_function_without_request() {
        let rng = &mut TestRng::default();
        let process = Process::<CurrentNetwork>::load().unwrap();
        let program = Program::<CurrentNetwork>::from_str(PROGRAM).unwrap();
        let caller_program = Program::<CurrentNetwork>::from_str(CALLER_PROGRAM).unwrap();
        process.lock().add_program(&program).unwrap();
        process.lock().add_program(&caller_program).unwrap();
        let stack = process.get_stack(program.id()).unwrap();

        let signer = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        let other = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        let evaluate = |stack: &Stack<CurrentNetwork>, function: &str, inputs: &[Plaintext<CurrentNetwork>]| {
            let function_name = Identifier::from_str(function).unwrap();
            stack
                .evaluate_function_without_request::<CurrentAleo>(
                    &function_name,
                    Plaintext::from(Literal::from(signer)),
                    inputs,
                )
                .map_err(|error| error.to_string())
        };
        let refuse =
            |stack: &Stack<CurrentNetwork>, function: &str, inputs: &[Plaintext<CurrentNetwork>], why: &str| {
                let error = evaluate(stack, function, inputs).unwrap_err();
                assert!(error.contains(why), "'{function}' was refused with: {error}");
            };

        // The body runs: `self.signer` and `self.caller` are the signer, and the future holds the operands of
        // the `async` instruction. A public output besides the future is allowed.
        let future = evaluate(&stack, "accepted", &[address_input(other), u64_input(10)]).unwrap();
        assert_eq!(future.program_id(), program.id());
        assert_eq!(future.function_name().to_string(), "accepted");
        let expected = [address_input(signer), address_input(signer), address_input(other), u64_input(11)];
        let arguments: Vec<_> = future.arguments().iter().map(Value::from).collect();
        assert_eq!(arguments, expected.map(Value::Plaintext));

        // An instruction of the body fails or halts: an assertion, and an addition that overflows.
        refuse(&stack, "accepted", &[address_input(signer), u64_input(10)], "assert.neq self.signer r0");
        refuse(&stack, "accepted", &[address_input(other), u64_input(9)], "assert.eq r2 true");
        refuse(&stack, "accepted", &[address_input(other), u64_input(u64::MAX)], "add r1 1u64 into r3");

        // The inputs do not match the inputs of the function in number, order or type.
        let two_inputs = "expects 2 inputs";
        refuse(&stack, "accepted", &[], two_inputs);
        refuse(&stack, "accepted", &[address_input(other)], two_inputs);
        refuse(&stack, "accepted", &[address_input(other), u64_input(10), u64_input(10)], two_inputs);
        refuse(&stack, "accepted", &[u64_input(10), address_input(other)], "expects input 0 as 'address.public'");
        refuse(&stack, "accepted", &[address_input(other), address_input(other)], "expects input 1 as 'u64.public'");
        let other_type = Plaintext::from(Literal::U32(console::types::U32::new(10)));
        refuse(&stack, "accepted", &[address_input(other), other_type], "expects input 1 as 'u64.public'");
        let array = Plaintext::from_str("[10u64, 10u64]").unwrap();
        refuse(&stack, "accepted", &[address_input(other), array], "expects input 1 as 'u64.public'");

        // A function that this path cannot run.
        let input = [u64_input(1)];
        refuse(&stack, "private_input", &input, "takes input 0 as 'u64.private', which is not public");
        refuse(&stack, "record_input", &input, "takes input 0 as 'token.record', which is not public");
        refuse(&stack, "record_output", &input, "has the output 'token.record', which is not public");
        refuse(&stack, "private_output", &input, "has the output 'u64.private', which is not public");
        refuse(&stack, "with_closure_call", &input, "calls another function");
        refuse(&stack, "without_finalize", &input, "has no finalize scope");
        let caller_stack = process.get_stack(caller_program.id()).unwrap();
        refuse(&caller_stack, "with_call", &[address_input(other), u64_input(1)], "calls another function");
        // A function that the program does not hold.
        assert!(evaluate(&stack, "missing", &input).is_err());
    }
}
