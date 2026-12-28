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
use console::program::{FinalizeType, ValueType};

use std::{borrow::Cow, sync::OnceLock};

/// A value that an operand loads from the registers.
enum Loaded<'a, N: Network> {
    /// The value of a register.
    Register(&'a Value<N>),
    /// A plaintext inside the value of a register.
    Member(&'a Plaintext<N>),
    /// A value that the registers do not hold.
    Owned(Value<N>),
}

impl<N: Network> Loaded<'_, N> {
    /// Returns the loaded value, if it is a plaintext.
    fn as_plaintext(&self) -> Option<&Plaintext<N>> {
        match self {
            Self::Member(plaintext) => Some(plaintext),
            Self::Register(Value::Plaintext(plaintext)) | Self::Owned(Value::Plaintext(plaintext)) => Some(plaintext),
            Self::Register(..) | Self::Owned(..) => None,
        }
    }

    /// Returns the loaded value, unless it is a plaintext inside the value of a register.
    fn as_value(&self) -> Option<&Value<N>> {
        match self {
            Self::Register(value) => Some(value),
            Self::Owned(value) => Some(value),
            Self::Member(..) => None,
        }
    }
}

impl<N: Network> Display for Loaded<'_, N> {
    /// Prints the loaded value as `Value` prints it.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Self::Register(value) => Display::fmt(value, f),
            Self::Member(plaintext) => Display::fmt(plaintext, f),
            Self::Owned(value) => Display::fmt(value, f),
        }
    }
}

impl<N: Network> FinalizeRegisters<N> {
    /// Loads the value of a given operand from the registers, without copying what the registers hold.
    ///
    /// # Errors
    /// This method will halt if the register locator is not found.
    /// In the case of register accesses, this method will halt if the access is not found.
    fn load_borrowed<'a>(&'a self, stack: &impl StackTrait<N>, operand: &Operand<N>) -> Result<Loaded<'a, N>> {
        // Retrieve the register.
        let register = match operand {
            // If the operand is a literal, return the literal.
            Operand::Literal(literal) => {
                ensure!(
                    !literal.is_identity_literal() || N::identities_active(self.state.block_height()),
                    "Identity literals are inactive"
                );
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(literal))));
            }
            // If the operand is a register, load the value from the register.
            Operand::Register(register) => register,
            // If the operand is the program ID, load the program address.
            Operand::ProgramID(program_id) => {
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::from(program_id.to_address()?)))));
            }
            Operand::Signer | Operand::Caller => bail!("Caller and signer are unavailable in finalize"),
            // If the operand is the block height, load the block height.
            Operand::BlockHeight => {
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::U32(U32::new(
                    self.state.block_height(),
                ))))));
            }
            // If the operand is the block timestamp, load the block timestamp.
            Operand::BlockTimestamp => match self.state.block_timestamp() {
                Some(timestamp) => {
                    return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::I64(I64::new(timestamp))))));
                }
                None => bail!("The block timestamp is not available until ConsensusVersion::V12"),
            },
            // If the operand is the network ID, load the network ID.
            Operand::NetworkID => {
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::U16(U16::new(N::ID))))));
            }
            // If the operand is the Aleo generator, retrieve the Aleo generator.
            Operand::AleoGenerator => {
                return N::g_powers()
                    .first()
                    .map(|element| Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::Group(*element)))))
                    .ok_or_else(|| anyhow!("Failed to retrieve the Aleo generator."));
            }
            // If the operand is the generator powers, retrieve the generator powers or the indexed group.
            Operand::AleoGeneratorPowers(index) => match index {
                None => {
                    return Ok(Loaded::Owned(Value::Plaintext(Plaintext::Array(
                        N::g_powers().iter().map(|element| Plaintext::from(Literal::Group(*element))).collect(),
                        OnceLock::new(),
                    ))));
                }
                Some(index) => {
                    return N::g_powers()
                        .get(**index as usize)
                        .map(|element| Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::Group(*element)))))
                        .ok_or_else(|| anyhow!("Index {index} out of bounds for Aleo generator"));
                }
            },
            // If the operand is the checksum, load the checksum.
            Operand::Checksum(program_id) => {
                let checksum = match program_id {
                    Some(program_id) => *stack.get_external_stack(program_id)?.program_checksum(),
                    None => *stack.program_checksum(),
                };
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(checksum))));
            }
            // If the operand is the edition, load the edition.
            Operand::Edition(program_id) => {
                let edition = match program_id {
                    Some(program_id) => stack.get_external_stack(program_id)?.program_edition(),
                    None => stack.program_edition(),
                };
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::U16(edition)))));
            }
            // If the operand is the program owner, load the program address.
            Operand::ProgramOwner(program_id) => {
                // Get the program owner from the stack.
                let program_owner = match program_id {
                    Some(program_id) => *stack.get_external_stack(program_id)?.program_owner(),
                    None => *stack.program_owner(),
                };
                // Get the address, if it exists.
                let address = match program_owner {
                    Some(address) => address,
                    None => bail!("The program owner does not exist for the program '{}'.", stack.program_id()),
                };
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(Literal::from(address)))));
            }
            // If the operand is a component checksum, load the checksum of the named component.
            Operand::ComponentChecksum(program_id, name) => {
                let checksum = match program_id {
                    Some(program_id) => *stack.get_external_stack(program_id)?.component_checksum(name)?,
                    None => *stack.component_checksum(name)?,
                };
                return Ok(Loaded::Owned(Value::Plaintext(Plaintext::from(checksum))));
            }
        };

        // Retrieve the value.
        let value = self.registers.get(&register.locator()).ok_or_else(|| anyhow!("'{register}' does not exist"))?;

        // Retrieve the value for the given register or register access.
        let loaded = match register {
            // If the register is a locator, then borrow the value.
            Register::Locator(..) => Loaded::Register(value),
            // If the register is a register access, then borrow the plaintext that the access leads to.
            // Any other value that it leads to is a copy.
            Register::Access(_, path) => match value {
                Value::Plaintext(plaintext) => Loaded::Member(plaintext.find_ref(path)?),
                Value::Future(future) => match future.find_plaintext_ref(path)? {
                    Some(plaintext) => Loaded::Member(plaintext),
                    None => Loaded::Owned(future.find(path)?),
                },
                Value::Record(..) | Value::DynamicRecord(..) | Value::DynamicFuture(..) => {
                    Loaded::Owned(value.find(path)?)
                }
            },
        };

        // Retrieve the type of the register.
        match (self.finalize_types.get_type(stack, register), loaded.as_plaintext(), loaded.as_value()) {
            // Ensure the plaintext value matches the register type.
            (Ok(FinalizeType::Plaintext(plaintext_type)), Some(plaintext_value), _) => {
                stack.matches_plaintext(plaintext_value, &plaintext_type)?
            }
            // Ensure the future value matches the register type.
            (Ok(FinalizeType::Future(locator)), _, Some(Value::Future(future))) => {
                stack.matches_future(future, &locator)?
            }
            (Ok(FinalizeType::DynamicFuture), _, Some(Value::DynamicFuture(_))) => {}
            // Ensure the load is valid in a finalize context.
            (Ok(finalize_type), ..) => bail!(
                "Attempted to load a '{loaded}' value from a register '{register}' of type '{finalize_type}' in a finalize scope",
            ),
            // Ensure the register is defined.
            (Err(error), ..) => bail!("Register '{register}' is not a member of the function: {error}"),
        };

        Ok(loaded)
    }
}

impl<N: Network> RegistersTrait<N> for FinalizeRegisters<N> {
    /// Loads the value of a given operand from the registers.
    ///
    /// # Errors
    /// This method will halt if the register locator is not found.
    /// In the case of register accesses, this method will halt if the access is not found.
    fn load(&self, stack: &impl StackTrait<N>, operand: &Operand<N>) -> Result<Value<N>> {
        Ok(self.load_cow(stack, operand)?.into_owned())
    }

    /// Loads the value of a given operand from the registers, borrowing the value of a register.
    /// The value that a register access leads to is a copy.
    ///
    /// # Errors
    /// This method will halt if the register locator is not found.
    /// In the case of register accesses, this method will halt if the access is not found.
    fn load_cow<'a>(&'a self, stack: &impl StackTrait<N>, operand: &Operand<N>) -> Result<Cow<'a, Value<N>>> {
        match self.load_borrowed(stack, operand)? {
            Loaded::Register(value) => Ok(Cow::Borrowed(value)),
            Loaded::Member(plaintext) => Ok(Cow::Owned(Value::Plaintext(plaintext.clone()))),
            Loaded::Owned(value) => Ok(Cow::Owned(value)),
        }
    }

    /// Loads the plaintext of a given operand from the registers, borrowing the value of a register
    /// and the plaintext that a register access leads to.
    ///
    /// # Errors
    /// This method will halt if the given operand is not a plaintext.
    /// This method will halt if the register locator is not found.
    /// In the case of register accesses, this method will halt if the access is not found.
    fn load_plaintext_cow<'a>(
        &'a self,
        stack: &impl StackTrait<N>,
        operand: &Operand<N>,
    ) -> Result<Cow<'a, Plaintext<N>>> {
        match self.load_borrowed(stack, operand)? {
            Loaded::Register(Value::Plaintext(plaintext)) => Ok(Cow::Borrowed(plaintext)),
            Loaded::Member(plaintext) => Ok(Cow::Borrowed(plaintext)),
            Loaded::Owned(Value::Plaintext(plaintext)) => Ok(Cow::Owned(plaintext)),
            Loaded::Register(..) | Loaded::Owned(..) => bail!("Operand must be a plaintext"),
        }
    }

    /// Assigns the given value to the given register, assuming the register is not already assigned.
    ///
    /// # Errors
    /// This method will halt if the given register is a register access.
    /// This method will halt if the given register is an input register.
    /// This method will halt if the register is already used.
    fn store(&mut self, stack: &impl StackTrait<N>, register: &Register<N>, stack_value: Value<N>) -> Result<()> {
        let identities = N::identities_active(self.state.block_height());
        if !identities && !matches!(&stack_value, Value::Plaintext(_)) {
            ensure!(!stack_value.contains_identity(), "Identity literals are inactive");
        }
        // Store the value to the register.
        match (register, stack_value) {
            (Register::Locator(locator), stack_value) => {
                // Ensure the register assignments are monotonically increasing.
                match self.last_register {
                    None => ensure!(*locator == 0, "Out-of-order write operation at '{register}'"),
                    Some(last) => ensure!(*locator > last, "Out-of-order write operation at '{register}'"),
                };
                // Ensure the register does not already exist.
                ensure!(!self.registers.contains_key(locator), "Cannot write to occupied register '{register}'");

                let consensus_version = N::CONSENSUS_VERSION(self.state().block_height())?;
                // Ensure the type of the register is valid.
                match (self.finalize_types.get_type(stack, register), &stack_value) {
                    // Ensure the plaintext value matches the plaintext type.
                    (Ok(FinalizeType::Plaintext(mut plaintext_type)), Value::Plaintext(plaintext_value)) => {
                        if consensus_version < ConsensusVersion::V13 {
                            // Pre-V13, the `ExternalStruct` type did not exist. If the type happens to be qualified in
                            // `get_type` above, we need to unqualify it (i.e. `ExternalStruct` becomes `Struct`) in order
                            // to obtain the same behavior we had pre-V13.
                            //
                            // Note: we don't need to rescursively check `Struct` definitions since external structs
                            // were not allowed before V13.
                            plaintext_type = plaintext_type.unqualify();
                        }
                        if identities {
                            stack.matches_plaintext(plaintext_value, &plaintext_type)?
                        } else {
                            stack.matches_value_type(&stack_value, &ValueType::Public(plaintext_type))?
                        }
                    }
                    // Ensure the future value matches the future type.
                    (Ok(FinalizeType::Future(locator)), Value::Future(future)) => {
                        stack.matches_future(future, &locator)?
                    }
                    (Ok(FinalizeType::DynamicFuture), Value::DynamicFuture(_)) => {}
                    // Ensure the store is valid in a finalize context.
                    (Ok(finalize_type), stack_value) => bail!(
                        "Attempted to store a '{stack_value}' value in a register '{register}' of type '{finalize_type}' in a finalize scope",
                    ),
                    // Ensure the register is defined.
                    (Err(error), _) => bail!("Register '{register}' is missing a type definition: {error}"),
                };

                // From `ConsensusVersion::V25`, charge the declared size of the register against the budget.
                if consensus_version >= ConsensusVersion::V25 {
                    let register_bits = self.finalize_types.get_register_bits(*locator)?;
                    let stored_bits = self
                        .stored_bits
                        .get()
                        .checked_add(register_bits)
                        .filter(|stored_bits| *stored_bits <= N::MAX_FINALIZE_REGISTER_BITS)
                        .ok_or_else(|| {
                            anyhow!(
                                "Storing '{register}' exceeds the limit of {} bits in finalize registers",
                                N::MAX_FINALIZE_REGISTER_BITS
                            )
                        })?;
                    self.stored_bits.set(stored_bits);
                }

                // Store the plaintext value.
                match self.registers.insert(*locator, stack_value) {
                    // Ensure the register has not been previously stored.
                    Some(..) => bail!("Attempted to write to register '{register}' again"),
                    // Update the last register locator, and return on success.
                    None => {
                        // Update the last register locator.
                        self.last_register = Some(*locator);
                        // Return on success.
                        Ok(())
                    }
                }
            }
            // Ensure the register is not a register access.
            (Register::Access(..), _) => bail!("Cannot store to a register access: '{register}'"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Process, Stack};
    use console::{
        network::MainnetV0,
        program::{Argument, Future, ProgramID},
    };
    use snarkvm_synthesizer_program::Program;

    type CurrentNetwork = MainnetV0;

    /// Loads the value of `register` by the rule that every load must agree with: copy the value of the
    /// register, or the value that the access leads to, and check the copy against the type of the register.
    fn load_by_copy(
        registers: &FinalizeRegisters<CurrentNetwork>,
        stack: &Stack<CurrentNetwork>,
        register: &Register<CurrentNetwork>,
    ) -> Result<Value<CurrentNetwork>> {
        let value =
            registers.registers.get(&register.locator()).ok_or_else(|| anyhow!("'{register}' does not exist"))?;
        let value = match register {
            Register::Locator(..) => value.clone(),
            Register::Access(_, path) => value.find(path)?,
        };
        match (registers.finalize_types.get_type(stack, register), &value) {
            (Ok(FinalizeType::Plaintext(plaintext_type)), Value::Plaintext(plaintext_value)) => {
                stack.matches_plaintext(plaintext_value, &plaintext_type)?
            }
            (Ok(FinalizeType::Future(locator)), Value::Future(future)) => stack.matches_future(future, &locator)?,
            (Ok(FinalizeType::DynamicFuture), Value::DynamicFuture(_)) => {}
            (Ok(finalize_type), stack_value) => bail!(
                "Attempted to load a '{stack_value}' value from a register '{register}' of type '{finalize_type}' in a finalize scope",
            ),
            (Err(error), _) => bail!("Register '{register}' is not a member of the function: {error}"),
        };
        Ok(value)
    }

    /// Whether a borrowing load of an operand borrows from the registers.
    #[derive(Clone, Copy, PartialEq)]
    enum Borrows {
        /// `load_cow` and `load_plaintext_cow` both borrow.
        Both,
        /// Only `load_plaintext_cow` borrows.
        Plaintext,
        /// Neither borrows.
        Neither,
    }

    /// Checks that each load of `operand` returns `expected`, or fails with the error of `expected`, and that
    /// the borrowing loads borrow as `borrows` says.
    fn check_loads(
        registers: &FinalizeRegisters<CurrentNetwork>,
        stack: &Stack<CurrentNetwork>,
        operand: &str,
        expected: Result<Value<CurrentNetwork>>,
        borrows: Borrows,
    ) {
        let operand = Operand::from_str(operand).unwrap();
        let expected = expected.map_err(|error| error.to_string());
        let expected_plaintext = match expected.clone() {
            Ok(Value::Plaintext(plaintext)) => Ok(plaintext),
            Ok(_) => Err("Operand must be a plaintext".to_string()),
            Err(error) => Err(error),
        };

        assert_eq!(registers.load(stack, &operand).map_err(|error| error.to_string()), expected, "{operand}");
        let value = registers.load_cow(stack, &operand).map_err(|error| error.to_string());
        assert_eq!(value.as_ref().map(|value| value.as_ref()), expected.as_ref(), "{operand}");
        if let Ok(value) = &value {
            assert_eq!(matches!(value, Cow::Borrowed(..)), borrows == Borrows::Both, "{operand}");
        }

        assert_eq!(
            registers.load_plaintext(stack, &operand).map_err(|error| error.to_string()),
            expected_plaintext,
            "{operand}"
        );
        let plaintext = registers.load_plaintext_cow(stack, &operand).map_err(|error| error.to_string());
        assert_eq!(plaintext.as_ref().map(|plaintext| plaintext.as_ref()), expected_plaintext.as_ref(), "{operand}");
        if let Ok(plaintext) = &plaintext {
            assert_eq!(matches!(plaintext, Cow::Borrowed(..)), borrows != Borrows::Neither, "{operand}");
        }
    }

    /// Checks the loads of the register `operand` against a load by copy.
    fn check_register(
        registers: &FinalizeRegisters<CurrentNetwork>,
        stack: &Stack<CurrentNetwork>,
        operand: &str,
        borrows: Borrows,
    ) -> Result<Value<CurrentNetwork>> {
        let Operand::Register(register) = Operand::from_str(operand).unwrap() else { panic!("Expected a register") };
        check_loads(registers, stack, operand, load_by_copy(registers, stack, &register), borrows);
        load_by_copy(registers, stack, &register)
    }

    /// Returns the registers of the finalize scope `run` of `stack`, with `inputs` stored in the input registers.
    fn sample_registers(
        stack: &Stack<CurrentNetwork>,
        inputs: Vec<Value<CurrentNetwork>>,
    ) -> FinalizeRegisters<CurrentNetwork> {
        let function_name = Identifier::from_str("run").unwrap();
        let mut registers = FinalizeRegisters::<CurrentNetwork>::new(
            FinalizeGlobalState::from(1, 1, None, [0; 32], None, None),
            Some(<CurrentNetwork as Network>::TransitionID::default()),
            function_name,
            stack.get_finalize_types(&function_name).unwrap(),
            Some(0),
            Default::default(),
        );
        for (index, input) in inputs.into_iter().enumerate() {
            registers.store(stack, &Register::Locator(index as u64), input).unwrap();
        }
        registers
    }

    #[test]
    fn test_nested_identity_activation_in_finalize() -> Result<()> {
        use console::account::ShortIdentity;
        let program = Program::<CurrentNetwork>::from_str(
            "program test_members.aleo;
struct pair:
    owners as [address; 2u32];
function run:
    input r0 as pair.public;
    async run r0 into r1;
    output r1 as test_members.aleo/run.future;
finalize run:
    input r0 as pair.public;
    assert.eq r0 r0;",
        )?;
        let stack = Stack::new(&Process::load()?, &program)?;
        let legacy = program.id().to_address()?;
        let short = ShortIdentity::try_from([1; 65])?;
        let start = CurrentNetwork::CONSENSUS_HEIGHT(IDENTITY_CONSENSUS_VERSION)?;
        for height in [start - 1, start] {
            for (other, expected) in
                [(legacy.to_string(), true), (short.to_string(), CurrentNetwork::identities_active(height))]
            {
                let mut registers = sample_registers(&stack, vec![]);
                registers.state = FinalizeGlobalState::from(1, height, None, [0; 32], None, None);
                let value = Value::from_str(&format!("{{ owners: [{legacy}, {other}] }}"))?;
                assert_eq!(registers.store(&stack, &Register::Locator(0), value).is_ok(), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn test_borrowing_loads_match_load_on_plaintexts() {
        let program = Program::<CurrentNetwork>::from_str(
            "program testing.aleo;
struct pair:
    first as [u8; 2u32];
    second as [[u8; 2u32]; 2u32];
function run:
    input r0 as pair.public;
    input r1 as [u8; 2u32].public;
    async run r0 r1 into r2;
    output r2 as testing.aleo/run.future;
finalize run:
    input r0 as pair.public;
    input r1 as [u8; 2u32].public;
    add r1[0u32] r1[1u32] into r2;",
        )
        .unwrap();
        let stack = Stack::new(&Process::load().unwrap(), &program).unwrap();
        let value = |string: &str| Value::<CurrentNetwork>::from_str(string).unwrap();
        let pair = value("{ first: [ 1u8, 2u8 ], second: [ [ 3u8, 4u8 ], [ 5u8, 6u8 ] ] }");
        let mut registers = sample_registers(&stack, vec![pair.clone(), value("[ 7u8, 8u8 ]")]);

        // A register is borrowed, and so is a member of a struct and an element of an array.
        assert_eq!(check_register(&registers, &stack, "r0", Borrows::Both).unwrap(), pair);
        assert_eq!(check_register(&registers, &stack, "r1", Borrows::Both).unwrap(), value("[ 7u8, 8u8 ]"));
        for (operand, expected) in [
            ("r0.first", "[ 1u8, 2u8 ]"),
            ("r0.first[1u32]", "2u8"),
            ("r0.second", "[ [ 3u8, 4u8 ], [ 5u8, 6u8 ] ]"),
            ("r0.second[1u32]", "[ 5u8, 6u8 ]"),
            ("r0.second[1u32][0u32]", "5u8"),
            ("r1[1u32]", "8u8"),
        ] {
            assert_eq!(check_register(&registers, &stack, operand, Borrows::Plaintext).unwrap(), value(expected));
        }

        // An operand that is not a register is not borrowed.
        check_loads(&registers, &stack, "9u8", Ok(value("9u8")), Borrows::Neither);
        check_loads(&registers, &stack, "block.height", Ok(value("1u32")), Borrows::Neither);
        let address =
            Literal::from(ProgramID::<CurrentNetwork>::from_str("testing.aleo").unwrap().to_address().unwrap());
        check_loads(
            &registers,
            &stack,
            "testing.aleo",
            Ok(Value::Plaintext(Plaintext::from(address))),
            Borrows::Neither,
        );
        for operand in ["self.caller", "self.signer"] {
            let error = "Caller and signer are unavailable in finalize";
            check_loads(&registers, &stack, operand, Err(anyhow!(error)), Borrows::Neither);
        }

        // A register without a value, and an access that leads nowhere, fail as a load by copy fails.
        for (operand, expected) in [
            ("r2", "'r2' does not exist".to_string()),
            ("r2[0u32]", "'r2[0u32]' does not exist".to_string()),
            ("r9", "'r9' does not exist".to_string()),
            ("r0.third", format!("Failed to locate member 'third' in '{pair}'")),
            ("r0[0u32]", format!("Invalid access `[0u32]` for `{pair}`")),
            ("r1[2u32]", "Index '2u32' for '[\n  7u8,\n  8u8\n]' is out of bounds".to_string()),
            ("r1[0u32][0u32]", "Invalid access `[0u32]` for `7u8`".to_string()),
        ] {
            let error = check_register(&registers, &stack, operand, Borrows::Neither).unwrap_err();
            assert_eq!(error.to_string(), expected);
        }

        // A value that does not match the type of its register fails as a load by copy fails.
        // The registers refuse to store one, so it is put in place of the value of `r1`.
        registers.registers.insert(1, value("[ 7u8, 8u8, 9u8 ]"));
        let error = check_register(&registers, &stack, "r1", Borrows::Neither).unwrap_err();
        assert_eq!(error.to_string(), "'[u8; 2u32]' is invalid: expected 2u32 elements, found 3 elements");
        assert_eq!(check_register(&registers, &stack, "r1[1u32]", Borrows::Plaintext).unwrap(), value("8u8"));

        registers.registers.insert(1, value("[ 7u8, true ]"));
        let error = check_register(&registers, &stack, "r1", Borrows::Neither).unwrap_err();
        assert_eq!(error.to_string(), "'true' is invalid: expected u8");
        let error = check_register(&registers, &stack, "r1[1u32]", Borrows::Neither).unwrap_err();
        assert_eq!(error.to_string(), "'true' is invalid: expected u8");

        let future = Future::new(*stack.program_id(), Identifier::from_str("run").unwrap(), vec![]);
        registers.registers.insert(1, Value::Future(future.clone()));
        let error = check_register(&registers, &stack, "r1", Borrows::Neither).unwrap_err();
        let expected = format!(
            "Attempted to load a '{future}' value from a register 'r1' of type '[u8; 2u32].public' in a finalize scope"
        );
        assert_eq!(error.to_string(), expected);

        // A value in a register that the finalize scope does not define fails as a load by copy fails.
        registers.registers.insert(9, value("1u8"));
        let error = check_register(&registers, &stack, "r9", Borrows::Neither).unwrap_err();
        assert_eq!(error.to_string(), "Register 'r9' is not a member of the function: Register 'r9' does not exist");
    }

    #[test]
    fn test_borrowing_loads_match_load_on_futures() {
        // The finalize scope of `testing.aleo` takes a future, whose arguments are a future and a plaintext.
        let process = Process::<CurrentNetwork>::load().unwrap();
        for program in [
            "program grandchild.aleo;
function run:
    input r0 as u8.public;
    async run r0 into r1;
    output r1 as grandchild.aleo/run.future;
finalize run:
    input r0 as u8.public;
    assert.eq r0 r0;",
            "import grandchild.aleo;
program child.aleo;
struct pair:
    first as [u8; 2u32];
function run:
    input r0 as u8.public;
    input r1 as pair.public;
    call grandchild.aleo/run r0 into r2;
    async run r2 r1 into r3;
    output r3 as child.aleo/run.future;
finalize run:
    input r0 as grandchild.aleo/run.future;
    input r1 as pair.public;
    await r0;",
        ] {
            process.lock().add_program(&Program::from_str(program).unwrap()).unwrap();
        }
        let program = Program::<CurrentNetwork>::from_str(
            "import grandchild.aleo;
import child.aleo;
program testing.aleo;
struct pair:
    first as [u8; 2u32];
function run:
    input r0 as u8.public;
    input r1 as pair.public;
    call child.aleo/run r0 r1 into r2;
    async run r2 into r3;
    output r3 as testing.aleo/run.future;
finalize run:
    input r0 as child.aleo/run.future;
    await r0;",
        )
        .unwrap();
        let stack = Stack::new(&process, &program).unwrap();

        let value = |string: &str| Value::<CurrentNetwork>::from_str(string).unwrap();
        let plaintext = |string: &str| Plaintext::<CurrentNetwork>::from_str(string).unwrap();
        let future = |program: &str, arguments| {
            Future::new(ProgramID::from_str(program).unwrap(), Identifier::from_str("run").unwrap(), arguments)
        };
        let grandchild = future("grandchild.aleo", vec![Argument::Plaintext(plaintext("9u8"))]);
        let child = future("child.aleo", vec![
            Argument::Future(grandchild.clone()),
            Argument::Plaintext(plaintext("{ first: [ 1u8, 2u8 ] }")),
        ]);
        let registers = sample_registers(&stack, vec![Value::Future(child.clone())]);

        // A register that holds a future is borrowed as a value, and it is not a plaintext.
        assert_eq!(check_register(&registers, &stack, "r0", Borrows::Both).unwrap(), Value::Future(child));

        // A plaintext in an argument of the future is borrowed.
        for (operand, expected) in [
            ("r0[1u32]", "{ first: [ 1u8, 2u8 ] }"),
            ("r0[1u32].first", "[ 1u8, 2u8 ]"),
            ("r0[1u32].first[1u32]", "2u8"),
            ("r0[0u32][0u32]", "9u8"),
        ] {
            assert_eq!(check_register(&registers, &stack, operand, Borrows::Plaintext).unwrap(), value(expected));
        }

        // An argument that is a future is copied, and it is not a plaintext.
        assert_eq!(
            check_register(&registers, &stack, "r0[0u32]", Borrows::Neither).unwrap(),
            Value::Future(grandchild)
        );

        // An access that leads nowhere fails as a load by copy fails.
        for (operand, expected) in [
            ("r0[2u32]", "Index '2u32' is out of bounds"),
            ("r0.first", "Invalid access `.first`"),
            ("r0[1u32].second", "Failed to locate member 'second'"),
            ("r0[1u32].first[2u32]", "Index '2u32' is out of bounds"),
            ("r0[0u32][0u32][0u32]", "Invalid access `[0u32]`"),
        ] {
            let error = check_register(&registers, &stack, operand, Borrows::Neither).unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn test_store_charges_the_encoded_size_from_v25() {
        let program = Program::<CurrentNetwork>::from_str(
            "program testing.aleo;
function run:
    input r0 as [boolean; 2048u32].public;
    input r1 as boolean.public;
    async run r0 r1 into r2;
    output r2 as testing.aleo/run.future;
finalize run:
    input r0 as [boolean; 2048u32].public;
    input r1 as boolean.public;
    assert.eq r1 r1;",
        )
        .unwrap();
        let stack = Stack::new(&Process::load().unwrap(), &program).unwrap();
        let function_name = Identifier::from_str("run").unwrap();
        let array = Value::<CurrentNetwork>::from_str(&format!("[ {} ]", vec!["false"; 2048].join(", "))).unwrap();
        let boolean = Value::<CurrentNetwork>::from_str("true").unwrap();
        let registers_at = |height: u32, stored_bits: u64| {
            FinalizeRegisters::<CurrentNetwork>::new(
                FinalizeGlobalState::from(u64::from(height), height, None, [0; 32], None, None),
                Some(<CurrentNetwork as Network>::TransitionID::default()),
                function_name,
                stack.get_finalize_types(&function_name).unwrap(),
                Some(0),
                Rc::new(Cell::new(stored_bits)),
            )
        };

        // An element of a boolean array is charged 16 + 27 bits of its encoding, not its 1 raw bit.
        let array_bits = 2 + 32 + 2048 * (16 + 2 + 8 + 16 + 1);
        let boolean_bits = 2 + 8 + 16 + 1;
        let v25 = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
        let mut registers = registers_at(v25, 0);
        registers.store(&stack, &Register::Locator(0), array.clone()).unwrap();
        if v25 == u32::MAX {
            // An unscheduled upgrade stays inactive even at the maximum height.
            assert!(CurrentNetwork::CONSENSUS_VERSION(v25).unwrap() < ConsensusVersion::V25);
            assert_eq!(registers.stored_bits().get(), 0);
            return;
        }
        assert_eq!(registers.stored_bits().get(), array_bits);
        registers.store(&stack, &Register::Locator(1), boolean.clone()).unwrap();
        assert_eq!(registers.stored_bits().get(), array_bits + boolean_bits);

        // Before V25, nothing is charged.
        let mut registers = registers_at(v25 - 1, 0);
        registers.store(&stack, &Register::Locator(0), array.clone()).unwrap();
        assert_eq!(registers.stored_bits().get(), 0);

        // A store that reaches the cap succeeds, and a store that goes over it fails and charges nothing.
        let max = CurrentNetwork::MAX_FINALIZE_REGISTER_BITS;
        let mut registers = registers_at(v25, max - array_bits);
        registers.store(&stack, &Register::Locator(0), array.clone()).unwrap();
        assert_eq!(registers.stored_bits().get(), max);
        let mut registers = registers_at(v25, max - array_bits + 1);
        let error = registers.store(&stack, &Register::Locator(0), array).unwrap_err();
        assert!(error.to_string().contains("exceeds the limit"), "{error}");
        assert_eq!(registers.stored_bits().get(), max - array_bits + 1);
        assert!(registers.registers.is_empty());
    }
}
