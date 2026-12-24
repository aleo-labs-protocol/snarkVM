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

mod helpers;
pub use helpers::*;

mod serialize;
mod string;

use console::{
    network::prelude::*,
    program::{Identifier, Literal, Locator, Plaintext, ProgramID},
    types::Field,
};
use snarkvm_ledger_block::{Execution, Input, Output, Transition};

use indexmap::IndexMap;

#[derive(Clone, PartialEq, Eq)]
/// A registry of program execution restrictions for the Aleo network.
///
/// The `Restrictions` struct maintains lists of programs, functions, and arguments that are
/// restricted from execution on the network, either permanently or within specific block height ranges.
///
/// # Structure
/// - **Programs**: Entire programs can be restricted by their program ID.
/// - **Functions**: Specific functions within programs can be restricted by their locator (program ID + function name).
/// - **Arguments**: Specific argument values to functions can be restricted based on input/output values.
///
/// # Block Ranges
/// All restrictions are associated with block ranges that define when the restriction is active:
/// - `..` - All blocks (permanent restriction).
/// - `10..` - From block 10 onwards.
/// - `..10` - Up to block 10.
/// - `10..20` - From block 10 to block 20.
///
/// # How to update the restrictions list and snarkVM
/// 1. Identify your favorite ${NETWORK}.
/// 2. Update the content of `fn test_restrictions_list_comparison` to reflect the restrictions list.
/// 3. Run `cd synthesizer/src/restrictions && cargo test test_restrictions_list_comparison`.
/// 4. Update the restrictions.json in `parameters/src/${NETWORK}/resources/restrictions.json`.
/// 5. Run `cargo test test_restrictions_list_comparison`.
/// 6. Update the restrictions id printed by the test in the test and in `parameters/src/${NETWORK}/resources/restrictions.json`.
/// 7. Run `cargo test test_restrictions_list_comparison` again to verify.
///
/// # Example: Restricting a program
///
/// ## In the `test_restrictions_list_comparison` function of `synthesizer/src/restrictions/mod.rs`:
/// ```ignore
/// // Set the network.
/// type Network = console::network::MainnetV0;
/// // Initialize the restrictions.
/// let mut restrictions = Restrictions::<Network>::new_blank().unwrap();
/// // Add a program ID.
/// restrictions.restrictions_id =
///     Field::from_str("5990626497004338480795078796922903812962674412239021866159347614258503263942field")
///         .unwrap();
/// let program_id = ProgramID::from_str("hello.aleo").unwrap();
/// let range = BlockRange::RangeFrom(10..);
/// restrictions.programs.insert(program_id, range);
/// // Check the restrictions.
/// check_restrictions!(restrictions, Network);
/// ```
///
/// ## In `parameters/src/mainnet/resources/restrictions.json`:
/// ```json
/// {
///   "restrictions_id": "5990626497004338480795078796922903812962674412239021866159347614258503263942field",
///   "programs": {
///     "hello.aleo": {
///       "RangeFrom": 10
///     }
///   },
///   "functions": {},
///   "arguments": {}
/// }
/// ```
///
/// # Example: Restricting an address
///
/// ## In the import section of the tests of `synthesizer/src/restrictions/mod.rs`:
/// Make sure to import `console::types::Address`, e.g., by replacing `use console::types::I8;` with `use console::types::{Address, I8};`.
///
/// ## In the `test_restrictions_list_comparison function` of `synthesizer/src/restrictions/mod.rs`:
/// ```ignore
/// // Set the network.
/// type Network = console::network::MainnetV0;
/// // Initialize the restrictions.
/// let mut restrictions = Restrictions::<Network>::new_blank().unwrap();
/// // Add a program ID.
/// restrictions.restrictions_id =
///     Field::from_str("565692246249929386853861250603407577977410496268514614186112026084930301564field")
///         .unwrap();
/// let program_id = ProgramID::from_str("credits.aleo").unwrap();
/// let function_id = Identifier::from_str("transfer_public").unwrap();
/// let literal = Literal::Address(console::account::Identity::Old(///     Address::from_str("aleo10unn23a4z4jh2ea4g2n9fa7vz5mxzd2jf5nxpmv7f2f2sh3ur5rstqnpcg").unwrap(),
///));
/// let index = 0;
/// let range = BlockRange::RangeFrom(150..);
/// restrictions.arguments.insert(
///     Locator::new(program_id, function_id),
///     indexmap!( ArgumentLocator::new(true, index) => indexmap!( literal.clone() => range )),
/// );
/// // Check the restrictions.
/// check_restrictions!(restrictions, Network);
/// ```
///
/// ## In `parameters/src/mainnet/resources/restrictions.json`:
/// ```json
/// {
///   "restrictions_id": "565692246249929386853861250603407577977410496268514614186112026084930301564field",
///   "programs": {},
///   "functions": {},
///   "arguments": {
///     "credits.aleo/transfer_public": {
///       "true/0": {
///         "aleo10unn23a4z4jh2ea4g2n9fa7vz5mxzd2jf5nxpmv7f2f2sh3ur5rstqnpcg": {
///           "RangeFrom": 150
///         }
///       }
///     }
///   }
/// }
/// ```
pub struct Restrictions<N: Network> {
    /// The restrictions ID, for the current state of the `Restrictions` list.
    restrictions_id: Field<N>,
    /// The set of program IDs that are restricted from being executed.
    /// e.g. `restricted.aleo` => `..` (all blocks)
    /// e.g. `restricted.aleo` => `10..` (from block 10 onwards)
    /// e.g. `restricted.aleo` => `..10` (up to block 10)
    /// e.g. `restricted.aleo` => `10..20` (from block 10 to block 20)
    programs: IndexMap<ProgramID<N>, BlockRange>,
    /// The set of `(program ID, function name)` pairs that are restricted from being executed.
    /// e.g. `restricted.aleo/foo` => `..` (all blocks)
    /// e.g. `restricted.aleo/foo` => `10..` (from block 10 onwards)
    /// e.g. `restricted.aleo/foo` => `..10` (up to block 10)
    /// e.g. `restricted.aleo/foo` => `10..20` (from block 10 to block 20)
    functions: IndexMap<Locator<N>, BlockRange>,
    /// The set of `(program ID, function name, argument)` triples that are restricted from being executed.
    /// e.g. `restricted.aleo/bar _ aleo1zkpxxxxx _ _` => `..` (all blocks)
    /// e.g. `restricted.aleo/bar _ aleo1zkpxxxxx _ _` => `10..` (from block 10 onwards)
    /// e.g. `restricted.aleo/bar _ aleo1zkpxxxxx _ _` => `..10` (up to block 10)
    /// e.g. `restricted.aleo/bar _ aleo1zkpxxxxx _ _` => `10..20` (from block 10 to block 20)
    ///
    /// Note: This design intentionally minimizes the number of total lookups required to check
    /// for restrictions when a transition matches the described profile. In summary:
    /// - When a transition does not match the program ID or function name, the total lookup cost is `O(1)`.
    /// - When a transition matches the program ID & function name, the initial lookup cost is `O(num_inputs + num_outputs)`.
    ///    - If an input or output index does not match, the additional lookup cost is `0`.
    ///    - If an input or output index matches, the additional lookup cost is `O(n)` for `n` restricted arguments with the same index.
    arguments: IndexMap<Locator<N>, IndexMap<ArgumentLocator, IndexMap<Literal<N>, BlockRange>>>,
}

impl<N: Network> Restrictions<N> {
    /// Initializes the `Restrictions` instance for the current network.
    pub fn load() -> Result<Self> {
        // Load the restrictions list from the network.
        let restrictions = Self::from_str(N::restrictions_list_as_str())?;
        // Ensure the restrictions ID matches the computed value.
        let expected_restrictions_id =
            Self::compute_restrictions_id(&restrictions.programs, &restrictions.functions, &restrictions.arguments)?;
        if restrictions.restrictions_id != expected_restrictions_id {
            bail!(
                "The restrictions ID does not match the computed value upon initialization (expected - {expected_restrictions_id})"
            );
        }
        // Return the restrictions.
        Ok(restrictions)
    }

    /// Initializes a new `Restrictions` instance.
    pub fn new_blank() -> Result<Self> {
        Ok(Self {
            restrictions_id: Self::compute_restrictions_id(&IndexMap::new(), &IndexMap::new(), &IndexMap::new())?,
            programs: IndexMap::new(),
            functions: IndexMap::new(),
            arguments: IndexMap::new(),
        })
    }
}

impl<N: Network> Restrictions<N> {
    /// Returns the restrictions ID, for the current state of the `Restrictions` list.
    pub const fn restrictions_id(&self) -> Field<N> {
        self.restrictions_id
    }

    /// Returns the set of program IDs that are restricted from being executed.
    pub const fn programs(&self) -> &IndexMap<ProgramID<N>, BlockRange> {
        &self.programs
    }

    /// Returns the set of `(program ID, function ID)` pairs that are restricted from being executed.
    pub const fn functions(&self) -> &IndexMap<Locator<N>, BlockRange> {
        &self.functions
    }

    /// Returns the set of `(program ID, function ID, argument)` triples that are restricted from being executed.
    pub const fn arguments(
        &self,
    ) -> &IndexMap<Locator<N>, IndexMap<ArgumentLocator, IndexMap<Literal<N>, BlockRange>>> {
        &self.arguments
    }
}

impl<N: Network> Restrictions<N> {
    /// Returns `true` if the given program ID is restricted from being executed.
    pub fn is_program_restricted(&self, program_id: &ProgramID<N>, block_height: u32) -> bool {
        self.programs.get(program_id).is_some_and(|range| range.contains(block_height))
    }

    /// Returns `true` if the given `(program ID, function name)` pair is restricted from being executed.
    pub fn is_function_restricted(
        &self,
        program_id: &ProgramID<N>,
        function_name: &Identifier<N>,
        block_height: u32,
    ) -> bool {
        self.functions.get(&Locator::new(*program_id, *function_name)).is_some_and(|range| range.contains(block_height))
    }

    /// Returns `true` if the given `(program ID, function ID, argument)` triple is restricted from being executed.
    pub fn is_argument_restricted(&self, transition: &Transition<N>, block_height: u32) -> bool {
        self.is_any_argument_restricted(transition.program_id(), transition.function_name(), block_height, |locator| {
            match locator.is_input() {
                true => match transition.inputs().get(locator.index() as usize)? {
                    Input::Constant(_, Some(Plaintext::Literal(literal, _)))
                    | Input::Public(_, Some(Plaintext::Literal(literal, _))) => Some(literal),
                    _ => None,
                },
                false => match transition.outputs().get(locator.index() as usize)? {
                    Output::Constant(_, Some(Plaintext::Literal(literal, _)))
                    | Output::Public(_, Some(Plaintext::Literal(literal, _))) => Some(literal),
                    _ => None,
                },
            }
        })
    }

    /// Returns `true` if a call to the given function with the given inputs is restricted from being
    /// executed: its program, the function, or an input argument. `inputs` holds the inputs of the
    /// function in order, each public. As for a transition, only an input that is a literal matches an
    /// argument restriction. No output argument matches.
    pub fn is_call_restricted(
        &self,
        program_id: &ProgramID<N>,
        function_name: &Identifier<N>,
        inputs: &[Plaintext<N>],
        block_height: u32,
    ) -> bool {
        self.is_program_restricted(program_id, block_height)
            || self.is_function_restricted(program_id, function_name, block_height)
            || self.is_any_argument_restricted(program_id, function_name, block_height, |locator| {
                match (locator.is_input(), inputs.get(locator.index() as usize)) {
                    (true, Some(Plaintext::Literal(literal, _))) => Some(literal),
                    _ => None,
                }
            })
    }

    /// Returns `true` if an argument of the given function is restricted at the block height. For each
    /// restricted argument locator of the function, `argument` returns the literal at that locator, or
    /// `None` if there is none.
    fn is_any_argument_restricted<'a>(
        &self,
        program_id: &ProgramID<N>,
        function_name: &Identifier<N>,
        block_height: u32,
        argument: impl Fn(&ArgumentLocator) -> Option<&'a Literal<N>>,
    ) -> bool {
        self.arguments.get(&Locator::new(*program_id, *function_name)).is_some_and(|entries| {
            entries.iter().any(|(locator, arguments)| {
                argument(locator)
                    .and_then(|literal| arguments.get(literal))
                    .is_some_and(|range| range.contains(block_height))
            })
        })
    }
}

impl<N: Network> Restrictions<N> {
    /// Returns `true` if the given execution contains any restricted transitions for the given block height.
    pub fn contains_restricted_transitions(&self, execution: &Execution<N>, block_height: u32) -> bool {
        // Check if any transition is restricted.
        execution.transitions().any(|transition| {
            // Retrieve the program ID.
            let program_id = transition.program_id();
            // Retrieve the function name.
            let function_name = transition.function_name();

            // If the program is restricted, then the transition is restricted.
            if self.is_program_restricted(program_id, block_height) {
                return true;
            }
            // If the function is restricted, then the transition is restricted.
            if self.is_function_restricted(program_id, function_name, block_height) {
                return true;
            }
            // If any argument is restricted, then the transition is restricted.
            if self.is_argument_restricted(transition, block_height) {
                return true;
            }
            // Otherwise, the transition is not restricted.
            false
        })
    }
}

impl<N: Network> Restrictions<N> {
    /// Returns the restrictions ID.
    pub fn compute_restrictions_id(
        programs: &IndexMap<ProgramID<N>, BlockRange>,
        functions: &IndexMap<Locator<N>, BlockRange>,
        arguments: &IndexMap<Locator<N>, IndexMap<ArgumentLocator, IndexMap<Literal<N>, BlockRange>>>,
    ) -> Result<Field<N>> {
        // Prepare the preimage data.
        let mut preimage = Vec::new();

        // Append the number of programs.
        preimage.push(Field::from_u64(programs.len() as u64));
        // Encode the programs.
        for (program_id, range) in programs {
            preimage.extend_from_slice(&program_id.to_fields()?);
            preimage.extend_from_slice(&range.to_fields()?);
        }

        // Append the number of functions.
        preimage.push(Field::from_u64(functions.len() as u64));
        // Encode the functions.
        for (locator, range) in functions {
            preimage.extend_from_slice(&locator.program_id().to_fields()?);
            preimage.push(locator.resource().to_field()?);
            preimage.extend_from_slice(&range.to_fields()?);
        }

        // Append the number of arguments.
        preimage.push(Field::from_u64(arguments.len() as u64));
        // Encode the arguments.
        for (locator, entries) in arguments {
            preimage.extend_from_slice(&locator.program_id().to_fields()?);
            preimage.push(locator.resource().to_field()?);
            // Append the number of argument entries.
            preimage.push(Field::from_u64(entries.len() as u64));
            // Encode the argument entries.
            for (argument_locator, arguments) in entries {
                preimage.push(if argument_locator.is_input() { Field::one() } else { Field::zero() });
                preimage.push(Field::from_u16(argument_locator.index()));
                // Append the number of arguments.
                preimage.push(Field::from_u64(arguments.len() as u64));
                // Encode the arguments.
                for (literal, range) in arguments {
                    // Encode the literal.
                    preimage.extend_from_slice(&Plaintext::from(literal).to_fields()?);
                    // Encode the range.
                    preimage.extend_from_slice(&range.to_fields()?);
                }
            }
        }

        // Hash the preimage data.
        // Note: This call must be collision-resistant, and so we use BHP-1024.
        N::hash_bhp1024(&preimage.to_bits_le())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::types::I8;

    use indexmap::indexmap;
    use snarkvm_ledger_block::Input;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_restrictions_program_restricted() {
        let mut restrictions = Restrictions::<CurrentNetwork>::new_blank().unwrap();
        let program_id = ProgramID::from_str("restricted.aleo").unwrap();
        let range = BlockRange::Range(10..20);
        restrictions.programs.insert(program_id, range);
        assert!(!restrictions.is_program_restricted(&program_id, 5));
        assert!(restrictions.is_program_restricted(&program_id, 10));
        assert!(restrictions.is_program_restricted(&program_id, 15));
        assert!(!restrictions.is_program_restricted(&program_id, 20));
        assert!(!restrictions.is_program_restricted(&program_id, 25));
    }

    #[test]
    fn test_restrictions_function_restricted() {
        let mut restrictions = Restrictions::<CurrentNetwork>::new_blank().unwrap();
        let program_id = ProgramID::from_str("restricted.aleo").unwrap();
        let function_id = Identifier::from_str("foo").unwrap();
        let range = BlockRange::Range(10..20);
        restrictions.functions.insert(Locator::new(program_id, function_id), range);
        assert!(!restrictions.is_function_restricted(&program_id, &function_id, 5));
        assert!(restrictions.is_function_restricted(&program_id, &function_id, 10));
        assert!(restrictions.is_function_restricted(&program_id, &function_id, 15));
        assert!(!restrictions.is_function_restricted(&program_id, &function_id, 20));
        assert!(!restrictions.is_function_restricted(&program_id, &function_id, 25));
    }

    #[test]
    fn test_restrictions_argument_restricted() {
        let rng = &mut TestRng::default();

        let mut restrictions = Restrictions::<CurrentNetwork>::new_blank().unwrap();
        let program_id = ProgramID::from_str("restricted.aleo").unwrap();
        let function_id = Identifier::from_str("bar").unwrap();
        let range = BlockRange::Range(10..20);

        let literal = Literal::I8(I8::new(42));
        let index = 0;
        restrictions.arguments.insert(
            Locator::new(program_id, function_id),
            indexmap!( ArgumentLocator::new(true, index) => indexmap!( literal.clone() => range )),
        );

        let inputs = [Plaintext::from(literal.clone())];
        assert!(restrictions.is_call_restricted(&program_id, &function_id, &inputs, 10));
        assert!(!restrictions.is_call_restricted(&program_id, &function_id, &inputs, 20));
        assert!(!restrictions.is_call_restricted(&program_id, &function_id, &["41i8".parse().expect("valid i8")], 10));
        let input = Input::Public(rng.random(), Some(literal.into()));
        let transition =
            Transition::new(program_id, function_id, vec![input], vec![], rng.random(), rng.random(), rng.random())
                .unwrap();
        assert!(!restrictions.is_argument_restricted(&transition, 5));
        assert!(restrictions.is_argument_restricted(&transition, 10));
        assert!(restrictions.is_argument_restricted(&transition, 15));
        assert!(!restrictions.is_argument_restricted(&transition, 20));
        assert!(!restrictions.is_argument_restricted(&transition, 25));
        for tip in [9, 10, 19, 20] {
            assert_eq!(
                restrictions.is_call_restricted(&program_id, &function_id, &inputs, tip),
                restrictions.is_argument_restricted(&transition, tip),
            );
        }
    }

    #[test]
    fn test_restrictions_call_restricted() {
        let mut restrictions = Restrictions::<CurrentNetwork>::new_blank().unwrap();
        let program_id = ProgramID::from_str("restricted.aleo").unwrap();
        let (foo, bar, baz) = (
            Identifier::from_str("foo").unwrap(),
            Identifier::from_str("bar").unwrap(),
            Identifier::from_str("baz").unwrap(),
        );
        let range = BlockRange::Range(10..20);
        let (literal, other) = (Literal::I8(I8::new(42)), Literal::I8(I8::new(7)));
        restrictions.functions.insert(Locator::new(program_id, foo), range.clone());
        restrictions.arguments.insert(
            Locator::new(program_id, bar),
            indexmap!(
                ArgumentLocator::new(true, 1) => indexmap!( literal.clone() => range.clone() ),
                ArgumentLocator::new(false, 0) => indexmap!( other.clone() => range.clone() ),
            ),
        );

        // The inputs of a call, as plaintexts.
        let (literal_input, other_input) = (Plaintext::from(literal.clone()), Plaintext::from(other.clone()));
        // A restricted function is restricted with any inputs, within the range.
        assert!(!restrictions.is_call_restricted(&program_id, &foo, &[], 5));
        assert!(restrictions.is_call_restricted(&program_id, &foo, &[], 10));
        assert!(!restrictions.is_call_restricted(&program_id, &foo, &[], 20));
        // A restricted input is restricted at its index, and only for its function.
        let inputs = [other_input.clone(), literal_input.clone()];
        assert!(restrictions.is_call_restricted(&program_id, &bar, &inputs, 15));
        assert!(!restrictions.is_call_restricted(&program_id, &bar, &inputs, 25));
        assert!(!restrictions.is_call_restricted(&program_id, &bar, &[literal_input.clone(), other_input.clone()], 15));
        assert!(!restrictions.is_call_restricted(&program_id, &bar, std::slice::from_ref(&literal_input), 15));
        assert!(!restrictions.is_call_restricted(&program_id, &baz, &inputs, 15));
        // An input that is not a literal matches no restriction.
        let array = Plaintext::Array(vec![literal_input.clone()], Default::default());
        assert!(!restrictions.is_call_restricted(&program_id, &bar, &[other_input.clone(), array], 15));
        // No output matches.
        assert!(!restrictions.is_call_restricted(&program_id, &bar, std::slice::from_ref(&other_input), 15));
        // A restricted program is restricted for every function.
        restrictions.programs.insert(program_id, range);
        assert!(restrictions.is_call_restricted(&program_id, &baz, &[], 15));
        assert!(!restrictions.is_call_restricted(&program_id, &baz, &[], 20));

        // The transition path reads the same input, and the output as well.
        let rng = &mut TestRng::default();
        let mut transition = |inputs: Vec<Literal<CurrentNetwork>>, output: Literal<CurrentNetwork>| {
            let inputs = inputs.into_iter().map(|input| Input::Public(rng.random(), Some(input.into()))).collect();
            let outputs = vec![Output::Public(rng.random(), Some(output.into()))];
            Transition::new(program_id, bar, inputs, outputs, rng.random(), rng.random(), rng.random()).unwrap()
        };
        assert!(
            restrictions.is_argument_restricted(&transition(vec![other.clone(), literal.clone()], literal.clone()), 15)
        );
        assert!(!restrictions.is_argument_restricted(&transition(vec![literal.clone()], literal.clone()), 15));
        assert!(restrictions.is_argument_restricted(&transition(vec![literal.clone()], other), 15));
    }

    /// **Attention**: This method is used to auto-generate the restrictions lists for each network
    /// to be used by the `snarkvm_parameters` crate.
    #[test]
    fn test_restrictions_list_comparison() {
        #[rustfmt::skip]
        macro_rules! check_restrictions {
            ($restrictions:expr, $network:ident) => {{
                // Write the restrictions to a JSON-compatible string.
                let restrictions_string = $restrictions.to_string();
                // Compute the restrictions ID.
                let restrictions_id = $restrictions.restrictions_id();
                // Print out the restrictions list.
                println!("========\n Restrictions for '{}' ({restrictions_id})\n========\n{restrictions_string}", Network::NAME);
                // Compare the restrictions list.
                assert_eq!(
                    restrictions_string,
                    Restrictions::<$network>::load().unwrap().to_string(),
                    "Ensure 'snarkvm_parameters/src/NETWORK/resources/restrictions.json' matches 'restrictions_string' in this test"
                );
            }};
        }

        // Attention: The 'restrictions' variable **must match** the 'restrictions.json' in 'snarkvm_parameters' for each network.
        {
            // Set the network.
            type Network = console::network::MainnetV0;
            // Initialize the restrictions.
            let restrictions = Restrictions::<Network>::new_blank().unwrap();
            // Check the restrictions.
            check_restrictions!(restrictions, Network);
        }

        // Attention: The 'restrictions' variable **must match** the 'restrictions.json' in 'snarkvm_parameters' for each network.
        {
            // Set the network.
            type Network = console::network::TestnetV0;
            // Initialize the restrictions.
            let restrictions = Restrictions::<Network>::new_blank().unwrap();
            // Check the restrictions.
            check_restrictions!(restrictions, Network);
        }
    }
}
