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

use crate::{FinalizeRegistersState, Opcode, Operand, StackTrait};
use console::{
    algorithms::Blake2b512,
    network::{RAND_CHACHA_PERSONALIZATION, prelude::*},
    program::{Identifier, Literal, LiteralType, Plaintext, ProgramID, Register, Value},
    types::{Address, Boolean, Field, Group, I8, I16, I32, I64, I128, Scalar, U8, U16, U32, U64, U128},
};

use rand::SeedableRng;

/// The maximum number of additional seeds that can be provided.
pub const MAX_ADDITIONAL_SEEDS: usize = 2;

/// A random-number generator command, e.g. `rand.chacha into r1 as field;` or
/// `rand.chacha r0 into r1 as field;`, with the latter including an optional additional seed(s).
///
/// This command samples a deterministic and unique element, and stores the result in `destination`.
/// When the optional operand(s) are provided, it is used as additional seed(s) to the
/// random-number generator. Note that the maximum number of additional seeds is currently 2.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RandChaCha<N: Network> {
    /// The operand(s) as `seed(s)`.
    operands: Vec<Operand<N>>,
    /// The destination register.
    destination: Register<N>,
    /// The destination register type.
    destination_type: LiteralType,
}

impl<N: Network> RandChaCha<N> {
    /// Returns the opcode.
    #[inline]
    pub const fn opcode() -> Opcode {
        Opcode::Command("rand.chacha")
    }

    /// Returns the operands in the operation.
    #[inline]
    pub fn operands(&self) -> &[Operand<N>] {
        &self.operands
    }

    /// Returns the destination register.
    #[inline]
    pub const fn destination(&self) -> &Register<N> {
        &self.destination
    }

    /// Returns the destination register type.
    #[inline]
    pub const fn destination_type(&self) -> LiteralType {
        self.destination_type
    }

    /// Returns whether this command refers to an external struct.
    #[inline]
    pub fn contains_external_struct(&self) -> bool {
        false
    }
}

impl<N: Network> RandChaCha<N> {
    /// Finalizes the command.
    #[inline]
    pub fn finalize(&self, stack: &impl StackTrait<N>, registers: &mut impl FinalizeRegistersState<N>) -> Result<()> {
        // Ensure the number of operands is within bounds.
        if self.operands.len() > MAX_ADDITIONAL_SEEDS {
            bail!("The number of operands must be <= {MAX_ADDITIONAL_SEEDS}")
        }

        // Load the operands values.
        let seeds: Vec<_> = self.operands.iter().map(|operand| registers.load(stack, operand)).try_collect()?;

        // Construct the random seed.
        // If the height is greater than or equal to consensus V3, then use the new preimage definition.
        // The difference is that a nonce is also included in the new definition.
        //
        // `transition_id` and `nonce` are `Option`s on the trait — the view path leaves both as
        // `None`. Views already reject `rand.chacha` at construction, so reaching this code on
        // a view is unreachable, but we surface a clear runtime error here as a defense in depth.
        let consensus_version = N::CONSENSUS_VERSION(registers.state().block_height())?;
        let transition_id = registers
            .transition_id()
            .ok_or_else(|| anyhow!("'rand.chacha' requires a transition ID, which is not available in this scope"))?;
        let preimage = if (ConsensusVersion::V1..=ConsensusVersion::V2).contains(&consensus_version) {
            to_bits_le![
                registers.state().random_seed(),
                **transition_id,
                stack.program_id(),
                registers.function_name(),
                self.destination.locator(),
                self.destination_type.type_id(),
                seeds
            ]
        } else {
            let nonce = registers
                .nonce()
                .ok_or_else(|| anyhow!("'rand.chacha' requires a nonce, which is not available in this scope"))?;
            to_bits_le![
                registers.state().random_seed(),
                **transition_id,
                stack.program_id(),
                registers.function_name(),
                nonce,
                self.destination.locator(),
                self.destination_type.type_id(),
                seeds
            ]
        };

        // Hash the preimage.
        let digest = N::hash_bhp1024(&preimage)?.to_bytes_le()?;
        // Ensure the digest is 32-bytes.
        ensure!(digest.len() == 32, "The digest for the ChaChaRng seed must be 32-bytes");

        // Construct the ChaChaRng seed.
        let mut chacha_seed = [0u8; 32];
        chacha_seed.copy_from_slice(&digest[..32]);

        // Construct the ChaChaRng.
        let mut rng = rand_chacha::ChaCha20Rng::from_seed(chacha_seed);

        // Sample a random element.
        let output = match self.destination_type {
            LiteralType::Address => Literal::Address(Address::new(Group::rand(&mut rng))),
            LiteralType::Boolean => Literal::Boolean(Boolean::rand(&mut rng)),
            LiteralType::Field => Literal::Field(Field::rand(&mut rng)),
            LiteralType::Group => Literal::Group(Group::rand(&mut rng)),
            LiteralType::I8 => Literal::I8(I8::rand(&mut rng)),
            LiteralType::I16 => Literal::I16(I16::rand(&mut rng)),
            LiteralType::I32 => Literal::I32(I32::rand(&mut rng)),
            LiteralType::I64 => Literal::I64(I64::rand(&mut rng)),
            LiteralType::I128 => Literal::I128(I128::rand(&mut rng)),
            LiteralType::U8 => Literal::U8(U8::rand(&mut rng)),
            LiteralType::U16 => Literal::U16(U16::rand(&mut rng)),
            LiteralType::U32 => Literal::U32(U32::rand(&mut rng)),
            LiteralType::U64 => Literal::U64(U64::rand(&mut rng)),
            LiteralType::U128 => Literal::U128(U128::rand(&mut rng)),
            LiteralType::Scalar => Literal::Scalar(Scalar::rand(&mut rng)),
            LiteralType::Signature => bail!("Cannot 'rand.chacha' into a 'signature'"),
            LiteralType::String => bail!("Cannot 'rand.chacha' into a 'string'"),
            LiteralType::Identifier => bail!("Cannot 'rand.chacha' into an 'identifier'"),
        };

        // Assign the value to the destination register.
        registers.store(stack, &self.destination, Value::Plaintext(Plaintext::from(output)))
    }

    /// Returns the digest seed of the ChaCha generator of the command: the first 32 bytes of the BLAKE2b-512
    /// digest, under `RAND_CHACHA_PERSONALIZATION`, of the block seed, the transition ID, the program ID, the
    /// function name, the nonce, the destination locator, the destination type ID, the number of operands as a
    /// `u16`, and the value of each operand.
    ///
    /// Returns an error unless `operand_values` holds one value for each operand.
    #[inline]
    pub fn digest_seed(
        &self,
        block_seed: &[u8; 32],
        transition_id: &N::TransitionID,
        program_id: &ProgramID<N>,
        function_name: &Identifier<N>,
        nonce: u64,
        operand_values: &[Value<N>],
    ) -> Result<[u8; 32]> {
        // Ensure there is one value for each operand.
        ensure!(operand_values.len() == self.operands.len(), "'rand.chacha' requires one value for each operand");

        let mut hasher = Blake2b512::new(&RAND_CHACHA_PERSONALIZATION);
        block_seed.write_le(&mut hasher)?;
        transition_id.write_le(&mut hasher)?;
        program_id.write_le(&mut hasher)?;
        function_name.write_le(&mut hasher)?;
        nonce.write_le(&mut hasher)?;
        self.destination.locator().write_le(&mut hasher)?;
        self.destination_type.type_id().write_le(&mut hasher)?;
        u16::try_from(operand_values.len())?.write_le(&mut hasher)?;
        operand_values.iter().try_for_each(|value| value.write_le(&mut hasher))?;

        // Take the first 32 bytes of the digest.
        let mut chacha_seed = [0u8; 32];
        chacha_seed.copy_from_slice(&hasher.finalize()[..32]);
        Ok(chacha_seed)
    }
}

impl<N: Network> Parser for RandChaCha<N> {
    /// Parses a string into an operation.
    #[inline]
    fn parse(string: &str) -> ParserResult<'_, Self> {
        /// Parses an operand from the string.
        fn parse_operand<N: Network>(string: &str) -> ParserResult<'_, Operand<N>> {
            // Parse the whitespace from the string.
            let (string, _) = Sanitizer::parse_whitespaces(string)?;
            // Parse the operand from the string.
            Operand::parse(string)
        }

        // Parse the whitespace and comments from the string.
        let (string, _) = Sanitizer::parse(string)?;
        // Parse the opcode from the string.
        let (string, _) = tag(*Self::opcode())(string)?;
        // Parse the operands from the string.
        let (string, operands) = many0(parse_operand)(string)?;

        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the "into" keyword from the string.
        let (string, _) = tag("into")(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the destination register from the string.
        let (string, destination) = Register::parse(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the "as" from the string.
        let (string, _) = tag("as")(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the destination register type from the string.
        let (string, destination_type) = LiteralType::parse(string)?;

        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the ";" from the string.
        let (string, _) = tag(";")(string)?;

        // Ensure the destination type is allowed.
        if matches!(destination_type, LiteralType::String | LiteralType::Identifier) {
            return map_res(fail, |_: ParserResult<Self>| {
                Err(error(format!("Failed to parse 'rand.chacha': '{destination_type}' is invalid")))
            })(string);
        }

        match operands.len() <= MAX_ADDITIONAL_SEEDS {
            true => Ok((string, Self { operands, destination, destination_type })),
            false => map_res(fail, |_: ParserResult<Self>| {
                Err(error("Failed to parse 'rand.chacha' opcode: too many operands"))
            })(string),
        }
    }
}

impl<N: Network> FromStr for RandChaCha<N> {
    type Err = Error;

    /// Parses a string into the command.
    #[inline]
    fn from_str(string: &str) -> Result<Self> {
        match Self::parse(string) {
            Ok((remainder, object)) => {
                // Ensure the remainder is empty.
                ensure!(remainder.is_empty(), "Failed to parse string. Found invalid character in: \"{remainder}\"");
                // Return the object.
                Ok(object)
            }
            Err(error) => bail!("Failed to parse string. {error}"),
        }
    }
}

impl<N: Network> Debug for RandChaCha<N> {
    /// Prints the command as a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for RandChaCha<N> {
    /// Prints the command to a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        // Ensure the number of operands is within the bounds.
        if self.operands.len() > MAX_ADDITIONAL_SEEDS {
            return Err(fmt::Error);
        }

        // Print the command.
        write!(f, "{} ", Self::opcode())?;
        self.operands.iter().try_for_each(|operand| write!(f, "{operand} "))?;
        write!(f, "into {} as {};", self.destination, self.destination_type)
    }
}

impl<N: Network> FromBytes for RandChaCha<N> {
    /// Reads the command from a buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the number of operands.
        let num_operands = u8::read_le(&mut reader)? as usize;

        // Ensure that the number of operands does not exceed the upper bound.
        if num_operands > MAX_ADDITIONAL_SEEDS {
            return Err(error(format!("The number of operands must be <= {MAX_ADDITIONAL_SEEDS}")));
        }

        // Initialize the vector for the operands.
        let mut operands = Vec::with_capacity(num_operands);
        // Read the operands.
        for _ in 0..num_operands {
            operands.push(Operand::read_le(&mut reader)?);
        }

        // Read the destination register.
        let destination = Register::read_le(&mut reader)?;
        // Read the destination register type.
        let destination_type = LiteralType::read_le(&mut reader)?;

        // Ensure the destination type is allowed.
        if matches!(destination_type, LiteralType::String | LiteralType::Identifier) {
            return Err(error(format!("Failed to parse 'rand.chacha': '{destination_type}' is invalid")));
        }

        // Return the command.
        Ok(Self { operands, destination, destination_type })
    }
}

impl<N: Network> ToBytes for RandChaCha<N> {
    /// Writes the operation to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Ensure the number of operands is within the bounds.
        if self.operands.len() > MAX_ADDITIONAL_SEEDS {
            return Err(error(format!("The number of operands must be <= {MAX_ADDITIONAL_SEEDS}")));
        }

        // Write the number of operands.
        u8::try_from(self.operands.len()).map_err(|e| error(e.to_string()))?.write_le(&mut writer)?;
        // Write the operands.
        self.operands.iter().try_for_each(|operand| operand.write_le(&mut writer))?;
        // Write the destination register.
        self.destination.write_le(&mut writer)?;
        // Write the destination register type.
        self.destination_type.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{network::MainnetV0, program::Register};

    type CurrentNetwork = MainnetV0;
    type TransitionID = <CurrentNetwork as Network>::TransitionID;

    /// The values of the two operands of [`PINNED_DIGEST_SEED_OF_TWO_OPERANDS_HEX`].
    const PINNED_OPERAND_VALUES: [&str; 2] = ["9876543210u64", "17field"];

    /// The digest seed of [`pinned_inputs`] with no operands, encoded as hex.
    const PINNED_DIGEST_SEED_OF_ZERO_OPERANDS_HEX: &str =
        "158102d9d56a05efebcf3f8aeec385db300b3cc8a7c4c8f73cecf456f64df61c";
    /// The digest seed of [`pinned_inputs`] with [`PINNED_OPERAND_VALUES`], encoded as hex.
    const PINNED_DIGEST_SEED_OF_TWO_OPERANDS_HEX: &str =
        "6ac198bbc2991512323b5cbb0f66357f1b95bf3a8a38d8017673e21b5ffb6cc1";

    /// The inputs of a digest seed.
    #[derive(Clone)]
    struct Inputs {
        block_seed: [u8; 32],
        /// The transition ID, as the integer of its field element.
        transition_id: u64,
        program_id: &'static str,
        function_name: &'static str,
        nonce: u64,
        locator: u64,
        destination_type: LiteralType,
        operand_values: Vec<&'static str>,
    }

    impl Inputs {
        fn transition_id(&self) -> TransitionID {
            TransitionID::from(Field::from_u64(self.transition_id))
        }

        fn program_id(&self) -> Result<ProgramID<CurrentNetwork>> {
            ProgramID::from_str(self.program_id)
        }

        fn function_name(&self) -> Result<Identifier<CurrentNetwork>> {
            Identifier::from_str(self.function_name)
        }

        fn operand_values(&self) -> Result<Vec<Value<CurrentNetwork>>> {
            self.operand_values.iter().map(|value| Value::from_str(value)).collect()
        }

        /// Returns a command with one operand for each operand value.
        fn command(&self) -> RandChaCha<CurrentNetwork> {
            command(self.operand_values.len(), self.locator, self.destination_type)
        }

        /// Returns the digest seed of the inputs.
        fn digest_seed(&self) -> Result<[u8; 32]> {
            self.command().digest_seed(
                &self.block_seed,
                &self.transition_id(),
                &self.program_id()?,
                &self.function_name()?,
                self.nonce,
                &self.operand_values()?,
            )
        }

        /// Returns the preimage of the digest seed of the inputs, from the bytes of each input.
        fn preimage(&self) -> Result<Vec<u8>> {
            let mut preimage = [
                &self.block_seed[..],
                &self.transition_id().to_bytes_le()?,
                &self.program_id()?.to_bytes_le()?,
                &self.function_name()?.to_bytes_le()?,
                &self.nonce.to_le_bytes(),
                &self.locator.to_le_bytes(),
                &[self.destination_type.type_id()],
                &u16::try_from(self.operand_values.len())?.to_le_bytes(),
            ]
            .concat();
            for value in self.operand_values()? {
                preimage.extend(value.to_bytes_le()?);
            }
            Ok(preimage)
        }
    }

    /// Returns a command with the given number of operands, destination locator and destination type.
    fn command(num_operands: usize, locator: u64, destination_type: LiteralType) -> RandChaCha<CurrentNetwork> {
        let operands = (0..num_operands as u64).map(|i| Operand::Register(Register::Locator(i))).collect();
        RandChaCha { operands, destination: Register::Locator(locator), destination_type }
    }

    /// Returns the block seed whose byte `i` is `start + 3 * i`, modulo 256.
    fn block_seed_pattern(start: u8) -> [u8; 32] {
        let mut block_seed = [0u8; 32];
        let mut value = start;
        for byte in block_seed.iter_mut() {
            *byte = value;
            value = value.wrapping_add(3);
        }
        block_seed
    }

    /// Returns the inputs of the pinned seeds, with the given operand values.
    fn pinned_inputs(operand_values: &[&'static str]) -> Inputs {
        Inputs {
            block_seed: block_seed_pattern(100),
            transition_id: 1234567890,
            program_id: "lottery.aleo",
            function_name: "draw",
            nonce: 0x0123_4567_89ab_cdef,
            locator: 3,
            destination_type: LiteralType::U64,
            operand_values: operand_values.to_vec(),
        }
    }

    /// Returns the bytes of the values of [`PINNED_OPERAND_VALUES`]. Each one is the variant of a plaintext
    /// value, the variant of a literal plaintext, the variant of the literal type and the bytes of the literal.
    fn pinned_operand_value_bytes() -> [Vec<u8>; 2] {
        let mut field = vec![0x00, 0x00, 0x02, 0x00, 0x11];
        field.resize(4 + 32, 0x00);
        [vec![0x00, 0x00, 0x0c, 0x00, 0xea, 0x16, 0xb0, 0x4c, 0x02, 0x00, 0x00, 0x00], field]
    }

    /// Returns the preimage of the digest seed of [`pinned_inputs`] with the given bytes of the number of
    /// operands and of the operand values.
    fn pinned_preimage(num_operands: [u8; 2], operand_value_bytes: &[Vec<u8>]) -> Vec<u8> {
        let mut preimage = [
            &block_seed_pattern(100)[..],
            // The transition ID: the field element 1234567890.
            &[0xd2, 0x02, 0x96, 0x49],
            &[0x00; 28],
            // The program ID: the name and the network, each after its length.
            b"\x07lottery\x04aleo",
            // The function name, after its length.
            b"\x04draw",
            // The nonce.
            &[0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01],
            // The destination locator.
            &[0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            // The destination type ID.
            &[0x0c],
            &num_operands,
        ]
        .concat();
        operand_value_bytes.iter().for_each(|bytes| preimage.extend(bytes));
        preimage
    }

    /// Returns the given bytes, encoded as hex.
    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Prints the given bytes under the given name, as the line `VECTOR <name> <hex>`.
    ///
    /// A check outside of these tests reads the lines, which `--nocapture` shows, to recompute the pinned values.
    fn print_vector(name: &str, bytes: &[u8]) {
        println!("VECTOR {name} {}", encode_hex(bytes));
    }

    fn valid_destination_types() -> &'static [LiteralType] {
        &[
            LiteralType::Address,
            LiteralType::Boolean,
            LiteralType::Field,
            LiteralType::Group,
            LiteralType::I8,
            LiteralType::I16,
            LiteralType::I32,
            LiteralType::I64,
            LiteralType::I128,
            LiteralType::U8,
            LiteralType::U16,
            LiteralType::U32,
            LiteralType::U64,
            LiteralType::U128,
            LiteralType::Scalar,
        ]
    }

    #[test]
    fn test_parse() {
        for destination_type in valid_destination_types() {
            let instruction = format!("rand.chacha into r1 as {destination_type};");
            let (string, rand) = RandChaCha::<CurrentNetwork>::parse(&instruction).unwrap();
            assert!(string.is_empty(), "Parser did not consume all of the string: '{string}'");
            assert_eq!(rand.operands.len(), 0, "The number of operands is incorrect");
            assert_eq!(rand.destination, Register::Locator(1), "The destination is incorrect");
            assert_eq!(rand.destination_type, *destination_type, "The destination type is incorrect");

            let instruction = format!("rand.chacha r0 into r1 as {destination_type};");
            let (string, rand) = RandChaCha::<CurrentNetwork>::parse(&instruction).unwrap();
            assert!(string.is_empty(), "Parser did not consume all of the string: '{string}'");
            assert_eq!(rand.operands.len(), 1, "The number of operands is incorrect");
            assert_eq!(rand.operands[0], Operand::Register(Register::Locator(0)), "The first operand is incorrect");
            assert_eq!(rand.destination, Register::Locator(1), "The second operand is incorrect");
            assert_eq!(rand.destination_type, *destination_type, "The destination type is incorrect");

            let instruction = format!("rand.chacha r0 r1 into r2 as {destination_type};");
            let (string, rand) = RandChaCha::<CurrentNetwork>::parse(&instruction).unwrap();
            assert!(string.is_empty(), "Parser did not consume all of the string: '{string}'");
            assert_eq!(rand.operands.len(), 2, "The number of operands is incorrect");
            assert_eq!(rand.operands[0], Operand::Register(Register::Locator(0)), "The first operand is incorrect");
            assert_eq!(rand.operands[1], Operand::Register(Register::Locator(1)), "The first operand is incorrect");
            assert_eq!(rand.destination, Register::Locator(2), "The second operand is incorrect");
            assert_eq!(rand.destination_type, *destination_type, "The destination type is incorrect");
        }
    }

    #[test]
    fn test_pinned_digest_seed() -> Result<()> {
        for (name, operand_values, pinned) in [
            ("zero_operands", &[][..], PINNED_DIGEST_SEED_OF_ZERO_OPERANDS_HEX),
            ("two_operands", &PINNED_OPERAND_VALUES[..], PINNED_DIGEST_SEED_OF_TWO_OPERANDS_HEX),
        ] {
            let inputs = pinned_inputs(operand_values);
            let seed = inputs.digest_seed()?;
            assert_eq!(encode_hex(&seed), pinned);

            for (i, value) in inputs.operand_values()?.iter().enumerate() {
                print_vector(&format!("rand_chacha_seed.{name}.operand_value.{i}"), &value.to_bytes_le()?);
            }
            print_vector(&format!("rand_chacha_seed.{name}"), &seed);
        }
        let inputs = pinned_inputs(&[]);
        print_vector("rand_chacha_seed.transition_id", &inputs.transition_id().to_bytes_le()?);
        print_vector("rand_chacha_seed.program_id", &inputs.program_id()?.to_bytes_le()?);
        print_vector("rand_chacha_seed.function_name", &inputs.function_name()?.to_bytes_le()?);
        Ok(())
    }

    #[test]
    fn test_digest_seed_matches_the_definition() -> Result<()> {
        let operand_value_bytes = pinned_operand_value_bytes();
        for (operand_values, num_operands, operand_value_bytes, size) in [
            (&[][..], [0x00, 0x00], &[][..], 101),
            (&PINNED_OPERAND_VALUES[..], [0x02, 0x00], &operand_value_bytes[..], 149),
        ] {
            let inputs = pinned_inputs(operand_values);
            for (value, bytes) in inputs.operand_values()?.iter().zip_eq(operand_value_bytes) {
                assert_eq!(&value.to_bytes_le()?, bytes);
            }

            let preimage = pinned_preimage(num_operands, operand_value_bytes);
            assert_eq!(preimage.len(), size);
            assert_eq!(preimage, inputs.preimage()?);

            let digest = Blake2b512::hash(&preimage, b"AleoRandChaCha00");
            assert_eq!(inputs.digest_seed()?, digest[..32]);
        }
        Ok(())
    }

    #[test]
    fn test_digest_seed_at_the_bounds() -> Result<()> {
        let operand_values = [vec![], vec!["{ first: 1u8, second: [2field, 3field] }"], vec![
            "[true, false]",
            "{ program_id: credits.aleo, function_name: fee_public, arguments: [4u64, 5u64] }",
        ]];
        for destination_type in valid_destination_types() {
            for (nonce, locator) in [(0, 0), (0, u64::MAX), (u64::MAX, 0), (u64::MAX, u64::MAX)] {
                for (block_seed, transition_id) in [([0x00; 32], 0), ([0xff; 32], u64::MAX)] {
                    for operand_values in &operand_values {
                        let inputs = Inputs {
                            block_seed,
                            transition_id,
                            nonce,
                            locator,
                            destination_type: *destination_type,
                            operand_values: operand_values.clone(),
                            ..pinned_inputs(&[])
                        };
                        let digest = Blake2b512::hash(&inputs.preimage()?, b"AleoRandChaCha00");
                        assert_eq!(inputs.digest_seed()?, digest[..32]);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_seed_changes_with_each_input() -> Result<()> {
        let base = pinned_inputs(&PINNED_OPERAND_VALUES);
        let inputs = [
            base.clone(),
            Inputs { block_seed: block_seed_pattern(101), ..base.clone() },
            Inputs { transition_id: base.transition_id + 1, ..base.clone() },
            Inputs { program_id: "lottery2.aleo", ..base.clone() },
            Inputs { function_name: "draw2", ..base.clone() },
            Inputs { nonce: base.nonce + 1, ..base.clone() },
            Inputs { locator: base.locator + 1, ..base.clone() },
            // The nonce and the destination locator, swapped.
            Inputs { nonce: base.locator, locator: base.nonce, ..base.clone() },
            Inputs { destination_type: LiteralType::U32, ..base.clone() },
            Inputs { operand_values: vec!["9876543211u64", "17field"], ..base.clone() },
            Inputs { operand_values: vec!["9876543210u64", "18field"], ..base.clone() },
            // The operand values, swapped.
            Inputs { operand_values: vec!["17field", "9876543210u64"], ..base.clone() },
            // Fewer operands.
            Inputs { operand_values: vec!["9876543210u64"], ..base.clone() },
            Inputs { operand_values: vec!["17field"], ..base.clone() },
            Inputs { operand_values: vec![], ..base.clone() },
            // A byte that moves between two adjacent operand values.
            Inputs { operand_values: vec!["\"ab\"", "\"c\""], ..base.clone() },
            Inputs { operand_values: vec!["\"a\"", "\"bc\""], ..base.clone() },
            // An element that moves between two adjacent operand values.
            Inputs { operand_values: vec!["[1u8, 2u8]", "[3u8]"], ..base.clone() },
            Inputs { operand_values: vec!["[1u8]", "[2u8, 3u8]"], ..base.clone() },
        ];
        let seeds = inputs.iter().map(Inputs::digest_seed).collect::<Result<Vec<_>>>()?;
        for (i, seed) in seeds.iter().enumerate() {
            for other in &seeds[i + 1..] {
                assert_ne!(seed, other);
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_seed_rejects_a_wrong_number_of_operand_values() -> Result<()> {
        let inputs = pinned_inputs(&PINNED_OPERAND_VALUES);
        let (transition_id, program_id, function_name) =
            (inputs.transition_id(), inputs.program_id()?, inputs.function_name()?);
        let operand_values = inputs.operand_values()?;
        for (num_operands, num_values) in [(0, 0), (0, 1), (1, 0), (1, 1), (1, 2), (2, 1), (2, 2)] {
            let seed = command(num_operands, inputs.locator, inputs.destination_type).digest_seed(
                &inputs.block_seed,
                &transition_id,
                &program_id,
                &function_name,
                inputs.nonce,
                &operand_values[..num_values],
            );
            assert_eq!(seed.is_ok(), num_operands == num_values);
        }
        Ok(())
    }
}
