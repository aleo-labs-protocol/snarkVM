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

use crate::{
    FinalizeRegistersState,
    FinalizeStoreTrait,
    Opcode,
    Operand,
    RegistersCircuit,
    RegistersTrait,
    StackTrait,
};
use console::{
    algorithms::ECDSAP521Sha512,
    network::prelude::*,
    program::{
        Boolean,
        Identifier,
        Literal,
        LiteralType,
        Locator,
        Plaintext,
        PlaintextType,
        Register,
        RegisterType,
        Value,
    },
};
use snarkvm_utilities::bytes_from_bits_le;

/// Computes whether `signature` is a valid ECDSA signature over NIST P-521 for `public_key`
/// on the SHA-512 digest of the raw bits of `message`, storing the outcome in `destination`.
///
/// The `signature` is a `[u8; 132u32]` array holding `r || s`, where each scalar is big-endian.
/// The `public_key` is a `[u8; 67u32]` array holding a compressed SEC1 point.
/// The `message` is any plaintext whose raw bits are byte-aligned.
///
/// A signature or key that does not parse produces `false`.
/// The value of `s` is not normalized, so `(r, s)` and `(r, n - s)` are both valid.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ECDSAVerifyP521Sha512<N: Network> {
    /// The operands.
    operands: Vec<Operand<N>>,
    /// The destination register.
    destination: Register<N>,
}

impl<N: Network> ECDSAVerifyP521Sha512<N> {
    /// Initializes a new `ecdsa.verify.p521.sha512` instruction.
    #[inline]
    pub fn new(operands: Vec<Operand<N>>, destination: Register<N>) -> Result<Self> {
        // Sanity check the number of operands.
        ensure!(operands.len() == 3, "Instruction '{}' must have three operands", Self::opcode());
        // Return the instruction.
        Ok(Self { operands, destination })
    }

    /// Returns the opcode.
    #[inline]
    pub const fn opcode() -> Opcode {
        Opcode::ECDSA("ecdsa.verify.p521.sha512")
    }

    /// Returns the operands in the operation.
    #[inline]
    pub fn operands(&self) -> &[Operand<N>] {
        // Sanity check that there are exactly three operands.
        debug_assert!(self.operands.len() == 3, "Instruction '{}' must have three operands", Self::opcode());
        // Return the operands.
        &self.operands
    }

    /// Returns the destination register.
    #[inline]
    pub fn destinations(&self) -> Vec<Register<N>> {
        vec![self.destination.clone()]
    }

    /// Returns whether this instruction refers to an external struct.
    #[inline]
    pub fn contains_external_struct(&self) -> bool {
        false
    }
}

/// Evaluates an `ecdsa.verify.p521.sha512` operation.
///
/// This allows running the verification without the machinery of stacks and registers.
/// This is necessary for the Leo interpreter.
///
/// Returns an error if an operand does not have the type that the instruction requires.
/// Returns `false` if the signature or the public key does not parse, or if the signature is invalid.
pub fn evaluate_ecdsa_p521_sha512_verification<N: Network>(
    signature: &Value<N>,
    public_key: &Value<N>,
    message: &Value<N>,
) -> Result<bool> {
    // Returns the bytes of a one-dimensional byte array of the given length.
    let to_bytes = |value: &Value<N>, length: usize, name: &str| -> Result<Vec<u8>> {
        let bytes = match value {
            Value::Plaintext(Plaintext::Array(elements, _)) if elements.len() == length => elements
                .iter()
                .map(|element| match element {
                    Plaintext::Literal(Literal::U8(byte), _) => Some(**byte),
                    _ => None,
                })
                .collect::<Option<Vec<u8>>>(),
            _ => None,
        };
        bytes.ok_or_else(|| {
            anyhow!("Instruction '{}' expects a {length}-byte {name} array", ECDSAVerifyP521Sha512::<N>::opcode())
        })
    };
    let signature = to_bytes(signature, ECDSAP521Sha512::SIGNATURE_SIZE_IN_BYTES, "signature")?;
    let public_key = to_bytes(public_key, ECDSAP521Sha512::VERIFYING_KEY_SIZE_IN_BYTES, "public key")?;

    // Retrieve the raw bits of the message.
    let Value::Plaintext(message) = message else {
        bail!("Instruction '{}' expects a plaintext message", ECDSAVerifyP521Sha512::<N>::opcode())
    };
    let message_bits = message.to_bits_raw_le();
    ensure!(
        message_bits.len() % 8 == 0,
        "Instruction '{}' expects a message of a multiple of 8 bits, found {} bits",
        ECDSAVerifyP521Sha512::<N>::opcode(),
        message_bits.len()
    );

    Ok(ECDSAP521Sha512::verify(&public_key, &signature, &bytes_from_bits_le(&message_bits)).is_ok())
}

impl<N: Network> ECDSAVerifyP521Sha512<N> {
    /// Evaluates the instruction.
    #[inline]
    pub fn evaluate(&self, _stack: &impl StackTrait<N>, _registers: &mut impl RegistersTrait<N>) -> Result<()> {
        bail!("Instruction '{}' is currently only supported in finalize", Self::opcode());
    }

    /// Executes the instruction.
    #[inline]
    pub fn execute<A: circuit::Aleo<Network = N>>(
        &self,
        _stack: &impl StackTrait<N>,
        _registers: &mut impl RegistersCircuit<N, A>,
    ) -> Result<()> {
        bail!("Instruction '{}' is currently only supported in finalize", Self::opcode());
    }

    /// Finalizes the instruction.
    #[inline]
    pub fn finalize(
        &self,
        stack: &impl StackTrait<N>,
        _store: Option<&dyn FinalizeStoreTrait<N>>,
        registers: &mut impl FinalizeRegistersState<N>,
    ) -> Result<()> {
        // Ensure the number of operands is correct.
        if self.operands.len() != 3 {
            bail!("Instruction '{}' expects 3 operands, found {} operands", Self::opcode(), self.operands.len())
        }

        // Retrieve the inputs.
        let signature = registers.load(stack, &self.operands[0])?;
        let public_key = registers.load(stack, &self.operands[1])?;
        let message = registers.load(stack, &self.operands[2])?;

        // Perform the verification.
        let output = evaluate_ecdsa_p521_sha512_verification(&signature, &public_key, &message)?;
        let output = Literal::Boolean(Boolean::new(output));

        // Store the output.
        registers.store_literal(stack, &self.destination, output)
    }

    /// Returns the output type from the given program and input types.
    #[inline]
    pub fn output_types(
        &self,
        stack: &impl StackTrait<N>,
        input_types: &[RegisterType<N>],
    ) -> Result<Vec<RegisterType<N>>> {
        // Ensure the number of input types is correct.
        if input_types.len() != 3 {
            bail!("Instruction '{}' expects 3 inputs, found {} inputs", Self::opcode(), input_types.len())
        }

        // Ensure the signature and the public key are one-dimensional byte arrays of the expected lengths.
        for (index, name, length) in [
            (0, "first", ECDSAP521Sha512::SIGNATURE_SIZE_IN_BYTES),
            (1, "second", ECDSAP521Sha512::VERIFYING_KEY_SIZE_IN_BYTES),
        ] {
            match &input_types[index] {
                RegisterType::Plaintext(PlaintextType::Array(array_type))
                    if array_type.next_element_type() == &PlaintextType::Literal(LiteralType::U8)
                        && **array_type.length() as usize == length => {}
                invalid_input_type => bail!(
                    "Instruction '{}' expects the {name} input to be a [u8; {length}u32] array. Found '{invalid_input_type}'",
                    Self::opcode(),
                ),
            }
        }

        // Ensure the message is a plaintext.
        if !matches!(&input_types[2], RegisterType::Plaintext(_)) {
            bail!(
                "Instruction '{}' expects the third input to be a plaintext. Found '{}'",
                Self::opcode(),
                input_types[2]
            )
        }

        // A helper to get a struct declaration.
        let get_struct = |identifier: &Identifier<N>| stack.program().get_struct(identifier).cloned();

        // A helper to get an external struct declaration.
        let get_external_struct = |locator: &Locator<N>| {
            stack.get_external_stack(locator.program_id())?.program().get_struct(locator.resource()).cloned()
        };

        // A helper to get a record declaration.
        let get_record = |identifier: &Identifier<N>| stack.program().get_record(identifier).cloned();

        // A helper to get an external record declaration.
        let get_external_record = |locator: &Locator<N>| {
            stack.get_external_stack(locator.program_id())?.program().get_record(locator.resource()).cloned()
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

        // Ensure the raw bits of the message are byte-aligned.
        let size_in_bits = input_types[2].size_in_bits_raw(
            &get_struct,
            &get_external_struct,
            &get_record,
            &get_external_record,
            &get_future,
        )?;
        ensure!(
            size_in_bits % 8 == 0,
            "Expected a multiple of 8 bits for '{}', found '{size_in_bits}'",
            Self::opcode()
        );

        Ok(vec![RegisterType::Plaintext(PlaintextType::Literal(LiteralType::Boolean))])
    }
}

impl<N: Network> Parser for ECDSAVerifyP521Sha512<N> {
    /// Parses a string into an operation.
    #[inline]
    fn parse(string: &str) -> ParserResult<'_, Self> {
        // Parse the opcode from the string.
        let (string, _) = tag(*Self::opcode())(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the first operand from the string.
        let (string, first) = Operand::parse(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the second operand from the string.
        let (string, second) = Operand::parse(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the third operand from the string.
        let (string, third) = Operand::parse(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the "into" from the string.
        let (string, _) = tag("into")(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the destination register from the string.
        let (string, destination) = Register::parse(string)?;

        Ok((string, Self { operands: vec![first, second, third], destination }))
    }
}

impl<N: Network> FromStr for ECDSAVerifyP521Sha512<N> {
    type Err = Error;

    /// Parses a string into an operation.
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

impl<N: Network> Debug for ECDSAVerifyP521Sha512<N> {
    /// Prints the operation as a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for ECDSAVerifyP521Sha512<N> {
    /// Prints the operation to a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        // Ensure the number of operands is 3.
        if self.operands.len() != 3 {
            return Err(fmt::Error);
        }
        // Print the operation.
        write!(f, "{} ", Self::opcode())?;
        self.operands.iter().try_for_each(|operand| write!(f, "{operand} "))?;
        write!(f, "into {}", self.destination)
    }
}

impl<N: Network> FromBytes for ECDSAVerifyP521Sha512<N> {
    /// Reads the operation from a buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Initialize the vector for the operands.
        let mut operands = Vec::with_capacity(3);
        // Read the operands.
        for _ in 0..3 {
            operands.push(Operand::read_le(&mut reader)?);
        }
        // Read the destination register.
        let destination = Register::read_le(&mut reader)?;

        // Return the operation.
        Ok(Self { operands, destination })
    }
}

impl<N: Network> ToBytes for ECDSAVerifyP521Sha512<N> {
    /// Writes the operation to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Ensure the number of operands is 3.
        if self.operands.len() != 3 {
            return Err(error(format!("The number of operands must be 3, found {}", self.operands.len())));
        }
        // Write the operands.
        self.operands.iter().try_for_each(|operand| operand.write_le(&mut writer))?;
        // Write the destination register.
        self.destination.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Instruction;
    use console::{network::MainnetV0, types::U8};

    type CurrentNetwork = MainnetV0;

    /// The compressed public key of the first test group of Wycheproof `ecdsa_secp521r1_sha512_test.json`.
    const PUBLIC_KEY: &str = "02012a908bfc5b70e17bdfae74294994808bf2a42dab59af8b0523a026d640a2a3d6d344520b62177e2cfa339ca42fb0883ec425904fbda2833a3b5b0a9a00811365d8";

    fn decode_hex(string: &str) -> Vec<u8> {
        // The test constants are well-formed hex strings.
        (0..string.len()).step_by(2).map(|i| u8::from_str_radix(&string[i..i + 2], 16).unwrap()).collect()
    }

    fn byte_array(bytes: &[u8]) -> Value<CurrentNetwork> {
        Value::Plaintext(Plaintext::Array(
            bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
            Default::default(),
        ))
    }

    #[test]
    fn test_parse() {
        let (string, is) =
            ECDSAVerifyP521Sha512::<CurrentNetwork>::parse("ecdsa.verify.p521.sha512 r0 r1 r2 into r3").unwrap();
        assert!(string.is_empty(), "Parser did not consume all of the string: '{string}'");
        assert_eq!(is.operands.len(), 3, "The number of operands is incorrect");
        assert_eq!(is.operands[0], Operand::Register(Register::Locator(0)), "The first operand is incorrect");
        assert_eq!(is.operands[1], Operand::Register(Register::Locator(1)), "The second operand is incorrect");
        assert_eq!(is.operands[2], Operand::Register(Register::Locator(2)), "The third operand is incorrect");
        assert_eq!(is.destination, Register::Locator(3), "The destination register is incorrect");

        // Too few operands, or a missing destination, do not parse.
        for invalid in ["ecdsa.verify.p521.sha512 r0 r1 into r3", "ecdsa.verify.p521.sha512 r0 r1 r2"] {
            assert!(ECDSAVerifyP521Sha512::<CurrentNetwork>::from_str(invalid).is_err());
        }
    }

    #[test]
    fn test_display_and_bytes_round_trip() -> Result<()> {
        for string in ["ecdsa.verify.p521.sha512 r0 r1 r2 into r3", "ecdsa.verify.p521.sha512 r5.sig r5.key r6 into r7"]
        {
            let expected = ECDSAVerifyP521Sha512::<CurrentNetwork>::from_str(string)?;
            assert_eq!(string, expected.to_string());

            let bytes = expected.to_bytes_le()?;
            assert_eq!(expected, ECDSAVerifyP521Sha512::from_bytes_le(&bytes)?);

            // The instruction is parsed, printed, and encoded through the `Instruction` enum.
            let instruction = Instruction::<CurrentNetwork>::from_str(&format!("{string};"))?;
            assert!(matches!(instruction, Instruction::ECDSAVerifyP521Sha512(_)));
            assert_eq!(format!("{string};"), instruction.to_string());
            let bytes = instruction.to_bytes_le()?;
            assert_eq!(instruction, Instruction::from_bytes_le(&bytes)?);
            // The opcode index is the last in the instruction list.
            let index = u16::try_from(Instruction::<CurrentNetwork>::OPCODES.len() - 1)?;
            assert_eq!(bytes[..2], index.to_le_bytes());
        }
        Ok(())
    }

    #[test]
    fn test_evaluate_operand_shapes() -> Result<()> {
        let public_key = byte_array(&decode_hex(PUBLIC_KEY));
        let signature = byte_array(&[0; 132]);
        let message = byte_array(b"123400");

        // A well-formed signature that does not verify produces `false`.
        assert!(!evaluate_ecdsa_p521_sha512_verification(&signature, &public_key, &message)?);

        // Operands of the wrong shape produce an error.
        let nested = Value::<CurrentNetwork>::Plaintext(Plaintext::Array(
            vec![Plaintext::from([U8::new(0)]); 132],
            Default::default(),
        ));
        for (signature, public_key) in [
            (&nested, &public_key),
            (&byte_array(&[0; 131]), &public_key),
            (&signature, &byte_array(&[2; 66])),
            (&signature, &byte_array(&[2; 133])),
        ] {
            assert!(evaluate_ecdsa_p521_sha512_verification(signature, public_key, &message).is_err());
        }
        Ok(())
    }
}
