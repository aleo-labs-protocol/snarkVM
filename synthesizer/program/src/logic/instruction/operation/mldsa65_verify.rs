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
    algorithms::MLDSA65,
    network::prelude::*,
    program::{
        ArrayType,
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
    types::U32,
};
use snarkvm_utilities::bytes_from_bits_le;

/// The number of `u8` arrays that hold an ML-DSA-65 signature.
///
/// A signature is longer than the largest array, so it is split into equal parts.
pub const MLDSA65_SIGNATURE_NUM_PARTS: usize = 3;
/// The length of each `u8` array that holds part of an ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_PART_SIZE_IN_BYTES: usize = MLDSA65::SIGNATURE_SIZE_IN_BYTES / MLDSA65_SIGNATURE_NUM_PARTS;

// The signature must split into parts of equal length.
const _: () =
    assert!(MLDSA65_SIGNATURE_NUM_PARTS * MLDSA65_SIGNATURE_PART_SIZE_IN_BYTES == MLDSA65::SIGNATURE_SIZE_IN_BYTES);

/// Computes whether `signature` is a valid ML-DSA-65 signature on `message` under `public_key`.
///
/// The `signature` is a `[[u8; 1103u32]; 3u32]` whose three arrays, concatenated, hold the encoded signature.
/// The `public_key` is a `[u8; 1952u32]` that holds the encoded verifying key.
/// The `message` is the raw bits of any plaintext whose size in raw bits is a multiple of 8.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MLDSA65Verify<N: Network> {
    /// The operands.
    operands: Vec<Operand<N>>,
    /// The destination register.
    destination: Register<N>,
}

impl<N: Network> MLDSA65Verify<N> {
    /// Initializes a new `mldsa65.verify` instruction.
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
        Opcode::MLDSA("mldsa65.verify")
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

    /// Returns the only accepted type of the signature operand, `[[u8; 1103u32]; 3u32]`.
    pub fn signature_type() -> Result<PlaintextType<N>> {
        Ok(PlaintextType::Array(ArrayType::new(PlaintextType::Literal(LiteralType::U8), vec![
            U32::new(u32::try_from(MLDSA65_SIGNATURE_NUM_PARTS)?),
            U32::new(u32::try_from(MLDSA65_SIGNATURE_PART_SIZE_IN_BYTES)?),
        ])?))
    }

    /// Returns the only accepted type of the public key operand, `[u8; 1952u32]`.
    pub fn public_key_type() -> Result<PlaintextType<N>> {
        Ok(PlaintextType::Array(ArrayType::new(PlaintextType::Literal(LiteralType::U8), vec![U32::new(
            u32::try_from(MLDSA65::VERIFYING_KEY_SIZE_IN_BYTES)?,
        )])?))
    }
}

/// Returns the `u8` elements of `value` in order, if `value` is a plaintext array, possibly nested, of `u8`s.
///
/// These are the bytes of the raw bits of `value`. Reading them directly avoids building the bit vector.
fn u8_elements<N: Network>(value: &Value<N>) -> Option<Vec<u8>> {
    fn collect<N: Network>(plaintext: &Plaintext<N>, bytes: &mut Vec<u8>) -> bool {
        match plaintext {
            Plaintext::Literal(Literal::U8(byte), _) => {
                bytes.push(**byte);
                true
            }
            Plaintext::Array(elements, _) => elements.iter().all(|element| collect(element, bytes)),
            _ => false,
        }
    }
    let Value::Plaintext(plaintext @ Plaintext::Array(..)) = value else { return None };
    let mut bytes = Vec::new();
    collect(plaintext, &mut bytes).then_some(bytes)
}

/// Evaluates an ML-DSA-65 signature verification.
///
/// This allows running the verification without the machinery of stacks and registers.
/// This is necessary for the Leo interpreter.
///
/// The key and signature are read from the `u8` elements of their arrays. A key or signature that is not an array
/// of `u8`s, has the wrong length, or does not decode, gives `false`. The message is read from its raw bits, which
/// must be a whole number of bytes.
pub fn evaluate_mldsa65_verification<N: Network>(
    signature: &Value<N>,
    public_key: &Value<N>,
    message: &Value<N>,
) -> Result<bool> {
    let message = match u8_elements(message) {
        Some(bytes) => bytes,
        None => {
            let bits = message.to_bits_raw_le();
            ensure!(
                bits.len().is_multiple_of(8),
                "Instruction '{}' expects a message whose size in bits is a multiple of 8, found '{}'",
                MLDSA65Verify::<N>::opcode(),
                bits.len()
            );
            bytes_from_bits_le(&bits)
        }
    };
    let (Some(signature), Some(public_key)) = (u8_elements(signature), u8_elements(public_key)) else {
        return Ok(false);
    };
    Ok(MLDSA65::verify(&public_key, &message, &signature))
}

impl<N: Network> MLDSA65Verify<N> {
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
        let output = evaluate_mldsa65_verification(&signature, &public_key, &message)?;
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

        // Enforce the exact type of the signature.
        let signature_type = Self::signature_type()?;
        ensure!(
            matches!(&input_types[0], RegisterType::Plaintext(plaintext_type) if *plaintext_type == signature_type),
            "Instruction '{}' expects the first input to be a '{signature_type}'. Found '{}'",
            Self::opcode(),
            input_types[0]
        );

        // Enforce the exact type of the public key.
        let public_key_type = Self::public_key_type()?;
        ensure!(
            matches!(&input_types[1], RegisterType::Plaintext(plaintext_type) if *plaintext_type == public_key_type),
            "Instruction '{}' expects the second input to be a '{public_key_type}'. Found '{}'",
            Self::opcode(),
            input_types[1]
        );

        // Enforce that the message is a plaintext.
        ensure!(
            matches!(&input_types[2], RegisterType::Plaintext(_)),
            "Instruction '{}' expects the third input to be a plaintext. Found '{}'",
            Self::opcode(),
            input_types[2]
        );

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

        // Enforce that the message is a whole number of bytes.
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

impl<N: Network> Parser for MLDSA65Verify<N> {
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

impl<N: Network> FromStr for MLDSA65Verify<N> {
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

impl<N: Network> Debug for MLDSA65Verify<N> {
    /// Prints the operation as a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for MLDSA65Verify<N> {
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

impl<N: Network> FromBytes for MLDSA65Verify<N> {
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

impl<N: Network> ToBytes for MLDSA65Verify<N> {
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
    use console::{network::MainnetV0, types::U8};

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

    /// Returns `bytes` as a `[u8; N]` value.
    fn byte_array(bytes: &[u8]) -> Plaintext<CurrentNetwork> {
        Plaintext::Array(
            bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
            Default::default(),
        )
    }

    /// Returns `bytes` as a `[[u8; bytes.len() / parts]; parts]` value.
    fn nested_byte_array(bytes: &[u8], parts: usize) -> Value<CurrentNetwork> {
        Value::Plaintext(Plaintext::Array(
            bytes.chunks(bytes.len() / parts).map(byte_array).collect(),
            Default::default(),
        ))
    }

    #[test]
    fn test_parse() {
        let (string, is) = MLDSA65Verify::<CurrentNetwork>::parse("mldsa65.verify r0 r1 r2 into r3").unwrap();
        assert!(string.is_empty(), "Parser did not consume all of the string: '{string}'");
        assert_eq!(is.operands.len(), 3, "The number of operands is incorrect");
        assert_eq!(is.operands[0], Operand::Register(Register::Locator(0)), "The first operand is incorrect");
        assert_eq!(is.operands[1], Operand::Register(Register::Locator(1)), "The second operand is incorrect");
        assert_eq!(is.operands[2], Operand::Register(Register::Locator(2)), "The third operand is incorrect");
        assert_eq!(is.destination, Register::Locator(3), "The destination register is incorrect");
        assert_eq!(is.to_string(), "mldsa65.verify r0 r1 r2 into r3");

        // Each operand is required.
        assert!(MLDSA65Verify::<CurrentNetwork>::from_str("mldsa65.verify r0 r1 into r3").is_err());
    }

    #[test]
    fn test_bytes() -> Result<()> {
        let expected = MLDSA65Verify::<CurrentNetwork>::from_str("mldsa65.verify r0 r1 r2 into r3")?;
        let bytes = expected.to_bytes_le()?;
        assert_eq!(MLDSA65Verify::<CurrentNetwork>::from_bytes_le(&bytes)?, expected);
        Ok(())
    }

    #[test]
    fn test_instruction_bytes() -> Result<()> {
        let instruction = crate::Instruction::<CurrentNetwork>::from_str("mldsa65.verify r0 r1 r2 into r3;")?;
        assert_eq!(instruction.to_string(), "mldsa65.verify r0 r1 r2 into r3;");
        let bytes = instruction.to_bytes_le()?;
        // The opcode is appended after every existing opcode, so its index is the last one.
        assert_eq!(bytes[..2], 130u16.to_le_bytes());
        assert_eq!(crate::Instruction::<CurrentNetwork>::from_bytes_le(&bytes)?, instruction);
        Ok(())
    }

    #[test]
    fn test_signature_encodes_as_a_value() {
        // Each element of an array is encoded with a 16-bit length, so each part of the signature must fit in
        // `u16::MAX` bits for a signature to be passed as an input or stored in a mapping.
        let part = byte_array(&[0; MLDSA65_SIGNATURE_PART_SIZE_IN_BYTES]);
        assert!(part.to_bits_le().len() <= usize::from(u16::MAX));
        // Encoding the whole signature halts if a part is too large.
        nested_byte_array(&[0; MLDSA65::SIGNATURE_SIZE_IN_BYTES], 3).to_bits_le();
    }

    #[test]
    fn test_operand_types() -> Result<()> {
        assert_eq!(MLDSA65Verify::<CurrentNetwork>::signature_type()?.to_string(), "[[u8; 1103u32]; 3u32]");
        assert_eq!(MLDSA65Verify::<CurrentNetwork>::public_key_type()?.to_string(), "[u8; 1952u32]");
        Ok(())
    }

    #[test]
    fn test_evaluate_acvp_vectors() -> Result<()> {
        let key = vector("valid_public_key");
        let message = vector("valid_message");
        let signature = vector("valid_signature");
        let verify = |signature: &[u8], key: &[u8], message: &Value<CurrentNetwork>| {
            evaluate_mldsa65_verification(&nested_byte_array(signature, 3), &Value::Plaintext(byte_array(key)), message)
        };

        // The message is read from its raw bits, so its shape does not matter.
        assert!(verify(&signature, &key, &Value::Plaintext(byte_array(&message)))?);
        assert!(verify(&signature, &key, &nested_byte_array(&message, 5))?);

        // A flipped bit in the message, signature or key gives `false`.
        let flip = |bytes: &[u8], index: usize| {
            let mut bytes = bytes.to_vec();
            bytes[index] ^= 1;
            bytes
        };
        assert!(!verify(&signature, &key, &Value::Plaintext(byte_array(&flip(&message, 0))))?);
        assert!(!verify(&flip(&signature, 100), &key, &Value::Plaintext(byte_array(&message)))?);
        assert!(!verify(&signature, &flip(&key, 100), &Value::Plaintext(byte_array(&message)))?);

        // A wrong-length or garbage key gives `false`.
        assert!(!verify(&signature, &key[1..], &Value::Plaintext(byte_array(&message)))?);
        assert!(!verify(&signature, &[0u8; 1952], &Value::Plaintext(byte_array(&message)))?);

        // A key or signature that is not an array of `u8`s gives `false`.
        let u16_key = Value::Plaintext(Plaintext::Array(
            key.chunks(2)
                .map(|pair| {
                    Plaintext::from(Literal::U16(console::types::U16::new(u16::from_le_bytes([pair[0], pair[1]]))))
                })
                .collect(),
            Default::default(),
        ));
        assert_eq!(bytes_from_bits_le(&u16_key.to_bits_raw_le()), key);
        let message_value = Value::Plaintext(byte_array(&message));
        assert!(!evaluate_mldsa65_verification(&nested_byte_array(&signature, 3), &u16_key, &message_value)?);
        assert!(!evaluate_mldsa65_verification(&u16_key, &Value::Plaintext(byte_array(&key)), &message_value)?);

        // The `u8` elements are the bytes of the raw bits.
        let nested = nested_byte_array(&signature, 3);
        assert_eq!(u8_elements(&nested), Some(bytes_from_bits_le(&nested.to_bits_raw_le())));

        // The NIST invalid vector gives `false`.
        let message = Value::Plaintext(byte_array(&vector("invalid_message")));
        assert!(!verify(&vector("invalid_signature"), &vector("invalid_public_key"), &message)?);

        // A message that is not a whole number of bytes is an error.
        let bool_message = Value::Plaintext(Plaintext::from(Literal::Boolean(Boolean::new(true))));
        assert!(verify(&vector("valid_signature"), &vector("valid_public_key"), &bool_message).is_err());
        Ok(())
    }
}
