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

use std::sync::Arc;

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
pub type ECDSAVerifyP521Sha512<N> = SignatureVerify<N, { SignatureVerifyVariant::P521Sha512 as u8 }>;

/// The signature scheme of a [`SignatureVerify`] instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureVerifyVariant {
    /// ECDSA over NIST P-521 with SHA-512 (FIPS 186-5).
    /// The signature is `r || s`, where each scalar is big-endian, and the public key is a compressed SEC1 point.
    /// The value of `s` is not normalized, so `(r, s)` and `(r, n - s)` are both valid.
    P521Sha512,
}

impl SignatureVerifyVariant {
    /// Initializes a new `SignatureVerifyVariant`.
    pub const fn new(variant: u8) -> Self {
        match variant {
            0 => Self::P521Sha512,
            _ => panic!("Invalid signature verification instruction opcode"),
        }
    }

    /// Returns the opcode associated with the variant.
    pub const fn opcode(self) -> Opcode {
        match self {
            Self::P521Sha512 => Opcode::ECDSA("ecdsa.verify.p521.sha512"),
        }
    }

    /// Returns the only accepted type of the signature operand.
    pub fn signature_type<N: Network>(self) -> Result<PlaintextType<N>> {
        PlaintextType::from_str(match self {
            Self::P521Sha512 => "[u8; 132u32]",
        })
    }

    /// Returns the only accepted type of the public key operand.
    pub fn public_key_type<N: Network>(self) -> Result<PlaintextType<N>> {
        PlaintextType::from_str(match self {
            Self::P521Sha512 => "[u8; 67u32]",
        })
    }

    /// Returns `true` if `signature` is valid on `message` under `public_key`.
    /// A signature or public key that does not parse returns `false`.
    pub fn verify(self, signature: &[u8], public_key: &[u8], message: &[u8]) -> bool {
        match self {
            Self::P521Sha512 => ECDSAP521Sha512::verify(signature, public_key, message),
        }
    }
}

/// Computes whether `signature` is valid on the raw bits of `message` under `public_key`,
/// storing the outcome in `destination`.
///
/// The `signature` and the `public_key` each have one exact type, given by the variant.
/// The `message` is any plaintext whose raw bits are byte-aligned.
/// A signature or public key whose bytes do not parse produces `false`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SignatureVerify<N: Network, const VARIANT: u8> {
    /// The operands.
    operands: Vec<Operand<N>>,
    /// The destination register.
    destination: Register<N>,
}

impl<N: Network, const VARIANT: u8> SignatureVerify<N, VARIANT> {
    /// Initializes a new signature verification instruction.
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
        SignatureVerifyVariant::new(VARIANT).opcode()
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

    /// Returns `true` if the instruction contains an array type with a size that exceeds the given maximum.
    #[inline]
    pub fn exceeds_max_array_size(&self, _max_array_size: u32) -> bool {
        false
    }

    /// Returns the number of raw bits of a message of the given type.
    /// Each struct member resolves in the program that declares its struct.
    pub fn message_size_in_bits<S: StackTrait<N>>(stack: &S, message_type: &PlaintextType<N>) -> Result<usize> {
        // The context is the external stack that declares the struct being sized, or `None` for `stack`.
        message_type.size_in_bits_raw_with_context(
            &None,
            &|context: &Option<Arc<S>>| *context.as_deref().unwrap_or(stack).program_id(),
            &|context: &Option<Arc<S>>, name: &Identifier<N>| {
                context.as_deref().unwrap_or(stack).program().get_struct(name).cloned()
            },
            &|context: &Option<Arc<S>>, locator: &Locator<N>| {
                let external = context.as_deref().unwrap_or(stack).get_external_stack(locator.program_id())?;
                let definition = external.program().get_struct(locator.resource())?.clone();
                Ok((Some(external), definition))
            },
        )
    }
}

/// Returns the bytes of `plaintext`, if it has the exact type `expected`, an array of `u8`s, flat or nested.
fn bytes_of_type<N: Network>(plaintext: &Plaintext<N>, expected: &PlaintextType<N>) -> Option<Vec<u8>> {
    /// Appends the bytes of `plaintext` to `bytes`, if it has the type `expected`.
    fn append<N: Network>(plaintext: &Plaintext<N>, expected: &PlaintextType<N>, bytes: &mut Vec<u8>) -> Option<()> {
        let (Plaintext::Array(elements, _), PlaintextType::Array(array_type)) = (plaintext, expected) else {
            return None;
        };
        if elements.len() != **array_type.length() as usize {
            return None;
        }
        match array_type.next_element_type() {
            PlaintextType::Literal(LiteralType::U8) => bytes.extend(plaintext.as_byte_array().ok()?),
            element_type => elements.iter().try_for_each(|element| append(element, element_type, bytes))?,
        }
        Some(())
    }

    let mut bytes = Vec::new();
    append(plaintext, expected, &mut bytes)?;
    Some(bytes)
}

/// Returns the bytes of the raw bits of `plaintext`, which must be byte-aligned.
fn message_bytes<N: Network>(opcode: Opcode, plaintext: &Plaintext<N>) -> Result<Vec<u8>> {
    /// Appends the elements of `plaintext` to `bytes`, if it is an array of `u8`s, flat or nested.
    fn append_u8_leaves<N: Network>(plaintext: &Plaintext<N>, bytes: &mut Vec<u8>) -> Option<()> {
        match plaintext {
            Plaintext::Array(elements, _) if matches!(elements.first(), Some(Plaintext::Array(..))) => {
                elements.iter().try_for_each(|element| append_u8_leaves(element, bytes))
            }
            _ => {
                bytes.extend(plaintext.as_byte_array().ok()?);
                Some(())
            }
        }
    }

    // The raw bits of an array of `u8`s are the bits of its elements in order, so read the elements directly.
    let mut bytes = Vec::new();
    if append_u8_leaves(plaintext, &mut bytes).is_some() {
        return Ok(bytes);
    }

    // Otherwise, read the bytes from the raw bits.
    let bits = plaintext.to_bits_raw_le();
    ensure!(
        bits.len().is_multiple_of(8),
        "Instruction '{opcode}' expects the message to be a multiple of 8 bits, found {} bits",
        bits.len()
    );
    Ok(bytes_from_bits_le(&bits))
}

/// Evaluates a signature verification of the given variant.
///
/// This allows running the verification without the machinery of stacks and registers.
/// This is necessary for the Leo interpreter.
///
/// Returns an error if an operand does not have the type that the instruction requires.
/// Returns `false` if the signature or the public key does not parse, or if the signature is invalid.
pub fn evaluate_signature_verification<N: Network>(
    variant: SignatureVerifyVariant,
    signature: &Value<N>,
    public_key: &Value<N>,
    message: &Value<N>,
) -> Result<bool> {
    /// Returns `value` as a plaintext, if it is one.
    fn plaintext<N: Network>(value: &Value<N>) -> Option<&Plaintext<N>> {
        match value {
            Value::Plaintext(plaintext) => Some(plaintext),
            Value::Record(..) | Value::Future(..) | Value::DynamicRecord(..) | Value::DynamicFuture(..) => None,
        }
    }

    evaluate_plaintexts(variant, plaintext(signature), plaintext(public_key), plaintext(message))
}

/// Evaluates a signature verification of the given variant on operands that are plaintexts.
/// An operand that is not a plaintext is `None`.
fn evaluate_plaintexts<N: Network>(
    variant: SignatureVerifyVariant,
    signature: Option<&Plaintext<N>>,
    public_key: Option<&Plaintext<N>>,
    message: Option<&Plaintext<N>>,
) -> Result<bool> {
    let read = |plaintext: Option<&Plaintext<N>>, expected: PlaintextType<N>, name: &str| {
        plaintext
            .and_then(|plaintext| bytes_of_type(plaintext, &expected))
            .ok_or_else(|| anyhow!("Instruction '{}' expects the {name} to be a '{expected}'", variant.opcode()))
    };
    let signature = read(signature, variant.signature_type()?, "signature")?;
    let public_key = read(public_key, variant.public_key_type()?, "public key")?;
    let Some(message) = message else {
        bail!("Instruction '{}' expects the message to be a plaintext", variant.opcode())
    };
    let message = message_bytes(variant.opcode(), message)?;
    Ok(variant.verify(&signature, &public_key, &message))
}

impl<N: Network, const VARIANT: u8> SignatureVerify<N, VARIANT> {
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

        // Retrieve the inputs. The verification only reads them, and it caches nothing inside them.
        let signature = registers.load_plaintext_cow(stack, &self.operands[0])?;
        let public_key = registers.load_plaintext_cow(stack, &self.operands[1])?;
        let message = registers.load_plaintext_cow(stack, &self.operands[2])?;

        // Perform the verification.
        let variant = SignatureVerifyVariant::new(VARIANT);
        let output = evaluate_plaintexts(variant, Some(&signature), Some(&public_key), Some(&message))?;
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

        // Ensure the signature and the public key have their exact types.
        let variant = SignatureVerifyVariant::new(VARIANT);
        for (input_type, expected, name) in [
            (&input_types[0], variant.signature_type()?, "first"),
            (&input_types[1], variant.public_key_type()?, "second"),
        ] {
            ensure!(
                matches!(input_type, RegisterType::Plaintext(plaintext_type) if *plaintext_type == expected),
                "Instruction '{}' expects the {name} input to be a '{expected}'. Found '{input_type}'",
                Self::opcode(),
            );
        }

        // Ensure the message is a plaintext whose raw bits are byte-aligned.
        let RegisterType::Plaintext(message_type) = &input_types[2] else {
            bail!(
                "Instruction '{}' expects the third input to be a plaintext. Found '{}'",
                Self::opcode(),
                input_types[2]
            )
        };
        let size_in_bits = Self::message_size_in_bits(stack, message_type)?;
        ensure!(
            size_in_bits % 8 == 0,
            "Instruction '{}' expects the message to be a multiple of 8 bits, found {size_in_bits} bits",
            Self::opcode()
        );

        Ok(vec![RegisterType::Plaintext(PlaintextType::Literal(LiteralType::Boolean))])
    }
}

impl<N: Network, const VARIANT: u8> Parser for SignatureVerify<N, VARIANT> {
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

impl<N: Network, const VARIANT: u8> FromStr for SignatureVerify<N, VARIANT> {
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

impl<N: Network, const VARIANT: u8> Debug for SignatureVerify<N, VARIANT> {
    /// Prints the operation as a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network, const VARIANT: u8> Display for SignatureVerify<N, VARIANT> {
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

impl<N: Network, const VARIANT: u8> FromBytes for SignatureVerify<N, VARIANT> {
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

impl<N: Network, const VARIANT: u8> ToBytes for SignatureVerify<N, VARIANT> {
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
    use console::{
        network::MainnetV0,
        types::{U8, U16},
    };

    type CurrentNetwork = MainnetV0;

    /// The variants and their opcodes.
    const VARIANTS: [(SignatureVerifyVariant, &str); 1] =
        [(SignatureVerifyVariant::P521Sha512, "ecdsa.verify.p521.sha512")];

    fn byte_array(bytes: &[u8]) -> Plaintext<CurrentNetwork> {
        Plaintext::Array(
            bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
            Default::default(),
        )
    }

    /// Returns a value of the type `expected`, an array of `u8`s, flat or nested, with every byte set to `byte`.
    fn filled(expected: &PlaintextType<CurrentNetwork>, byte: u8) -> Plaintext<CurrentNetwork> {
        match expected {
            PlaintextType::Array(array_type) => Plaintext::Array(
                vec![filled(array_type.next_element_type(), byte); **array_type.length() as usize],
                Default::default(),
            ),
            _ => Plaintext::from(Literal::U8(U8::new(byte))),
        }
    }

    /// Returns the number of leaves of `plaintext`, read along its first elements.
    /// For an array of `u8`s, flat or nested, this is its number of bytes.
    fn num_leaves<N: Network>(mut plaintext: &Plaintext<N>) -> usize {
        let mut num_leaves = 1usize;
        while let Plaintext::Array(elements, _) = plaintext {
            num_leaves = num_leaves.saturating_mul(elements.len());
            match elements.first() {
                Some(first) => plaintext = first,
                None => break,
            }
        }
        num_leaves
    }

    #[test]
    fn test_parse_display_and_bytes() -> Result<()> {
        for (variant, opcode) in VARIANTS {
            assert_eq!(*variant.opcode(), opcode);
            for string in [format!("{opcode} r0 r1 r2 into r3"), format!("{opcode} r5.sig r5.key r6 into r7")] {
                // The instruction is parsed, printed, and encoded through the `Instruction` enum.
                let instruction = Instruction::<CurrentNetwork>::from_str(&format!("{string};"))?;
                assert_eq!(instruction.opcode(), variant.opcode());
                assert_eq!(format!("{string};"), instruction.to_string());
                assert_eq!(instruction, Instruction::from_bytes_le(&instruction.to_bytes_le()?)?);
            }
            // Too few operands, or a missing destination, do not parse.
            for invalid in [format!("{opcode} r0 r1 into r3;"), format!("{opcode} r0 r1 r2;")] {
                assert!(Instruction::<CurrentNetwork>::from_str(&invalid).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn test_evaluate_operand_shapes() -> Result<()> {
        let message = Value::Plaintext(byte_array(b"message"));
        for (variant, _) in VARIANTS {
            let signature_type = variant.signature_type()?;
            let public_key_type = variant.public_key_type()?;
            let signature = Value::Plaintext(filled(&signature_type, 0));
            let public_key = Value::Plaintext(filled(&public_key_type, 0));

            // Operands of the right shape whose bytes do not parse produce `false`.
            assert!(!evaluate_signature_verification(variant, &signature, &public_key, &message)?);

            // Operands of any other shape produce an error.
            let flat = |plaintext_type: &PlaintextType<CurrentNetwork>| {
                Value::Plaintext(byte_array(&vec![0; num_leaves(&filled(plaintext_type, 0)) + 1]))
            };
            let nested = |plaintext_type: &PlaintextType<CurrentNetwork>| {
                Value::Plaintext(Plaintext::Array(vec![filled(plaintext_type, 0)], Default::default()))
            };
            for (signature, public_key) in [
                (&flat(&signature_type), &public_key),
                (&nested(&signature_type), &public_key),
                (&signature, &flat(&public_key_type)),
                (&signature, &nested(&public_key_type)),
            ] {
                assert!(evaluate_signature_verification(variant, signature, public_key, &message).is_err());
            }

            // A message whose raw bits are not byte-aligned is an error.
            let boolean = Value::Plaintext(Plaintext::from(Literal::Boolean(Boolean::new(true))));
            assert!(evaluate_signature_verification(variant, &signature, &public_key, &boolean).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_evaluate_uneven_arrays() -> Result<()> {
        // 16 levels of 16 elements, where only the first element of each level is an array.
        let uneven = (0..16).fold(Plaintext::from(Literal::U8(U8::new(0))), |first, _| {
            let mut elements = vec![first];
            elements.extend(std::iter::repeat_n(Plaintext::from(Literal::U8(U8::new(0))), 15));
            Plaintext::Array(elements, Default::default())
        });
        let uneven = Value::Plaintext(uneven);
        let message = Value::Plaintext(byte_array(b"message"));
        for (variant, _) in VARIANTS {
            let signature = Value::Plaintext(filled(&variant.signature_type()?, 0));
            let public_key = Value::Plaintext(filled(&variant.public_key_type()?, 0));
            assert!(evaluate_signature_verification(variant, &uneven, &public_key, &message).is_err());
            assert!(evaluate_signature_verification(variant, &signature, &uneven, &message).is_err());
            // The raw bits of the message are those of its 241 `u8`s, and the signature does not parse.
            assert!(!evaluate_signature_verification(variant, &signature, &public_key, &uneven)?);
        }
        Ok(())
    }

    #[test]
    fn test_message_bytes_are_the_raw_bits() -> Result<()> {
        let bytes: Vec<u8> = (0..=255).collect();
        let u16_array = Plaintext::Array(
            bytes
                .chunks(2)
                .map(|pair| Plaintext::from(Literal::U16(U16::new(u16::from_le_bytes([pair[0], pair[1]])))))
                .collect(),
            Default::default(),
        );
        let messages = [
            byte_array(&bytes),
            Plaintext::Array(bytes.chunks(16).map(byte_array).collect(), Default::default()),
            Plaintext::Array(
                vec![Plaintext::Array(bytes.chunks(64).map(byte_array).collect(), Default::default()); 2],
                Default::default(),
            ),
            Plaintext::from(Literal::U8(U8::new(7))),
            u16_array,
        ];
        for message in messages {
            let opcode = SignatureVerifyVariant::P521Sha512.opcode();
            assert_eq!(message_bytes(opcode, &message)?, bytes_from_bits_le(&message.to_bits_raw_le()), "{message}");
        }
        Ok(())
    }

    #[test]
    fn test_evaluate_operands_that_are_not_plaintexts() -> Result<()> {
        use console::program::{Future, ProgramID};

        let future = Value::<CurrentNetwork>::Future(Future::new(
            ProgramID::from_str("testing.aleo")?,
            Identifier::from_str("run")?,
            vec![],
        ));
        let message = Value::Plaintext(byte_array(b"message"));
        for (variant, opcode) in VARIANTS {
            let signature_type = variant.signature_type()?;
            let public_key_type = variant.public_key_type()?;
            let signature = Value::Plaintext(filled(&signature_type, 0));
            let public_key = Value::Plaintext(filled(&public_key_type, 0));

            // The first operand that is not a plaintext produces the error.
            for (signature, public_key, message, expected) in [
                (&future, &future, &future, format!("expects the signature to be a '{signature_type}'")),
                (&signature, &future, &future, format!("expects the public key to be a '{public_key_type}'")),
                (&signature, &public_key, &future, "expects the message to be a plaintext".to_string()),
            ] {
                let error = evaluate_signature_verification(variant, signature, public_key, message).unwrap_err();
                assert_eq!(error.to_string(), format!("Instruction '{opcode}' {expected}"));
            }
            assert!(!evaluate_signature_verification(variant, &signature, &public_key, &message)?);
        }
        Ok(())
    }
}
