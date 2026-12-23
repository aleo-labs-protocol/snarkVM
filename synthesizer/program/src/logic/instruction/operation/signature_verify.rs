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
    algorithms::{ECDSAP521Sha512, MLDSA65},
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
/// Computes whether `signature` is a valid ML-DSA-65 signature on the raw bits of `message` under `public_key`,
/// storing the outcome in `destination`.
pub type MLDSA65Verify<N> = SignatureVerify<N, { SignatureVerifyVariant::MLDSA65 as u8 }>;
/// Computes whether `signature` is a valid ML-DSA-65 signature on the raw bits of `message` under `public_key`
/// with the context string `context`, storing the outcome in `destination`.
pub type MLDSA65VerifyCtx<N> = SignatureVerify<N, { SignatureVerifyVariant::MLDSA65Ctx as u8 }>;

/// The maximum length of an ML-DSA context string in bytes (FIPS 204, Algorithm 3).
const MAX_CONTEXT_SIZE_IN_BYTES: usize = 255;

/// The signature scheme of a [`SignatureVerify`] instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureVerifyVariant {
    /// ECDSA over NIST P-521 with SHA-512 (FIPS 186-5).
    /// The signature is `r || s`, where each scalar is big-endian, and the public key is a compressed SEC1 point.
    /// The value of `s` is not normalized, so `(r, s)` and `(r, n - s)` are both valid.
    P521Sha512,
    /// ML-DSA-65 (FIPS 204), with an empty context string; it is not HashML-DSA.
    /// The signature and the public key are the encoded ones.
    MLDSA65,
    /// ML-DSA-65 (FIPS 204), with a context string of 1 to 255 bytes as the fourth operand; it is not HashML-DSA.
    /// The other operands are the same as for `MLDSA65`.
    MLDSA65Ctx,
}

impl SignatureVerifyVariant {
    /// Initializes a new `SignatureVerifyVariant`.
    pub const fn new(variant: u8) -> Self {
        match variant {
            0 => Self::P521Sha512,
            1 => Self::MLDSA65,
            2 => Self::MLDSA65Ctx,
            _ => panic!("Invalid signature verification instruction opcode"),
        }
    }

    /// Returns the opcode associated with the variant.
    pub const fn opcode(self) -> Opcode {
        match self {
            Self::P521Sha512 => Opcode::ECDSA("ecdsa.verify.p521.sha512"),
            Self::MLDSA65 => Opcode::MLDSA("mldsa65.verify"),
            Self::MLDSA65Ctx => Opcode::MLDSA("mldsa65.verify.ctx"),
        }
    }

    /// Returns the number of operands: the signature, the public key, the message, and the context if there is one.
    pub const fn num_operands(self) -> usize {
        match self {
            Self::P521Sha512 | Self::MLDSA65 => 3,
            Self::MLDSA65Ctx => 4,
        }
    }

    /// Returns the only accepted type of the signature operand.
    pub fn signature_type<N: Network>(self) -> Result<PlaintextType<N>> {
        PlaintextType::from_str(match self {
            Self::P521Sha512 => "[u8; 132u32]",
            Self::MLDSA65 | Self::MLDSA65Ctx => "[u8; 3309u32]",
        })
    }

    /// Returns the only accepted type of the public key operand.
    pub fn public_key_type<N: Network>(self) -> Result<PlaintextType<N>> {
        PlaintextType::from_str(match self {
            Self::P521Sha512 => "[u8; 67u32]",
            Self::MLDSA65 | Self::MLDSA65Ctx => "[u8; 1952u32]",
        })
    }

    /// Returns `true` if `signature` is valid on `message` under `public_key`, with the context string `context`.
    /// A signature or public key that does not parse returns `false`.
    /// A variant that takes no context ignores `context`.
    pub fn verify(self, signature: &[u8], public_key: &[u8], message: &[u8], context: &[u8]) -> bool {
        match self {
            Self::P521Sha512 => ECDSAP521Sha512::verify(signature, public_key, message),
            Self::MLDSA65 => MLDSA65::verify(signature, public_key, message, &[]),
            Self::MLDSA65Ctx => MLDSA65::verify(signature, public_key, message, context),
        }
    }
}

/// Computes whether `signature` is valid on the raw bits of `message` under `public_key`,
/// storing the outcome in `destination`.
///
/// The `signature` and the `public_key` each have one exact type, given by the variant.
/// The `message` is any plaintext whose raw bits are byte-aligned.
/// The `context`, if the variant takes one, is a `[u8; N]` of at most 255 bytes.
/// A signature or public key whose bytes do not parse produces `false`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SignatureVerify<N: Network, const VARIANT: u8> {
    /// The operands.
    operands: Vec<Operand<N>>,
    /// The destination register.
    destination: Register<N>,
}

impl<N: Network, const VARIANT: u8> SignatureVerify<N, VARIANT> {
    /// The number of operands.
    const NUM_OPERANDS: usize = SignatureVerifyVariant::new(VARIANT).num_operands();

    /// Initializes a new signature verification instruction.
    #[inline]
    pub fn new(operands: Vec<Operand<N>>, destination: Register<N>) -> Result<Self> {
        // Sanity check the number of operands.
        ensure!(
            operands.len() == Self::NUM_OPERANDS,
            "Instruction '{}' must have {} operands",
            Self::opcode(),
            Self::NUM_OPERANDS
        );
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
        // Sanity check the number of operands.
        debug_assert!(
            self.operands.len() == Self::NUM_OPERANDS,
            "Instruction '{}' must have {} operands",
            Self::opcode(),
            Self::NUM_OPERANDS
        );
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

/// Returns the bytes of `plaintext`, if it has the exact type `expected`, a flat array of `u8`s.
fn bytes_of_type<N: Network>(plaintext: &Plaintext<N>, expected: &PlaintextType<N>) -> Option<Vec<u8>> {
    let (Plaintext::Array(elements, _), PlaintextType::Array(array_type)) = (plaintext, expected) else {
        return None;
    };
    if elements.len() != **array_type.length() as usize {
        return None;
    }
    plaintext.as_byte_array().ok()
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
    let bits = plaintext.to_bits_raw_for_bytes();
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
/// The `operands` are those of the instruction, in order.
/// Returns an error if an operand is missing or does not have the type that the instruction requires.
/// Returns `false` if the signature or the public key does not parse, or if the signature is invalid.
pub fn evaluate_signature_verification<N: Network>(
    variant: SignatureVerifyVariant,
    operands: &[&Value<N>],
) -> Result<bool> {
    /// Returns `value` as a plaintext, if it is one.
    fn plaintext<N: Network>(value: &Value<N>) -> Option<&Plaintext<N>> {
        match value {
            Value::Plaintext(plaintext) => Some(plaintext),
            Value::Record(..) | Value::Future(..) | Value::DynamicRecord(..) | Value::DynamicFuture(..) => None,
        }
    }

    evaluate_plaintexts(variant, &operands.iter().map(|operand| plaintext(operand)).collect::<Vec<_>>())
}

/// Evaluates a signature verification of the given variant on operands that are plaintexts.
/// An operand that is not a plaintext is `None`.
fn evaluate_plaintexts<N: Network>(
    variant: SignatureVerifyVariant,
    operands: &[Option<&Plaintext<N>>],
) -> Result<bool> {
    let opcode = variant.opcode();
    ensure!(
        operands.len() == variant.num_operands(),
        "Instruction '{opcode}' expects {} operands, found {} operands",
        variant.num_operands(),
        operands.len()
    );
    let read = |plaintext: Option<&Plaintext<N>>, expected: PlaintextType<N>, name: &str| {
        plaintext
            .and_then(|plaintext| bytes_of_type(plaintext, &expected))
            .ok_or_else(|| anyhow!("Instruction '{opcode}' expects the {name} to be a '{expected}'"))
    };
    let signature = read(operands[0], variant.signature_type()?, "signature")?;
    let public_key = read(operands[1], variant.public_key_type()?, "public key")?;
    let Some(message) = operands[2] else { bail!("Instruction '{opcode}' expects the message to be a plaintext") };
    let message = message_bytes(opcode, message)?;
    let context = match operands.get(3) {
        Some(context) => context
            .and_then(|context| context.as_byte_array().ok())
            .filter(|context| context.len() <= MAX_CONTEXT_SIZE_IN_BYTES)
            .ok_or_else(|| {
                anyhow!(
                    "Instruction '{opcode}' expects the context to be an array of at most {MAX_CONTEXT_SIZE_IN_BYTES} 'u8's"
                )
            })?,
        None => vec![],
    };
    Ok(variant.verify(&signature, &public_key, &message, &context))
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
        // Retrieve the inputs. The verification only reads them, and it caches nothing inside them.
        let operands = self
            .operands
            .iter()
            .map(|operand| registers.load_plaintext_cow(stack, operand))
            .collect::<Result<Vec<_>>>()?;
        let operands = operands.iter().map(|operand| Some(operand.as_ref())).collect::<Vec<_>>();

        // Perform the verification. This checks the number of operands.
        let output = evaluate_plaintexts(SignatureVerifyVariant::new(VARIANT), &operands)?;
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
        ensure!(
            input_types.len() == Self::NUM_OPERANDS,
            "Instruction '{}' expects {} inputs, found {} inputs",
            Self::opcode(),
            Self::NUM_OPERANDS,
            input_types.len()
        );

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

        // Ensure the context is an array of at most 255 `u8`s.
        if let Some(input_type) = input_types.get(3) {
            let is_context = matches!(
                input_type,
                RegisterType::Plaintext(PlaintextType::Array(array_type))
                    if *array_type.next_element_type() == PlaintextType::Literal(LiteralType::U8)
                        && **array_type.length() as usize <= MAX_CONTEXT_SIZE_IN_BYTES
            );
            ensure!(
                is_context,
                "Instruction '{}' expects the fourth input to be an array of at most {MAX_CONTEXT_SIZE_IN_BYTES} 'u8's. \
                Found '{input_type}'",
                Self::opcode()
            );
        }

        Ok(vec![RegisterType::Plaintext(PlaintextType::Literal(LiteralType::Boolean))])
    }
}

impl<N: Network, const VARIANT: u8> Parser for SignatureVerify<N, VARIANT> {
    /// Parses a string into an operation.
    #[inline]
    fn parse(string: &str) -> ParserResult<'_, Self> {
        // Parse the opcode from the string.
        let (mut string, _) = tag(*Self::opcode())(string)?;
        // Parse the operands from the string, each after its whitespace.
        let mut operands = Vec::with_capacity(Self::NUM_OPERANDS);
        for _ in 0..Self::NUM_OPERANDS {
            let (remainder, _) = Sanitizer::parse_whitespaces(string)?;
            let (remainder, operand) = Operand::parse(remainder)?;
            operands.push(operand);
            string = remainder;
        }
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the "into" from the string.
        let (string, _) = tag("into")(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the destination register from the string.
        let (string, destination) = Register::parse(string)?;

        Ok((string, Self { operands, destination }))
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
        // Ensure the number of operands is correct.
        if self.operands.len() != Self::NUM_OPERANDS {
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
        let mut operands = Vec::with_capacity(Self::NUM_OPERANDS);
        // Read the operands.
        for _ in 0..Self::NUM_OPERANDS {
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
        // Ensure the number of operands is correct.
        if self.operands.len() != Self::NUM_OPERANDS {
            return Err(error(format!(
                "The number of operands must be {}, found {}",
                Self::NUM_OPERANDS,
                self.operands.len()
            )));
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
    const VARIANTS: [(SignatureVerifyVariant, &str); 3] = [
        (SignatureVerifyVariant::P521Sha512, "ecdsa.verify.p521.sha512"),
        (SignatureVerifyVariant::MLDSA65, "mldsa65.verify"),
        (SignatureVerifyVariant::MLDSA65Ctx, "mldsa65.verify.ctx"),
    ];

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

    /// Evaluates `variant` on the operands, with a context if the variant takes one.
    fn evaluate(
        variant: SignatureVerifyVariant,
        signature: &Value<CurrentNetwork>,
        public_key: &Value<CurrentNetwork>,
        message: &Value<CurrentNetwork>,
    ) -> Result<bool> {
        let context = Value::Plaintext(byte_array(b"context"));
        let operands = [signature, public_key, message, &context];
        evaluate_signature_verification(variant, &operands[..variant.num_operands()])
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
            let context = if variant.num_operands() == 4 { " r8" } else { "" };
            for string in
                [format!("{opcode} r0 r1 r2{context} into r9"), format!("{opcode} r5.sig r5.key r6{context} into r9")]
            {
                // The instruction is parsed, printed, and encoded through the `Instruction` enum.
                let instruction = Instruction::<CurrentNetwork>::from_str(&format!("{string};"))?;
                assert_eq!(instruction.opcode(), variant.opcode());
                assert_eq!(format!("{string};"), instruction.to_string());
                assert_eq!(instruction, Instruction::from_bytes_le(&instruction.to_bytes_le()?)?);
            }
            // Too few or too many operands, or a missing destination, do not parse.
            for invalid in [
                format!("{opcode} r0 r1{context} into r9;"),
                format!("{opcode} r0 r1 r2 r3{context} into r9;"),
                format!("{opcode} r0 r1 r2{context};"),
            ] {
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
            assert!(!evaluate(variant, &signature, &public_key, &message)?);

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
                assert!(evaluate(variant, signature, public_key, &message).is_err());
            }

            // A message whose raw bits are not byte-aligned is an error.
            let boolean = Value::Plaintext(Plaintext::from(Literal::Boolean(Boolean::new(true))));
            assert!(evaluate(variant, &signature, &public_key, &boolean).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_evaluate_context_shapes() -> Result<()> {
        let variant = SignatureVerifyVariant::MLDSA65Ctx;
        let signature = Value::Plaintext(filled(&variant.signature_type()?, 0));
        let public_key = Value::Plaintext(filled(&variant.public_key_type()?, 0));
        let message = Value::Plaintext(byte_array(b"message"));
        let evaluate = |context: &Value<CurrentNetwork>| {
            evaluate_signature_verification(variant, &[&signature, &public_key, &message, context])
        };
        // A context has at most 255 bytes.
        assert!(!evaluate(&Value::Plaintext(byte_array(&[0; 1])))?);
        assert!(!evaluate(&Value::Plaintext(byte_array(&[0; 255])))?);
        assert!(evaluate(&Value::Plaintext(byte_array(&[0; 256]))).is_err());
        // A context is a flat array of `u8`s.
        assert!(evaluate(&Value::Plaintext(Plaintext::from(Literal::U8(U8::new(0))))).is_err());
        assert!(evaluate(&Value::Plaintext(Plaintext::Array(vec![byte_array(&[0])], Default::default()))).is_err());
        // The context must be given, and the other variants take none.
        assert!(evaluate_signature_verification(variant, &[&signature, &public_key, &message]).is_err());
        let operands = [&signature, &public_key, &message, &message];
        assert!(evaluate_signature_verification(SignatureVerifyVariant::MLDSA65, &operands).is_err());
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
            assert!(evaluate(variant, &uneven, &public_key, &message).is_err());
            assert!(evaluate(variant, &signature, &uneven, &message).is_err());
            // The raw bits of the message are those of its 241 `u8`s, and the signature does not parse.
            assert!(!evaluate(variant, &signature, &public_key, &uneven)?);
        }
        Ok(())
    }

    #[test]
    fn test_mixed_raw_addresses() -> Result<()> {
        use console::{
            account::{MlDsa65SigningKey, TAddress},
            types::Address,
        };
        let old = Address::<CurrentNetwork>::rand(&mut TestRng::fixed(17));
        let short = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[42; 32]).public_key())?;
        let opcode = SignatureVerifyVariant::MLDSA65.opcode();
        for n in 0..=8 {
            let mut expected = Vec::new();
            let mut elements = Vec::new();
            for i in 0..8 {
                if i < n {
                    expected.extend_from_slice(short.as_bytes());
                    elements.push(Plaintext::from(Literal::Transparent(short)));
                } else {
                    expected.push(0);
                    old.write_le(&mut expected)?;
                    expected.extend_from_slice(&[0; 32]);
                    elements.push(Plaintext::from(Literal::Address(old)));
                }
            }
            let input = Plaintext::Array(elements, Default::default());
            if n == 0 {
                expected = bytes_from_bits_le(&input.to_bits_raw_le());
                assert_eq!(expected.len(), 253);
            }
            assert_eq!(message_bytes(opcode, &input)?, expected);
            let hash = crate::evaluate_hash(
                crate::HashVariant::HashKeccak256NativeRaw,
                &Value::Plaintext(input),
                &PlaintextType::from_str("[boolean; 256u32]")?,
            )?;
            assert_eq!(hash.to_bits_raw_le(), CurrentNetwork::hash_keccak256(&expected.to_bits_le())?);
        }
        Ok(())
    }

    #[test]
    fn test_raw_identity_slots_at_bit_offset() -> Result<()> {
        let short = console::account::TAddress::try_from([1; 65])?;
        let legacy = "aleo1rhgdu77hgyqd3xjj8ucu3jj9r2krwz6mnzyd80gncr5fxcwlh5rsvzp9px";
        let input = Plaintext::<CurrentNetwork>::from_str(&format!(
            "{{ flag: true, owners: [{short}, {legacy}], tail: [true, false, true, false, true] }}"
        ))?;
        // The slots begin at bits 1 and 521. The five tail bits begin at bit 1041.
        let expected = hex::decode(concat!(
            "0302020202020202020202020202020202020202020202020202020202020202020202020202020202020202",
            "020202020202020202020202020202020202020202003aa0bdf7ae8300b035a57e6290958b34586f16b63011",
            "a77b2780d127c3be7b0f00000000000000000000000000000000000000000000000000000000000000002a",
        ))?;
        assert_eq!(message_bytes(SignatureVerifyVariant::MLDSA65.opcode(), &input)?, expected);
        let hash = crate::evaluate_hash(
            crate::HashVariant::HashKeccak256NativeRaw,
            &Value::Plaintext(input),
            &PlaintextType::from_str("[boolean; 256u32]")?,
        )?;
        assert_eq!(hash.to_bits_raw_le(), CurrentNetwork::hash_keccak256(&expected.to_bits_le())?);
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
                let error = evaluate(variant, signature, public_key, message).unwrap_err();
                assert_eq!(error.to_string(), format!("Instruction '{opcode}' {expected}"));
            }
            assert!(!evaluate(variant, &signature, &public_key, &message)?);
        }
        Ok(())
    }
}
