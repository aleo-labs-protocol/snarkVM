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
    network::prelude::*,
    program::{Literal, LiteralType, PlaintextType, Register, RegisterType, Value},
    types::Boolean,
};
use fn_dsa_vrfy::{
    DomainContext,
    FN_DSA_LOGN_512,
    HASH_ID_RAW,
    VerifyingKey,
    VerifyingKey512,
    signature_size,
    vrfy_key_size,
};

/// The size in bytes of the signature operand of `falcon512.verify`.
pub const FALCON512_SIGNATURE_SIZE_IN_BYTES: usize = signature_size(FN_DSA_LOGN_512);
/// The size in bytes of the public key operand of `falcon512.verify`.
pub const FALCON512_PUBLIC_KEY_SIZE_IN_BYTES: usize = vrfy_key_size(FN_DSA_LOGN_512);
// TODO (falcon): Replace the placeholder with the final message size.
/// The size in bytes of the message operand of `falcon512.verify`.
pub const FALCON512_MESSAGE_SIZE_IN_BYTES: usize = 32;
// TODO (falcon): Replace the placeholder with the final domain-separation context size.
/// The size in bytes of the domain-separation context operand of `falcon512.verify`.
pub const FALCON512_CONTEXT_SIZE_IN_BYTES: usize = 16;

// The verifier panics on a domain-separation context longer than 255 bytes.
const _: () = assert!(FALCON512_CONTEXT_SIZE_IN_BYTES <= 255);

/// Computes whether `signature` is a valid Falcon-512 signature on `message` for `public_key` and the
/// domain-separation `context`.
///
/// The scheme is the Poseidon-hashed FN-DSA variant of `fn-dsa-vrfy`, so signatures from standard Falcon or
/// FN-DSA implementations do not verify.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Falcon512Verify<N: Network> {
    /// The operands.
    operands: Vec<Operand<N>>,
    /// The destination register.
    destination: Register<N>,
}

impl<N: Network> Falcon512Verify<N> {
    /// Initializes a new `falcon512.verify` instruction.
    #[inline]
    pub fn new(operands: Vec<Operand<N>>, destination: Register<N>) -> Result<Self> {
        // Sanity check the number of operands.
        ensure!(operands.len() == 4, "Instruction '{}' must have four operands", Self::opcode());
        // Return the instruction.
        Ok(Self { operands, destination })
    }

    /// Returns the opcode.
    #[inline]
    pub const fn opcode() -> Opcode {
        Opcode::Falcon("falcon512.verify")
    }

    /// Returns the operands in the operation.
    #[inline]
    pub fn operands(&self) -> &[Operand<N>] {
        // Sanity check that there are exactly four operands.
        debug_assert!(self.operands.len() == 4, "Instruction '{}' must have four operands", Self::opcode());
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

/// Returns the bytes of `value`, if it is a one-dimensional array of exactly `length` bytes.
fn fixed_byte_array<N: Network>(value: &Value<N>, name: &str, length: usize) -> Result<Vec<u8>> {
    let bytes = match value {
        Value::Plaintext(plaintext) => plaintext.as_byte_array().ok(),
        _ => None,
    };
    match bytes {
        Some(bytes) if bytes.len() == length => Ok(bytes),
        _ => bail!("Instruction '{}' expects the {name} to be a {length}-byte array", Falcon512Verify::<N>::opcode()),
    }
}

/// Evaluates a Falcon-512 signature verification.
///
/// This allows running the verification without the machinery of stacks and registers.
/// This is necessary for the Leo interpreter.
pub fn evaluate_falcon512_verification<N: Network>(
    signature: &Value<N>,
    public_key: &Value<N>,
    message: &Value<N>,
    context: &Value<N>,
) -> Result<bool> {
    let signature = fixed_byte_array(signature, "signature", FALCON512_SIGNATURE_SIZE_IN_BYTES)?;
    let public_key = fixed_byte_array(public_key, "public key", FALCON512_PUBLIC_KEY_SIZE_IN_BYTES)?;
    let message = fixed_byte_array(message, "message", FALCON512_MESSAGE_SIZE_IN_BYTES)?;
    let context = fixed_byte_array(context, "context", FALCON512_CONTEXT_SIZE_IN_BYTES)?;
    let Some(verifying_key) = VerifyingKey512::decode(&public_key) else {
        bail!("Instruction '{}' expects a valid Falcon-512 public key", Falcon512Verify::<N>::opcode())
    };
    Ok(verifying_key.verify(&signature, &DomainContext(&context), &HASH_ID_RAW, &message))
}

impl<N: Network> Falcon512Verify<N> {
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
        if self.operands.len() != 4 {
            bail!("Instruction '{}' expects 4 operands, found {} operands", Self::opcode(), self.operands.len())
        }

        // Retrieve the inputs.
        let signature = registers.load(stack, &self.operands[0])?;
        let public_key = registers.load(stack, &self.operands[1])?;
        let message = registers.load(stack, &self.operands[2])?;
        let context = registers.load(stack, &self.operands[3])?;

        // Perform the verification.
        let output = evaluate_falcon512_verification(&signature, &public_key, &message, &context)?;
        let output = Literal::Boolean(Boolean::new(output));

        // Store the output.
        registers.store_literal(stack, &self.destination, output)
    }

    /// Returns the output type from the given program and input types.
    #[inline]
    pub fn output_types(
        &self,
        _stack: &impl StackTrait<N>,
        input_types: &[RegisterType<N>],
    ) -> Result<Vec<RegisterType<N>>> {
        // Ensure the number of input types is correct.
        if input_types.len() != 4 {
            bail!("Instruction '{}' expects 4 inputs, found {} inputs", Self::opcode(), input_types.len())
        }

        // Ensure the input type is a one-dimensional array of exactly `length` bytes.
        let check_input_type = |input_type: &RegisterType<N>, name: &str, length: usize| -> Result<()> {
            match input_type {
                RegisterType::Plaintext(PlaintextType::Array(array_type))
                    if array_type.next_element_type() == &PlaintextType::Literal(LiteralType::U8)
                        && **array_type.length() as usize == length =>
                {
                    Ok(())
                }
                _ => bail!(
                    "Instruction '{}' expects the {name} to be a {length}-byte array. Found input of type '{input_type}'",
                    Self::opcode()
                ),
            }
        };
        check_input_type(&input_types[0], "signature", FALCON512_SIGNATURE_SIZE_IN_BYTES)?;
        check_input_type(&input_types[1], "public key", FALCON512_PUBLIC_KEY_SIZE_IN_BYTES)?;
        check_input_type(&input_types[2], "message", FALCON512_MESSAGE_SIZE_IN_BYTES)?;
        check_input_type(&input_types[3], "context", FALCON512_CONTEXT_SIZE_IN_BYTES)?;

        Ok(vec![RegisterType::Plaintext(PlaintextType::Literal(LiteralType::Boolean))])
    }
}

impl<N: Network> Parser for Falcon512Verify<N> {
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
        // Parse the fourth operand from the string.
        let (string, fourth) = Operand::parse(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the "into" from the string.
        let (string, _) = tag("into")(string)?;
        // Parse the whitespace from the string.
        let (string, _) = Sanitizer::parse_whitespaces(string)?;
        // Parse the destination register from the string.
        let (string, destination) = Register::parse(string)?;

        Ok((string, Self { operands: vec![first, second, third, fourth], destination }))
    }
}

impl<N: Network> FromStr for Falcon512Verify<N> {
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

impl<N: Network> Debug for Falcon512Verify<N> {
    /// Prints the operation as a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<N: Network> Display for Falcon512Verify<N> {
    /// Prints the operation to a string.
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        // Ensure the number of operands is 4.
        if self.operands.len() != 4 {
            return Err(fmt::Error);
        }
        // Print the operation.
        write!(f, "{} ", Self::opcode())?;
        self.operands.iter().try_for_each(|operand| write!(f, "{operand} "))?;
        write!(f, "into {}", self.destination)
    }
}

impl<N: Network> FromBytes for Falcon512Verify<N> {
    /// Reads the operation from a buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Initialize the vector for the operands.
        let mut operands = Vec::with_capacity(4);
        // Read the operands.
        for _ in 0..4 {
            operands.push(Operand::read_le(&mut reader)?);
        }
        // Read the destination register.
        let destination = Register::read_le(&mut reader)?;

        // Return the operation.
        Ok(Self { operands, destination })
    }
}

impl<N: Network> ToBytes for Falcon512Verify<N> {
    /// Writes the operation to a buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Ensure the number of operands is 4.
        if self.operands.len() != 4 {
            return Err(error(format!("The number of operands must be 4, found {}", self.operands.len())));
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
    use console::{network::MainnetV0, program::Plaintext, types::U8};
    use fn_dsa::{KeyPairGenerator, KeyPairGenerator512, SHAKE256, SigningKey, SigningKey512, sign_key_size};

    type CurrentNetwork = MainnetV0;

    /// A deterministic random source for the `fn-dsa` key generator and signer.
    struct ShakeRng(SHAKE256);

    impl ShakeRng {
        fn new(seed: &[u8]) -> Self {
            let mut shake = SHAKE256::new();
            shake.inject(seed);
            shake.flip();
            Self(shake)
        }
    }

    impl fn_dsa::CryptoRng for ShakeRng {}

    impl fn_dsa::RngCore for ShakeRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.0.extract(dest);
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    /// Returns a Falcon-512 public key derived from `seed`, and its signature on `message` with `context`.
    fn sign_falcon512(seed: &[u8], message: &[u8], context: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let rng = &mut ShakeRng::new(seed);
        let mut signing_key = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut public_key = vec![0u8; FALCON512_PUBLIC_KEY_SIZE_IN_BYTES];
        KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, rng, &mut signing_key, &mut public_key);
        let mut signature = vec![0u8; FALCON512_SIGNATURE_SIZE_IN_BYTES];
        SigningKey512::decode(&signing_key)
            .expect("the generated signing key decodes")
            .sign(rng, &DomainContext(context), &HASH_ID_RAW, message, &mut signature)
            .expect("a valid signing key signs");
        (public_key, signature)
    }

    /// Returns a one-dimensional array of the given bytes.
    fn byte_array(bytes: &[u8]) -> Value<CurrentNetwork> {
        Value::Plaintext(Plaintext::Array(
            bytes.iter().map(|byte| Plaintext::from(Literal::U8(U8::new(*byte)))).collect(),
            Default::default(),
        ))
    }

    #[test]
    fn test_parse() {
        let (string, is) = Falcon512Verify::<CurrentNetwork>::parse("falcon512.verify r0 r1 r2 r3 into r4").unwrap();
        assert!(string.is_empty(), "Parser did not consume all of the string: '{string}'");
        assert_eq!(is.operands.len(), 4, "The number of operands is incorrect");
        assert_eq!(is.operands[0], Operand::Register(Register::Locator(0)), "The first operand is incorrect");
        assert_eq!(is.operands[1], Operand::Register(Register::Locator(1)), "The second operand is incorrect");
        assert_eq!(is.operands[2], Operand::Register(Register::Locator(2)), "The third operand is incorrect");
        assert_eq!(is.operands[3], Operand::Register(Register::Locator(3)), "The fourth operand is incorrect");
        assert_eq!(is.destination, Register::Locator(4), "The destination register is incorrect");
    }

    #[test]
    fn test_evaluate_rejects_malformed_operands() {
        let operand_shapes = [
            ("signature", FALCON512_SIGNATURE_SIZE_IN_BYTES),
            ("public key", FALCON512_PUBLIC_KEY_SIZE_IN_BYTES),
            ("message", FALCON512_MESSAGE_SIZE_IN_BYTES),
            ("context", FALCON512_CONTEXT_SIZE_IN_BYTES),
        ];
        let valid = operand_shapes.map(|(_, length)| byte_array(&vec![0; length]));

        for (index, (name, length)) in operand_shapes.into_iter().enumerate() {
            let nested =
                Value::Plaintext(Plaintext::Array(vec![Plaintext::from([U8::new(0)]); length], Default::default()));
            let literal = Value::Plaintext(Plaintext::from(Literal::U8(U8::new(0))));
            for malformed in [byte_array(&vec![0; length - 1]), byte_array(&vec![0; length + 1]), nested, literal] {
                let mut operands = valid.clone();
                operands[index] = malformed;
                let error = evaluate_falcon512_verification(&operands[0], &operands[1], &operands[2], &operands[3])
                    .unwrap_err();
                assert!(
                    error.to_string().contains(&format!("expects the {name} to be a {length}-byte array")),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn test_evaluate_verifies_signatures() -> Result<()> {
        let message = [7u8; FALCON512_MESSAGE_SIZE_IN_BYTES];
        let context = [9u8; FALCON512_CONTEXT_SIZE_IN_BYTES];
        let (public_key, signature) = sign_falcon512(b"falcon512.verify", &message, &context);
        let verify = |signature: &[u8], public_key: &[u8], message: &[u8], context: &[u8]| {
            evaluate_falcon512_verification(
                &byte_array(signature),
                &byte_array(public_key),
                &byte_array(message),
                &byte_array(context),
            )
        };
        let flip_bit = |bytes: &[u8], index: usize| {
            let mut bytes = bytes.to_vec();
            bytes[index] ^= 1;
            bytes
        };

        assert!(verify(&signature, &public_key, &message, &context)?);

        // Changing the signature header, the salt in the signature, the message, or the context fails verification.
        assert!(!verify(&flip_bit(&signature, 0), &public_key, &message, &context)?);
        assert!(!verify(&flip_bit(&signature, 1), &public_key, &message, &context)?);
        assert!(!verify(&signature, &public_key, &flip_bit(&message, 0), &context)?);
        assert!(!verify(&signature, &public_key, &message, &flip_bit(&context, 0))?);

        // A signature does not verify under another public key.
        let (other_public_key, _) = sign_falcon512(b"another key", &message, &context);
        assert!(!verify(&signature, &other_public_key, &message, &context)?);

        // A public key that does not decode is an error.
        let error = verify(&signature, &[0; FALCON512_PUBLIC_KEY_SIZE_IN_BYTES], &message, &context).unwrap_err();
        assert!(error.to_string().contains("expects a valid Falcon-512 public key"), "{error}");
        Ok(())
    }
}
