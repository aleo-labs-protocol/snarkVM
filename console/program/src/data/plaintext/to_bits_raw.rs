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

impl<N: Network> Plaintext<N> {
    /// The byte-oriented raw opcodes use the original bit packing for legacy inputs.
    /// In a value containing a short identity, each address occupies 65 bytes. An old
    /// address has version zero, its little-endian bits, and zeroes through byte 65.
    pub fn to_bits_raw_for_bytes(&self) -> Vec<bool> {
        let mut bits = Vec::new();
        if !self.write_byte_input(&mut bits, false) {
            // A short identity changes every address slot, including those already written.
            bits.clear();
            self.write_byte_input(&mut bits, true);
            bits.resize(bits.len().next_multiple_of(8), false);
        }
        bits
    }

    /// Writes raw bits until a short identity requires a wider layout.
    fn write_byte_input(&self, bits: &mut Vec<bool>, identity_slots: bool) -> bool {
        match self {
            Self::Literal(Literal::Address(crate::Identity::New(_)), _) if !identity_slots => return false,
            Self::Literal(Literal::Address(crate::Identity::Old(address)), _) if identity_slots => {
                let end = bits.len() + Literal::<N>::SHORT_IDENTITY_BITS;
                0u8.write_bits_le(bits);
                address.write_bits_le(bits);
                bits.resize(end, false);
            }
            Self::Literal(literal, _) => literal.write_bits_le(bits),
            Self::Struct(members, _) => {
                return members.values().all(|member| member.write_byte_input(bits, identity_slots));
            }
            Self::Array(elements, _) => {
                return elements.iter().all(|element| element.write_byte_input(bits, identity_slots));
            }
        }
        true
    }
}

impl<N: Network> ToBitsRaw for Plaintext<N> {
    /// Returns this plaintext as a list of **little-endian** bits without variant or identifier bits.
    fn write_bits_raw_le(&self, vec: &mut Vec<bool>) {
        match self {
            Self::Literal(literal, _) => {
                // Extend the vector with the bits.
                vec.extend_from_slice(&literal.to_bits_le())
            }
            Self::Struct(struct_, _) => {
                // Write each value of the struct.
                for (_, value) in struct_ {
                    vec.extend_from_slice(&value.to_bits_raw_le());
                }
            }
            Self::Array(array, _) => {
                // Write each element of the array.
                for element in array {
                    vec.extend_from_slice(&element.to_bits_raw_le());
                }
            }
        }
    }

    /// Returns this plaintext as a list of **big-endian** bits without variant or identifier bits.
    fn write_bits_raw_be(&self, vec: &mut Vec<bool>) {
        match self {
            Self::Literal(literal, _) => {
                // Extend the vector with the bits.
                vec.extend_from_slice(&literal.to_bits_be())
            }
            Self::Struct(struct_, _) => {
                // Write each value of the struct.
                for (_, value) in struct_ {
                    vec.extend_from_slice(&value.to_bits_raw_be());
                }
            }
            Self::Array(array, _) => {
                // Write each element of the array.
                for element in array {
                    // Write the element.
                    vec.extend_from_slice(&element.to_bits_raw_be());
                }
            }
        }
    }
}
