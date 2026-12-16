//! # Poseidon hashing over the Aleo `field`
//!
//! This module provides the Poseidon-based hashing used for the public
//! (verifier-side) hash functions of this FN-DSA variant. The underlying
//! field is the base field of the Edwards curve embedded in BLS12-377
//! (equivalently, the scalar field of BLS12-377), i.e. the Aleo `field`
//! type. The sponge is snarkVM's Poseidon with rate 8, set up with the
//! domain `"AleoPoseidon8"`, which is the instance behind Aleo's
//! `hash.psd8` opcodes.
//!
//! Inputs are expressed as a sequence of bits in the Aleo "raw" encoding
//! (little-endian, no type tags or length prefixes): `u8` is 8 bits, `u16`
//! is 16 bits, and a `field` is 253 bits. The bits are packed into field
//! elements of 252 bits each, then hashed. This is exactly what the Aleo
//! instruction `hash.psd8.raw` computes over a value whose raw encoding
//! is the same bit sequence (e.g. a struct or array of such literals).

use std::sync::OnceLock;
use std::vec::Vec;

use snarkvm_console_algorithms::{Hash, Poseidon8};
use snarkvm_console_types::environment::Console;
use snarkvm_console_types::prelude::{FromBits, SizeInBits, SizeInDataBits, ToBits};

/// The Aleo `field` type (base field of Edwards-BLS12).
pub type Field = snarkvm_console_types::Field<Console>;

/// Domain separator of the Poseidon8 instance (as in Aleo's networks).
pub const POSEIDON8_DOMAIN: &str = "AleoPoseidon8";

/// Size (in bytes) of a serialized field element.
pub const FIELD_BYTES: usize = 32;

/// Size (in bits) of a field element in the raw encoding.
pub const FIELD_BITS: usize = 253;

static POSEIDON8: OnceLock<Poseidon8<Console>> = OnceLock::new();

fn poseidon8() -> &'static Poseidon8<Console> {
    POSEIDON8.get_or_init(|| {
        Poseidon8::<Console>::setup(POSEIDON8_DOMAIN)
            .expect("Failed to setup Poseidon8")
    })
}

/// Preimage builder for a Poseidon8 hash in the Aleo raw bit encoding.
///
/// The hash of the accumulated bits is the same value as the one produced
/// by the Aleo instruction `hash.psd8.raw` over a value with the same raw
/// encoding.
#[derive(Clone, Debug, Default)]
pub struct RawPreimage {
    bits: Vec<bool>,
}

impl RawPreimage {
    /// Create a new, empty preimage.
    pub fn new() -> Self {
        Self { bits: Vec::new() }
    }

    /// Append some bytes (each as a `u8`, 8 bits, little-endian).
    pub fn push_bytes(&mut self, data: &[u8]) {
        self.bits.reserve(data.len() * 8);
        for &b in data {
            for i in 0..8 {
                self.bits.push(((b >> i) & 1) != 0);
            }
        }
    }

    /// Append a `u16` (16 bits, little-endian).
    pub fn push_u16(&mut self, x: u16) {
        for i in 0..16 {
            self.bits.push(((x >> i) & 1) != 0);
        }
    }

    /// Append a field element (253 bits, little-endian).
    pub fn push_field(&mut self, x: &Field) {
        let bits = x.to_bits_le();
        debug_assert!(bits.len() == FIELD_BITS);
        self.bits.extend_from_slice(&bits);
    }

    /// Get the accumulated bits.
    pub fn bits(&self) -> &[bool] {
        &self.bits
    }

    /// Pack the accumulated bits into field elements (252 bits each).
    pub fn to_fields(&self) -> Vec<Field> {
        let chunk = Field::size_in_data_bits();
        self.bits.chunks(chunk)
            .map(|c| Field::from_bits_le(c)
                .expect("data-sized chunk is always a valid field element"))
            .collect()
    }

    /// Hash the accumulated bits with Poseidon8.
    pub fn hash(&self) -> Field {
        poseidon8().hash(&self.to_fields())
            .expect("Poseidon8 hashing cannot fail")
    }
}

/// Get the low 128 bits of a field element, as an integer.
///
/// This matches the Aleo lossy cast `as u128` of a `field` value.
pub fn field_low_u128(x: &Field) -> u128 {
    let bits = x.to_bits_le();
    let mut r = 0u128;
    for (i, &b) in bits[..128].iter().enumerate() {
        r |= (b as u128) << i;
    }
    r
}

/// Encode a field element over 32 bytes (unsigned little-endian convention).
pub fn field_to_bytes(x: &Field) -> [u8; FIELD_BYTES] {
    let bits = x.to_bits_le();
    debug_assert!(bits.len() == Field::size_in_bits());
    let mut r = [0u8; FIELD_BYTES];
    for (i, &b) in bits.iter().enumerate() {
        r[i >> 3] |= (b as u8) << (i & 7);
    }
    r
}

/// Decode a field element from 32 bytes (unsigned little-endian convention).
///
/// The encoding must be canonical (value lower than the field modulus);
/// otherwise, `None` is returned.
pub fn field_from_bytes(src: &[u8]) -> Option<Field> {
    if src.len() != FIELD_BYTES {
        return None;
    }
    let mut bits = [false; FIELD_BYTES * 8];
    for i in 0..bits.len() {
        bits[i] = ((src[i >> 3] >> (i & 7)) & 1) != 0;
    }
    Field::from_bits_le(&bits).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::{MainnetV0, Network};
    use snarkvm_console_program::{Literal, LiteralType, Plaintext, ToFieldsRaw};
    use snarkvm_console_types::U8;
    use snarkvm_console_types::prelude::One;
    use std::str::FromStr;

    type N = MainnetV0;

    fn pt_bytes(data: &[u8]) -> Vec<Plaintext<N>> {
        data.iter().map(|&b| Plaintext::from(Literal::U8(U8::new(b)))).collect()
    }

    fn pt_array(v: Vec<Plaintext<N>>) -> Plaintext<N> {
        Plaintext::Array(v, Default::default())
    }

    // Reference: what `hash.psd8.raw` computes over the given plaintext.
    fn psd8_raw(pt: &Plaintext<N>) -> Field {
        let fields = pt.to_fields_raw().unwrap();
        let h = N::hash_psd8(&fields).unwrap();
        Field::from_str(&h.to_string()).unwrap()
    }

    #[test]
    fn domain_matches_network() {
        // Hashing the same fields directly with our instance and the
        // network's instance must give the same output.
        let inputs: Vec<Field> = (0..11u64).map(|i| Field::from_u64(i * 7 + 3)).collect();
        let ours = poseidon8().hash(&inputs).unwrap();
        let theirs = N::hash_psd8(&inputs.iter()
            .map(|x| snarkvm_console_types::Field::<N>::from_str(&x.to_string()).unwrap())
            .collect::<Vec<_>>()).unwrap();
        assert_eq!(ours.to_string(), theirs.to_string());
    }

    #[test]
    fn raw_preimage_matches_plaintext() {
        // Bytes only (arrays of various lengths, including nested arrays
        // which must have the same raw encoding as a flat array).
        for len in [1usize, 2, 31, 32, 33, 40, 63, 64, 100] {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let mut pre = RawPreimage::new();
            pre.push_bytes(&data);
            assert_eq!(pre.hash(), psd8_raw(&pt_array(pt_bytes(&data))), "len {len}");
            if len > 8 {
                let nested = pt_array(data.chunks(8)
                    .map(|c| pt_array(pt_bytes(c))).collect());
                assert_eq!(pre.hash(), psd8_raw(&nested), "nested len {len}");
            }
        }

        // struct { nonce: [u8; 40], mu: field } (hash_to_point seed).
        let nonce: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(97)).collect();
        for f in [Field::from_u64(1234567890), -Field::one()] {
            let mut pre = RawPreimage::new();
            pre.push_bytes(&nonce);
            pre.push_field(&f);
            let s = format!("{{ nonce: {}, mu: {} }}", u8_array_str(&nonce), f);
            assert_eq!(pre.hash(), psd8_raw(&Plaintext::from_str(&s).unwrap()));
        }

        // struct { seed: field, ctr: u16 } (hash_to_point blocks).
        let f = -Field::one();
        for ctr in [0u16, 1, 255, 256, 511, 65535] {
            let mut pre = RawPreimage::new();
            pre.push_field(&f);
            pre.push_u16(ctr);
            let s = format!("{{ seed: {}, ctr: {}u16 }}", f, ctr);
            assert_eq!(pre.hash(), psd8_raw(&Plaintext::from_str(&s).unwrap()), "ctr {ctr}");
        }
    }

    fn u8_array_str(data: &[u8]) -> String {
        let v: Vec<String> = data.iter().map(|b| format!("{b}u8")).collect();
        format!("[{}]", v.join(", "))
    }

    #[test]
    fn low_u128_matches_cast() {
        for s in ["0field", "1field", "340282366920938463463374607431768211455field",
            "340282366920938463463374607431768211456field",
            "8444461749428370424248824938781546531375899335154063827935233455917409239040field"]
        {
            let f = Field::from_str(s).unwrap();
            let fn_ = snarkvm_console_types::Field::<N>::from_str(s).unwrap();
            let lit = Literal::Field(fn_).cast_lossy(LiteralType::U128).unwrap();
            let expected = match lit {
                Literal::U128(v) => *v,
                _ => unreachable!(),
            };
            assert_eq!(field_low_u128(&f), expected, "{s}");
        }
    }

    #[test]
    fn bytes_roundtrip() {
        let f = -Field::one();
        let b = field_to_bytes(&f);
        assert_eq!(field_from_bytes(&b), Some(f));
        // Modulus itself is not canonical.
        let mut m = field_to_bytes(&f);
        m[0] = m[0].wrapping_add(1);
        assert!(field_from_bytes(&m).is_none());
        // Bits beyond 253 must be zero.
        let mut z = [0u8; 32];
        z[31] = 0x80;
        assert!(field_from_bytes(&z).is_none());
    }
}
