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

impl<E: Environment> ToBits for Field<E> {
    type Boolean = Boolean<E>;

    /// Outputs the little-endian bit representation of `self`, padded to the field's size in bits.
    fn write_bits_le(&self, vec: &mut Vec<Self::Boolean>) {
        (&self).write_bits_le(vec);
    }

    /// Outputs the big-endian bit representation of `self`, padded to the field's size in bits.
    fn write_bits_be(&self, vec: &mut Vec<Self::Boolean>) {
        (&self).write_bits_be(vec);
    }
}

impl<E: Environment> ToBits for &Field<E> {
    type Boolean = Boolean<E>;

    /// Outputs the unique little-endian bit representation of `self`, padded to the field's size in bits.
    fn write_bits_le(&self, vec: &mut Vec<Self::Boolean>) {
        vec.extend_from_slice(self.cached_bits_le())
    }

    /// Outputs the unique big-endian bit representation of `self`, padded to the field's size in bits.
    fn write_bits_be(&self, vec: &mut Vec<Self::Boolean>) {
        let initial_len = vec.len();
        self.write_bits_le(vec);
        vec[initial_len..].reverse();
    }
}

impl<E: Environment> Field<E> {
    /// Returns the little-endian bits of `self`, padded to the field's size, computing and caching them on first use.
    pub(crate) fn cached_bits_le(&self) -> &[Boolean<E>] {
        self.bits_le.get_or_init(|| {
            // Extract a non-unique little-endian bit representation of `self`.
            let bits_le = self.to_non_unique_bits_le();

            // Ensure the bit representation is unique.
            {
                // Retrieve the modulus & subtract by 1 as we'll check `bits_le` is less than or *equal* to this value.
                // (For advanced users) BaseField::MODULUS - 1 is equivalent to -1 in the field.
                let modulus_minus_one = -E::BaseField::one();
                // Assert `bits_le <= (BaseField::MODULUS - 1)`, which is equivalent to `bits_le < BaseField::MODULUS`.
                Boolean::assert_less_than_or_equal_constant(&bits_le, &modulus_minus_one.to_bits_le())
            }

            bits_le
        })
    }

    /// Returns a little-endian bit representation of `self` that is **not unique**, padded to the field's size in bits.
    ///
    /// The bits are constrained only to be Booleans whose weighted sum equals `self` in the field, that is, modulo
    /// the field modulus `p`. The field's size in bits is `n`, and `p < 2^n < 2p`. So a prover can assign the bits of
    /// the integer `self` below `p`, as an honest prover does, or the bits of `self + p` when that is below `2^n`.
    /// Most field elements have this second representation. `to_bits_le` returns the first one only: it also
    /// enforces that the bits are below `p`, with one more constraint for each bit.
    ///
    /// The bits are safe to use only where the second representation gains the prover nothing. Examples:
    /// - The caller enforces the bound itself, as `to_bits_le` does.
    /// - The bits are the input of a hash that is collision resistant on bit strings, such as BHP, and the circuit
    ///   compares the hash with a value that is computed outside the circuit from the unique bits. The other bit
    ///   string then gives another hash. `verify_commitments_path` of `snarkvm-circuit-program` shows this argument
    ///   for a Merkle path.
    ///
    /// The bits are not safe where the circuit needs one answer for each field element. Do not compare, order or
    /// truncate them. Do not derive from them a value that must be unique for the field element, such as a serial
    /// number or another output of the circuit: the prover would have two values to choose from.
    ///
    /// This method does not read and does not fill the cache of `to_bits_le`, so the non-unique bits never
    /// stand in for the unique ones. Each call adds the variables and the constraints of a decomposition.
    #[doc(hidden)]
    pub fn to_non_unique_bits_le(&self) -> Vec<Boolean<E>> {
        // Construct a vector of `Boolean`s comprising the bits of the field value.
        let bits_le: Vec<Boolean<E>> = witness!([E::BaseField::size_in_bits()] | self | self.to_bits_le());
        // Ensure the bits reconstruct the field value.
        self.assert_is_sum_of_bits_le(&bits_le);
        bits_le
    }

    /// Enforces that `self` is the weighted sum of `bits_le` in the field: `self == 2^0 * b_0 + ... + 2^i * b_i`.
    ///
    /// This does not make `bits_le` the unique bits of `self`, as `to_non_unique_bits_le` explains.
    fn assert_is_sum_of_bits_le(&self, bits_le: &[Boolean<E>]) {
        // Reconstruct the bits as a linear combination representing the original field value.
        let mut accumulator = Field::zero();
        let mut coefficient = Field::one();
        for bit in bits_le {
            accumulator += Field::from_boolean(bit) * &coefficient;
            coefficient = coefficient.double();
        }

        // Ensure value * 1 == (2^i * b_i + ... + 2^0 * b_0)
        E::assert_eq(self, accumulator).expect("Field to_bits constraint unsatisfied");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_circuit_environment::Circuit;
    use snarkvm_utilities::BigInteger;

    const ITERATIONS: u64 = 10;

    fn check_to_bits_le(mode: Mode) {
        let expected_number_of_bits = console::Field::<<Circuit as Environment>::Network>::size_in_bits();

        let mut rng = TestRng::default();

        for i in 0..ITERATIONS {
            // Sample a random element.
            let expected = Uniform::rand(&mut rng);
            let candidate = Field::<Circuit>::new(mode, expected);

            Circuit::scope(format!("{mode} {i}"), || {
                let candidate_bits = candidate.to_bits_le();
                assert_eq!(expected_number_of_bits, candidate_bits.len());
                for (expected_bit, candidate_bit) in expected.to_bits_le().iter().zip_eq(&candidate_bits) {
                    assert_eq!(*expected_bit, candidate_bit.eject_value());
                }
                assert_scope!();

                // Ensure a second call to `to_bits_le` does not incur additional costs.
                let counts = Circuit::count_in_scope();
                let candidate_bits = candidate.to_bits_le();
                assert_eq!(expected_number_of_bits, candidate_bits.len());
                assert_eq!(counts, Circuit::count_in_scope());
            });
        }
    }

    fn check_to_bits_be(mode: Mode) {
        let expected_number_of_bits = console::Field::<<Circuit as Environment>::Network>::size_in_bits();

        let mut rng = TestRng::default();

        for i in 0..ITERATIONS {
            // Sample a random element.
            let expected = Uniform::rand(&mut rng);
            let candidate = Field::<Circuit>::new(mode, expected);

            Circuit::scope(format!("{mode} {i}"), || {
                let candidate_bits = candidate.to_bits_be();
                assert_eq!(expected_number_of_bits, candidate_bits.len());
                for (expected_bit, candidate_bit) in expected.to_bits_be().iter().zip_eq(&candidate_bits) {
                    assert_eq!(*expected_bit, candidate_bit.eject_value());
                }
                assert_scope!();

                // Ensure a second call to `to_bits_be` does not incur additional costs.
                let counts = Circuit::count_in_scope();
                let candidate_bits = candidate.to_bits_be();
                assert_eq!(expected_number_of_bits, candidate_bits.len());
                assert_eq!(counts, Circuit::count_in_scope());
            });
        }
    }

    #[test]
    fn test_to_bits_le_constant() {
        check_to_bits_le(Mode::Constant);
    }

    #[test]
    fn test_to_bits_le_public() {
        check_to_bits_le(Mode::Public);
    }

    #[test]
    fn test_to_bits_le_private() {
        check_to_bits_le(Mode::Private);
    }

    #[test]
    fn test_to_bits_be_constant() {
        check_to_bits_be(Mode::Constant);
    }

    #[test]
    fn test_to_bits_be_public() {
        check_to_bits_be(Mode::Public);
    }

    #[test]
    fn test_to_bits_be_private() {
        check_to_bits_be(Mode::Private);
    }

    /// The modulus plus `value`, as an integer in little-endian bits of the field's size, if it fits.
    fn add_modulus(value: &console::Field<<Circuit as Environment>::Network>) -> Option<Vec<bool>> {
        let size_in_bits = console::Field::<<Circuit as Environment>::Network>::size_in_bits();
        let mut sum = value.to_bigint();
        assert!(!sum.add_nocarry(&<Circuit as Environment>::BaseField::modulus()));
        let bits = sum.to_bits_le();
        bits[size_in_bits..].iter().all(|bit| !bit).then(|| bits[..size_in_bits].to_vec())
    }

    fn check_to_non_unique_bits_le(mode: Mode, num_constants: u64, num_private: u64, num_constraints: u64) {
        let expected_number_of_bits = console::Field::<<Circuit as Environment>::Network>::size_in_bits();

        let mut rng = TestRng::default();

        for i in 0..ITERATIONS {
            // Sample a random element.
            let expected = Uniform::rand(&mut rng);
            let candidate = Field::<Circuit>::new(mode, expected);

            Circuit::scope(format!("{mode} {i}"), || {
                // An honest prover assigns the unique bits.
                let candidate_bits = candidate.to_non_unique_bits_le();
                assert_eq!(expected_number_of_bits, candidate_bits.len());
                for (expected_bit, candidate_bit) in expected.to_bits_le().iter().zip_eq(&candidate_bits) {
                    assert_eq!(*expected_bit, candidate_bit.eject_value());
                }
                assert_scope!(num_constants, 0, num_private, num_constraints);
                // The bits are not cached.
                assert!(candidate.bits_le.get().is_none());

                // A second call makes a second decomposition.
                let _ = candidate.to_non_unique_bits_le();
                assert_scope!(2 * num_constants, 0, 2 * num_private, 2 * num_constraints);
                assert!(candidate.bits_le.get().is_none());
            });

            // A later call to `to_bits_le` makes its own decomposition, with the check against the modulus.
            let counts = Circuit::count();
            let unique_bits = candidate.to_bits_le();
            assert!(candidate.bits_le.get().is_some());
            if !mode.is_constant() {
                assert!(Circuit::num_constraints() > counts.3 + num_constraints);
            }
            for (expected_bit, candidate_bit) in expected.to_bits_le().iter().zip_eq(&unique_bits) {
                assert_eq!(*expected_bit, candidate_bit.eject_value());
            }
            assert!(Circuit::is_satisfied());
            Circuit::reset();
        }
    }

    #[test]
    fn test_to_non_unique_bits_le_constant() {
        check_to_non_unique_bits_le(Mode::Constant, 253, 0, 0);
    }

    #[test]
    fn test_to_non_unique_bits_le_public() {
        check_to_non_unique_bits_le(Mode::Public, 0, 253, 254);
    }

    #[test]
    fn test_to_non_unique_bits_le_private() {
        check_to_non_unique_bits_le(Mode::Private, 0, 253, 254);
    }

    /// The constraint of `to_non_unique_bits_le` accepts the bits of `value + modulus` when they fit, and the check
    /// of `to_bits_le` against the modulus rejects them. So the name is accurate, and a caller of
    /// `to_non_unique_bits_le` must not need uniqueness.
    #[test]
    fn test_non_unique_bits_le_have_two_representations() {
        let mut rng = TestRng::default();
        let modulus_minus_one = (-<Circuit as Environment>::BaseField::one()).to_bits_le();

        // Whether `bits` satisfy the sum constraint for `value`, and then also the check against the modulus.
        let check = |value: console::Field<<Circuit as Environment>::Network>, bits: &[bool]| {
            let candidate = Field::<Circuit>::new(Mode::Private, value);
            let bits = bits.iter().map(|bit| Boolean::<Circuit>::new(Mode::Private, *bit)).collect::<Vec<_>>();
            candidate.assert_is_sum_of_bits_le(&bits);
            let is_sum = Circuit::is_satisfied();
            Boolean::assert_less_than_or_equal_constant(&bits, &modulus_minus_one);
            let is_unique = Circuit::is_satisfied();
            Circuit::reset();
            (is_sum, is_unique)
        };

        let mut num_with_two = 0;
        // Zero and one have a second representation, and minus one has none.
        let fixed: [console::Field<<Circuit as Environment>::Network>; 3] =
            [console::Field::zero(), console::Field::one(), -console::Field::one()];
        for value in fixed.into_iter().chain((0..10 * ITERATIONS).map(|_| Uniform::rand(&mut rng))) {
            let unique_bits = value.to_bits_le();
            // The unique bits satisfy both.
            assert_eq!(check(value, &unique_bits), (true, true));
            // The bits of `value + modulus` satisfy the sum constraint only.
            if let Some(other_bits) = add_modulus(&value) {
                assert_ne!(unique_bits, other_bits);
                assert_eq!(check(value, &other_bits), (true, false));
                num_with_two += 1;
            }
            // Another bit string does not satisfy the sum constraint.
            let mut wrong_bits = unique_bits.clone();
            wrong_bits[0] = !wrong_bits[0];
            assert!(!check(value, &wrong_bits).0);
        }
        // About 71% of the field elements have a second representation.
        assert!(num_with_two > 5 * ITERATIONS, "{num_with_two}");
        assert!(add_modulus(&console::Field::zero()).is_some() && add_modulus(&console::Field::one()).is_some());
        assert!(add_modulus(&-console::Field::one()).is_none());
    }

    #[test]
    fn test_one() {
        /// Checks that the field element, when converted to little-endian bits, is well-formed.
        fn check_bits_le(candidate: Field<Circuit>) {
            for (i, bit) in candidate.to_bits_le().iter().enumerate() {
                match i == 0 {
                    true => assert!(bit.eject_value()),
                    false => assert!(!bit.eject_value()),
                }
            }
        }

        /// Checks that the field element, when converted to big-endian bits, is well-formed.
        fn check_bits_be(candidate: Field<Circuit>) {
            for (i, bit) in candidate.to_bits_be().iter().rev().enumerate() {
                match i == 0 {
                    true => assert!(bit.eject_value()),
                    false => assert!(!bit.eject_value()),
                }
            }
        }

        let one = console::Field::<<Circuit as Environment>::Network>::one();

        // Constant
        check_bits_le(Field::<Circuit>::new(Mode::Constant, one));
        check_bits_be(Field::<Circuit>::new(Mode::Constant, one));
        // Public
        check_bits_le(Field::<Circuit>::new(Mode::Public, one));
        check_bits_be(Field::<Circuit>::new(Mode::Public, one));
        // Private
        check_bits_le(Field::<Circuit>::new(Mode::Private, one));
        check_bits_be(Field::<Circuit>::new(Mode::Private, one));
    }

    /// `to_non_unique_bits_le` does not read the cache of `to_bits_le`: it makes its own decomposition.
    #[test]
    fn test_to_non_unique_bits_le_does_not_read_the_cache() {
        let candidate = Field::<Circuit>::new(Mode::Private, Uniform::rand(&mut TestRng::default()));
        let unique_bits = candidate.to_bits_le();
        let bits = candidate.to_non_unique_bits_le();
        for (bit, unique_bit) in bits.iter().zip_eq(&unique_bits) {
            assert_eq!(bit.eject_value(), unique_bit.eject_value());
            // The difference of two linear combinations is constant only if they have the same variables.
            assert!(!(&**bit - &**unique_bit).is_constant());
        }
        Circuit::reset();
    }
}
