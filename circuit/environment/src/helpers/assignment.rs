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

use crate::{Constraint, LinearCombination, Variable};
use snarkvm_fields::PrimeField;

use std::sync::Arc;

use super::R1CS;

#[cfg(any(test, feature = "test-helpers"))]
use anyhow::{Result, bail, ensure};

/// A struct that contains public variable assignments, private variable assignments,
/// and constraint assignments.
#[derive(Clone, Debug)]
pub struct Assignment<F: PrimeField> {
    /// The public variables.
    public: Arc<[Variable<F>]>,
    /// The private variables.
    private: Arc<[Variable<F>]>,
    /// The constraints.
    constraints: Arc<[Arc<Constraint<F>>]>,
    /// The number of constants, public, and private variables in the assignment.
    num_variables: u64,
    /// The number of constraints counted but not stored.
    num_unstored_constraints: u64,
}

impl<F: PrimeField> From<crate::R1CS<F>> for Assignment<F> {
    /// Converts an R1CS to an assignment.
    fn from(r1cs: crate::R1CS<F>) -> Self {
        #[cfg(feature = "save_r1cs_hashes")]
        r1cs.save_hash();

        let R1CS { public, private, constraints, num_variables, num_unstored_constraints, .. } = r1cs;

        Self {
            public: public.into(),
            private: private.into(),
            constraints: constraints.into(),
            num_variables,
            num_unstored_constraints,
        }
    }
}

impl<F: PrimeField> Assignment<F> {
    /// Returns the public inputs of the assignment.
    pub const fn public_inputs(&self) -> &Arc<[Variable<F>]> {
        &self.public
    }

    /// Returns the private inputs of the assignment.
    pub const fn private_inputs(&self) -> &Arc<[Variable<F>]> {
        &self.private
    }

    /// Returns the stored constraints of the assignment.
    /// An assignment synthesized without storing its constraints has none, even when `num_constraints` is not zero.
    pub const fn constraints(&self) -> &Arc<[Arc<Constraint<F>>]> {
        &self.constraints
    }

    /// Returns the number of public variables in the assignment.
    pub fn num_public(&self) -> u64 {
        self.public.len() as u64
    }

    /// Returns the number of private variables in the assignment.
    pub fn num_private(&self) -> u64 {
        self.private.len() as u64
    }

    /// Returns the number of constants, public, and private variables in the assignment.
    pub fn num_variables(&self) -> u64 {
        self.num_variables
    }

    /// Returns the number of constraints in the assignment.
    pub fn num_constraints(&self) -> u64 {
        self.constraints.len() as u64 + self.num_unstored_constraints
    }

    /// Returns the number of nonzeros in the stored constraints of the assignment.
    /// An assignment synthesized without storing its constraints returns `(0, 0, 0)`.
    pub fn num_nonzeros(&self) -> (u64, u64, u64) {
        self.constraints
            .iter()
            .map(|constraint| {
                let (a, b, c) = constraint.to_terms();
                (a.num_nonzeros(), b.num_nonzeros(), c.num_nonzeros())
            })
            .fold((0, 0, 0), |(a, b, c), (x, y, z)| (a.saturating_add(x), b.saturating_add(y), c.saturating_add(z)))
    }
}

impl<F: PrimeField> snarkvm_algorithms::r1cs::ConstraintSynthesizer<F> for Assignment<F> {
    /// Synthesizes the constraints from the environment into a `snarkvm_algorithms::r1cs`-compliant constraint system.
    fn generate_constraints<CS: snarkvm_algorithms::r1cs::ConstraintSystem<F>>(
        &self,
        cs: &mut CS,
    ) -> Result<(), snarkvm_algorithms::r1cs::SynthesisError> {
        // Ensure the given `cs` is starting off clean.
        assert_eq!(1, cs.num_public_variables());
        assert_eq!(0, cs.num_private_variables());
        assert_eq!(0, cs.num_constraints());

        if self.num_unstored_constraints > 0 && cs.is_in_setup_mode() {
            return Err(
                anyhow::anyhow!("An assignment without its constraints cannot be synthesized in setup mode").into()
            );
        }

        // Allocate the public variables.
        // NOTE: we skip the first public `One` variable because we already allocated it in the `ConstraintSystem` constructor.
        // The first assertion in the loop makes `index` equal to `i + 1`, which is a `usize`.
        #[allow(clippy::cast_possible_truncation)]
        for (i, variable) in self.public.iter().skip(1).enumerate() {
            let (index, value) = variable.index_value();
            assert_eq!((i + 1) as u64, index, "Public vars in first system must be processed in lexicographic order");

            let gadget = cs.alloc_input(|| format!("Public {i}"), || Ok(value))?;

            assert_eq!(
                snarkvm_algorithms::r1cs::Index::Public(index as usize),
                gadget.get_unchecked(),
                "Public variables in the second system must match the first system (with an off-by-1 for the public case)"
            );
        }

        // Allocate the private variables.
        for (i, variable) in self.private.iter().enumerate() {
            let (index, value) = variable.index_value();
            assert_eq!(i as u64, index, "Private variables in first system must be processed in lexicographic order");

            let gadget = cs.alloc(|| format!("Private {i}"), || Ok(value))?;

            assert_eq!(
                snarkvm_algorithms::r1cs::Index::Private(i),
                gadget.get_unchecked(),
                "Private variables in the second system must match the first system"
            );
        }

        // Enforce all of the constraints.
        for (i, constraint) in self.constraints.iter().enumerate() {
            let (a, b, c) = constraint.to_terms();
            // Converts terms from one linear combination in the first system to the second system.
            let convert_linear_combination =
                |lc: &LinearCombination<F>| -> snarkvm_algorithms::r1cs::LinearCombination<F> {
                    // Initialize a linear combination for the second system.
                    let mut linear_combination =
                        snarkvm_algorithms::r1cs::LinearCombination::<F>(Vec::with_capacity(lc.to_terms().len() + 1));

                    // Process every term in the linear combination.
                    for (variable, coefficient) in lc.to_terms() {
                        let index = match variable {
                            Variable::Constant(_) => {
                                unreachable!(
                                    "Failed during constraint translation. The first system by definition cannot have constant variables in the terms"
                                )
                            }
                            // The assertion bounds `index` by the length of `self.public`.
                            #[allow(clippy::cast_possible_truncation)]
                            Variable::Public(index_value) => {
                                let (index, _) = index_value.as_ref();
                                assert!(
                                    *index < self.num_public(),
                                    "Failed during constraint translation. The public variable is not in the first system"
                                );
                                snarkvm_algorithms::r1cs::Index::Public(*index as usize)
                            }
                            // The assertion bounds `index` by the length of `self.private`.
                            #[allow(clippy::cast_possible_truncation)]
                            Variable::Private(index_value) => {
                                let (index, _) = index_value.as_ref();
                                assert!(
                                    *index < self.num_private(),
                                    "Failed during constraint translation. The private variable is not in the first system"
                                );
                                snarkvm_algorithms::r1cs::Index::Private(*index as usize)
                            }
                        };
                        // The allocation loops give each variable the same index in both systems.
                        linear_combination += (*coefficient, snarkvm_algorithms::r1cs::Variable::new_unchecked(index));
                    }

                    // Finally, add the accumulated constant value to the linear combination.
                    let constant = lc.to_constant();
                    if !constant.is_zero() {
                        linear_combination += (constant, CS::one());
                    }

                    // Return the linear combination of the second system.
                    linear_combination
                };

            cs.enforce(
                || format!("Constraint {i}"),
                |lc| lc + convert_linear_combination(a),
                |lc| lc + convert_linear_combination(b),
                |lc| lc + convert_linear_combination(c),
            );
        }

        // `0 * 0 = 1`: a constraint system that checks satisfaction rejects these, and the prover only counts them.
        for i in 0..self.num_unstored_constraints {
            cs.enforce(|| format!("Unstored constraint {i}"), |lc| lc, |lc| lc, |lc| lc + CS::one());
        }

        // Ensure the given `cs` matches in size with the first system.
        assert_eq!(self.num_public(), cs.num_public_variables() as u64);
        assert_eq!(self.num_private(), cs.num_private_variables() as u64);
        assert_eq!(self.num_constraints(), cs.num_constraints() as u64);

        Ok(())
    }
}

/// Asserts whether the underlying constraints of the two assignments are equal
/// regardless of the concrete values taken in the assignments.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub fn compare_constraints<F: PrimeField>(assignment_1: &Assignment<F>, assignment_2: &Assignment<F>) -> Result<()> {
    ensure!(
        assignment_1.num_unstored_constraints == 0 && assignment_2.num_unstored_constraints == 0,
        "Assignments without their constraints cannot be compared"
    );
    ensure!(
        assignment_1.num_public() == assignment_2.num_public(),
        "Number of public variables in the assignments do not match: {} vs. {}",
        assignment_1.num_public(),
        assignment_2.num_public()
    );
    ensure!(
        assignment_1.num_private() == assignment_2.num_private(),
        "Number of private variables in the assignments do not match: {} vs. {}",
        assignment_1.num_private(),
        assignment_2.num_private()
    );
    ensure!(
        assignment_1.num_constraints() == assignment_2.num_constraints(),
        "Number of constraints in the assignments do not match: {} vs. {}",
        assignment_1.num_constraints(),
        assignment_2.num_constraints()
    );

    for (i, (constraint1, constraint2)) in
        assignment_1.constraints().iter().zip(assignment_2.constraints().iter()).enumerate()
    {
        // Compare the scopes
        ensure!(
            constraint1.0 == constraint2.0,
            "Scopes in constraint {i} do not match: {} vs. {}",
            constraint1.0,
            constraint2.0
        );

        // Compare the constraint terms
        let (lc1a, lc1b, lc1c) = constraint1.to_terms();
        let (lc2a, lc2b, lc2c) = constraint2.to_terms();

        for ((lc1, lc2), letter) in [(lc1a, lc2a), (lc1b, lc2b), (lc1c, lc2c)].iter().zip(["A", "B", "C"].iter()) {
            ensure!(
                lc1.to_constant() == lc2.to_constant(),
                "Constants in constraint {i} do not match: {} vs. {}",
                lc1.to_constant(),
                lc2.to_constant()
            );
            ensure!(
                lc1.to_terms().len() == lc2.to_terms().len(),
                "Number of terms in constraint {letter}{i} do not match: {} vs. {}",
                lc1.to_terms().len(),
                lc2.to_terms().len()
            );

            for (var1, var2) in lc1.to_terms().iter().zip(lc2.to_terms().iter()) {
                ensure!(var1.1 == var2.1, "Coefficients in constraint {letter}{i} do not match: {var1:?} vs. {var2:?}");
                match (&var1.0, &var2.0) {
                    (Variable::Constant(v1), Variable::Constant(v2)) => {
                        ensure!(
                            v1 == v2,
                            "Constant terms in constraint {letter}{i} do not match: {var1:?} vs. {var2:?}"
                        );
                    }
                    (Variable::Public(index_value1), Variable::Public(index_value2))
                    | (Variable::Private(index_value1), Variable::Private(index_value2)) => {
                        ensure!(
                            index_value1.0 == index_value2.0,
                            "Indices in variable terms in constraint {letter}{i} do not match: {var1:?} vs. {var2:?}"
                        );
                    }
                    _ => {
                        bail!("Terms in constraint {letter}{i} have incompatible types: {var1:?} vs. {var2:?}");
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use snarkvm_algorithms::{
        AlgebraicSponge,
        SNARK,
        r1cs::ConstraintSynthesizer,
        snark::varuna::{VarunaVersion, ahp::indexer::ConstraintSystem},
    };
    use snarkvm_circuit::{network::AleoV0, prelude::*};
    use snarkvm_console_types::Field as ConsoleField;
    use snarkvm_curves::bls12_377::Fr;
    use snarkvm_utilities::{TestRng, Uniform};

    /// Compute 2^EXPONENT - 1, in a purposefully constraint-inefficient manner for testing.
    fn create_example_circuit<E: Environment>() -> Field<E> {
        let one = snarkvm_console_types::Field::<E::Network>::one();
        let two = one + one;

        const EXPONENT: u64 = 64;

        // Compute 2^EXPONENT - 1, in a purposefully constraint-inefficient manner for testing.
        let mut candidate = Field::<E>::new(Mode::Public, one);
        let mut accumulator = Field::new(Mode::Private, two);
        for _ in 0..EXPONENT {
            candidate += &accumulator;
            accumulator *= Field::new(Mode::Private, two);
        }

        assert_eq!((accumulator - Field::one()).eject_value(), candidate.eject_value());
        assert_eq!(2, E::num_public());
        assert_eq!(2 * EXPONENT + 1, E::num_private());
        assert_eq!(EXPONENT, E::num_constraints());
        assert!(E::is_satisfied());

        candidate
    }

    #[test]
    fn test_constraint_converter() {
        let _candidate_output = create_example_circuit::<Circuit>();
        let assignment = Circuit::eject_assignment_and_reset();
        assert_eq!(0, Circuit::num_constants());
        assert_eq!(1, Circuit::num_public());
        assert_eq!(0, Circuit::num_private());
        assert_eq!(0, Circuit::num_constraints());

        let mut cs = snarkvm_algorithms::r1cs::TestConstraintSystem::new();
        assignment.generate_constraints(&mut cs).unwrap();
        {
            use snarkvm_algorithms::r1cs::ConstraintSystem;
            assert_eq!(assignment.num_public(), cs.num_public_variables() as u64);
            assert_eq!(assignment.num_private(), cs.num_private_variables() as u64);
            assert_eq!(assignment.num_constraints(), cs.num_constraints() as u64);
            assert!(cs.is_satisfied());
        }
    }

    #[test]
    fn test_varuna() {
        let _candidate_output = create_example_circuit::<Circuit>();
        let assignment = Circuit::eject_assignment_and_reset();
        assert_eq!(0, Circuit::num_constants());
        assert_eq!(1, Circuit::num_public());
        assert_eq!(0, Circuit::num_private());
        assert_eq!(0, Circuit::num_constraints());

        // Varuna setup, prove, and verify.

        use snarkvm_algorithms::{
            crypto_hash::PoseidonSponge,
            snark::varuna::{VarunaHidingMode, VarunaSNARK, ahp::AHPForR1CS},
        };
        use snarkvm_curves::bls12_377::{Bls12_377, Fq};

        type FS = PoseidonSponge<Fq, 2, 1>;
        type VarunaInst = VarunaSNARK<Bls12_377, FS, VarunaHidingMode>;

        let rng = &mut TestRng::default();

        let max_degree = AHPForR1CS::<Fr, VarunaHidingMode>::max_degree(200, 200, 300).unwrap();
        let universal_srs = VarunaInst::universal_setup(max_degree).unwrap();
        let universal_prover = &universal_srs.to_universal_prover().unwrap();
        let universal_verifier = &universal_srs.to_universal_verifier().unwrap();
        let fs_pp = FS::sample_parameters();

        let (index_pk, index_vk) = VarunaInst::circuit_setup(&universal_srs, &assignment).unwrap();
        let varuna_version = VarunaVersion::V2;
        println!("Called circuit setup");

        let proof = VarunaInst::prove(universal_prover, &fs_pp, &index_pk, varuna_version, &assignment, rng).unwrap();
        println!("Called prover");

        let one = <Circuit as Environment>::BaseField::one();
        assert!(VarunaInst::verify(universal_verifier, &fs_pp, &index_vk, varuna_version, [one, one], &proof).unwrap());
        println!("Called verifier");
        println!("\nShould not verify (i.e. verifier messages should print below):");
        assert!(
            !VarunaInst::verify(universal_verifier, &fs_pp, &index_vk, varuna_version, [one, one + one], &proof)
                .unwrap()
        );
    }

    /// Synthesizes the assignment by mapping each variable through an `IndexMap` from its index in the
    /// first system to the variable that the second system allocates for it.
    fn generate_constraints_with_index_map<CS: snarkvm_algorithms::r1cs::ConstraintSystem<Fr>>(
        assignment: &crate::Assignment<Fr>,
        cs: &mut CS,
    ) -> Result<(), snarkvm_algorithms::r1cs::SynthesisError> {
        use crate::{LinearCombination, Variable};
        use indexmap::IndexMap;

        let mut public = IndexMap::new();
        let mut private = IndexMap::new();

        public.insert(0, CS::one());
        for (i, variable) in assignment.public_inputs().iter().skip(1).enumerate() {
            let (index, value) = variable.index_value();
            let gadget = cs.alloc_input(|| format!("Public {i}"), || Ok(value))?;
            assert!(public.insert(index, gadget).is_none());
        }
        for (i, variable) in assignment.private_inputs().iter().enumerate() {
            let (index, value) = variable.index_value();
            let gadget = cs.alloc(|| format!("Private {i}"), || Ok(value))?;
            assert!(private.insert(index, gadget).is_none());
        }

        for (i, constraint) in assignment.constraints().iter().enumerate() {
            let (a, b, c) = constraint.to_terms();
            let convert_linear_combination =
                |lc: &LinearCombination<Fr>| -> snarkvm_algorithms::r1cs::LinearCombination<Fr> {
                    let mut linear_combination = snarkvm_algorithms::r1cs::LinearCombination::<Fr>::zero();
                    for (variable, coefficient) in lc.to_terms() {
                        let gadget = match variable {
                            Variable::Constant(_) => unreachable!("Linear combinations have no constant terms"),
                            Variable::Public(_) => public[&variable.index()],
                            Variable::Private(_) => private[&variable.index()],
                        };
                        linear_combination += (*coefficient, gadget);
                    }
                    if !lc.to_constant().is_zero() {
                        linear_combination += (lc.to_constant(), CS::one());
                    }
                    linear_combination
                };
            cs.enforce(
                || format!("Constraint {i}"),
                |lc| lc + convert_linear_combination(a),
                |lc| lc + convert_linear_combination(b),
                |lc| lc + convert_linear_combination(c),
            );
        }

        Ok(())
    }

    /// Synthesizes satisfied constraints over random linear combinations of public and private variables.
    fn create_random_circuit(rng: &mut TestRng, mode: crate::SynthesisMode) -> crate::Assignment<Fr> {
        use crate::{Circuit, Environment, LinearCombination, Mode};

        Circuit::set_synthesis_mode(mode);

        const NUM_PUBLIC: usize = 8;
        const NUM_PRIVATE: usize = 32;
        const NUM_CONSTRAINTS: usize = 256;
        const NUM_TERMS: usize = 6;

        let mut variables = Vec::with_capacity(NUM_PUBLIC + NUM_PRIVATE);
        variables.extend((0..NUM_PUBLIC).map(|_| Circuit::new_variable(Mode::Public, Fr::rand(rng))));
        variables.extend((0..NUM_PRIVATE).map(|_| Circuit::new_variable(Mode::Private, Fr::rand(rng))));

        // Samples a linear combination whose terms may repeat a variable, with a zero constant on even `i`.
        let random_linear_combination = |i: usize, rng: &mut TestRng| -> LinearCombination<Fr> {
            let constant = if i.is_multiple_of(2) { Circuit::zero() } else { Circuit::one() * Fr::rand(rng) };
            (0..NUM_TERMS).fold(constant, |lc, _| {
                lc + LinearCombination::from(&variables[u32::rand(rng) as usize % variables.len()]) * Fr::rand(rng)
            })
        };

        for i in 0..NUM_CONSTRAINTS {
            let a = random_linear_combination(i, rng);
            let b = random_linear_combination(i + 1, rng);
            let offset = random_linear_combination(i, rng);
            let product = Circuit::new_variable(Mode::Private, a.value() * b.value());
            let c = LinearCombination::from(product) + &offset - Circuit::one() * offset.value();
            assert!(Circuit::enforce(|| (a, b, c)).is_ok());
        }
        assert!(Circuit::is_satisfied());
        assert_eq!(mode.stores_constraints(), Circuit::is_satisfied_in_scope());

        Circuit::eject_assignment_and_reset()
    }

    #[test]
    fn test_generate_constraints_matches_index_map() -> Result<()> {
        use snarkvm_algorithms::r1cs::Index;

        let rng = &mut TestRng::default();
        let assignment = create_random_circuit(rng, crate::SynthesisMode::Full);

        let mut expected = ConstraintSystem::<Fr>::new();
        generate_constraints_with_index_map(&assignment, &mut expected)?;
        let mut candidate = ConstraintSystem::<Fr>::new();
        assignment.generate_constraints(&mut candidate)?;

        // The matrices reference the constant one, public variables, and private variables.
        let indices: Vec<_> =
            expected.a.iter().chain(&expected.b).chain(&expected.c).flatten().map(|(_, i)| *i).collect();
        assert!(indices.contains(&Index::Public(0)));
        assert!(indices.iter().any(|index| matches!(index, Index::Public(i) if *i > 0)));
        assert!(indices.iter().any(|index| matches!(index, Index::Private(_))));

        assert_eq!(expected.a, candidate.a);
        assert_eq!(expected.b, candidate.b);
        assert_eq!(expected.c, candidate.c);
        assert_eq!(expected.num_public_variables, candidate.num_public_variables);
        assert_eq!(expected.num_private_variables, candidate.num_private_variables);
        assert_eq!(expected.num_constraints, candidate.num_constraints);

        let public: Vec<_> = assignment.public_inputs().iter().map(|variable| variable.value()).collect();
        let private: Vec<_> = assignment.private_inputs().iter().map(|variable| variable.value()).collect();
        assert!(candidate.is_satisfied(&public, &private));
        Ok(())
    }

    #[test]
    fn test_unstored_constraints_prove() -> Result<()> {
        use snarkvm_algorithms::{
            crypto_hash::PoseidonSponge,
            snark::varuna::{VarunaHidingMode, VarunaSNARK, ahp::AHPForR1CS},
        };
        use snarkvm_curves::bls12_377::{Bls12_377, Fq};

        type FS = PoseidonSponge<Fq, 2, 1>;
        type VarunaInst = VarunaSNARK<Bls12_377, FS, VarunaHidingMode>;

        let rng = &mut TestRng::default();
        let seed = u64::rand(rng);
        let stored = create_random_circuit(&mut TestRng::from_seed(seed), crate::SynthesisMode::Full);
        let unstored =
            create_random_circuit(&mut TestRng::from_seed(seed), crate::SynthesisMode::WithoutStoredConstraints);
        assert!(unstored.constraints().is_empty());
        assert_eq!(stored.num_constraints(), unstored.num_constraints());
        assert!(super::compare_constraints(&unstored, &unstored).is_err());
        let mut checker = snarkvm_algorithms::r1cs::TestConstraintSystem::new();
        unstored.generate_constraints(&mut checker)?;
        assert!(!checker.is_satisfied());

        let (a, b, c) = stored.num_nonzeros();
        let max_degree = AHPForR1CS::<Fr, VarunaHidingMode>::max_degree(
            usize::try_from(stored.num_constraints())?,
            usize::try_from(stored.num_variables())?,
            usize::try_from(a.max(b).max(c))?,
        )?;
        let universal_srs = VarunaInst::universal_setup(max_degree)?;
        let fs_pp = FS::sample_parameters();
        let setup_error = VarunaInst::circuit_setup(&universal_srs, &unstored).err().map(|error| error.to_string());
        assert!(setup_error.is_some_and(|error| error.contains("cannot be synthesized in setup mode")));
        let (index_pk, index_vk) = VarunaInst::circuit_setup(&universal_srs, &stored)?;

        let varuna_version = VarunaVersion::V2;
        let proof = VarunaInst::prove(
            &universal_srs.to_universal_prover()?,
            &fs_pp,
            &index_pk,
            varuna_version,
            &unstored,
            rng,
        )?;
        let public: Vec<_> = unstored.public_inputs().iter().map(|variable| variable.value()).collect();
        assert!(VarunaInst::verify(
            &universal_srs.to_universal_verifier()?,
            &fs_pp,
            &index_vk,
            varuna_version,
            public,
            &proof
        )?);
        Ok(())
    }

    /// Checks that `SynthesisMode::WithoutStoredConstraints` belongs to the circuit of `E`, and that a circuit with
    /// constraints keeps whether it stores them.
    fn check_unstored_mode_ends_at_eject_and_reset<E: crate::Environment>() {
        use crate::Mode;

        let enforce = || {
            let one = E::new_variable(Mode::Private, E::BaseField::one());
            E::enforce(|| (&one, &one, &one))
        };
        // Enforces one constraint, ejects the circuit, and returns how many constraints it stored and how many it has.
        let eject = || {
            assert!(enforce().is_ok());
            let r1cs = E::eject_r1cs_and_reset();
            (r1cs.to_constraints().len(), r1cs.num_constraints())
        };

        E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints);
        assert_eq!((0, 1), eject());
        assert_eq!((1, 1), eject());

        E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints);
        E::eject_assignment_and_reset();
        assert_eq!((1, 1), eject());

        E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints);
        assert!(enforce().is_ok());
        E::inject_r1cs(E::eject_r1cs_and_reset());
        assert_eq!((0, 2), eject());

        assert!(enforce().is_ok());
        assert!(
            std::panic::catch_unwind(|| E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints)).is_err()
        );
        E::reset();

        E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints);
        E::set_non_zero_limit(Some((u64::MAX, u64::MAX, u64::MAX)));
        assert!(std::panic::catch_unwind(enforce).is_err());
        E::reset();
        assert_eq!((1, 1), eject());
    }

    #[test]
    fn test_unstored_mode_ends_at_eject_and_reset() {
        check_unstored_mode_ends_at_eject_and_reset::<crate::Circuit>();
        check_unstored_mode_ends_at_eject_and_reset::<crate::TestnetCircuit>();
    }

    /// An unstored constraint's satisfaction is recorded as it is enforced, and moves with the circuit.
    fn check_unstored_constraints_are_checked<E: crate::Environment>() {
        use crate::Mode;

        E::reset();
        E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints);
        let one = E::new_variable(Mode::Private, E::BaseField::one());
        let two = E::new_variable(Mode::Private, E::BaseField::one().double());
        assert!(E::enforce(|| (&one, &two, &two)).is_ok());
        assert!(E::is_satisfied());
        assert!(E::enforce(|| (&one, &one, &two)).is_ok());
        assert!(E::enforce(|| (&one, &two, &two)).is_ok());
        assert!(!E::is_satisfied());
        E::inject_r1cs(E::eject_r1cs_and_reset());
        assert!(!E::is_satisfied());
        E::reset();
        assert!(E::is_satisfied());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn test_unstored_constraint_with_an_undeclared_variable_is_unsatisfied() {
        use crate::{Circuit as E, Environment as _, Mode};
        type F = <E as crate::Environment>::BaseField;

        E::reset();
        let stale = E::new_variable(Mode::Private, F::one().double());
        E::reset();
        E::set_synthesis_mode(crate::SynthesisMode::WithoutStoredConstraints);
        let one = E::new_variable(Mode::Private, F::one());
        assert!(E::enforce(|| (&stale, &one, &stale)).is_ok());
        assert!(!E::is_satisfied());
        E::reset();
    }

    #[test]
    fn test_unstored_constraints_are_checked() {
        check_unstored_constraints_are_checked::<crate::Circuit>();
        check_unstored_constraints_are_checked::<crate::TestnetCircuit>();
    }

    /// `compare_constraints` rejects two systems that differ only by the last term of a linear combination.
    #[test]
    fn test_compare_constraints_trailing_term() {
        use crate::{Circuit, Environment, LinearCombination, Mode, compare_constraints};

        let synthesize = |has_trailing_term: bool| {
            let x = LinearCombination::from(Circuit::new_variable(Mode::Private, Fr::one()));
            let y = LinearCombination::from(Circuit::new_variable(Mode::Private, Fr::zero()));
            let a = if has_trailing_term { x.clone() + y } else { x.clone() };
            assert!(Circuit::enforce(|| (a, Circuit::one(), x)).is_ok());
            assert!(Circuit::is_satisfied());
            Circuit::eject_assignment_and_reset()
        };
        let (shorter, longer) = (synthesize(false), synthesize(true));
        assert!(compare_constraints(&shorter, &shorter).is_ok());
        assert!(compare_constraints(&shorter, &longer).is_err());
        assert!(compare_constraints(&longer, &shorter).is_err());
    }

    /// A circuit, and private variable values that an adversarial prover substitutes into its witness.
    struct AdversarialWitness {
        /// The false claim made by the substituted witness.
        claim: &'static str,
        /// Synthesizes the circuit, and returns the substituted values keyed by private variable index.
        synthesize: fn() -> Result<Vec<(u64, Fr)>>,
    }

    /// Returns witnesses that replace a value with an out-of-range alias satisfying the same field equations.
    fn adversarial_witnesses() -> [AdversarialWitness; 2] {
        [
            AdversarialWitness {
                claim: "`to_upper_bits_be(2)` of 3 * 2^251 - p is [1, 1], so its lower 251 bits are zero",
                synthesize: || {
                    let first_bit = AleoV0::num_private() + 1;
                    let x = Fr::from(3u8) * Fr::from(2u8).pow([251]);
                    Field::<AleoV0>::new(Mode::Private, ConsoleField::new(x)).to_upper_bits_be(2);
                    Ok(vec![(first_bit, Fr::one()), (first_bit + 1, Fr::one())])
                },
            },
            AdversarialWitness {
                claim: "`to_lower_bits_le(253)` of 0 is the binary expansion of p",
                synthesize: || {
                    let first_bit = AleoV0::num_private() + 1;
                    Field::<AleoV0>::new(Mode::Private, ConsoleField::zero()).to_lower_bits_le(253);
                    let bits_of_p = Fr::modulus().to_bits_le().into_iter().take(253);
                    Ok((first_bit..).zip(bits_of_p).map(|(index, bit)| (index, Fr::from(bit as u8))).collect())
                },
            },
        ]
    }

    #[test]
    fn test_adversarial_witnesses_are_unsatisfied() -> Result<()> {
        let mut satisfied = vec![];
        for AdversarialWitness { claim, synthesize } in adversarial_witnesses() {
            let private_values = synthesize()?;
            let assignment = AleoV0::eject_assignment_and_reset();
            let mut cs = ConstraintSystem::<Fr>::new();
            assignment.generate_constraints(&mut cs)?;
            let public: Vec<_> = assignment.public_inputs().iter().map(Variable::value).collect();
            let mut private: Vec<_> = assignment.private_inputs().iter().map(Variable::value).collect();
            for (index, value) in private_values {
                // Note: `unwrap()` is safe as the index is in bounds for `private`.
                private[usize::try_from(index).unwrap()] = value;
            }
            if cs.is_satisfied(&public, &private) {
                satisfied.push(claim);
            }
        }
        assert!(satisfied.is_empty(), "Adversarial witnesses satisfy their circuits: {satisfied:#?}");
        Ok(())
    }
}
