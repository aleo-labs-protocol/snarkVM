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
    SynthesisMode,
    helpers::{Constraint, Counter, constraint},
    prelude::*,
};
use snarkvm_fields::PrimeField;

#[cfg(any(feature = "save_r1cs_hashes", feature = "test-helpers"))]
use sha2::{Digest, Sha256};
#[cfg(feature = "save_r1cs_hashes")]
use std::sync::Mutex;
use std::{
    hash::{Hash, Hasher},
    sync::Arc,
};

#[cfg(feature = "save_r1cs_hashes")]
struct Sha256Hasher(Sha256);

#[cfg(feature = "save_r1cs_hashes")]
impl Hasher for Sha256Hasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn finish(&self) -> u64 {
        unimplemented!("Use Digest::finalize instead to get the full SHA-256 digest");
    }
}

#[cfg(feature = "save_r1cs_hashes")]
fn hash_to_sha256<T: Hash>(t: &T) -> [u8; 32] {
    let mut hasher = Sha256Hasher(Sha256::new());
    t.hash(&mut hasher);
    hasher.0.finalize().into()
}

pub type Scope = String;

/// A list of hashes of all the R1CS objects that have reached the
/// conversion to Assignment stage. It's a vector in case there are
/// any duplicates (which could indicate no change or redundant
/// work) and since they need to eventually be sorted in order to
/// have deterministic order, as they may be created in parallel.
#[cfg(feature = "save_r1cs_hashes")]
pub static R1CS_HASHES: Mutex<Vec<[u8; 32]>> = Mutex::new(Vec::new());

#[derive(Debug)]
pub struct R1CS<F: PrimeField> {
    constants: Vec<Variable<F>>,
    pub(crate) public: Vec<Variable<F>>,
    pub(crate) private: Vec<Variable<F>>,
    pub(crate) constraints: Vec<Arc<Constraint<F>>>,
    counter: Counter<F>,
    pub(crate) num_variables: u64,
    nonzeros: (u64, u64, u64),
    synthesis_mode: SynthesisMode,
    pub(crate) num_unstored_constraints: u64,
    unstored_constraints_satisfied: bool,
}

impl<F: PrimeField> Hash for R1CS<F> {
    /// Hashes the circuit. The synthesis mode is not part of it.
    fn hash<H: Hasher>(&self, state: &mut H) {
        let Self {
            constants,
            public,
            private,
            constraints,
            counter,
            num_variables,
            nonzeros,
            synthesis_mode: _,
            num_unstored_constraints,
            unstored_constraints_satisfied,
        } = self;
        constants.hash(state);
        public.hash(state);
        private.hash(state);
        constraints.hash(state);
        counter.hash(state);
        num_variables.hash(state);
        nonzeros.hash(state);
        // A circuit that stores every constraint has the hash of the fields above alone.
        if *num_unstored_constraints != 0 {
            num_unstored_constraints.hash(state);
            unstored_constraints_satisfied.hash(state);
        }
    }
}

impl<F: PrimeField> R1CS<F> {
    /// Returns a new instance of a constraint system.
    pub(crate) fn new() -> Self {
        Self {
            constants: Default::default(),
            public: vec![Variable::Public(Arc::new((0u64, F::one())))],
            private: Default::default(),
            constraints: Default::default(),
            counter: Default::default(),
            num_variables: 1u64,
            nonzeros: (0, 0, 0),
            synthesis_mode: SynthesisMode::Full,
            num_unstored_constraints: 0,
            unstored_constraints_satisfied: true,
        }
    }

    /// Returns the synthesis mode of the constraint system.
    pub(crate) fn synthesis_mode(&self) -> SynthesisMode {
        self.synthesis_mode
    }

    /// Sets the synthesis mode of the constraint system.
    pub(crate) fn set_synthesis_mode(&mut self, mode: SynthesisMode) {
        // A constraint system that stores constraints after it counted some would check a density limit without them.
        assert!(
            self.num_constraints() == 0 || mode.stores_constraints() == self.stores_constraints(),
            "A circuit with constraints cannot change whether it stores them"
        );
        self.synthesis_mode = mode;
    }

    /// Appends the given scope to the current environment.
    pub(crate) fn push_scope<S: Into<String>>(&mut self, name: S) -> Result<(), String> {
        self.counter.push(name)
    }

    /// Removes the given scope from the current environment.
    pub(crate) fn pop_scope<S: Into<String>>(&mut self, name: S) -> Result<(), String> {
        self.counter.pop(name)
    }

    /// Returns a new constant with the given value and scope.
    pub(crate) fn new_constant(&mut self, value: F) -> Variable<F> {
        let variable = Variable::Constant(Arc::new(value));
        self.constants.push(variable.clone());
        self.counter.increment_constant();
        self.num_variables += 1;
        variable
    }

    /// Returns a new public variable with the given value and scope.
    pub(crate) fn new_public(&mut self, value: F) -> Variable<F> {
        let variable = Variable::Public(Arc::new((self.public.len() as u64, value)));
        self.public.push(variable.clone());
        self.counter.increment_public();
        self.num_variables += 1;
        variable
    }

    /// Returns a new private variable with the given value and scope.
    pub(crate) fn new_private(&mut self, value: F) -> Variable<F> {
        let variable = Variable::Private(Arc::new((self.private.len() as u64, value)));
        self.private.push(variable.clone());
        self.counter.increment_private();
        self.num_variables += 1;
        variable
    }

    /// Adds one constraint enforcing that `(A * B) == C`.
    pub(crate) fn enforce(&mut self, constraint: Constraint<F>) {
        let (a_nonzeros, b_nonzeros, c_nonzeros) = constraint.num_nonzeros();
        self.nonzeros.0 += a_nonzeros;
        self.nonzeros.1 += b_nonzeros;
        self.nonzeros.2 += c_nonzeros;

        let constraint = Arc::new(constraint);
        self.constraints.push(Arc::clone(&constraint));
        self.counter.add_constraint(constraint);
    }

    /// Returns `true` if the constraint system stores its constraints.
    pub(crate) fn stores_constraints(&self) -> bool {
        self.synthesis_mode.stores_constraints()
    }

    /// Counts one constraint without storing it, and records whether it is satisfied.
    pub(crate) fn enforce_unstored(
        &mut self,
        a: &LinearCombination<F>,
        b: &LinearCombination<F>,
        c: &LinearCombination<F>,
    ) {
        self.num_unstored_constraints += 1;
        if !self.unstored_constraints_satisfied {
            return;
        }
        let satisfied = constraint::is_satisfied(|| self.counter.scope(), a, b, c);
        #[cfg(debug_assertions)]
        let satisfied = satisfied && self.uses_declared_variables([a, b, c]);
        self.unstored_constraints_satisfied = satisfied;
    }

    /// Returns `true` if all of the constraints are satisfied.
    ///
    /// In addition, when in debug mode, this function also checks that
    /// all constraints use variables corresponding to the declared variables.
    pub fn is_satisfied(&self) -> bool {
        if !self.unstored_constraints_satisfied {
            return false;
        }
        // Ensure all constraints are satisfied.
        let constraints_satisfied = self.constraints.iter().all(|constraint| constraint.is_satisfied());
        if !constraints_satisfied {
            return false;
        }

        // In debug mode, ensure all constraints use variables corresponding to the declared variables.
        #[cfg(not(debug_assertions))]
        return true;
        #[cfg(debug_assertions)]
        self.constraints.iter().all(|constraint| {
            let (a, b, c) = constraint.to_terms();
            self.uses_declared_variables([a, b, c])
        })
    }

    /// Returns `true` if every term is a declared public or private variable with its declared value.
    #[cfg(debug_assertions)]
    fn uses_declared_variables(&self, lcs: [&LinearCombination<F>; 3]) -> bool {
        lcs.into_iter().all(|lc| {
            lc.to_terms().iter().all(|(variable, _)| match variable {
                Variable::Constant(_value) => false, // terms should not contain Constants
                // `new_private` sets the index to a length of `self.private`, which is a `usize`.
                #[allow(clippy::cast_possible_truncation)]
                Variable::Private(private) => {
                    let (index, value) = private.as_ref();
                    self.private.get(*index as usize).map_or_else(|| false, |v| v.value() == *value)
                }
                // `new_public` sets the index to a length of `self.public`, which is a `usize`.
                #[allow(clippy::cast_possible_truncation)]
                Variable::Public(public) => {
                    let (index, value) = public.as_ref();
                    self.public.get(*index as usize).map_or_else(|| false, |v| v.value() == *value)
                }
            })
        })
    }

    /// Returns `true` if all constraints are stored and those in the current scope are satisfied.
    pub(crate) fn is_satisfied_in_scope(&self) -> bool {
        self.num_unstored_constraints == 0 && self.counter.is_satisfied_in_scope()
    }

    /// Returns the current scope.
    pub(crate) fn scope(&self) -> Scope {
        self.counter.scope()
    }

    /// Returns the number of constants in the constraint system.
    pub fn num_constants(&self) -> u64 {
        self.constants.len() as u64
    }

    /// Returns the number of public variables in the constraint system.
    pub fn num_public(&self) -> u64 {
        self.public.len() as u64
    }

    /// Returns the number of private variables in the constraint system.
    pub fn num_private(&self) -> u64 {
        self.private.len() as u64
    }

    /// Returns the number of constant, public, and private variables in the constraint system.
    pub fn num_variables(&self) -> u64 {
        self.num_variables
    }

    /// Returns the number of constraints in the constraint system.
    pub fn num_constraints(&self) -> u64 {
        self.constraints.len() as u64 + self.num_unstored_constraints
    }

    /// Returns the number of nonzeros in the constraint system.
    pub fn num_nonzeros(&self) -> (u64, u64, u64) {
        self.nonzeros
    }

    /// Returns the number of constants for the current scope.
    pub(crate) fn num_constants_in_scope(&self) -> u64 {
        self.counter.num_constants_in_scope()
    }

    /// Returns the number of public variables for the current scope.
    pub(crate) fn num_public_in_scope(&self) -> u64 {
        self.counter.num_public_in_scope()
    }

    /// Returns the number of private variables for the current scope.
    pub(crate) fn num_private_in_scope(&self) -> u64 {
        self.counter.num_private_in_scope()
    }

    /// Returns the number of constraints for the current scope.
    pub(crate) fn num_constraints_in_scope(&self) -> u64 {
        self.counter.num_constraints_in_scope()
    }

    /// Returns the number of nonzeros for the current scope.
    pub(crate) fn num_nonzeros_in_scope(&self) -> (u64, u64, u64) {
        self.counter.num_nonzeros_in_scope()
    }

    /// Returns the public variables in the constraint system.
    pub fn to_public_variables(&self) -> &Vec<Variable<F>> {
        &self.public
    }

    /// Returns the private variables in the constraint system.
    pub fn to_private_variables(&self) -> &Vec<Variable<F>> {
        &self.private
    }

    /// Returns the constraints in the constraint system.
    pub fn to_constraints(&self) -> &Vec<Arc<Constraint<F>>> {
        &self.constraints
    }

    /// Register the current hash of the entire R1CS and add
    /// it to the R1CS_HASHES collection.
    #[cfg(feature = "save_r1cs_hashes")]
    pub(crate) fn save_hash(&self) {
        let r1cs_hash = hash_to_sha256(self);
        R1CS_HASHES.lock().unwrap().push(r1cs_hash);
    }

    /// Returns a SHA-256 digest of the structure of the constraints from `first_constraint` on.
    ///
    /// The digest covers the order of the linear combinations A, B and C of each constraint, and the
    /// constant, variables and coefficients of each one. It excludes values and scope names.
    /// A variable below `first_public` or `first_private` keeps its index. A later variable is indexed
    /// from `first_public` or `first_private`.
    #[cfg(feature = "test-helpers")]
    #[doc(hidden)]
    pub fn structural_digest(&self, first_constraint: u64, first_public: u64, first_private: u64) -> [u8; 32] {
        // `first_constraint` comes from `num_constraints`, which also counts unstored constraints.
        assert_eq!(self.num_unstored_constraints, 0, "A system without its constraints has no structural digest");
        let mut hasher = Sha256::new();
        let skip = usize::try_from(first_constraint).unwrap_or(usize::MAX);
        let linear_combinations = self.constraints.iter().skip(skip).flat_map(|constraint| {
            let (a, b, c) = constraint.to_terms();
            [a, b, c]
        });
        for (position, linear_combination) in linear_combinations.enumerate() {
            let terms = linear_combination.to_terms();
            hasher.update((position as u64).to_le_bytes());
            write_field(&mut hasher, linear_combination.to_constant());
            hasher.update((terms.len() as u64).to_le_bytes());
            for (variable, coefficient) in terms {
                let (tag, index) = match variable {
                    Variable::Constant(_) => {
                        panic!("malformed linear combination: a constant variable among its terms")
                    }
                    Variable::Public(_) if variable.index() < first_public => (1, variable.index()),
                    Variable::Public(_) => (2, variable.index() - first_public),
                    Variable::Private(_) if variable.index() < first_private => (3, variable.index()),
                    Variable::Private(_) => (4, variable.index() - first_private),
                };
                hasher.update(((tag << 56) | index).to_le_bytes());
                write_field(&mut hasher, *coefficient);
            }
        }
        hasher.finalize().into()
    }
}

/// Hashes the limbs of the canonical integer of `value`, least significant first, as little-endian words.
#[cfg(feature = "test-helpers")]
fn write_field<F: PrimeField>(hasher: &mut Sha256, value: F) {
    for limb in AsRef::<[u64]>::as_ref(&value.to_bigint()) {
        hasher.update(limb.to_le_bytes());
    }
}

impl<F: PrimeField> Display for R1CS<F> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut output = String::default();
        for constraint in self.to_constraints() {
            output += &constraint.to_string();
        }
        output += "\n";

        write!(f, "{output}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_curves::bls12_377::Fr;

    use std::hash::DefaultHasher;

    #[test]
    fn test_hash_excludes_synthesis_mode() {
        let hash = |r1cs: &R1CS<Fr>| {
            let mut hasher = DefaultHasher::new();
            r1cs.hash(&mut hasher);
            hasher.finish()
        };

        let mut r1cs = R1CS::<Fr>::new();
        let expected = hash(&r1cs);
        r1cs.set_synthesis_mode(SynthesisMode::WithoutValues);
        assert_eq!(expected, hash(&r1cs));

        // The hash covers the variables.
        r1cs.new_private(Fr::from(2u64));
        assert_ne!(expected, hash(&r1cs));
    }

    #[test]
    fn test_hash_covers_unstored_constraints() {
        let hash = |r1cs: &R1CS<Fr>| {
            let mut hasher = DefaultHasher::new();
            r1cs.hash(&mut hasher);
            hasher.finish()
        };

        let mut r1cs = R1CS::<Fr>::new();
        let expected = hash(&r1cs);
        r1cs.set_synthesis_mode(SynthesisMode::WithoutStoredConstraints);
        assert_eq!(expected, hash(&r1cs));

        let zero = LinearCombination::<Fr>::zero();
        r1cs.enforce_unstored(&zero, &zero, &zero);
        assert_ne!(expected, hash(&r1cs));
    }
}
