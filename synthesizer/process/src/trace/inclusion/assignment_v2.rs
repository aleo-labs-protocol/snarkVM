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

#[derive(Clone, Debug)]
pub struct InclusionV2Assignment<N: Network> {
    commitments_path: CommitmentsPath<N>,
    commitment: Field<N>,
    gamma: Group<N>,
    serial_number: Field<N>,
    commitments_root: Field<N>,
    local_commitments_root: Field<N>,
    is_record_leaf_index_reached: bool,
    upgrade_leaf_index: u32,
    is_global: bool,
}

impl<N: Network> InclusionV2Assignment<N> {
    /// Initializes an inclusion assignment for a record in the record commitments tree, at the position of
    /// `commitments_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_global(
        commitments_path: CommitmentsPath<N>,
        commitment: Field<N>,
        gamma: Group<N>,
        serial_number: Field<N>,
        commitments_root: Field<N>,
        local_commitments_root: Field<N>,
        is_record_leaf_index_reached: bool,
        upgrade_leaf_index: u32,
    ) -> Self {
        Self {
            commitments_path,
            commitment,
            gamma,
            serial_number,
            commitments_root,
            local_commitments_root,
            is_record_leaf_index_reached,
            upgrade_leaf_index,
            is_global: true,
        }
    }

    /// Initializes an inclusion assignment for a record output by an earlier transition of the same execution, at
    /// the position of `local_commitments_path` in the local commitments tree.
    ///
    /// The circuit takes one path of `COMMITMENTS_DEPTH` levels. Its first `LOCAL_COMMITMENTS_DEPTH` levels are
    /// `local_commitments_path`, and the circuit reads no more of it for a local record; the siblings above are zero.
    #[allow(clippy::too_many_arguments)]
    pub fn new_local(
        local_commitments_path: &LocalCommitmentsPath<N>,
        commitment: Field<N>,
        gamma: Group<N>,
        serial_number: Field<N>,
        commitments_root: Field<N>,
        local_commitments_root: Field<N>,
        is_record_leaf_index_reached: bool,
        upgrade_leaf_index: u32,
    ) -> Result<Self> {
        Ok(Self {
            commitments_path: pad_local_commitments_path(local_commitments_path)?,
            commitment,
            gamma,
            serial_number,
            commitments_root,
            local_commitments_root,
            is_record_leaf_index_reached,
            upgrade_leaf_index,
            is_global: false,
        })
    }

    /// Returns the assignment with `commitments_path` in place of its path.
    #[cfg(test)]
    pub(super) fn with_commitments_path(mut self, commitments_path: CommitmentsPath<N>) -> Self {
        self.commitments_path = commitments_path;
        self
    }

    /// Returns the record commitments root.
    pub const fn commitments_root(&self) -> Field<N> {
        self.commitments_root
    }

    /// The circuit for record commitment inclusion.
    ///
    /// # Diagram
    /// The `[[ ]]` notation is used to denote public inputs.
    /// ```ignore
    ///  [[ commitments_root ]] || [[ local_commitments_root ]]       [[ is_record_leaf_index_reached ]]
    ///      (level 42)                  (level 10)                                  |
    ///             --------- is_global ---------                                    |
    ///                           |                                                  |
    ///                    commitments_path ------------ leaf_index ------------- compare ------ [[ upgrade_leaf_index ]]
    ///                           |                                                  |
    ///                      commitment                                is_global --- check
    ///                           |
    /// [[ serial_number ]] := Commit( commitment || Hash( COFACTOR * gamma ) )
    /// ```
    pub fn to_circuit_assignment<A: circuit::Aleo<Network = N>>(&self) -> Result<circuit::Assignment<N::Field>> {
        A::with_fresh_circuit(|| self.to_circuit_assignment_inner::<A>())
    }

    /// Synthesizes the circuit for record commitment inclusion in the current circuit state, and ejects its assignment.
    fn to_circuit_assignment_inner<A: circuit::Aleo<Network = N>>(&self) -> Result<circuit::Assignment<N::Field>> {
        self.synthesize::<A>()?;
        // Eject the assignment and reset the circuit environment.
        Ok(A::eject_assignment_and_reset())
    }

    /// Returns the constraint system of the circuit for record commitment inclusion, synthesized in a fresh circuit.
    #[cfg(test)]
    pub(super) fn to_circuit_r1cs<A: circuit::Aleo<Network = N>>(
        &self,
    ) -> Result<circuit::environment::R1CS<<A as circuit::Environment>::BaseField>> {
        A::with_fresh_circuit(|| {
            self.synthesize::<A>()?;
            Ok(A::eject_r1cs_and_reset())
        })
    }

    /// Synthesizes the circuit for record commitment inclusion in the current circuit state.
    fn synthesize<A: circuit::Aleo<Network = N>>(&self) -> Result<()> {
        use circuit::Inject;

        // Inject the commitments path as `Mode::Private`.
        // It is injected first, so the bits of its leaf index are the first 64 private variables.
        let commitments_path =
            circuit::CommitmentsPath::<A>::new(circuit::Mode::Private, self.commitments_path.clone());
        // Inject the commitment as `Mode::Private`.
        let commitment = circuit::Field::<A>::new(circuit::Mode::Private, self.commitment);
        // Inject the gamma as `Mode::Private`.
        let gamma = circuit::Group::<A>::new(circuit::Mode::Private, self.gamma);
        // Inject the 'is_global' flag as `Mode::Private`.
        let is_global = circuit::Boolean::<A>::new(circuit::Mode::Private, self.is_global);

        // Inject the commitments root as `Mode::Public`.
        let commitments_root = circuit::Field::<A>::new(circuit::Mode::Public, self.commitments_root);
        // Inject the local commitments root as `Mode::Public`.
        let local_commitments_root = circuit::Field::<A>::new(circuit::Mode::Public, self.local_commitments_root);
        // Inject the serial number as `Mode::Public`.
        let serial_number = circuit::Field::<A>::new(circuit::Mode::Public, self.serial_number);
        // Inject the `is_record_leaf_index_reached` flag as `Mode::Public`.
        let is_record_leaf_index_reached =
            circuit::Boolean::<A>::new(circuit::Mode::Public, self.is_record_leaf_index_reached);
        // Inject the `upgrade_leaf_index` as `Mode::Public`.
        // This is cast into a u32 to prevent requiring 32 field elements as input.
        let upgrade_leaf_index_field = circuit::Field::<A>::new(
            circuit::Mode::Public,
            console::types::Field::<N>::from_u32(self.upgrade_leaf_index),
        );
        let upgrade_leaf_index = circuit::U32::from_field(upgrade_leaf_index_field);

        // Enforce that the commitments path takes the commitment to the commitments root if `is_global`, and to the
        // local commitments root otherwise.
        // This computes the bits of `commitment` before the serial number gadget reuses them.
        A::assert(circuit::verify_commitments_path(
            &commitments_path,
            &commitments_root,
            &local_commitments_root,
            &commitment,
            &is_global,
        ))?;

        // Compute the candidate serial number.
        let candidate_serial_number =
            circuit::Record::<A, circuit::Plaintext<A>>::serial_number_from_gamma(&gamma, commitment);
        // Enforce that the candidate serial number is equal to the serial number.
        A::assert_eq(candidate_serial_number, serial_number)?;

        // Fetch the record leaf index from the commitments path.
        // This enforces that the bits of the leaf index above the depth of the tree are zero.
        let record_leaf_index = circuit::commitments_leaf_index(&commitments_path);
        // Extend the upgrade leaf index to 64 bits. The upper bits are constant zeros, so this adds no constraint.
        let upgrade_leaf_index = circuit::U64::<A>::from_bits_le(&upgrade_leaf_index.to_bits_le());
        // Determine if the record leaf index is at or past the upgrade leaf index.
        let is_record_leaf_index_past_upgrade_leaf_index =
            record_leaf_index.is_greater_than_or_equal(&upgrade_leaf_index);
        // Determine if the record leaf index is correctly evaluated.
        let is_leaf_index_check_valid =
            is_record_leaf_index_reached.is_equal(&is_record_leaf_index_past_upgrade_leaf_index);
        // Check that the leaf index is valid if the record is from the global commitments tree.
        A::assert(is_global.not().bitor(is_leaf_index_check_valid))?;

        Stack::log_circuit::<A>(
            format_args!("Commitments Path for {}", self.serial_number),
            "InclusionV2Assignment".to_string(),
        );

        Ok(())
    }
}

/// Returns the path of `COMMITMENTS_DEPTH` levels whose first `LOCAL_COMMITMENTS_DEPTH` levels are
/// `local_commitments_path`, with zero siblings above them.
pub(super) fn pad_local_commitments_path<N: Network>(
    local_commitments_path: &LocalCommitmentsPath<N>,
) -> Result<CommitmentsPath<N>> {
    let mut siblings = local_commitments_path.siblings().to_vec();
    siblings.resize(COMMITMENTS_DEPTH as usize, Field::zero());
    CommitmentsPath::try_from((local_commitments_path.leaf_index(), siblings))
}
