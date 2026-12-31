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

mod prepare;

mod assignment_v0;
pub use assignment_v0::*;

mod assignment;
pub use assignment::*;

mod assignment_v2;
pub use assignment_v2::*;

use crate::Stack;

use circuit::{
    U32,
    traits::{FromBits as _, FromField, ToBits as _},
};
use console::{
    network::prelude::*,
    program::{
        COMMITMENTS_DEPTH,
        CommitmentsPath,
        InputID,
        LOCAL_COMMITMENTS_DEPTH,
        LocalCommitmentsPath,
        LocalCommitmentsTree,
        StatePath,
        TRANSACTION_DEPTH,
        TransactionLeaf,
        TransitionLeaf,
        TransitionPath,
    },
    types::{Field, Group},
};
use snarkvm_ledger_block::{InclusionRoot, Transaction, Transition};
use snarkvm_ledger_query::QueryTrait;

use std::{
    any::{Any, TypeId},
    collections::{HashMap, VecDeque},
    sync::{LazyLock, RwLock},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InclusionVersion {
    V0,
    V1,
    /// Inclusion in the record commitments tree.
    V2 {
        /// The number of record commitments in blocks up to and including `N::INCLUSION_UPGRADE_HEIGHT()`.
        /// A `credits.aleo` record at a lower leaf index can only be spent by `credits.aleo/upgrade`.
        ///
        /// It is a public input of each record spent by a `credits.aleo` transition. A record spent by another
        /// program has zero in that public input. It may be `None` if no `credits.aleo` transition spends a
        /// record: verifier inputs for such a record are rejected without it.
        upgrade_leaf_index: Option<u32>,
    },
}

impl InclusionVersion {
    /// Returns `true` if the prover of a transaction for the block after the block at `latest_block_height` proves
    /// inclusion with V2, against a record commitments root: if that next block is at `ConsensusVersion::V25` or
    /// later. From that block on, an execution or a fee can hold a record commitments root.
    ///
    /// The transactions of the first `V25` block prove against the root after the block below it. V0 and V1 follow
    /// the consensus version of the latest block itself.
    pub fn is_v2_for_next_block<N: Network>(latest_block_height: u32) -> Result<bool> {
        Ok(N::CONSENSUS_VERSION(latest_block_height.saturating_add(1))? >= ConsensusVersion::V25)
    }
}

#[derive(Clone, Debug)]
pub enum InclusionAssignmentWrapper<N: Network> {
    V0(InclusionV0Assignment<N>),
    V1(InclusionAssignment<N>),
    V2(InclusionV2Assignment<N>),
}

#[derive(Clone, Debug)]
struct InputTask<N: Network> {
    /// The commitment.
    commitment: Field<N>,
    /// The gamma value.
    gamma: Group<N>,
    /// The serial number.
    serial_number: Field<N>,
    /// Contains the local transaction leaf, local transition root, local transition tcm, local transition path,
    /// and local transition leaf, if this input is a record from a previous local transition.
    local: Option<(TransactionLeaf<N>, Field<N>, Field<N>, TransitionPath<N>, TransitionLeaf<N>)>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Inclusion<N: Network> {
    /// A map of `transition IDs` to a list of `input tasks`.
    input_tasks: HashMap<N::TransitionID, Vec<InputTask<N>>>,
    /// A map of `commitments` to `(local transaction leaf, local transition root, local transition tcm, local transition path, local transition leaf)` pairs.
    output_commitments:
        HashMap<Field<N>, (TransactionLeaf<N>, Field<N>, Field<N>, TransitionPath<N>, TransitionLeaf<N>)>,
}

impl<N: Network> Inclusion<N> {
    /// Initializes a new `Inclusion` instance.
    pub fn new() -> Self {
        Self { input_tasks: HashMap::new(), output_commitments: HashMap::new() }
    }

    /// Inserts the transition to build state for the inclusion task.
    pub fn insert_transition(&mut self, input_ids: &[InputID<N>], transition: &Transition<N>) -> Result<()> {
        // Ensure the transition inputs and input IDs are the same length.
        if input_ids.len() != transition.inputs().len() {
            bail!("Inclusion expected the same number of input IDs as transition inputs")
        }

        // Retrieve the transition index.
        let transition_index = u16::try_from(self.input_tasks.len())?;

        // Initialize the input tasks.
        let input_tasks = self.input_tasks.entry(*transition.id()).or_default();

        // Process the inputs.
        for input_id in input_ids {
            // Filter the inputs for records.
            if let InputID::Record(commitment, gamma, _, serial_number, _) = input_id {
                // Add the record to the input tasks.
                input_tasks.push(InputTask {
                    commitment: *commitment,
                    gamma: *gamma,
                    serial_number: *serial_number,
                    local: self.output_commitments.get(commitment).cloned(),
                });
            }
        }

        if !transition.outputs().is_empty() {
            // Compute the transaction leaf.
            let transaction_leaf = TransactionLeaf::new_execution(transition_index, **transition.id());
            // Compute the transition root.
            let transition_root = transition.to_root()?;
            // Fetch the tcm.
            let tcm = *transition.tcm();

            // Process the outputs.
            for (index, output) in transition.outputs().iter().enumerate() {
                // Filter the outputs for records.
                if let Some(commitment) = output.commitment() {
                    // Compute the output index.
                    let output_index = u8::try_from(input_ids.len().saturating_add(index))?;
                    // Compute the transition leaf.
                    let transition_leaf = output.to_transition_leaf(output_index);
                    // Compute the transition path.
                    let transition_path = transition.to_path(&transition_leaf)?;
                    // Add the record's local Merklization to the output commitments.
                    self.output_commitments.insert(
                        *commitment,
                        (transaction_leaf, transition_root, tcm, transition_path, transition_leaf),
                    );
                }
            }
        }

        Ok(())
    }
}

/// The local commitments tree of an execution: the record outputs of its transitions, in transition order and then
/// output order. The local commitments root of a transition is the root of this tree over the transitions before it.
struct LocalCommitments<N: Network> {
    /// The record commitments, in order.
    commitments: Vec<Field<N>>,
    /// The tree over a prefix of `commitments`, built when a root or path is first needed, and appended to after.
    tree: Option<LocalCommitmentsTree<N>>,
}

impl<N: Network> LocalCommitments<N> {
    /// Initializes an empty local commitments tree.
    fn new() -> Self {
        Self { commitments: Vec::new(), tree: None }
    }

    /// Appends the record commitments of the outputs of `transition`.
    fn append_transition(&mut self, transition: &Transition<N>) {
        self.commitments.extend(transition.outputs().iter().filter_map(|output| output.commitment()).copied());
    }

    /// Returns the tree over all record commitments so far, if there are any.
    fn tree(&mut self) -> Result<Option<&LocalCommitmentsTree<N>>> {
        if self.commitments.is_empty() {
            return Ok(None);
        }
        let num_leaves = self.tree.as_ref().map_or(0, |tree| tree.number_of_leaves());
        if num_leaves < self.commitments.len() {
            let leaves =
                self.commitments[num_leaves..].iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
            match &mut self.tree {
                Some(tree) => tree.append(&leaves)?,
                None => self.tree = Some(N::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?),
            }
        }
        Ok(self.tree.as_ref())
    }

    /// Returns the root of the tree over all record commitments so far.
    fn root(&mut self) -> Result<Field<N>> {
        match self.tree()? {
            Some(tree) => Ok(*tree.root()),
            None => empty_local_commitments_root::<N>(),
        }
    }

    /// Returns the path of `commitment` in the tree over all record commitments so far.
    fn prove(&mut self, commitment: &Field<N>) -> Result<LocalCommitmentsPath<N>> {
        let Some(index) = self.commitments.iter().position(|candidate| candidate == commitment) else {
            bail!("Commitment {commitment} is not a record output of an earlier transition")
        };
        match self.tree()? {
            Some(tree) => tree.prove(index, &commitment.to_bits_le()),
            None => bail!("The local commitments tree is empty"),
        }
    }
}

/// Returns the root of an empty local commitments tree, computed once per network.
fn empty_local_commitments_root<N: Network>() -> Result<Field<N>> {
    /// The roots, by the type of their network.
    static ROOTS: LazyLock<RwLock<HashMap<TypeId, Box<dyn Any + Send + Sync>>>> = LazyLock::new(Default::default);

    let key = TypeId::of::<N>();
    if let Some(root) = ROOTS.read().map_err(|_| anyhow!("Poisoned lock"))?.get(&key) {
        return root.downcast_ref::<Field<N>>().copied().ok_or_else(|| anyhow!("Mistyped empty commitments root"));
    }
    let root = *N::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&[])?.root();
    ROOTS.write().map_err(|_| anyhow!("Poisoned lock"))?.insert(key, Box::new(root));
    Ok(root)
}

impl<N: Network> Inclusion<N> {
    /// Returns the verifier public inputs for the given inclusion root, inclusion version, and transitions.
    pub fn prepare_verifier_inputs<'a>(
        inclusion_root: InclusionRoot<N>,
        inclusion_version: InclusionVersion,
        transitions: impl ExactSizeIterator<Item = &'a Transition<N>>,
    ) -> Result<Vec<Vec<N::Field>>> {
        // Inclusion V2 proves inclusion in the record commitments tree.
        if let InclusionVersion::V2 { upgrade_leaf_index } = inclusion_version {
            return Self::prepare_verifier_inputs_v2(inclusion_root, upgrade_leaf_index, transitions);
        }
        // Inclusion V0 and V1 prove inclusion under a global state root.
        ensure!(!inclusion_root.is_commitments(), "Inclusion V0 and V1 do not take a record commitments root");

        // Determine the number of transitions.
        let num_transitions = transitions.len();

        // Initialize an empty transaction tree.
        let mut transaction_tree = N::merkle_tree_bhp::<TRANSACTION_DEPTH>(&[])?;
        // Initialize a vector for the batch verifier inputs.
        let mut batch_verifier_inputs = vec![];

        // Construct the batch verifier inputs.
        for (transition_index, transition) in transitions.enumerate() {
            // Retrieve the local state root.
            let local_state_root = *transaction_tree.root();
            // Determine the `is_record_block_height_reached` and `upgrade_block_height` flags.
            let (is_record_block_height_reached, upgrade_block_height) = match transition.is_credits() {
                // If the transition is `credits.aleo`, then determine if the call is to `upgrade`.
                // This checks against `INCLUSION_UPGRADE_HEIGHT + 1` because any records produced for
                // block `INCLUSION_UPGRADE_HEIGHT` would be using the old inclusion version.
                true => (!transition.is_upgrade(), N::INCLUSION_UPGRADE_HEIGHT()?.saturating_add(1)),
                // If the record is not `credits.aleo`, then perform a null enforcement.
                false => (true, 0),
            };

            // Iterate through the inputs.
            for input in transition.inputs() {
                // Filter the inputs for records.
                if let Some(serial_number) = input.serial_number() {
                    // Add the public inputs to the batch verifier inputs.
                    let mut verifier_inputs =
                        vec![N::Field::one(), *inclusion_root.to_field(), *local_state_root, **serial_number];
                    // Add the additional inputs depending on the inclusion version.
                    match inclusion_version {
                        InclusionVersion::V0 => {}
                        InclusionVersion::V1 => {
                            // This should be consistent with `Inclusion::prepare`
                            // Add the additional verifier inputs.
                            verifier_inputs.push(*Field::<N>::from_bits_le(&[is_record_block_height_reached])?);
                            verifier_inputs.push(*Field::<N>::from_u32(upgrade_block_height));
                        }
                        InclusionVersion::V2 { .. } => bail!("Inclusion V2 has its own verifier inputs"),
                    }
                    batch_verifier_inputs.push(verifier_inputs);
                }
            }

            // If this is not the last transition, append the transaction leaf to the transaction tree.
            if transition_index + 1 != num_transitions {
                // Construct the transaction leaf.
                let leaf = TransactionLeaf::new_execution(u16::try_from(transition_index)?, **transition.id());
                // Insert the leaf into the transaction tree.
                transaction_tree.append(&[leaf.to_bits_le()])?;
            }
        }

        // Ensure the inclusion root is not zero.
        if batch_verifier_inputs.is_empty() && inclusion_root.is_zero() {
            bail!("Inclusion expected the global state root in the execution to *not* be zero")
        }

        Ok(batch_verifier_inputs)
    }

    /// Returns the inclusion V2 verifier public inputs for the given inclusion root, upgrade leaf index, and
    /// transitions.
    ///
    /// Rejects a global state root if a transition has a record input. Without a record input there is no inclusion
    /// proof, and the root is of either kind: the caller checks it against the ledger.
    fn prepare_verifier_inputs_v2<'a>(
        inclusion_root: InclusionRoot<N>,
        upgrade_leaf_index: Option<u32>,
        transitions: impl ExactSizeIterator<Item = &'a Transition<N>>,
    ) -> Result<Vec<Vec<N::Field>>> {
        // Initialize the local commitments tree.
        let mut local_commitments_tree = LocalCommitments::<N>::new();
        // Initialize a vector for the batch verifier inputs.
        let mut batch_verifier_inputs = vec![];

        // Construct the batch verifier inputs.
        for transition in transitions {
            // Iterate through the inputs.
            let mut local_commitments_root = None;
            let mut upgrade_check = None;
            // Each record input has one proof input. `Transition::serial_numbers` defines the record inputs.
            for serial_number in transition.serial_numbers() {
                let InclusionRoot::Commitments(commitments_root) = inclusion_root else {
                    bail!("Inclusion V2 does not take a global state root for a record input")
                };
                // Compute the local commitments root once for the transition.
                let local_commitments_root = match local_commitments_root {
                    Some(root) => root,
                    None => *local_commitments_root.insert(local_commitments_tree.root()?),
                };
                // Determine the `is_record_leaf_index_reached` flag and the threshold once for the transition.
                // This should be consistent with `Inclusion::prepare_v2`.
                let (is_record_leaf_index_reached, upgrade_leaf_index) = match upgrade_check {
                    Some(check) => check,
                    None => *upgrade_check.insert(Self::upgrade_check_v2(transition, || {
                        upgrade_leaf_index.ok_or_else(|| {
                            anyhow!(
                                "Inclusion V2 needs the upgrade leaf index to verify a record spent by credits.aleo"
                            )
                        })
                    })?),
                };
                // Add the public inputs to the batch verifier inputs.
                batch_verifier_inputs.push(vec![
                    N::Field::one(),
                    **commitments_root,
                    *local_commitments_root,
                    **serial_number,
                    *Field::<N>::from_bits_le(&[is_record_leaf_index_reached])?,
                    *Field::<N>::from_u32(upgrade_leaf_index),
                ]);
            }

            // Append the record outputs of the transition to the local commitments tree.
            local_commitments_tree.append_transition(transition);
        }

        // Ensure the inclusion root is not zero.
        if batch_verifier_inputs.is_empty() && inclusion_root.is_zero() {
            bail!("Inclusion expected the commitments root to *not* be zero")
        }

        Ok(batch_verifier_inputs)
    }

    /// Returns the `is_record_leaf_index_reached` flag and the threshold for the record inputs of `transition`.
    /// The circuit checks the leaf index of a global record only. A global `credits.aleo` record from a block up to
    /// and including `N::INCLUSION_UPGRADE_HEIGHT()` can only be spent by `credits.aleo/upgrade`, and
    /// `credits.aleo/upgrade` can spend no other global record. A record output by an earlier transition of the same
    /// execution carries no check, whichever function spends it. Other programs' records carry no check.
    fn upgrade_check_v2(
        transition: &Transition<N>,
        upgrade_leaf_index: impl FnOnce() -> Result<u32>,
    ) -> Result<(bool, u32)> {
        match transition.is_credits() {
            true => Ok((!transition.is_upgrade(), upgrade_leaf_index()?)),
            false => Ok((true, 0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use circuit::{AleoTestnetV0, AleoV0, environment::compare_constraints};
    use console::{
        network::{MainnetV0, TestnetV0},
        program::{
            BLOCKS_DEPTH,
            BlockPath,
            COMMITMENTS_DEPTH,
            Identifier,
            Plaintext,
            ProgramID,
            Record,
            state_path::test_helpers::sample_global_state_path,
        },
        types::{U32, U64},
    };
    use snarkvm_algorithms::{
        fft::EvaluationDomain,
        r1cs::{ConstraintSynthesizer, Index},
        snark::varuna::ahp::indexer::ConstraintSystem,
    };
    use snarkvm_ledger_block::{Input, Output};
    use snarkvm_synthesizer_snark::UniversalSRS;

    type CurrentNetwork = MainnetV0;
    type F = <CurrentNetwork as Environment>::Field;

    /// Returns `true` if the assignment satisfies all of its constraints.
    fn is_satisfied(assignment: &circuit::Assignment<<CurrentNetwork as Environment>::Field>) -> bool {
        assignment.constraints().iter().all(|constraint| {
            let (a, b, c) = constraint.to_terms();
            a.value() * b.value() == c.value()
        })
    }

    /// Returns the constraint system of `assignment`, and the values of its public and private variables.
    fn constraint_system(assignment: &circuit::Assignment<F>) -> Result<(ConstraintSystem<F>, Vec<F>, Vec<F>)> {
        let mut cs = ConstraintSystem::<F>::new();
        assignment.generate_constraints(&mut cs)?;
        let public = assignment.public_inputs().iter().map(|variable| variable.value()).collect();
        let private = assignment.private_inputs().iter().map(|variable| variable.value()).collect();
        Ok((cs, public, private))
    }

    /// Returns the value of `row`, a linear combination of the variables, at `public` and `private`.
    fn evaluate(row: &[(F, Index)], public: &[F], private: &[F]) -> F {
        row.iter().fold(F::zero(), |sum, (coefficient, index)| match index {
            Index::Public(i) => sum + *coefficient * public[*i],
            Index::Private(i) => sum + *coefficient * private[*i],
        })
    }

    /// Returns `true` if the inclusion circuit accepts a record from block `height`, spent by `program`/`function`.
    fn accepts(program: &str, function: &str, height: u32, rng: &mut TestRng) -> Result<bool> {
        let commitment = Field::rand(rng);
        let gamma = Group::rand(rng);
        let serial_number =
            Record::<CurrentNetwork, Plaintext<CurrentNetwork>>::serial_number_from_gamma(&gamma, commitment)?;

        // Move the block of a sampled state path to `height`. A tree of that many blocks is too large to build,
        // so the root is hashed up from random siblings, as `MerklePath::verify` does.
        let path = sample_global_state_path::<CurrentNetwork>(Some(commitment), rng)?;
        let leaf = path.block_hash().to_bits_le();
        let siblings = (0..BLOCKS_DEPTH).map(|_| Field::rand(rng)).collect::<Vec<_>>();
        let mut root = CurrentNetwork::hash_bhp1024(&[&[false], &leaf[..]].concat())?;
        for (level, sibling) in siblings.iter().enumerate() {
            let (left, right) = if (height >> level) & 1 == 0 { (root, *sibling) } else { (*sibling, root) };
            root = CurrentNetwork::hash_bhp512(&[vec![true], left.to_bits_le(), right.to_bits_le()].concat())?;
        }
        let block_path = BlockPath::<CurrentNetwork>::try_from((U64::new(height as u64), siblings))?;
        ensure!(CurrentNetwork::verify_merkle_path_bhp(&block_path, &root, &leaf), "Invalid block path");
        let state_path = StatePath::from(
            root.into(),
            block_path,
            path.block_hash(),
            path.previous_block_hash(),
            *path.header_root(),
            path.header_path().clone(),
            *path.header_leaf(),
            path.transactions_path().clone(),
            *path.transaction_id(),
            path.transaction_path().clone(),
            *path.transaction_leaf(),
            *path.transition_root(),
            *path.tcm(),
            path.transition_path().clone(),
            *path.transition_leaf(),
        );

        // `Transition::is_upgrade` requires two outputs.
        let transition = Transition::new_unchecked(
            Field::<CurrentNetwork>::rand(rng).into(),
            ProgramID::from_str(program)?,
            Identifier::from_str(function)?,
            vec![Input::Record(serial_number, Field::rand(rng))],
            vec![Output::Constant(Field::rand(rng), None), Output::Constant(Field::rand(rng), None)],
            Group::rand(rng),
            Field::rand(rng),
            Field::rand(rng),
        );
        let verifier_inputs = Inclusion::prepare_verifier_inputs(
            InclusionRoot::State(state_path.global_state_root()),
            InclusionVersion::V1,
            [transition].iter(),
        )?
        .remove(0);
        let [_, _, local_state_root, _, is_record_block_height_reached, upgrade_block_height] = verifier_inputs[..]
        else {
            bail!("Expected six verifier inputs");
        };
        let upgrade_block_height =
            *<U32<CurrentNetwork> as console::prelude::FromField>::from_field(&Field::new(upgrade_block_height))?;
        let assignment = InclusionAssignment::new(
            state_path,
            commitment,
            gamma,
            serial_number,
            is_record_block_height_reached.is_one(),
            upgrade_block_height,
            Field::<CurrentNetwork>::new(local_state_root).into(),
            true,
        )
        .to_circuit_assignment::<AleoV0>()?;

        // The circuit takes the verifier's public inputs.
        let public_inputs = assignment.public_inputs().iter().map(|variable| variable.value()).collect::<Vec<_>>();
        ensure!(public_inputs == verifier_inputs, "The circuit and the verifier take different public inputs");
        Ok(assignment.constraints().iter().all(|constraint| {
            let (a, b, c) = constraint.to_terms();
            a.value() * b.value() == c.value()
        }))
    }

    #[test]
    fn test_upgrade_height_boundary() -> Result<()> {
        let rng = &mut TestRng::default();
        // A `credits.aleo` record from the block at `INCLUSION_UPGRADE_HEIGHT` or below can only be spent by `upgrade`.
        let upgrade_height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT()?;
        for (height, needs_upgrade) in [(upgrade_height - 1, true), (upgrade_height, true), (upgrade_height + 1, false)]
        {
            assert_eq!(accepts("credits.aleo", "transfer_private", height, rng)?, !needs_upgrade, "height {height}");
            assert_eq!(accepts("credits.aleo", "upgrade", height, rng)?, needs_upgrade, "height {height}");
            // Other programs' records carry no height check.
            assert!(accepts("token.aleo", "transfer", height, rng)?, "height {height}");
        }
        Ok(())
    }

    /// Returns a gamma for `commitment`, and the serial number of the record.
    fn sample_serial_number(
        commitment: Field<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<(Group<CurrentNetwork>, Field<CurrentNetwork>)> {
        let gamma = Group::rand(rng);
        Ok((gamma, Record::<CurrentNetwork, Plaintext<CurrentNetwork>>::serial_number_from_gamma(&gamma, commitment)?))
    }

    /// Returns an inclusion V2 assignment for a record at `leaf_index` in a tree of `num_leaves` leaves: the record
    /// commitments tree if `is_global`, and the local commitments tree otherwise. The other root is random.
    fn sample_v2_assignment(
        num_leaves: usize,
        leaf_index: usize,
        is_global: bool,
        rng: &mut TestRng,
    ) -> Result<InclusionV2Assignment<CurrentNetwork>> {
        let leaves = (0..num_leaves).map(|_| Field::<CurrentNetwork>::rand(rng).to_bits_le()).collect::<Vec<_>>();
        let commitment = Field::from_bits_le(&leaves[leaf_index])?;
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let other_root = Field::rand(rng);
        match is_global {
            true => {
                let tree = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves)?;
                let path = tree.prove(leaf_index, &leaves[leaf_index])?;
                Ok(InclusionV2Assignment::new_global(
                    path,
                    commitment,
                    gamma,
                    serial_number,
                    *tree.root(),
                    other_root,
                    true,
                    0,
                ))
            }
            false => {
                let tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
                let path = tree.prove(leaf_index, &leaves[leaf_index])?;
                InclusionV2Assignment::new_local(
                    &path,
                    commitment,
                    gamma,
                    serial_number,
                    other_root,
                    *tree.root(),
                    true,
                    0,
                )
            }
        }
    }

    /// The SHA-256 digest of the structure of the inclusion V2 constraint system, as
    /// `R1CS::structural_digest` computes it: each constraint's linear combinations, with their constants,
    /// variable indexes and coefficients, but no values.
    const INCLUSION_V2_R1CS_DIGEST: &str = "525f4eed5b095aca5a5cd8f8b0505d4cc11a27cf04bbeb3dfec84d5435458f4b";

    /// Returns the hex of the structural digest of the constraint system of `sample`.
    fn r1cs_digest(sample: &InclusionV2Assignment<CurrentNetwork>) -> Result<String> {
        let digest = sample.to_circuit_r1cs::<AleoV0>()?.structural_digest(0, 0, 0);
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Locks the size and the structure of the inclusion V2 circuit. The circuit must fit Varuna's 2^16 constraint
    /// and variable domains.
    ///
    /// Any change to the constraints, their order, or their variables or coefficients changes the digest. A change of
    /// the digest means the shipped keys must be generated again. The test checks only that the sizes of the shipped
    /// verifying keys match the circuit; `test_inclusion_v2_verifying_keys_match_circuit` indexes it.
    /// `parameters/examples/inclusion.rs` generates the keys from the sample that `sample_v2_assignment(1, 0, true, ..)`
    /// has the shape of.
    #[test]
    fn test_inclusion_v2_circuit_size() -> Result<()> {
        let rng = &mut TestRng::default();
        for (num_leaves, leaf_index, is_global) in [(1, 0, true), (5, 3, true), (6, 5, false)] {
            let sample = sample_v2_assignment(num_leaves, leaf_index, is_global, rng)?;
            assert_eq!(r1cs_digest(&sample)?, INCLUSION_V2_R1CS_DIGEST, "R1CS digest");
            let assignment = sample.to_circuit_assignment::<AleoV0>()?;
            assert!(is_satisfied(&assignment));
            let num_public = assignment.num_public();
            let num_private = assignment.num_private();
            let num_constraints = assignment.num_constraints();
            assert_eq!(num_public, 6, "public, with the constant one");
            assert_eq!(num_private, 61722, "private");
            assert_eq!(num_constraints, 61773, "constraints");
            assert_eq!(assignment.num_nonzeros(), (143289, 72705, 113495), "non-zeros");
            // Varuna adds one constraint and three private variables for zero knowledge,
            // and pads the public variables to a power of two.
            let (varuna_constraints, varuna_variables) =
                (num_constraints + 1, num_public.next_power_of_two() + num_private + 3);
            assert_eq!((varuna_constraints, varuna_variables), (61774, 61733));
            assert!(varuna_constraints <= 1 << 16 && varuna_variables <= 1 << 16);

            // The shipped verifying keys have the sizes of this circuit. The zero-knowledge constraint adds a non-zero
            // to each matrix.
            let (a, b, c) = assignment.num_nonzeros();
            for circuit_info in [
                MainnetV0::inclusion_v2_verifying_key().circuit_info,
                TestnetV0::inclusion_v2_verifying_key().circuit_info,
            ] {
                assert_eq!(circuit_info.num_public_inputs as u64, num_public.next_power_of_two());
                assert_eq!(circuit_info.num_public_and_private_variables as u64, varuna_variables);
                assert_eq!(circuit_info.num_constraints as u64, varuna_constraints);
                assert_eq!(
                    (
                        circuit_info.num_non_zero_a as u64,
                        circuit_info.num_non_zero_b as u64,
                        circuit_info.num_non_zero_c as u64
                    ),
                    (a + 1, b + 1, c + 1)
                );
                // The domains of Varuna: for the constraints, the variables, and the non-zeros of each matrix.
                let domains = [
                    circuit_info.num_constraints,
                    circuit_info.num_public_and_private_variables,
                    circuit_info.num_non_zero_a,
                    circuit_info.num_non_zero_b,
                    circuit_info.num_non_zero_c,
                ]
                .map(|size| EvaluationDomain::<F>::compute_size_of_domain(size).map(usize::trailing_zeros));
                assert_eq!(domains, [16, 16, 18, 17, 17].map(Some), "domains");
            }
        }
        Ok(())
    }

    /// The keys are indexed from one sample: a global record in a tree of one leaf, with the upgrade check passed at
    /// an upgrade leaf index of zero. A proof of any other witness verifies against them only if its constraint
    /// system is the same. It is for a local spend with the check failed at the largest upgrade leaf index, a global
    /// spend at a leaf index above 2^41, and the testnet circuit. The two spends also have the structural digest of
    /// the key sample.
    #[test]
    fn test_inclusion_v2_r1cs_is_witness_independent() -> Result<()> {
        let rng = &mut TestRng::default();
        let key_sample = sample_v2_assignment(1, 0, true, rng)?.to_circuit_assignment::<AleoV0>()?;
        assert!(is_satisfied(&key_sample));

        // A local spend at index 20 of 37.
        let commitments = (0..37).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<Vec<_>>();
        let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
        let local_tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
        let (gamma, serial_number) = sample_serial_number(commitments[20], rng)?;
        let local = InclusionV2Assignment::new_local(
            &local_tree.prove(20, &leaves[20])?,
            commitments[20],
            gamma,
            serial_number,
            Field::rand(rng),
            *local_tree.root(),
            false,
            u32::MAX,
        )?;
        assert_eq!(r1cs_digest(&local)?, INCLUSION_V2_R1CS_DIGEST, "R1CS digest");
        let local = local.to_circuit_assignment::<AleoV0>()?;
        assert!(is_satisfied(&local));
        compare_constraints(&key_sample, &local)?;

        // A global spend at a leaf index above 2^41, with the upgrade leaf index below it.
        let commitment = Field::rand(rng);
        let (path, root) = sample_commitments_path(commitment, 0x0201_8000_0005, rng)?;
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let high =
            InclusionV2Assignment::new_global(path, commitment, gamma, serial_number, root, Field::rand(rng), true, 7);
        assert_eq!(r1cs_digest(&high)?, INCLUSION_V2_R1CS_DIGEST, "R1CS digest");
        let high = high.to_circuit_assignment::<AleoV0>()?;
        assert!(is_satisfied(&high));
        compare_constraints(&key_sample, &high)?;

        // The testnet circuit has the constraint system of the mainnet circuit, so one key serves both.
        compare_constraints(&key_sample, &sample_testnet_v2_assignment(rng)?)?;
        Ok(())
    }

    /// Returns the testnet inclusion V2 assignment of a global record in a tree of one leaf, with the upgrade check
    /// passed at an upgrade leaf index of zero.
    fn sample_testnet_v2_assignment(
        rng: &mut TestRng,
    ) -> Result<circuit::Assignment<<TestnetV0 as Environment>::Field>> {
        let commitment = Field::<TestnetV0>::rand(rng);
        let leaf = commitment.to_bits_le();
        let tree = TestnetV0::merkle_tree_bhp::<COMMITMENTS_DEPTH>(std::slice::from_ref(&leaf))?;
        let gamma = Group::<TestnetV0>::rand(rng);
        let serial_number = Record::<TestnetV0, Plaintext<TestnetV0>>::serial_number_from_gamma(&gamma, commitment)?;
        InclusionV2Assignment::<TestnetV0>::new_global(
            tree.prove(0, &leaf)?,
            commitment,
            gamma,
            serial_number,
            *tree.root(),
            *TestnetV0::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&[])?.root(),
            true,
            0,
        )
        .to_circuit_assignment::<AleoTestnetV0>()
    }

    /// The shipped inclusion V2 verifying keys are the keys of this circuit, indexed with the universal SRS. The
    /// networks read a shipped key from its second byte on, past the version byte of `VerifyingKey`.
    #[test]
    fn test_inclusion_v2_verifying_keys_match_circuit() -> Result<()> {
        let rng = &mut TestRng::default();
        let mainnet = sample_v2_assignment(1, 0, true, rng)?.to_circuit_assignment::<AleoV0>()?;
        let (_, verifying_key) = UniversalSRS::<MainnetV0>::load()?.to_circuit_key("inclusion_v2", &mainnet)?;
        assert_eq!(verifying_key.deref().to_bytes_le()?, MainnetV0::inclusion_v2_verifying_key().to_bytes_le()?);

        let testnet = sample_testnet_v2_assignment(rng)?;
        let (_, verifying_key) = UniversalSRS::<TestnetV0>::load()?.to_circuit_key("inclusion_v2", &testnet)?;
        assert_eq!(verifying_key.deref().to_bytes_le()?, TestnetV0::inclusion_v2_verifying_key().to_bytes_le()?);
        Ok(())
    }

    /// Returns a commitments path for `commitment` at `leaf_index`, and its root. A tree that large is too large to
    /// build, so the root is hashed up from random siblings, as `MerklePath::verify` does.
    fn sample_commitments_path(
        commitment: Field<CurrentNetwork>,
        leaf_index: u64,
        rng: &mut TestRng,
    ) -> Result<(CommitmentsPath<CurrentNetwork>, Field<CurrentNetwork>)> {
        let leaf = commitment.to_bits_le();
        let siblings = (0..COMMITMENTS_DEPTH).map(|_| Field::rand(rng)).collect::<Vec<_>>();
        let mut root = CurrentNetwork::hash_bhp1024(&[&[false], &leaf[..]].concat())?;
        for (level, sibling) in siblings.iter().enumerate() {
            let (left, right) = if (leaf_index >> level) & 1 == 0 { (root, *sibling) } else { (*sibling, root) };
            root = CurrentNetwork::hash_bhp512(&[vec![true], left.to_bits_le(), right.to_bits_le()].concat())?;
        }
        let path = CommitmentsPath::<CurrentNetwork>::try_from((U64::new(leaf_index), siblings))?;
        ensure!(CurrentNetwork::verify_merkle_path_bhp(&path, &root, &leaf), "Invalid commitments path");
        Ok((path, root))
    }

    /// Returns the inclusion V2 assignment of a global record at `leaf_index`, spent by `program`/`function`, with
    /// the upgrade leaf index `upgrade_leaf_index`, and the verifier inputs of its transition. The circuit takes the
    /// verifier's public inputs.
    fn sample_global_v2(
        program: &str,
        function: &str,
        leaf_index: u64,
        upgrade_leaf_index: u32,
        rng: &mut TestRng,
    ) -> Result<(
        circuit::Assignment<<CurrentNetwork as Environment>::Field>,
        Vec<<CurrentNetwork as Environment>::Field>,
    )> {
        let commitment = Field::rand(rng);
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let (path, root) = sample_commitments_path(commitment, leaf_index, rng)?;

        // `Transition::is_upgrade` requires two outputs.
        let transition = Transition::new_unchecked(
            Field::<CurrentNetwork>::rand(rng).into(),
            ProgramID::from_str(program)?,
            Identifier::from_str(function)?,
            vec![Input::Record(serial_number, Field::rand(rng))],
            vec![Output::Constant(Field::rand(rng), None), Output::Constant(Field::rand(rng), None)],
            Group::rand(rng),
            Field::rand(rng),
            Field::rand(rng),
        );
        let verifier_inputs = Inclusion::prepare_verifier_inputs(
            InclusionRoot::Commitments(root.into()),
            InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) },
            [transition].iter(),
        )?
        .remove(0);
        let [_, _, local_commitments_root, _, is_record_leaf_index_reached, upgrade_leaf_index] = verifier_inputs[..]
        else {
            bail!("Expected six verifier inputs");
        };
        // A single transition has an empty local commitments tree.
        ensure!(
            Field::<CurrentNetwork>::new(local_commitments_root) == empty_local_commitments_root::<CurrentNetwork>()?
        );
        let upgrade_leaf_index =
            *<U32<CurrentNetwork> as console::prelude::FromField>::from_field(&Field::new(upgrade_leaf_index))?;
        let assignment = InclusionV2Assignment::new_global(
            path,
            commitment,
            gamma,
            serial_number,
            root,
            Field::new(local_commitments_root),
            is_record_leaf_index_reached.is_one(),
            upgrade_leaf_index,
        )
        .to_circuit_assignment::<AleoV0>()?;

        // The circuit takes the verifier's public inputs.
        let public_inputs = assignment.public_inputs().iter().map(|variable| variable.value()).collect::<Vec<_>>();
        ensure!(public_inputs == verifier_inputs, "The circuit and the verifier take different public inputs");
        Ok((assignment, verifier_inputs))
    }

    #[test]
    fn test_upgrade_leaf_index_boundary() -> Result<()> {
        let rng = &mut TestRng::default();
        let accepts = |program, function, leaf_index, upgrade_leaf_index, rng: &mut TestRng| -> Result<bool> {
            Ok(is_satisfied(&sample_global_v2(program, function, leaf_index, upgrade_leaf_index, rng)?.0))
        };
        // A `credits.aleo` record below the upgrade leaf index can only be spent by `upgrade`.
        for upgrade_leaf_index in [1, 5, 0x8000_0005, u32::MAX] {
            let boundary = u64::from(upgrade_leaf_index);
            for (leaf_index, needs_upgrade) in [
                (boundary - 1, true),
                (boundary, false),
                (boundary + 1, false),
                // A leaf index from `2^32` on is past every upgrade leaf index, also when its lower 32 bits are
                // below the upgrade leaf index.
                ((1 << 32) | (boundary - 1), false),
                ((1 << (COMMITMENTS_DEPTH - 1)) | (boundary - 1), false),
            ] {
                let case = format!("leaf index {leaf_index}, upgrade leaf index {upgrade_leaf_index}");
                let transfer = accepts("credits.aleo", "transfer_private", leaf_index, upgrade_leaf_index, rng)?;
                assert_eq!(transfer, !needs_upgrade, "{case}");
                let upgrade = accepts("credits.aleo", "upgrade", leaf_index, upgrade_leaf_index, rng)?;
                assert_eq!(upgrade, needs_upgrade, "{case}");
                // Other programs' records carry no check.
                assert!(accepts("token.aleo", "transfer", leaf_index, upgrade_leaf_index, rng)?, "{case}");
            }
        }
        // The last leaf of the tree is past the largest upgrade leaf index.
        let last = (1 << COMMITMENTS_DEPTH) - 1;
        assert!(accepts("credits.aleo", "transfer_private", last, u32::MAX, rng)?);
        assert!(!accepts("credits.aleo", "upgrade", last, u32::MAX, rng)?);
        // With an upgrade leaf index of zero, no record needs `upgrade`.
        assert!(is_satisfied(&sample_global_v2("credits.aleo", "transfer_private", 0, 0, rng)?.0));
        assert!(!is_satisfied(&sample_global_v2("credits.aleo", "upgrade", 0, 0, rng)?.0));
        Ok(())
    }

    /// Returns the constraints of an assignment, given as its `constraint_system`, that are unsatisfied when a prover
    /// sets bit `bit` of its leaf index `leaf_index` and assigns the upgrade check again from the new leaf index.
    /// Each constraint is given as the private variables it mentions.
    ///
    /// The upgrade check is the end of the circuit. Its private variables are the 65 bits of
    /// `2^64 + leaf_index - upgrade_leaf_index`, whose last bit says that the leaf index is reached, then that bit XOR
    /// `is_record_leaf_index_reached`, then the OR that the circuit asserts. Setting only the bit of the leaf index
    /// would leave the 65 bits wrong, and the circuit unsatisfied whether or not it checks the leaf index bits.
    fn unsatisfied_with_leaf_index_bit(
        (cs, public, private): &(ConstraintSystem<F>, Vec<F>, Vec<F>),
        leaf_index: u64,
        bit: u32,
        is_global: bool,
    ) -> Result<Vec<Vec<usize>>> {
        let mut private = private.clone();
        // The last two public inputs are those of the upgrade check.
        let [.., is_record_leaf_index_reached, upgrade_leaf_index] = public[..] else {
            bail!("Expected the public inputs of the upgrade check");
        };
        let is_record_leaf_index_reached = is_record_leaf_index_reached.is_one();
        let upgrade_leaf_index =
            *<U32<CurrentNetwork> as console::prelude::FromField>::from_field(&Field::new(upgrade_leaf_index))?;

        // The private variables of the upgrade check, for a leaf index.
        let upgrade_check = |leaf_index: u64| {
            let difference = (1u128 << 64) + u128::from(leaf_index) - u128::from(upgrade_leaf_index);
            let is_past = (difference >> 64) & 1 == 1;
            let is_not_equal = is_record_leaf_index_reached != is_past;
            let bits = (0..65).map(|i| (difference >> i) & 1 == 1);
            bits.chain([is_not_equal, !is_global || !is_not_equal]).map(|bit| F::from(bit as u64)).collect::<Vec<_>>()
        };
        // The first 64 private variables are the bits of the leaf index, and the last 67 are the upgrade check.
        let leaf_index_bits = (0..64).map(|i| F::from((leaf_index >> i) & 1)).collect::<Vec<_>>();
        ensure!(private[..64] == leaf_index_bits[..], "The leaf index bits are not the first private variables");
        let start = private.len() - 67;
        ensure!(private[start..] == upgrade_check(leaf_index)[..], "The upgrade check is not the end of the circuit");

        // Set the bit, and assign the upgrade check again.
        ensure!((leaf_index >> bit) & 1 == 0, "Bit {bit} of the leaf index is set");
        private[bit as usize] = F::one();
        private[start..].copy_from_slice(&upgrade_check(leaf_index | (1 << bit)));

        let evaluate = |row: &[(F, Index)]| evaluate(row, public, &private);
        let mut unsatisfied = vec![];
        for ((a, b), c) in cs.a.iter().zip_eq(&cs.b).zip_eq(&cs.c) {
            if evaluate(a) * evaluate(b) != evaluate(c) {
                let variables = a.iter().chain(b).chain(c).filter_map(|(_, index)| match index {
                    Index::Private(i) => Some(*i),
                    Index::Public(_) => None,
                });
                unsatisfied.push(variables.sorted().dedup().collect());
            }
        }
        Ok(unsatisfied)
    }

    /// The walk reads only the lower `COMMITMENTS_DEPTH` bits of the leaf index, and the upgrade check compares all
    /// 64. A prover that sets any of the bits `COMMITMENTS_DEPTH..64`, to make an old `credits.aleo` record look new,
    /// leaves the circuit unsatisfied. The one unsatisfied constraint is the check that those bits are zero.
    #[test]
    fn test_leaf_index_high_bits_are_zero() -> Result<()> {
        let rng = &mut TestRng::default();
        let upgrade_leaf_index = 1000;
        let leaf_index = u64::from(upgrade_leaf_index) - 1;
        // An old record, spent by `upgrade`, is accepted.
        let (assignment, _) = sample_global_v2("credits.aleo", "upgrade", leaf_index, upgrade_leaf_index, rng)?;
        assert!(is_satisfied(&assignment));

        // The same old record, spent by `transfer_private`, is rejected.
        let (assignment, _) =
            sample_global_v2("credits.aleo", "transfer_private", leaf_index, upgrade_leaf_index, rng)?;
        assert!(!is_satisfied(&assignment));
        let system = constraint_system(&assignment)?;

        // The prover sets a high bit of the leaf index, and assigns the upgrade check as the circuit computes it from
        // that leaf index. The walk does not read the bit, and the leaf index is now past the upgrade leaf index, so
        // the upgrade check passes. Only the zero check on the high bits is unsatisfied.
        let zero_check = (COMMITMENTS_DEPTH as usize..64).collect::<Vec<_>>();
        for bit in COMMITMENTS_DEPTH as u32..64 {
            let unsatisfied = unsatisfied_with_leaf_index_bit(&system, leaf_index, bit, true)?;
            assert_eq!(unsatisfied, vec![zero_check.clone()], "bit {bit}");
        }
        // A bit of the tree changes the walk, so more than one constraint is unsatisfied.
        let unsatisfied = unsatisfied_with_leaf_index_bit(&system, leaf_index, COMMITMENTS_DEPTH as u32 - 1, true)?;
        assert!(unsatisfied.len() > 1 && !unsatisfied.contains(&zero_check));
        Ok(())
    }

    /// Returns the public inputs of `assignment`, and whether it satisfies all of its constraints.
    fn synthesize(
        assignment: &InclusionV2Assignment<CurrentNetwork>,
    ) -> Result<(Vec<<CurrentNetwork as Environment>::Field>, bool)> {
        let assignment = assignment.to_circuit_assignment::<AleoV0>()?;
        let public_inputs = assignment.public_inputs().iter().map(|variable| variable.value()).collect();
        Ok((public_inputs, is_satisfied(&assignment)))
    }

    /// The circuit accepts a record only against the root of the tree that holds it, and only with `is_global` set
    /// for that tree.
    #[test]
    fn test_inclusion_v2_roots() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitments = (0..6).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<Vec<_>>();
        let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
        // The record commitments tree holds commitments 0..5, and the local commitments tree commitments 1..6.
        let global = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves[..5])?;
        let local = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves[1..])?;
        let (root, local_root) = (*global.root(), *local.root());
        let other_root = *CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves[..4])?.root();
        let other_local_root = *CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves[1..5])?.root();

        let (gamma, serial_number) = sample_serial_number(commitments[3], rng)?;
        let accepts = |path: CommitmentsPath<CurrentNetwork>, roots: (Field<_>, Field<_>), is_global: bool| {
            let assignment = match is_global {
                true => InclusionV2Assignment::new_global(
                    path,
                    commitments[3],
                    gamma,
                    serial_number,
                    roots.0,
                    roots.1,
                    true,
                    0,
                ),
                false => {
                    let local_path = LocalCommitmentsPath::<CurrentNetwork>::try_from((
                        path.leaf_index(),
                        path.siblings()[..LOCAL_COMMITMENTS_DEPTH as usize].to_vec(),
                    ))?;
                    InclusionV2Assignment::new_local(
                        &local_path,
                        commitments[3],
                        gamma,
                        serial_number,
                        roots.0,
                        roots.1,
                        true,
                        0,
                    )?
                }
            };
            Ok::<_, Error>(synthesize(&assignment)?.1)
        };

        // Commitment 3 is at leaf 3 of the record commitments tree and at leaf 2 of the local commitments tree.
        let global_path = global.prove(3, &leaves[3])?;
        let local_path = assignment_v2::pad_local_commitments_path(&local.prove(2, &leaves[3])?)?;
        assert!(accepts(global_path.clone(), (root, local_root), true)?);
        assert!(accepts(local_path.clone(), (root, local_root), false)?);
        // Against the wrong root.
        assert!(!accepts(global_path.clone(), (other_root, local_root), true)?);
        assert!(!accepts(local_path.clone(), (root, other_local_root), false)?);
        // With the roots swapped.
        assert!(!accepts(global_path.clone(), (local_root, root), true)?);
        assert!(!accepts(local_path.clone(), (local_root, root), false)?);
        // With the other tree's `is_global`.
        assert!(!accepts(global_path, (root, local_root), false)?);
        assert!(!accepts(local_path, (root, local_root), true)?);

        // Another commitment with the path of commitment 3 is in neither tree.
        let outsider = |is_global: bool, rng: &mut TestRng| {
            let commitment = Field::rand(rng);
            ensure!(!commitments.contains(&commitment), "The sampled commitment is in a tree");
            let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
            let assignment = match is_global {
                true => InclusionV2Assignment::new_global(
                    global.prove(3, &leaves[3])?,
                    commitment,
                    gamma,
                    serial_number,
                    root,
                    local_root,
                    true,
                    0,
                ),
                false => InclusionV2Assignment::new_local(
                    &local.prove(2, &leaves[3])?,
                    commitment,
                    gamma,
                    serial_number,
                    root,
                    local_root,
                    true,
                    0,
                )?,
            };
            Ok::<_, Error>(synthesize(&assignment)?.1)
        };
        assert!(!outsider(true, rng)?);
        assert!(!outsider(false, rng)?);
        Ok(())
    }

    /// A commitment in the record commitments tree but not in the local commitments tree cannot be spent with
    /// `is_global` unset, and a commitment in the local commitments tree but not in the record commitments tree cannot
    /// be spent with `is_global` set.
    #[test]
    fn test_inclusion_v2_one_tree_only() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitments = (0..8).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<Vec<_>>();
        let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
        // The record commitments tree holds commitments 0..4, and the local commitments tree commitments 4..8.
        let global = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves[..4])?;
        let local = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves[4..])?;
        let (root, local_root) = (*global.root(), *local.root());

        for index in 0..4 {
            // A global commitment, with its own path, or its path cut to the local depth, and `is_global` unset.
            let (gamma, serial_number) = sample_serial_number(commitments[index], rng)?;
            let path = global.prove(index, &leaves[index])?;
            let assignment = InclusionV2Assignment::new_global(
                path.clone(),
                commitments[index],
                gamma,
                serial_number,
                root,
                local_root,
                true,
                0,
            );
            assert!(synthesize(&assignment)?.1);
            let cut = LocalCommitmentsPath::<CurrentNetwork>::try_from((
                path.leaf_index(),
                path.siblings()[..LOCAL_COMMITMENTS_DEPTH as usize].to_vec(),
            ))?;
            let local_assignment = InclusionV2Assignment::new_local(
                &cut,
                commitments[index],
                gamma,
                serial_number,
                root,
                local_root,
                true,
                0,
            )?;
            assert!(!synthesize(&local_assignment)?.1);
            assert!(!synthesize(&local_assignment.with_commitments_path(path))?.1);

            // A local commitment, with its padded path, and `is_global` set.
            let (gamma, serial_number) = sample_serial_number(commitments[4 + index], rng)?;
            let local_path = local.prove(index, &leaves[4 + index])?;
            let assignment = InclusionV2Assignment::new_local(
                &local_path,
                commitments[4 + index],
                gamma,
                serial_number,
                root,
                local_root,
                true,
                0,
            )?;
            assert!(synthesize(&assignment)?.1);
            let global_assignment = InclusionV2Assignment::new_global(
                assignment_v2::pad_local_commitments_path(&local_path)?,
                commitments[4 + index],
                gamma,
                serial_number,
                root,
                local_root,
                true,
                0,
            );
            assert!(!synthesize(&global_assignment)?.1);
        }
        Ok(())
    }

    /// The circuit reads only the first `LOCAL_COMMITMENTS_DEPTH` levels of the path of a local record. Any siblings
    /// and leaf index bits above them prove the same statement, whatever the upgrade check would say of the leaf
    /// index. Bits `COMMITMENTS_DEPTH..64` of the leaf index stay zero.
    #[test]
    fn test_local_spend_upper_levels_are_free() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitments = (0..5).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<Vec<_>>();
        let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
        let local = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
        let commitments_root = Field::rand(rng);

        // The upgrade check of a global record rejects `(true, u32::MAX)` at every leaf index below `u32::MAX`, and
        // `(false, 0)` at every leaf index. It accepts `(true, 0)`, the pair of a transition outside `credits.aleo`, at
        // every leaf index.
        for (is_record_leaf_index_reached, upgrade_leaf_index) in [(true, u32::MAX), (false, 0), (true, 0)] {
            for index in 0..commitments.len() {
                let (gamma, serial_number) = sample_serial_number(commitments[index], rng)?;
                let local_path = local.prove(index, &leaves[index])?;
                let assignment = InclusionV2Assignment::new_local(
                    &local_path,
                    commitments[index],
                    gamma,
                    serial_number,
                    commitments_root,
                    *local.root(),
                    is_record_leaf_index_reached,
                    upgrade_leaf_index,
                )?;
                let (public_inputs, is_satisfied) = synthesize(&assignment)?;
                assert!(is_satisfied);

                for _ in 0..3 {
                    // Random siblings and leaf index bits above the local levels.
                    let upper_bits = u64::rand(rng) & ((1 << COMMITMENTS_DEPTH) - (1 << LOCAL_COMMITMENTS_DEPTH));
                    let mut siblings = local_path.siblings().to_vec();
                    siblings.extend((LOCAL_COMMITMENTS_DEPTH..COMMITMENTS_DEPTH).map(|_| Field::rand(rng)));
                    let path = CommitmentsPath::<CurrentNetwork>::try_from((
                        U64::new(*local_path.leaf_index() | upper_bits),
                        siblings,
                    ))?;
                    let garbled = assignment.clone().with_commitments_path(path);
                    assert_eq!(synthesize(&garbled)?, (public_inputs.clone(), true));
                }
            }
        }

        // The bits of the leaf index above the record commitments tree are still zero.
        let (gamma, serial_number) = sample_serial_number(commitments[0], rng)?;
        let assignment = InclusionV2Assignment::new_local(
            &local.prove(0, &leaves[0])?,
            commitments[0],
            gamma,
            serial_number,
            commitments_root,
            *local.root(),
            true,
            0,
        )?
        .to_circuit_assignment::<AleoV0>()?;
        assert!(is_satisfied(&assignment));
        // A prover sets one of those bits, and assigns the upgrade check again from the new leaf index. Only the zero
        // check is unsatisfied.
        let system = constraint_system(&assignment)?;
        let zero_check = (COMMITMENTS_DEPTH as usize..64).collect::<Vec<_>>();
        for bit in COMMITMENTS_DEPTH as u32..64 {
            let unsatisfied = unsatisfied_with_leaf_index_bit(&system, 0, bit, false)?;
            assert_eq!(unsatisfied, vec![zero_check.clone()], "bit {bit}");
        }
        Ok(())
    }

    /// The circuit accepts a record, global or local, only with its own serial number and gamma.
    #[test]
    fn test_inclusion_v2_serial_number() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitments = (0..5).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<Vec<_>>();
        let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
        let global = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves)?;
        let local = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
        let (root, local_root) = (*global.root(), *local.root());

        let (gamma, serial_number) = sample_serial_number(commitments[3], rng)?;
        // The gamma and serial number of another record.
        let (other_gamma, other_serial_number) = sample_serial_number(commitments[1], rng)?;
        for is_global in [true, false] {
            let accepts = |gamma, serial_number| {
                let assignment = match is_global {
                    true => InclusionV2Assignment::new_global(
                        global.prove(3, &leaves[3])?,
                        commitments[3],
                        gamma,
                        serial_number,
                        root,
                        local_root,
                        true,
                        0,
                    ),
                    false => InclusionV2Assignment::new_local(
                        &local.prove(3, &leaves[3])?,
                        commitments[3],
                        gamma,
                        serial_number,
                        root,
                        local_root,
                        true,
                        0,
                    )?,
                };
                Ok::<_, Error>(synthesize(&assignment)?.1)
            };
            assert!(accepts(gamma, serial_number)?, "is_global {is_global}");
            assert!(!accepts(gamma, Field::rand(rng))?, "is_global {is_global}");
            assert!(!accepts(Group::rand(rng), serial_number)?, "is_global {is_global}");
            assert!(!accepts(other_gamma, other_serial_number)?, "is_global {is_global}");
        }
        Ok(())
    }

    /// Returns the variables of `assignment`, other than the constant one, whose value plus one or minus one leaves
    /// satisfied every constraint that mentions them. Every variable must be in a constraint. A free private variable
    /// must be the inverse witness of the check that the walk reaches `root`.
    fn free_variables(
        assignment: &circuit::Assignment<<CurrentNetwork as Environment>::Field>,
        root: Field<CurrentNetwork>,
    ) -> Result<Vec<Index>> {
        let (cs, mut public, mut private) = constraint_system(assignment)?;
        ensure!(cs.is_satisfied(&public, &private), "The assignment is unsatisfied");

        // The constraints that mention each variable.
        let mut public_uses = vec![vec![]; public.len()];
        let mut private_uses = vec![vec![]; private.len()];
        for (constraint, ((a, b), c)) in cs.a.iter().zip_eq(&cs.b).zip_eq(&cs.c).enumerate() {
            for (_, index) in a.iter().chain(b).chain(c) {
                let uses = match index {
                    Index::Public(i) => &mut public_uses[*i],
                    Index::Private(i) => &mut private_uses[*i],
                };
                if uses.last() != Some(&constraint) {
                    uses.push(constraint);
                }
            }
        }
        // The constant one is the first public variable.
        let variables = (1..public.len()).map(Index::Public).chain((0..private.len()).map(Index::Private));
        let uses = |index: &Index| match index {
            Index::Public(i) => &public_uses[*i],
            Index::Private(i) => &private_uses[*i],
        };
        let unused = variables.clone().filter(|index| uses(index).is_empty()).collect::<Vec<_>>();
        ensure!(unused.is_empty(), "Variables in no constraint: {unused:?}");

        let mut free = vec![];
        for index in variables {
            let bump = |public: &mut [F], private: &mut [F], delta: F| match index {
                Index::Public(i) => public[i] += delta,
                Index::Private(i) => private[i] += delta,
            };
            let mut is_free = false;
            for delta in [F::one(), -F::one()] {
                bump(&mut public, &mut private, delta);
                let evaluate = |row: &[(F, Index)]| evaluate(row, &public, &private);
                is_free |= uses(&index).iter().all(|&i| evaluate(&cs.a[i]) * evaluate(&cs.b[i]) == evaluate(&cs.c[i]));
                bump(&mut public, &mut private, -delta);
            }
            if !is_free {
                continue;
            }
            if let Index::Private(variable) = index {
                // `Field::is_equal` enforces `(x - y) * inverse = is_neq`. With `x = y`, the inverse is free.
                let [constraint] = private_uses[variable][..] else {
                    bail!("Free private variable {variable} is in several constraints")
                };
                let value = |(_, index): &(F, Index)| match index {
                    Index::Public(i) => public[*i],
                    Index::Private(i) => private[*i],
                };
                let is_root_check = cs.b[constraint] == [(F::one(), Index::Private(variable))]
                    && cs.a[constraint].len() == 2
                    && cs.a[constraint].iter().all(|term| value(term) == *root)
                    && cs.a[constraint].iter().map(|(coefficient, _)| *coefficient).sum::<F>().is_zero()
                    && cs.c[constraint].len() == 1
                    && cs.c[constraint].iter().all(|term| value(term).is_zero());
                ensure!(is_root_check, "Free private variable {variable} is not the inverse witness of the root check");
            }
            free.push(index);
        }
        Ok(free)
    }

    /// Each variable of the inclusion V2 circuit is bound: changing its value alone leaves a constraint unsatisfied,
    /// for a global `credits.aleo` spend, by `transfer_private` and by `upgrade`, a global `token.aleo` spend, and a
    /// local spend. There are two exceptions, and the prover gains nothing from either:
    /// - The inverse witness of the check that the selected node of the walk equals the selected root.
    ///   `Field::is_equal` enforces `(root - candidate) * inverse = is_neq` and `(root - candidate) * (1 - is_neq) = 0`.
    ///   With `root = candidate` the inverse multiplies zero, and `is_neq` is zero whatever it is.
    /// - The root that `is_global` does not select: the local commitments root of a global spend, and the commitments
    ///   root of a local spend. `Field::ternary` enforces `is_global * (commitments_root - local_commitments_root) =
    ///   root - local_commitments_root`, in which the unselected root cancels. The verifier fixes both roots.
    ///
    /// The test moves each variable up by one and down by one, and a variable is bound if both moves leave a constraint
    /// unsatisfied. Every `Boolean` carries `(1 - b) * b = 0`, so a set bit that moves up fails that constraint
    /// whatever else reads it. The move down flips a set bit, and the move up flips a clear bit. The samples have odd
    /// and even leaf indexes.
    ///
    /// The test changes one variable at a time, so it shows only that each variable is bound by its own constraints.
    /// It does not show soundness: a prover who changes several variables together, for example a sibling of a local
    /// spend above `LOCAL_COMMITMENTS_DEPTH` and the nodes it reaches, may still satisfy the circuit, as
    /// `test_local_spend_upper_levels_are_free` shows.
    #[test]
    fn test_inclusion_v2_free_variables() -> Result<()> {
        use snarkvm_algorithms::r1cs::Index;

        let rng = &mut TestRng::default();
        let upgrade_leaf_index = 1000;
        let global = |program, function, leaf_index: u32, rng: &mut TestRng| -> Result<_> {
            let (assignment, verifier_inputs) =
                sample_global_v2(program, function, leaf_index.into(), upgrade_leaf_index, rng)?;
            ensure!(is_satisfied(&assignment));
            Ok((assignment, Field::new(verifier_inputs[1]), true))
        };
        let local = sample_v2_assignment(6, 5, false, rng)?.to_circuit_assignment::<AleoV0>()?;
        let local_root = Field::new(local.public_inputs()[2].value());
        for (name, (assignment, root, is_global)) in [
            ("credits.aleo/transfer_private", global("credits.aleo", "transfer_private", upgrade_leaf_index + 6, rng)?),
            ("credits.aleo/upgrade", global("credits.aleo", "upgrade", upgrade_leaf_index - 5, rng)?),
            ("token.aleo/transfer", global("token.aleo", "transfer", 3, rng)?),
            ("local", (local, local_root, false)),
        ] {
            let free = free_variables(&assignment, root)?;
            // The public inputs are the constant one, the commitments root, and the local commitments root, then the
            // serial number and the upgrade check.
            let unselected_root = Index::Public(if is_global { 2 } else { 1 });
            assert_eq!(free.len(), 2, "{name}: {free:?}");
            assert_eq!(free[0], unselected_root, "{name}");
            assert!(matches!(free[1], Index::Private(_)), "{name}");
        }
        Ok(())
    }

    /// The empty local commitments tree, which every first transition and every fee uses, holds no record.
    #[test]
    fn test_empty_local_root_admits_no_proof() -> Result<()> {
        let rng = &mut TestRng::default();
        let empty_root = empty_local_commitments_root::<CurrentNetwork>()?;
        let mut local_commitments = LocalCommitments::<CurrentNetwork>::new();
        assert_eq!(local_commitments.root()?, empty_root);

        let commitment = Field::rand(rng);
        assert!(local_commitments.prove(&commitment).is_err());
        // The padding of the empty tree: the empty hash as the sibling at every level.
        let empty_hash = CurrentNetwork::hash_bhp512(
            &[vec![true], vec![false; 2 * Field::<CurrentNetwork>::size_in_bits()]].concat(),
        )?;
        let padding = LocalCommitmentsPath::<CurrentNetwork>::try_from((U64::new(0), vec![
            empty_hash;
            LOCAL_COMMITMENTS_DEPTH
                as usize
        ]))?;
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let assignment = InclusionV2Assignment::new_local(
            &padding,
            commitment,
            gamma,
            serial_number,
            Field::rand(rng),
            empty_root,
            true,
            0,
        )?;
        assert!(!synthesize(&assignment)?.1);
        Ok(())
    }

    /// A local spend cannot prove a record at a padding position of a partly filled local tree. The path of the last
    /// record is moved to the position after it, with that record's leaf hash as its sibling at level 0.
    #[test]
    fn test_local_padding_positions_admit_no_proof() -> Result<()> {
        let rng = &mut TestRng::default();
        for num_leaves in [1usize, 3, 5, 17] {
            let leaves = (0..num_leaves).map(|_| Field::<CurrentNetwork>::rand(rng).to_bits_le()).collect::<Vec<_>>();
            let tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
            let last = num_leaves - 1;
            let path = tree.prove(last, &leaves[last])?;
            let mut siblings = path.siblings().to_vec();
            siblings[0] = CurrentNetwork::hash_bhp1024(&[&[false], &leaves[last][..]].concat())?;
            let padding_path =
                LocalCommitmentsPath::<CurrentNetwork>::try_from((U64::new(*path.leaf_index() ^ 1), siblings))?;
            let commitment = Field::rand(rng);
            let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
            let assignment = InclusionV2Assignment::new_local(
                &padding_path,
                commitment,
                gamma,
                serial_number,
                Field::rand(rng),
                *tree.root(),
                true,
                0,
            )?
            .to_circuit_assignment::<AleoV0>()?;
            assert!(!is_satisfied(&assignment), "{num_leaves} leaves");
        }
        Ok(())
    }

    /// Every record output of the earlier transitions of an execution can be spent, from every position of the local
    /// commitments tree, against the local commitments root the verifier computes for the spending transition.
    #[test]
    fn test_local_spends() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitments_root = Field::<CurrentNetwork>::rand(rng);
        let upgrade_leaf_index = 7;
        // The number of record outputs of each earlier transition: trees of 1, 2 and 37 leaves.
        for num_outputs in [vec![1], vec![0, 2], vec![3, 0, 16, 2, 16]] {
            let earlier = num_outputs
                .iter()
                .map(|num_outputs| {
                    let outputs = (0..*num_outputs)
                        .map(|_| Output::Record(Field::rand(rng), Field::rand(rng), None, Some(Field::rand(rng))))
                        .collect();
                    sample_transition(vec![], outputs, rng)
                })
                .collect::<Vec<_>>();
            let commitments = earlier
                .iter()
                .flat_map(|transition| transition.outputs().iter().filter_map(|output| output.commitment().copied()))
                .collect::<Vec<_>>();
            let leaves = commitments.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
            let local = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
            let previous_root =
                *CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves[..leaves.len() - 1])?.root();

            for (index, commitment) in commitments.iter().enumerate() {
                let (gamma, serial_number) = sample_serial_number(*commitment, rng)?;
                let spend = sample_transition(vec![Input::Record(serial_number, Field::rand(rng))], vec![], rng);
                let transitions = earlier.iter().chain([&spend]).collect::<Vec<_>>();
                let verifier_inputs = Inclusion::prepare_verifier_inputs(
                    InclusionRoot::Commitments(commitments_root.into()),
                    InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) },
                    transitions.into_iter(),
                )?;
                let [verifier_inputs] = &verifier_inputs[..] else { bail!("Expected one record input") };
                assert_eq!(verifier_inputs[2], **local.root());

                let new_local = |local_commitments_root| {
                    InclusionV2Assignment::new_local(
                        &local.prove(index, &leaves[index])?,
                        *commitment,
                        gamma,
                        serial_number,
                        commitments_root,
                        local_commitments_root,
                        // A `token.aleo` transition has no upgrade check: the verifier takes the flag set and a zero
                        // threshold.
                        true,
                        0,
                    )
                };
                assert_eq!(synthesize(&new_local(*local.root())?)?, (verifier_inputs.clone(), true));
                // The local commitments root of another transition.
                assert!(!synthesize(&new_local(previous_root)?)?.1);
            }
        }
        Ok(())
    }

    /// Returns a `token.aleo/transfer` transition with the given inputs and outputs.
    fn sample_transition(
        inputs: Vec<Input<CurrentNetwork>>,
        outputs: Vec<Output<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Transition<CurrentNetwork> {
        Transition::new_unchecked(
            Field::<CurrentNetwork>::rand(rng).into(),
            ProgramID::from_str("token.aleo").unwrap(),
            Identifier::from_str("transfer").unwrap(),
            inputs,
            outputs,
            Group::rand(rng),
            Field::rand(rng),
            Field::rand(rng),
        )
    }

    /// The verifier rejects inputs for a record spent by `credits.aleo` without the upgrade leaf index, and needs it
    /// for no other input.
    #[test]
    fn test_upgrade_leaf_index_is_needed_only_for_credits_records() -> Result<()> {
        let rng = &mut TestRng::default();
        let root = Field::<CurrentNetwork>::rand(rng);
        let transition = |program: &str, input: Input<CurrentNetwork>, rng: &mut TestRng| {
            Transition::new_unchecked(
                Field::<CurrentNetwork>::rand(rng).into(),
                ProgramID::from_str(program).unwrap(),
                Identifier::from_str("transfer_private").unwrap(),
                vec![input],
                vec![],
                Group::rand(rng),
                Field::rand(rng),
                Field::rand(rng),
            )
        };
        let inputs = |transition: &Transition<CurrentNetwork>, upgrade_leaf_index| {
            Inclusion::prepare_verifier_inputs(
                InclusionRoot::Commitments(root.into()),
                InclusionVersion::V2 { upgrade_leaf_index },
                [transition].into_iter(),
            )
        };

        // A record spent by `credits.aleo` takes the upgrade leaf index as a public input.
        let credits_record = transition("credits.aleo", Input::Record(Field::rand(rng), Field::rand(rng)), rng);
        let error = inputs(&credits_record, None).unwrap_err();
        assert!(error.to_string().contains("needs the upgrade leaf index"), "{error}");
        let verifier_inputs = inputs(&credits_record, Some(3))?;
        assert_eq!(verifier_inputs.len(), 1);
        assert_eq!(verifier_inputs[0][5], *Field::<CurrentNetwork>::from_u32(3));

        // A `credits.aleo` transition without a record input, and a record of another program, do not need it.
        let credits_public = transition("credits.aleo", Input::Public(Field::rand(rng), None), rng);
        assert!(inputs(&credits_public, None)?.is_empty());
        let token_record = transition("token.aleo", Input::Record(Field::rand(rng), Field::rand(rng)), rng);
        let verifier_inputs = inputs(&token_record, None)?;
        assert_eq!(verifier_inputs.len(), 1);
        assert_eq!(verifier_inputs[0][5], *Field::<CurrentNetwork>::from_u32(0));
        Ok(())
    }

    /// The verifier inputs take the kind of root of their inclusion version. Inclusion V0 and V1 take a global state
    /// root. Inclusion V2 takes a record commitments root for a record input, and either kind of root without one.
    #[test]
    fn test_verifier_inputs_take_the_kind_of_root_of_the_inclusion_version() -> Result<()> {
        let rng = &mut TestRng::default();
        let root = Field::<CurrentNetwork>::rand(rng);
        let (state_root, commitments_root) =
            (InclusionRoot::State(root.into()), InclusionRoot::Commitments(root.into()));
        let public = sample_transition(vec![Input::Public(Field::rand(rng), None)], vec![], rng);
        let record = sample_transition(vec![Input::Record(Field::rand(rng), Field::rand(rng))], vec![], rng);
        // The record input of a later transition counts too.
        let nested = [public.clone(), record.clone()];
        for (transitions, spends_record) in [(&[public][..], false), (&[record][..], true), (&nested[..], true)] {
            let inputs = |inclusion_root, inclusion_version| {
                Inclusion::prepare_verifier_inputs(inclusion_root, inclusion_version, transitions.iter())
            };
            for inclusion_version in [InclusionVersion::V0, InclusionVersion::V1] {
                assert_eq!(inputs(state_root, inclusion_version)?.len(), usize::from(spends_record));
                let error = inputs(commitments_root, inclusion_version).unwrap_err();
                assert!(error.to_string().contains("do not take a record commitments root"), "{error}");
            }
            let inclusion_version = InclusionVersion::V2 { upgrade_leaf_index: Some(7) };
            assert_eq!(inputs(commitments_root, inclusion_version)?.len(), usize::from(spends_record));
            match spends_record {
                true => {
                    let error = inputs(state_root, inclusion_version).unwrap_err();
                    assert!(error.to_string().contains("does not take a global state root"), "{error}");
                }
                false => assert!(inputs(state_root, inclusion_version)?.is_empty()),
            }
        }
        Ok(())
    }

    /// The verifier rejects a zero root for an execution without record inputs. With a record input, it leaves a zero
    /// root to the proof. Inclusion V1 and V2 agree.
    #[test]
    fn test_zero_root() -> Result<()> {
        let rng = &mut TestRng::default();
        let public = sample_transition(vec![Input::Public(Field::rand(rng), None)], vec![], rng);
        let record = sample_transition(vec![Input::Record(Field::rand(rng), Field::rand(rng))], vec![], rng);
        let zero = Field::<CurrentNetwork>::zero();
        for (inclusion_version, zero_root, root_name) in [
            (InclusionVersion::V1, InclusionRoot::State(zero.into()), "global state root"),
            (
                InclusionVersion::V2 { upgrade_leaf_index: Some(7) },
                InclusionRoot::Commitments(zero.into()),
                "commitments root",
            ),
        ] {
            let inputs = |transition: &Transition<CurrentNetwork>| {
                Inclusion::prepare_verifier_inputs(zero_root, inclusion_version, [transition].into_iter())
            };
            let error = inputs(&public).unwrap_err();
            assert!(error.to_string().contains(root_name), "{error}");
            let verifier_inputs = inputs(&record)?;
            assert_eq!(verifier_inputs.len(), 1, "{inclusion_version:?}");
            assert!(verifier_inputs[0][1].is_zero(), "{inclusion_version:?}");
        }
        // Without a record input, inclusion V2 rejects a zero global state root too.
        let error = Inclusion::prepare_verifier_inputs(
            InclusionRoot::State(zero.into()),
            InclusionVersion::V2 { upgrade_leaf_index: Some(7) },
            [&public].into_iter(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("to *not* be zero"), "{error}");
        Ok(())
    }

    /// The prover rejects inclusion assignments of more than one version. The versions are compared before the root, so
    /// this is also the error if the first assignment proves against the root and the second takes the other kind.
    #[test]
    fn test_prover_rejects_mixed_inclusion_versions() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitment = Field::rand(rng);
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let state_path = sample_global_state_path::<CurrentNetwork>(Some(commitment), rng)?;
        let global_state_root = InclusionRoot::State(state_path.global_state_root());
        let local_state_root = Field::<CurrentNetwork>::rand(rng).into();
        let v0 = InclusionAssignmentWrapper::V0(InclusionV0Assignment::new(
            state_path.clone(),
            commitment,
            gamma,
            serial_number,
            local_state_root,
            true,
        ));
        let v1 = InclusionAssignmentWrapper::V1(InclusionAssignment::new(
            state_path,
            commitment,
            gamma,
            serial_number,
            true,
            0,
            local_state_root,
            true,
        ));
        let v2 = sample_v2_assignment(3, 1, true, rng)?;
        let commitments_root = InclusionRoot::Commitments(v2.commitments_root().into());
        let v2 = InclusionAssignmentWrapper::V2(v2);

        for (assignments, inclusion_root) in [
            ([v0, v1.clone()], global_state_root),
            ([v1.clone(), v2.clone()], global_state_root),
            ([v2, v1], commitments_root),
        ] {
            let error = crate::Trace::<CurrentNetwork>::prove_batch::<AleoV0, _>(
                "mixed_versions",
                snarkvm_algorithms::snark::varuna::VarunaVersion::V3,
                vec![],
                &[],
                &assignments,
                inclusion_root,
                rng,
            )
            .map(|_| ())
            .unwrap_err();
            assert!(error.to_string().contains("Inclusion version expected to be the same"), "{error}");
        }
        Ok(())
    }

    /// In an execution of a `credits.aleo` and a `token.aleo` transition, in either order, each record input takes the
    /// upgrade check and the local commitments root of its own transition. The first transition spends a global
    /// record, and the second the record output by the first. The circuit accepts each record with those inputs.
    #[test]
    fn test_mixed_credits_and_token_verifier_inputs() -> Result<()> {
        let rng = &mut TestRng::default();
        let upgrade_leaf_index = 7;
        let global_commitment = Field::rand(rng);
        let (global_path, root) = sample_commitments_path(global_commitment, u64::from(upgrade_leaf_index) + 2, rng)?;
        let (global_gamma, global_serial_number) = sample_serial_number(global_commitment, rng)?;
        let local_commitment = Field::rand(rng);
        let (local_gamma, local_serial_number) = sample_serial_number(local_commitment, rng)?;
        let local_leaf = local_commitment.to_bits_le();
        let local_tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(std::slice::from_ref(&local_leaf))?;
        let empty_root = empty_local_commitments_root::<CurrentNetwork>()?;
        assert_ne!(*local_tree.root(), empty_root);

        let transition = |(program, function): (&str, &str), serial_number, outputs, rng: &mut TestRng| {
            Transition::new_unchecked(
                Field::<CurrentNetwork>::rand(rng).into(),
                ProgramID::from_str(program).unwrap(),
                Identifier::from_str(function).unwrap(),
                vec![Input::Record(serial_number, Field::rand(rng))],
                outputs,
                Group::rand(rng),
                Field::rand(rng),
                Field::rand(rng),
            )
        };
        let (credits, token) = (("credits.aleo", "transfer_private"), ("token.aleo", "transfer"));
        for (first_function, second_function) in [(credits, token), (token, credits)] {
            let output = Output::Record(local_commitment, Field::rand(rng), None, Some(Field::rand(rng)));
            let first = transition(first_function, global_serial_number, vec![output], rng);
            let second = transition(second_function, local_serial_number, vec![], rng);
            let verifier_inputs = Inclusion::prepare_verifier_inputs(
                InclusionRoot::Commitments(root.into()),
                InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) },
                [&first, &second].into_iter(),
            )?;

            // A `credits.aleo` record takes the upgrade leaf index as its threshold, and a `token.aleo` record zero.
            let threshold = |function| if function == credits { upgrade_leaf_index } else { 0 };
            let (first_threshold, second_threshold) = (threshold(first_function), threshold(second_function));
            let row = |local_root: Field<CurrentNetwork>, serial_number: Field<CurrentNetwork>, threshold| {
                vec![
                    <CurrentNetwork as Environment>::Field::one(),
                    *root,
                    *local_root,
                    *serial_number,
                    <CurrentNetwork as Environment>::Field::one(),
                    *Field::<CurrentNetwork>::from_u32(threshold),
                ]
            };
            let expected = vec![
                row(empty_root, global_serial_number, first_threshold),
                row(*local_tree.root(), local_serial_number, second_threshold),
            ];
            assert_eq!(verifier_inputs, expected, "{first_function:?} then {second_function:?}");

            let global = InclusionV2Assignment::new_global(
                global_path.clone(),
                global_commitment,
                global_gamma,
                global_serial_number,
                root,
                empty_root,
                true,
                first_threshold,
            );
            assert_eq!(synthesize(&global)?, (expected[0].clone(), true));
            let local = InclusionV2Assignment::new_local(
                &local_tree.prove(0, &local_leaf)?,
                local_commitment,
                local_gamma,
                local_serial_number,
                root,
                *local_tree.root(),
                true,
                second_threshold,
            )?;
            assert_eq!(synthesize(&local)?, (expected[1].clone(), true));
        }
        Ok(())
    }

    /// The local commitments root of a transition is the root of a tree over the record outputs of the transitions
    /// before it, and the verifier uses it for each record input of that transition. The tree is appended to across
    /// transitions, and its roots are those of trees built from scratch.
    #[test]
    fn test_local_commitments_roots() -> Result<()> {
        let rng = &mut TestRng::default();
        // Record outputs, with and without a dynamic ID, and non-record outputs.
        let mut outputs = vec![];
        for (num_records, is_dynamic) in
            [(2, true), (0, false), (1, true), (0, false), (3, false), (16, true), (5, false)]
        {
            let mut transition_outputs = vec![Output::Constant(Field::from_u64(1), None)];
            for i in 0..num_records {
                transition_outputs.push(match is_dynamic && i % 2 == 0 {
                    false => Output::<CurrentNetwork>::Record(
                        Field::rand(rng),
                        Field::rand(rng),
                        None,
                        Some(Field::rand(rng)),
                    ),
                    true => Output::RecordWithDynamicID(
                        Field::rand(rng),
                        Field::rand(rng),
                        None,
                        Some(Field::rand(rng)),
                        Field::rand(rng),
                    ),
                });
            }
            outputs.push(transition_outputs);
        }
        let transitions = outputs
            .iter()
            .map(|outputs| {
                let inputs = vec![
                    Input::Record(Field::rand(rng), Field::rand(rng)),
                    Input::Record(Field::rand(rng), Field::rand(rng)),
                ];
                sample_transition(inputs, outputs.clone(), rng)
            })
            .collect::<Vec<_>>();
        let commitments =
            outputs.iter().flatten().filter_map(|output| output.commitment().copied()).collect::<Vec<_>>();
        assert_eq!(commitments.len(), 27);
        let root = |num_leaves: usize| -> Result<Field<CurrentNetwork>> {
            let leaves = commitments[..num_leaves].iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
            Ok(*CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?.root())
        };
        let expected = [root(0)?, root(2)?, root(2)?, root(3)?, root(3)?, root(6)?, root(22)?];
        assert_eq!(expected[0], empty_local_commitments_root::<CurrentNetwork>()?);

        let commitments_root = Field::<CurrentNetwork>::rand(rng);
        let verifier_inputs = Inclusion::prepare_verifier_inputs(
            InclusionRoot::Commitments(commitments_root.into()),
            InclusionVersion::V2 { upgrade_leaf_index: Some(7) },
            transitions.iter(),
        )?;
        assert_eq!(verifier_inputs.len(), 2 * transitions.len());
        for (inputs, expected) in verifier_inputs.chunks(2).zip_eq(expected) {
            for inputs in inputs {
                assert_eq!(inputs[1], *commitments_root);
                assert_eq!(inputs[2], *expected);
            }
        }
        Ok(())
    }

    /// Returns the number of groups of variables that differ between two satisfied assignments of the circuit, where
    /// two variables are in one group if a constraint binds both. With two groups or more, the values of one group
    /// can be exchanged between the assignments: every constraint then sees only values of one assignment, so the
    /// mixed assignment is satisfied too. A part of the circuit is then not bound to the rest.
    ///
    /// A constraint `A * B = C` does not bind a variable whose terms cancel. If no variable of `A` differs, the
    /// constraint is `a * B - C = 0` for the value `a` of `A`: it is linear in the variables that differ, and a
    /// variable with the coefficient zero has no effect on it. The same holds for `B`. The last selection of the walk
    /// is such a constraint: with `is_global` set, the node of the local tree cancels in it.
    fn num_independent_parts(
        first: &InclusionV2Assignment<CurrentNetwork>,
        second: &InclusionV2Assignment<CurrentNetwork>,
    ) -> Result<usize> {
        let (cs, public, private) = constraint_system(&first.to_circuit_assignment::<AleoV0>()?)?;
        let (_, other_public, other_private) = constraint_system(&second.to_circuit_assignment::<AleoV0>()?)?;
        ensure!(cs.is_satisfied(&public, &private) && cs.is_satisfied(&other_public, &other_private));

        let differs = public
            .iter()
            .chain(&private)
            .zip_eq(other_public.iter().chain(&other_private))
            .map(|(value, other)| value != other)
            .collect::<Vec<_>>();
        let position = |index: &Index| match index {
            Index::Public(i) => *i,
            Index::Private(i) => public.len() + *i,
        };
        fn find(parents: &mut [usize], mut i: usize) -> usize {
            while parents[i] != i {
                parents[i] = parents[parents[i]];
                i = parents[i];
            }
            i
        }
        let mut parents = (0..differs.len()).collect::<Vec<_>>();
        for ((a, b), c) in cs.a.iter().zip_eq(&cs.b).zip_eq(&cs.c) {
            let is_fixed = |row: &[(F, Index)]| row.iter().all(|(_, index)| !differs[position(index)]);
            // The factors of the terms of `A` and of `B`, if the constraint is linear in the variables that differ.
            let factors = match (is_fixed(a), is_fixed(b)) {
                (true, _) => Some((F::zero(), evaluate(a, &public, &private))),
                (_, true) => Some((evaluate(b, &public, &private), F::zero())),
                _ => None,
            };
            let coefficient = |row: &[(F, Index)], i: usize| {
                row.iter().filter(|(_, index)| position(index) == i).fold(F::zero(), |sum, (k, _)| sum + *k)
            };
            let cancels = |i: usize| {
                factors.is_some_and(|(of_a, of_b)| {
                    coefficient(a, i) * of_a + coefficient(b, i) * of_b == coefficient(c, i)
                })
            };
            let mut variables =
                a.iter().chain(b).chain(c).map(|(_, index)| position(index)).filter(|i| differs[*i] && !cancels(*i));
            if let Some(first) = variables.next() {
                for variable in variables {
                    let (x, y) = (find(&mut parents, first), find(&mut parents, variable));
                    parents[x] = y;
                }
            }
        }
        Ok((0..differs.len()).filter(|i| differs[*i] && find(&mut parents, *i) == *i).count())
    }

    /// Returns two global assignments that differ in `is_global` alone, and both are satisfied: the roots are the
    /// nodes of one path after all levels, and after `LOCAL_COMMITMENTS_DEPTH` levels.
    fn sample_global_and_local(
        rng: &mut TestRng,
    ) -> Result<(InclusionV2Assignment<CurrentNetwork>, InclusionV2Assignment<CurrentNetwork>)> {
        let leaves = (0..6).map(|_| Field::<CurrentNetwork>::rand(rng).to_bits_le()).collect::<Vec<_>>();
        let commitment = Field::from_bits_le(&leaves[5])?;
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let local_tree = CurrentNetwork::merkle_tree_bhp::<LOCAL_COMMITMENTS_DEPTH>(&leaves)?;
        let local_path = local_tree.prove(5, &leaves[5])?;
        let path = assignment_v2::pad_local_commitments_path(&local_path)?;
        let mut root = *local_tree.root();
        for sibling in &path.siblings()[LOCAL_COMMITMENTS_DEPTH as usize..] {
            root = CurrentNetwork::hash_bhp512(&[vec![true], root.to_bits_le(), sibling.to_bits_le()].concat())?;
        }
        let local_root = *local_tree.root();
        Ok((
            InclusionV2Assignment::new_global(path, commitment, gamma, serial_number, root, local_root, true, 0),
            InclusionV2Assignment::new_local(&local_path, commitment, gamma, serial_number, root, local_root, true, 0)?,
        ))
    }

    /// The circuit is one connected statement: no part of a proof can be taken from a proof for another commitment,
    /// for another leaf index, or for the other tree.
    #[test]
    fn test_inclusion_v2_has_no_detached_part() -> Result<()> {
        let rng = &mut TestRng::default();
        let gamma = Group::rand(rng);
        let siblings = (0..COMMITMENTS_DEPTH).map(|_| Field::rand(rng)).collect::<Vec<_>>();
        let sample = |commitment: Field<CurrentNetwork>, leaf_index: u64| -> Result<_> {
            let mut root = CurrentNetwork::hash_bhp1024(&[&[false], &commitment.to_bits_le()[..]].concat())?;
            for (level, sibling) in siblings.iter().enumerate() {
                let (left, right) = if (leaf_index >> level) & 1 == 0 { (root, *sibling) } else { (*sibling, root) };
                root = CurrentNetwork::hash_bhp512(&[vec![true], left.to_bits_le(), right.to_bits_le()].concat())?;
            }
            Ok(InclusionV2Assignment::new_global(
                CommitmentsPath::<CurrentNetwork>::try_from((U64::new(leaf_index), siblings.clone()))?,
                commitment,
                gamma,
                Record::<CurrentNetwork, Plaintext<CurrentNetwork>>::serial_number_from_gamma(&gamma, commitment)?,
                root,
                Field::zero(),
                true,
                7,
            ))
        };
        let (commitment, other_commitment) = (Field::rand(rng), Field::rand(rng));
        // The two leaf indexes put the node on each side at each level.
        for leaf_index in [0x0155_5555_5555, 0x02aa_aaaa_aaaa] {
            let expected = sample(commitment, leaf_index)?;
            let other = sample(other_commitment, leaf_index)?;
            assert_eq!(num_independent_parts(&expected, &other)?, 1, "commitment at {leaf_index:#x}");
            let other = sample(commitment, leaf_index ^ (1 << 41))?;
            assert_eq!(num_independent_parts(&expected, &other)?, 1, "leaf index {leaf_index:#x}");
        }
        let (global, local) = sample_global_and_local(rng)?;
        assert_eq!(num_independent_parts(&global, &local)?, 1, "is_global");
        Ok(())
    }

    /// Returns `true` if one constraint on the variable `index` alone, and the constant one, admits only 0 and 1.
    fn is_enforced_boolean(cs: &ConstraintSystem<F>, index: Index) -> bool {
        cs.a.iter().zip_eq(&cs.b).zip_eq(&cs.c).any(|((a, b), c)| {
            let mut indexes = a.iter().chain(b).chain(c).map(|(_, index)| *index);
            if !indexes.all(|i| i == index || i == Index::Public(0)) {
                return false;
            }
            let accepts = |value: F| {
                let evaluate = |row: &[(F, Index)]| {
                    row.iter().fold(F::zero(), |sum, (coefficient, i)| {
                        sum + *coefficient * if *i == index { value } else { F::one() }
                    })
                };
                evaluate(a) * evaluate(b) == evaluate(c)
            };
            // A constraint `A * B = C` in one variable is of degree two, so it admits no third value.
            accepts(F::zero()) && accepts(F::one()) && !accepts(F::from(2u64))
        })
    }

    /// The circuit enforces that the injected Booleans are 0 or 1. With another value of `is_global`, the two
    /// ternaries of the walk give a root and a node that a prover can make equal for any commitment.
    #[test]
    fn test_inclusion_v2_injected_booleans() -> Result<()> {
        let rng = &mut TestRng::default();
        let (global, local) = sample_global_and_local(rng)?;
        let (cs, _, private) = constraint_system(&global.to_circuit_assignment::<AleoV0>()?)?;
        let (_, _, other_private) = constraint_system(&local.to_circuit_assignment::<AleoV0>()?)?;
        // The leaf index bits are the first 64 private variables.
        for bit in 0..64 {
            assert!(is_enforced_boolean(&cs, Index::Private(bit)), "leaf index bit {bit}");
        }
        // The first variable that differs between the two assignments is `is_global`, so `position` finds one.
        let is_global = private.iter().zip_eq(&other_private).position(|(value, other)| value != other).unwrap();
        assert!(private[is_global].is_one() && other_private[is_global].is_zero());
        assert!(is_enforced_boolean(&cs, Index::Private(is_global)), "is_global");
        // `Public(0)` is the constant one, so `Public(4)` is the fourth input: `is_record_leaf_index_reached`.
        assert!(is_enforced_boolean(&cs, Index::Public(4)), "is_record_leaf_index_reached");
        Ok(())
    }

    /// The circuit does not accept `upgrade_leaf_index + 2^k`, for `k >= 32`, as its last public input: no single bit
    /// of a satisfied assignment absorbs it.
    #[test]
    fn test_inclusion_v2_upgrade_leaf_index_is_u32() -> Result<()> {
        let rng = &mut TestRng::default();
        let (assignment, _) = sample_global_v2("credits.aleo", "transfer_private", 9, 5, rng)?;
        let (cs, mut public, mut private) = constraint_system(&assignment)?;
        assert!(cs.is_satisfied(&public, &private));
        // The modulus minus one has 47 zero low bits. At these positions, a decomposition into all bits of the field,
        // with its check against the modulus, absorbs `2^k` in one bit. At a higher position the bit also changes the
        // witnesses of that check, and a search over single bits shows nothing.
        for k in 32..47 {
            let delta = F::from(1u64 << k);
            public[5] += delta;
            let unsatisfied = |public: &[F], private: &[F]| {
                cs.a.iter()
                    .zip_eq(&cs.b)
                    .zip_eq(&cs.c)
                    .filter(|((a, b), c)| {
                        evaluate(a, public, private) * evaluate(b, public, private) != evaluate(c, public, private)
                    })
                    .map(|((a, b), c)| [&a[..], &b[..], &c[..]].concat())
                    .collect::<Vec<_>>()
            };
            let rows = unsatisfied(&public, &private);
            assert!(!rows.is_empty(), "bit {k}");
            // Only a clear bit of weight `2^k` can absorb the change.
            for (coefficient, index) in &rows[0] {
                let Index::Private(i) = index else { continue };
                if private[*i].is_zero() && (*coefficient == delta || *coefficient == -delta) {
                    private[*i] = F::one();
                    assert!(!unsatisfied(&public, &private).is_empty(), "bit {k}");
                    private[*i] = F::zero();
                }
            }
            public[5] -= delta;
        }
        Ok(())
    }

    /// The prover rejects a zero record commitments root, in `prepare_v2` and in `Trace::prove_batch`.
    #[test]
    fn test_prover_rejects_zero_root() -> Result<()> {
        let rng = &mut TestRng::default();
        let transition = sample_transition(vec![Input::Public(Field::rand(rng), None)], vec![], rng);
        let mut inclusion = Inclusion::<CurrentNetwork>::new();
        inclusion.insert_transition(&[InputID::Public(Field::rand(rng))], &transition)?;
        let query = |root: Field<CurrentNetwork>| {
            snarkvm_ledger_query::StaticQuery::<CurrentNetwork>::new(0, Default::default(), HashMap::new())
                .with_commitments(root.into(), HashMap::new(), 0)
        };
        assert!(inclusion.prepare_v2(std::slice::from_ref(&transition), &query(Field::rand(rng))).is_ok());
        let error = inclusion.prepare_v2(&[transition], &query(Field::zero())).unwrap_err();
        assert!(error.to_string().contains("commitments root to *not* be zero"), "{error}");

        let error = crate::Trace::<CurrentNetwork>::prove_batch::<AleoV0, _>(
            "zero_root",
            snarkvm_algorithms::snark::varuna::VarunaVersion::V3,
            vec![],
            &[],
            &[],
            InclusionRoot::default(),
            rng,
        )
        .unwrap_err();
        assert!(error.to_string().contains("to *not* be zero"), "{error}");
        Ok(())
    }

    /// The prover rejects an inclusion V2 assignment whose commitments root is not the root that the proof carries,
    /// and a root of the wrong kind with the field element of the assignment: a global state root for inclusion V2,
    /// and a record commitments root for inclusion V0 and V1.
    #[test]
    fn test_prover_rejects_another_root_and_the_wrong_kind_of_root() -> Result<()> {
        let rng = &mut TestRng::default();
        let prove = |assignment: InclusionAssignmentWrapper<CurrentNetwork>, inclusion_root, rng: &mut TestRng| {
            crate::Trace::<CurrentNetwork>::prove_batch::<AleoV0, _>(
                "another_root",
                snarkvm_algorithms::snark::varuna::VarunaVersion::V3,
                vec![],
                &[],
                &[assignment],
                inclusion_root,
                rng,
            )
            .map(|_| ())
        };
        let same_root = "to be the same across iterations";

        let v2 = sample_v2_assignment(3, 1, true, rng)?;
        let root = v2.commitments_root();
        let v2 = InclusionAssignmentWrapper::V2(v2);
        let other_root = InclusionRoot::Commitments(Field::<CurrentNetwork>::rand(rng).into());
        for wrong_root in [other_root, InclusionRoot::State(root.into())] {
            let error = prove(v2.clone(), wrong_root, rng).unwrap_err();
            assert!(error.to_string().contains(same_root), "{wrong_root:?}: {error}");
        }

        let commitment = Field::rand(rng);
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let state_path: StatePath<CurrentNetwork> = sample_global_state_path(Some(commitment), rng)?;
        let root = *state_path.global_state_root();
        let local_state_root = Field::<CurrentNetwork>::rand(rng).into();
        let v0 = InclusionAssignmentWrapper::V0(InclusionV0Assignment::new(
            state_path.clone(),
            commitment,
            gamma,
            serial_number,
            local_state_root,
            true,
        ));
        let v1 = InclusionAssignmentWrapper::V1(InclusionAssignment::new(
            state_path,
            commitment,
            gamma,
            serial_number,
            true,
            0,
            local_state_root,
            true,
        ));
        let other_root = InclusionRoot::State(Field::<CurrentNetwork>::rand(rng).into());
        for assignment in [v0, v1] {
            for wrong_root in [other_root, InclusionRoot::Commitments(root.into())] {
                let error = prove(assignment.clone(), wrong_root, rng).unwrap_err();
                assert!(error.to_string().contains(same_root), "{wrong_root:?}: {error}");
            }
        }
        Ok(())
    }

    /// Returns the constraint system of `decompose` on a public `value`, and its public and private values. The first
    /// 253 private variables are the bits.
    fn decomposition(
        value: Field<CurrentNetwork>,
        decompose: impl Fn(&circuit::Field<AleoV0>) -> Vec<circuit::Boolean<AleoV0>>,
    ) -> Result<(ConstraintSystem<F>, Vec<F>, Vec<F>)> {
        use circuit::{Environment as _, Inject};
        let assignment = AleoV0::with_fresh_circuit(|| {
            let _ = decompose(&circuit::Field::<AleoV0>::new(circuit::Mode::Public, value));
            AleoV0::eject_assignment_and_reset()
        });
        let system = constraint_system(&assignment)?;
        assert!(system.0.is_satisfied(&system.1, &system.2));
        Ok(system)
    }

    /// Returns the bits of the integer `1 + p`, for the field modulus `p`: the second representation of one.
    fn second_bits_of_one() -> Vec<F> {
        use snarkvm_utilities::BigInteger;
        let mut sum = Field::<CurrentNetwork>::one().to_bigint();
        assert!(!sum.add_nocarry(&F::modulus()));
        let bits = sum.to_bits_le();
        assert!(bits[253..].iter().all(|bit| !bit));
        bits[..253].iter().map(|bit| F::from(*bit as u64)).collect()
    }

    /// The constraints that `to_non_unique_bits_le` itself adds bind its bits: they reject a flipped bit, and values
    /// that are not Booleans but have the same weighted sum. They accept the bits of `value + modulus`.
    #[test]
    fn test_to_non_unique_bits_le_binds_its_bits() -> Result<()> {
        let rng = &mut TestRng::default();
        let (cs, public, private) = decomposition(Field::rand(rng), |field| field.to_non_unique_bits_le())?;
        for i in 0..private.len() {
            // A flipped bit.
            let mut wrong = private.clone();
            wrong[i] = F::one() - wrong[i];
            assert!(!cs.is_satisfied(&public, &wrong), "bit {i}");
            // Two units of bit `i` in place of one unit of bit `i + 1`.
            if i + 1 < private.len() {
                let mut wrong = private.clone();
                wrong[i] += F::from(2u64);
                wrong[i + 1] -= F::one();
                assert!(!cs.is_satisfied(&public, &wrong), "bit {i}");
            }
        }
        let (cs, public, _) = decomposition(Field::one(), |field| field.to_non_unique_bits_le())?;
        assert!(cs.is_satisfied(&public, &second_bits_of_one()));
        Ok(())
    }

    /// The constraints that `to_bits_le` itself adds reject the bits of `value + modulus`.
    #[test]
    fn test_to_bits_le_rejects_the_second_representation() -> Result<()> {
        let (cs, public, mut private) = decomposition(Field::one(), |field| field.to_bits_le())?;
        private[..253].copy_from_slice(&second_bits_of_one());
        assert!(!cs.is_satisfied(&public, &private));
        Ok(())
    }

    /// A query that answers with `num_paths` copies of `path`, whatever it is asked for.
    struct FixedPathsQuery {
        root: Field<CurrentNetwork>,
        path: CommitmentsPath<CurrentNetwork>,
        num_paths: usize,
    }

    #[cfg_attr(feature = "async", async_trait::async_trait(?Send))]
    impl QueryTrait<CurrentNetwork> for FixedPathsQuery {
        fn current_state_root(&self) -> Result<<CurrentNetwork as Network>::StateRoot> {
            bail!("Unused")
        }

        #[cfg(feature = "async")]
        async fn current_state_root_async(&self) -> Result<<CurrentNetwork as Network>::StateRoot> {
            bail!("Unused")
        }

        fn get_state_path_for_commitment(&self, _: &Field<CurrentNetwork>) -> Result<StatePath<CurrentNetwork>> {
            bail!("Unused")
        }

        #[cfg(feature = "async")]
        async fn get_state_path_for_commitment_async(
            &self,
            _: &Field<CurrentNetwork>,
        ) -> Result<StatePath<CurrentNetwork>> {
            bail!("Unused")
        }

        fn get_state_paths_for_commitments(
            &self,
            _: &[Field<CurrentNetwork>],
        ) -> Result<Vec<StatePath<CurrentNetwork>>> {
            bail!("Unused")
        }

        #[cfg(feature = "async")]
        async fn get_state_paths_for_commitments_async(
            &self,
            _: &[Field<CurrentNetwork>],
        ) -> Result<Vec<StatePath<CurrentNetwork>>> {
            bail!("Unused")
        }

        fn current_block_height(&self) -> Result<u32> {
            bail!("Unused")
        }

        #[cfg(feature = "async")]
        async fn current_block_height_async(&self) -> Result<u32> {
            bail!("Unused")
        }

        fn get_commitment_paths(
            &self,
            _: &[Field<CurrentNetwork>],
        ) -> Result<(CommitmentsRoot<CurrentNetwork>, Vec<CommitmentsPath<CurrentNetwork>>)> {
            Ok((self.root.into(), vec![self.path.clone(); self.num_paths]))
        }
    }

    /// The prover rejects a query that answers with more or fewer paths than the commitments it asked for.
    #[test]
    fn test_prover_rejects_a_wrong_number_of_paths() -> Result<()> {
        let rng = &mut TestRng::default();
        let commitment = Field::rand(rng);
        let (gamma, serial_number) = sample_serial_number(commitment, rng)?;
        let (path, root) = sample_commitments_path(commitment, 9, rng)?;
        let transition = sample_transition(vec![Input::Record(serial_number, Field::rand(rng))], vec![], rng);
        let mut inclusion = Inclusion::<CurrentNetwork>::new();
        let input_id = InputID::Record(commitment, gamma, Field::rand(rng), serial_number, Field::rand(rng));
        inclusion.insert_transition(&[input_id], &transition)?;
        for num_paths in 0..3 {
            let query = FixedPathsQuery { root, path: path.clone(), num_paths };
            let is_ok = inclusion.prepare_v2(std::slice::from_ref(&transition), &query).is_ok();
            assert_eq!(is_ok, num_paths == 1, "{num_paths} paths");
        }
        Ok(())
    }

    /// The verifier rejects a zero root of an execution or a fee that spends a record, before it looks at the proof.
    #[test]
    fn test_verifier_rejects_zero_root_with_records() -> Result<()> {
        use snarkvm_algorithms::snark::varuna::VarunaVersion;
        use snarkvm_ledger_block::{Execution, Fee, FeeAuthorization};

        let rng = &mut TestRng::default();
        let inclusion_version = InclusionVersion::V2 { upgrade_leaf_index: Some(7) };
        let zero_root = InclusionRoot::default();
        let transition = sample_transition(vec![Input::Record(Field::rand(rng), Field::rand(rng))], vec![], rng);

        let execution = Execution::from([transition.clone()].into_iter(), zero_root, None)?;
        let error = crate::Trace::<CurrentNetwork>::verify_execution_proof(
            "zero_root",
            VarunaVersion::V3,
            inclusion_version,
            vec![],
            &execution,
        )
        .unwrap_err();
        assert!(error.to_string().contains("in the execution to *not* be zero"), "{error}");

        let fee = Fee::from_unchecked(transition, zero_root, FeeAuthorization::None);
        let verifying_key =
            snarkvm_synthesizer_snark::VerifyingKey::new(CurrentNetwork::inclusion_v2_verifying_key().clone(), 0);
        let error = crate::Trace::<CurrentNetwork>::verify_fee_proof(
            VarunaVersion::V3,
            inclusion_version,
            (verifying_key, vec![]),
            &fee,
        )
        .unwrap_err();
        assert!(error.to_string().contains("in the fee to *not* be zero"), "{error}");
        Ok(())
    }
}
