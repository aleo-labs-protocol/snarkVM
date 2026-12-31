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

mod call_metrics;
pub use call_metrics::*;

mod inclusion;
pub use inclusion::*;

mod translation;
pub use translation::*;

use circuit::{Assignment, SynthesisMode};
use console::{
    network::prelude::*,
    program::{InputID, Locator, Request},
};
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_ledger_block::{Execution, Fee, FeeAuthorization, InclusionRoot, Transition};
use snarkvm_ledger_query::QueryTrait;
use snarkvm_synthesizer_snark::{Proof, ProvingKey, VerifyingKey};

use std::{collections::HashMap, sync::OnceLock};

use crate::Authorization;

#[derive(Clone, Debug, Default)]
pub struct Trace<N: Network> {
    /// The list of transitions.
    transitions: Vec<Transition<N>>,
    /// A map of locators to (proving key, assignments) pairs.
    transition_tasks: HashMap<Locator<N>, (ProvingKey<N>, Vec<Assignment<N::Field>>)>,
    /// A tracker for all inclusion tasks.
    inclusion_tasks: Inclusion<N>,
    /// A tracker for all translation tasks.
    translation_tasks: Translation<N>,
    /// A list of call metrics.
    call_metrics: Vec<CallMetrics<N>>,
    /// A map of transition IDs to child transition IDs.
    call_graph: HashMap<N::TransitionID, Vec<N::TransitionID>>,

    /// A tracker for the inclusion assignments.
    inclusion_assignments: OnceLock<Vec<InclusionAssignmentWrapper<N>>>,
    /// A tracker for the translation assignments, each paired with its translation index.
    translation_assignments: OnceLock<Vec<(ProvingKey<N>, Vec<(TranslationAssignment<N>, u16)>)>>,
    /// The inclusion root: the global state root for V0 and V1, or the record commitments root for V2.
    inclusion_root: OnceLock<InclusionRoot<N>>,
}

impl<N: Network> Trace<N> {
    /// Initializes a new trace.
    pub fn new() -> Self {
        Self {
            transitions: Vec::new(),
            transition_tasks: HashMap::new(),
            inclusion_tasks: Inclusion::new(),
            translation_tasks: Translation::new(),
            call_metrics: Vec::new(),
            call_graph: HashMap::new(),
            inclusion_assignments: OnceLock::new(),
            translation_assignments: OnceLock::new(),
            inclusion_root: OnceLock::new(),
        }
    }

    /// Returns the list of transitions.
    pub fn transitions(&self) -> &[Transition<N>] {
        &self.transitions
    }

    /// Returns the transition proving tasks (proving key + assignments), keyed by locator.
    pub fn transition_tasks(&self) -> &HashMap<Locator<N>, (ProvingKey<N>, Vec<Assignment<N::Field>>)> {
        &self.transition_tasks
    }

    /// Returns the call metrics.
    pub fn call_metrics(&self) -> &[CallMetrics<N>] {
        &self.call_metrics
    }

    /// Returns the call graph.
    pub fn call_graph(&self) -> &HashMap<N::TransitionID, Vec<N::TransitionID>> {
        &self.call_graph
    }
}

impl<N: Network> Trace<N> {
    /// Inserts the transition into the trace.
    pub(crate) fn insert_transition(
        &mut self,
        input_ids: &[InputID<N>],
        transition: &Transition<N>,
        (proving_key, assignment): (ProvingKey<N>, Assignment<N::Field>),
        translations: Vec<(TranslationAssignment<N>, ProvingKey<N>)>,
        metrics: CallMetrics<N>,
    ) -> Result<()> {
        // Ensure the inclusion assignments and inclusion root have not been set.
        ensure!(self.inclusion_assignments.get().is_none());
        ensure!(self.translation_assignments.get().is_none());
        ensure!(self.inclusion_root.get().is_none());

        // Insert the transition into the inclusion and, if applicable, translation tasks.
        self.inclusion_tasks.insert_transition(input_ids, transition)?;
        if !translations.is_empty() {
            self.translation_tasks.insert_transition(*transition.id(), translations)?;
        }

        // Construct the locator.
        let locator = Locator::new(*transition.program_id(), *transition.function_name());
        // Insert the assignment (and proving key if the entry does not exist), for the specified locator.
        self.transition_tasks.entry(locator).or_insert((proving_key, vec![])).1.push(assignment);
        // Insert the transition into the list.
        self.transitions.push(transition.clone());
        // Insert the call metrics into the list.
        self.call_metrics.push(metrics);

        Ok(())
    }
}

impl<N: Network> Trace<N> {
    /// Returns `true` if the trace is for a fee transition.
    pub fn is_fee(&self) -> bool {
        self.is_fee_private() || self.is_fee_public()
    }

    /// Returns `true` if the trace is for a private fee transition.
    pub fn is_fee_private(&self) -> bool {
        // If there is 1 transition, check if the transition is a fee transition.
        self.transitions.len() == 1 && self.transitions[0].is_fee_private()
    }

    /// Returns `true` if the trace is for a public fee transition.
    pub fn is_fee_public(&self) -> bool {
        // If there is 1 transition, check if the transition is a fee transition.
        self.transitions.len() == 1 && self.transitions[0].is_fee_public()
    }

    /// Returns `true` if the trace is for an upgrade transition.
    pub fn is_upgrade(&self) -> bool {
        // If there is 1 transition, check if the transition is an upgrade transition.
        self.transitions.len() == 1 && self.transitions[0].is_upgrade()
    }
}

impl<N: Network> Trace<N> {
    /// Constructs the call graph.
    pub fn construct_call_graph(&mut self, process: &crate::Process<N>) -> Result<()> {
        let mut execution_stacks = indexmap::IndexMap::new();
        for transition in &self.transitions {
            execution_stacks.insert(*transition.program_id(), process.get_stack(transition.program_id())?);
        }
        self.call_graph = crate::Process::construct_call_graph(self.transitions.iter(), &execution_stacks)?;
        Ok(())
    }
}

impl<N: Network> Trace<N> {
    /// Prepares the inclusion assignments, translation assignments, and root for the current transition(s), for the
    /// block after the latest block of `query`.
    ///
    /// [`InclusionVersion::is_v2_for_next_block`] selects the inclusion version. V2 proves against the record
    /// commitments root of `query`, and V0 and V1 prove against its global state root.
    pub fn prepare(&mut self, query: &dyn QueryTrait<N>) -> Result<()> {
        // Compute the inclusion and translation assignments.
        let current_block_height = query.current_block_height()?;
        let (inclusion_assignments, root) = match InclusionVersion::is_v2_for_next_block::<N>(current_block_height)? {
            true => self.inclusion_tasks.prepare_v2(&self.transitions, query)?,
            false => self.inclusion_tasks.prepare(&self.transitions, query, current_block_height)?,
        };
        let translation_assignments = self.translation_tasks.prepare(&self.transitions, &self.call_graph)?;
        self.set_prepared(inclusion_assignments, translation_assignments, root)
    }

    /// Prepares the inclusion assignments, translation assignments, and root for the current transition(s), for the
    /// block after the latest block of `query`.
    ///
    /// [`InclusionVersion::is_v2_for_next_block`] selects the inclusion version. V2 proves against the record
    /// commitments root of `query`, and V0 and V1 prove against its global state root.
    #[cfg(feature = "async")]
    pub async fn prepare_async(&mut self, query: &dyn QueryTrait<N>) -> Result<()> {
        // Compute the inclusion and translation assignments.
        let current_block_height = query.current_block_height_async().await?;
        let (inclusion_assignments, root) = match InclusionVersion::is_v2_for_next_block::<N>(current_block_height)? {
            true => self.inclusion_tasks.prepare_v2_async(&self.transitions, query).await?,
            false => self.inclusion_tasks.prepare_async(&self.transitions, query, current_block_height).await?,
        };
        let translation_assignments = self.translation_tasks.prepare_async(&self.transitions, &self.call_graph).await?;
        self.set_prepared(inclusion_assignments, translation_assignments, root)
    }

    /// Prepares the inclusion V2 assignments, translation assignments, and record commitments root for the current
    /// transition(s). The root is an `InclusionRoot::Commitments`, also without a record input.
    pub fn prepare_v2(&mut self, query: &dyn QueryTrait<N>) -> Result<()> {
        // Compute the inclusion and translation assignments.
        let (inclusion_assignments, commitments_root) = self.inclusion_tasks.prepare_v2(&self.transitions, query)?;
        let translation_assignments = self.translation_tasks.prepare(&self.transitions, &self.call_graph)?;
        self.set_prepared(inclusion_assignments, translation_assignments, commitments_root)
    }

    /// Prepares the inclusion V2 assignments, translation assignments, and record commitments root for the current
    /// transition(s). The root is an `InclusionRoot::Commitments`, also without a record input.
    #[cfg(feature = "async")]
    pub async fn prepare_v2_async(&mut self, query: &dyn QueryTrait<N>) -> Result<()> {
        // Compute the inclusion and translation assignments.
        let (inclusion_assignments, commitments_root) =
            self.inclusion_tasks.prepare_v2_async(&self.transitions, query).await?;
        let translation_assignments = self.translation_tasks.prepare_async(&self.transitions, &self.call_graph).await?;
        self.set_prepared(inclusion_assignments, translation_assignments, commitments_root)
    }

    /// Stores the inclusion assignments, translation assignments, and inclusion root.
    fn set_prepared(
        &mut self,
        inclusion_assignments: Vec<InclusionAssignmentWrapper<N>>,
        translation_assignments: Vec<(ProvingKey<N>, Vec<(TranslationAssignment<N>, u16)>)>,
        inclusion_root: InclusionRoot<N>,
    ) -> Result<()> {
        self.inclusion_assignments
            .set(inclusion_assignments)
            .map_err(|_| anyhow!("Failed to set inclusion assignments"))?;
        self.translation_assignments
            .set(translation_assignments)
            .map_err(|_| anyhow!("Failed to set translation assignments"))?;
        self.inclusion_root.set(inclusion_root).map_err(|_| anyhow!("Failed to set global state root"))?;
        Ok(())
    }

    /// Returns a new execution with a proof, for the current inclusion assignments and inclusion root.
    pub fn prove_execution<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        locator: &str,
        varuna_version: VarunaVersion,
        rng: &mut R,
    ) -> Result<Execution<N>> {
        // Ensure this is not a fee.
        ensure!(!self.is_fee(), "The trace cannot call 'prove_execution' for a fee type");
        // Ensure there are no fee transitions.
        ensure!(
            self.transitions.iter().all(|transition| !(transition.is_fee_private() || transition.is_fee_public())),
            "The trace cannot prove execution for a fee, call 'prove_fee' instead"
        );
        // Retrieve the inclusion assignments.
        let inclusion_assignments =
            self.inclusion_assignments.get().ok_or_else(|| anyhow!("Inclusion assignments have not been set"))?;
        // Retrieve the inclusion root.
        let inclusion_root = self.inclusion_root.get().ok_or_else(|| anyhow!("Global state root has not been set"))?;
        // Retrieve the translation assignments.
        let translation_assignments =
            self.translation_assignments.get().ok_or_else(|| anyhow!("Translation assignments have not been set"))?;
        // Construct the proving tasks with enough capacity for the transition, translation, and inclusion tasks.
        let mut proving_tasks = Vec::with_capacity(self.transition_tasks.len() + translation_assignments.len() + 1);
        proving_tasks.extend(self.transition_tasks.values().cloned());

        // Compute the proof.
        let (inclusion_root, proof) = Self::prove_batch::<A, R>(
            locator,
            varuna_version,
            proving_tasks,
            translation_assignments,
            inclusion_assignments,
            *inclusion_root,
            rng,
        )?;
        // Return the execution.
        Execution::from(self.transitions.iter().cloned(), inclusion_root, Some(proof))
    }

    /// Returns a new fee with a proof, for the current inclusion assignment and inclusion root.
    pub fn prove_fee<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        &self,
        varuna_version: VarunaVersion,
        rng: &mut R,
    ) -> Result<Fee<N>> {
        // Ensure this is a fee.
        let is_fee_public = self.is_fee_public();
        let is_fee_private = self.is_fee_private();
        ensure!(is_fee_public || is_fee_private, "The trace cannot call 'prove_fee' for an execution type");
        // Retrieve the inclusion assignments.
        let inclusion_assignments =
            self.inclusion_assignments.get().ok_or_else(|| anyhow!("Inclusion assignments have not been set"))?;
        // Ensure the correct number of inclusion assignments are provided.
        match is_fee_public {
            true => ensure!(inclusion_assignments.is_empty(), "Expected 0 inclusion assignments for proving the fee"),
            false => ensure!(inclusion_assignments.len() == 1, "Expected 1 inclusion assignment for proving the fee"),
        }
        // Retrieve the inclusion root.
        let inclusion_root = self.inclusion_root.get().ok_or_else(|| anyhow!("Global state root has not been set"))?;
        // Retrieve the fee transition.
        let fee_transition = &self.transitions[0];
        // Construct the proving tasks with enough capacity for the transition tasks and optional inclusion.
        let mut proving_tasks = Vec::with_capacity(self.transition_tasks.len() + 1);
        proving_tasks.extend(self.transition_tasks.values().cloned());
        // Set the translation assignments to an empty vector, not applicable to fee transitions.
        let translation_assignments = vec![];
        // Compute the proof.
        let (inclusion_root, proof) = Self::prove_batch::<A, R>(
            "credits.aleo/fee (private or public)",
            varuna_version,
            proving_tasks,
            &translation_assignments,
            inclusion_assignments,
            *inclusion_root,
            rng,
        )?;
        // Return the fee.
        Ok(Fee::from_unchecked(fee_transition.clone(), inclusion_root, FeeAuthorization::Proof(Box::new(proof))))
    }

    /// Returns a new public fee authorized by the signature of `request`, for the current inclusion root.
    ///
    /// `request` is the signed request that produced the fee transition of this trace. No proof is computed.
    pub fn sign_fee(&self, request: &Request<N>) -> Result<Fee<N>> {
        // Ensure this is a public fee.
        ensure!(self.is_fee_public(), "The trace cannot call 'sign_fee' for a transition other than 'fee_public'");
        // Retrieve the inclusion root.
        let inclusion_root = self.inclusion_root.get().ok_or_else(|| anyhow!("Global state root has not been set"))?;
        // Retrieve the fee transition.
        let fee_transition = &self.transitions[0];
        // Ensure the request produced the fee transition.
        ensure!(
            fee_transition.tcm() == request.tcm() && *fee_transition.tpk() == request.to_tpk(),
            "The request does not match the fee transition"
        );
        // Return the fee.
        Fee::from(
            fee_transition.clone(),
            *inclusion_root,
            FeeAuthorization::new_signature(*request.signature(), *request.tvk()),
        )
    }

    /// Checks the execution proof. The caller must check the execution root against the ledger.
    /// Under V2, an execution with record inputs requires a record commitments anchor, and this rejects a global
    /// state root for it. An execution without record inputs can also use a known global state root.
    pub fn verify_execution_proof(
        locator: &str,
        varuna_version: VarunaVersion,
        inclusion_version: InclusionVersion,
        verifier_inputs: Vec<(VerifyingKey<N>, Vec<Vec<N::Field>>)>,
        execution: &Execution<N>,
    ) -> Result<()> {
        if cfg!(all(feature = "dev_skip_checks", feature = "dev-network")) {
            return Ok(());
        }
        // Retrieve the inclusion root.
        let inclusion_root = execution.inclusion_root();
        // Ensure the inclusion root is not zero.
        if inclusion_root.is_zero() {
            bail!("Inclusion expected the global state root in the execution to *not* be zero")
        }
        // Retrieve the proof.
        let Some(proof) = execution.proof() else { bail!("Expected the execution to contain a proof") };
        // Verify the execution proof.
        match Self::verify_batch(
            locator,
            varuna_version,
            inclusion_version,
            verifier_inputs,
            inclusion_root,
            execution.transitions(),
            proof,
        ) {
            Ok(()) => Ok(()),
            Err(e) => bail!("Execution is invalid - {e}"),
        }
    }

    /// Checks the fee proof. The caller must check the fee root against the ledger independently of the execution.
    /// Under V2, a private fee requires a record commitments anchor, and this rejects a global state root for it.
    /// A public fee can also use a known state root.
    pub fn verify_fee_proof(
        varuna_version: VarunaVersion,
        inclusion_version: InclusionVersion,
        verifier_inputs: (VerifyingKey<N>, Vec<Vec<N::Field>>),
        fee: &Fee<N>,
    ) -> Result<()> {
        if cfg!(all(feature = "dev_skip_checks", feature = "dev-network")) {
            return Ok(());
        }
        // Retrieve the inclusion root.
        let inclusion_root = fee.inclusion_root();
        // Ensure the inclusion root is not zero.
        if inclusion_root.is_zero() {
            bail!("Inclusion expected the global state root in the fee to *not* be zero")
        }
        // Retrieve the proof.
        let Some(proof) = fee.proof() else { bail!("Expected the fee to contain a proof") };
        // Verify the fee proof.
        match Self::verify_batch(
            "credits.aleo/fee (private or public)",
            varuna_version,
            inclusion_version,
            vec![verifier_inputs],
            inclusion_root,
            [fee.transition()].into_iter(),
            proof,
        ) {
            Ok(()) => Ok(()),
            Err(e) => bail!("Fee is invalid - {e}"),
        }
    }
}

impl<N: Network> Trace<N> {
    /// Returns the inclusion root and proof for the given assignments.
    ///
    /// Each assignment must prove against `inclusion_root`, of the kind of its inclusion version: a global state
    /// root for V0 and V1, and a record commitments root for V2.
    ///
    /// It is public for other snarkVM crates, but it is not part of the API, and semver does not cover it.
    #[doc(hidden)]
    pub fn prove_batch<A: circuit::Aleo<Network = N>, R: Rng + CryptoRng>(
        locator: &str,
        varuna_version: VarunaVersion,
        mut proving_tasks: Vec<(ProvingKey<N>, Vec<Assignment<N::Field>>)>,
        translation_assignments: &[(ProvingKey<N>, Vec<(TranslationAssignment<N>, u16)>)],
        inclusion_assignments: &[InclusionAssignmentWrapper<N>],
        inclusion_root: InclusionRoot<N>,
        rng: &mut R,
    ) -> Result<(InclusionRoot<N>, Proof<N>)> {
        // Consensus requires a known root even when there are no inclusion assignments.
        if inclusion_root.is_zero() {
            bail!("Inclusion expected the global state root in the execution to *not* be zero")
        }

        // Initialize a vector for the batch inclusion assignments.
        let mut batch_inclusions = Vec::with_capacity(inclusion_assignments.len());

        let mut inclusion_version = None;
        for assignment in inclusion_assignments.iter() {
            // Ensure the inclusion version is the same across iterations.
            match &mut inclusion_version {
                None => inclusion_version = Some(assignment),
                Some(expected) if std::mem::discriminant(*expected) == std::mem::discriminant(assignment) => {}
                Some(_) => bail!("Inclusion version expected to be the same across iterations."),
            }
            // Add the assignment to the assignments.
            let assignment = match assignment {
                InclusionAssignmentWrapper::V0(assignment_v0) => {
                    // Ensure the global state root is the same across iterations.
                    if inclusion_root != InclusionRoot::State(assignment_v0.state_path.global_state_root()) {
                        bail!("Inclusion expected the global state root to be the same across iterations")
                    }
                    assignment_v0.to_circuit_assignment_with_mode::<A>(SynthesisMode::WithoutStoredConstraints)?
                }
                InclusionAssignmentWrapper::V1(assignment_v1) => {
                    // Ensure the global state root is the same across iterations.
                    if inclusion_root != InclusionRoot::State(assignment_v1.state_path.global_state_root()) {
                        bail!("Inclusion expected the global state root to be the same across iterations")
                    }
                    assignment_v1.to_circuit_assignment_with_mode::<A>(SynthesisMode::WithoutStoredConstraints)?
                }
                InclusionAssignmentWrapper::V2(assignment_v2) => {
                    // Ensure the record commitments root is the same across iterations.
                    if inclusion_root != InclusionRoot::Commitments(assignment_v2.commitments_root().into()) {
                        bail!("Inclusion expected the record commitments root to be the same across iterations")
                    }
                    assignment_v2.to_circuit_assignment::<A>()?
                }
            };
            batch_inclusions.push(assignment);
        }

        if !batch_inclusions.is_empty() {
            // Fetch the inclusion proving key.
            #[cfg(not(feature = "wasm"))]
            let proving_key = match inclusion_version {
                Some(InclusionAssignmentWrapper::V0(..)) => ProvingKey::<N>::new(N::inclusion_v0_proving_key().clone()),
                Some(InclusionAssignmentWrapper::V1(..)) => ProvingKey::<N>::new(N::inclusion_proving_key().clone()),
                Some(InclusionAssignmentWrapper::V2(..)) => ProvingKey::<N>::new(N::inclusion_v2_proving_key().clone()),
                None => bail!("Invalid or missing inclusion version"),
            };
            #[cfg(feature = "wasm")]
            let proving_key = match inclusion_version {
                Some(InclusionAssignmentWrapper::V0(..)) => {
                    ProvingKey::<N>::new(N::inclusion_v0_proving_key(None).clone())
                }
                Some(InclusionAssignmentWrapper::V1(..)) => {
                    ProvingKey::<N>::new(N::inclusion_proving_key(None).clone())
                }
                Some(InclusionAssignmentWrapper::V2(..)) => {
                    ProvingKey::<N>::new(N::inclusion_v2_proving_key(None).clone())
                }
                None => bail!("Invalid or missing inclusion version"),
            };
            // Insert the inclusion proving key and assignments.
            proving_tasks.push((proving_key, batch_inclusions));
        }

        for (proving_key, assignments) in translation_assignments {
            let circuit_assignments = assignments
                .iter()
                .map(|(assignment, translation_index)| {
                    assignment.to_circuit_assignment_with_mode::<A>(
                        *translation_index,
                        None,
                        None,
                        None,
                        SynthesisMode::WithoutStoredConstraints,
                    )
                })
                .collect::<Result<Vec<Assignment<N::Field>>>>()?;
            // Note that the `ProvingKey` contains an `Arc` to the underlying proving key, so cloning is cheap.
            proving_tasks.push((proving_key.clone(), circuit_assignments));
        }

        // Ensure the number of instances does not exceed the limit.
        let num_instances: usize = proving_tasks.iter().map(|(_, assignments)| assignments.len()).sum();
        ensure!(
            num_instances <= N::MAX_BATCH_PROOF_INSTANCES,
            "Total proof instances ({}) exceed the maximum allowed ({})",
            num_instances,
            N::MAX_BATCH_PROOF_INSTANCES
        );

        // Compute the proof.
        let proof = ProvingKey::prove_batch(locator, varuna_version, &proving_tasks, rng)?;
        // Return the inclusion root and proof.
        Ok((inclusion_root, proof))
    }

    /// Checks the proof for the given inputs. The caller must check root membership in the ledger separately.
    fn verify_batch<'a>(
        locator: &str,
        varuna_version: VarunaVersion,
        inclusion_version: InclusionVersion,
        mut verifier_inputs: Vec<(VerifyingKey<N>, Vec<Vec<N::Field>>)>,
        inclusion_root: InclusionRoot<N>,
        transitions: impl ExactSizeIterator<Item = &'a Transition<N>> + Clone,
        proof: &Proof<N>,
    ) -> Result<()> {
        // Construct the batch of inclusion verifier inputs.
        let batch_inclusion_inputs =
            Inclusion::prepare_verifier_inputs(inclusion_root, inclusion_version, transitions.clone())?;

        let expected_incl = Authorization::number_of_input_records(transitions);
        let actual_incl = batch_inclusion_inputs.len();
        ensure!(
            actual_incl == expected_incl,
            "Unexpected number of inclusion inputs: {actual_incl} v.s. {expected_incl}"
        );

        // Insert the batch of inclusion verifier inputs to the verifier inputs.
        if !batch_inclusion_inputs.is_empty() {
            // Retrieve the inclusion verifying key depending on the inclusion version.
            let verifying_key = match inclusion_version {
                InclusionVersion::V0 => N::inclusion_v0_verifying_key().clone(),
                InclusionVersion::V1 => N::inclusion_verifying_key().clone(),
                InclusionVersion::V2 { .. } => N::inclusion_v2_verifying_key().clone(),
            };
            // Retrieve the number of public and private variables.
            // Note: This number does *NOT* include the number of constants. This is safe because
            // this program is never deployed, as it is a first-class citizen of the protocol.
            let num_variables = verifying_key.circuit_info.num_public_and_private_variables as u64;
            // Insert the inclusion verifier inputs.
            verifier_inputs.push((VerifyingKey::<N>::new(verifying_key, num_variables), batch_inclusion_inputs));
        }
        // Verify the proof.
        VerifyingKey::verify_batch(locator, varuna_version, verifier_inputs, proof)
            .map_err(|e| anyhow!("Failed to verify proof - {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::test_utils::{CurrentAleo, CurrentNetwork};
    use console::{
        program::{Plaintext, Record, StatePath, TransactionLeaf, TransactionTree, TransitionLeaf, TransitionTree},
        types::{Field, Group},
    };

    /// Synthesizes the assignment with and without storing constraints, and checks that only the stored constraints differ.
    fn assert_unstored_matches_stored(
        synthesize: impl Fn(SynthesisMode) -> Result<Assignment<<CurrentNetwork as Environment>::Field>>,
    ) -> Result<()> {
        // Otherwise the first synthesis on this thread allocates the global constants and the second does not.
        <CurrentAleo as circuit::Aleo>::initialize_global_constants();
        <CurrentAleo as circuit::Environment>::reset();
        let stored = synthesize(SynthesisMode::Full)?;
        let unstored = synthesize(SynthesisMode::WithoutStoredConstraints)?;
        assert!(!stored.constraints().is_empty());
        assert!(unstored.constraints().is_empty());
        assert_eq!(stored.num_public(), unstored.num_public());
        assert_eq!(stored.num_private(), unstored.num_private());
        assert_eq!(stored.num_constraints(), unstored.num_constraints());
        assert_eq!(stored.num_variables(), unstored.num_variables());
        let variables = |assignment: &Assignment<_>| {
            assignment
                .public_inputs()
                .iter()
                .chain(assignment.private_inputs().iter())
                .map(|v| v.index_value())
                .collect::<Vec<_>>()
        };
        assert_eq!(variables(&stored), variables(&unstored));
        Ok(())
    }

    #[test]
    fn test_unstored_inclusion_matches_stored() -> Result<()> {
        type N = CurrentNetwork;
        let rng = &mut TestRng::default();

        let commitment = Field::<N>::rand(rng);
        let gamma = Group::<N>::rand(rng);
        let serial_number = Record::<N, Plaintext<N>>::serial_number_from_gamma(&gamma, commitment)?;
        let tcm = Field::rand(rng);
        let transition_leaf = TransitionLeaf::new(0, 3, commitment);
        let transition_tree: TransitionTree<N> = N::merkle_tree_bhp(&[transition_leaf.to_bits_le()])?;
        let transition_root = *transition_tree.root();
        let transition_path = transition_tree.prove(0, &transition_leaf.to_bits_le())?;
        let transition_id = N::hash_bhp512(&(transition_root, tcm).to_bits_le())?;
        let transaction_leaf = TransactionLeaf::new_execution(0, transition_id);
        let transaction_tree: TransactionTree<N> = N::merkle_tree_bhp(&[transaction_leaf.to_bits_le()])?;
        let local_state_root = (*transaction_tree.root()).into();
        let transaction_path = transaction_tree.prove(0, &transaction_leaf.to_bits_le())?;
        let state_path = StatePath::new_local(
            Field::<N>::rand(rng).into(),
            local_state_root,
            transaction_path,
            transaction_leaf,
            transition_root,
            tcm,
            transition_path,
            transition_leaf,
        )?;

        for is_global in [false, true] {
            let v0 = InclusionV0Assignment::new(
                state_path.clone(),
                commitment,
                gamma,
                serial_number,
                local_state_root,
                is_global,
            );
            assert_unstored_matches_stored(|mode| v0.to_circuit_assignment_with_mode::<CurrentAleo>(mode))?;
            let v1 = InclusionAssignment::new(
                state_path.clone(),
                commitment,
                gamma,
                serial_number,
                true,
                0,
                local_state_root,
                is_global,
            );
            assert_unstored_matches_stored(|mode| v1.to_circuit_assignment_with_mode::<CurrentAleo>(mode))?;
        }
        Ok(())
    }

    #[test]
    fn test_unstored_translation_matches_stored() -> Result<()> {
        let rng = &mut TestRng::default();
        let record = r"{
            owner: aleo1d5hg2z3ma00382pngntdp68e74zv54jdxy249qhaujhks9c72yrs33ddah.private,
            location: 100field.public,
            codes: [92u8.private, 3u8.private],
            _nonce: 0group.public,
            _version: 1u8.public
        }";
        for (is_to_static, is_external_record) in [(false, false), (true, false), (false, true)] {
            let (assignment, index) = translation::tests::translation_assignment_from_record_str(
                record,
                is_to_static,
                is_external_record,
                None,
                rng,
            );
            assert_unstored_matches_stored(|mode| {
                assignment.to_circuit_assignment_with_mode::<CurrentAleo>(index, None, None, None, mode)
            })?;
            let density_limit = Some((u64::MAX, u64::MAX, u64::MAX));
            assert!(
                assignment
                    .to_circuit_assignment_with_mode::<CurrentAleo>(
                        index,
                        None,
                        None,
                        density_limit,
                        SynthesisMode::WithoutStoredConstraints,
                    )
                    .is_err()
            );
        }
        Ok(())
    }
}
