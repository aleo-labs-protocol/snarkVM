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

use console::{account::Signature, program::Argument};
use snarkvm_ledger_block::FeeAuthorization;

impl<N: Network> Process<N> {
    /// Verifies the given fee is valid.
    /// Note: This does *not* check that the global state root exists in the ledger.
    #[inline]
    pub fn verify_fee(
        &self,
        consensus_version: ConsensusVersion,
        varuna_version: VarunaVersion,
        inclusion_version: InclusionVersion,
        fee: &Fee<N>,
        deployment_or_execution_id: Field<N>,
    ) -> Result<()> {
        let timer = timing_span!("Process::verify_fee").entered();

        // Verify the fee transition, and the signature of a signature-authorized fee.
        let verifier_inputs = self.verify_fee_transition(consensus_version, fee, deployment_or_execution_id)?;
        // Ensure the fee proof is valid, if a proof authorizes the fee.
        if let Some((verifying_key, inputs)) = verifier_inputs {
            Trace::verify_fee_proof(varuna_version, inclusion_version, (verifying_key, vec![inputs]), fee)?;
            timing_event!("Verify the fee proof");
        }
        drop(timer);
        Ok(())
    }

    /// Verifies the transition of the given fee is well-formed. This does *not* verify the fee proof.
    /// Returns the verifying key and the public inputs that `Trace::verify_fee_proof` needs to verify the proof.
    /// Returns `None` for a fee that a signature authorizes: such a fee has no proof, and this method verifies
    /// its signature, so it checks the fee in full.
    ///
    /// It is public for other snarkVM crates, but it is not part of the API, and semver does not cover it.
    #[doc(hidden)]
    #[inline]
    pub fn verify_fee_transition(
        &self,
        consensus_version: ConsensusVersion,
        fee: &Fee<N>,
        deployment_or_execution_id: Field<N>,
    ) -> Result<Option<(VerifyingKey<N>, Vec<N::Field>)>> {
        let timer = timing_span!("Process::verify_fee_transition").entered();

        // Retrieve the stack.
        let stack = self.get_stack(fee.program_id())?;
        // Retrieve the function from the stack.
        let function = stack.get_function_ref(fee.function_name())?;

        trace!("Verifying fee from {}/{}...", fee.program_id(), fee.function_name());

        #[cfg(debug_assertions)]
        {
            // Ensure that there are no dynamic calls in this function.
            if stack.contains_dynamic_call(function.name())? {
                bail!("The function '{}/{}' should not have dynamic calls", stack.program_id(), function.name())
            }
            // Ensure the minimum number of function calls in this function is 1.
            if stack.get_minimum_number_of_calls(function.name())? != 1 {
                bail!("The number of function calls in '{}/{}' should be 1", stack.program_id(), function.name())
            }
            // Debug-mode only, as the `Transition` constructor recomputes the transition ID at initialization.
            let expected_id = N::hash_bhp512(&(fee.to_root()?, *fee.tcm()).to_bits_le())?;
            debug_assert_eq!(**fee.id(), expected_id, "Transition ID of the fee is incorrect");
        }

        // Determine if the fee is private.
        let is_fee_private = fee.is_fee_private();
        // Determine if the fee is public.
        let is_fee_public = fee.is_fee_public();
        // Ensure the fee has the correct program ID and function.
        ensure!(is_fee_private || is_fee_public, "Incorrect program ID or function name for fee transition");
        // Ensure the number of inputs is within the allowed range.
        ensure!(fee.inputs().len() <= N::MAX_INPUTS, "Fee exceeded maximum number of inputs");
        // Ensure the number of outputs is within the allowed range.
        ensure!(fee.outputs().len() <= N::MAX_INPUTS, "Fee exceeded maximum number of outputs");

        // Ensure the input and output types are equivalent to the ones defined in the function.
        // We only need to check that the variant type matches because we already check the hashes in
        // the `Input::verify` and `Output::verify` functions.
        ensure!(
            function.inputs().len() == fee.inputs().len(),
            "The number of fee inputs is incorrect: expected {}, found {}",
            function.inputs().len(),
            fee.inputs().len()
        );
        for (function_input, fee_input) in function.inputs().iter().zip_eq(fee.inputs().iter()) {
            ensure!(fee_input.is_type(function_input.value_type()), "The fee input variants do not match");
        }
        ensure!(
            function.outputs().len() == fee.outputs().len(),
            "The number of fee outputs is incorrect: expected {}, found {}",
            function.outputs().len(),
            fee.outputs().len()
        );
        for (function_output, fee_output) in function.outputs().iter().zip_eq(fee.outputs().iter()) {
            ensure!(fee_output.is_type(function_output.value_type()), "The fee output variants do not match");
        }

        // Retrieve the candidate deployment or execution ID.
        let Ok(candidate_id) = fee.deployment_or_execution_id() else {
            bail!("Failed to get the deployment or execution ID in the fee transition")
        };
        // Ensure the candidate ID is the deployment or execution ID.
        if candidate_id != deployment_or_execution_id {
            bail!("Incorrect deployment or execution ID in the fee transition")
        }
        timing_event!("Verify the deployment or execution ID");

        // Verify the fee transition is well-formed.
        // A signature-authorized fee has no proof, so it has no verifier inputs.
        let verifier_inputs = match (is_fee_private, fee.authorization()) {
            // A `fee_private` transition spends a record, which only a proof authorizes.
            (true, FeeAuthorization::Signature(..)) => {
                bail!("A 'fee_private' transition cannot be authorized by a signature")
            }
            (true, _) => Some(self.verify_fee_private_transition(consensus_version, &fee)?),
            (false, FeeAuthorization::Signature(signature)) => {
                let (signature, tvk) = signature.as_ref();
                // A signature authorizes a `fee_public` transition from `ConsensusVersion::V25`.
                ensure!(
                    consensus_version >= ConsensusVersion::V25,
                    "A signature-authorized fee is not accepted before consensus version V25"
                );
                Self::verify_fee_public_signature(fee, signature, *tvk)?;
                None
            }
            // A proof authorizes a `fee_public` transition at every consensus version.
            (false, _) => Some(self.verify_fee_public_transition(&fee)?),
        };
        timing_event!("Verify the fee transition");
        drop(timer);
        Ok(verifier_inputs)
    }
}

impl<N: Network> Process<N> {
    /// Verifies the transition for `credits.aleo/fee_private` is well-formed.
    /// Returns the verifying key and the public inputs for the fee proof.
    fn verify_fee_private_transition(
        &self,
        consensus_version: ConsensusVersion,
        fee: &&Fee<N>,
    ) -> Result<(VerifyingKey<N>, Vec<N::Field>)> {
        let timer = timing_span!("Process::verify_fee_private_transition").entered();

        // Retrieve the network ID.
        let network_id = U16::new(N::ID);
        // Compute the function ID.
        let function_id = compute_function_id(&network_id, fee.program_id(), fee.function_name())?;

        // Ensure the fee contains 1 input record.
        ensure!(
            fee.inputs().iter().filter(|input| matches!(input, Input::Record(..))).count() == 1,
            "The fee transition must contain *1* input record"
        );
        // Ensure the number of inputs is correct.
        let num_inputs = fee.inputs().len();
        ensure!(num_inputs == 4, "The number of inputs in the fee transition should be 4, found {num_inputs}",);
        // Ensure each input is valid.
        if fee.inputs().iter().enumerate().any(|(index, input)| !input.verify(function_id, fee.tcm(), index)) {
            bail!("Failed to verify a fee input")
        }
        timing_event!("Verify the inputs");

        // Ensure the number of outputs is correct.
        ensure!(
            fee.outputs().len() == 1,
            "The number of outputs in the fee transition should be 1, found {}",
            fee.outputs().len()
        );
        // Ensure each output is valid.
        for (index, output) in fee.outputs().iter().enumerate() {
            // If the consensus version are before `ConsensusVersion::V8`, ensure the output record is on Version 0.
            // if the consensus version is on or after `ConsensusVersion::V8`, ensure the output record is on Version 1.
            if let Some((_, record)) = output.record() {
                if (ConsensusVersion::V1..=ConsensusVersion::V7).contains(&consensus_version) {
                    ensure!(record.version().is_zero(), "Output record must be Version 0 before Consensus V8");
                } else {
                    ensure!(record.version().is_one(), "Output record must be Version 1 on or after Consensus V8");
                }
            }
            // Ensure the output is valid.
            if !output.verify(function_id, fee.tcm(), num_inputs + index) {
                bail!("Failed to verify a fee output")
            }
        }
        timing_event!("Verify the outputs");

        // Compute the x- and y-coordinate of `tpk`.
        let (tpk_x, tpk_y) = fee.tpk().to_xy_coordinates();

        // Retrieve the address belonging to the program ID.
        let stack = self.get_stack(fee.program_id())?;
        let program_address = stack.program_address();

        // Compute the x- and y-coordinate of `parent`.
        let (parent_x, parent_y) = program_address.to_xy_coordinates();

        // Construct the public inputs to verify the proof.
        let mut inputs = vec![N::Field::one(), *tpk_x, *tpk_y, **fee.tcm(), **fee.scm()];
        // Extend the inputs with the input IDs.
        inputs.extend(fee.inputs().iter().flat_map(|input| input.verifier_inputs()));
        // Extend the verifier inputs with the public inputs for 'self.caller'.
        inputs.extend([*Field::<N>::one(), *parent_x, *parent_y]);
        // Extend the inputs with the output IDs.
        inputs.extend(fee.outputs().iter().flat_map(|output| output.verifier_inputs()));
        timing_event!("Construct the verifier inputs");

        trace!("Fee public inputs ({} elements): {:#?}", inputs.len(), inputs);

        // Retrieve the verifying key.
        let verifying_key = stack.get_verifying_key(fee.function_name())?;
        drop(timer);
        Ok((verifying_key, inputs))
    }

    /// Verifies the inputs and the output of a `credits.aleo/fee_public` transition are well-formed.
    /// Returns the function ID of the transition.
    fn check_fee_public_structure(fee: &Fee<N>) -> Result<Field<N>> {
        // Retrieve the network ID.
        let network_id = U16::new(N::ID);
        // Compute the function ID.
        let function_id = compute_function_id(&network_id, fee.program_id(), fee.function_name())?;

        // Ensure the fee contains all public inputs.
        ensure!(
            fee.inputs().iter().all(|input| matches!(input, Input::Public(..))),
            "The fee transition must contain *only* public inputs"
        );
        // Ensure the number of inputs is correct.
        let num_inputs = fee.inputs().len();
        ensure!(num_inputs == 3, "The number of inputs in the fee transition should be 3, found {num_inputs}",);
        // Ensure each input is valid.
        if fee.inputs().iter().enumerate().any(|(index, input)| !input.verify(function_id, fee.tcm(), index)) {
            bail!("Failed to verify a fee input")
        }
        timing_event!("Verify the inputs");

        // Ensure there is one output.
        ensure!(
            fee.outputs().len() == 1,
            "The number of outputs in the fee transition should be 1, found {}",
            fee.outputs().len()
        );
        // Ensure each output is valid.
        if fee
            .outputs()
            .iter()
            .enumerate()
            .any(|(index, output)| !output.verify(function_id, fee.tcm(), num_inputs + index))
        {
            bail!("Failed to verify a fee output")
        }
        timing_event!("Verify the outputs");

        Ok(function_id)
    }

    /// Verifies the transition for `credits.aleo/fee_public` is well-formed, for a fee that a proof authorizes.
    /// Returns the verifying key and the public inputs for the fee proof.
    /// Attention: This method does *not* verify the account balance is sufficient.
    fn verify_fee_public_transition(&self, fee: &&Fee<N>) -> Result<(VerifyingKey<N>, Vec<N::Field>)> {
        let timer = timing_span!("Process::verify_fee_public_transition").entered();

        // Verify the inputs and the output.
        Self::check_fee_public_structure(fee)?;

        // Compute the x- and y-coordinate of `tpk`.
        let (tpk_x, tpk_y) = fee.tpk().to_xy_coordinates();

        // Retrieve the address belonging to the program ID.
        let stack = self.get_stack(fee.program_id())?;
        let program_address = stack.program_address();

        // Compute the x- and y-coordinate of `parent`.
        let (parent_x, parent_y) = program_address.to_xy_coordinates();

        // Construct the public inputs to verify the proof.
        let mut inputs = vec![N::Field::one(), *tpk_x, *tpk_y, **fee.tcm(), **fee.scm()];
        // Extend the inputs with the input IDs.
        inputs.extend(fee.inputs().iter().flat_map(|input| input.verifier_inputs()));
        // Extend the verifier inputs with the public inputs for 'self.caller'
        inputs.extend([*Field::<N>::one(), *parent_x, *parent_y]);
        // Extend the inputs with the output IDs.
        inputs.extend(fee.outputs().iter().flat_map(|output| output.verifier_inputs()));
        timing_event!("Construct the verifier inputs");

        trace!("Fee public inputs ({} elements): {:#?}", inputs.len(), inputs);

        // Retrieve the verifying key.
        let verifying_key = stack.get_verifying_key(fee.function_name())?;
        drop(timer);
        Ok((verifying_key, inputs))
    }

    /// Verifies the transition for `credits.aleo/fee_public` is well-formed and authorized by the account signature
    /// of the payer, without a proof. This method evaluates the logic of `fee_public` natively.
    /// Attention: This method does *not* verify the account balance is sufficient.
    fn verify_fee_public_signature(fee: &Fee<N>, signature: &Signature<N>, tvk: Field<N>) -> Result<()> {
        let timer = timing_span!("Process::verify_fee_public_signature").entered();

        // The root is not zero, as the verifier of a fee proof requires.
        ensure!(!fee.inclusion_root().is_zero(), "The fee root must not be zero");

        // Verify the inputs and the output. This recomputes the input IDs and the output ID from the plaintexts.
        let function_id = Self::check_fee_public_structure(fee)?;

        // The transition commitment is the hash of the transition view key.
        ensure!(N::hash_psd2(&[tvk])? == *fee.tcm(), "The fee transition commitment does not match the signature");

        // The output is a future for `credits.aleo/fee_public` with two arguments: the payer and the fee amount.
        let Some(Output::Future(_, Some(future))) = fee.outputs().first() else {
            bail!("The fee transition must output a future")
        };
        ensure!(
            future.program_id() == fee.program_id() && future.function_name() == fee.function_name(),
            "The fee output future must call 'credits.aleo/fee_public'"
        );
        ensure!(future.arguments().len() == 2, "The fee output future must have 2 arguments");
        let Some(signer) = fee.payer() else { bail!("The first argument of the fee output future must be an address") };
        let Some(Argument::Plaintext(Plaintext::Literal(Literal::U64(total), _))) = future.arguments().get(1) else {
            bail!("The second argument of the fee output future must be a u64")
        };

        // The logic of `fee_public`: the amount is nonzero, the ID is nonzero, and the future carries the checked
        // sum of the amount and the priority fee.
        let amount = fee.base_amount()?;
        let priority = fee.priority_amount()?;
        ensure!(!amount.is_zero(), "The fee amount must be nonzero");
        ensure!(!fee.deployment_or_execution_id()?.is_zero(), "The fee deployment or execution ID must be nonzero");
        let Some(expected_total) = amount.checked_add(*priority) else { bail!("The fee amount overflows") };
        ensure!(**total == expected_total, "The fee output future carries the wrong amount");
        timing_event!("Evaluate the fee logic");

        // The signer commitment is the hash of the signer and the transition view key of the root request.
        ensure!(
            N::hash_psd2(&[signer.to_x_coordinate(), tvk])? == *fee.scm(),
            "The fee signer commitment does not match the payer and the signature"
        );

        // The fee request is a root request to a program without a constructor, so the signed message is
        // `[tvk, tcm, function ID, 1, input IDs]`. The input IDs are the ones verified against their plaintexts above.
        let mut message = Vec::with_capacity(4 + fee.inputs().len());
        message.extend([tvk, *fee.tcm(), function_id, Field::one()]);
        for input in fee.inputs() {
            let Input::Public(id, Some(_)) = input else { bail!("The fee inputs must be public plaintexts") };
            message.push(*id);
        }
        // The transition public key is `r * G`, which the signature determines as `response * G + challenge * pk_sig`.
        let Some(tpk) = signature.verify_and_recover_nonce(&signer, &message) else {
            bail!("The fee signature is invalid")
        };
        ensure!(*fee.tpk() == tpk, "The fee transition public key does not match the signature");
        timing_event!("Verify the fee signature");
        drop(timer);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{
        account::{Address, PrivateKey},
        network::MainnetV0,
        prelude::TestRng,
        program::InputID,
        types::{Group, Scalar},
    };
    use snarkvm_ledger_block::{InclusionRoot, Transaction};
    use snarkvm_ledger_query::Query;
    use snarkvm_ledger_store::{BlockStore, StorageMode, helpers::memory::BlockMemory};

    type CurrentAleo = circuit::AleoV0;

    /// The number of random fees that `test_verify_fee_signature_matches_circuit` checks.
    const EQUIVALENCE_ITERATIONS: usize = 32;
    /// The number of those fees that it also proves.
    const EQUIVALENCE_PROOFS: usize = 2;

    #[test]
    fn test_verify_fee() {
        let rng = &mut TestRng::default();

        // Fetch transactions.
        let transactions = [
            snarkvm_ledger_test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, true, rng),
            snarkvm_ledger_test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, false, rng),
            snarkvm_ledger_test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            snarkvm_ledger_test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, false, rng),
            snarkvm_ledger_test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, true, rng),
            snarkvm_ledger_test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, false, rng),
            snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            snarkvm_ledger_test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng),
            snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng),
        ];

        // Construct a new process.
        let process = Process::load().unwrap();

        for transaction in transactions {
            match transaction {
                Transaction::Deploy(_, _, _, deployment, fee) => {
                    // Compute the deployment ID.
                    let deployment_id = deployment.to_deployment_id().unwrap();
                    // Verify the fee.
                    process
                        .verify_fee(ConsensusVersion::V8, VarunaVersion::V1, InclusionVersion::V0, &fee, deployment_id)
                        .unwrap();
                }
                Transaction::Execute(_, _, execution, fee) => {
                    // Compute the execution ID.
                    let execution_id = execution.to_execution_id().unwrap();
                    // Verify the fee.
                    process
                        .verify_fee(
                            ConsensusVersion::V8,
                            VarunaVersion::V1,
                            InclusionVersion::V0,
                            &fee.unwrap(),
                            execution_id,
                        )
                        .unwrap();
                }
                Transaction::Fee(_, fee) => {
                    let (verifying_key, inputs) = match fee.is_fee_private() {
                        true => process.verify_fee_private_transition(ConsensusVersion::V8, &&fee).unwrap(),
                        false => process.verify_fee_public_transition(&&fee).unwrap(),
                    };
                    let verifier_inputs = (verifying_key, vec![inputs]);
                    Trace::verify_fee_proof(VarunaVersion::V1, InclusionVersion::V0, verifier_inputs, &fee).unwrap();
                }
                Transaction::Builtin(id, _) => panic!("Built-in transaction '{id}' has no fee transition"),
                Transaction::SignedExecution(id, _) => panic!("Signed execution '{id}' has no fee transition"),
            }
        }
    }

    /// Returns a proofless `credits.aleo` fee transition for `function_name` with the given inputs and outputs.
    fn sample_proofless_fee(
        function_name: &str,
        inputs: Vec<Input<MainnetV0>>,
        outputs: Vec<Output<MainnetV0>>,
    ) -> Result<Fee<MainnetV0>> {
        let transition = Transition::new(
            ProgramID::from_str("credits.aleo")?,
            Identifier::from_str(function_name)?,
            inputs,
            outputs,
            Group::generator(),
            Field::zero(),
            Field::zero(),
        )?;
        Ok(Fee::from_unchecked(transition, Default::default(), FeeAuthorization::None))
    }

    /// A fee that names a function `credits.aleo` does not define is rejected by the function lookup.
    #[test]
    fn test_verify_fee_rejects_undefined_function() -> Result<()> {
        let fee = sample_proofless_fee("fee_missing", vec![], vec![])?;

        let process = Process::load()?;

        // The function lookup rejects the fee before the fee-shape and proof checks.
        let Err(error) =
            process.verify_fee(ConsensusVersion::V8, VarunaVersion::V1, InclusionVersion::V0, &fee, Field::zero())
        else {
            bail!("Expected `verify_fee` to reject the fee")
        };
        assert_eq!(error.to_string(), "Function 'credits.aleo/fee_missing' is not defined.");
        Ok(())
    }

    /// A `fee_public` or `fee_private` transition whose input or output variants differ from the function is rejected.
    #[test]
    fn test_verify_fee_rejects_mismatched_types() -> Result<()> {
        let public = || Input::Public(Field::zero(), None);
        let record = || Input::Record(Field::zero(), Field::zero());
        let future = || Output::Future(Field::zero(), None);
        let record_output = || Output::Record(Field::zero(), Field::zero(), None, None);
        let cases = [
            (
                "fee_public",
                vec![public(), public(), Input::Private(Field::zero(), None)],
                vec![future()],
                "The fee input variants do not match",
            ),
            (
                "fee_public",
                vec![public(), public(), public()],
                vec![Output::Public(Field::zero(), None)],
                "The fee output variants do not match",
            ),
            (
                "fee_private",
                vec![public(), public(), public(), public()],
                vec![record_output()],
                "The fee input variants do not match",
            ),
            (
                "fee_private",
                vec![record(), public(), public(), public()],
                vec![Output::Public(Field::zero(), None)],
                "The fee output variants do not match",
            ),
        ];

        let process = Process::load()?;

        for (function_name, inputs, outputs, expected) in cases {
            let fee = sample_proofless_fee(function_name, inputs, outputs)?;
            let Err(error) =
                process.verify_fee(ConsensusVersion::V8, VarunaVersion::V1, InclusionVersion::V0, &fee, Field::zero())
            else {
                bail!("Expected `verify_fee` to reject the fee with '{expected}'")
            };
            assert_eq!(error.to_string(), expected);
        }
        Ok(())
    }

    /// A `fee_public` or `fee_private` transition with the wrong number of inputs or outputs fails the fee-shape check.
    /// `is_fee_public` and `is_fee_private` fix the counts, so such a fee never reaches the input and output count checks.
    #[test]
    fn test_verify_fee_rejects_wrong_counts() -> Result<()> {
        let public = || Input::Public(Field::zero(), None);
        let record = || Input::Record(Field::zero(), Field::zero());
        let future = || Output::Future(Field::zero(), None);
        let record_output = || Output::Record(Field::zero(), Field::zero(), None, None);
        let cases = [
            ("fee_public", vec![public(), public()], vec![future()]),
            ("fee_public", vec![public(), public(), public()], vec![]),
            ("fee_private", vec![record(), public(), public()], vec![record_output()]),
            ("fee_private", vec![record(), public(), public(), public()], vec![]),
        ];

        let process = Process::load()?;

        for (function_name, inputs, outputs) in cases {
            let fee = sample_proofless_fee(function_name, inputs, outputs)?;
            let Err(error) =
                process.verify_fee(ConsensusVersion::V8, VarunaVersion::V1, InclusionVersion::V0, &fee, Field::zero())
            else {
                bail!("Expected `verify_fee` to reject the '{function_name}' fee")
            };
            assert_eq!(error.to_string(), "Incorrect program ID or function name for fee transition");
        }
        Ok(())
    }

    /// Returns the signed `fee_public` fee of `sample_fee_public_signature_transaction`.
    fn sample_signature_fee(rng: &mut TestRng) -> Fee<MainnetV0> {
        match snarkvm_ledger_test_helpers::sample_fee_public_signature_transaction(rng) {
            Transaction::Fee(_, fee) => fee,
            _ => panic!("Expected a fee transaction"),
        }
    }

    /// Verifies `fee` at `consensus_version` against its own deployment or execution ID.
    fn verify_at(
        process: &Process<MainnetV0>,
        consensus_version: ConsensusVersion,
        fee: &Fee<MainnetV0>,
    ) -> Result<()> {
        let id = fee.deployment_or_execution_id()?;
        process.verify_fee(consensus_version, VarunaVersion::V1, InclusionVersion::V0, fee, id)
    }

    /// Returns a global state root that is not zero.
    fn nonzero_state_root() -> InclusionRoot<MainnetV0> {
        InclusionRoot::State(Field::<MainnetV0>::one().into())
    }

    /// Returns a public input with the given plaintext and a recomputed input ID.
    fn public_input(
        function_id: Field<MainnetV0>,
        plaintext: Plaintext<MainnetV0>,
        tcm: Field<MainnetV0>,
        index: u16,
    ) -> Input<MainnetV0> {
        let id = InputID::public(function_id, &Value::Plaintext(plaintext.clone()), tcm, index).unwrap();
        Input::Public(*id.id(), Some(plaintext))
    }

    /// Returns a future output with the given payer and total, and a recomputed output ID.
    fn future_output(
        fee: &Fee<MainnetV0>,
        function_id: Field<MainnetV0>,
        payer: Address<MainnetV0>,
        total: u64,
    ) -> Output<MainnetV0> {
        future_output_at(*fee.program_id(), *fee.function_name(), function_id, *fee.tcm(), payer, total)
    }

    /// Returns a future output of `program_id/function_name` with the given payer and total, and an output ID
    /// recomputed under `tcm`.
    fn future_output_at(
        program_id: ProgramID<MainnetV0>,
        function_name: Identifier<MainnetV0>,
        function_id: Field<MainnetV0>,
        tcm: Field<MainnetV0>,
        payer: Address<MainnetV0>,
        total: u64,
    ) -> Output<MainnetV0> {
        let future = console::program::Future::new(program_id, function_name, vec![
            Argument::Plaintext(Plaintext::from(Literal::Address(payer))),
            Argument::Plaintext(Plaintext::from(Literal::U64(U64::new(total)))),
        ]);
        let id = OutputID::future(function_id, &Value::Future(future.clone()), tcm, 3).unwrap();
        Output::Future(*id.id(), Some(future))
    }

    /// Returns `fee` with the given inputs, outputs, `tpk` and `scm`, keeping its authorization.
    fn with_transition(
        fee: &Fee<MainnetV0>,
        inputs: Vec<Input<MainnetV0>>,
        outputs: Vec<Output<MainnetV0>>,
        tpk: Group<MainnetV0>,
        scm: Field<MainnetV0>,
    ) -> Fee<MainnetV0> {
        let transition =
            Transition::new(*fee.program_id(), *fee.function_name(), inputs, outputs, tpk, *fee.tcm(), scm).unwrap();
        Fee::from_unchecked(transition, fee.inclusion_root(), fee.authorization().clone())
    }

    /// A signed `fee_public` verifies natively from V25, and a proof `fee_public` verifies before and from V25.
    #[test]
    fn test_verify_fee_public_signature() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;

        let fee = sample_signature_fee(rng);
        assert!(fee.signature().is_some());
        verify_at(&process, ConsensusVersion::V25, &fee)?;

        // A signed fee is refused before V25.
        let error = verify_at(&process, ConsensusVersion::V24, &fee).unwrap_err();
        assert_eq!(error.to_string(), "A signature-authorized fee is not accepted before consensus version V25");

        // A proof `fee_public` is accepted before V25 and from it.
        let Transaction::Fee(_, proof_fee) = snarkvm_ledger_test_helpers::sample_fee_public_transaction(rng) else {
            bail!("Expected a fee transaction")
        };
        verify_at(&process, ConsensusVersion::V24, &proof_fee)?;
        verify_at(&process, ConsensusVersion::V25, &proof_fee)?;

        // A proof `fee_private` is accepted at every version.
        let Transaction::Fee(_, private_fee) = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng) else {
            bail!("Expected a fee transaction")
        };
        for version in [ConsensusVersion::V24, ConsensusVersion::V25] {
            verify_at(&process, version, &private_fee)?;
        }
        Ok(())
    }

    /// A signature cannot authorize a `fee_private` transition.
    #[test]
    fn test_verify_fee_signature_refused_for_fee_private() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;

        let Transaction::Fee(_, private_fee) = snarkvm_ledger_test_helpers::sample_fee_private_transaction(rng) else {
            bail!("Expected a fee transaction")
        };
        let signature_fee = sample_signature_fee(rng);

        // The constructor refuses the kind.
        let result = Fee::from(
            private_fee.transition().clone(),
            private_fee.inclusion_root(),
            signature_fee.authorization().clone(),
        );
        assert!(result.is_err());

        // The verifier refuses the kind.
        let fee = Fee::from_unchecked(
            private_fee.transition().clone(),
            private_fee.inclusion_root(),
            signature_fee.authorization().clone(),
        );
        let error = verify_at(&process, ConsensusVersion::V25, &fee).unwrap_err();
        assert_eq!(error.to_string(), "A 'fee_private' transition cannot be authorized by a signature");
        Ok(())
    }

    /// Every native check of a signed `fee_public` refuses a transition that it does not cover.
    #[test]
    fn test_verify_fee_signature_rejects_tampering() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;

        let fee = sample_signature_fee(rng);
        let function_id = compute_function_id(&U16::new(MainnetV0::ID), fee.program_id(), fee.function_name())?;
        let payer = fee.payer().unwrap();
        let base = *fee.base_amount()?;
        let priority = *fee.priority_amount()?;
        let id = fee.deployment_or_execution_id()?;
        let (tcm, tpk, scm) = (*fee.tcm(), *fee.tpk(), *fee.scm());
        let inputs = |base: u64, priority: u64, id: Field<MainnetV0>| {
            vec![
                public_input(function_id, Plaintext::from(Literal::U64(U64::new(base))), tcm, 0),
                public_input(function_id, Plaintext::from(Literal::U64(U64::new(priority))), tcm, 1),
                public_input(function_id, Plaintext::from(Literal::Field(id)), tcm, 2),
            ]
        };
        let output = |payer, total| vec![future_output(&fee, function_id, payer, total)];

        // The rebuilt transition equals the sampled one.
        let rebuilt = with_transition(&fee, inputs(base, priority, id), output(payer, base + priority), tpk, scm);
        assert_eq!(rebuilt, fee);
        verify_at(&process, ConsensusVersion::V25, &rebuilt)?;

        let other_address = Address::try_from(PrivateKey::<MainnetV0>::new(rng)?)?;
        let cases: Vec<(&str, Fee<MainnetV0>, &str)> = vec![
            (
                "amount",
                with_transition(&fee, inputs(base + 1, priority, id), output(payer, base + 1 + priority), tpk, scm),
                "The fee signature is invalid",
            ),
            (
                "priority",
                with_transition(&fee, inputs(base, priority + 1, id), output(payer, base + priority + 1), tpk, scm),
                "The fee signature is invalid",
            ),
            (
                "id",
                with_transition(
                    &fee,
                    inputs(base, priority, id + Field::one()),
                    output(payer, base + priority),
                    tpk,
                    scm,
                ),
                "The fee signature is invalid",
            ),
            (
                "zero amount",
                with_transition(&fee, inputs(0, priority, id), output(payer, priority), tpk, scm),
                "The fee amount must be nonzero",
            ),
            (
                "zero id",
                with_transition(&fee, inputs(base, priority, Field::zero()), output(payer, base + priority), tpk, scm),
                "The fee deployment or execution ID must be nonzero",
            ),
            (
                "overflow",
                with_transition(&fee, inputs(u64::MAX, 1, id), output(payer, 0), tpk, scm),
                "The fee amount overflows",
            ),
            (
                "total",
                with_transition(&fee, inputs(base, priority, id), output(payer, base + priority + 1), tpk, scm),
                "The fee output future carries the wrong amount",
            ),
            (
                "payer",
                with_transition(&fee, inputs(base, priority, id), output(other_address, base + priority), tpk, scm),
                "The fee signer commitment does not match the payer and the signature",
            ),
            (
                "scm",
                with_transition(
                    &fee,
                    inputs(base, priority, id),
                    output(payer, base + priority),
                    tpk,
                    scm + Field::one(),
                ),
                "The fee signer commitment does not match the payer and the signature",
            ),
            (
                "tpk",
                with_transition(&fee, inputs(base, priority, id), output(payer, base + priority), tpk.double(), scm),
                "The fee transition public key does not match the signature",
            ),
            (
                "input id",
                with_transition(
                    &fee,
                    vec![
                        Input::Public(*fee.inputs()[0].id(), Some(Plaintext::from(Literal::U64(U64::new(base + 1))))),
                        fee.inputs()[1].clone(),
                        fee.inputs()[2].clone(),
                    ],
                    output(payer, base + priority),
                    tpk,
                    scm,
                ),
                "Failed to verify a fee input",
            ),
        ];
        for (name, tampered, expected) in cases {
            let error = verify_at(&process, ConsensusVersion::V25, &tampered)
                .err()
                .unwrap_or_else(|| panic!("Expected the '{name}' case to be refused"));
            assert_eq!(error.to_string(), expected, "case '{name}'");
        }

        // A tampered `tvk` breaks the transition commitment.
        let Some((signature, tvk)) = fee.signature() else { bail!("Expected a signature") };
        let tampered = Fee::from_unchecked(
            fee.transition().clone(),
            fee.inclusion_root(),
            FeeAuthorization::new_signature(*signature, *tvk + Field::one()),
        );
        let error = verify_at(&process, ConsensusVersion::V25, &tampered).unwrap_err();
        assert_eq!(error.to_string(), "The fee transition commitment does not match the signature");

        // A zero root of either kind is rejected.
        for zero_root in [InclusionRoot::default(), InclusionRoot::Commitments(Field::<MainnetV0>::zero().into())] {
            assert_ne!(fee.inclusion_root(), zero_root);
            let tampered = Fee::from_unchecked(fee.transition().clone(), zero_root, fee.authorization().clone());
            let error = verify_at(&process, ConsensusVersion::V25, &tampered).unwrap_err();
            assert_eq!(error.to_string(), "The fee root must not be zero");
        }

        // The signature of another request does not authorize this transition.
        let other = snarkvm_ledger_test_helpers::sample_fee_public_signature(Field::rand(rng), rng);
        assert_ne!(other.transition().id(), fee.transition().id());
        let tampered =
            Fee::from_unchecked(fee.transition().clone(), fee.inclusion_root(), other.authorization().clone());
        let error = verify_at(&process, ConsensusVersion::V25, &tampered).unwrap_err();
        assert_eq!(error.to_string(), "The fee transition commitment does not match the signature");

        // A signed `fee_public` without its authorization is a proofless fee.
        let tampered = Fee::from_unchecked(fee.transition().clone(), fee.inclusion_root(), FeeAuthorization::None);
        assert!(verify_at(&process, ConsensusVersion::V25, &tampered).is_err());
        Ok(())
    }

    /// Every field of a `fee_public` transition and of its signature authorization, as plain values.
    #[derive(Copy, Clone)]
    struct FeeParts {
        base: u64,
        priority: u64,
        id: Field<MainnetV0>,
        payer: Address<MainnetV0>,
        total: u64,
        tpk: Group<MainnetV0>,
        tcm: Field<MainnetV0>,
        scm: Field<MainnetV0>,
        signature: Signature<MainnetV0>,
        tvk: Field<MainnetV0>,
    }

    impl FeeParts {
        /// Evaluates `fee_public` on `(base, priority, id)` for the signed `request`, without a circuit. The payer,
        /// the signature and `tvk` come from the request; the total, `tpk`, `tcm` and `scm` are computed here.
        fn evaluate(request: &Request<MainnetV0>, base: u64, priority: u64, id: Field<MainnetV0>) -> Result<Self> {
            let signature = *request.signature();
            let (payer, tvk) = (*request.signer(), *request.tvk());
            Ok(Self {
                base,
                priority,
                id,
                payer,
                total: base.wrapping_add(priority),
                tpk: (signature.compute_key().pk_sig() * signature.challenge())
                    + MainnetV0::g_scalar_multiply(&signature.response()),
                tcm: MainnetV0::hash_psd2(&[tvk])?,
                scm: MainnetV0::hash_psd2(&[payer.to_x_coordinate(), tvk])?,
                signature,
                tvk,
            })
        }

        /// Returns the signed fee with these parts. The input IDs and the output ID are computed from the
        /// plaintexts and `tcm`, so a changed part reaches the checks that follow the ID checks.
        fn to_fee(self) -> Result<Fee<MainnetV0>> {
            let program_id = ProgramID::from_str("credits.aleo")?;
            let function_name = Identifier::from_str("fee_public")?;
            let function_id = compute_function_id(&U16::new(MainnetV0::ID), &program_id, &function_name)?;
            let inputs = vec![
                public_input(function_id, Plaintext::from(Literal::U64(U64::new(self.base))), self.tcm, 0),
                public_input(function_id, Plaintext::from(Literal::U64(U64::new(self.priority))), self.tcm, 1),
                public_input(function_id, Plaintext::from(Literal::Field(self.id)), self.tcm, 2),
            ];
            let outputs =
                vec![future_output_at(program_id, function_name, function_id, self.tcm, self.payer, self.total)];
            let transition = Transition::new(program_id, function_name, inputs, outputs, self.tpk, self.tcm, self.scm)?;
            Ok(Fee::from_unchecked(
                transition,
                nonzero_state_root(),
                FeeAuthorization::new_signature(self.signature, self.tvk),
            ))
        }
    }

    /// For random amounts, IDs and signers, the native check accepts the `fee_public` transition that the circuit
    /// produces, a native evaluation produces the same transition, and a change to any one field is refused.
    #[test]
    fn test_verify_fee_signature_matches_circuit() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;
        let block_store = BlockStore::<MainnetV0, BlockMemory<_>>::open(StorageMode::new_test(None))?;

        for iteration in 0..EQUIVALENCE_ITERATIONS {
            // Sample the signer, the amounts and the ID. The first two iterations are the smallest fee and a fee
            // whose total is `u64::MAX`.
            let private_key = PrivateKey::<MainnetV0>::new(rng)?;
            let (base, priority) = match iteration {
                0 => (1, 0),
                1 => {
                    let priority = rng.random_range(1..=u64::MAX / 2);
                    (u64::MAX - priority, priority)
                }
                _ => (rng.random_range(1..=u64::MAX / 2), rng.random_range(0..=u64::MAX / 2)),
            };
            let id = Field::<MainnetV0>::rand(rng);

            // The circuit path: authorize the fee and execute it, as a proof fee is produced.
            let authorization =
                process.authorize_fee_public::<CurrentAleo, _>(&private_key, base, priority, id, rng)?;
            let request = authorization.peek_next()?;
            let (_, mut trace) = process.execute::<CurrentAleo, _>(authorization, rng)?;
            assert_eq!(trace.transitions().len(), 1);
            let transition = trace.transitions()[0].clone();

            // The native check accepts the transition of the circuit with the signature and `tvk` of the request.
            let fee = Fee::from(
                transition.clone(),
                nonzero_state_root(),
                FeeAuthorization::new_signature(*request.signature(), *request.tvk()),
            )?;
            verify_at(&process, ConsensusVersion::V25, &fee)?;

            // A native evaluation gives the transition of the circuit: the input IDs, the output future and its
            // ID, `tpk`, `tcm` and `scm`.
            let parts = FeeParts::evaluate(&request, base, priority, id)?;
            assert_eq!(parts.payer, Address::try_from(&private_key)?);
            assert_eq!(parts.to_fee()?.transition(), &transition, "iteration {iteration}");
            assert_eq!(parts.to_fee()?, fee);

            // The proof of the circuit and the signature authorize the same transition.
            if iteration < EQUIVALENCE_PROOFS {
                trace.prepare(&Query::from(&block_store))?;
                let proof_fee = trace.prove_fee::<CurrentAleo, _>(VarunaVersion::V1, rng)?;
                assert_eq!(proof_fee.transition(), &transition);
                verify_at(&process, ConsensusVersion::V25, &proof_fee)?;
                let signed_fee = trace.sign_fee(&request)?;
                assert_eq!(signed_fee.transition(), &transition);
                assert_eq!(signed_fee.authorization(), fee.authorization());
            }

            // Another signer authorizes the same amounts and ID.
            let other_key = PrivateKey::<MainnetV0>::new(rng)?;
            let other_address = Address::try_from(&other_key)?;
            let other =
                process.authorize_fee_public::<CurrentAleo, _>(&other_key, base, priority, id, rng)?.peek_next()?;
            let other_signature = *other.signature();

            // The changed values. None is zero and no sum overflows, so each case fails the check it names.
            let other_base = if base > 1 { base - 1 } else { base + 1 };
            let other_priority = if priority > 0 { priority - 1 } else { 1 };
            let signature = parts.signature;
            let with_signature = |challenge, response, compute_key| FeeParts {
                signature: Signature::from((challenge, response, compute_key)),
                ..parts
            };
            let bad_signature = "The fee signature is invalid";
            let bad_total = "The fee output future carries the wrong amount";
            let bad_tcm = "The fee transition commitment does not match the signature";
            let bad_scm = "The fee signer commitment does not match the payer and the signature";
            let cases = [
                ("amount", FeeParts { base: other_base, ..parts }, bad_total),
                (
                    "amount, with its total",
                    FeeParts { base: other_base, total: other_base + priority, ..parts },
                    bad_signature,
                ),
                ("priority", FeeParts { priority: other_priority, ..parts }, bad_total),
                (
                    "priority, with its total",
                    FeeParts { priority: other_priority, total: base + other_priority, ..parts },
                    bad_signature,
                ),
                ("id", FeeParts { id: id + Field::one(), ..parts }, bad_signature),
                ("total", FeeParts { total: parts.total ^ 1, ..parts }, bad_total),
                ("payer", FeeParts { payer: other_address, ..parts }, bad_scm),
                (
                    "payer, with its scm",
                    FeeParts {
                        payer: other_address,
                        scm: MainnetV0::hash_psd2(&[other_address.to_x_coordinate(), parts.tvk])?,
                        ..parts
                    },
                    bad_signature,
                ),
                ("tcm", FeeParts { tcm: parts.tcm + Field::one(), ..parts }, bad_tcm),
                ("scm", FeeParts { scm: parts.scm + Field::one(), ..parts }, bad_scm),
                (
                    "tpk",
                    FeeParts { tpk: parts.tpk.double(), ..parts },
                    "The fee transition public key does not match the signature",
                ),
                ("tvk", FeeParts { tvk: parts.tvk + Field::one(), ..parts }, bad_tcm),
                (
                    "challenge",
                    with_signature(
                        signature.challenge() + Scalar::one(),
                        signature.response(),
                        signature.compute_key(),
                    ),
                    bad_signature,
                ),
                (
                    "response",
                    with_signature(
                        signature.challenge(),
                        signature.response() + Scalar::one(),
                        signature.compute_key(),
                    ),
                    bad_signature,
                ),
                (
                    "compute key",
                    with_signature(signature.challenge(), signature.response(), other_signature.compute_key()),
                    bad_signature,
                ),
                ("signature of another signer", FeeParts { signature: other_signature, ..parts }, bad_signature),
                (
                    "signature and tvk of another signer",
                    FeeParts { signature: other_signature, tvk: *other.tvk(), ..parts },
                    bad_tcm,
                ),
            ];
            for (name, tampered, expected) in cases {
                let tampered = tampered.to_fee()?;
                assert_ne!(tampered, fee, "case '{name}'");
                let error = verify_at(&process, ConsensusVersion::V25, &tampered)
                    .err()
                    .unwrap_or_else(|| panic!("Expected the '{name}' case of iteration {iteration} to be refused"));
                assert_eq!(error.to_string(), expected, "case '{name}' of iteration {iteration}");
            }

            // The transition of the circuit does not pay for another deployment or execution.
            let error = process
                .verify_fee(ConsensusVersion::V25, VarunaVersion::V1, InclusionVersion::V0, &fee, id + Field::one())
                .unwrap_err();
            assert_eq!(error.to_string(), "Incorrect deployment or execution ID in the fee transition");
        }
        Ok(())
    }

    /// The inputs that the `fee_public` circuit refuses are refused by the native check, on a transition that
    /// carries a valid request signature over those inputs. The first case is a control that both accept.
    #[test]
    fn test_verify_fee_signature_refuses_what_circuit_refuses() -> Result<()> {
        let rng = &mut TestRng::default();
        let process = Process::load()?;
        let program_id = ProgramID::from_str("credits.aleo")?;
        let function_name = Identifier::from_str("fee_public")?;
        let input_types = process.get_stack(program_id)?.get_function_ref(&function_name)?.input_types();

        let private_key = PrivateKey::<MainnetV0>::new(rng)?;
        let base = rng.random_range(1..=u64::MAX / 2);
        let priority = rng.random_range(1..=u64::MAX / 2);
        let id = Field::<MainnetV0>::rand(rng);
        let cases = [
            ("control", base, priority, id, None),
            ("zero amount", 0, priority, id, Some("The fee amount must be nonzero")),
            ("zero id", base, priority, Field::zero(), Some("The fee deployment or execution ID must be nonzero")),
            ("overflow", u64::MAX, priority, id, Some("The fee amount overflows")),
        ];
        for (name, base, priority, id, expected) in cases {
            // The circuit path, on its own thread: a refusal may halt, and a halt leaves the circuit of its thread
            // in an undefined state.
            let circuit_accepts = std::thread::scope(|scope| {
                let circuit = scope.spawn(|| {
                    let rng = &mut TestRng::default();
                    let authorization =
                        process.authorize_fee_public::<CurrentAleo, _>(&private_key, base, priority, id, rng).ok()?;
                    process.execute::<CurrentAleo, _>(authorization, rng).ok().map(|_| ())
                });
                matches!(circuit.join(), Ok(Some(())))
            });
            assert_eq!(circuit_accepts, expected.is_none(), "case '{name}'");

            // The native check, on a request that the payer signed over the same inputs.
            let inputs = [
                Value::<MainnetV0>::from(Literal::U64(U64::new(base))),
                Value::from(Literal::U64(U64::new(priority))),
                Value::from(Literal::Field(id)),
            ];
            let request = Request::sign(
                &private_key,
                program_id,
                function_name,
                inputs.into_iter(),
                &input_types,
                None,
                true,
                None,
                false,
                rng,
            )?;
            assert!(request.verify(&input_types, true, None), "case '{name}'");
            let fee = FeeParts::evaluate(&request, base, priority, id)?.to_fee()?;
            let result = process.verify_fee(ConsensusVersion::V25, VarunaVersion::V1, InclusionVersion::V0, &fee, id);
            assert_eq!(result.err().map(|error| error.to_string()).as_deref(), expected, "case '{name}'");
        }
        Ok(())
    }
}
