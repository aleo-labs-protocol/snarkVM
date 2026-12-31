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

use console::{
    network::varuna_version_from_consensus,
    program::{Ciphertext, Entry},
};
use snarkvm_algorithms::{crypto_hash::Sha256Writer, snark::varuna::VarunaVersion};
use snarkvm_ledger_block::{Input, Output, Transition};
use snarkvm_ledger_store::CommitmentsTreeError;
use snarkvm_synthesizer_process::aleo_protocol_controls::{
    DEPLOYMENT_FREEZE_CONSENSUS_VERSION,
    DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
    PROTOCOL_CONTROLS_PROGRAM_ID,
    is_built_in_program,
    protocol_controls_program_id,
};
use snarkvm_synthesizer_snark::VerifyingKey;

use super::*;

/// Ensures the given iterator has no duplicate elements, and that the ledger
/// does not already contain a given item.
macro_rules! ensure_is_unique {
    ($name:expr, $self:expr, $method:ident, $iter:expr) => {
        // Ensure there are no duplicate items in the transaction.
        if has_duplicates($iter) {
            bail!("Found a duplicate {} in the transaction", $name);
        }
        // Ensure the ledger does not already contain a given item.
        for item in $iter {
            if $self.transition_store().$method(item)? {
                bail!("The {} '{}' already exists in the ledger", $name, item)
            }
        }
    };
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// The maximum number of deployments that the VM can verify in parallel.
    pub const MAX_PARALLEL_DEPLOY_VERIFICATIONS: usize = 5;
    /// The maximum number of executions to verify in parallel.
    pub const MAX_PARALLEL_EXECUTE_VERIFICATIONS: usize = 1000;

    /// Checks the deployment format even when block controls skip proof verification.
    /// Frozen deployments start at V24, after the historical stack and import checks expire.
    pub(super) fn check_deployment_syntax(
        &self,
        id: &N::TransactionID,
        deployment: &Deployment<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<DeploymentVersion> {
        // Get the deployment version.
        // This implicitly checks that the program checksum and program owner fields are set correctly.
        let version = deployment.version()?;

        // Legacy checks for old consensus versions.
        //
        // These checks do not have any long term implications on verification time because they
        // are skipped by the time we get to the latest consensus version.
        //
        // If the `CONSENSUS_VERSION` is less than `V8`, ensure that
        //   - the deployment edition is zero.
        // If the `CONSENSUS_VERSION` is less than `V9` ensure that
        //   - the deployment edition is zero or one.
        //   - the program checksum is **not** present in the deployment,
        //   - the program owner is **not** present in the deployment
        //   - the program does not use constructors, `Operand::Checksum`, `Operand::Edition`, or `Operand::ProgramOwner`
        // If the `CONSENSUS_VERSION` is less than `V11`, ensure that
        //   - the program does not include V11 syntax
        // If the `CONSENSUS_VERSION` is less than `V12`, ensure that
        //   - the program does not include V12 syntax
        // If the `CONSENSUS_VERSION` is less than `V13`, ensure that
        //   - the program does not include V13 syntax
        //   - the program does not use the external struct syntax `some_program.aleo/Struct`
        // If the `CONSENSUS_VERSION` is greater than or equal to `V13`, then verify that:
        //   - the program's mappings do not use non-existent structs.
        // If the `CONSENSUS_VERSION` is less than `V14`, ensure that
        //   - the program does not include V14 syntax (snark.verify, aleo::GENERATOR, identifier literals/types)
        //   - the argument bit size of futures does not exceed the maximum allowed size of u16::MAX.
        //   - V3 deployments (amendments) are not allowed.
        //   - the deployment has exactly one verifying key per function (no record verifying keys)
        // If the `CONSENSUS_VERSION` is less than `V25`, ensure that
        //   - the program does not include V25 syntax (`ecdsa.verify.p521.sha512`, `mldsa65.verify` or `mldsa65.verify.ctx`)
        if consensus_version < ConsensusVersion::V8 {
            ensure!(
                deployment.edition().is_zero(),
                "Invalid deployment transaction '{id}' - edition should be zero before `ConsensusVersion::V8`",
            );
        }
        if consensus_version < ConsensusVersion::V9 {
            ensure!(
                deployment.edition() <= 1,
                "Invalid deployment transaction '{id}' - edition should be zero or one for before `ConsensusVersion::V9`"
            );
            ensure!(
                deployment.program_checksum().is_none(),
                "Invalid deployment transaction '{id}' - should not contain program checksum"
            );
            ensure!(
                deployment.program_owner().is_none(),
                "Invalid deployment transaction '{id}' - should not contain program owner"
            );
            ensure!(
                !deployment.program().contains_v9_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V9`"
            );
        }
        if consensus_version < ConsensusVersion::V11 {
            ensure!(
                !deployment.program().contains_v11_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V11`"
            );
        }
        if consensus_version < ConsensusVersion::V12 {
            ensure!(
                !deployment.program().contains_v12_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V12`"
            );
        }
        if consensus_version < ConsensusVersion::V13 {
            let program = deployment.program();

            ensure!(
                !program.contains_external_struct(),
                "Invalid deployment transaction '{id}' - external structs may only be used beginning with `ConsensusVersion::V13`"
            );

            // Returns the external record that `locator` references.
            let get_external_record = |locator: &Locator<N>| {
                let external_stack = self.process.get_stack(locator.program_id())?;
                external_stack.program().get_record(locator.resource()).cloned()
            };
            // Returns the external function that `locator` references.
            let get_external_function = |locator: &Locator<N>| {
                let external_stack = self.process.get_stack(locator.program_id())?;
                external_stack.program().get_function(locator.resource())
            };
            // Returns the *external* finalize logic that `locator` references.
            let get_external_future = |locator: &Locator<N>| {
                if program.id() == locator.program_id() {
                    anyhow::bail!("external finalize logic refers to the current program")
                }
                let external_stack = self.process.get_stack(locator.program_id())?;
                external_stack
                    .program()
                    .get_function_ref(locator.resource())?
                    .finalize_logic()
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("missing finalize logic for {locator}"))
            };
            // Does this program have this struct?
            let is_local_struct = |identifier: &Identifier<N>| program.structs().contains_key(identifier);

            ensure!(
                !program.violates_pre_v13_external_record_and_future_rules(
                    &get_external_record,
                    &get_external_function,
                    &get_external_future,
                    &is_local_struct,
                ),
                "Invalid deployment transaction '{id}' - program violates pre-V13 external record or future rules"
            );
        }
        if consensus_version < ConsensusVersion::V14 {
            // V3 deployments (amendments) are not allowed before V14.
            ensure!(
                version != DeploymentVersion::V3,
                "Invalid deployment transaction '{id}' - V3 deployments are not allowed before `ConsensusVersion::V14`"
            );
            ensure!(
                !deployment.program().contains_v14_syntax()?,
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V14`"
            );
            // Check that all future argument bit sizes do not exceed the maximum allowed size of u16::MAX.
            let stack = Stack::new(&self.process, deployment.program())?;
            check_future_argument_bit_size(deployment.program(), &stack, u16::MAX as usize)?;
            // Before V14, record verifying keys are not allowed.
            let num_functions = deployment.num_functions();
            ensure!(
                deployment.verifying_keys().len() == num_functions,
                "Invalid deployment transaction '{id}' - expected {num_functions} function verifying keys before `ConsensusVersion::V14`"
            );
        }
        if consensus_version < ConsensusVersion::V15 {
            ensure!(
                !deployment.program().contains_v15_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V15`"
            );
        }
        if consensus_version < ConsensusVersion::V16 {
            ensure!(
                !deployment.program().contains_v16_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V16`"
            );
        }
        if consensus_version < ConsensusVersion::V25 {
            ensure!(
                !deployment.program().contains_v25_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V25`"
            );
        }

        // Determine if any of the array types exceed the maximum array elements.
        // Do not perform this check if the consensus version is beyond the latest version threshold for `MAX_ARRAY_ELEMENTS`.
        if let Some((latest_version_threshold, _)) = N::MAX_ARRAY_ELEMENTS.last()
            && consensus_version < *latest_version_threshold
        {
            let max_array_elements = consensus_config_value_by_version!(N, MAX_ARRAY_ELEMENTS, consensus_version)
                .ok_or_else(|| anyhow!("Missing consensus config value: MAX_ARRAY_ELEMENTS"))?;
            ensure!(
                !deployment.program().exceeds_max_array_size(u32::try_from(max_array_elements)?),
                "Invalid deployment transaction '{id}' - program contains an array that exceeds the maximum allowed size of {max_array_elements} elements",
            );
        }

        Ok(version)
    }

    /// Creates the cache key for a transaction using the given prepared
    /// execution stacks.
    /// Note: If any of these stacks are updated in the VM
    /// while `check_transaction` is running, the cache key will be outdated.
    /// The cache key should therefore be checked at the end of
    /// `check_transaction`.
    pub fn create_cache_key_with_stacks(
        transaction: &Transaction<N>,
        execution_stacks: &IndexMap<ProgramID<N>, Arc<Stack<N>>>,
        consensus_version: ConsensusVersion,
        is_inclusion_v2: bool,
    ) -> Result<TransactionCacheKey<N>> {
        // Get the program checksums.
        let program_checksums = transaction
            .transitions()
            .map(|transition| {
                let stack = execution_stacks
                    .get(transition.program_id())
                    .ok_or_else(|| anyhow!("Missing stack for transition program '{}'", transition.program_id()))?;
                let edition = *stack.program_edition();
                let amendment_count = stack.program_amendment_count();
                Ok((*stack.program_checksum(), edition, amendment_count, consensus_version))
            })
            .collect::<Result<Vec<_>>>()?;
        // Return the cache key.
        Ok((transaction.id(), program_checksums, is_inclusion_v2))
    }

    /// Creates the cache key for the proof of a fee, given the verifying key and the public inputs
    /// that `Process::verify_fee_transition` returns for the fee.
    /// Returns `None` if the batch sizes of the proof do not match the proof.
    ///
    /// The hash covers the three arguments that `Trace::verify_fee_proof` takes with the versions:
    /// the fee, the verifying key and the public inputs. It covers all the bytes of the fee, because
    /// the transition ID of a fee does not commit to its proof or to its global state root.
    fn create_fee_cache_key(
        fee: &Fee<N>,
        verifying_key: &VerifyingKey<N>,
        inputs: &[N::Field],
        consensus_version: ConsensusVersion,
        inclusion_version: InclusionVersion,
    ) -> Result<Option<FeeCacheKey>> {
        // The bytes of a proof hold its batch sizes in place of the lengths of its vectors.
        if fee.proof().is_some_and(|proof| proof.check_batch_sizes().is_err()) {
            return Ok(None);
        }
        let mut hasher = Sha256Writer::default();
        fee.write_le(&mut hasher)?;
        verifying_key.write_le(&mut hasher)?;
        u64::try_from(inputs.len())?.write_le(&mut hasher)?;
        inputs.write_le(&mut hasher)?;
        Ok(Some((hasher.finalize(), consensus_version, inclusion_version)))
    }

    /// Verifies the given fee. The proof is not verified if `verified_fees` holds it.
    /// Returns the cache key of the proof, if this call verified the proof and the proof has a cache key.
    /// A signature-authorized fee has no proof: it is verified in full on every call, and has no cache key.
    fn verify_fee_with_cache(
        &self,
        consensus_version: ConsensusVersion,
        varuna_version: VarunaVersion,
        inclusion_version: InclusionVersion,
        fee: &Fee<N>,
        deployment_or_execution_id: Field<N>,
    ) -> Result<Option<FeeCacheKey>> {
        // Verify the fee transition, and retrieve the verifying key and the public inputs for the fee proof.
        // A signature-authorized fee is verified in full here, and has no proof to verify or to record.
        let Some((verifying_key, inputs)) =
            self.process.verify_fee_transition(consensus_version, fee, deployment_or_execution_id)?
        else {
            return Ok(None);
        };
        // Find the fee proof in the verified-fees cache. A fee proof that has no cache key is verified.
        let cache_key = Self::create_fee_cache_key(fee, &verifying_key, &inputs, consensus_version, inclusion_version)
            .unwrap_or(None);
        if cache_key.as_ref().is_some_and(|cache_key| self.verified_fees.read().contains(cache_key)) {
            return Ok(None);
        }
        // Verify the fee proof with the verifying key and the public inputs that the cache key covers.
        Trace::verify_fee_proof(varuna_version, inclusion_version, (verifying_key, vec![inputs]), fee)?;
        Ok(cache_key)
    }

    /// Verifies the list of transactions in the VM. On failure, returns an error.
    pub fn check_transactions<R: CryptoRng + Rng>(
        &self,
        transactions: &[(&Transaction<N>, Option<Field<N>>)],
        rng: &mut R,
    ) -> Result<()> {
        // Separate the transactions into deploys and executions.
        let (deployments, executions): (Vec<_>, Vec<_>) = transactions.iter().partition(|(tx, _)| tx.is_deploy());
        // Chunk the deploys and executions into groups for parallel verification.
        let deployments_for_verification = deployments.chunks(Self::MAX_PARALLEL_DEPLOY_VERIFICATIONS);
        let executions_for_verification = executions.chunks(Self::MAX_PARALLEL_EXECUTE_VERIFICATIONS);

        // Verify the transactions in batches.
        for transactions in deployments_for_verification.chain(executions_for_verification) {
            // Ensure each transaction is well-formed and unique.
            let rngs = (0..transactions.len()).map(|_| StdRng::from_seed(rng.random())).collect::<Vec<_>>();
            cfg_iter!(transactions).zip(rngs).try_for_each(|((transaction, rejected_id), mut rng)| {
                self.check_transaction(transaction, *rejected_id, &mut rng)
                    .map_err(|e| anyhow!("Invalid transaction found in the transactions list: {e}"))
            })?;
        }

        Ok(())
    }
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Ensures that the transaction is well formed and serializes to at most `max_transaction_size` bytes.
    pub(super) fn ensure_transaction_size(transaction: &Transaction<N>, max_transaction_size: usize) -> Result<()> {
        // Count the bytes without storing them: the sink accepts every byte, so the writer fails only
        // when the limit is exceeded, as it would when writing into a buffer.
        if let Err(error) = transaction.write_le(LimitedWriter::new(std::io::sink(), max_transaction_size)) {
            bail!("Transaction '{}' is not well-formed: {error}", transaction.id())
        }
        Ok(())
    }

    /// Ensures the compute spend of the transaction `id` is within the transaction spend limit at
    /// `consensus_version`. The error names the transaction as `kind`.
    pub(super) fn ensure_within_transaction_spend_limit(
        kind: &str,
        id: &N::TransactionID,
        compute_spend: u64,
        consensus_version: ConsensusVersion,
    ) -> Result<()> {
        let transaction_spend_limit = consensus_config_value_by_version!(N, TRANSACTION_SPEND_LIMIT, consensus_version)
            .ok_or_else(|| anyhow!("Failed to fetch transaction spend limit"))?;
        ensure!(
            compute_spend <= transaction_spend_limit,
            "{kind} '{id}' exceeds the transaction spend limit with compute_spend: '{compute_spend}'"
        );
        Ok(())
    }

    /// Returns an error if `transaction` uses the built-in freeze program at a version that does not
    /// allow the use.
    ///
    /// Before [`DEPLOYMENT_FREEZE_CONSENSUS_VERSION`], a transaction is refused if it has a transition
    /// of the program, including a nested or dynamic call, or deploys a program that imports it.
    /// Every process loads the program, but before that version a node must behave as one without it.
    ///
    /// From [`DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`], a transaction is refused if it has a
    /// transition of the program, including a nested or dynamic call: the deployment freeze vote is
    /// a `protocol_vote` built-in transaction. A program may still import the program, to read its
    /// mappings.
    ///
    /// `consensus_version` is the version at the current tip.
    pub(super) fn ensure_protocol_controls_program_is_active(
        transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<()> {
        if consensus_version >= DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION {
            let program_id = protocol_controls_program_id::<N>();
            ensure!(
                transaction.transitions().all(|transition| transition.program_id() != &program_id),
                "Transaction '{}' executes '{PROTOCOL_CONTROLS_PROGRAM_ID}', whose votes are 'protocol_vote' built-in transactions",
                transaction.id()
            );
            return Ok(());
        }
        if consensus_version >= DEPLOYMENT_FREEZE_CONSENSUS_VERSION {
            return Ok(());
        }
        let program_id = protocol_controls_program_id::<N>();
        ensure!(
            transaction.transitions().all(|transition| transition.program_id() != &program_id),
            "Transaction '{}' executes '{PROTOCOL_CONTROLS_PROGRAM_ID}' before it is active",
            transaction.id()
        );
        if let Transaction::Deploy(id, _, _, deployment, _) = transaction {
            ensure!(
                !deployment.program().imports().contains_key(&program_id),
                "Invalid deployment transaction '{id}' - '{PROTOCOL_CONTROLS_PROGRAM_ID}' cannot be imported before it is active"
            );
        }
        Ok(())
    }

    /// Ensures that a deployment uses no syntax that the given consensus version does not allow yet.
    ///
    /// A block stores the program of a rejected deployment, and a node on a build that predates the syntax
    /// cannot decode that block. So `should_abort_transaction` runs this for every deployment, including one
    /// that is frozen or that a block lists as rejected without `check_transaction`. A gate for syntax that
    /// released builds cannot decode belongs here, not only in `check_transaction`. A gate for retired syntax
    /// belongs only in `check_transaction`, so that a frozen deployment that uses it is rejected and pays its fee.
    pub(super) fn ensure_deployment_syntax_is_active(
        transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<()> {
        if let Transaction::Deploy(id, _, _, deployment, _) = transaction
            && consensus_version < ConsensusVersion::V25
        {
            ensure!(
                !deployment.program().contains_v25_syntax(),
                "Invalid deployment transaction '{id}' - program uses syntax that is not allowed before `ConsensusVersion::V25`"
            );
            // `check_transaction` also applies the lower limits of earlier versions.
            Self::ensure_program_arrays_fit(id, deployment.program(), Self::max_array_elements_before_v25()?)?;
        }
        Ok(())
    }

    /// Ensures that the transitions of a transaction carry no array that the given consensus version does not allow
    /// yet.
    ///
    /// A block stores the transitions of a rejected execution, and a node on a build that predates the larger arrays
    /// cannot decode that block. `check_speculate` reconstructs a rejected execution without `check_transaction`, so
    /// `should_abort_transaction` runs this for every transaction.
    pub(super) fn ensure_transition_arrays_are_active(
        transaction: &Transaction<N>,
        consensus_version: ConsensusVersion,
    ) -> Result<()> {
        if consensus_version >= ConsensusVersion::V25 {
            return Ok(());
        }
        let max_array_elements = Self::max_array_elements_before_v25()?;
        for transition in transaction.transitions() {
            ensure!(
                !transition_exceeds_max_array_size(transition, max_array_elements),
                "Invalid transaction '{}' - transition '{}' carries an array that exceeds the maximum allowed size of {max_array_elements} elements",
                transaction.id(),
                transition.id(),
            );
        }
        Ok(())
    }

    /// Ensures that no execution or fee of a transaction holds a record commitments root, unless a transaction for
    /// the block after the block at `latest_block_height` proves inclusion V2.
    ///
    /// A block stores the root of a rejected execution, and of its fee, with its kind, and a node on a build that
    /// predates the kind cannot decode that block. `check_speculate` reconstructs a rejected execution without
    /// `check_transaction`, so `should_abort_transaction` runs this for every transaction.
    pub(super) fn ensure_commitments_roots_are_active(
        transaction: &Transaction<N>,
        latest_block_height: u32,
    ) -> Result<()> {
        if InclusionVersion::is_v2_for_next_block::<N>(latest_block_height)? {
            return Ok(());
        }
        ensure!(
            transaction.inclusion_roots().all(|root| !root.is_commitments()),
            "Invalid transaction '{}' - a record commitments root is not allowed before inclusion V2",
            transaction.id()
        );
        Ok(())
    }

    /// Ensures that a transaction carries no short identity that the block at `block_height` may not hold.
    ///
    /// The transitions of an execution or a fee never carry a short identity. The program of a deployment carries
    /// one only outside its proved functions and closures, and only from `IDENTITY_CONSENSUS_VERSION`.
    ///
    /// A block stores the program of a rejected deployment and the transitions of a rejected execution, and a node
    /// on a build that predates short identities cannot decode that block. So `should_abort_transaction` runs this
    /// for every transaction, including one that is rejected without `check_transaction`.
    pub(super) fn ensure_identities_are_active(transaction: &Transaction<N>, block_height: u32) -> Result<()> {
        if let Transaction::Deploy(_, _, _, deployment, _) = transaction {
            deployment.program().check_identity_literals(N::identities_active(block_height))?;
        }
        for transition in transaction.transitions() {
            ensure!(
                !transition_contains_identity(transition),
                "Invalid transaction '{}' - transition '{}' carries a short identity",
                transaction.id(),
                transition.id(),
            );
        }
        Ok(())
    }

    /// Ensures that no array type declared in the program of deployment `id` has more than `max_array_elements`.
    fn ensure_program_arrays_fit(id: &N::TransactionID, program: &Program<N>, max_array_elements: usize) -> Result<()> {
        ensure!(
            !program.exceeds_max_array_size(u32::try_from(max_array_elements)?),
            "Invalid deployment transaction '{id}' - program contains an array that exceeds the maximum allowed size of {max_array_elements} elements",
        );
        Ok(())
    }

    /// Returns the largest number of elements that an array may have before `ConsensusVersion::V25`.
    ///
    /// No build released before V25 decodes a larger array, at any consensus version. A lower limit could abort a
    /// transaction that an existing block lists as rejected.
    fn max_array_elements_before_v25() -> Result<usize> {
        consensus_config_value_by_version!(N, MAX_ARRAY_ELEMENTS, ConsensusVersion::V24)
            .ok_or_else(|| anyhow!("Missing consensus config value: MAX_ARRAY_ELEMENTS"))
    }

    /// Verifies the transaction in the VM. On failure, returns an error.
    #[inline]
    pub fn check_transaction<R: CryptoRng + Rng>(
        &self,
        transaction: &Transaction<N>,
        rejected_id: Option<Field<N>>,
        rng: &mut R,
    ) -> Result<()> {
        let timer = timing_span!("VM::check_transaction").entered();

        // Get the current block height for consensus version checks.
        let current_block_height = self.block_store().current_block_height();

        /* Transaction */

        // Ensure that the transaction carries no short identity where the next block may not hold one.
        Self::ensure_identities_are_active(transaction, current_block_height.saturating_add(1))?;

        // Get the maximum transaction size for the current consensus version.
        let max_transaction_size = consensus_config_value!(N, MAX_TRANSACTION_SIZE, current_block_height)
            .ok_or(anyhow!("Failed to fetch maximum transaction size"))?;
        // Ensure that the transaction is well formed and does not exceed the maximum size.
        Self::ensure_transaction_size(transaction, max_transaction_size)?;

        // Ensure the transaction ID is unique.
        if self.block_store().contains_transaction_id(&transaction.id())? {
            bail!("Transaction '{}' already exists in the ledger", transaction.id())
        }

        // A built-in transaction has no proof and no fee transition: check it for the block after the tip.
        if let Transaction::Builtin(_, signed) = transaction {
            return self.check_builtin_for_next_block(transaction, signed, rejected_id, current_block_height);
        }

        // A signed execution has no proof and no fee transition: check it for the block after the tip.
        if let Transaction::SignedExecution(_, signed) = transaction {
            return self.check_signed_execution_for_next_block(transaction, signed, rejected_id, current_block_height);
        }

        // Compute the Merkle root of the transaction.
        // Debug-mode only, as the `Transaction` constructor recomputes the transaction ID at initialization.
        #[cfg(debug_assertions)]
        match transaction.to_root() {
            // Ensure the transaction ID is correct.
            Ok(root) if *transaction.id() != root => bail!("Incorrect transaction ID ({})", transaction.id()),
            Ok(_) => (),
            Err(error) => {
                bail!("Failed to compute the Merkle root of the transaction: {error}\n{transaction}");
            }
        };
        timing_event!("Verify the transaction ID");

        /* Transition */

        // Ensure the transition IDs are unique.
        ensure_is_unique!("transition ID", self, contains_transition_id, transaction.transition_ids());

        /* Input */

        // Ensure the input IDs are unique.
        ensure_is_unique!("input ID", self, contains_input_id, transaction.input_ids());
        // Ensure the serial numbers are unique.
        ensure_is_unique!("serial number", self, contains_serial_number, transaction.serial_numbers());
        // Ensure the tags are unique.
        ensure_is_unique!("tag", self, contains_tag, transaction.tags());

        /* Output */

        // Ensure the output IDs are unique.
        ensure_is_unique!("output ID", self, contains_output_id, transaction.output_ids());
        // Ensure the commitments are unique.
        ensure_is_unique!("commitment", self, contains_commitment, transaction.commitments());
        // Ensure the nonces are unique.
        ensure_is_unique!("nonce", self, contains_nonce, transaction.nonces());

        /* Metadata */

        // Ensure the transition public keys are unique.
        ensure_is_unique!("transition public key", self, contains_tpk, transaction.transition_public_keys());
        // Ensure the transition commitments are unique.
        ensure_is_unique!("transition commitment", self, contains_tcm, transaction.transition_commitments());

        timing_event!("Check for duplicate elements");

        // Get the consensus version.
        let consensus_version = N::CONSENSUS_VERSION(current_block_height)?;

        // Before the deployment freeze version, refuse a transaction that uses the built-in freeze
        // program. Like the other version gates in this function, this uses the version at the current
        // tip, so the program is usable from the block after the activation block, by which time the VM
        // has initialized its mappings. From the version of the built-in deployment freeze vote, refuse
        // a transaction that executes the program. The first block of that version extends a tip
        // before it, so it is the last block that may hold such a transaction.
        Self::ensure_protocol_controls_program_is_active(transaction, consensus_version)?;

        Self::ensure_commitments_roots_are_active(transaction, current_block_height)?;

        // Fetch all required stacks for transition checks once, and reuse them for static import checks.
        // This is just a partial performance optimization, dynamic calls will fetch fresh Stacks.
        // Starting at ConsensusVersion::V18, we also include first-level imports for the record-existance
        // check.
        let include_direct_imports = consensus_version >= ConsensusVersion::V18;
        let execution_stacks = self.process.get_stacks(transaction.transitions(), include_direct_imports)?;

        // Perform a check relevant to the V8 migration on the execution.
        // TODO: this can be pruned in the future with an appropriate documentation strategy.
        for stack in execution_stacks.values() {
            let program_id = stack.program_id();
            // Get the program edition.
            let edition = stack.program_edition();
            // If the consensus version is V8 or greater and any of the component programs (except for the built-in programs)
            //   - have edition 0
            //   - and the program does not have a constructor.
            // then fail.
            if consensus_version >= ConsensusVersion::V8
                && !is_built_in_program(program_id)
                && edition.is_zero()
                && !stack.program().contains_constructor()
            {
                bail!(
                    "Invalid transaction '{}' - the program edition for '{program_id}' cannot be zero for `ConsensusVersion::V8` or greater. Please redeploy the program.",
                    transaction.id()
                );
            }
        }

        // Construct the transaction checksum.
        let checksum = Data::<Transaction<N>>::Buffer(transaction.to_bytes_le()?.into()).to_checksum::<N>()?;

        // Prepare the cache key.
        let is_inclusion_v2 = InclusionVersion::is_v2_for_next_block::<N>(current_block_height)?;
        let cache_key =
            Self::create_cache_key_with_stacks(transaction, &execution_stacks, consensus_version, is_inclusion_v2)?;

        // Check if the transaction exists in the partially-verified cache.
        let is_partially_verified = self.partially_verified_transactions.read().peek(&cache_key) == Some(&checksum)
            || is_pre_accepted_testnet_transaction::<N>(transaction.id());

        // Verify the fee.
        self.check_fee(transaction, rejected_id, is_partially_verified)?;

        // Next, verify the deployment or execution.
        match transaction {
            Transaction::Deploy(id, deployment_id, owner, deployment, _) => {
                // Sanity check that the program is not `credits.aleo`.
                ensure!(deployment.program_id() != &ProgramID::credits(), "Cannot deploy 'credits.aleo'");
                // The built-in freeze program, like `credits.aleo`, cannot be deployed, upgraded or amended.
                // Its name contains "aleo", so a deployment of it at edition 0 is refused anyway.
                ensure!(
                    deployment.program_id() != &protocol_controls_program_id::<N>(),
                    "Cannot deploy, upgrade or amend '{PROTOCOL_CONTROLS_PROGRAM_ID}'"
                );
                // Verify the signature corresponds to the transaction ID.
                ensure!(owner.verify(*deployment_id), "Invalid owner signature for deployment transaction '{id}'");

                let version = self.check_deployment_syntax(id, deployment, consensus_version)?;
                Self::ensure_deployment_syntax_is_active(transaction, consensus_version)?;
                if consensus_version >= ConsensusVersion::V25 {
                    ensure!(
                        !deployment.program().contains_snark_verify(),
                        "Invalid deployment transaction '{id}' - program uses `snark.verify` or `snark.verify.batch`, which are not allowed from `ConsensusVersion::V25`"
                    );
                }

                // Checks required for current and future consensus versions (>= V9).
                //
                // These validations enforce rules introduced in newer consensus versions.
                // Unlike legacy checks, they have lasting implications on verification time
                // and cannot be skipped for recent or future versions.
                //
                // If the `CONSENSUS_VERSION` is greater than or equal to `V9`, then verify that:
                //   - the program checksum is present in the deployment
                //   - the program owner is present in the deployment (except for V3 amendments)
                // If the `CONSENSUS_VERSION` is greater than or equal to `V13`, then verify that:
                //   - the program's mappings do not use non-existent structs.
                // If the `CONSENSUS_VERSION` is greater than or equal to `V14`, then verify that:
                //   - the deployment has one verifying key per function and one per record
                // If the `CONSENSUS_VERSION` is greater than or equal to `V15`, ensure that
                //   - the closures in the program do not output Records, DynamicRecords or ExternalRecords.
                if consensus_version >= ConsensusVersion::V9 {
                    ensure!(
                        deployment.program_checksum().is_some(),
                        "Invalid deployment transaction '{id}' - missing program checksum"
                    );
                    // V3 deployments (amendments) do not include a program owner in the deployment.
                    if version != DeploymentVersion::V3 {
                        ensure!(
                            deployment.program_owner().is_some(),
                            "Invalid deployment transaction '{id}' - missing program owner"
                        );
                    }
                }
                if consensus_version >= ConsensusVersion::V12 {
                    ensure!(
                        !deployment.program().contains_string_type(),
                        "Invalid deployment transaction '{id}' - program uses string type after `ConsensusVersion::V12`"
                    );
                }
                if consensus_version >= ConsensusVersion::V13 {
                    self.process.mapping_types_exist(deployment.program())?;
                }
                if consensus_version >= ConsensusVersion::V14 {
                    let num_functions = deployment.num_functions();
                    let num_records = deployment.program().records().len();
                    let expected = num_functions + num_records;
                    ensure!(
                        deployment.verifying_keys().len() == expected,
                        "Invalid deployment transaction '{id}' - expected {num_functions} function and {num_records} record verifying keys after `ConsensusVersion::V14`"
                    );
                }
                if consensus_version >= ConsensusVersion::V15 {
                    // At V15+, closures must not output Records, ExternalRecords or DynamicRecords.
                    use console::program::RegisterType;
                    for closure in deployment.program().closures().values() {
                        for output in closure.outputs() {
                            ensure!(
                                !matches!(
                                    output.register_type(),
                                    RegisterType::Record(..)
                                        | RegisterType::ExternalRecord(..)
                                        | RegisterType::DynamicRecord
                                ),
                                "Invalid deployment transaction '{id}' - closure '{}' outputs a record type, which is not allowed at `ConsensusVersion::V15` or later",
                                closure.name()
                            );
                        }
                    }
                }
                if consensus_version >= ConsensusVersion::V20 {
                    // Bound the size in bits of every plaintext type declared in the program. This runs
                    // before deployment verification samples values, since sampling walks the leaves of
                    // the declared type.
                    let max_plaintext_type_bits =
                        consensus_config_value!(N, MAX_PLAINTEXT_TYPE_SIZE_IN_BITS, current_block_height).ok_or_else(
                            || anyhow!("Missing consensus config value: MAX_PLAINTEXT_TYPE_SIZE_IN_BITS"),
                        )?;
                    let stack = Stack::new(&self.process, deployment.program())?;
                    let identities = N::identities_active(current_block_height.saturating_add(1));
                    let previous = if identities && self.contains_program(deployment.program_id()) {
                        Some(self.process.get_stack(deployment.program_id())?)
                    } else {
                        None
                    };
                    check_program_plaintext_sizes(
                        deployment.program(),
                        &stack,
                        max_plaintext_type_bits,
                        identities,
                        previous.as_ref().map(|stack| stack.program()),
                    )?;
                }

                // Determine if any of the array types exceed the maximum array elements.
                // Do not perform this check if the consensus version is beyond the latest version threshold for `MAX_ARRAY_ELEMENTS`.
                if let Some((latest_version_threshold, _)) = N::MAX_ARRAY_ELEMENTS.last()
                    && consensus_version < *latest_version_threshold
                {
                    let max_array_elements = consensus_config_value!(N, MAX_ARRAY_ELEMENTS, current_block_height)
                        .ok_or_else(|| anyhow!("Missing consensus config value: MAX_ARRAY_ELEMENTS"))?;
                    Self::ensure_program_arrays_fit(id, deployment.program(), max_array_elements)?;
                }

                // Ensure the program size is bounded properly based on the current block height.
                deployment.program().check_program_size(current_block_height)?;

                // Ensure the program writes do not exceed the maximum allowed based on the current block height.
                deployment.program().check_program_writes(current_block_height)?;

                // If the program owner exists in the deployment, then verify that it matches the owner in the transaction.
                if let Some(given_owner) = deployment.program_owner() {
                    // Ensure the program owner matches the owner in the transaction.
                    ensure!(
                        given_owner == owner.address(),
                        "The program owner in the deployment did not match the owner in the transaction\n('[{}]' != '[{}]')",
                        given_owner,
                        owner.address()
                    );
                }

                // Determine if the program is in the storage or process.
                let is_program_in_storage = self.transaction_store().contains_program_id(deployment.program_id())?;
                let is_program_in_process = self.contains_program(deployment.program_id());

                // Handle V3 amendments separately from V1/V2 deployments.
                if version == DeploymentVersion::V3 {
                    // For `V3` (amendment) deployments, check that:
                    // - The program already exists in the store and process.
                    // - The existing program, checksum, and edition matches the one in the deployment.

                    // Check that the program exists.
                    ensure!(
                        is_program_in_storage,
                        "Invalid deployment transaction '{id}' - program does not exist in the store"
                    );
                    ensure!(
                        is_program_in_process,
                        "Invalid deployment transaction '{id}' - program does not exist in the process"
                    );

                    // Get the existing program.
                    let stack = self.process.get_stack(deployment.program_id())?;
                    let existing_program = stack.program();

                    // Ensure the existing program matches the deployment program.
                    ensure!(
                        existing_program == deployment.program(),
                        "Invalid deployment transaction '{id}' - new program does not match the existing program"
                    );
                    // Ensure the existing program checksum matches the deployment checksum.
                    // Note: This unwrap is safe since `V3` deployments always have a program checksum.
                    ensure!(
                        existing_program.to_checksum() == deployment.program_checksum().unwrap(),
                        "Invalid deployment transaction '{id}' - program checksum does not match the existing program checksum"
                    );
                    // Ensure the existing program edition matches the deployment edition.
                    ensure!(
                        *stack.program_edition() == deployment.edition(),
                        "Invalid deployment transaction '{id}' - program edition does not match the existing program edition"
                    );

                    // Ensure at least one VK (function or translation) has changed or been added.
                    // This prevents spam amendments that don't actually modify anything.
                    // Note: `deployment.verifying_keys()` returns the unified vector of
                    // function and record (translation) VKs, so this covers both.
                    let mut has_vk_change = false;
                    for (name, (new_vk, _)) in deployment.verifying_keys() {
                        match stack.get_verifying_key(name) {
                            Ok(existing_vk) => {
                                if *new_vk != existing_vk {
                                    has_vk_change = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                // New VK added.
                                has_vk_change = true;
                                break;
                            }
                        }
                    }

                    ensure!(
                        has_vk_change,
                        "Invalid deployment transaction '{id}' - amendment must add or modify at least one verifying key"
                    );
                } else {
                    // If the edition is zero, then check that:
                    //  - The program does not exist in the store or process.
                    //  - The program contains a constructor.
                    // Otherwise, check that:
                    //  - The program exists in the store and process.
                    //  - The new edition increments the old edition by 1.
                    //  - If the new program does not contain a constructor
                    //      - the existing program does not have a constructor
                    //      - the new program exactly matches the existing program
                    //      - the edition is exactly one.
                    //  - Otherwise, if the new program contains a constructor.
                    //      - the existing program has a constructor.
                    //      - if the consensus version is V10 or greater, then check that each function's **record** output registers match the existing program.
                    //      - Note. Constructor validity is checked at a later point.
                    //      - Note. The remaining syntactic checks on upgrades are done in `Stack::check_upgrade_is_valid`.
                    match deployment.edition() {
                        0 => {
                            // Ensure the program ID does not already exist in the store.
                            ensure!(
                                !is_program_in_storage,
                                "Program ID '{}' is already deployed",
                                deployment.program_id()
                            );
                            // Ensure the program does not already exist in the process.
                            ensure!(!is_program_in_process, "Program ID '{}' already exists", deployment.program_id());
                            // Ensure that the program contains a constructor if the program is deployed after `ConsensusVersion::V9`.
                            if consensus_version >= ConsensusVersion::V9 {
                                // Check that the program contains a constructor.
                                ensure!(
                                    deployment.program().contains_constructor(),
                                    "Invalid deployment transaction '{id}' - a new program after `ConsensusVersion::V9` must contain a constructor"
                                );
                            }
                        }
                        new_edition => {
                            // Check that the program exists.
                            ensure!(
                                is_program_in_storage,
                                "Invalid deployment transaction '{id}' - program does not exist in the store"
                            );
                            ensure!(
                                is_program_in_process,
                                "Invalid deployment transaction '{id}' - program does not exist in the process"
                            );
                            // Get the existing program.
                            // It should be the case that the stored program matches the process program.
                            let stack = self.process.get_stack(deployment.program_id())?;
                            let existing_program = stack.program();
                            // Check that the new edition increments the old edition by 1.
                            let old_edition = *stack.program_edition();
                            let expected_edition = old_edition.checked_add(1).ok_or_else(|| {
                                anyhow!("Invalid deployment transaction '{id}' - next edition overflows")
                            })?;
                            ensure!(
                                expected_edition == new_edition,
                                "Invalid deployment transaction '{id}' - next edition ('{new_edition}') does not match the expected edition ('{expected_edition}')",
                            );

                            // Validate the deployment depending on whether the program has a constructor.
                            // The exact rules are listed above.
                            match deployment.program().contains_constructor() {
                                false => {
                                    // Check that the existing program does not have a constructor.
                                    ensure!(
                                        !existing_program.contains_constructor(),
                                        "Invalid deployment transaction '{id}' - the existing program has a constructor, but the deployment program does not"
                                    );
                                    // Ensure the new program matches the old program.
                                    ensure!(
                                        existing_program == deployment.program(),
                                        "Invalid deployment transaction '{id}' - new program does not match the old program"
                                    );
                                    // Ensure that the new edition is exactly one.
                                    ensure!(
                                        new_edition == 1,
                                        "Invalid deployment transaction '{id}' - programs without constructors can only be re-deployed one time."
                                    );
                                }
                                true => {
                                    // Ensure the existing program has a constructor.
                                    ensure!(
                                        existing_program.contains_constructor(),
                                        "Invalid deployment transaction '{id}' - the existing program does not have a constructor, but the deployment program does"
                                    );
                                    // If the consensus version is V10 or greater, then check that each function's **record** output registers match the existing program.
                                    if consensus_version >= ConsensusVersion::V10
                                        && let Err(e) = check_output_register_indices_unchanged(
                                            existing_program,
                                            deployment.program(),
                                        )
                                    {
                                        bail!("Invalid deployment transaction '{id}' - {e}")
                                    }
                                }
                            }
                        }
                    }

                    // Enforce the syntax restrictions on the programs based on the current consensus version.
                    // Note: We do not enforce this restriction for programs with non-zero editions without constructors, since they may have been deployed before the restrictions were introduced.
                    //  However, we do enforce that programs with edition one, EXACTLY match their previous edition.
                    if deployment.edition() == 0 || deployment.program().contains_constructor() {
                        // Check restricted keywords for the consensus version.
                        deployment.program().check_restricted_keywords_for_consensus_version(consensus_version)?;
                        // Perform additional program checks if the consensus version is V7 or beyond.
                        if consensus_version >= ConsensusVersion::V7 {
                            deployment.program().check_program_naming_structure()?;
                        }
                    }
                    // Check that the program does not make any calls to `credits.aleo/upgrade`.
                    // Note: This is safe to check for programs deployed before `ConsensusVersion::V8` because `credits.aleo/upgrade` was not yet introduced.
                    deployment.program().check_external_calls_to_credits_upgrade()?;
                }

                // Verify the deployment if it has not been verified before.
                if !is_partially_verified {
                    // Verify the deployment.
                    match try_vm_runtime(|| self.check_deployment_internal(deployment, rng)) {
                        Ok(result) => result?,
                        Err(_) => bail!("VM safely halted transaction '{id}' during verification"),
                    }
                }
            }
            Transaction::Execute(id, execution_id, execution, _) => {
                // Ensure the execution was not previously rejected (replay attack prevention).
                if self.block_store().contains_rejected_deployment_or_execution_id(execution_id)? {
                    bail!("Transaction '{id}' contains a previously rejected execution")
                }

                // Ensure that the transaction does not exceed the maximum number of finalize operations.
                // A transaction can include at most `2^FINALIZE_ID_DEPTH` finalize operations total (across *all* transitions).
                // This check is needed because `MAX_WRITES * MAX_TRANSITIONS` can exceed that Merkle-tree capacity.
                let max_finalize_operations = 2u16.saturating_pow(FINALIZE_ID_DEPTH as u32);
                let total_writes = transaction
                    .transitions()
                    .map(|t| -> Result<u16> {
                        let stack = execution_stacks
                            .get(t.program_id())
                            .ok_or_else(|| anyhow!("Missing stack for transition program '{}'", t.program_id()))?;
                        let program = stack.program();
                        Ok(program
                            .get_function_ref(t.function_name())?
                            .finalize_logic()
                            .map_or(0, FinalizeCore::num_writes))
                    })
                    .try_fold(0u16, |acc, r| Ok::<u16, Error>(acc.saturating_add(r?)))?;
                ensure!(
                    total_writes <= max_finalize_operations,
                    "Transaction '{id}' exceeds the maximum number of finalize operations: {total_writes} > {max_finalize_operations}"
                );

                // Verify the execution.
                match try_vm_runtime(|| {
                    self.check_execution_internal(execution, &execution_stacks, is_partially_verified)
                }) {
                    Ok(result) => result?,
                    Err(_) => bail!("VM safely halted transaction '{id}' during verification"),
                }
            }
            Transaction::Fee(..) => { /* no-op */ }
            Transaction::Builtin(id, _) => bail!("Built-in transaction '{id}' is checked by 'check_builtin_at'"),
            Transaction::SignedExecution(id, _) => {
                bail!("Signed execution '{id}' is checked by 'check_signed_execution_at'")
            }
        }

        // Because the Stacks in the Process may have changed, recreate the cache key.
        let execution_stacks = transaction
            .transitions()
            .map(|t| Ok((*t.program_id(), self.process.get_stack(t.program_id())?)))
            .collect::<Result<IndexMap<_, _>>>()?;
        let current_block_height = self.block_store().current_block_height();
        let consensus_version = N::CONSENSUS_VERSION(current_block_height).unwrap();
        let is_inclusion_v2 = InclusionVersion::is_v2_for_next_block::<N>(current_block_height)?;
        let new_cache_key =
            Self::create_cache_key_with_stacks(transaction, &execution_stacks, consensus_version, is_inclusion_v2)?;
        let cache_key_unchanged = cache_key == new_cache_key;

        // If the above checks have passed, against the same cache key, and this
        // is not a fee transaction, then add the transaction ID to the
        // partially-verified transactions cache.
        if !matches!(transaction, Transaction::Fee(..)) && !is_partially_verified && cache_key_unchanged {
            self.partially_verified_transactions.write().push(cache_key, checksum);
        }

        timing_event!("Verify the transaction");
        drop(timer);
        Ok(())
    }

    /// Verifies the `fee` in the given transaction. On failure, returns an error.
    ///
    /// If `is_partially_verified` is set, the fee transition and its proof or signature are not verified. If
    /// `verified_fees` holds the fee, only the fee proof is not verified. Every check that depends on
    /// the ledger still runs.
    #[inline]
    pub fn check_fee(
        &self,
        transaction: &Transaction<N>,
        rejected_id: Option<Field<N>>,
        is_partially_verified: bool,
    ) -> Result<()> {
        let current_height = self.block_store().current_block_height();
        let consensus_version = N::transaction_fee_version(current_height)?;
        match transaction {
            Transaction::Deploy(id, deployment_id, _, deployment, fee) => {
                // Ensure the rejected ID is not present.
                ensure!(rejected_id.is_none(), "Transaction '{id}' should not have a rejected ID (deployment)");
                // Compute the minimum deployment cost.
                let (minimum_cost, cost_details) = deployment_cost(&self.process, deployment, consensus_version)?;
                // Ensure the compute cost does not exceed the transaction spend limit.
                // Comparison logic before ConsensusVersion::V10 has been pruned to simplify the code.
                if consensus_version >= ConsensusVersion::V10 {
                    let compute_spend = deploy_compute_cost_in_microcredits(cost_details, consensus_version);
                    Self::ensure_within_transaction_spend_limit("Transaction", id, compute_spend, consensus_version)?;
                }
                // Ensure the fee is sufficient to cover the cost.
                if *fee.base_amount()? < minimum_cost {
                    bail!(
                        "Transaction '{id}' has an insufficient base fee (deployment) - has {}, requires {minimum_cost} microcredits",
                        *fee.base_amount()?
                    )
                }
                // Verify the fee.
                self.check_fee_internal(fee, *deployment_id, is_partially_verified)?;
            }
            Transaction::Execute(id, execution_id, execution, fee) => {
                // Ensure the rejected ID is not present.
                ensure!(rejected_id.is_none(), "Transaction '{id}' should not have a rejected ID (execution)");
                // If the transaction contains only 1 transition, and the transition is a split or upgrade, then the fee can be skipped.
                let is_fee_required =
                    !(execution.len() == 1 && (transaction.contains_split() || transaction.contains_upgrade()));
                // Verify the fee.
                if let Some(fee) = fee {
                    // If the fee is required, then check that the base fee amount is satisfied.
                    if is_fee_required {
                        // Compute the minimum execution cost.
                        let (minimum_cost, cost_details) = execution_cost(&self.process, execution, consensus_version)?;
                        // Ensure the compute cost does not exceed the transaction spend limit.
                        // Comparison logic before ConsensusVersion::V10 has been pruned to simplify the code.
                        if consensus_version >= ConsensusVersion::V10 {
                            let compute_spend = execute_compute_cost_in_microcredits(cost_details, consensus_version);
                            Self::ensure_within_transaction_spend_limit(
                                "Transaction",
                                id,
                                compute_spend,
                                consensus_version,
                            )?;
                        }
                        // Ensure the fee is sufficient to cover the cost.
                        if *fee.base_amount()? < minimum_cost {
                            bail!(
                                "Transaction '{id}' has an insufficient base fee (execution) - has {}, requires {minimum_cost} microcredits",
                                *fee.base_amount()?
                            )
                        }
                    } else {
                        // Ensure the base fee amount is zero.
                        ensure!(*fee.base_amount()? == 0, "Transaction '{id}' has a non-zero base fee (execution)");
                    }
                    // Verify the fee.
                    self.check_fee_internal(fee, *execution_id, is_partially_verified)?;
                } else {
                    // Ensure the fee can be safely skipped.
                    ensure!(!is_fee_required, "Transaction '{id}' is missing a fee (execution)");
                }
            }
            // A built-in transaction is checked in full here, as `check_transaction` checks it.
            Transaction::Builtin(_, signed) => {
                self.check_builtin_for_next_block(transaction, signed, rejected_id, current_height)?;
            }
            // A signed execution is checked in full here, as `check_transaction` checks it.
            Transaction::SignedExecution(_, signed) => {
                self.check_signed_execution_for_next_block(transaction, signed, rejected_id, current_height)?;
            }
            // Note: This transaction type does not need to check the fee amount, because:
            //  1. The fee is guaranteed to be non-zero by the constructor of `Transaction::Fee`.
            //  2. The fee may be less that the deployment or execution cost, as this is a valid reason it was rejected.
            Transaction::Fee(id, fee) => {
                // Verify the fee.
                match rejected_id {
                    Some(rejected_id) => self.check_fee_internal(fee, rejected_id, is_partially_verified)?,
                    None => bail!("Transaction '{id}' is missing a rejected ID (fee)"),
                }
            }
        }
        Ok(())
    }
}

impl<N: Network, C: ConsensusStorage<N>> VM<N, C> {
    /// Verifies the given deployment. On failure, returns an error.
    ///
    /// Note: This is an internal check only. To ensure all components of the deployment are checked,
    /// use `VM::check_transaction` instead.
    #[inline]
    fn check_deployment_internal<R: CryptoRng + Rng>(&self, deployment: &Deployment<N>, rng: &mut R) -> Result<()> {
        // Deployment verification uses the stored block height. On an activation block, the constructor
        // runs under the new rules before deployment verification starts using them on the next block.
        let block_height = self.block_store().current_block_height();
        let consensus_version = N::CONSENSUS_VERSION(block_height)?;

        macro_rules! logic {
            ($process:expr, $network:path, $aleo:path) => {{
                // Prepare the deployment.
                let deployment = cast_ref!(&deployment as Deployment<$network>);
                // Verify the deployment.
                $process.verify_deployment::<$aleo, _>(consensus_version, &deployment, rng)
            }};
        }

        // Process the logic.
        let timer = timing_span!("VM::check_deployment").entered();
        let result = process!(self, logic).map_err(|error| anyhow!("Deployment verification failed - {error}"));
        drop(timer);
        result
    }

    /// Verifies the given execution. On failure, returns an error.
    ///
    /// Note: This is an internal check only. To ensure all components of the execution are checked,
    /// use `VM::check_transaction` instead.
    #[inline]
    fn check_execution_internal(
        &self,
        execution: &Execution<N>,
        execution_stacks: &IndexMap<ProgramID<N>, Arc<Stack<N>>>,
        is_partially_verified: bool,
    ) -> Result<()> {
        let timer = timing_span!("VM::check_execution").entered();

        // Retrieve the block height.
        let block_height = self.block_store().current_block_height();

        // Ensure the execution does not contain any restricted transitions.
        if self.restrictions.contains_restricted_transitions(execution, block_height) {
            bail!("Execution verification failed - restricted transition found");
        }

        // Determine which consensus version to use.
        let consensus_version = N::CONSENSUS_VERSION(block_height)?;
        // Determine which Varuna version to use.
        let varuna_version = varuna_version_from_consensus(consensus_version);
        // Determine the inclusion version to use.
        let inclusion_root = execution.inclusion_root();
        let inclusion_version =
            self.inclusion_version(block_height, consensus_version, &inclusion_root, execution.transitions())?;

        // Perform checks if the execution contains `credits.aleo/upgrade`.
        if execution.transitions().any(|t| t.is_upgrade()) {
            // Do not allow `credits.aleo/upgrade` calls on the previous inclusion version or until after the migration block has passed.
            if matches!(inclusion_version, InclusionVersion::V0) {
                bail!("Execution verification failed - `credits.aleo/upgrade` cannot be called yet");
            }
            // Do not allow upgrades to be callable by other programs.
            // This is to prevent local records from being upgraded, which would ignore the record block height checks.
            // Nothing else enforces this: a program that calls `credits.aleo/upgrade` can be deployed and executed.
            if execution.transitions().len() > 1 {
                bail!("Execution verification failed - `credits.aleo/upgrade` cannot be called by another program");
            }
        }

        // Verify the execution proof, if it has not been partially-verified before.
        let verification = match is_partially_verified {
            true => Ok(()),
            false => Process::verify_execution(
                consensus_version,
                varuna_version,
                inclusion_version,
                execution,
                execution_stacks,
            ),
        };
        timing_event!("Verify the execution");

        // Ensure the root of the execution exists in the block store.
        let result = match verification {
            // Ensure the root exists among the roots of the inclusion version.
            Ok(()) => match self.accepts_root(inclusion_version, &inclusion_root) {
                Ok(true) => Ok(()),
                Ok(false) => {
                    bail!("Execution verification failed - {} does not exist (yet)", root_name(inclusion_version))
                }
                Err(error) => bail!("Execution verification failed - {error}"),
            },
            Err(error) => bail!("Execution verification failed - {error}"),
        };
        timing_event!("Check the root of the execution");
        drop(timer);
        result
    }

    /// Verifies the given fee. On failure, returns an error.
    ///
    /// Note: This is an internal check only. To ensure all components of the fee are checked,
    /// use `VM::check_fee` instead.
    #[inline]
    pub(super) fn check_fee_internal(
        &self,
        fee: &Fee<N>,
        deployment_or_execution_id: Field<N>,
        is_partially_verified: bool,
    ) -> Result<()> {
        let timer = timing_span!("VM::check_fee").entered();

        // Ensure the fee does not exceed the limit.
        let fee_amount = fee.amount()?;
        ensure!(*fee_amount <= N::MAX_FEE, "Fee verification failed: fee exceeds the maximum limit");

        // Retrieve the block height.
        let block_height = self.block_store().current_block_height();

        // Determine which Varuna version to use.
        let consensus_version = N::CONSENSUS_VERSION(block_height)?;
        let varuna_version = varuna_version_from_consensus(consensus_version);
        // Determine the inclusion version to use.
        let inclusion_root = fee.inclusion_root();
        let inclusion_version =
            self.inclusion_version(block_height, consensus_version, &inclusion_root, [fee.transition()])?;

        // Check the kind of the fee authorization for every fee, also for one that is not verified again: a
        // signature authorizes only a `fee_public` transition, and only from `ConsensusVersion::V25`.
        if fee.authorization().is_signature() {
            ensure!(fee.is_fee_public(), "A 'fee_private' transition cannot be authorized by a signature");
            ensure!(
                consensus_version >= ConsensusVersion::V25,
                "A signature-authorized fee is not accepted before consensus version V25"
            );
        }

        // Verify the fee, if the transaction has not been partially-verified before.
        // `cache_key` is `Some` only if this call verified the fee proof.
        let (verification, cache_key) = match is_partially_verified {
            true => (Ok(()), None),
            false => match try_vm_runtime(|| {
                self.verify_fee_with_cache(
                    consensus_version,
                    varuna_version,
                    inclusion_version,
                    fee,
                    deployment_or_execution_id,
                )
            }) {
                Ok(Ok(cache_key)) => (Ok(()), cache_key),
                Ok(Err(error)) => (Err(error), None),
                Err(_) => bail!("VM safely halted during fee verification"),
            },
        };
        timing_event!("Verify the fee");

        // TODO (howardwu): This check is technically insufficient. Consider moving this upstream
        //  to the speculation layer.
        // If the fee is public, check the confirmed account balance.
        if fee.is_fee_public() {
            // Retrieve the payer.
            let Some(payer) = fee.payer() else {
                bail!("Fee verification failed: fee is public, but the payer is missing");
            };
            // Retrieve the account balance of the payer.
            let Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) =
                self.finalize_store().get_value_confirmed(
                    ProgramID::from_str("credits.aleo")?,
                    Identifier::from_str("account")?,
                    &Plaintext::from(Literal::from(payer)),
                )?
            else {
                bail!("Fee verification failed: fee is public, but the payer account balance is missing");
            };
            // Ensure the balance is sufficient.
            ensure!(balance >= fee_amount, "Fee verification failed: insufficient balance");
        }

        // Ensure the root of the fee exists in the block store, among the roots of the inclusion version.
        let result = match verification {
            Ok(()) => match self.accepts_root(inclusion_version, &inclusion_root) {
                Ok(true) => Ok(()),
                Ok(false) => match inclusion_version {
                    InclusionVersion::V0 | InclusionVersion::V1 => {
                        bail!("Fee verification failed - State root {inclusion_root} not found")
                    }
                    InclusionVersion::V2 { .. } => {
                        bail!("Fee verification failed - Record commitments root {inclusion_root} not found")
                    }
                },
                Err(error) => bail!("Fee verification failed - Storage error - {error}"),
            },
            Err(error) => bail!("Fee verification failed - {error}"),
        };
        timing_event!("Check the root of the fee");

        // Record the fee proof only after every check above has passed. The proof of a public fee does not
        // bind its global state root, so a record made before the root check lets one proof fill the cache.
        if let (Ok(()), Some(cache_key)) = (&result, cache_key) {
            self.verified_fees.write().push(cache_key, ());
        }
        drop(timer);
        result
    }

    /// Returns the inclusion version that verifies `transitions`, of an execution or a fee that holds `root`, for the
    /// block after the latest block. `block_height` is the height of the latest block, and `consensus_version` is its
    /// consensus version.
    ///
    /// Reads the inclusion V2 upgrade leaf index from the block store only for inclusion V2, and only if a
    /// `credits.aleo` transition spends a record. Fails if that read fails.
    fn inclusion_version<'a>(
        &self,
        block_height: u32,
        consensus_version: ConsensusVersion,
        root: &InclusionRoot<N>,
        transitions: impl IntoIterator<Item = &'a Transition<N>>,
    ) -> Result<InclusionVersion> {
        Self::select_inclusion_version(block_height, consensus_version, root, transitions, || {
            Query::<N, C::BlockStorage>::upgrade_leaf_index_from_block_store(self.block_store())
        })
    }

    /// Returns the inclusion version that verifies `transitions`, of an execution or a fee that holds `root`, for the
    /// block after the block at `block_height`. `consensus_version` is the consensus version of `block_height`.
    ///
    /// The kind of `root` selects the version, see `Self::is_inclusion_v2`. A global state root selects V0 or V1,
    /// by the height and the consensus version alone.
    ///
    /// Calls `upgrade_leaf_index` only for inclusion V2, and only if a `credits.aleo` transition spends a record:
    /// the upgrade leaf index is a public input of such a record alone.
    fn select_inclusion_version<'a>(
        block_height: u32,
        consensus_version: ConsensusVersion,
        root: &InclusionRoot<N>,
        transitions: impl IntoIterator<Item = &'a Transition<N>>,
        upgrade_leaf_index: impl FnOnce() -> Result<u32, CommitmentsTreeError<N>>,
    ) -> Result<InclusionVersion> {
        if Self::is_inclusion_v2(block_height, root)? {
            let spends_credits_record = transitions
                .into_iter()
                .any(|transition| transition.is_credits() && transition.serial_numbers().next().is_some());
            let upgrade_leaf_index = match spends_credits_record {
                true => Some(upgrade_leaf_index().map_err(|error| {
                    anyhow!("Cannot verify a record spent by 'credits.aleo' without the upgrade leaf index - {error}")
                })?),
                false => None,
            };
            return Ok(InclusionVersion::V2 { upgrade_leaf_index });
        }
        let is_network_behind_upgrade_height = block_height < N::INCLUSION_UPGRADE_HEIGHT()?;
        match (ConsensusVersion::V1..=ConsensusVersion::V7).contains(&consensus_version)
            || is_network_behind_upgrade_height
        {
            true => Ok(InclusionVersion::V0),
            false => Ok(InclusionVersion::V1),
        }
    }

    /// Returns `true` if inclusion V2 verifies an execution or a fee that holds `root`, for the block after the block
    /// at `block_height`: if that block is at `ConsensusVersion::V25` or later, and `root` is a record commitments
    /// root. The execution and the fee of one transaction can have different inclusion versions.
    ///
    /// No consensus version ends the use of a global state root. A consensus version that ends it must gate the
    /// selection here: a global state root then no longer selects V0 or V1.
    fn is_inclusion_v2(block_height: u32, root: &InclusionRoot<N>) -> Result<bool> {
        Ok(InclusionVersion::is_v2_for_next_block::<N>(block_height)? && root.is_commitments())
    }

    /// Returns `true` if an execution or a fee can carry `root` under `inclusion_version`.
    ///
    /// `root` is looked up as its kind alone. V0 and V1 accept a known global state root, and V2 accepts a record
    /// commitments anchor.
    ///
    /// No consensus version ends the use of a global state root. A consensus version that ends it must gate the
    /// selection of the inclusion version in `Self::is_inclusion_v2`, not this lookup.
    fn accepts_root(&self, inclusion_version: InclusionVersion, root: &InclusionRoot<N>) -> Result<bool> {
        match (inclusion_version, root) {
            (InclusionVersion::V0 | InclusionVersion::V1, InclusionRoot::State(root)) => {
                self.block_store().contains_state_root(root)
            }
            (InclusionVersion::V2 { .. }, InclusionRoot::Commitments(root)) => {
                self.block_store().contains_commitments_root(root).map_err(CommitmentsTreeError::into_anyhow)
            }
            (InclusionVersion::V0 | InclusionVersion::V1, InclusionRoot::Commitments(_))
            | (InclusionVersion::V2 { .. }, InclusionRoot::State(_)) => Ok(false),
        }
    }

    /// Returns `true` if the block store recognizes each root in `transaction` under the next block's rules.
    /// The execution and fee are checked independently, each as `Self::is_inclusion_v2` selects for its root, see
    /// `Self::accepts_root`.
    ///
    /// The header of a signed transaction carries a global state root at every height.
    pub fn contains_transaction_roots(&self, transaction: &Transaction<N>) -> Result<bool> {
        if let Some(header) = transaction.intent_header() {
            return self.block_store().contains_state_root(&header.state_root);
        }
        let block_height = self.block_store().current_block_height();
        // The lookup of a root does not depend on the upgrade leaf index, or on which of V0 and V1 is selected.
        let accepts_root = |root: InclusionRoot<N>| {
            let inclusion_version = match Self::is_inclusion_v2(block_height, &root)? {
                true => InclusionVersion::V2 { upgrade_leaf_index: None },
                false => InclusionVersion::V1,
            };
            self.accepts_root(inclusion_version, &root)
        };
        if let Some(execution) = transaction.execution()
            && !accepts_root(execution.inclusion_root())?
        {
            return Ok(false);
        }
        if let Some(fee) = transaction.fee_transition()
            && !accepts_root(fee.inclusion_root())?
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Returns the name of the kind of root that an execution or a fee carries under `inclusion_version`.
fn root_name(inclusion_version: InclusionVersion) -> &'static str {
    match inclusion_version {
        InclusionVersion::V0 | InclusionVersion::V1 => "global state root",
        InclusionVersion::V2 { .. } => "record commitments root",
    }
}

/// Returns `true` if a public or constant value of `transition` contains a short identity.
fn transition_contains_identity<N: Network>(transition: &Transition<N>) -> bool {
    transition.inputs().iter().any(|input| match input {
        Input::Constant(_, value) | Input::Public(_, value) => value.as_ref().is_some_and(Plaintext::contains_identity),
        Input::Private(..)
        | Input::Record(..)
        | Input::ExternalRecord(..)
        | Input::DynamicRecord(..)
        | Input::RecordWithDynamicID(..)
        | Input::ExternalRecordWithDynamicID(..) => false,
    }) || transition.outputs().iter().any(|output| match output {
        Output::Constant(_, value) | Output::Public(_, value) => {
            value.as_ref().is_some_and(Plaintext::contains_identity)
        }
        Output::Record(_, _, value, _) | Output::RecordWithDynamicID(_, _, value, _, _) => {
            value.as_ref().is_some_and(|record| {
                record.data().values().any(|entry| match entry {
                    Entry::Constant(value) | Entry::Public(value) => value.contains_identity(),
                    Entry::Private(_) => false,
                })
            })
        }
        Output::Future(_, value) => value.as_ref().is_some_and(|future| future.contains_identity()),
        Output::Private(..)
        | Output::ExternalRecord(..)
        | Output::DynamicRecord(..)
        | Output::ExternalRecordWithDynamicID(..) => false,
    })
}

/// Returns `true` if a value of `transition` contains an array of more than `max_array_elements` elements.
fn transition_exceeds_max_array_size<N: Network>(transition: &Transition<N>, max_array_elements: usize) -> bool {
    let plaintext = |plaintext: &Plaintext<N>| plaintext_exceeds_max_array_size(plaintext, max_array_elements);
    let record = |record: &Record<N, Ciphertext<N>>| {
        record.data().values().any(|entry| match entry {
            Entry::Constant(value) | Entry::Public(value) => plaintext(value),
            Entry::Private(_) => false,
        })
    };
    transition.inputs().iter().any(|input| match input {
        Input::Constant(_, value) | Input::Public(_, value) => value.as_ref().is_some_and(plaintext),
        Input::Private(..)
        | Input::Record(..)
        | Input::ExternalRecord(..)
        | Input::DynamicRecord(..)
        | Input::RecordWithDynamicID(..)
        | Input::ExternalRecordWithDynamicID(..) => false,
    }) || transition.outputs().iter().any(|output| match output {
        Output::Constant(_, value) | Output::Public(_, value) => value.as_ref().is_some_and(plaintext),
        Output::Record(_, _, value, _) | Output::RecordWithDynamicID(_, _, value, _, _) => {
            value.as_ref().is_some_and(record)
        }
        Output::Future(_, value) => {
            value.as_ref().is_some_and(|future| future_exceeds_max_array_size(future.arguments(), max_array_elements))
        }
        Output::Private(..)
        | Output::ExternalRecord(..)
        | Output::DynamicRecord(..)
        | Output::ExternalRecordWithDynamicID(..) => false,
    })
}

/// Returns `true` if the arguments of a future contain an array of more than `max_array_elements` elements.
fn future_exceeds_max_array_size<N: Network>(arguments: &[Argument<N>], max_array_elements: usize) -> bool {
    arguments.iter().any(|argument| match argument {
        Argument::Plaintext(value) => plaintext_exceeds_max_array_size(value, max_array_elements),
        Argument::Future(future) => future_exceeds_max_array_size(future.arguments(), max_array_elements),
        Argument::DynamicFuture(future) => future
            .arguments()
            .as_ref()
            .is_some_and(|arguments| future_exceeds_max_array_size(arguments, max_array_elements)),
    })
}

/// Returns `true` if `plaintext` contains an array of more than `max_array_elements` elements.
fn plaintext_exceeds_max_array_size<N: Network>(plaintext: &Plaintext<N>, max_array_elements: usize) -> bool {
    match plaintext {
        Plaintext::Literal(..) => false,
        Plaintext::Struct(members, _) => {
            members.values().any(|member| plaintext_exceeds_max_array_size(member, max_array_elements))
        }
        Plaintext::Array(elements, _) => {
            elements.len() > max_array_elements
                || elements.iter().any(|element| plaintext_exceeds_max_array_size(element, max_array_elements))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "slow"]
    fn test_signed_fee_activation_and_replay() -> Result<()> {
        use crate::vm::test_helpers::{self, CurrentNetwork};
        let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        ensure!(height != u32::MAX, "This test requires a scheduled V25 activation");
        let rng = &mut TestRng::fixed(5301);
        let mut vm = test_helpers::sample_vm_at_height(height - 2, rng);
        let payer = test_helpers::sample_genesis_private_key();
        let id = Field::from_u64(53);
        let auth = vm.authorize_fee_public(&payer, 100_000, 2, id, rng)?;
        let signed = test_helpers::sign_fee_authorization(&vm, auth.replicate(), rng)?;
        let proven = test_helpers::prove_fee_authorization(&vm, auth, rng)?;
        assert_eq!(signed.transition(), proven.transition());
        assert!(signed.signature().is_some());
        assert!(proven.proof().is_some());
        assert!(vm.check_fee_internal(&signed, id, false).is_err());
        vm.check_fee_internal(&proven, id, false)?;
        test_helpers::advance_vm_to_height(&mut vm, payer, height - 1, rng);
        assert!(vm.check_fee_internal(&signed, id, false).is_err());
        assert!(vm.check_fee_internal(&signed, id, true).is_err());
        vm.check_fee_internal(&proven, id, false)?;
        assert_eq!(CurrentNetwork::transaction_fee_version(height - 1)?, ConsensusVersion::V24);
        test_helpers::advance_vm_to_height(&mut vm, payer, height, rng);
        for fee in [signed, proven] {
            let replay = Fee::from_bytes_le(&fee.to_bytes_le()?)?;
            assert_eq!(fee, replay);
            vm.check_fee_internal(&replay, id, false)?;
            assert!(vm.check_fee_internal(&replay, id + Field::one(), false).is_err());
        }
        let default = vm.execute_fee_authorization(vm.authorize_fee_public(&payer, 100_000, 2, id, rng)?, None, rng)?;
        assert!(default.signature().is_some());
        Ok(())
    }

    use console::account::ViewKey;

    use console::{
        account::Address,
        algorithms::{ECDSASignature, Keccak256},
        program::{DynamicFuture, Future},
        types::Field,
    };
    use snarkvm_ledger_block::{FeeAuthorization, Input, Transaction, Transition};
    use snarkvm_ledger_test_helpers::{execution_transaction_with_flipped_root_kind, fee_with_flipped_root_kind};
    use snarkvm_synthesizer_snark::Proof;
    use snarkvm_utilities::bytes_from_bits_le;

    use k256::elliptic_curve::Generate;

    type CurrentNetwork = test_helpers::CurrentNetwork;

    #[test]
    fn test_values_exceed_max_array_size() {
        let byte = Plaintext::<CurrentNetwork>::from(Literal::U8(U8::new(0)));
        let array = |elements: Vec<Plaintext<CurrentNetwork>>| Plaintext::Array(elements, Default::default());
        let structure = |member: Plaintext<CurrentNetwork>| {
            Plaintext::Struct(
                [(Identifier::from_str("member").unwrap(), member)].into_iter().collect(),
                Default::default(),
            )
        };
        let max = 16;
        // The limit bounds the length of each array, not the number of elements in all of them.
        for (plaintext, expected) in [
            (byte.clone(), false),
            (array(vec![byte.clone(); max]), false),
            (array(vec![byte.clone(); max + 1]), true),
            (array(vec![array(vec![byte.clone(); max]); max]), false),
            (array(vec![structure(array(vec![byte.clone(); max + 1]))]), true),
            (structure(array(vec![byte.clone(); max])), false),
        ] {
            assert_eq!(plaintext_exceeds_max_array_size(&plaintext, max), expected, "{plaintext}");
            let future =
                Future::new(ProgramID::from_str("testing.aleo").unwrap(), Identifier::from_str("run").unwrap(), vec![
                    Argument::Plaintext(plaintext.clone()),
                ]);
            let zero = Field::zero();
            let dynamic = DynamicFuture::new_unchecked(
                zero,
                zero,
                zero,
                zero,
                Some(vec![Argument::Plaintext(plaintext.clone())]),
            );
            for arguments in
                [vec![Argument::Plaintext(plaintext.clone())], vec![Argument::Future(future.clone())], vec![
                    Argument::DynamicFuture(dynamic),
                ]]
            {
                assert_eq!(future_exceeds_max_array_size(&arguments, max), expected, "{plaintext}");
            }
        }
    }

    #[test]
    #[ignore = "slow"]
    fn test_varuna_v3_transaction_boundary() {
        let rng = &mut TestRng::fixed(3104);
        let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V21).expect("valid test fixture");
        let mut vm = test_helpers::sample_vm_at_height(height - 1, rng);
        let private_key = test_helpers::sample_genesis_private_key();
        let address = Address::try_from(&private_key).expect("valid test fixture");
        let inputs = [
            Value::from_str(&address.to_string()).expect("valid test fixture"),
            Value::from_str("1u64").expect("valid test fixture"),
        ];
        let legacy = vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .expect("valid test fixture");
        vm.check_transaction(&legacy, None, rng).expect("valid test fixture");
        let legacy_cache_key = create_cache_key_for_test(&vm, &legacy);
        assert!(vm.partially_verified_transactions.read().peek(&legacy_cache_key).is_some());
        let (legacy_execution_id, legacy_fee) = execution_id_and_fee(&legacy);
        let legacy_fee_cache_key = create_fee_cache_key_for_test(&vm, &legacy_fee, legacy_execution_id);
        assert!(vm.verified_fees.read().contains(&legacy_fee_cache_key));

        test_helpers::advance_vm_to_height(&mut vm, private_key, height, rng);
        assert!(vm.partially_verified_transactions.read().peek(&legacy_cache_key).is_none());
        assert!(!vm.verified_fees.read().contains(&legacy_fee_cache_key));
        assert_ne!(legacy_cache_key, create_cache_key_for_test(&vm, &legacy));
        assert!(vm.check_transaction(&legacy, None, rng).is_err());
        let Transaction::Execute(_, _, execution, Some(fee)) = &legacy else {
            panic!("Expected execution and fee");
        };
        let stacks = vm.process().get_stacks(execution.transitions(), true).expect("valid test fixture");
        assert!(vm.check_execution_internal(execution, &stacks, false).is_err());
        assert!(vm.check_fee_internal(fee, execution.to_execution_id().expect("valid test fixture"), false).is_err());

        let upgraded = vm
            .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)
            .expect("valid test fixture");
        vm.check_transaction(&upgraded, None, rng).expect("valid test fixture");
        let block = test_helpers::sample_next_block(&vm, &private_key, &[upgraded], rng).expect("valid test fixture");
        assert_eq!(block.transactions().num_accepted(), 1);
        vm.add_next_block(&block).expect("valid test fixture");
    }

    #[test]
    #[ignore = "slow"]
    fn test_varuna_v3_inclusion_and_deployment_boundary() -> Result<()> {
        let rng = &mut TestRng::fixed(3107);
        let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V21)?;
        let mut vm = test_helpers::sample_vm_at_height(height - 2, rng);
        let private_key = test_helpers::sample_genesis_private_key();
        let address = Address::try_from(&private_key)?;
        let view_key = ViewKey::try_from(&private_key)?;
        let inputs = [Value::from_str(&address.to_string())?, Value::from_str("100000000u64")?];
        let funding = (0..2)
            .map(|_| {
                vm.execute(
                    &private_key,
                    ("credits.aleo", "transfer_public_to_private"),
                    inputs.iter(),
                    None,
                    0,
                    None,
                    rng,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let block = test_helpers::sample_next_block(&vm, &private_key, &funding, rng)?;
        assert_eq!(block.transactions().num_accepted(), 2);
        vm.add_next_block(&block)?;
        let records = block.records().map(|(_, record)| record.decrypt(&view_key)).collect::<Result<Vec<_>>>()?;
        assert_eq!(records.len(), 2);
        let inputs =
            [Value::Record(records[0].clone()), Value::from_str(&address.to_string())?, Value::from_str("1u64")?];
        let legacy = vm.execute(
            &private_key,
            ("credits.aleo", "transfer_private"),
            inputs.iter(),
            Some(records[1].clone()),
            0,
            None,
            rng,
        )?;
        vm.check_transaction(&legacy, None, rng)?;
        let program = Program::from_str(
            r"
program version_migration.aleo;
constructor:
    assert.eq true true;
function identity:
    input r0 as field.private;
    output r0 as field.private;
",
        )?;
        let legacy_deploy = vm.deploy(&private_key, &program, None, 0, None, rng)?;
        vm.check_transaction(&legacy_deploy, None, rng)?;

        test_helpers::advance_vm_to_height(&mut vm, private_key, height, rng);
        assert!(vm.check_transaction(&legacy, None, rng).is_err());
        assert!(vm.check_transaction(&legacy_deploy, None, rng).is_err());
        let Transaction::Execute(_, _, execution, Some(fee)) = &legacy else {
            panic!("Expected execution and fee");
        };
        let stacks = vm.process().get_stacks(execution.transitions(), true)?;
        assert!(vm.check_execution_internal(execution, &stacks, false).is_err());
        assert!(vm.check_fee_internal(fee, execution.to_execution_id()?, false).is_err());

        let upgraded = vm.execute(
            &private_key,
            ("credits.aleo", "transfer_private"),
            inputs.iter(),
            Some(records[1].clone()),
            0,
            None,
            rng,
        )?;
        vm.check_transaction(&upgraded, None, rng)?;

        // Reuse the original deployment and certificates, replacing only its fee proof.
        let Transaction::Deploy(_, _, owner, deployment, _) = &legacy_deploy else {
            panic!("Expected deployment");
        };
        vm.check_deployment_internal(deployment, rng)?;
        let authorization = vm.authorize_fee_public(
            &private_key,
            *legacy_deploy.base_fee_amount()?,
            0,
            deployment.to_deployment_id()?,
            rng,
        )?;
        let fee = vm.execute_fee_authorization(authorization, None, rng)?;
        let upgraded_deploy = Transaction::from_deployment(*owner, deployment.as_ref().clone(), fee)?;
        vm.check_transaction(&upgraded_deploy, None, rng)?;
        let block = test_helpers::sample_next_block(&vm, &private_key, &[upgraded, upgraded_deploy], rng)?;
        assert_eq!(block.transactions().num_accepted(), 2);
        vm.add_next_block(&block)?;
        Ok(())
    }

    #[test]
    #[ignore = "slow"]
    fn test_varuna_v3_snark_instructions_boundary() {
        use console::{program::Register, types::U8};
        use snarkvm_algorithms::snark::varuna::VarunaVersion;
        use snarkvm_synthesizer_process::FinalizeRegisters;
        use snarkvm_synthesizer_program::{FinalizeGlobalState, Operand, RegistersTrait, SnarkVerification};
        use snarkvm_synthesizer_snark::{ProvingKey, UniversalSRS};
        use std::sync::OnceLock;

        fn check<const VARIANT: u8>() {
            let rng = &mut TestRng::fixed(3105);
            let assignment = snarkvm_synthesizer_snark::test_helpers::sample_assignment();
            let srs = UniversalSRS::<CurrentNetwork>::load().expect("valid test fixture");
            let (pk, vk) = srs.to_circuit_key("test", &assignment).expect("valid test fixture");
            let bytes = |bytes: Vec<u8>| {
                Plaintext::Array(
                    bytes
                        .into_iter()
                        .map(|byte| Plaintext::from(Literal::U8(U8::<CurrentNetwork>::new(byte))))
                        .collect(),
                    OnceLock::new(),
                )
            };
            let vk_bytes = vk.to_bytes_le().expect("valid test fixture");
            let vk_len = vk_bytes.len();
            let one = Field::<CurrentNetwork>::one();
            let input = Plaintext::Array(vec![Plaintext::from(Literal::Field(one)); 2], OnceLock::new());
            for version in [VarunaVersion::V1, VarunaVersion::V2, VarunaVersion::V3] {
                let proof = if VARIANT == 0 {
                    pk.prove("test", version, &assignment, rng).expect("valid test fixture")
                } else {
                    ProvingKey::prove_batch("test", version, &[(pk.clone(), vec![assignment.clone(); 2])], rng)
                        .expect("valid test fixture")
                };
                let proof_bytes = proof.to_bytes_le().expect("valid test fixture");
                let proof_len = proof_bytes.len();
                let (opcode, key_type, input_type, key_value, input_value) = if VARIANT == 0 {
                    (
                        "snark.verify",
                        format!("[u8; {vk_len}u32]"),
                        "[field; 2u32]",
                        bytes(vk_bytes.clone()),
                        input.clone(),
                    )
                } else {
                    (
                        "snark.verify.batch",
                        format!("[[u8; {vk_len}u32]; 1u32]"),
                        "[[[field; 2u32]; 2u32]; 1u32]",
                        Plaintext::Array(vec![bytes(vk_bytes.clone())], OnceLock::new()),
                        Plaintext::Array(
                            vec![Plaintext::Array(vec![input.clone(); 2], OnceLock::new())],
                            OnceLock::new(),
                        ),
                    )
                };
                let program = Program::<CurrentNetwork>::from_str(&format!(
                    r"
program version_check.aleo;
function verify:
    input r0 as {key_type}.private;
    input r1 as u8.private;
    input r2 as {input_type}.private;
    input r3 as [u8; {proof_len}u32].private;
    async verify r0 r1 r2 r3 into r4;
    output r4 as version_check.aleo/verify.future;
finalize verify:
    input r0 as {key_type}.public;
    input r1 as u8.public;
    input r2 as {input_type}.public;
    input r3 as [u8; {proof_len}u32].public;
    {opcode} r0 r1 r2 r3 into r4;
"
                ))
                .expect("valid test fixture");
                let process = Process::<CurrentNetwork>::load().expect("valid test fixture");
                let stack = Stack::new(&process, &program).expect("valid test fixture");
                let name = Identifier::from_str("verify").expect("valid test fixture");
                let instruction =
                    SnarkVerification::<CurrentNetwork, VARIANT>::parse(&format!("{opcode} r0 r1 r2 r3 into r4"))
                        .expect("valid test fixture")
                        .1;
                let activation = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V21).expect("valid test fixture");
                for height in [activation - 1, activation, activation + 1] {
                    let state = FinalizeGlobalState::from(u64::from(height), height, None, [0; 32], None, None);
                    let mut registers = FinalizeRegisters::new(
                        state,
                        None,
                        name,
                        stack.get_finalize_types(&name).expect("valid test fixture"),
                        None,
                        Default::default(),
                    );
                    let values = [
                        key_value.clone(),
                        Plaintext::from(Literal::U8(U8::new(version as u8))),
                        input_value.clone(),
                        bytes(proof_bytes.clone()),
                    ];
                    for (index, value) in values.into_iter().enumerate() {
                        registers
                            .store(&stack, &Register::Locator(index as u64), Value::Plaintext(value))
                            .expect("valid test fixture");
                    }
                    let result = instruction.finalize(&stack, None, &mut registers);
                    let allowed = (height >= activation) == (version == VarunaVersion::V3);
                    if allowed {
                        result.expect("valid test fixture");
                        assert_eq!(
                            registers
                                .load(&stack, &Operand::Register(Register::Locator(4)))
                                .expect("valid test fixture"),
                            Value::from_str("true").expect("valid test fixture")
                        );
                    } else {
                        let error = result.unwrap_err().to_string();
                        assert!(
                            error.contains(if height < activation {
                                "Invalid Varuna version"
                            } else {
                                "Varuna V3 is required"
                            }),
                            "{error}"
                        );
                    }
                }
            }
        }

        check::<0>();
        check::<1>();
    }

    fn create_cache_key_for_test<N: Network, C: ConsensusStorage<N>>(
        vm: &VM<N, C>,
        transaction: &Transaction<N>,
    ) -> TransactionCacheKey<N> {
        let mut execution_stacks = IndexMap::new();
        for transition in transaction.transitions() {
            execution_stacks.insert(*transition.program_id(), vm.process().get_stack(transition.program_id()).unwrap());
        }
        let current_block_height = vm.block_store().current_block_height();
        let consensus_version = N::CONSENSUS_VERSION(current_block_height).unwrap();
        let is_inclusion_v2 = InclusionVersion::is_v2_for_next_block::<N>(current_block_height).unwrap();
        VM::<N, C>::create_cache_key_with_stacks(transaction, &execution_stacks, consensus_version, is_inclusion_v2)
            .unwrap()
    }

    #[test]
    fn test_verify() {
        let rng = &mut TestRng::default();
        let (vm, _) = crate::vm::test_helpers::sample_vm_past_v8();

        // Fetch a deployment transaction.
        let deployment_transaction = crate::vm::test_helpers::sample_deployment_transaction(rng);
        let cache_key = create_cache_key_for_test(&vm, &deployment_transaction);
        // Ensure the transaction verifies.
        vm.check_transaction(&deployment_transaction, None, rng).unwrap();
        // Ensure the partially_verified_transactions cache is updated.
        assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());

        // Fetch an execution transaction.
        let execution_transaction = crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng);
        let cache_key = create_cache_key_for_test(&vm, &execution_transaction);
        // Ensure the transaction verifies.
        vm.check_transaction(&execution_transaction, None, rng).unwrap();
        // Ensure the partially_verified_transactions cache is updated.
        assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());

        // Fetch an execution transaction.
        let execution_transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        let cache_key = create_cache_key_for_test(&vm, &execution_transaction);
        // Ensure the transaction verifies.
        vm.check_transaction(&execution_transaction, None, rng).unwrap();
        // Ensure the partially_verified_transactions cache is updated.
        assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());
    }

    #[test]
    fn test_verify_deployment() {
        let rng = &mut TestRng::default();
        let vm = crate::vm::test_helpers::sample_vm();

        // Fetch the program from the deployment.
        let program = crate::vm::test_helpers::sample_program();

        // Deploy the program.
        let deployment = vm.deploy_raw(&program, rng).unwrap();

        // Get the size of the cache.
        let cache_size = vm.partially_verified_transactions.read().len();

        // Ensure the deployment is valid.
        vm.check_deployment_internal(&deployment, rng).unwrap();
        // Ensure the partially_verified_transactions cache has the same size.
        assert_eq!(vm.partially_verified_transactions.read().len(), cache_size);

        // Ensure that deserialization doesn't break the transaction verification.
        let serialized_deployment = deployment.to_string();
        let deployment_transaction: Deployment<CurrentNetwork> = serde_json::from_str(&serialized_deployment).unwrap();
        vm.check_deployment_internal(&deployment_transaction, rng).unwrap();
        // Ensure the partially_verified_transactions cache has the same size.
        assert_eq!(vm.partially_verified_transactions.read().len(), cache_size);
    }

    #[test]
    fn test_verify_execution() {
        let rng = &mut TestRng::default();
        let (vm, _) = crate::vm::test_helpers::sample_vm_past_v8();

        // Fetch execution transactions.
        let transactions = [
            crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng),
            crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng),
        ];

        // Get the cache size.
        let cache_size = vm.partially_verified_transactions.read().len();

        for transaction in transactions {
            match transaction {
                Transaction::Execute(_, _, execution, _) => {
                    // Ensure the proof exists.
                    assert!(execution.proof().is_some());
                    let execution_stacks = vm.process().get_stacks(execution.transitions(), false).unwrap();
                    // Verify the execution.
                    vm.check_execution_internal(&execution, &execution_stacks, false).unwrap();
                    // Ensure the partially_verified_transactions cache has the same size.
                    assert_eq!(vm.partially_verified_transactions.read().len(), cache_size);

                    // Ensure that deserialization doesn't break the transaction verification.
                    let serialized_execution = execution.to_string();
                    let recovered_execution: Execution<CurrentNetwork> =
                        serde_json::from_str(&serialized_execution).unwrap();
                    vm.check_execution_internal(&recovered_execution, &execution_stacks, false).unwrap();
                    // Ensure the partially_verified_transactions cache has the same size.
                    assert_eq!(vm.partially_verified_transactions.read().len(), cache_size);
                }
                _ => panic!("Expected an execution transaction"),
            }
        }
    }

    #[test]
    fn test_verify_fee() {
        let rng = &mut TestRng::default();
        let (vm, _) = crate::vm::test_helpers::sample_vm_past_v8();

        // Fetch execution transactions.
        let transactions = [
            crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng),
            crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng),
        ];

        // Get the cache size.
        let cache_size = vm.partially_verified_transactions.read().len();

        for transaction in transactions {
            match transaction {
                Transaction::Execute(_, _, execution, Some(fee)) => {
                    let execution_id = execution.to_execution_id().unwrap();

                    // Ensure the proof exists.
                    assert!(fee.proof().is_some());
                    // Verify the fee.
                    vm.check_fee_internal(&fee, execution_id, false).unwrap();
                    // Ensure the partially_verified_transactions cache has the same size.
                    assert_eq!(vm.partially_verified_transactions.read().len(), cache_size);

                    // Ensure that deserialization doesn't break the transaction verification.
                    let serialized_fee = fee.to_string();
                    let recovered_fee: Fee<CurrentNetwork> = serde_json::from_str(&serialized_fee).unwrap();
                    // Clear the verified_fees cache, so that the recovered fee is verified.
                    vm.verified_fees.write().clear();
                    vm.check_fee_internal(&recovered_fee, execution_id, false).unwrap();
                    // Ensure the partially_verified_transactions cache has the same size.
                    assert_eq!(vm.partially_verified_transactions.read().len(), cache_size);
                }
                _ => panic!("Expected an execution with a fee"),
            }
        }
    }

    /// Returns the consensus version and the inclusion version that the VM checks `fee` with.
    fn fee_versions_for_test<N: Network, C: ConsensusStorage<N>>(
        vm: &VM<N, C>,
        fee: &Fee<N>,
    ) -> (ConsensusVersion, InclusionVersion) {
        let block_height = vm.block_store().current_block_height();
        let consensus_version = N::CONSENSUS_VERSION(block_height).unwrap();
        let inclusion_version =
            vm.inclusion_version(block_height, consensus_version, &fee.inclusion_root(), [fee.transition()]).unwrap();
        (consensus_version, inclusion_version)
    }

    fn create_fee_cache_key_for_test<N: Network, C: ConsensusStorage<N>>(
        vm: &VM<N, C>,
        fee: &Fee<N>,
        deployment_or_execution_id: Field<N>,
    ) -> FeeCacheKey {
        let (consensus_version, inclusion_version) = fee_versions_for_test(vm, fee);
        let (verifying_key, inputs) =
            vm.process().verify_fee_transition(consensus_version, fee, deployment_or_execution_id).unwrap().unwrap();
        VM::<N, C>::create_fee_cache_key(fee, &verifying_key, &inputs, consensus_version, inclusion_version)
            .unwrap()
            .unwrap()
    }

    /// Returns a VM past `ConsensusVersion::V8` whose verification caches are empty.
    fn sample_vm_with_empty_caches() -> VM<CurrentNetwork, crate::vm::test_helpers::LedgerType> {
        let (vm, _) = crate::vm::test_helpers::sample_vm_past_v8();
        vm.partially_verified_transactions.write().clear();
        vm.verified_fees.write().clear();
        vm
    }

    /// Returns the execution ID and the fee of the given execution transaction.
    fn execution_id_and_fee(transaction: &Transaction<CurrentNetwork>) -> (Field<CurrentNetwork>, Fee<CurrentNetwork>) {
        match transaction {
            Transaction::Execute(_, execution_id, _, Some(fee)) => (*execution_id, fee.clone()),
            _ => panic!("Expected an execution with a fee"),
        }
    }

    /// Returns the given execution transaction with the authorization of its fee replaced by `authorization`.
    fn replace_fee_authorization(
        transaction: &Transaction<CurrentNetwork>,
        authorization: FeeAuthorization<CurrentNetwork>,
    ) -> Transaction<CurrentNetwork> {
        let (_, fee) = execution_id_and_fee(transaction);
        let fee = Fee::from_unchecked(fee.transition().clone(), fee.inclusion_root(), authorization);
        Transaction::from_execution(transaction.execution().unwrap().clone(), Some(fee)).unwrap()
    }

    #[test]
    fn test_check_fee_records_the_verified_fee() {
        let rng = &mut TestRng::default();

        let transactions = [
            crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng),
            crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng),
        ];
        for transaction in transactions {
            let vm = sample_vm_with_empty_caches();
            let (execution_id, fee) = execution_id_and_fee(&transaction);
            let fee_cache_key = create_fee_cache_key_for_test(&vm, &fee, execution_id);
            let cache_key = create_cache_key_for_test(&vm, &transaction);

            // The key holds the SHA-256 hash of the bytes of the fee, of the verifying key, and of the
            // public inputs of the fee proof.
            let consensus_version = CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height()).unwrap();
            let (verifying_key, inputs) =
                vm.process().verify_fee_transition(consensus_version, &fee, execution_id).unwrap().unwrap();
            assert_eq!(verifying_key, vm.process().get_verifying_key(fee.program_id(), fee.function_name()).unwrap());
            let (tpk_x, tpk_y) = fee.tpk().to_xy_coordinates();
            assert_eq!(inputs[1..3], [*tpk_x, *tpk_y]);
            let mut bytes = fee.to_bytes_le().unwrap();
            bytes.extend(verifying_key.to_bytes_le().unwrap());
            bytes.extend((inputs.len() as u64).to_bytes_le().unwrap());
            bytes.extend(inputs.to_bytes_le().unwrap());
            assert_eq!(fee_cache_key.0, snarkvm_algorithms::crypto_hash::sha256(&bytes));

            // The fee check records the fee, and not the transaction.
            vm.check_fee(&transaction, None, false).unwrap();
            assert!(vm.verified_fees.read().contains(&fee_cache_key));
            assert!(vm.partially_verified_transactions.read().is_empty());

            // The full check records the transaction, and no other fee.
            vm.check_transaction(&transaction, None, rng).unwrap();
            assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());
            assert_eq!(vm.verified_fees.read().len(), 1);
        }
    }

    #[test]
    fn test_check_transaction_records_the_verified_fee() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // An execution.
        let transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        let (execution_id, fee) = execution_id_and_fee(&transaction);
        vm.check_transaction(&transaction, None, rng).unwrap();
        assert!(vm.verified_fees.read().contains(&create_fee_cache_key_for_test(&vm, &fee, execution_id)));

        // A deployment.
        let transaction = crate::vm::test_helpers::sample_deployment_transaction(rng);
        let Transaction::Deploy(_, deployment_id, _, _, fee) = &transaction else {
            panic!("Expected a deployment");
        };
        vm.check_transaction(&transaction, None, rng).unwrap();
        assert!(vm.verified_fees.read().contains(&create_fee_cache_key_for_test(&vm, fee, *deployment_id)));
    }

    #[test]
    fn test_verified_fee_skips_the_fee_proof_verification() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Construct a transaction whose fee carries the proof of another fee.
        let (_, other_fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng));
        let transaction = replace_fee_authorization(
            &crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng),
            other_fee.authorization().clone(),
        );
        let (execution_id, fee) = execution_id_and_fee(&transaction);
        let fee_cache_key = create_fee_cache_key_for_test(&vm, &fee, execution_id);

        // The fee fails, and a failed fee is not recorded.
        assert!(vm.check_fee_internal(&fee, execution_id, false).is_err());
        assert!(vm.check_fee(&transaction, None, false).is_err());
        assert!(vm.check_transaction(&transaction, None, rng).is_err());
        assert!(vm.verified_fees.read().is_empty());

        // With a record, the fee proof is not verified: the fee check and the full check pass.
        vm.verified_fees.write().push(fee_cache_key, ());
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        vm.check_fee(&transaction, None, false).unwrap();
        vm.check_transaction(&transaction, None, rng).unwrap();
    }

    #[test]
    fn test_verified_fee_is_bound_to_the_fee_proof() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Record the fee of a valid transaction.
        let transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        vm.check_fee(&transaction, None, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Construct a transaction with the same ID, whose fee carries the proof of another fee.
        let (_, other_fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng));
        let mutated = replace_fee_authorization(&transaction, other_fee.authorization().clone());
        assert_eq!(mutated.id(), transaction.id());
        assert_ne!(mutated, transaction);

        // The mutated transaction misses the record, and fails.
        assert!(vm.check_fee(&mutated, None, false).is_err());
        assert!(vm.check_transaction(&mutated, None, rng).is_err());
        assert_eq!(vm.verified_fees.read().len(), 1);
    }

    #[test]
    fn test_verified_fee_is_bound_to_the_global_state_root() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Another global state root that is in the ledger.
        let other_root = InclusionRoot::State(vm.block_store().get_state_root(0).unwrap().unwrap());

        // Record a private fee.
        let (execution_id, fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng));
        assert_ne!(fee.inclusion_root(), other_root);
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // The proof of a private fee binds its global state root. The same fee with the other root
        // misses the record, and fails.
        let mutated_fee = Fee::from_unchecked(fee.transition().clone(), other_root, fee.authorization().clone());
        assert!(vm.check_fee_internal(&mutated_fee, execution_id, false).is_err());
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Record a public fee.
        let (execution_id, fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng));
        assert_ne!(fee.inclusion_root(), other_root);
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 2);

        // The proof of a public fee does not bind its global state root. The same fee with the other
        // root passes, with a record of its own.
        let mutated_fee = Fee::from_unchecked(fee.transition().clone(), other_root, fee.authorization().clone());
        vm.check_fee_internal(&mutated_fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 3);

        // With a global state root that is not in the ledger, it fails for that root only, and is not recorded.
        let unknown_root = InclusionRoot::State(<CurrentNetwork as Network>::StateRoot::from(Field::rand(rng)));
        let mutated_fee = Fee::from_unchecked(fee.transition().clone(), unknown_root, fee.authorization().clone());
        let error = vm.check_fee_internal(&mutated_fee, execution_id, false).unwrap_err();
        assert!(error.to_string().contains("not found"), "{error}");
        assert_eq!(vm.verified_fees.read().len(), 3);
    }

    /// Before inclusion V2, a root of the kind `InclusionRoot::Commitments` is not accepted, also when the ledger holds
    /// its field element as a global state root. The transaction is rejected, and speculation aborts it.
    #[test]
    fn test_commitments_root_kind_is_not_accepted_before_inclusion_v2() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();
        let private_key = crate::vm::test_helpers::sample_genesis_private_key();
        let height = vm.block_store().current_block_height();
        assert!(!InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(height).unwrap());

        // An execution and a public fee, each with a global state root that is in the ledger.
        let transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        let Transaction::Execute(_, execution_id, execution, Some(fee)) = &transaction else {
            panic!("Expected an execution with a fee")
        };
        assert!(vm.contains_transaction_roots(&transaction).unwrap());
        vm.check_fee_internal(fee, *execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        let commitments = |root: InclusionRoot<CurrentNetwork>| InclusionRoot::Commitments(root.to_field().into());

        // The same fee with the root as a record commitments root is rejected, and is not recorded. The key of the
        // record covers the kind of the root.
        let mutated_fee = Fee::from_unchecked(
            fee.transition().clone(),
            commitments(fee.inclusion_root()),
            fee.authorization().clone(),
        );
        assert_ne!(
            create_fee_cache_key_for_test(&vm, &mutated_fee, *execution_id),
            create_fee_cache_key_for_test(&vm, fee, *execution_id)
        );
        let error = vm.check_fee_internal(&mutated_fee, *execution_id, false).unwrap_err();
        assert!(error.to_string().contains("Fee verification failed"), "{error}");
        assert_eq!(vm.verified_fees.read().len(), 1);

        // The same execution with the root as a record commitments root.
        let mutated_execution = Execution::from(
            execution.transitions().cloned(),
            commitments(execution.inclusion_root()),
            execution.proof().cloned(),
        )
        .unwrap();
        let stacks = vm.process().get_stacks(execution.transitions(), true).unwrap();
        vm.check_execution_internal(execution, &stacks, false).unwrap();
        // The proof check rejects the kind of the root, and so does the lookup of the root.
        let error = vm.check_execution_internal(&mutated_execution, &stacks, false).unwrap_err();
        assert!(error.to_string().contains("do not take a record commitments root"), "{error}");
        let error = vm.check_execution_internal(&mutated_execution, &stacks, true).unwrap_err();
        assert!(error.to_string().contains("global state root does not exist"), "{error}");

        for mutated in [
            Transaction::from_execution((**execution).clone(), Some(mutated_fee.clone())).unwrap(),
            Transaction::from_execution(mutated_execution.clone(), Some(fee.clone())).unwrap(),
            Transaction::from_execution(mutated_execution, Some(mutated_fee)).unwrap(),
        ] {
            assert_eq!(mutated.id(), transaction.id());
            assert!(!vm.contains_transaction_roots(&mutated).unwrap());
            let error = vm.check_transaction(&mutated, None, rng).unwrap_err().to_string();
            assert!(error.contains("a record commitments root is not allowed before inclusion V2"), "{error}");
            let block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[mutated], rng).unwrap();
            assert_eq!(block.transactions().len(), 0);
            assert_eq!(block.aborted_transaction_ids(), &vec![transaction.id()]);
        }

        // The transaction with its global state roots is accepted.
        vm.check_transaction(&transaction, None, rng).unwrap();
        let block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[transaction], rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), 1);
    }

    /// The gate on the kind of a root opens for the block after the tip: with the tip one block below `V25`, a
    /// record commitments root is allowed in an execution, in its fee, in the fee of a deployment and in a fee
    /// transaction. A global state root is allowed at every height.
    #[test]
    fn test_ensure_commitments_roots_are_active() {
        type CurrentVM = VM<CurrentNetwork, crate::vm::test_helpers::LedgerType>;

        let rng = &mut TestRng::default();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
        let execute = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        let Transaction::Execute(_, _, _, Some(fee)) = &execute else { panic!("Expected an execution with a fee") };
        let deploy = crate::vm::test_helpers::sample_deployment_transaction(rng);
        let Transaction::Deploy(_, _, owner, deployment, deployment_fee) = &deploy else {
            panic!("Expected a deployment")
        };

        let with_state_roots = [execute.clone(), deploy.clone(), Transaction::from_fee(fee.clone()).unwrap()];
        let with_commitments_roots = [
            execution_transaction_with_flipped_root_kind(&execute, true, false),
            execution_transaction_with_flipped_root_kind(&execute, false, true),
            Transaction::from_deployment(*owner, (**deployment).clone(), fee_with_flipped_root_kind(deployment_fee))
                .unwrap(),
            Transaction::from_fee(fee_with_flipped_root_kind(fee)).unwrap(),
        ];

        for tip_height in [0, v25_height - 2, v25_height - 1, v25_height, v25_height + 1] {
            for transaction in &with_state_roots {
                CurrentVM::ensure_commitments_roots_are_active(transaction, tip_height).unwrap();
            }
            for transaction in &with_commitments_roots {
                let result = CurrentVM::ensure_commitments_roots_are_active(transaction, tip_height);
                assert_eq!(result.is_ok(), tip_height >= v25_height - 1, "tip {tip_height}: {result:?}");
            }
        }
    }

    #[test]
    fn test_verified_fee_is_bound_to_the_verifying_key() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Record a public fee.
        let (execution_id, fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng));
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Replace the verifying key of the fee function with the key of another function.
        let credits = ProgramID::<CurrentNetwork>::credits();
        let verifying_key = vm.process().get_verifying_key(credits, *fee.function_name()).unwrap();
        let other_verifying_key = vm.process().get_verifying_key(credits, "fee_private").unwrap();
        assert!(verifying_key != other_verifying_key);
        vm.process().insert_verifying_key(&credits, fee.function_name(), other_verifying_key).unwrap();

        // The fee misses the record, and fails.
        assert!(vm.check_fee_internal(&fee, execution_id, false).is_err());
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Without a verifying key, the fee fails.
        vm.process().remove_verifying_key(&credits, fee.function_name()).unwrap();
        assert!(vm.check_fee_internal(&fee, execution_id, false).is_err());

        // With the first verifying key, the fee finds the record.
        vm.process().insert_verifying_key(&credits, fee.function_name(), verifying_key).unwrap();
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);
    }

    #[test]
    fn test_verified_fee_is_bound_to_the_proof_structure() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Record a public fee.
        let (execution_id, fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng));
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Regroup the third-round sums of the proof. The bytes of a proof do not hold the lengths of the groups.
        let mut varuna_proof = (**fee.proof().unwrap()).clone();
        varuna_proof.third_msg.sums.insert(0, vec![]);
        assert!(varuna_proof.check_batch_sizes().is_err());
        let mutated_fee = Fee::from_unchecked(
            fee.transition().clone(),
            fee.inclusion_root(),
            FeeAuthorization::Proof(Box::new(Proof::new(varuna_proof))),
        );
        assert_eq!(mutated_fee.to_bytes_le().unwrap(), fee.to_bytes_le().unwrap());

        // The mutated fee misses the record, and fails.
        assert!(vm.check_fee_internal(&mutated_fee, execution_id, false).is_err());
        assert_eq!(vm.verified_fees.read().len(), 1);
    }

    #[test]
    fn test_verified_fee_is_bound_to_the_transition_public_key() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Record a public fee.
        let (execution_id, fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng));
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Negate the y-coordinate of the transition public key. The bytes of a group hold only its x-coordinate.
        let transition = fee.transition();
        let (tpk_x, tpk_y) = transition.tpk().to_xy_coordinates();
        let transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            transition.inputs().to_vec(),
            transition.outputs().to_vec(),
            Group::from_xy_coordinates_unchecked(tpk_x, -tpk_y),
            *transition.tcm(),
            *transition.scm(),
        )
        .unwrap();
        let mutated_fee = Fee::from_unchecked(transition, fee.inclusion_root(), fee.authorization().clone());
        assert_ne!(mutated_fee.tpk().to_y_coordinate(), fee.tpk().to_y_coordinate());
        assert_eq!(mutated_fee.to_bytes_le().unwrap(), fee.to_bytes_le().unwrap());

        // The mutated fee misses the record, and fails.
        assert!(vm.check_fee_internal(&mutated_fee, execution_id, false).is_err());
        assert_eq!(vm.verified_fees.read().len(), 1);
    }

    /// Returns the given public fee, with a first input whose cached bits are the bits of another amount.
    /// `Input::verify` reads the cached bits, and the bytes of a plaintext do not hold them, so the bytes of
    /// the fee do not change.
    fn with_stale_amount_bits(fee: &Fee<CurrentNetwork>) -> Fee<CurrentNetwork> {
        let transition = fee.transition();
        let mut inputs = transition.inputs().to_vec();
        let Input::Public(id, Some(Plaintext::Literal(Literal::U64(amount), _))) = &inputs[0] else {
            panic!("Expected a public `u64` input");
        };
        let other_bits = Plaintext::<CurrentNetwork>::from(Literal::U64(*amount + U64::one())).to_bits_le();
        inputs[0] = Input::Public(*id, Some(Plaintext::Literal(Literal::U64(*amount), OnceLock::from(other_bits))));
        let transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            inputs,
            transition.outputs().to_vec(),
            *transition.tpk(),
            *transition.tcm(),
            *transition.scm(),
        )
        .unwrap();
        Fee::from_unchecked(transition, fee.inclusion_root(), fee.authorization().clone())
    }

    #[test]
    fn test_verified_fee_does_not_skip_the_input_checks() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Record a public fee.
        let (execution_id, fee) =
            execution_id_and_fee(&crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng));
        vm.check_fee_internal(&fee, execution_id, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // Give the first input a plaintext whose cached bits are the bits of another amount.
        let mutated_fee = with_stale_amount_bits(&fee);
        assert_eq!(mutated_fee.to_bytes_le().unwrap(), fee.to_bytes_le().unwrap());

        // The mutated fee has the cache key of the record.
        let (consensus_version, inclusion_version) = fee_versions_for_test(&vm, &fee);
        let (verifying_key, public_inputs) =
            vm.process().verify_fee_transition(consensus_version, &fee, execution_id).unwrap().unwrap();
        type CurrentVM = VM<CurrentNetwork, crate::vm::test_helpers::LedgerType>;
        let mutated_fee_cache_key = CurrentVM::create_fee_cache_key(
            &mutated_fee,
            &verifying_key,
            &public_inputs,
            consensus_version,
            inclusion_version,
        )
        .unwrap()
        .unwrap();
        assert!(vm.verified_fees.read().contains(&mutated_fee_cache_key));

        // The mutated fee fails the input check, with and without the record.
        let error = vm.check_fee_internal(&mutated_fee, execution_id, false).unwrap_err();
        assert!(error.to_string().contains("Failed to verify a fee input"), "{error}");
        vm.clear_verified_fees();
        let error = vm.check_fee_internal(&mutated_fee, execution_id, false).unwrap_err();
        assert!(error.to_string().contains("Failed to verify a fee input"), "{error}");
        assert!(vm.verified_fees.read().is_empty());
    }

    #[test]
    fn test_verified_fee_does_not_skip_the_deployment_or_execution_id_check() {
        let rng = &mut TestRng::default();
        let vm = sample_vm_with_empty_caches();

        // Record the fee of a valid transaction.
        let transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        let (execution_id, fee) = execution_id_and_fee(&transaction);
        vm.check_fee(&transaction, None, false).unwrap();
        assert_eq!(vm.verified_fees.read().len(), 1);

        // The same fee fails with another ID.
        let other_id = execution_id + Field::one();
        let error = vm.check_fee_internal(&fee, other_id, false).unwrap_err();
        assert!(error.to_string().contains("Incorrect deployment or execution ID"), "{error}");

        // The fee transaction of the rejected execution finds the record.
        let fee_transaction = Transaction::from_fee(fee).unwrap();
        vm.check_transaction(&fee_transaction, Some(execution_id), rng).unwrap();
        assert!(vm.check_transaction(&fee_transaction, Some(other_id), rng).is_err());
        assert_eq!(vm.verified_fees.read().len(), 1);
    }

    /// A signed `fee_public` is refused before V25 and accepted from V25, where it is also the default. A proof
    /// `fee_public` and a proof `fee_private` are accepted before V25 and from it.
    #[test]
    #[ignore = "slow"]
    fn test_verify_fee_signature_across_versions() -> Result<()> {
        let rng = &mut TestRng::fixed(2026);
        let v25 = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;

        let private_key = test_helpers::sample_genesis_private_key();
        let address = Address::try_from(&private_key)?;
        let view_key = ViewKey::try_from(&private_key)?;

        // Two blocks before V25, mint a record for the private fee below.
        let mut vm = test_helpers::sample_vm_at_height(v25 - 2, rng);
        let inputs = [Value::from_str(&address.to_string())?, Value::from_str("100000000u64")?];
        let funding = vm.execute(
            &private_key,
            ("credits.aleo", "transfer_public_to_private"),
            inputs.iter(),
            None,
            0,
            None,
            rng,
        )?;
        let block = test_helpers::sample_next_block(&vm, &private_key, &[funding], rng)?;
        assert_eq!(block.transactions().num_accepted(), 1);
        vm.add_next_block(&block)?;
        assert_eq!(vm.block_store().current_block_height(), v25 - 1);
        let record = block.records().map(|(_, record)| record.decrypt(&view_key)).next().transpose()?;
        let Some(record) = record else { bail!("Expected a record") };

        // One block before V25, an execution whose default fee is a proof fee, and one fee authorization executed
        // both ways: proved and signed. The two fees share a transition.
        let inputs = [Value::from_str(&address.to_string())?, Value::from_str("1u64")?];
        let transaction =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)?;
        let Some(execution) = transaction.execution().cloned() else { bail!("Expected an execution") };
        let execution_id = execution.to_execution_id()?;
        let Some(default_fee) = transaction.fee_transition() else { bail!("Expected a fee") };
        assert!(default_fee.proof().is_some());
        // The fees below are also checked in later versions, so they pay the cost at the latest version.
        let (base_fee, _) = execution_cost(vm.process(), &execution, ConsensusVersion::latest())?;
        assert!(base_fee >= *default_fee.base_amount()?);
        let authorization = vm.authorize_fee_public(&private_key, base_fee, 0, execution_id, rng)?;
        let proof_fee = test_helpers::prove_fee_authorization(&vm, authorization.replicate(), rng)?;
        let signature_fee = test_helpers::sign_fee_authorization(&vm, authorization, rng)?;
        assert!(proof_fee.proof().is_some());
        assert!(signature_fee.signature().is_some());
        assert_eq!(proof_fee.transition(), signature_fee.transition());

        // The transaction ID does not depend on the fee authorization.
        let proof_transaction = Transaction::from_execution(execution.clone(), Some(proof_fee.clone()))?;
        let signed_transaction = Transaction::from_execution(execution.clone(), Some(signature_fee.clone()))?;
        assert_eq!(proof_transaction.id(), signed_transaction.id());

        // Before V25, the proof fee is accepted and the signed fee is refused. The two transactions share an ID,
        // and the proof one is checked first, so the cache holds its check when the signed one is checked.
        vm.check_fee_internal(&proof_fee, execution_id, false)?;
        let error = vm.check_fee_internal(&signature_fee, execution_id, false).unwrap_err();
        assert!(error.to_string().contains("not accepted before consensus version V25"), "{error}");
        vm.check_transaction(&proof_transaction, None, rng)?;
        let error = vm.check_transaction(&signed_transaction, None, rng).unwrap_err();
        assert!(error.to_string().contains("not accepted before consensus version V25"), "{error}");
        // A partially-verified fee is not verified again, and its kind is still checked.
        vm.check_fee_internal(&proof_fee, execution_id, true)?;
        let error = vm.check_fee_internal(&signature_fee, execution_id, true).unwrap_err();
        assert!(error.to_string().contains("not accepted before consensus version V25"), "{error}");

        // At V25, both are accepted, and the signed fee is the default.
        test_helpers::advance_vm_to_height(&mut vm, private_key, v25, rng);
        vm.check_fee_internal(&proof_fee, execution_id, false)?;
        vm.check_fee_internal(&signature_fee, execution_id, false)?;
        vm.check_transaction(&signed_transaction, None, rng)?;
        let authorization = vm.authorize_fee_public(&private_key, base_fee, 0, execution_id, rng)?;
        let default_fee = vm.execute_fee_authorization(authorization, None, rng)?;
        assert!(default_fee.signature().is_some());
        vm.check_fee_internal(&default_fee, execution_id, false)?;
        // A fee that round-trips through its string form still verifies.
        let recovered_fee: Fee<CurrentNetwork> = serde_json::from_str(&default_fee.to_string())?;
        vm.check_fee_internal(&recovered_fee, execution_id, false)?;

        // A deployment at V25 carries a signed fee.
        let program = Program::from_str(
            r"
program signed_fee.aleo;
constructor:
    assert.eq true true;
function identity:
    input r0 as field.private;
    output r0 as field.private;
",
        )?;
        let deployment = vm.deploy(&private_key, &program, None, 0, None, rng)?;
        let Some(deployment_fee) = deployment.fee_transition() else { bail!("Expected a fee") };
        assert!(deployment_fee.signature().is_some());
        vm.check_transaction(&deployment, None, rng)?;

        // The block at V25 accepts the signed execution and the signed deployment.
        let block = test_helpers::sample_next_block(&vm, &private_key, &[signed_transaction, deployment], rng)?;
        assert_eq!(block.transactions().num_accepted(), 2);
        vm.add_next_block(&block)?;
        assert_eq!(vm.block_store().current_block_height(), v25 + 1);

        // After V25, a proof `fee_public` is still accepted beside a signed one.
        vm.check_fee_internal(&proof_fee, execution_id, false)?;
        vm.check_fee_internal(&signature_fee, execution_id, false)?;

        // After V25, a proof `fee_private` still passes, and a `fee_private` authorization cannot be signed.
        let authorization = vm.authorize_fee_private(&private_key, record, base_fee, 0, execution_id, rng)?;
        assert!(test_helpers::sign_fee_authorization(&vm, authorization.replicate(), rng).is_err());
        let private_fee = vm.execute_fee_authorization(authorization, None, rng)?;
        assert!(private_fee.proof().is_some());
        vm.check_fee_internal(&private_fee, execution_id, false)?;

        // A whole execution with the default fee, which is signed, is accepted after V25.
        let inputs = [Value::from_str(&address.to_string())?, Value::from_str("2u64")?];
        let signed_transaction =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)?;
        let Some(fee) = signed_transaction.fee_transition() else { bail!("Expected a fee") };
        assert!(fee.signature().is_some());
        vm.check_transaction(&signed_transaction, None, rng)?;

        // So is a whole execution whose fee is proved after V25.
        let inputs = [Value::from_str(&address.to_string())?, Value::from_str("3u64")?];
        let transaction =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng)?;
        let Some(execution) = transaction.execution().cloned() else { bail!("Expected an execution") };
        let authorization = vm.authorize_fee_public(&private_key, base_fee, 0, execution.to_execution_id()?, rng)?;
        let proved_fee = test_helpers::prove_fee_authorization(&vm, authorization, rng)?;
        assert!(proved_fee.proof().is_some());
        let proved_transaction = Transaction::from_execution(execution, Some(proved_fee))?;
        vm.check_transaction(&proved_transaction, None, rng)?;

        let block = test_helpers::sample_next_block(&vm, &private_key, &[signed_transaction, proved_transaction], rng)?;
        assert_eq!(block.transactions().num_accepted(), 2);
        vm.add_next_block(&block)?;
        Ok(())
    }

    /// A signature-authorized fee has no proof, so the VM never records it in `verified_fees`. `check_fee_internal`
    /// checks it in full on every call that is not partially verified, also when `verified_fees` holds the proof
    /// fee of the same transition. This test does not cover `partially_verified_transactions`: a transaction found
    /// there, by its ID and its checksum, skips the check of its fee, signed or proved.
    #[test]
    #[ignore = "slow"]
    fn test_signature_fee_is_not_recorded_as_a_verified_fee() -> Result<()> {
        let rng = &mut TestRng::fixed(2027);
        let v25 = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
        let private_key = test_helpers::sample_genesis_private_key();
        let vm = test_helpers::sample_vm_at_height(v25, rng);
        vm.clear_verified_fees();

        // One fee authorization, executed both ways: proved and signed. The two fees share a transition.
        let execution_id = Field::rand(rng);
        let authorization = vm.authorize_fee_public(&private_key, 10_000, 0, execution_id, rng)?;
        let proof_fee = test_helpers::prove_fee_authorization(&vm, authorization.replicate(), rng)?;
        let signature_fee = test_helpers::sign_fee_authorization(&vm, authorization, rng)?;
        assert_eq!(proof_fee.transition(), signature_fee.transition());

        // The proof fee is recorded.
        vm.check_fee_internal(&proof_fee, execution_id, false)?;
        assert_eq!(vm.verified_fees.read().len(), 1);

        // The signature fee passes on every call, alone and in a fee transaction, and is not recorded.
        vm.check_fee_internal(&signature_fee, execution_id, false)?;
        vm.check_fee_internal(&signature_fee, execution_id, false)?;
        vm.check_transaction(&Transaction::from_fee(signature_fee.clone())?, Some(execution_id), rng)?;
        assert_eq!(vm.verified_fees.read().len(), 1);

        // A signature fee with the bytes of the passed one and a stale input fails the input check.
        let mutated_fee = with_stale_amount_bits(&signature_fee);
        assert_eq!(mutated_fee.to_bytes_le()?, signature_fee.to_bytes_le()?);
        let error = vm.check_fee_internal(&mutated_fee, execution_id, false).unwrap_err();
        assert!(error.to_string().contains("Failed to verify a fee input"), "{error}");

        // A signature fee with the signature of another authorization of the same fee fails.
        let other_authorization = vm.authorize_fee_public(&private_key, 10_000, 0, execution_id, rng)?;
        let other_fee = test_helpers::sign_fee_authorization(&vm, other_authorization, rng)?;
        let tampered_fee = Fee::from_unchecked(
            signature_fee.transition().clone(),
            signature_fee.inclusion_root(),
            other_fee.authorization().clone(),
        );
        let error = vm.check_fee_internal(&tampered_fee, execution_id, false).unwrap_err();
        assert!(error.to_string().contains("does not match the signature"), "{error}");
        assert_eq!(vm.verified_fees.read().len(), 1);

        // The proof fee still passes, from the record.
        vm.check_fee_internal(&proof_fee, execution_id, false)?;
        assert_eq!(vm.verified_fees.read().len(), 1);

        // The signature fee still passes, and is not recorded.
        vm.check_fee_internal(&signature_fee, execution_id, false)?;
        assert_eq!(vm.verified_fees.read().len(), 1);
        Ok(())
    }

    #[test]
    fn test_failed_credits_deployment() {
        let rng = &mut TestRng::default();
        let vm = crate::vm::test_helpers::sample_vm();

        // Fetch the credits program
        let program = Program::credits().unwrap();

        // Ensure that the program can't be deployed.
        assert!(vm.deploy_raw(&program, rng).is_err());

        // Create a new `credits.aleo` program.
        let program = Program::from_str(
            r"
program credits.aleo;

record token:
    owner as address.private;
    amount as u64.private;

function compute:
    input r0 as u32.private;
    add r0 r0 into r1;
    output r1 as u32.public;",
        )
        .unwrap();

        // Ensure that the program can't be deployed.
        assert!(vm.deploy_raw(&program, rng).is_err());
    }

    #[test]
    fn test_check_mutated_execution() {
        let rng = &mut TestRng::default();

        // Initialize the VM.
        let (vm, _) = crate::vm::test_helpers::sample_vm_past_v8();
        // Fetch the caller's private key.
        let caller_private_key = crate::vm::test_helpers::sample_genesis_private_key();

        // Fetch a valid execution transaction with a public fee.
        let valid_transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
        vm.check_transaction(&valid_transaction, None, rng).unwrap();
        let cache_key = create_cache_key_for_test(&vm, &valid_transaction);
        // Ensure the partially_verified_transactions cache is updated.
        assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());

        // Mutate the execution transaction by inserting a Field::Zero as an output.
        let execution = valid_transaction.execution().unwrap();

        // Extract the first transition from the execution.
        let transitions: Vec<_> = execution.transitions().collect();
        assert_eq!(transitions.len(), 1);
        let transition = transitions[0].clone();

        // Mutate the transition by adding an additional `Field::zero` output. This is significant because the Varuna
        // verifier pads the inputs with `Field::zero`s, which means that the same proof is valid for both the
        // original and the mutated executions.
        let added_output = Output::ExternalRecord(Field::zero());
        let mutated_outputs = [transition.outputs(), &[added_output]].concat();
        let mutated_transition = Transition::new(
            *transition.program_id(),
            *transition.function_name(),
            transition.inputs().to_vec(),
            mutated_outputs,
            *transition.tpk(),
            *transition.tcm(),
            *transition.scm(),
        )
        .unwrap();

        // Construct the mutated execution.
        let mutated_execution =
            Execution::from([mutated_transition].into_iter(), execution.inclusion_root(), execution.proof().cloned())
                .unwrap();

        // Authorize the fee.
        let authorization = vm
            .authorize_fee_public(
                &caller_private_key,
                10_000_000,
                100,
                mutated_execution.to_execution_id().unwrap(),
                rng,
            )
            .unwrap();
        // Compute the fee.
        let fee = vm.execute_fee_authorization(authorization, None, rng).unwrap();

        // Construct the transaction.
        let mutated_transaction = Transaction::from_execution(mutated_execution, Some(fee)).unwrap();
        let cache_key = create_cache_key_for_test(&vm, &mutated_transaction);

        // Ensure that the mutated transaction fails verification due to an extra output.
        assert!(vm.check_transaction(&mutated_transaction, None, rng).is_err());
        // Ensure the partially_verified_transactions cache is not updated.
        assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_none());
    }

    #[test]
    #[ignore = "slow"]
    fn test_varuna_migration() {
        let rng = &mut TestRng::default();

        // Initialize the VM.
        let vm = crate::vm::test_helpers::sample_vm();
        // Initialize the genesis block.
        let genesis = crate::vm::test_helpers::sample_genesis_block();
        // Update the VM.
        vm.add_next_block(&genesis).unwrap();

        // Fetch the private key.
        let private_key = crate::vm::test_helpers::sample_genesis_private_key();

        // Create a transaction with on the old version.
        let address = Address::try_from(&private_key).unwrap();
        let inputs = [
            Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
            Value::<CurrentNetwork>::from_str("1u64").unwrap(),
        ]
        .into_iter();
        let transaction_v1 =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs, None, 0, None, rng).unwrap();

        // Advance the ledger past ConsensusV4
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        for _ in 0..CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V4).unwrap() {
            // Check that the v1 transaction is valid.
            assert!(vm.check_transaction(&transaction_v1, None, rng).is_ok());
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Check that the v1 transaction is invalid
        assert!(vm.check_transaction(&transaction_v1, None, rng).is_err());

        // Create a transaction with on the new version.
        let address = Address::try_from(&private_key).unwrap();
        let inputs = [
            Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
            Value::<CurrentNetwork>::from_str("1u64").unwrap(),
        ]
        .into_iter();
        let transaction_v2 =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs, None, 0, None, rng).unwrap();

        // Check that the v2 transaction is valid
        assert!(vm.check_transaction(&transaction_v2, None, rng).is_ok());

        // Sample a new VM
        let new_vm = crate::vm::test_helpers::sample_vm();
        // Initialize the genesis block.
        let genesis = crate::vm::test_helpers::sample_genesis_block();
        // Update the VM.
        new_vm.add_next_block(&genesis).unwrap();

        // Check that v1 transaction is valid.
        assert!(new_vm.check_transaction(&transaction_v1, None, rng).is_ok());
        // Check that v2 transaction is invalid.
        assert!(new_vm.check_transaction(&transaction_v2, None, rng).is_err());
    }

    #[test]
    #[ignore = "slow"]
    fn test_program_rules_migration() {
        let rng = &mut TestRng::default();

        // Initialize the VM.
        let vm = crate::vm::test_helpers::sample_vm();
        // Initialize the genesis block.
        let genesis = crate::vm::test_helpers::sample_genesis_block();
        // Update the VM.
        vm.add_next_block(&genesis).unwrap();

        // Fetch the private key.
        let private_key = crate::vm::test_helpers::sample_genesis_private_key();

        // Advance the ledger past ConsensusV4 where the new varuna version starts to take place.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V4).unwrap()
        {
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Create a new program that contains "aleo" in the name.
        let program_1 = Program::from_str(
            r"
program testing_1_aleo.aleo;

record token:
    owner as address.private;
    amount as u64.private;

function compute:
    input r0 as u32.private;
    add r0 r0 into r1;
    output r1 as u32.public;",
        )
        .unwrap();

        // Create a new program that contains "aleo" in the record name.
        let program_2 = Program::from_str(
            r"
program testing_2.aleo;

record token_aleo:
    owner as address.private;
    amount as u64.private;

function compute:
    input r0 as u32.private;
    add r0 r0 into r1;
    output r1 as u32.public;",
        )
        .unwrap();

        // Create a new program with records names that have other record names as a prefix.
        let program_3 = Program::from_str(
            r"
program testing_3.aleo;

record token:
    owner as address.private;
    amount as u64.private;

record token_2:
    owner as address.private;
    amount as u64.private;

function compute:
    input r0 as u32.private;
    add r0 r0 into r1;
    output r1 as u32.public;",
        )
        .unwrap();

        // Create a new program with records that has an entry containing "aleo".
        let program_4 = Program::from_str(
            r"
program testing_4.aleo;

record token:
    owner as address.private;
    test_aleo as u64.private;
    amount as u64.private;

function compute:
    input r0 as u32.private;
    add r0 r0 into r1;
    output r1 as u32.public;",
        )
        .unwrap();

        // Create a deployment transaction for the first program.
        let deploy_1 = vm.deploy(&private_key, &program_1, None, 0, None, rng).unwrap();

        // Create a deployment transaction for the second program.
        let deploy_2 = vm.deploy(&private_key, &program_2, None, 0, None, rng).unwrap();

        // Create a deployment transaction for the third program.
        let deploy_3 = vm.deploy(&private_key, &program_3, None, 0, None, rng).unwrap();

        // Create a deployment transaction for the fourth program.
        let deploy_4 = vm.deploy(&private_key, &program_4, None, 0, None, rng).unwrap();

        // // Ensure that the deployments are valid.
        assert!(vm.check_transaction(&deploy_1, None, rng).is_ok());
        assert!(vm.check_transaction(&deploy_2, None, rng).is_ok());
        assert!(vm.check_transaction(&deploy_3, None, rng).is_ok());
        assert!(vm.check_transaction(&deploy_4, None, rng).is_ok());

        // Advance the ledger past ConsensusVersion::V7
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V7).unwrap()
        {
            // // Ensure that the deployments are valid.
            assert!(vm.check_transaction(&deploy_1, None, rng).is_ok());
            assert!(vm.check_transaction(&deploy_2, None, rng).is_ok());
            assert!(vm.check_transaction(&deploy_3, None, rng).is_ok());
            assert!(vm.check_transaction(&deploy_4, None, rng).is_ok());
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Ensure that the deployments are no longer valid.
        assert!(vm.check_transaction(&deploy_1, None, rng).is_err());
        assert!(vm.check_transaction(&deploy_2, None, rng).is_err());
        assert!(vm.check_transaction(&deploy_3, None, rng).is_err());
        assert!(vm.check_transaction(&deploy_4, None, rng).is_err());

        // Check that the next block will abort the deployments.
        let deploy_1_tx_id = deploy_1.id();
        let deploy_2_tx_id = deploy_2.id();
        let deploy_3_tx_id = deploy_3.id();
        let deploy_4_tx_id = deploy_4.id();
        let next_block = crate::vm::test_helpers::sample_next_block(
            &vm,
            &private_key,
            &[deploy_1, deploy_2, deploy_3, deploy_4],
            rng,
        )
        .unwrap();
        assert_eq!(next_block.aborted_transaction_ids(), &vec![
            deploy_1_tx_id,
            deploy_2_tx_id,
            deploy_3_tx_id,
            deploy_4_tx_id
        ]);
    }

    #[test]
    #[ignore = "slow"]
    fn test_fixed_digest_deployment_at_v23_activation() -> Result<()> {
        let rng = &mut TestRng::default();
        let activation = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V23)?;
        let vm = test_helpers::sample_vm_at_height(activation - 1, rng);
        let private_key = test_helpers::sample_genesis_private_key();
        let program = Program::from_str(&format!(
            "program digest_boundary.aleo;
             function identity:
                 input r0 as field.private;
                 output r0 as field.private;
             constructor:
                 cast {} into r0 as [u8; 65u32];
                 cast {} into r1 as [u8; 20u32];
                 cast 0u8 into r2 as [u8; 1u32];
                 cast {} into r3 as [[u8; 1u32]; 32u32];
                 ecdsa.verify.digest.eth r0 r1 r3 into r4;",
            "1u8 ".repeat(65),
            "0u8 ".repeat(20),
            "r2 ".repeat(32),
        ))?;
        let tx = vm.deploy(&private_key, &program, None, 0, None, rng)?;

        // Deployment verification uses the stored tip. The constructor runs at the candidate block height.
        vm.check_transaction(&tx, None, rng)?;
        let block = test_helpers::sample_next_block(&vm, &private_key, std::slice::from_ref(&tx), rng)?;
        assert_eq!(block.height(), activation);
        assert_eq!(block.transactions().num_rejected(), 1);
        vm.add_next_block(&block)?;
        let rejected = block.transactions().iter().next().expect("The block contains the rejected deployment");
        let reason = vm.finalize_store().get_rejected_reason(&rejected.id())?;
        assert!(
            matches!(reason, Some(RejectedReason::Finalize { ref command, .. })
                if matches!(command.as_ref(), Command::Instruction(crate::Instruction::ECDSAVerifyDigestEth(_)))),
            "unexpected rejection reason: {reason:?}"
        );

        // Once the activation block is stored, deployment verification rejects the constructor's digest type.
        let deployment = tx.deployment().expect("VM::deploy returns a deployment transaction");
        let error = vm.check_deployment_internal(deployment, rng).unwrap_err();
        assert!(error.to_string().contains("one-dimensional byte array"), "unexpected error: {error}");
        Ok(())
    }

    #[test]
    #[ignore = "slow"]
    fn test_ecdsa_migration() {
        let rng = &mut TestRng::default();

        // Initialize the VM.
        let vm = crate::vm::test_helpers::sample_vm();
        // Initialize the genesis block.
        let genesis = crate::vm::test_helpers::sample_genesis_block();
        // Update the VM.
        vm.add_next_block(&genesis).unwrap();

        // Fetch the private key.
        let private_key = crate::vm::test_helpers::sample_genesis_private_key();

        // Deploy a test program to the ledger.
        let program_id = ProgramID::<CurrentNetwork>::from_str("dummy_program.aleo").unwrap();
        let program = Program::<CurrentNetwork>::from_str(&format!(
            r"
    program {program_id};
    function foo:
        input r0 as [u8; 65u32].public;
        input r1 as [u8; 20u32].public;
        input r2 as [u8; 100u32].public;
        async foo r0 r1 r2 into r3;
        output r3 as {program_id}/foo.future;
    finalize foo:
        input r0 as [u8; 65u32].public;
        input r1 as [u8; 20u32].public;
        input r2 as [u8; 100u32].public;
        ecdsa.verify.keccak256.eth r0 r1 r2 into r3;
        assert.eq r3 true;

    function foo_2:
        input r0 as [u8; 65u32].public;
        input r1 as [u8; 20u32].public;
        input r2 as [u8; 32u32].public;
        async foo_2 r0 r1 r2 into r3;
        output r3 as {program_id}/foo_2.future;
    finalize foo_2:
        input r0 as [u8; 65u32].public;
        input r1 as [u8; 20u32].public;
        input r2 as [u8; 32u32].public;
        ecdsa.verify.digest.eth r0 r1 r2 into r3;
        assert.eq r3 true;

    constructor:
        assert.eq edition 0u16;",
        ))
        .unwrap();

        // Advance the ledger past ConsensusV9 where the new varuna version and deployment version starts to take place.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V9).unwrap()
        {
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Construct the deployment transaction.
        let deployment = vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();

        // Advance the ledger past ConsensusV11 where the new varuna version starts to take place.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V11).unwrap()
        {
            // Ensure that the deployment is invalid.
            assert!(vm.check_transaction(&deployment, None, rng).is_err());

            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Ensure that the deployment is valid after ConsensusVersion::V11.
        assert!(vm.check_transaction(&deployment, None, rng).is_ok());

        // Deploy the program.
        let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[deployment], rng).unwrap();
        vm.add_next_block(&next_block).unwrap();

        // Execute the program and ensure that the signature verifies.
        let ecdsa_signing_key = k256::ecdsa::SigningKey::generate_from_rng(rng);
        let ecdsa_verifying_key = k256::ecdsa::VerifyingKey::from(&ecdsa_signing_key);
        let ethereum_address = ECDSASignature::ethereum_address_from_public_key(&ecdsa_verifying_key).unwrap();
        let message: [u8; 100] = (0..100).map(|_| rng.random::<u8>()).collect::<Vec<u8>>().try_into().unwrap();
        let hasher = Keccak256::default();
        let signature = ECDSASignature::sign(&ecdsa_signing_key, &hasher, &message.to_bits_le()).unwrap();
        let signature_bytes = signature.to_bytes_le().unwrap();
        let digest = bytes_from_bits_le(&hasher.hash(&message.to_bits_le()).unwrap());

        // Convert the inputs to plaintext Values.
        let ethereum_address: [U8<CurrentNetwork>; 20] =
            ethereum_address.into_iter().map(U8::new).collect::<Vec<U8<CurrentNetwork>>>().try_into().unwrap();
        let message: [U8<CurrentNetwork>; 100] =
            message.into_iter().map(U8::new).collect::<Vec<U8<CurrentNetwork>>>().try_into().unwrap();
        let signature: [U8<CurrentNetwork>; 65] =
            signature_bytes.into_iter().map(U8::new).collect::<Vec<U8<CurrentNetwork>>>().try_into().unwrap();
        let digest: [U8<CurrentNetwork>; 32] =
            digest.into_iter().map(U8::new).collect::<Vec<U8<CurrentNetwork>>>().try_into().unwrap();

        // Construct the inputs.
        let inputs = [
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(signature)),
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(ethereum_address)),
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(message)),
        ];
        // Create the execution transaction.
        let verification_transaction =
            vm.execute(&private_key, (&program_id.to_string(), "foo"), inputs.into_iter(), None, 0, None, rng).unwrap();
        let valid_tx_id = verification_transaction.id();

        // Construct the inputs for the digest verfication.
        let inputs = [
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(signature)),
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(ethereum_address)),
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(digest)),
        ];
        // Create the execution transaction.
        let digest_verification_transaction = vm
            .execute(&private_key, (&program_id.to_string(), "foo_2"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();
        let valid_tx_id_2 = digest_verification_transaction.id();

        // Construct an invalid execution transaction by mutating the message.
        let invalid_message: [u8; 100] = (0..100).map(|_| rng.random::<u8>()).collect::<Vec<u8>>().try_into().unwrap();
        let invalid_message: [U8<CurrentNetwork>; 100] =
            invalid_message.into_iter().map(U8::new).collect::<Vec<U8<CurrentNetwork>>>().try_into().unwrap();

        // Construct the inputs for the invalid execution.
        let inputs = [
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(signature)),
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(ethereum_address)),
            Value::<CurrentNetwork>::Plaintext(Plaintext::from(invalid_message)),
        ];

        // Create the execution transaction.
        let invalid_verification_transaction =
            vm.execute(&private_key, (&program_id.to_string(), "foo"), inputs.into_iter(), None, 0, None, rng).unwrap();
        let invalid_tx_id = invalid_verification_transaction.id();

        // Construct a block with both transactions.
        let next_block = crate::vm::test_helpers::sample_next_block(
            &vm,
            &private_key,
            &[verification_transaction, digest_verification_transaction, invalid_verification_transaction],
            rng,
        )
        .unwrap();
        vm.add_next_block(&next_block).unwrap();

        // Ensure that the valid transaction was accepted and the invalid one was rejected.
        assert_eq!(next_block.transactions().num_accepted(), 2);
        assert_eq!(next_block.transactions().num_rejected(), 1);
        assert!(vm.block_store().get_confirmed_transaction(&valid_tx_id).unwrap().unwrap().is_accepted());
        assert!(vm.block_store().get_confirmed_transaction(&valid_tx_id_2).unwrap().unwrap().is_accepted());
        assert!(vm.block_store().get_confirmed_transaction(&invalid_tx_id).unwrap().unwrap().is_rejected());
    }

    #[test]
    #[ignore = "slow"]
    fn test_increased_array_size() {
        let rng = &mut TestRng::default();

        // Initialize the VM.
        let vm = crate::vm::test_helpers::sample_vm();
        // Initialize the genesis block.
        let genesis = crate::vm::test_helpers::sample_genesis_block();
        // Update the VM.
        vm.add_next_block(&genesis).unwrap();

        // Fetch the private key.
        let private_key = crate::vm::test_helpers::sample_genesis_private_key();

        // Deploy a test program to the ledger.
        let program_id = ProgramID::<CurrentNetwork>::from_str("dummy_program.aleo").unwrap();
        let program = Program::<CurrentNetwork>::from_str(&format!(
            r"
    program {program_id};
    function foo:
        input r0 as [u8; 256u32].public;

    constructor:
        assert.eq edition 0u16;",
        ))
        .unwrap();

        // Advance the ledger past ConsensusV9 where the new varuna version and deployment version starts to take place.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V9).unwrap()
        {
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Construct the deployment transaction.
        let deployment = vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();

        // Advance the ledger past ConsensusV11 where the new varuna version starts to take place.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V11).unwrap()
        {
            // Ensure that the deployment is invalid.
            assert!(vm.check_transaction(&deployment, None, rng).is_err());

            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Ensure that the deployment is valid after ConsensusVersion::V11.
        assert!(vm.check_transaction(&deployment, None, rng).is_ok());
    }

    #[test]
    #[ignore = "slow"]
    fn test_block_timestamp_migration() {
        let rng = &mut TestRng::default();

        // Initialize the VM.
        let vm = crate::vm::test_helpers::sample_vm();
        // Initialize the genesis block.
        let genesis = crate::vm::test_helpers::sample_genesis_block();
        // Update the VM.
        vm.add_next_block(&genesis).unwrap();

        // Fetch the private key.
        let private_key = crate::vm::test_helpers::sample_genesis_private_key();

        // Deploy a test program to the ledger.
        let program_id = ProgramID::<CurrentNetwork>::from_str("dummy_program.aleo").unwrap();
        let program = Program::<CurrentNetwork>::from_str(&format!(
            r"
    program {program_id};
    function foo:
        input r0 as i64.public;
        async foo r0 into r1;
        output r1 as {program_id}/foo.future;
    finalize foo:
        input r0 as i64.public;
        gte r0 block.timestamp into r1;
        assert.eq r1 true;

    constructor:
        assert.eq edition 0u16;",
        ))
        .unwrap();

        // Advance the ledger past ConsensusV9 where the new varuna version and deployment version starts to take place.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V9).unwrap()
        {
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Construct the deployment transaction.
        let deployment = vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();

        // Advance the ledger past ConsensusVersion::V12, when the `block.timestamp` operand is supported.
        let transactions: [Transaction<CurrentNetwork>; 0] = [];
        while vm.block_store().current_block_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V12).unwrap()
        {
            // Ensure that the deployment is invalid.
            assert!(vm.check_transaction(&deployment, None, rng).is_err());

            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // Ensure that the deployment is valid after ConsensusVersion::V12.
        assert!(vm.check_transaction(&deployment, None, rng).is_ok());

        // Deploy the program.
        let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[deployment], rng).unwrap();
        vm.add_next_block(&next_block).unwrap();

        // Construct the input with the valid timestamp.
        let future_timestamp = next_block.timestamp() + 100;
        let inputs = [Value::<CurrentNetwork>::Plaintext(Plaintext::from(Literal::I64(console::types::I64::new(
            future_timestamp,
        ))))];
        // Create the execution transaction.
        let valid_transaction =
            vm.execute(&private_key, (&program_id.to_string(), "foo"), inputs.into_iter(), None, 0, None, rng).unwrap();
        let valid_tx_id = valid_transaction.id();

        // Construct the input with an invalid timestamp.
        let past_timestamp = next_block.timestamp() - 100;
        let inputs = [Value::<CurrentNetwork>::Plaintext(Plaintext::from(Literal::I64(console::types::I64::new(
            past_timestamp,
        ))))];
        // Create the execution transaction.
        let invalid_transaction =
            vm.execute(&private_key, (&program_id.to_string(), "foo"), inputs.into_iter(), None, 0, None, rng).unwrap();
        let invalid_tx_id = invalid_transaction.id();

        // Construct a block with both transactions.
        let next_block = crate::vm::test_helpers::sample_next_block(
            &vm,
            &private_key,
            &[valid_transaction, invalid_transaction],
            rng,
        )
        .unwrap();
        vm.add_next_block(&next_block).unwrap();

        // Ensure that the valid transaction was accepted and the invalid one was rejected.
        assert_eq!(next_block.transactions().num_accepted(), 1);
        assert_eq!(next_block.transactions().num_rejected(), 1);
        assert!(vm.block_store().get_confirmed_transaction(&valid_tx_id).unwrap().unwrap().is_accepted());
        assert!(vm.block_store().get_confirmed_transaction(&invalid_tx_id).unwrap().unwrap().is_rejected());
    }

    #[test]
    #[ignore = "slow"]
    fn test_halted_deployment_does_not_reject_later_deployments() {
        use snarkvm_synthesizer_snark::VerifyingKey;
        use std::{ops::Deref, sync::Arc};

        let rng = &mut TestRng::default();
        let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::latest()).expect("valid test fixture");
        let vm = test_helpers::sample_vm_at_height(height, rng);
        let private_key = test_helpers::sample_genesis_private_key();

        // Records make verification synthesize translation circuits.
        let mut good_src = String::from("program dirty_good.aleo;\n\n");
        for i in 0..8 {
            good_src
                .push_str(&format!("record tok{i}:\n    owner as address.private;\n    amount as u64.private;\n\n"));
        }
        good_src.push_str("constructor:\n    assert.eq true true;\n\n");
        good_src.push_str(
            "function foo:\n    input r0 as u32.private;\n    add r0 r0 into r1;\n    output r1 as u32.private;\n",
        );
        let good_program = Program::<CurrentNetwork>::from_str(&good_src).expect("valid test fixture");
        let good_tx = vm.deploy(&private_key, &good_program, None, 0, None, rng).expect("valid test fixture");

        let mut halt_src = String::from("program dirty_halt.aleo;\n\nconstructor:\n    assert.eq true true;\n\n");
        for i in 0..8 {
            halt_src.push_str(&format!(
                "function f{i}:\n    input r0 as u32.private;\n    add r0 r0 into r1;\n    output r1 as u32.private;\n\n"
            ));
        }
        let halt_program = Program::<CurrentNetwork>::from_str(&halt_src).expect("valid test fixture");
        let honest_tx = vm.deploy(&private_key, &halt_program, None, 0, None, rng).expect("valid test fixture");
        let Transaction::Deploy(_, _, _, honest_deployment, _) = &honest_tx else {
            panic!("expected a deployment transaction")
        };

        // Under-reported constraint counts make every function's synthesis halt.
        let tampered = honest_deployment
            .verifying_keys()
            .iter()
            .map(|(id, (vk, cert))| {
                let mut vk_deref = vk.deref().clone();
                vk_deref.circuit_info.num_constraints -= 2;
                (*id, (VerifyingKey::new(Arc::new(vk_deref), vk.num_variables()), cert.clone()))
            })
            .collect();
        let bad_deployment = Deployment::new(
            honest_deployment.edition(),
            honest_deployment.program().clone(),
            tampered,
            honest_deployment.program_checksum(),
            honest_deployment.program_owner(),
        )
        .expect("valid test fixture");
        let deployment_id = bad_deployment.to_deployment_id().expect("valid test fixture");
        let owner = ProgramOwner::new(&private_key, deployment_id, rng).expect("valid test fixture");
        let base_fee = *honest_tx.base_fee_amount().expect("valid test fixture");
        let auth = vm.authorize_fee_public(&private_key, base_fee, 0, deployment_id, rng).expect("valid test fixture");
        let fee = vm.execute_fee_authorization(auth, None, rng).expect("valid test fixture");
        let bad_tx = Transaction::from_deployment(owner, bad_deployment, fee).expect("valid test fixture");

        // One thread, so every synthesis below runs on the worker that halts.
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build().expect("valid test fixture");
        let check = |tx: &Transaction<CurrentNetwork>| {
            vm.partially_verified_transactions().write().clear();
            pool.install(|| vm.check_transaction(tx, None, &mut TestRng::default()))
        };

        let control = check(&good_tx);
        assert!(control.is_ok(), "a valid deployment must verify on clean threads: {control:?}");
        let bad = check(&bad_tx);
        assert!(
            bad.as_ref().err().is_some_and(|e| e.to_string().contains("VM safely halted")),
            "the under-reported deployment must halt: {bad:?}"
        );
        // A deployment check synthesizes its functions before its translations, and each function resets the
        // circuit, so only a translation synthesized directly observes the state that the halt leaves.
        let stack = Stack::new(vm.process(), &good_program).expect("valid test fixture");
        let record_name = Identifier::from_str("tok0").expect("valid test fixture");
        let translation = pool.install(|| {
            stack.synthesize_translation_key::<test_helpers::CurrentAleo, _>(&record_name, &mut TestRng::default())
        });
        assert!(translation.is_ok(), "a translation must synthesize after a halt: {translation:?}");
        let after = check(&good_tx);
        assert!(after.is_ok(), "a valid deployment must still verify after a halt: {after:?}");
    }

    mod memory_intensive {
        use super::*;

        #[test]
        #[ignore = "memory intensive"]
        fn test_check_transaction_execution() {
            let rng = &mut TestRng::default();

            // Initialize the VM.
            let (vm, _) = crate::vm::test_helpers::sample_vm_past_v8();

            // Fetch a valid execution transaction with a private fee.
            let valid_transaction = crate::vm::test_helpers::sample_execution_transaction_with_private_fee(rng);
            let cache_key = create_cache_key_for_test(&vm, &valid_transaction);
            vm.check_transaction(&valid_transaction, None, rng).unwrap();
            // Ensure the partially_verified_transactions cache is updated.
            assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());

            // Fetch a valid execution transaction with a public fee.
            let valid_transaction = crate::vm::test_helpers::sample_execution_transaction_with_public_fee(rng);
            let cache_key = create_cache_key_for_test(&vm, &valid_transaction);
            vm.check_transaction(&valid_transaction, None, rng).unwrap();
            // Ensure the partially_verified_transactions cache is updated.
            assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());

            // Fetch a valid execution transaction with no fee.
            let valid_transaction = crate::vm::test_helpers::sample_execution_transaction_without_fee(rng);
            let cache_key = create_cache_key_for_test(&vm, &valid_transaction);
            vm.check_transaction(&valid_transaction, None, rng).unwrap();
            // Ensure the partially_verified_transactions cache is updated.
            assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());
        }

        #[test]
        #[ignore = "memory intensive"]
        fn test_verify_deploy_and_execute() {
            // Initialize the RNG.
            let rng = &mut TestRng::default();

            // Initialize a new caller.
            let caller_private_key = crate::vm::test_helpers::sample_genesis_private_key();
            let caller_view_key = ViewKey::try_from(&caller_private_key).unwrap();
            let address = Address::try_from(&caller_private_key).unwrap();

            // Initialize the VM.
            let (vm, block) = crate::vm::test_helpers::sample_vm_past_v8();

            // Fetch the unspent records.
            let records = block.records().collect::<indexmap::IndexMap<_, _>>();

            // Prepare the fee.
            let credits = records.values().next().unwrap().decrypt(&caller_view_key).unwrap();

            // Deploy.
            let program = crate::vm::test_helpers::sample_program();
            let deployment_transaction =
                vm.deploy(&caller_private_key, &program, Some(credits), 10, None, rng).unwrap();

            // Construct a new block for the deploy transaction.
            let deployment_block =
                crate::vm::test_helpers::sample_next_block(&vm, &caller_private_key, &[deployment_transaction], rng)
                    .unwrap();
            assert!(deployment_block.aborted_transaction_ids().is_empty());

            // Add the deployment block.
            vm.add_next_block(&deployment_block).unwrap();

            // Fetch the unspent records.
            let records = deployment_block.records().collect::<indexmap::IndexMap<_, _>>();

            // Prepare the inputs.
            let inputs = [
                Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str("10u64").unwrap(),
            ]
            .into_iter();

            // Prepare the fee.
            let credits = Some(records.values().next().unwrap().decrypt(&caller_view_key).unwrap());

            // Execute.
            let transaction = vm
                .execute(&caller_private_key, ("testing.aleo", "initialize"), inputs, credits, 10, None, rng)
                .unwrap();
            let cache_key = create_cache_key_for_test(&vm, &transaction);

            // Verify.
            vm.check_transaction(&transaction, None, rng).unwrap();
            // Ensure the partially_verified_transactions cache is updated.
            assert!(vm.partially_verified_transactions.read().peek(&cache_key).is_some());
        }
    }
}

#[cfg(test)]
mod credits_migration_tests {
    use super::*;

    use console::account::{Address, ViewKey};
    use snarkvm_ledger_block::Transition;

    type CurrentAleo = test_helpers::CurrentAleo;
    type CurrentNetwork = test_helpers::CurrentNetwork;

    const TOTAL_UPGRADE_LIMIT: u64 = 4_000_000_000_000u64;

    #[test]
    #[ignore = "slow"]
    fn test_upgrade_pool_limit() {
        let rng = &mut TestRng::default();

        // Initialize the VM past the migration, on a genesis block whose records `upgrade` accepts.
        let (mut vm, private_key, genesis) = crate::vm::test_helpers::sample_vm_with_upgradable_records();
        let height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT().unwrap() + 1;
        crate::vm::test_helpers::advance_vm_to_height(&mut vm, private_key, height, rng);
        let view_key = ViewKey::try_from(&private_key).unwrap();
        let records = genesis.records().map(|(_, record)| record.decrypt(&view_key).unwrap()).collect::<Vec<_>>();

        let credits = ProgramID::from_str("credits.aleo").unwrap();
        let pool = Identifier::from_str("pool").unwrap();
        let pool_key = Plaintext::from_str("aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc").unwrap();
        let set_pool = |amount: u64| {
            let value = Value::from_str(&format!("{amount}u64")).unwrap();
            vm.finalize_store().update_key_value(credits, pool, pool_key.clone(), value).unwrap();
        };
        let get_pool = || vm.finalize_store().get_value_confirmed(credits, pool, &pool_key).unwrap();
        let upgrade = |record: &Record<CurrentNetwork, Plaintext<CurrentNetwork>>, rng: &mut TestRng| {
            let inputs = [Value::<CurrentNetwork>::Record(record.clone())].into_iter();
            vm.execute(&private_key, ("credits.aleo", "upgrade"), inputs, None, 0, None, rng).unwrap()
        };
        let amount = crate::vm::test_helpers::UPGRADABLE_RECORD_AMOUNT;

        // An upgrade that takes the pool one microcredit past the limit is aborted.
        set_pool(TOTAL_UPGRADE_LIMIT - amount + 1);
        let transaction = upgrade(&records[0], rng);
        let block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[transaction], rng).unwrap();
        assert_eq!(block.transactions().len(), 0);
        assert_eq!(block.aborted_transaction_ids().len(), 1);
        vm.add_next_block(&block).unwrap();

        // The upgrades in one block add up, and the one that passes the limit is aborted.
        set_pool(1);
        let transactions = records.iter().map(|record| upgrade(record, rng)).collect::<Vec<_>>();
        let block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), transactions.len() - 1);
        assert_eq!(block.aborted_transaction_ids(), &vec![transactions.last().unwrap().id()]);
        vm.add_next_block(&block).unwrap();
        let filled = 1 + (transactions.len() as u64 - 1) * amount;
        assert_eq!(get_pool(), Some(Value::from_str(&format!("{filled}u64")).unwrap()));

        // An upgrade that fills the pool to the limit is accepted.
        set_pool(TOTAL_UPGRADE_LIMIT - amount);
        let transaction = upgrade(records.last().unwrap(), rng);
        let block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[transaction], rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), 1);
        vm.add_next_block(&block).unwrap();
        assert_eq!(get_pool(), Some(Value::from_str(&format!("{TOTAL_UPGRADE_LIMIT}u64")).unwrap()));
    }

    #[test]
    #[ignore = "slow"]
    fn test_inclusion_local_records() {
        // 1. Check that `credits.aleo/upgrade` can be called invoked directly.
        // 2. Check that local records can be spent and checked properly.
        // 3. Check that records that have not been upgraded can't be spent via calls
        let rng = &mut TestRng::default();

        // Initialize the VM on a genesis block whose records `upgrade` accepts.
        let (vm, private_key, genesis) = crate::vm::test_helpers::sample_vm_with_upgradable_records();
        let view_key = ViewKey::try_from(&private_key).unwrap();
        let address = Address::try_from(&private_key).unwrap();

        // Fetch the unspent records, which predate the migration.
        let records = genesis.transitions().cloned().flat_map(Transition::into_records).collect::<IndexMap<_, _>>();
        let old_records = records.values().map(|record| record.decrypt(&view_key).unwrap()).collect::<Vec<_>>();

        // Deploy the program.
        let program = Program::from_str(
            r"
import credits.aleo;

program test_local_calls.aleo;

function proxy_transfer:
    input r0 as credits.aleo/credits.record;
    input r1 as address.private;
    input r2 as u64.private;
    call credits.aleo/transfer_private r0 r1 r2 into r3 r4;
    output r3 as credits.aleo/credits.record;
    output r4 as credits.aleo/credits.record;

function local_transfer:
    input r0 as credits.aleo/credits.record;
    input r1 as address.private;
    input r2 as u64.private;
    call credits.aleo/transfer_private r0 r1 r2 into r3 r4;
    call credits.aleo/transfer_private r3 r1 r2 into r5 r6;
    output r3 as credits.aleo/credits.record;
    output r4 as credits.aleo/credits.record;
    output r5 as credits.aleo/credits.record;
    output r6 as credits.aleo/credits.record;
    ",
        )
        .unwrap();
        let deployment = vm.deploy(&private_key, &program, None, 1, None, rng).unwrap();
        vm.add_next_block(&crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[deployment], rng).unwrap())
            .unwrap();

        // ----------------------------------------------------------------------------------------
        // Construct blocks until migration occurs
        // ----------------------------------------------------------------------------------------

        while vm.block_store().current_block_height() <= CurrentNetwork::INCLUSION_UPGRADE_HEIGHT().unwrap() {
            // Call the function
            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[], rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
        }

        // ----------------------------------------------------------------------------------------
        // 1. Check that `credits.aleo/upgrade` can be invoked by a user.
        // ----------------------------------------------------------------------------------------

        // Upgrade an old record
        let inputs = [Value::<CurrentNetwork>::Record(old_records[0].clone())].into_iter();
        let upgrade = vm.execute(&private_key, ("credits.aleo", "upgrade"), inputs, None, 0, None, rng).unwrap();
        assert!(vm.check_transaction(&upgrade, None, rng).is_ok());

        // Add the upgrade function to a new block
        let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[upgrade], rng).unwrap();
        vm.add_next_block(&next_block).unwrap();
        assert_eq!(next_block.transactions().len(), 1);

        // Fetch the records from the new block.
        let upgraded_records =
            next_block.transitions().cloned().flat_map(Transition::into_records).collect::<IndexMap<_, _>>();
        let upgraded_records =
            upgraded_records.values().map(|record| record.decrypt(&view_key).unwrap()).collect::<Vec<_>>();

        // Check that the upgraded record can't be upgraded again.
        let record_to_spend = upgraded_records[0].clone();
        let inputs = [Value::<CurrentNetwork>::Record(record_to_spend)].into_iter();
        assert!(vm.execute(&private_key, ("credits.aleo", "upgrade"), inputs, None, 0, None, rng).is_err());

        // ----------------------------------------------------------------------------------------
        // 2. Check that local transfers cannot be invoked until the program is re-deployed.
        //    After the program is re-deployed, local transfers should work.
        // ----------------------------------------------------------------------------------------

        // Get the inputs.
        let inputs = [
            Value::<CurrentNetwork>::Record(upgraded_records[0].clone()),
            Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
            Value::<CurrentNetwork>::from_str("10u64").unwrap(),
        ];

        // The prover rejects the local transfer, because the program has not been re-deployed.
        let error = vm
            .execute(
                &private_key,
                ("test_local_calls.aleo", "local_transfer"),
                inputs.clone().into_iter(),
                None,
                0,
                None,
                rng,
            )
            .unwrap_err();
        assert!(error.to_string().contains("Cannot execute test_local_calls.aleo on edition 0"), "{error}");

        // Prove the local transfer without the VM's edition check, to check that the verifier rejects it too.
        let authorization =
            vm.authorize(&private_key, "test_local_calls.aleo", "local_transfer", inputs.clone(), rng).unwrap();
        let (_, mut trace) = vm.process().execute::<CurrentAleo, _>(authorization, rng).unwrap();
        trace.prepare(&Query::VM(vm.block_store().clone())).unwrap();
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height()).unwrap();
        let execution = trace
            .prove_execution::<CurrentAleo, _>(
                "test_local_calls.aleo/local_transfer",
                varuna_version_from_consensus(consensus_version),
                rng,
            )
            .unwrap();
        let (base_fee, _) = execution_cost(vm.process(), &execution, consensus_version).unwrap();
        let fee_authorization =
            vm.authorize_fee_public(&private_key, base_fee, 0, execution.to_execution_id().unwrap(), rng).unwrap();
        let fee = vm.execute_fee_authorization(fee_authorization, None, rng).unwrap();
        let local_transfer = Transaction::from_execution(execution, Some(fee)).unwrap();
        let error = vm.check_transaction(&local_transfer, None, rng).unwrap_err();
        assert!(error.to_string().contains("cannot be zero for `ConsensusVersion::V8` or greater"), "{error}");
        let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[local_transfer], rng).unwrap();
        assert_eq!(next_block.transactions().num_accepted(), 0);
        assert_eq!(next_block.transactions().num_rejected(), 0);
        assert_eq!(next_block.aborted_transaction_ids().len(), 1);
        vm.add_next_block(&next_block).unwrap();

        // Re-deploy the program.
        let deployment = vm.deploy(&private_key, &program, None, 1, None, rng).unwrap();
        let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[deployment], rng).unwrap();
        assert_eq!(next_block.transactions().num_accepted(), 1);
        assert_eq!(next_block.transactions().num_rejected(), 0);
        assert_eq!(next_block.aborted_transaction_ids().len(), 0);
        vm.add_next_block(&next_block).unwrap();

        // Execute the local transfer again.
        let local_transfer = vm
            .execute(&private_key, ("test_local_calls.aleo", "local_transfer"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();
        assert!(vm.check_transaction(&local_transfer, None, rng).is_ok());
        let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[local_transfer], rng).unwrap();
        assert_eq!(next_block.transactions().num_accepted(), 1);
        assert_eq!(next_block.transactions().num_rejected(), 0);
        assert_eq!(next_block.aborted_transaction_ids().len(), 0);

        // ----------------------------------------------------------------------------------------
        // 3. Check that records that have not been upgraded can't be spent via calls
        // ----------------------------------------------------------------------------------------

        let mut proxy_transfer = |record: &Record<CurrentNetwork, Plaintext<CurrentNetwork>>| {
            let inputs = [
                Value::<CurrentNetwork>::Record(record.clone()),
                Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str("1u64").unwrap(),
            ]
            .into_iter();
            vm.execute(&private_key, ("test_local_calls.aleo", "proxy_transfer"), inputs, None, 0, None, rng)
        };
        assert!(proxy_transfer(&upgraded_records[0]).is_ok());
        let error = proxy_transfer(&old_records[1]).unwrap_err();
        assert!(error.to_string().contains("does not satisfy the circuit's constraints"), "{error}");
    }

    mod memory_intensive {
        use super::*;

        #[ignore = "memory intensive"]
        #[test]
        fn test_inclusion_migration() {
            // 1. Check that `upgrade` is not callable before migration
            // 2. Construct blocks until migration occurs
            // 3. Check that records from before the `upgrade_block_height` can't be spent.
            // 4. Check that `upgrade` works on the above record.
            // 5. Check that `upgrade` does not work on already upgraded records.
            // 6. Check that the upgraded records can now be spent.

            let rng = &mut TestRng::default();

            // Initialize the VM on a genesis block whose records `upgrade` accepts.
            let (vm, private_key, genesis) = crate::vm::test_helpers::sample_vm_with_upgradable_records();
            let view_key = ViewKey::try_from(&private_key).unwrap();
            let address = Address::try_from(&private_key).unwrap();

            // Fetch the unspent records, which predate the migration.
            let records = genesis.transitions().cloned().flat_map(Transition::into_records).collect::<IndexMap<_, _>>();
            let old_records = records.values().map(|record| record.decrypt(&view_key).unwrap()).collect::<Vec<_>>();

            // ----------------------------------------------------------------------------------------
            // 1. Check that `upgrade` is not callable before migration
            // ----------------------------------------------------------------------------------------

            let upgrade_1 = {
                let inputs = [Value::<CurrentNetwork>::Record(old_records[0].clone())].into_iter();
                vm.execute(&private_key, ("credits.aleo", "upgrade"), inputs, None, 0, None, rng).unwrap()
            };
            assert!(vm.check_transaction(&upgrade_1, None, rng).is_err());

            // ----------------------------------------------------------------------------------------
            // 2. Construct blocks until migration occurs
            // ----------------------------------------------------------------------------------------

            while vm.block_store().current_block_height() <= CurrentNetwork::INCLUSION_UPGRADE_HEIGHT().unwrap() {
                let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[], rng).unwrap();
                vm.add_next_block(&next_block).unwrap();
            }

            // ----------------------------------------------------------------------------------------
            // 3. Check that records from before the `upgrade_block_height` can't be spent.
            // ----------------------------------------------------------------------------------------

            let inputs = [
                Value::<CurrentNetwork>::Record(old_records[0].clone()),
                Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
                Value::<CurrentNetwork>::from_str("1u64").unwrap(),
            ]
            .into_iter();
            assert!(
                vm.execute(&private_key, ("credits.aleo", "transfer_private"), inputs, None, 0, None, rng).is_err()
            );

            // ----------------------------------------------------------------------------------------
            // 4. Check that `upgrade` works on the above record.
            // ----------------------------------------------------------------------------------------

            let upgrade_2 = {
                let inputs = [Value::<CurrentNetwork>::Record(old_records[0].clone())].into_iter();
                vm.execute(&private_key, ("credits.aleo", "upgrade"), inputs, None, 0, None, rng).unwrap()
            };
            assert!(vm.check_transaction(&upgrade_2, None, rng).is_ok());

            let next_block = crate::vm::test_helpers::sample_next_block(&vm, &private_key, &[upgrade_2], rng).unwrap();
            vm.add_next_block(&next_block).unwrap();
            assert_eq!(next_block.transactions().len(), 1);

            // ----------------------------------------------------------------------------------------
            // 5. Check that `upgrade` does not work on already upgraded records.
            // ----------------------------------------------------------------------------------------

            // Fetch the records from the new block.
            let upgraded_records =
                next_block.transitions().cloned().flat_map(Transition::into_records).collect::<IndexMap<_, _>>();
            let upgraded_records =
                upgraded_records.values().map(|record| record.decrypt(&view_key).unwrap()).collect::<Vec<_>>();

            let record_to_spend = upgraded_records[0].clone();
            let inputs = [Value::<CurrentNetwork>::Record(record_to_spend)].into_iter();
            assert!(vm.execute(&private_key, ("credits.aleo", "upgrade"), inputs, None, 0, None, rng).is_err());

            // ----------------------------------------------------------------------------------------
            // 6. Check that the upgraded records can now be spent.
            // ----------------------------------------------------------------------------------------

            let transfer_private = {
                let record_to_spend = upgraded_records[0].clone();
                let inputs = [
                    Value::<CurrentNetwork>::Record(record_to_spend),
                    Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
                    Value::<CurrentNetwork>::from_str("1u64").unwrap(),
                ]
                .into_iter();
                vm.execute(&private_key, ("credits.aleo", "transfer_private"), inputs, None, 0, None, rng).unwrap()
            };

            assert!(vm.check_transaction(&transfer_private, None, rng).is_ok());
        }
    }
}

/// Tests of inclusion V2, which proves against a record commitments root from `ConsensusVersion::V25` on.
#[cfg(test)]
mod inclusion_v2_tests {
    use super::*;

    use console::{
        account::{Address, ViewKey},
        network::CommitmentsRoot,
        program::{COMMITMENTS_DEPTH, CommitmentsTree, DynamicRecord},
        types::Field,
    };
    use snarkvm_ledger_block::{ConfirmedTransaction, Transactions, Transition};
    use snarkvm_ledger_query::StaticQuery;
    use snarkvm_ledger_test_helpers::{execution_transaction_with_flipped_root_kind, flip_root_kind};

    type CurrentAleo = test_helpers::CurrentAleo;
    type CurrentNetwork = test_helpers::CurrentNetwork;
    type CurrentVM = VM<CurrentNetwork, test_helpers::LedgerType>;
    type PlaintextRecord = Record<CurrentNetwork, Plaintext<CurrentNetwork>>;

    /// Returns the height of the first block whose transactions prove inclusion V2.
    fn activation_height() -> u32 {
        CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap()
    }

    /// Adds `transactions` to `vm` in a new block, and ensures it accepts them all.
    fn add_block(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        transactions: &[Transaction<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> Block<CurrentNetwork> {
        for transaction in transactions {
            vm.check_transaction(transaction, None, rng).unwrap();
        }
        let block = test_helpers::sample_next_block(vm, private_key, transactions, rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), transactions.len(), "{:?}", block.aborted_transaction_ids());
        vm.add_next_block(&block).unwrap();
        block
    }

    /// Returns the records of `private_key` that `transitions` output, with their commitments.
    fn records_in<'a>(
        transitions: impl Iterator<Item = &'a Transition<CurrentNetwork>>,
        private_key: &PrivateKey<CurrentNetwork>,
    ) -> Vec<(Field<CurrentNetwork>, PlaintextRecord)> {
        let view_key = ViewKey::try_from(private_key).unwrap();
        transitions
            .cloned()
            .flat_map(Transition::into_records)
            .filter(|(_, record)| record.is_owner(&view_key))
            .map(|(commitment, record)| (commitment, record.decrypt(&view_key).unwrap()))
            .collect()
    }

    /// Returns the tree over the first `num_leaves` record commitments of the blocks of `vm`.
    fn commitments_tree(vm: &CurrentVM, num_leaves: usize) -> CommitmentsTree<CurrentNetwork> {
        let block_store = vm.block_store();
        let leaves = (0..=block_store.current_block_height())
            .flat_map(|height| {
                let hash = block_store.get_block_hash(height).unwrap().unwrap();
                block_store.get_block(&hash).unwrap().unwrap().commitments().copied().collect::<Vec<_>>()
            })
            .take(num_leaves)
            .map(|commitment| commitment.to_bits_le())
            .collect::<Vec<_>>();
        assert_eq!(leaves.len(), num_leaves);
        CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves).unwrap()
    }

    /// Returns the tree over all record commitments of the blocks of `vm`.
    fn current_commitments_tree(vm: &CurrentVM) -> CommitmentsTree<CurrentNetwork> {
        let block_store = vm.block_store();
        let num_leaves = block_store.get_commitment_count(block_store.current_block_height()).unwrap().unwrap();
        let tree = commitments_tree(vm, usize::try_from(num_leaves).unwrap());
        assert_eq!(*tree.root(), *block_store.current_commitments_root().unwrap());
        tree
    }

    /// Returns a query at the latest block of `vm` that serves `tree`, the paths of `commitments` in it, and
    /// `upgrade_leaf_index`.
    fn static_query(
        vm: &CurrentVM,
        tree: &CommitmentsTree<CurrentNetwork>,
        commitments: &[Field<CurrentNetwork>],
        upgrade_leaf_index: u32,
    ) -> StaticQuery<CurrentNetwork> {
        let block_store = vm.block_store();
        let paths = commitments
            .iter()
            .map(|commitment| {
                let leaf_index = block_store.find_commitment_leaf_index(commitment).unwrap().unwrap();
                (*commitment, tree.prove(usize::try_from(leaf_index).unwrap(), &commitment.to_bits_le()).unwrap())
            })
            .collect();
        StaticQuery::new(block_store.current_block_height(), block_store.current_state_root(), Default::default())
            .with_commitments(CommitmentsRoot::from(*tree.root()), paths, upgrade_leaf_index)
    }

    /// Returns a transaction that spends `record` with `credits.aleo/{function}`, which is `transfer_private` of one
    /// microcredit to the owner, or `upgrade`.
    fn spend_credits(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        function: &str,
        record: &PlaintextRecord,
        fee_record: Option<&PlaintextRecord>,
        query: Option<&dyn QueryTrait<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> Result<Transaction<CurrentNetwork>> {
        let address = Address::try_from(private_key)?;
        let mut inputs = vec![Value::Record(record.clone())];
        if function == "transfer_private" {
            inputs.push(Value::from_str(&address.to_string())?);
            inputs.push(Value::from_str("1u64")?);
        }
        Ok(vm.execute(
            private_key,
            ("credits.aleo", function),
            inputs.into_iter(),
            fee_record.cloned(),
            0,
            query,
            rng,
        )?)
    }

    /// Returns a transaction whose execution is proven with `prepare`, and whose public fee is proven by `vm`.
    fn execute_with(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        (program_id, function_name): (&str, &str),
        inputs: Vec<Value<CurrentNetwork>>,
        prepare: impl FnOnce(&mut Trace<CurrentNetwork>) -> Result<()>,
        rng: &mut TestRng,
    ) -> Result<Transaction<CurrentNetwork>> {
        let authorization = vm.authorize(private_key, program_id, function_name, inputs, rng)?;
        let (_, mut trace) = vm.process().execute::<CurrentAleo, _>(authorization, rng)?;
        prepare(&mut trace)?;
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height())?;
        let execution = trace.prove_execution::<CurrentAleo, _>(
            &format!("{program_id}/{function_name}"),
            varuna_version_from_consensus(consensus_version),
            rng,
        )?;
        let (base_fee, _) = execution_cost(vm.process(), &execution, consensus_version)?;
        let fee_authorization = vm.authorize_fee_public(private_key, base_fee, 0, execution.to_execution_id()?, rng)?;
        let fee = vm.execute_fee_authorization(fee_authorization, None, rng)?;
        Transaction::from_execution(execution, Some(fee))
    }

    /// Returns a query that serves the latest global state root of `vm` and the state paths of `commitments` to it,
    /// at a height below `V25`. The prover proves inclusion V1 with it, at every height of `vm`.
    fn v1_query(vm: &CurrentVM, commitments: &[Field<CurrentNetwork>]) -> StaticQuery<CurrentNetwork> {
        let block_store = vm.block_store();
        let paths = commitments
            .iter()
            .map(|commitment| (*commitment, block_store.get_state_path_for_commitment(commitment).unwrap()))
            .collect();
        let height = activation_height() - 2;
        assert!(!InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(height).unwrap());
        StaticQuery::new(height, block_store.current_state_root(), paths)
    }

    /// Returns a transaction that spends `record` with `credits.aleo/transfer_private` of one microcredit to the
    /// owner, and pays its fee with `fee_record`. Each record comes with its commitment.
    ///
    /// The execution and the fee are each proven with inclusion V1 against the latest global state root of `vm` if
    /// its flag in `with_v1` is set, and as the VM proves for the block after its tip if not.
    fn spend_with_private_fee(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        (commitment, record): &(Field<CurrentNetwork>, PlaintextRecord),
        (fee_commitment, fee_record): &(Field<CurrentNetwork>, PlaintextRecord),
        (execution_with_v1, fee_with_v1): (bool, bool),
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        let execution_query = execution_with_v1.then(|| v1_query(vm, &[*commitment]));
        let fee_query = fee_with_v1.then(|| v1_query(vm, &[*fee_commitment]));
        fn as_dyn(query: &Option<StaticQuery<CurrentNetwork>>) -> Option<&dyn QueryTrait<CurrentNetwork>> {
            query.as_ref().map(|query| query as &dyn QueryTrait<CurrentNetwork>)
        }

        let address = Address::try_from(private_key).unwrap();
        let inputs = vec![
            Value::Record(record.clone()),
            Value::from_str(&address.to_string()).unwrap(),
            Value::from_str("1u64").unwrap(),
        ];
        let authorization = vm.authorize(private_key, "credits.aleo", "transfer_private", inputs, rng).unwrap();
        let transaction = vm.execute_authorization(authorization, None, as_dyn(&execution_query), rng).unwrap();
        let execution = transaction.execution().unwrap().clone();

        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height()).unwrap();
        let (base_fee, _) = execution_cost(vm.process(), &execution, consensus_version).unwrap();
        let execution_id = execution.to_execution_id().unwrap();
        let fee_authorization =
            vm.authorize_fee_private(private_key, fee_record.clone(), base_fee, 0, execution_id, rng).unwrap();
        let fee = vm.execute_fee_authorization(fee_authorization, as_dyn(&fee_query), rng).unwrap();
        assert!(fee.is_fee_private());

        // An inclusion V1 proof is against the latest global state root.
        let state_root = current_state_root(vm);
        assert!(!execution_with_v1 || execution.inclusion_root() == state_root);
        assert!(!fee_with_v1 || fee.inclusion_root() == state_root);
        Transaction::from_execution(execution, Some(fee)).unwrap()
    }

    /// Returns `fee` with the given root and the original proof or signature.
    fn fee_with_root(fee: &Fee<CurrentNetwork>, root: InclusionRoot<CurrentNetwork>) -> Fee<CurrentNetwork> {
        Fee::from(fee.transition().clone(), root, fee.authorization().clone()).unwrap()
    }

    /// Returns a transaction with the given execution and fee roots and the original proofs.
    fn with_roots(
        transaction: &Transaction<CurrentNetwork>,
        execution_root: InclusionRoot<CurrentNetwork>,
        fee_root: InclusionRoot<CurrentNetwork>,
    ) -> Transaction<CurrentNetwork> {
        let Transaction::Execute(_, _, execution, Some(fee)) = transaction else { panic!("Expected an execution") };
        let execution =
            Execution::from(execution.transitions().cloned(), execution_root, execution.proof().cloned()).unwrap();
        let with_roots = Transaction::from_execution(execution, Some(fee_with_root(fee, fee_root))).unwrap();
        // The ID of a transaction does not cover its roots.
        assert_eq!(with_roots.id(), transaction.id());
        with_roots
    }

    /// Returns the global state root that `root` holds.
    fn expect_state_root(root: InclusionRoot<CurrentNetwork>) -> <CurrentNetwork as Network>::StateRoot {
        match root {
            InclusionRoot::State(root) => root,
            InclusionRoot::Commitments(root) => panic!("Expected a global state root, found '{root}'"),
        }
    }

    /// Returns the latest record commitments root of `vm`, as the root of an execution or a fee.
    fn current_anchor(vm: &CurrentVM) -> InclusionRoot<CurrentNetwork> {
        InclusionRoot::Commitments(vm.block_store().current_commitments_root().unwrap())
    }

    /// Returns the latest global state root of `vm`, as the root of an execution or a fee.
    fn current_state_root(vm: &CurrentVM) -> InclusionRoot<CurrentNetwork> {
        InclusionRoot::State(vm.block_store().current_state_root())
    }

    /// Ensures the execution and the fee of `transaction` each hold the latest record commitments root of `vm`, as a
    /// record commitments root.
    fn assert_proves_against_current_root(vm: &CurrentVM, transaction: &Transaction<CurrentNetwork>) {
        let Transaction::Execute(_, _, execution, fee) = transaction else { panic!("Expected an execution") };
        assert_eq!(execution.inclusion_root(), current_anchor(vm));
        assert_eq!(fee.as_ref().unwrap().inclusion_root(), current_anchor(vm));
    }

    /// The three ways to flip the kind of a root of a transaction: in the execution, in the fee, and in both.
    const KIND_FLIPS: [(bool, bool); 3] = [(true, false), (false, true), (true, true)];

    /// Returns whether each root of `transaction` is a record commitments root: the root of the execution, and then
    /// the root of the fee.
    fn kinds(transaction: &Transaction<CurrentNetwork>) -> Vec<bool> {
        transaction.inclusion_roots().map(|root| root.is_commitments()).collect()
    }

    /// Returns the checksum of the bytes of `transaction`, which names it as a transmission.
    fn checksum(transaction: &Transaction<CurrentNetwork>) -> <CurrentNetwork as Network>::TransmissionChecksum {
        Data::<Transaction<CurrentNetwork>>::Buffer(transaction.to_bytes_le().unwrap().into())
            .to_checksum::<CurrentNetwork>()
            .unwrap()
    }

    /// Ensures the block that the VM builds from `transaction` alone aborts it.
    fn assert_speculation_aborts(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        transaction: &Transaction<CurrentNetwork>,
        rng: &mut TestRng,
    ) {
        let block = test_helpers::sample_next_block(vm, private_key, std::slice::from_ref(transaction), rng).unwrap();
        assert_eq!(block.transactions().len(), 0);
        assert_eq!(block.aborted_transaction_ids(), &vec![transaction.id()]);
    }

    /// Ensures each copy of `transaction` with a root as the other kind is rejected: by the proof check, by the lookup
    /// of the root if the proofs are taken as verified, and by speculation. The execution and the fee of
    /// `transaction` each spend a record.
    fn assert_flipped_root_kinds_are_rejected(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        transaction: &Transaction<CurrentNetwork>,
        rng: &mut TestRng,
    ) {
        let stacks = vm.process().get_stacks(transaction.execution().unwrap().transitions(), true).unwrap();
        for (in_execution, in_fee) in KIND_FLIPS {
            let flipped = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
            assert_ne!(checksum(&flipped), checksum(transaction));
            assert!(!vm.contains_transaction_roots(&flipped).unwrap());
            let Transaction::Execute(_, _, execution, Some(fee)) = &flipped else { panic!("Expected an execution") };
            // The fee is checked first.
            let (side, root) = match in_fee {
                true => ("Fee", fee.inclusion_root()),
                false => ("Execution", execution.inclusion_root()),
            };
            let error = vm.check_transaction(&flipped, None, rng).unwrap_err().to_string();
            assert!(error.contains(&format!("{side} {PROOF_ERROR}")), "{error}");
            let (error, expected) = match (in_fee, root.is_commitments()) {
                (true, true) => {
                    (vm.check_fee(&flipped, None, true), format!("Record commitments root {root} not found"))
                }
                (true, false) => (vm.check_fee(&flipped, None, true), format!("State root {root} not found")),
                (false, true) => (
                    vm.check_execution_internal(execution, &stacks, true),
                    "record commitments root does not exist".to_string(),
                ),
                (false, false) => (
                    vm.check_execution_internal(execution, &stacks, true),
                    "global state root does not exist".to_string(),
                ),
            };
            let error = error.unwrap_err().to_string();
            assert!(error.contains(&expected), "{error}");
            assert_speculation_aborts(vm, private_key, &flipped, rng);
        }
    }

    /// Adds a block to `vm` that creates `count` records of `private_key`, and returns them with their commitments.
    fn mint_records(
        vm: &CurrentVM,
        private_key: &PrivateKey<CurrentNetwork>,
        count: usize,
        rng: &mut TestRng,
    ) -> Vec<(Field<CurrentNetwork>, PlaintextRecord)> {
        let address = Address::try_from(private_key).unwrap();
        let inputs = [
            Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(),
            Value::from_str("1_000_000_000u64").unwrap(),
        ];
        let locator = ("credits.aleo", "transfer_public_to_private");
        let mints = (0..count)
            .map(|_| vm.execute(private_key, locator, inputs.iter(), None, 0, None, rng).unwrap())
            .collect::<Vec<_>>();
        let block = add_block(vm, private_key, &mints, rng);
        let records = records_in(block.transitions(), private_key);
        assert_eq!(records.len(), count);
        records
    }

    /// Returns the records of `records` that hold enough to pay a fee.
    fn fee_records(
        records: Vec<(Field<CurrentNetwork>, PlaintextRecord)>,
    ) -> Vec<(Field<CurrentNetwork>, PlaintextRecord)> {
        let microcredits = Identifier::from_str("microcredits").unwrap();
        let is_funded = |record: &PlaintextRecord| match record.data().get(&microcredits) {
            Some(Entry::Private(Plaintext::Literal(Literal::U64(amount), _))) => **amount >= 1_000_000,
            _ => false,
        };
        records.into_iter().filter(|(_, record)| is_funded(record)).collect()
    }

    /// Runs `VM::check_speculate` for the block after the tip of `vm`, on the contents of `block`, a block from
    /// `test_helpers::sample_next_block`, with `replacement` in place of the accepted execution that has its ID.
    fn check_speculate_with(
        vm: &CurrentVM,
        block: &Block<CurrentNetwork>,
        replacement: &Transaction<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<Vec<FinalizeOperation<CurrentNetwork>>> {
        let transactions = block
            .transactions()
            .iter()
            .map(|confirmed| match confirmed {
                ConfirmedTransaction::AcceptedExecute(index, transaction, finalize)
                    if transaction.id() == replacement.id() =>
                {
                    ConfirmedTransaction::accepted_execute(*index, replacement.clone(), finalize.clone()).unwrap()
                }
                _ => confirmed.clone(),
            })
            .collect::<Transactions<_>>();
        let height = vm.block_store().current_block_height() + 1;
        let timestamp =
            (height >= CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V12).unwrap()).then_some(block.timestamp());
        let state = FinalizeGlobalState::from(u64::from(height), height, timestamp, [0u8; 32], None, None);
        let time_since_last_block = CurrentNetwork::BLOCK_TIME as i64;
        vm.check_speculate(state, time_since_last_block, block.ratifications(), block.solutions(), &transactions, rng)
    }

    /// The error of a transaction that holds a record commitments root before inclusion V2.
    const COMMITMENTS_KIND_ERROR: &str = "a record commitments root is not allowed before inclusion V2";

    /// The error of the proof check of an execution or a fee whose proof is of another inclusion version than its
    /// root selects, or is against another root.
    const PROOF_ERROR: &str = "is invalid - Failed to verify proof";

    /// Ensures a transaction with a record commitments root is rejected, and aborted by speculation, when the block
    /// after the tip is below `V25`: a public transfer and a record spend with a private fee that are valid with
    /// their global state roots, and a record spend proven with inclusion V2, whose execution holds a record
    /// commitments root.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_commitments_root_kind_is_rejected_below_v25() {
        let rng = &mut TestRng::default();
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let records = records_in(records_block.transitions(), &private_key);
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 2, rng);
        assert!(!InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(activation_height() - 2).unwrap());

        let address = Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap();
        let inputs = [address.clone(), Value::from_str("1u64").unwrap()];
        let public_transfer =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng).unwrap();
        let record_spend =
            spend_credits(&vm, &private_key, "transfer_private", &records[0].1, Some(&records[1].1), None, rng)
                .unwrap();
        assert!(record_spend.fee_transition().unwrap().is_fee_private());

        // A record spend proven with inclusion V2, against the current record commitments root. Its execution holds
        // that root. Its fee, which the VM proves for the block after the tip, holds a global state root.
        let tree = current_commitments_tree(&vm);
        let upgrade_leaf_index = Query::upgrade_leaf_index_from_block_store(vm.block_store()).unwrap();
        let query = static_query(&vm, &tree, &[records[2].0], upgrade_leaf_index);
        let v2_spend = execute_with(
            &vm,
            &private_key,
            ("credits.aleo", "transfer_private"),
            vec![Value::Record(records[2].1.clone()), address, Value::from_str("1u64").unwrap()],
            |trace| trace.prepare_v2(&query),
            rng,
        )
        .unwrap();
        assert_eq!(v2_spend.execution().unwrap().inclusion_root(), InclusionRoot::Commitments((*tree.root()).into()));
        assert_eq!(kinds(&v2_spend), [true, false]);
        // The same record spend with that root as a global state root.
        let v2_spend_with_state_root = execution_transaction_with_flipped_root_kind(&v2_spend, true, false);

        let speculate = |transaction: &Transaction<CurrentNetwork>| {
            let height = vm.block_store().current_block_height() + 1;
            let state = test_helpers::sample_finalize_state(height);
            let transactions = vec![transaction.clone()];
            vm.atomic_speculate(state, 0, None, vec![], None.into(), transactions, Default::default()).unwrap()
        };

        for (transaction, is_valid) in
            [(&public_transfer, true), (&record_spend, true), (&v2_spend_with_state_root, false)]
        {
            // With its global state roots, the transaction passes the checks of speculation.
            assert_eq!(kinds(transaction), [false, false]);
            assert_eq!(vm.check_transaction(transaction, None, rng).is_ok(), is_valid);
            let (_, confirmed, aborted, _) = speculate(transaction);
            assert_eq!((confirmed.len(), aborted.len()), (1, 0));

            for (in_execution, in_fee) in KIND_FLIPS {
                let with_kind = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
                assert!(!vm.contains_transaction_roots(&with_kind).unwrap());
                let error = vm.check_transaction(&with_kind, None, rng).unwrap_err().to_string();
                assert!(error.contains(COMMITMENTS_KIND_ERROR), "{error}");
                let (_, confirmed, aborted, _) = speculate(&with_kind);
                assert!(confirmed.is_empty());
                assert_eq!(aborted.len(), 1);
                assert!(aborted[0].1.contains(COMMITMENTS_KIND_ERROR), "{}", aborted[0].1);
            }
        }

        // The next block is below `V25`, and holds the transactions with their global state roots. The same block with
        // a copy in place of its transaction is not valid.
        let transactions = [public_transfer, record_spend];
        let block = test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
        assert_eq!(block.height(), activation_height() - 1);
        assert_eq!(block.transactions().num_accepted(), transactions.len());
        for transaction in &transactions {
            check_speculate_with(&vm, &block, transaction, rng).unwrap();
            for (in_execution, in_fee) in KIND_FLIPS {
                let with_kind = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
                let error = check_speculate_with(&vm, &block, &with_kind, rng).unwrap_err().to_string();
                assert!(error.contains(COMMITMENTS_KIND_ERROR), "{error}");
            }
        }
        add_block(&vm, &private_key, &transactions, rng);
    }

    /// Ensures the VM proves a transaction for a block from `V25` on against the latest record commitments root, and
    /// accepts that root as a record commitments root alone. The copy of the transaction that holds the root as a
    /// global state root, in the execution, in the fee or in both, has the same ID and other bytes, and is rejected:
    /// a global state root selects inclusion V1. Without a record input, a known global state root is accepted as a
    /// global state root alone.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_root_kind_is_canonical_from_v25() {
        let rng = &mut TestRng::default();
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let records = records_in(records_block.transitions(), &private_key);
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);
        assert!(InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(activation_height() - 1).unwrap());

        // A record spend with a public fee, a record spend with a private fee, and a public transfer.
        let transfer = spend_credits(&vm, &private_key, "transfer_private", &records[0].1, None, None, rng).unwrap();
        let transfer_with_private_fee =
            spend_credits(&vm, &private_key, "transfer_private", &records[1].1, Some(&records[2].1), None, rng)
                .unwrap();
        let address = Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap();
        let inputs = [address, Value::from_str("1u64").unwrap()];
        let public_transfer =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng).unwrap();
        let transactions = [transfer, transfer_with_private_fee, public_transfer];
        // Whether the execution and the fee of each transaction spend a record.
        let spends_record = [(true, false), (true, true), (false, false)];

        for (transaction, (execution_spends, fee_spends)) in transactions.iter().zip_eq(spends_record) {
            let Transaction::Execute(_, _, execution, Some(fee)) = transaction else { panic!("Expected an execution") };
            assert_eq!(execution.transitions().any(|t| t.serial_numbers().next().is_some()), execution_spends);
            assert_eq!(fee.is_fee_private(), fee_spends);

            assert_proves_against_current_root(&vm, transaction);
            assert!(vm.contains_transaction_roots(transaction).unwrap());
            vm.check_transaction(transaction, None, rng).unwrap();

            for (in_execution, in_fee) in KIND_FLIPS {
                // The copy is another transmission with the same transaction ID.
                let flipped = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
                assert_ne!(checksum(&flipped), checksum(transaction));
                assert!(!vm.contains_transaction_roots(&flipped).unwrap());
                // The fee is checked first. A global state root selects inclusion V1: its proof check rejects the
                // inclusion V2 proof of a record input, and the lookup of the root rejects a global state root that
                // the ledger does not hold.
                let error = vm.check_transaction(&flipped, None, rng).unwrap_err().to_string();
                let flipped_fee_root = flip_root_kind(fee.inclusion_root());
                let expected = match (in_fee, fee_spends, execution_spends) {
                    (true, true, _) => format!("Fee {PROOF_ERROR}"),
                    (true, false, _) => format!("Fee verification failed - State root {flipped_fee_root} not found"),
                    (false, _, true) => format!("Execution {PROOF_ERROR}"),
                    (false, _, false) => "Execution verification failed - global state root does not exist".to_string(),
                };
                assert!(error.contains(&expected), "{error}");
                assert_speculation_aborts(&vm, &private_key, &flipped, rng);
            }
        }

        // A block that holds the transactions is valid. The same block with a copy in place of its transaction is
        // not.
        let block = test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
        assert_eq!(block.transactions().num_accepted(), transactions.len());
        for transaction in &transactions {
            check_speculate_with(&vm, &block, transaction, rng).unwrap();
            for (in_execution, in_fee) in KIND_FLIPS {
                let flipped = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
                let error = check_speculate_with(&vm, &block, &flipped, rng).unwrap_err().to_string();
                assert!(error.contains("Invalid transaction found in the transactions list"), "{error}");
                assert!(error.contains("verification failed"), "{error}");
            }
        }

        // Without a record input, the latest global state root is accepted as a global state root, and not as a
        // record commitments root.
        let public_transfer = &transactions[2];
        let (anchor, state_root) = (current_anchor(&vm), current_state_root(&vm));
        for (execution_root, fee_root) in [(state_root, anchor), (anchor, state_root)] {
            let with_state_root = with_roots(public_transfer, execution_root, fee_root);
            assert!(vm.contains_transaction_roots(&with_state_root).unwrap());
            vm.check_transaction(&with_state_root, None, rng).unwrap();
            let in_execution = execution_root == state_root;
            let flipped = execution_transaction_with_flipped_root_kind(&with_state_root, in_execution, !in_execution);
            assert!(!vm.contains_transaction_roots(&flipped).unwrap());
            let error = vm.check_transaction(&flipped, None, rng).unwrap_err().to_string();
            assert!(error.contains("verification failed"), "{error}");
        }

        // The first `V25` block accepts the transactions, and keeps the kind of each root.
        let block = add_block(&vm, &private_key, &transactions, rng);
        assert_eq!(block.height(), activation_height());
        let stored = vm.block_store().get_block(&block.hash()).unwrap().unwrap();
        assert_eq!(stored, block);
        for (confirmed, transaction) in stored.transactions().iter().zip_eq(&transactions) {
            assert_eq!(confirmed.transaction(), transaction);
        }

        // After the first `V25` block, a record that it created is spent against the root after that block.
        let new_records = records_in(transactions[0].transitions(), &private_key);
        let new_transfer =
            spend_credits(&vm, &private_key, "transfer_private", &new_records[0].1, None, None, rng).unwrap();
        assert_proves_against_current_root(&vm, &new_transfer);
        for (in_execution, in_fee) in KIND_FLIPS {
            let flipped = execution_transaction_with_flipped_root_kind(&new_transfer, in_execution, in_fee);
            assert!(!vm.contains_transaction_roots(&flipped).unwrap());
            assert!(vm.check_transaction(&flipped, None, rng).is_err());
            assert_speculation_aborts(&vm, &private_key, &flipped, rng);
        }
        let block = add_block(&vm, &private_key, std::slice::from_ref(&new_transfer), rng);
        assert_eq!(block.height(), activation_height() + 1);
    }

    /// Ensures a transaction that spends no record and was proven below `V25` is accepted in the first `V25` block
    /// with its global state root. An unknown root is rejected, and so is its global state root as a record
    /// commitments root.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_state_root_without_record_inputs() {
        let rng = &mut TestRng::default();
        let private_key = test_helpers::sample_genesis_private_key();
        let address = Address::try_from(&private_key).unwrap().to_string();
        let vm = test_helpers::sample_vm_at_height(activation_height() - 2, rng);
        let inputs = [Value::from_str(&address).unwrap(), Value::from_str("1u64").unwrap()];

        // Below `V25`, a public transfer with a public fee carries a global state root.
        let transfer =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng).unwrap();
        let root = transfer.execution().unwrap().inclusion_root();
        assert_eq!(kinds(&transfer), [false, false]);
        assert!(vm.block_store().contains_state_root(&expect_state_root(root)).unwrap());
        assert!(vm.contains_transaction_roots(&transfer).unwrap());
        add_block(&vm, &private_key, &[], rng);

        // For the first `V25` block, the transfer is valid, and the same transfer with an unknown root is not.
        assert_eq!(vm.block_store().current_block_height() + 1, activation_height());
        assert!(vm.contains_transaction_roots(&transfer).unwrap());
        vm.check_transaction(&transfer, None, rng).unwrap();
        let random_root = InclusionRoot::State(Field::<CurrentNetwork>::rand(rng).into());
        for unknown in [with_roots(&transfer, random_root, root), with_roots(&transfer, root, random_root)] {
            assert!(!vm.contains_transaction_roots(&unknown).unwrap());
            assert!(vm.check_transaction(&unknown, None, rng).is_err());
        }
        // The same transfer with its root as a record commitments root is not valid: the root is not an anchor.
        for (in_execution, in_fee) in KIND_FLIPS {
            let flipped = execution_transaction_with_flipped_root_kind(&transfer, in_execution, in_fee);
            assert!(!vm.contains_transaction_roots(&flipped).unwrap());
            let error = vm.check_transaction(&flipped, None, rng).unwrap_err().to_string();
            assert!(error.contains("verification failed"), "{error}");
            assert_speculation_aborts(&vm, &private_key, &flipped, rng);
        }
        let block = add_block(&vm, &private_key, std::slice::from_ref(&transfer), rng);
        assert_eq!(block.height(), activation_height());
        assert_eq!(block.transactions().len(), 1);
    }

    /// Ensures a transaction proven with inclusion V1 for the block before `V25` is valid for the first `V25` block
    /// with its global state root, and a transaction proven with inclusion V2 is rejected below `V25`. From `V25` on,
    /// records created before and after `V25` are spent, two transactions in one block spend records, a private fee
    /// spends a record, and a proof against an older record commitments root is accepted. A record spend proven with
    /// inclusion V2 rejects a global state root, and a record commitments root that no block ends with.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_boundary_and_roots() {
        let rng = &mut TestRng::default();

        // Initialize a VM past V8 with four records created before `V25`, which must be in the record commitments tree.
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let records = records_in(records_block.transitions(), &private_key);
        assert_eq!(records.len(), 4);
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 2, rng);
        assert!(!InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(activation_height() - 2).unwrap());

        // For the block before `V25`, the VM proves inclusion V1, against a global state root.
        let v1_transfer = spend_credits(&vm, &private_key, "transfer_private", &records[0].1, None, None, rng).unwrap();
        let v1_root = expect_state_root(v1_transfer.execution().unwrap().inclusion_root());
        assert!(vm.block_store().contains_state_root(&v1_root).unwrap());
        vm.check_transaction(&v1_transfer, None, rng).unwrap();
        let block_with_v1_transfer =
            test_helpers::sample_next_block(&vm, &private_key, std::slice::from_ref(&v1_transfer), rng).unwrap();
        assert_eq!(block_with_v1_transfer.transactions().num_accepted(), 1);
        check_speculate_with(&vm, &block_with_v1_transfer, &v1_transfer, rng).unwrap();

        // A transaction proven with inclusion V2 is rejected below `V25`, even against the current record commitments root.
        let tree = current_commitments_tree(&vm);
        let upgrade_leaf_index = Query::upgrade_leaf_index_from_block_store(vm.block_store()).unwrap();
        let query = static_query(&vm, &tree, &[records[0].0], upgrade_leaf_index);
        let address = Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap();
        let transfer_inputs = |record: &PlaintextRecord| {
            vec![Value::Record(record.clone()), address.clone(), Value::from_str("1u64").unwrap()]
        };
        let v2_transfer = execute_with(
            &vm,
            &private_key,
            ("credits.aleo", "transfer_private"),
            transfer_inputs(&records[0].1),
            |trace| trace.prepare_v2(&query),
            rng,
        )
        .unwrap();
        let tree_root = CommitmentsRoot::from(*tree.root());
        assert_eq!(v2_transfer.execution().unwrap().inclusion_root(), InclusionRoot::Commitments(tree_root));
        let error = vm.check_transaction(&v2_transfer, None, rng).unwrap_err().to_string();
        assert!(error.contains(COMMITMENTS_KIND_ERROR), "{error}");
        // With its root as a global state root, the inclusion V1 proof check rejects it.
        let error = vm
            .check_transaction(&execution_transaction_with_flipped_root_kind(&v2_transfer, true, false), None, rng)
            .unwrap_err();
        assert!(error.to_string().contains("Execution verification failed"), "{error}");
        assert!(!vm.block_store().contains_commitments_root(&tree_root).unwrap());

        // For the first `V25` block, the transaction proven with inclusion V1 is valid: its global state root selects
        // inclusion V1 for its execution.
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);
        assert!(InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(activation_height() - 1).unwrap());
        assert!(vm.contains_transaction_roots(&v1_transfer).unwrap());
        let execution = v1_transfer.execution().unwrap();
        let stacks = vm.process().get_stacks(execution.transitions(), true).unwrap();
        vm.check_execution_internal(execution, &stacks, false).unwrap();
        // With its global state root as a record commitments root, it is rejected by the inclusion V2 proof check,
        // and by the root check alone if its proof is taken as verified: the root is not an anchor.
        let flipped = execution_transaction_with_flipped_root_kind(&v1_transfer, true, false);
        assert!(!vm.contains_transaction_roots(&flipped).unwrap());
        let flipped_execution = flipped.execution().unwrap();
        let error = vm.check_execution_internal(flipped_execution, &stacks, false).unwrap_err().to_string();
        assert!(error.contains(&format!("Execution {PROOF_ERROR}")), "{error}");
        let error = vm.check_execution_internal(flipped_execution, &stacks, true).unwrap_err().to_string();
        assert!(error.contains("record commitments root does not exist"), "{error}");
        // The cache key of a transaction for a block from `V25` on differs from its key for a block below. The copy
        // has the key of the transaction, because it has its ID, and another checksum.
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(activation_height() - 1).unwrap();
        let cache_key = |transaction, is_inclusion_v2| {
            CurrentVM::create_cache_key_with_stacks(transaction, &stacks, consensus_version, is_inclusion_v2).unwrap()
        };
        let key = cache_key(&v1_transfer, true);
        assert_ne!(key, cache_key(&v1_transfer, false));
        assert_eq!(key, cache_key(&flipped, true));
        assert_ne!(checksum(&flipped), checksum(&v1_transfer));
        // The cache holds the verification of the transaction with its checksum, so the copy is verified in full.
        assert!(vm.partially_verified_transactions().read().peek(&key).is_none());
        vm.check_transaction(&v1_transfer, None, rng).unwrap();
        assert_eq!(vm.partially_verified_transactions().read().peek(&key), Some(&checksum(&v1_transfer)));
        let error = vm.check_transaction(&flipped, None, rng).unwrap_err().to_string();
        assert!(error.contains(&format!("Execution {PROOF_ERROR}")), "{error}");
        assert_eq!(vm.partially_verified_transactions().read().peek(&key), Some(&checksum(&v1_transfer)));
        assert_speculation_aborts(&vm, &private_key, &flipped, rng);
        // A block that accepts the transaction is valid, and the same block with the copy in its place is not.
        let block_with_v1_transfer =
            test_helpers::sample_next_block(&vm, &private_key, std::slice::from_ref(&v1_transfer), rng).unwrap();
        assert_eq!(block_with_v1_transfer.height(), activation_height());
        assert_eq!(block_with_v1_transfer.transactions().num_accepted(), 1);
        check_speculate_with(&vm, &block_with_v1_transfer, &v1_transfer, rng).unwrap();
        let error = check_speculate_with(&vm, &block_with_v1_transfer, &flipped, rng).unwrap_err().to_string();
        assert!(error.contains(&format!("Execution {PROOF_ERROR}")), "{error}");

        // From the block before `V25` on, the VM proves inclusion V2, against the current record commitments root.
        let transfer = spend_credits(&vm, &private_key, "transfer_private", &records[0].1, None, None, rng).unwrap();
        assert_proves_against_current_root(&vm, &transfer);
        vm.check_transaction(&transfer, None, rng).unwrap();
        // A private fee spends a record.
        let transfer_with_private_fee =
            spend_credits(&vm, &private_key, "transfer_private", &records[1].1, Some(&records[2].1), None, rng)
                .unwrap();
        assert!(transfer_with_private_fee.fee_transition().unwrap().is_fee_private());
        assert_proves_against_current_root(&vm, &transfer_with_private_fee);
        vm.check_transaction(&transfer_with_private_fee, None, rng).unwrap();
        // This one is added later, against an older root.
        let later_transfer =
            spend_credits(&vm, &private_key, "transfer_private", &records[3].1, None, None, rng).unwrap();
        let older_root = vm.block_store().current_commitments_root().unwrap();

        // A public transfer and its fee can reference different roots, of different kinds. A side without a record
        // input has no inclusion proof, so it is valid with a known root of either kind.
        let inputs = [address.clone(), Value::from_str("1u64").unwrap()];
        let public_transfer =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng).unwrap();
        let public_with_private_fee = vm
            .execute(
                &private_key,
                ("credits.aleo", "transfer_public"),
                inputs.iter(),
                Some(records[2].1.clone()),
                0,
                None,
                rng,
            )
            .unwrap();
        assert!(public_with_private_fee.fee_transition().unwrap().is_fee_private());
        assert_proves_against_current_root(&vm, &public_transfer);
        vm.check_transaction(&public_transfer, None, rng).unwrap();
        let (state_root, anchor) = (current_state_root(&vm), current_anchor(&vm));
        for mixed in [
            with_roots(&public_transfer, state_root, anchor),
            with_roots(&public_transfer, anchor, state_root),
            with_roots(&transfer, anchor, state_root),
            with_roots(&public_with_private_fee, state_root, anchor),
        ] {
            assert!(vm.contains_transaction_roots(&mixed).unwrap());
            vm.check_transaction(&mixed, None, rng).unwrap();
        }

        // A known global state root is invalid on a side that spends a record with an inclusion V2 proof, even if the
        // other side has a valid anchor: the root selects inclusion V1 for its side.
        for (invalid, side) in [
            (with_roots(&transfer, state_root, anchor), "Execution"),
            (with_roots(&public_with_private_fee, anchor, state_root), "Fee"),
            (with_roots(&transfer_with_private_fee, anchor, state_root), "Fee"),
        ] {
            assert!(vm.contains_transaction_roots(&invalid).unwrap());
            let error = vm.check_transaction(&invalid, None, rng).unwrap_err().to_string();
            assert!(error.contains(&format!("{side} {PROOF_ERROR}")), "{error}");
        }

        // The block of the four records holds more than one record commitment, so a tree that ends before the last of
        // them ends at no block.
        let num_leaves = vm.block_store().get_commitment_count(records_block.height()).unwrap().unwrap();
        let mid_block_tree = commitments_tree(&vm, usize::try_from(num_leaves).unwrap() - 1);
        let query = static_query(&vm, &mid_block_tree, &[records[0].0], upgrade_leaf_index);
        let mid_block_transfer = execute_with(
            &vm,
            &private_key,
            ("credits.aleo", "transfer_private"),
            transfer_inputs(&records[0].1),
            |trace| trace.prepare(&query),
            rng,
        )
        .unwrap();
        assert_eq!(
            mid_block_transfer.execution().unwrap().inclusion_root(),
            InclusionRoot::Commitments((*mid_block_tree.root()).into())
        );
        let error = vm.check_transaction(&mid_block_transfer, None, rng).unwrap_err();
        assert!(error.to_string().contains("record commitments root does not exist"), "{error}");

        // Two transactions that spend records are accepted in the first `V25` block.
        let block = add_block(&vm, &private_key, &[transfer.clone(), transfer_with_private_fee], rng);
        assert_eq!(block.height(), activation_height());
        assert_ne!(vm.block_store().current_commitments_root().unwrap(), older_root);

        // Record-free calls can still use a known state root after the first V25 block.
        let public_transfer =
            vm.execute(&private_key, ("credits.aleo", "transfer_public"), inputs.iter(), None, 0, None, rng).unwrap();
        let public_transfer = with_roots(&public_transfer, state_root, state_root);
        assert!(vm.contains_transaction_roots(&public_transfer).unwrap());
        vm.check_transaction(&public_transfer, None, rng).unwrap();

        // A record created in a `V25` block is spent, and so is a record against the older root.
        let new_records = records_in(transfer.transitions(), &private_key);
        assert_eq!(new_records.len(), 2);
        let new_transfer =
            spend_credits(&vm, &private_key, "transfer_private", &new_records[0].1, None, None, rng).unwrap();
        assert_proves_against_current_root(&vm, &new_transfer);
        assert_eq!(later_transfer.execution().unwrap().inclusion_root(), InclusionRoot::Commitments(older_root));
        add_block(&vm, &private_key, &[new_transfer, later_transfer], rng);
    }

    /// Ensures that from `V25` on, the kind of the root of an execution or of a fee selects its inclusion version: a
    /// global state root selects inclusion V1, and a record commitments root selects inclusion V2. A record spend and
    /// a private fee that are proven with inclusion V1 are valid, with each other and with one that is proven with
    /// inclusion V2: in the first `V25` block and in later blocks, for a record that a `V25` block creates, and
    /// against an older global state root. A block keeps the kind of each root. The copy of a transaction with a
    /// root as the other kind is rejected.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_root_kind_selects_the_inclusion_version() {
        let rng = &mut TestRng::default();
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let mut records = records_in(records_block.transitions(), &private_key);
        records.extend(mint_records(&vm, &private_key, 2, rng));
        assert_eq!(records.len(), 6);

        // For the block before `V25`, the VM proves inclusion V1, for an execution and for a private fee.
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 2, rng);
        let from_below = spend_with_private_fee(&vm, &private_key, &records[0], &records[1], (false, false), rng);
        vm.check_transaction(&from_below, None, rng).unwrap();

        // For the first `V25` block, the VM proves inclusion V2. An execution that is proven with inclusion V1 has a
        // fee that is proven with inclusion V2, and the reverse.
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);
        let height = vm.block_store().current_block_height();
        assert!(InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(height).unwrap());
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(height).unwrap();
        let v1_execution = spend_with_private_fee(&vm, &private_key, &records[2], &records[3], (true, false), rng);
        let v1_fee = spend_with_private_fee(&vm, &private_key, &records[4], &records[5], (false, true), rng);
        let transactions = [from_below, v1_execution, v1_fee];
        let expected_kinds = [[false, false], [false, true], [true, false]];
        for (transaction, expected_kinds) in transactions.iter().zip_eq(expected_kinds) {
            assert_eq!(kinds(transaction), expected_kinds);
            // The kind of each root selects its inclusion version.
            let Transaction::Execute(_, _, execution, Some(fee)) = transaction else { panic!("Expected an execution") };
            let versions = [
                vm.inclusion_version(height, consensus_version, &execution.inclusion_root(), execution.transitions()),
                vm.inclusion_version(height, consensus_version, &fee.inclusion_root(), [fee.transition()]),
            ];
            for (version, is_commitments) in versions.into_iter().zip_eq(expected_kinds) {
                match is_commitments {
                    true => assert!(matches!(version.unwrap(), InclusionVersion::V2 { upgrade_leaf_index: Some(_) })),
                    false => assert_eq!(version.unwrap(), InclusionVersion::V1),
                }
            }
            assert!(vm.contains_transaction_roots(transaction).unwrap());
            vm.check_transaction(transaction, None, rng).unwrap();
            assert_flipped_root_kinds_are_rejected(&vm, &private_key, transaction, rng);
        }

        // The first `V25` block accepts the transactions, and keeps the kind of each root. The same block with a copy
        // in place of its transaction is not valid.
        let block = test_helpers::sample_next_block(&vm, &private_key, &transactions, rng).unwrap();
        assert_eq!(block.height(), activation_height());
        assert_eq!(block.transactions().num_accepted(), transactions.len(), "{:?}", block.aborted_transaction_ids());
        for transaction in &transactions {
            check_speculate_with(&vm, &block, transaction, rng).unwrap();
            for (in_execution, in_fee) in KIND_FLIPS {
                let flipped = execution_transaction_with_flipped_root_kind(transaction, in_execution, in_fee);
                let error = check_speculate_with(&vm, &block, &flipped, rng).unwrap_err().to_string();
                assert!(error.contains(PROOF_ERROR), "{error}");
            }
        }
        vm.add_next_block(&block).unwrap();
        let stored = vm.block_store().get_block(&block.hash()).unwrap().unwrap();
        assert_eq!(stored, block);
        for (confirmed, transaction) in stored.transactions().iter().zip_eq(&transactions) {
            assert_eq!(confirmed.transaction(), transaction);
        }

        // After the first `V25` block, records that it created are spent with inclusion V1 against the latest global
        // state root, in an execution and in a private fee, and with inclusion V2.
        let created = fee_records(records_in(block.transitions(), &private_key));
        assert_eq!(created.len(), 6);
        let v1_spend = spend_with_private_fee(&vm, &private_key, &created[0], &created[1], (true, true), rng);
        let v1_execution = spend_with_private_fee(&vm, &private_key, &created[2], &created[3], (true, false), rng);
        // This one is added later, against older roots.
        let later = spend_with_private_fee(&vm, &private_key, &created[4], &created[5], (false, true), rng);
        let (older_anchor, older_state_root) = (current_anchor(&vm), current_state_root(&vm));
        assert_eq!(kinds(&v1_spend), [false, false]);
        assert_eq!(kinds(&v1_execution), [false, true]);
        assert_flipped_root_kinds_are_rejected(&vm, &private_key, &v1_spend, rng);
        let block = add_block(&vm, &private_key, &[v1_spend, v1_execution], rng);
        assert_eq!(block.height(), activation_height() + 1);

        // A proof of inclusion V1 against an older global state root is valid, as is a proof of inclusion V2 against
        // an older record commitments root.
        assert_ne!((current_anchor(&vm), current_state_root(&vm)), (older_anchor, older_state_root));
        let Transaction::Execute(_, _, execution, Some(fee)) = &later else { panic!("Expected an execution") };
        assert_eq!((execution.inclusion_root(), fee.inclusion_root()), (older_anchor, older_state_root));
        let block = add_block(&vm, &private_key, std::slice::from_ref(&later), rng);
        assert_eq!(block.height(), activation_height() + 2);
    }

    /// Ensures a record is spent once across the inclusion versions. After a `V25` block spends a record with
    /// inclusion V1, a transaction that spends it with inclusion V2 is rejected, and the reverse: the serial number
    /// of a record does not depend on the inclusion version. One block accepts one of two such transactions.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_record_is_spent_once_across_inclusion_versions() {
        let rng = &mut TestRng::default();
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let records = records_in(records_block.transitions(), &private_key);
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);

        // Returns a transaction that spends `record` with inclusion V1, and one that spends it with inclusion V2.
        let address = Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap();
        let spend_with_each = |(commitment, record): &(Field<CurrentNetwork>, PlaintextRecord), rng: &mut TestRng| {
            let inputs = vec![Value::Record(record.clone()), address.clone(), Value::from_str("1u64").unwrap()];
            let query = v1_query(&vm, &[*commitment]);
            let locator = ("credits.aleo", "transfer_private");
            let v1_spend =
                execute_with(&vm, &private_key, locator, inputs, |trace| trace.prepare(&query), rng).unwrap();
            let v2_spend = spend_credits(&vm, &private_key, "transfer_private", record, None, None, rng).unwrap();
            assert!(!v1_spend.execution().unwrap().inclusion_root().is_commitments());
            assert!(v2_spend.execution().unwrap().inclusion_root().is_commitments());
            assert_ne!(v1_spend.id(), v2_spend.id());
            assert_eq!(v1_spend.serial_numbers().collect::<Vec<_>>(), v2_spend.serial_numbers().collect::<Vec<_>>());
            assert_eq!(v1_spend.serial_numbers().count(), 1);
            [v1_spend, v2_spend]
        };
        let assert_spent = |transaction: &Transaction<CurrentNetwork>, rng: &mut TestRng| {
            let error = vm.check_transaction(transaction, None, rng).unwrap_err().to_string();
            assert!(error.contains("already exists in the ledger"), "{error}");
            assert_speculation_aborts(&vm, &private_key, transaction, rng);
        };

        let pairs = [0, 1, 2].map(|index| spend_with_each(&records[index], rng));
        for transaction in pairs.iter().flatten() {
            vm.check_transaction(transaction, None, rng).unwrap();
        }

        // The first `V25` block accepts the first of two transactions that spend one record, and aborts the second:
        // it spends the first record with inclusion V1, and the second record with inclusion V2.
        let [[v1_first, v2_first], [v1_second, v2_second], [v1_third, v2_third]] = &pairs;
        let candidates = [v1_first.clone(), v2_first.clone(), v2_second.clone(), v1_second.clone()];
        let block = test_helpers::sample_next_block(&vm, &private_key, &candidates, rng).unwrap();
        assert_eq!(block.height(), activation_height());
        assert_eq!(block.transactions().num_accepted(), 2);
        assert_eq!(block.aborted_transaction_ids(), &vec![v2_first.id(), v1_second.id()]);
        vm.add_next_block(&block).unwrap();

        // After that block, the other transaction of each pair is rejected, and so is a transaction that is proven
        // against the roots after the block.
        assert_spent(v2_first, rng);
        assert_spent(v1_second, rng);
        for transaction in [0, 1].map(|index| spend_with_each(&records[index], rng)).iter().flatten() {
            assert_spent(transaction, rng);
        }

        // A later block spends the third record with inclusion V1, and then the same holds for it.
        vm.check_transaction(v2_third, None, rng).unwrap();
        let block = add_block(&vm, &private_key, std::slice::from_ref(v1_third), rng);
        assert_eq!(block.height(), activation_height() + 1);
        assert_spent(v2_third, rng);
    }

    /// Ensures that from `V25` on, the VM reads the upgrade leaf index only to verify a record spent by `credits.aleo`
    /// with inclusion V2. With the index unreadable, the fee of a deployment, a public transfer and its public fee, and
    /// an execution of another program are verified with no index. A `credits.aleo` record spend with a record
    /// commitments root fails with an error that names the index, and one with a global state root is verified with
    /// inclusion V1.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_reads_upgrade_leaf_index_only_for_credits_records() {
        let rng = &mut TestRng::default();
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let records = records_in(records_block.transitions(), &private_key);
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);

        // Deploy a program in the first `V25` block.
        let program = Program::<CurrentNetwork>::from_str(
            r"
program inclusion_other.aleo;

constructor:
    assert.eq edition 0u16;

function add_one:
    input r0 as u64.public;
    add r0 1u64 into r1;
    output r1 as u64.public;",
        )
        .unwrap();
        let deployment = vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
        add_block(&vm, &private_key, std::slice::from_ref(&deployment), rng);

        let execute = |locator: (&str, &str), inputs: Vec<Value<CurrentNetwork>>, rng: &mut TestRng| {
            vm.execute(&private_key, locator, inputs.into_iter(), None, 0, None, rng).unwrap()
        };
        let address = Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap();
        let other_execution = execute(("inclusion_other.aleo", "add_one"), vec![Value::from_str("1u64").unwrap()], rng);
        let public_transfer =
            execute(("credits.aleo", "transfer_public"), vec![address, Value::from_str("1u64").unwrap()], rng);
        let record_spend =
            spend_credits(&vm, &private_key, "transfer_private", &records[0].1, None, None, rng).unwrap();
        for transaction in [&other_execution, &public_transfer, &record_spend] {
            vm.check_transaction(transaction, None, rng).unwrap();
        }

        // Select the inclusion version with an upgrade leaf index that cannot be read, and verify with it.
        let height = vm.block_store().current_block_height();
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(height).unwrap();
        let varuna_version = varuna_version_from_consensus(consensus_version);
        let select = |root: InclusionRoot<CurrentNetwork>, transitions: Vec<&Transition<CurrentNetwork>>| {
            CurrentVM::select_inclusion_version(height, consensus_version, &root, transitions, || {
                Err(anyhow!("the index is unreadable in this test").into())
            })
        };
        let verify_fee = |transaction: &Transaction<CurrentNetwork>, id: Field<CurrentNetwork>| {
            let fee = transaction.fee_transition().unwrap();
            assert!(fee.is_fee_public());
            assert!(fee.inclusion_root().is_commitments());
            let inclusion_version = select(fee.inclusion_root(), vec![fee.transition()]).unwrap();
            assert!(matches!(inclusion_version, InclusionVersion::V2 { upgrade_leaf_index: None }));
            vm.process().verify_fee(consensus_version, varuna_version, inclusion_version, &fee, id).unwrap();
        };
        let Transaction::Deploy(_, deployment_id, ..) = &deployment else { panic!("Expected a deployment") };
        verify_fee(&deployment, *deployment_id);
        for transaction in [&other_execution, &public_transfer] {
            let Transaction::Execute(_, execution_id, execution, _) = transaction else {
                panic!("Expected an execution")
            };
            verify_fee(transaction, *execution_id);
            assert!(execution.inclusion_root().is_commitments());
            let inclusion_version = select(execution.inclusion_root(), execution.transitions().collect()).unwrap();
            assert!(matches!(inclusion_version, InclusionVersion::V2 { upgrade_leaf_index: None }));
            let stacks = vm.process().get_stacks(execution.transitions(), true).unwrap();
            Process::verify_execution(consensus_version, varuna_version, inclusion_version, execution, &stacks)
                .unwrap();
        }

        // A record spent by `credits.aleo` with a record commitments root needs the index.
        let execution = record_spend.execution().unwrap();
        assert!(execution.inclusion_root().is_commitments());
        let error = select(execution.inclusion_root(), execution.transitions().collect()).unwrap_err().to_string();
        assert!(error.contains("without the upgrade leaf index"), "{error}");
        assert!(error.contains("the index is unreadable in this test"), "{error}");

        // With a global state root, a record spent by `credits.aleo`, in an execution and in a private fee, selects
        // inclusion V1, which has no index, and is verified.
        let v1_spend = spend_with_private_fee(&vm, &private_key, &records[1], &records[2], (true, true), rng);
        vm.check_transaction(&v1_spend, None, rng).unwrap();
        let Transaction::Execute(_, execution_id, execution, Some(fee)) = &v1_spend else {
            panic!("Expected an execution with a fee")
        };
        assert!(fee.is_fee_private());
        assert_eq!(kinds(&v1_spend), [false, false]);
        let inclusion_version = select(execution.inclusion_root(), execution.transitions().collect()).unwrap();
        assert_eq!(inclusion_version, InclusionVersion::V1);
        let stacks = vm.process().get_stacks(execution.transitions(), true).unwrap();
        Process::verify_execution(consensus_version, varuna_version, inclusion_version, execution, &stacks).unwrap();
        let inclusion_version = select(fee.inclusion_root(), vec![fee.transition()]).unwrap();
        assert_eq!(inclusion_version, InclusionVersion::V1);
        vm.process().verify_fee(consensus_version, varuna_version, inclusion_version, fee, *execution_id).unwrap();
    }

    /// Ensures that from `V25` on, a `credits.aleo` record from a block up to `INCLUSION_UPGRADE_HEIGHT` can be spent by
    /// `credits.aleo/upgrade` and by no other function, and a later one by any function but `credits.aleo/upgrade`,
    /// even with a proof against another upgrade leaf index. The same holds for a proof of inclusion V1 against a
    /// global state root.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_upgrade_rules() {
        let rng = &mut TestRng::default();

        // Initialize the VM on a genesis block whose records `upgrade` accepts, which predate the upgrade height.
        let (mut vm, private_key, genesis) = test_helpers::sample_vm_with_upgradable_records();
        let old_records = records_in(genesis.transitions(), &private_key);
        assert!(old_records.len() >= 2);

        // Create records after the upgrade height.
        let upgrade_height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT().unwrap();
        test_helpers::advance_vm_to_height(&mut vm, private_key, upgrade_height, rng);
        let address = Address::try_from(&private_key).unwrap();
        let inputs =
            [Value::<CurrentNetwork>::from_str(&address.to_string()).unwrap(), Value::from_str("1_000u64").unwrap()];
        let mints = (0..2)
            .map(|_| {
                vm.execute(
                    &private_key,
                    ("credits.aleo", "transfer_public_to_private"),
                    inputs.iter(),
                    None,
                    0,
                    None,
                    rng,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let block = add_block(&vm, &private_key, &mints, rng);
        assert_eq!(block.height(), upgrade_height + 1);
        let new_records = records_in(block.transitions(), &private_key);
        assert_eq!(new_records.len(), 2);

        // The upgrade leaf index separates the records.
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);
        let block_store = vm.block_store();
        let upgrade_leaf_index = Query::upgrade_leaf_index_from_block_store(block_store).unwrap();
        assert_eq!(u64::from(upgrade_leaf_index), block_store.get_commitment_count(upgrade_height).unwrap().unwrap());
        assert_eq!(Query::from(block_store).upgrade_leaf_index().unwrap(), upgrade_leaf_index);
        let leaf_index = |commitment| leaf_index_in(&vm, commitment);
        assert!(old_records.iter().all(|(commitment, _)| leaf_index(commitment) < u64::from(upgrade_leaf_index)));
        assert!(new_records.iter().all(|(commitment, _)| leaf_index(commitment) >= u64::from(upgrade_leaf_index)));
        let tree = current_commitments_tree(&vm);

        // An old record cannot be spent by `transfer_private`. With a lower upgrade leaf index, the proof holds, but the
        // VM verifies it against its own.
        let (commitment, record) = &old_records[0];
        let error = spend_credits(&vm, &private_key, "transfer_private", record, None, None, rng).unwrap_err();
        assert!(error.to_string().contains("does not satisfy the circuit's constraints"), "{error}");
        let query = static_query(&vm, &tree, &[*commitment], 0);
        let transfer = spend_credits(&vm, &private_key, "transfer_private", record, None, Some(&query), rng).unwrap();
        assert_proves_against_current_root(&vm, &transfer);
        assert!(vm.check_transaction(&transfer, None, rng).is_err());
        // It can be upgraded.
        let upgrade = spend_credits(&vm, &private_key, "upgrade", record, None, None, rng).unwrap();
        vm.check_transaction(&upgrade, None, rng).unwrap();

        // A new record cannot be upgraded, even with a proof against a higher upgrade leaf index.
        let (commitment, record) = &new_records[0];
        assert!(spend_credits(&vm, &private_key, "upgrade", record, None, None, rng).is_err());
        let query = static_query(&vm, &tree, &[*commitment], u32::MAX);
        let forged_upgrade = spend_credits(&vm, &private_key, "upgrade", record, None, Some(&query), rng).unwrap();
        assert!(vm.check_transaction(&forged_upgrade, None, rng).is_err());
        // It can be spent by `transfer_private`.
        let transfer = spend_credits(&vm, &private_key, "transfer_private", record, None, None, rng).unwrap();
        vm.check_transaction(&transfer, None, rng).unwrap();

        // With a global state root, inclusion V1 keeps the same rules for the other old record and the other new
        // record.
        let v1_spend =
            |function, (commitment, record): &(Field<CurrentNetwork>, PlaintextRecord), rng: &mut TestRng| {
                let query = v1_query(&vm, &[*commitment]);
                spend_credits(&vm, &private_key, function, record, None, Some(&query), rng)
            };
        assert!(v1_spend("transfer_private", &old_records[1], rng).is_err());
        assert!(v1_spend("upgrade", &new_records[1], rng).is_err());
        let v1_upgrade = v1_spend("upgrade", &old_records[1], rng).unwrap();
        let v1_transfer = v1_spend("transfer_private", &new_records[1], rng).unwrap();
        for transaction in [&v1_upgrade, &v1_transfer] {
            assert!(!transaction.execution().unwrap().inclusion_root().is_commitments());
            vm.check_transaction(transaction, None, rng).unwrap();
        }

        let block = add_block(&vm, &private_key, &[upgrade.clone(), transfer, v1_upgrade, v1_transfer], rng);
        assert_eq!(block.height(), activation_height());

        // The upgraded record is new, so it can be spent by `transfer_private`, and not upgraded again.
        let upgraded = records_in(upgrade.transitions(), &private_key);
        assert_eq!(upgraded.len(), 1);
        assert!(leaf_index_in(&vm, &upgraded[0].0) >= u64::from(upgrade_leaf_index));
        assert!(spend_credits(&vm, &private_key, "upgrade", &upgraded[0].1, None, None, rng).is_err());
        let transfer = spend_credits(&vm, &private_key, "transfer_private", &upgraded[0].1, None, None, rng).unwrap();
        add_block(&vm, &private_key, &[transfer], rng);
    }

    /// Returns the leaf index of `commitment` in the record commitments tree of `vm`.
    fn leaf_index_in(vm: &CurrentVM, commitment: &Field<CurrentNetwork>) -> u64 {
        vm.block_store().find_commitment_leaf_index(commitment).unwrap().unwrap()
    }

    /// Ensures that from `V25` on, an execution spends a record that an earlier transition of it outputs, and records
    /// with a dynamic ID, from the record commitments tree and from the local tree.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_local_and_dynamic_records() {
        let rng = &mut TestRng::default();
        let field = |name: &str| Identifier::<CurrentNetwork>::from_str(name).unwrap().to_field().unwrap();
        let (token, aleo, mint, spend) = (field("inclusion_token"), field("aleo"), field("mint"), field("spend"));
        let token_program = Program::<CurrentNetwork>::from_str(
            r"
program inclusion_token.aleo;

record note:
    owner as address.private;
    amount as u64.private;

constructor:
    assert.eq edition 0u16;

function mint:
    input r0 as u64.private;
    cast self.signer r0 into r1 as note.record;
    output r1 as note.record;

function spend:
    input r0 as note.record;
    add r0.amount 0u64 into r1;
    output r1 as u64.private;",
        )
        .unwrap();
        let caller_program = Program::<CurrentNetwork>::from_str(&format!(
            r"
import inclusion_token.aleo;

program inclusion_caller.aleo;

constructor:
    assert.eq edition 0u16;

function relay:
    input r0 as inclusion_token.aleo/note.record;
    call inclusion_token.aleo/spend r0 into r1;
    call inclusion_token.aleo/mint r1 into r2;
    call inclusion_token.aleo/spend r2 into r3;
    output r3 as u64.private;

function relay_dynamic:
    input r0 as dynamic.record;
    call.dynamic {token} {aleo} {mint} with 5u64 (as u64.private) into r1 (as dynamic.record);
    call.dynamic {token} {aleo} {spend} with r1 (as dynamic.record) into r2 (as u64.private);
    call.dynamic {token} {aleo} {spend} with r0 (as dynamic.record) into r3 (as u64.private);
    add r2 r3 into r4;
    output r4 as u64.private;

function mint_dynamic:
    input r0 as u64.private;
    call.dynamic {token} {aleo} {mint} with r0 (as u64.private) into r1 (as dynamic.record);
    output r1 as dynamic.record;"
        ))
        .unwrap();

        // Deploy the programs and mint notes in the three blocks before `V25`.
        let (mut vm, _) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 4, rng);
        for program in [&token_program, &caller_program] {
            let deployment = vm.deploy(&private_key, program, None, 0, None, rng).unwrap();
            add_block(&vm, &private_key, &[deployment], rng);
        }
        let execute = |vm: &CurrentVM, locator: (&str, &str), inputs: Vec<Value<CurrentNetwork>>, rng: &mut TestRng| {
            vm.execute(&private_key, locator, inputs.into_iter(), None, 0, None, rng).unwrap()
        };
        let mints = (0..2)
            .map(|_| execute(&vm, ("inclusion_token.aleo", "mint"), vec![Value::from_str("1u64").unwrap()], rng))
            .collect::<Vec<_>>();
        let block = add_block(&vm, &private_key, &mints, rng);
        let notes = records_in(block.transitions(), &private_key);
        assert_eq!(notes.len(), 2);
        assert_eq!(block.height(), activation_height() - 1);

        // A static record is spent from the record commitments tree, and its output from the local tree. A record
        // with a dynamic ID is spent from the local tree, and a static record by a dynamic call from the commitments
        // tree. A record with a dynamic ID is created for the next block.
        let relay = execute(&vm, ("inclusion_caller.aleo", "relay"), vec![Value::Record(notes[0].1.clone())], rng);
        let dynamic_input = Value::DynamicRecord(DynamicRecord::from_record(&notes[1].1).unwrap());
        let relay_dynamic = execute(&vm, ("inclusion_caller.aleo", "relay_dynamic"), vec![dynamic_input], rng);
        let mint_dynamic =
            execute(&vm, ("inclusion_caller.aleo", "mint_dynamic"), vec![Value::from_str("7u64").unwrap()], rng);
        for transaction in [&relay, &relay_dynamic] {
            assert_proves_against_current_root(&vm, transaction);
            let num_spends = transaction
                .transitions()
                .flat_map(Transition::inputs)
                .filter(|input| input.serial_number().is_some())
                .count();
            assert_eq!(num_spends, 2);
        }
        let is_dynamic = |output: &Output<CurrentNetwork>| matches!(output, Output::RecordWithDynamicID(..));
        assert!(relay_dynamic.transitions().flat_map(Transition::outputs).any(is_dynamic));
        assert!(mint_dynamic.transitions().flat_map(Transition::outputs).any(is_dynamic));
        let block = add_block(&vm, &private_key, &[relay, relay_dynamic, mint_dynamic.clone()], rng);
        assert_eq!(block.height(), activation_height());

        // The record with a dynamic ID is spent from the record commitments tree.
        let minted = records_in(mint_dynamic.transitions(), &private_key);
        assert_eq!(minted.len(), 1);
        assert!(vm.block_store().find_commitment_leaf_index(&minted[0].0).unwrap().is_some());
        let spend = execute(&vm, ("inclusion_token.aleo", "spend"), vec![Value::Record(minted[0].1.clone())], rng);
        add_block(&vm, &private_key, &[spend], rng);
    }

    /// Ensures that from `V25` on, the fee transaction of a signed public fee is accepted with a record commitments
    /// anchor or a known global state root, each as its own kind of root, and rejected with an unknown root, the zero
    /// root, or a known root as the other kind.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_signed_fee_roots() {
        let rng = &mut TestRng::default();
        let private_key = test_helpers::sample_genesis_private_key();
        let vm = test_helpers::sample_vm_at_height(activation_height(), rng);

        // The default public fee is signed, and carries the current record commitments root.
        let execution_id = Field::rand(rng);
        let authorization = vm.authorize_fee_public(&private_key, 10_000, 0, execution_id, rng).unwrap();
        let fee = vm.execute_fee_authorization(authorization, None, rng).unwrap();
        assert!(fee.signature().is_some());
        let (anchor, state_root) = (current_anchor(&vm), current_state_root(&vm));
        assert_eq!(fee.inclusion_root(), anchor);

        let with_root = |root| Transaction::from_fee(fee_with_root(&fee, root)).unwrap();
        for known in [anchor, state_root] {
            let transaction = with_root(known);
            assert!(vm.contains_transaction_roots(&transaction).unwrap());
            vm.check_transaction(&transaction, Some(execution_id), rng).unwrap();
        }
        // The signature does not cover the root. The root lookup rejects a random root and a known root as the other
        // kind, and the fee verification rejects the zero root.
        let random_root = InclusionRoot::State(Field::<CurrentNetwork>::rand(rng).into());
        let zero_root = InclusionRoot::<CurrentNetwork>::default();
        for unknown in [
            random_root,
            flip_root_kind(random_root),
            flip_root_kind(anchor),
            flip_root_kind(state_root),
            zero_root,
            flip_root_kind(zero_root),
        ] {
            let expected = match (unknown.is_zero(), unknown.is_commitments()) {
                (true, _) => "root must not be zero".to_string(),
                (false, true) => format!("Record commitments root {unknown} not found"),
                (false, false) => format!("State root {unknown} not found"),
            };
            let transaction = with_root(unknown);
            assert!(!vm.contains_transaction_roots(&transaction).unwrap());
            let error = vm.check_transaction(&transaction, Some(execution_id), rng).unwrap_err().to_string();
            assert!(error.contains(&expected), "{unknown:?}: {error}");
        }
    }

    /// Ensures that from `V25` on, a deployment with a private fee, and the fee transaction that confirms it if it is
    /// rejected, are accepted with the root of the proof of the fee: a record commitments anchor for inclusion V2,
    /// and a global state root for inclusion V1. Each is rejected with a root of the other kind.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_private_fee_of_deployment() {
        let rng = &mut TestRng::default();
        let (mut vm, records_block) = test_helpers::sample_vm_past_v8();
        let private_key = test_helpers::sample_genesis_private_key();
        let records = records_in(records_block.transitions(), &private_key);
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 1, rng);

        let program = Program::<CurrentNetwork>::from_str(
            r"
program inclusion_private_fee.aleo;

constructor:
    assert.eq edition 0u16;

function add_one:
    input r0 as u64.public;
    add r0 1u64 into r1;
    output r1 as u64.public;",
        )
        .unwrap();
        let transaction = vm.deploy(&private_key, &program, Some(records[0].1.clone()), 0, None, rng).unwrap();
        let Transaction::Deploy(_, deployment_id, owner, deployment, fee) = &transaction else {
            panic!("Expected a deployment")
        };
        assert!(fee.is_fee_private());
        assert_eq!(fee.inclusion_root(), current_anchor(&vm));
        // Returns the deployment and the fee transaction, with their rejected IDs.
        let with_fee = |fee: &Fee<CurrentNetwork>| {
            [
                (Transaction::from_deployment(*owner, (**deployment).clone(), fee.clone()).unwrap(), None),
                (Transaction::from_fee(fee.clone()).unwrap(), Some(*deployment_id)),
            ]
        };

        // The same deployment with a fee that is proven with inclusion V1, against the latest global state root.
        let base_fee = *fee.base_amount().unwrap();
        let authorization =
            vm.authorize_fee_private(&private_key, records[1].1.clone(), base_fee, 0, *deployment_id, rng).unwrap();
        let v1_fee = vm.execute_fee_authorization(authorization, Some(&v1_query(&vm, &[records[1].0])), rng).unwrap();
        assert!(v1_fee.is_fee_private());
        assert_eq!(v1_fee.inclusion_root(), current_state_root(&vm));

        // Each fee is accepted with its root.
        for fee in [fee, &v1_fee] {
            for (valid, rejected_id) in with_fee(fee) {
                assert!(vm.contains_transaction_roots(&valid).unwrap());
                vm.check_transaction(&valid, rejected_id, rng).unwrap();
            }
        }

        // With a root of the other kind, each fee is rejected by the proof check: with the latest root of that kind,
        // which the ledger holds, and with its own root as the other kind, which the ledger does not hold. If the
        // proof is taken as verified, the lookup of the root alone decides.
        for (fee, known_root) in [(fee, current_state_root(&vm)), (&v1_fee, current_anchor(&vm))] {
            for (root, is_known) in [(known_root, true), (flip_root_kind(fee.inclusion_root()), false)] {
                assert_ne!(root.is_commitments(), fee.inclusion_root().is_commitments());
                for (invalid, rejected_id) in with_fee(&fee_with_root(fee, root)) {
                    assert_eq!(vm.contains_transaction_roots(&invalid).unwrap(), is_known);
                    let error = vm.check_transaction(&invalid, rejected_id, rng).unwrap_err().to_string();
                    assert!(error.contains(&format!("Fee {PROOF_ERROR}")), "{error}");
                    let result = vm.check_fee(&invalid, rejected_id, true);
                    let name = if root.is_commitments() { "Record commitments root" } else { "State root" };
                    match is_known {
                        true => result.unwrap(),
                        false => {
                            let error = result.unwrap_err().to_string();
                            assert!(error.contains(&format!("{name} {root} not found")), "{error}");
                        }
                    }
                }
            }
        }

        // The first `V25` block accepts the deployment with the fee that is proven with inclusion V1.
        let transaction = Transaction::from_deployment(*owner, (**deployment).clone(), v1_fee).unwrap();
        let block = add_block(&vm, &private_key, std::slice::from_ref(&transaction), rng);
        assert_eq!(block.height(), activation_height());
        let stored = vm.block_store().get_block(&block.hash()).unwrap().unwrap();
        assert_eq!(kinds(stored.transactions().iter().next().unwrap().transaction()), [false]);
    }

    /// Ensures that from `V25` on, an execution in which another program calls `credits.aleo/upgrade` is rejected, even
    /// with a valid proof and root. The program makes the call with `call.dynamic`, and its deployment is accepted.
    #[test]
    #[ignore = "slow"]
    fn test_inclusion_v2_rejects_upgrade_by_another_program() {
        let rng = &mut TestRng::default();

        // Initialize the VM on a genesis block whose records `upgrade` accepts, and deploy the caller.
        let (mut vm, private_key, genesis) = test_helpers::sample_vm_with_upgradable_records();
        let record = &records_in(genesis.transitions(), &private_key)[0].1;
        test_helpers::advance_vm_to_height(&mut vm, private_key, activation_height() - 2, rng);
        let program = Program::<CurrentNetwork>::from_str(
            r"
program inclusion_upgrader.aleo;

constructor:
    assert.eq edition 0u16;

function relay:
    input r0 as dynamic.record;
    call.dynamic 'credits' 'aleo' 'upgrade' with r0 (as dynamic.record) into r1 r2 (as dynamic.record dynamic.future);
    async relay r2 into r3;
    output r1 as dynamic.record;
    output r3 as inclusion_upgrader.aleo/relay.future;

finalize relay:
    input r0 as dynamic.future;
    await r0;",
        )
        .unwrap();
        let deployment = vm.deploy(&private_key, &program, None, 0, None, rng).unwrap();
        add_block(&vm, &private_key, &[deployment], rng);

        // The execution proves inclusion V2 of a record that `upgrade` accepts.
        let inputs = [Value::DynamicRecord(DynamicRecord::from_record(record).unwrap())];
        let relay = vm
            .execute(&private_key, ("inclusion_upgrader.aleo", "relay"), inputs.into_iter(), None, 0, None, rng)
            .unwrap();
        assert_proves_against_current_root(&vm, &relay);
        let execution = relay.execution().unwrap();
        let height = vm.block_store().current_block_height();
        let consensus_version = CurrentNetwork::CONSENSUS_VERSION(height).unwrap();
        let varuna_version = varuna_version_from_consensus(consensus_version);
        let inclusion_version = vm
            .inclusion_version(height, consensus_version, &execution.inclusion_root(), execution.transitions())
            .unwrap();
        let stacks = vm.process().get_stacks(execution.transitions(), true).unwrap();
        Process::verify_execution(consensus_version, varuna_version, inclusion_version, execution, &stacks).unwrap();
        assert!(vm.contains_transaction_roots(&relay).unwrap());
        // It is rejected, because `upgrade` is not its only transition.
        let error = vm.check_transaction(&relay, None, rng).unwrap_err().to_string();
        assert!(error.contains("`credits.aleo/upgrade` cannot be called by another program"), "{error}");
    }
}
