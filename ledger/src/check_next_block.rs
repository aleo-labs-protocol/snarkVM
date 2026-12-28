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

use crate::{narwhal::BatchHeader, puzzle::SolutionID};

use anyhow::{Context, bail};

use snarkvm_synthesizer_error::VmCheckBlockContentError;

/// Wrapper for a block that has a valid subDAG, but where the block header,
/// solutions, and transmissions have not been verified yet.
///
/// This type is created by `Ledger::check_block_subdag` and consumed by `Ledger::check_block_content`.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingBlock<N: Network>(Block<N>);

impl<N: Network> Deref for PendingBlock<N> {
    type Target = Block<N>;

    fn deref(&self) -> &Block<N> {
        &self.0
    }
}

impl<N: Network> Debug for PendingBlock<N> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "PendingBlock {{ height: {}, hash: {} }}", self.height(), self.hash())
    }
}

/// Error returned by [`Ledger::check_block_subdag`] and `Ledger::check_block_subdag_inner`.
///
/// This allows parsing for begning errors, such as the block already existing in the ledger.
#[derive(thiserror::Error, Debug)]
pub enum CheckBlockError<N: Network> {
    #[error("Block with hash {hash} already exists in the ledger")]
    BlockAlreadyExists { hash: N::BlockHash },
    #[error("Block has invalid height. Expected {expected}, but got {actual}")]
    InvalidHeight { expected: u32, actual: u32 },
    #[error("Block has invalid round. Was {new}, but must be greater than previous round ({previous})")]
    InvalidRound { new: u64, previous: u64 },
    #[error("Block has invalid hash")]
    InvalidHash,
    /// An error related to the given prefix of pending blocks.
    #[error("The prefix has an error at index {index} - {error:?}")]
    InvalidPrefix { index: usize, error: Box<CheckBlockError<N>> },
    #[error("The block contains solution '{solution_id}', but it already exists in the ledger")]
    SolutionAlreadyExists { solution_id: SolutionID<N> },
    #[error("Block {height} contains solutions, but the prover puzzle is retired from {}", ConsensusVersion::V25)]
    SolutionsAfterPuzzleRetirement { height: u32 },
    #[error("Failed to speculate over unconfirmed transactions - {inner}")]
    SpeculationFailed { inner: anyhow::Error },
    #[error("Failed to verify block - {inner}")]
    VerificationFailed { inner: anyhow::Error },
    #[error("Prover '{prover_address}' has reached their solution limit for the current epoch")]
    SolutionLimitReached { prover_address: Address<N> },
    #[error("The previous block should contain solution '{solution_id}', but it does not exist in the ledger")]
    PreviousSolutionNotFound { solution_id: SolutionID<N> },
    #[error("The previous block should contain solution '{transaction_id}', but it does not exist in the ledger")]
    PreviousTransactionNotFound { transaction_id: N::TransactionID },
    /// The signers and author of a certificate in the subdag do not reach the quorum threshold of the committee
    /// lookback for its round, which this node read without error.
    #[error("Certificate '{certificate_id}' for round {round} does not meet quorum requirements")]
    SubdagQuorumNotMet { certificate_id: Field<N>, round: u64 },
    #[error("The next block must be a quorum block")]
    NotQuorumBlock,
    /// The block passed speculation and [`Block::verify`], but its timestamp is later than `current_timestamp`,
    /// the clock of this node. The checks after [`Block::verify`] did not run.
    #[error("Timestamp is in the future (found '{timestamp}', expected before '{current_timestamp}')")]
    TimestampInFuture { timestamp: i64, current_timestamp: i64 },
    /// This node cannot check or build the block at `height`, because the record commitments tree of its block
    /// store stays behind. The error is not a verdict on a block.
    #[error("This node cannot compute the commitments root of block {height}")]
    CommitmentsTreeUnavailable {
        height: u32,
        #[source]
        cause: CommitmentsBuildError,
    },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Why the record commitments tree of the block store stays behind.
#[derive(thiserror::Error, Debug)]
pub enum CommitmentsBuildError {
    /// The thread that builds the tree ended with `error`, or failed to start. The ledger starts no other thread.
    #[error("The build of the record commitments tree failed: {error}")]
    Failed { error: String },
    /// [`Ledger::stop_commitments_build`] ended the thread before the tree was ready. The ledger starts no
    /// other thread, and the next load resumes the build.
    #[error("The build of the record commitments tree was stopped")]
    Stopped,
    /// No thread of this ledger builds the tree, and the block store fails to read the tree with `error`.
    /// A secondary instance is in this state until it is reopened after its primary has built the tree.
    #[error(transparent)]
    NotRunning { error: anyhow::Error },
}

impl<N: Network> CheckBlockError<N> {
    /// Returns the error as an `anyhow::Error`. [`Self::CommitmentsTreeUnavailable`] keeps its type, so that
    /// `downcast_ref::<CheckBlockError<N>>()` returns it. `Other` gives its inner error, and every other variant
    /// its `Debug` text.
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Other(err) => err,
            Self::CommitmentsTreeUnavailable { .. } => anyhow::Error::new(self),
            _ => anyhow::anyhow!("{self:?}"),
        }
    }

    /// Returns `true` if the error shows that the block is invalid on the chain of this ledger.
    ///
    /// A `true` error comes only from a comparison of the block with ledger state that this node read without error.
    /// It does not depend on the clock of this node or on the outcome of a failed read.
    /// The ledger state is this node's own: an honest peer on another fork, or with another
    /// `dev-committee-override`, can send a block that gives `true`.
    ///
    /// `false` does not mean that the block is valid.
    pub fn is_block_fault(&self) -> bool {
        match self {
            Self::SubdagQuorumNotMet { .. } | Self::NotQuorumBlock => true,
            Self::BlockAlreadyExists { .. }
            | Self::InvalidHeight { .. }
            | Self::InvalidRound { .. }
            | Self::InvalidHash
            | Self::InvalidPrefix { .. }
            | Self::SolutionAlreadyExists { .. }
            | Self::SolutionsAfterPuzzleRetirement { .. }
            | Self::SpeculationFailed { .. }
            | Self::VerificationFailed { .. }
            | Self::SolutionLimitReached { .. }
            | Self::PreviousSolutionNotFound { .. }
            | Self::PreviousTransactionNotFound { .. }
            | Self::TimestampInFuture { .. }
            | Self::CommitmentsTreeUnavailable { .. }
            | Self::Other(_) => false,
        }
    }
}

impl<N: Network, C: ConsensusStorage<N>> Ledger<N, C> {
    /// Checks that the subDAG in a given block is valid, but does not fully verify the block.
    ///
    /// # Arguments
    /// * `block` - The block to check.
    /// * `prefix` - A sequence of blocks between the block to check and the current height of the ledger.
    ///
    /// # Returns
    /// * On success, a [`PendingBlock`] representing the block that was checked. Once the prefix of this block has been fully added to the ledger,
    ///   the [`PendingBlock`] can then be passed to [`Self::check_block_content`] to fully verify it.
    /// * On failure, a [`CheckBlockError`] describing the reason the block was rejected.
    ///
    /// # Notes
    /// * This does *not* check that the header of the block is correct or execute/verify any of the transmissions contained within it.
    /// * In most cases, you want to use [`Self::check_next_block`] instead to perform a full verification.
    /// * This will reject any blocks with a height <= the current height and any blocks with a height >= the current height + GC.
    ///   For the former, a valid block already exists and,for the latter, the comittee is still unknown.
    /// * This function holds `advance_lock` for reading, so the ledger does not advance during its execution.
    ///   However there are no ordering guarantees *between* multiple invocations of this function, [`Self::check_block_content`] and [`Self::advance_to_next_block`].
    pub fn check_block_subdag(
        &self,
        block: Block<N>,
        prefix: &[PendingBlock<N>],
    ) -> Result<PendingBlock<N>, CheckBlockError<N>> {
        self.check_block_subdag_inner(&block, prefix)?;
        Ok(PendingBlock(block))
    }

    fn check_block_subdag_inner(&self, block: &Block<N>, prefix: &[PendingBlock<N>]) -> Result<(), CheckBlockError<N>> {
        // Hold this lock for the whole check, so that the ledger does not advance during it.
        let _advance_guard = self.advance_lock.read();
        // Note: The latest block in the ledger is not necessarily the direct predecessor of `block`.
        // If `prefix` is non-empty the direct predecessor is the last entry in the prefix.
        let latest_block = self.latest_block_snapshot();

        // First check that the heights and hashes of the pending block sequence and of the new block are correct.
        // The hash checks should be redundant, but we perform them out of extra caution.
        let mut expected_height = latest_block.height() + 1;
        for (index, prefix_block) in prefix.iter().enumerate() {
            if prefix_block.height() != expected_height {
                return Err(CheckBlockError::InvalidPrefix {
                    index,
                    error: Box::new(CheckBlockError::InvalidHeight {
                        expected: expected_height,
                        actual: prefix_block.height(),
                    }),
                });
            }

            if self.contains_block_hash(&prefix_block.hash())? {
                return Err(CheckBlockError::InvalidPrefix {
                    index,
                    error: Box::new(CheckBlockError::BlockAlreadyExists { hash: prefix_block.hash() }),
                });
            }

            expected_height += 1;
        }

        if self.contains_block_hash(&block.hash())? {
            return Err(CheckBlockError::BlockAlreadyExists { hash: block.hash() });
        }

        if block.height() != expected_height {
            return Err(CheckBlockError::InvalidHeight { expected: expected_height, actual: block.height() });
        }

        // Every block after genesis must be a quorum block.
        if !block.authority().is_quorum() {
            return Err(CheckBlockError::NotQuorumBlock);
        }

        // Ensure the certificates in the block subdag have met quorum requirements.
        self.check_block_subdag_quorum(block)?;

        // Check subDAG atomicity against the latest block in the prefix.
        // Only if the prefix is empty, check against the latest block in the ledger.
        let predecessor = prefix.last().map_or(&*latest_block, |b| &**b);
        self.check_block_subdag_atomicity(block, predecessor)?;

        // Ensure that all leaves of the subdag point to valid batches in other subdags/blocks.
        self.check_block_subdag_leaves(block, prefix)?;

        Ok(())
    }

    /// Checks the given block is a valid next block with regard to the current state/height of the Ledger.
    ///
    /// The subDAG check and the content check each hold `advance_lock` for reading.
    /// If the ledger advances between them, the content check rejects the block.
    ///
    /// From `ConsensusVersion::V25` on, the content check waits until the record commitments tree of
    /// the block store is ready, and fails if the tree stays behind. That failure says nothing about the block.
    /// It is a [`CheckBlockError::CommitmentsTreeUnavailable`], which `downcast_ref` returns from the error.
    /// The check does not wait for a block that is not at the next height, or that its checks of the height,
    /// the round, the solutions and the presence of the commitments root reject: that block gets their error.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    pub fn check_next_block<R: CryptoRng + Rng>(&self, block: &Block<N>, rng: &mut R) -> Result<()> {
        self.check_block_subdag_inner(block, &[]).map_err(|err| err.into_anyhow())?;
        self.check_block_content_inner(block, rng).map_err(|err| err.into_anyhow())?;

        Ok(())
    }

    /// Takes a pending block and performs the remaining checks to full verify it.
    ///
    /// # Arguments
    /// This takes a [`PendingBlock`] as input, which is the output of a successful call to [`Self::check_block_subdag`].
    /// The latter already verified the block's DAG and certificate signatures.
    ///
    /// # Return Value
    /// This returns a [`Block`] on success representing the fully verified block.
    ///
    /// # Notes
    /// - This check can only succeed for pending blocks that are a direct successor of the latest block in the ledger.
    /// - This function holds `advance_lock` for reading, so the ledger does not advance during its execution.
    /// - From `ConsensusVersion::V25` on, this function waits until the record commitments tree of the block
    ///   store is ready, and fails with [`CheckBlockError::CommitmentsTreeUnavailable`] if the tree stays behind.
    ///   That failure says nothing about the block. It does not wait for a block that is not at the next height,
    ///   or that its checks of the height, the round, the solutions and the presence of the commitments root
    ///   reject: that block gets their error.
    /// - Even though this function may return `Ok(block)`, advancing the ledger to this block may still fail, if there was an update to the ledger
    ///   *between* calling `check_block_content` and `advance_to_next_block`.
    ///   If your implementation requires atomicity across these two steps, you need to implement your own locking mechanism.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    pub fn check_block_content<R: CryptoRng + Rng>(
        &self,
        block: PendingBlock<N>,
        rng: &mut R,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        self.check_block_content_inner(&block.0, rng)?;
        Ok(block.0)
    }

    /// # Panics
    /// This function panics if called from an async context.
    fn check_block_content_inner<R: CryptoRng + Rng>(
        &self,
        block: &Block<N>,
        rng: &mut R,
    ) -> Result<(), CheckBlockError<N>> {
        // The lock below waits for the record commitments tree, and fails if the tree stays behind. Until the
        // ledger has seen the tree ready, the checks that need no tree run first, so that a block they reject
        // gets their error.
        if !self.commitments_build.signal.ready.load(SeqCst) {
            let _advance_guard = self.advance_lock.read();
            self.check_block_content_without_tree(block, &self.latest_block_snapshot())?;
        }

        // Hold this lock for the whole check, so that the ledger does not advance during it.
        let _advance_guard = self.lock_advance_for_next_block(Some(block.height()), || self.advance_lock.read())?;
        let LatestBlock { block: latest_block, epoch_hash: latest_epoch_hash, .. } = self.latest_snapshot();
        let latest_block_timestamp = latest_block.timestamp();

        self.check_block_content_without_tree(block, &latest_block)?;

        // Retrieve the committee lookback.
        let committee_lookback = self
            .get_committee_lookback_for_round(block.round())?
            .ok_or(anyhow!("Failed to fetch committee lookback for round {}", block.round()))?;

        // Retrieve the previous committee lookback.
        let previous_committee_lookback = {
            // Calculate the penultimate round, which is the round before the anchor round.
            let penultimate_round = block.round().saturating_sub(1);
            // Output the committee lookback for the penultimate round.
            self.get_committee_lookback_for_round(penultimate_round)?
                .ok_or(anyhow!("Failed to fetch committee lookback for round {penultimate_round}"))?
        };

        // Determine the commitments root that the block header must contain.
        let expected_commitments_root = self.next_commitments_root(block.height(), block.transactions())?;
        // Reject a header with another commitments root before speculating on the block. `Header::verify` repeats
        // this check for callers that do not go through the ledger.
        Self::check_commitments_root(block, expected_commitments_root)
            .map_err(|inner| CheckBlockError::VerificationFailed { inner })?;

        let current_timestamp = OffsetDateTime::now_utc().unix_timestamp();
        // `Block::verify` uses its current timestamp only to reject a block from the future. `i64::MAX` turns that
        // check off, and the comparison with `current_timestamp` below makes it.
        let (expected_existing_solution_ids, expected_existing_transaction_ids) =
            match self.vm.check_block_content_inner(
                block,
                &latest_block,
                latest_block_timestamp,
                self.latest_state_root(),
                expected_commitments_root,
                &previous_committee_lookback,
                &committee_lookback,
                self.puzzle(),
                latest_epoch_hash,
                i64::MAX,
                rng,
            ) {
                Ok(ids) => ids,
                Err(VmCheckBlockContentError::Speculation(inner)) => {
                    return Err(CheckBlockError::SpeculationFailed { inner });
                }
                Err(VmCheckBlockContentError::Verification(inner)) => {
                    return Err(CheckBlockError::VerificationFailed { inner });
                }
            };

        if block.timestamp() > current_timestamp {
            return Err(CheckBlockError::TimestampInFuture { timestamp: block.timestamp(), current_timestamp });
        }

        // Ensure that the provers are within their stake bounds.
        if let Some(solutions) = block.solutions().deref() {
            let mut accepted_solutions: IndexMap<Address<N>, u64> = IndexMap::new();
            for solution in solutions.values() {
                let prover_address = solution.address();
                let num_accepted_solutions = *accepted_solutions.get(&prover_address).unwrap_or(&0);
                // Check if the prover has reached their solution limit.
                if self.is_solution_limit_reached_at_timestamp(
                    &prover_address,
                    num_accepted_solutions,
                    latest_block_timestamp,
                ) {
                    return Err(CheckBlockError::SolutionLimitReached { prover_address });
                }
                // Track the already accepted solutions.
                *accepted_solutions.entry(prover_address).or_insert(0) += 1;
            }
        }

        // Ensure that each existing solution ID from the block exists in the ledger.
        for existing_solution_id in expected_existing_solution_ids {
            if !self.contains_solution_id(&existing_solution_id)? {
                return Err(CheckBlockError::PreviousSolutionNotFound { solution_id: existing_solution_id });
            }
        }

        // Ensure that each existing transaction ID from the block exists in the ledger.
        for existing_transaction_id in expected_existing_transaction_ids {
            if !self.contains_transaction_id(&existing_transaction_id)? {
                return Err(CheckBlockError::PreviousTransactionNotFound { transaction_id: existing_transaction_id });
            }
        }

        Ok(())
    }

    /// Runs the checks of the content of `block` against `latest_block` that need neither the record
    /// commitments tree nor the VM. The caller holds `advance_lock`.
    fn check_block_content_without_tree(
        &self,
        block: &Block<N>,
        latest_block: &Block<N>,
    ) -> Result<(), CheckBlockError<N>> {
        // Ensure, again, that the ledger has not advanced yet. This prevents cryptic errors form appearing during the block check.
        if block.height() != latest_block.height() + 1 {
            return Err(CheckBlockError::InvalidHeight { expected: latest_block.height() + 1, actual: block.height() });
        }

        // Also ensure the round is valid, otherwise speculation on transactions will fail with a cryptic error.
        if block.round() <= latest_block.round() {
            return Err(CheckBlockError::InvalidRound { new: block.round(), previous: latest_block.round() });
        }

        // From V25, the prover puzzle is retired, so reject a block with solutions before speculating on it.
        // `Block::verify` repeats this check for callers that do not go through the ledger.
        if N::CONSENSUS_VERSION(block.height())? >= ConsensusVersion::V25 && block.solutions().is_some() {
            return Err(CheckBlockError::SolutionsAfterPuzzleRetirement { height: block.height() });
        }

        // Reject a header with a commitments root below V25, or without one from V25 on, before speculating on the
        // block. `Header::verify` repeats this check for callers that do not go through the ledger.
        Self::check_commitments_root_presence(block)?;

        // Ensure the solutions do not already exist.
        for solution_id in block.solutions().solution_ids() {
            if self.contains_solution_id(solution_id)? {
                return Err(CheckBlockError::SolutionAlreadyExists { solution_id: *solution_id });
            }
        }

        Ok(())
    }

    /// Check that leaves in the subdag point to batches in other blocks that are valid.
    ///
    //
    /// # Arguments
    /// * `block` - The block to check.
    /// * `prefix` - A sequence of [`PendingBlock`]s between the block to check and the current height of the ledger.
    ///
    /// # Notes
    /// This only checks that leaves point to valid batch in the previous round, and *not* hat the batches are signed correctly
    /// or that the edges are valid, as those checks already happened when the node received the batch.
    fn check_block_subdag_leaves(&self, block: &Block<N>, prefix: &[PendingBlock<N>]) -> Result<()> {
        // Check if the block has a subdag.
        let Authority::Quorum(subdag) = block.authority() else {
            return Ok(());
        };

        let previous_certs: HashSet<_> = prefix
            .iter()
            .filter_map(|block| match block.authority() {
                Authority::Quorum(subdag) => Some(subdag.certificate_ids()),
                Authority::Beacon(_) => None,
            })
            .flatten()
            .collect();

        // Store the IDs of all certificates in this subDAG.
        // This allows determining which edges point to other subDAGs/blocks.
        let subdag_certs: HashSet<_> = subdag.certificate_ids().collect();

        // Generate a set of all external certificates this subDAG references.
        // If multiple certificates reference the same external certificate, the id and round number will be
        // identical and the set will contain only one entry for the external certificate.
        let leaf_edges: HashSet<_> = subdag
            .certificates()
            .flat_map(|cert| cert.previous_certificate_ids().iter().map(|prev_id| (cert.round() - 1, prev_id)))
            .filter(|(_, prev_id)| !subdag_certs.contains(prev_id))
            .collect();

        cfg_iter!(leaf_edges).try_for_each(|(prev_round, prev_id)| {
            if prev_round + (BatchHeader::<N>::MAX_GC_ROUNDS as u64) - 1 <= block.round() {
                // If the previous round is at the end of GC, we cannot (and do not need to) verify the next batch.
                // For this leaf we are at the maximum length of the DAG, so any following batches are not allowed
                // to be part of the block and, thus, a malicious actor cannot remove them.
                return Ok::<(), Error>(());
            }

            // Ensure that the certificate is associated with a previous block.
            if !previous_certs.contains(prev_id) && !self.vm.block_store().contains_block_for_certificate(prev_id)? {
                bail!(
                    "Batch(es) in the block point(s) to a certificate {prev_id} in round {prev_round} that is not associated with a previous block"
                )
            }

            Ok(())
        })
    }

    /// Verifies a certificate against the local genesis and its historical committee.
    pub fn verify_batch_certificate(&self, certificate: &BatchCertificate<N>) -> Result<()> {
        let round = certificate.round();
        let committee_lookback = self
            .get_committee_lookback_for_round(round)?
            .ok_or_else(|| anyhow!("No committee lookback for round {round}"))?;
        Ok(Self::check_certificate_committee(certificate, &committee_lookback, self.genesis_block.hash())?)
    }

    fn check_certificate_committee(
        certificate: &BatchCertificate<N>,
        committee: &Committee<N>,
        genesis: N::BlockHash,
    ) -> Result<(), CheckBlockError<N>> {
        let participants = Self::certificate_participants(certificate, committee)?;
        Self::check_certificate_quorum(certificate, committee, &participants)?;
        Ok(certificate.verify_signatures(genesis)?)
    }

    /// Returns the author and the signers of a certificate, each a distinct member of `committee`.
    fn certificate_participants(
        certificate: &BatchCertificate<N>,
        committee: &Committee<N>,
    ) -> Result<HashSet<console::account::Identity<N>>> {
        let round = certificate.round();
        ensure!(
            certificate.committee_id() == committee.id(),
            "Certificate '{}' does not name the historical committee for round {round}",
            certificate.id(),
        );
        let mut participants = HashSet::with_capacity(certificate.signers().len() + 1);
        for identity in std::iter::once(certificate.author_identity()).chain(certificate.signer_identities()) {
            ensure!(
                committee.is_committee_member(identity),
                "Certificate '{}' includes an ineligible validator in round {round}",
                certificate.id(),
            );
            ensure!(
                participants.insert(identity),
                "Certificate '{}' includes a duplicate validator in round {round}",
                certificate.id(),
            );
        }
        Ok(participants)
    }

    fn check_certificate_quorum(
        certificate: &BatchCertificate<N>,
        committee: &Committee<N>,
        participants: &HashSet<console::account::Identity<N>>,
    ) -> Result<(), CheckBlockError<N>> {
        match committee.is_quorum_threshold_reached(participants) {
            true => Ok(()),
            false => Err(CheckBlockError::SubdagQuorumNotMet {
                certificate_id: certificate.id(),
                round: certificate.round(),
            }),
        }
    }

    /// Check that the certificates in the block subdag have met quorum requirements.
    ///
    /// Called by [`Self::check_block_subdag`]
    fn check_block_subdag_quorum(&self, block: &Block<N>) -> Result<(), CheckBlockError<N>> {
        let Authority::Quorum(subdag) = block.authority() else {
            return Ok(());
        };
        subdag.check_typed_certificate_structure()?;

        let genesis = self.genesis_block.hash();
        cfg_iter!(subdag).try_for_each(|(round, certificates)| -> Result<(), CheckBlockError<N>> {
            let committee_lookback = self
                .get_committee_lookback_for_round(*round)
                .with_context(|| format!("Failed to get committee lookback for round {round}"))?
                .ok_or_else(|| anyhow!("No committee lookback for round {round}"))?;
            let uses_typed_committee = committee_lookback.has_short_identity_members();
            if uses_typed_committee {
                let mut authors = HashSet::with_capacity(certificates.len());
                for certificate in certificates {
                    if certificate.round() != *round {
                        let id = certificate.id();
                        return Err(anyhow!("Certificate '{id}' has an incorrect round (expected {round})").into());
                    }
                    if !authors.insert(certificate.author()) {
                        return Err(anyhow!("Duplicate batch author in subdag round {round}").into());
                    }
                }
            }

            cfg_iter!(certificates).try_for_each(|certificate| -> Result<(), CheckBlockError<N>> {
                if uses_typed_committee || certificate.genesis_hash().is_some() {
                    if !N::identities_active(block.height()) {
                        return Err(anyhow!("Typed certificates are not active at this height").into());
                    }
                    Self::check_certificate_committee(certificate, &committee_lookback, genesis)
                } else {
                    // The legacy check uses only the signers' combined stake.
                    let mut signers: HashSet<_> = certificate.signers().iter().copied().collect();
                    signers.insert(certificate.author());
                    Self::check_certificate_quorum(certificate, &committee_lookback, &signers)
                }
            })
        })
    }

    /// Checks that the block subdag can not be split into multiple valid subdags.
    ///
    /// Called by [`Self::check_block_subdag`]
    fn check_block_subdag_atomicity(&self, block: &Block<N>, latest_block: &Block<N>) -> Result<()> {
        let latest_round = latest_block.round();

        // Returns `true` if there is a path from the previous certificate to the current certificate.
        fn is_linked<N: Network>(
            subdag: &Subdag<N>,
            previous_certificate: &BatchCertificate<N>,
            current_certificate: &BatchCertificate<N>,
        ) -> Result<bool> {
            // Initialize the list containing the traversal.
            let mut traversal = vec![current_certificate];
            // Iterate over the rounds from the current certificate to the previous certificate.
            for round in (previous_certificate.round()..current_certificate.round()).rev() {
                // Retrieve all of the certificates for this past round.
                let certificates = subdag.get(&round).ok_or(anyhow!("No certificates found for round {round}"))?;
                // Filter the certificates to only include those that are in the traversal.
                traversal = certificates
                    .into_iter()
                    .filter(|p| traversal.iter().any(|c| c.previous_certificate_ids().contains(&p.id())))
                    .collect();
            }
            Ok(traversal.contains(&previous_certificate))
        }

        // Check if the block has a subdag.
        let subdag = match block.authority() {
            Authority::Quorum(subdag) => subdag,
            _ => return Ok(()),
        };

        // Iterate over the rounds to find possible leader certificates.
        for round in (latest_round.saturating_add(2)..=subdag.anchor_round().saturating_sub(2)).rev().step_by(2) {
            // Retrieve the previous committee lookback.
            let previous_committee_lookback = self
                .get_committee_lookback_for_round(round)?
                .ok_or_else(|| anyhow!("No committee lookback found for round {round}"))?;

            // Compute the leader for the commit round.
            let computed_leader = previous_committee_lookback
                .get_leader(round)
                .with_context(|| format!("Failed to compute leader for round {round}"))?;

            // Retrieve the previous leader certificates.
            let previous_certificate = match subdag.get(&round).and_then(|certificates| {
                certificates.iter().find(|certificate| certificate.author() == computed_leader)
            }) {
                Some(cert) => cert,
                None => continue,
            };

            // Determine if there is a path between the previous certificate and the subdag's leader certificate.
            if is_linked(subdag, previous_certificate, subdag.leader_certificate())? {
                bail!(
                    "The previous certificate should not be linked to the current certificate in block {}",
                    block.height()
                );
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{
        account::{MlDsa65SigningKey, P521SigningKey, ValidatorSigningKey},
        network::TestnetV0,
    };
    use indexmap::IndexSet;
    use snarkvm_ledger_committee::MIN_VALIDATOR_STAKE;
    use snarkvm_ledger_store::helpers::memory::ConsensusMemory;

    type N = TestnetV0;
    type TestLedger = Ledger<N, ConsensusMemory<N>>;

    #[test]
    fn test_typed_certificate_requires_historical_roster_origin_and_quorum() -> Result<()> {
        let rng = &mut TestRng::fixed(36);
        let mut scalar = [0u8; 66];
        scalar[65] = 99;
        let keys = [
            ValidatorSigningKey::<N>::P521(
                Box::new(P521SigningKey::from_slice(&scalar)?),
                console::account::ReceiveHash::from_digest([13; 64]),
            ),
            ValidatorSigningKey::MlDsa65(
                Box::new(MlDsa65SigningKey::from_seed(&[100; 32])),
                console::account::ReceiveHash::from_digest([13; 64]),
            ),
            ValidatorSigningKey::Legacy(PrivateKey::try_from(Field::from_u64(101))?),
            ValidatorSigningKey::Legacy(PrivateKey::try_from(Field::from_u64(102))?),
        ];
        let mut members = IndexMap::new();
        for key in &keys {
            members.insert(key.identity()?, (MIN_VALIDATOR_STAKE, true, 0));
        }
        let historical = Committee::new_typed(200, members.clone())?;
        let later = Committee::new_typed(302, members)?;
        let legacy = Committee::new(
            200,
            (0..4).map(|_| (Address::<N>::new(rng.random()), (MIN_VALIDATOR_STAKE, true, 0))).collect(),
        )?;
        let genesis = Field::<N>::from_u64(103).into();
        let round = historical.starting_round() + Committee::<N>::COMMITTEE_LOOKBACK_RANGE + 2;
        let mut make_certificate = |committee: &Committee<N>, voters: &[ValidatorSigningKey<N>]| {
            let header = BatchHeader::new_with_signer(
                &keys[0],
                genesis,
                round,
                1,
                committee.id(),
                IndexSet::new(),
                [Field::from_u64(104)].into_iter().collect(),
                rng,
            )?;
            let endorsements =
                voters.iter().map(|key| header.sign_endorsement(key, genesis, rng)).collect::<Result<Vec<_>>>()?;
            BatchCertificate::from_with_signatures(header, genesis, endorsements)
        };

        let certificate = make_certificate(&historical, &keys[1..3])?;
        assert!(TestLedger::check_certificate_committee(&certificate, &historical, genesis).is_ok());
        assert!(TestLedger::check_certificate_committee(&certificate, &later, genesis).is_err());
        assert!(
            TestLedger::check_certificate_committee(&certificate, &historical, Field::<N>::from_u64(105).into())
                .is_err()
        );

        let wrong_origin = make_certificate(&legacy, &keys[1..3])?;
        assert!(TestLedger::check_certificate_committee(&wrong_origin, &legacy, genesis).is_err());
        let below_quorum = make_certificate(&historical, &keys[1..2])?;
        assert!(TestLedger::check_certificate_committee(&below_quorum, &historical, genesis).is_err());
        Ok(())
    }
}
