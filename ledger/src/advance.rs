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

use anyhow::Context;

/// The largest timestamp that [`Ledger::prepare_advance_to_next_beacon_block_with_timestamp`] accepts.
///
/// It is 9999-12-31 23:59:59 UTC, the largest Unix timestamp that `time::OffsetDateTime` represents by default.
/// Up to this bound, the bit shift in the coinbase target retarget fits in a `u32` for every network.
pub(crate) const MAX_BEACON_BLOCK_TIMESTAMP: i64 = 253_402_300_799;

impl<N: Network, C: ConsensusStorage<N>> Ledger<N, C> {
    /// Returns a candidate for the next block in the ledger, using a committed subdag and its transmissions.
    /// This candidate can then be passed to [`Ledger::advance_to_next_block`] to be added to the ledger.
    ///
    /// This function holds `advance_lock` for reading, so it waits for an advance in progress,
    /// and the ledger does not advance while it runs. See the locking section of [`Ledger`].
    ///
    /// From `ConsensusVersion::V25` on, it first waits until the record commitments tree of the block store
    /// is ready, and fails if the tree stays behind.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    pub fn prepare_advance_to_next_quorum_block<R: Rng + CryptoRng>(
        &self,
        subdag: Subdag<N>,
        transmissions: IndexMap<TransmissionID<N>, Transmission<N>>,
        rng: &mut R,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        // Hold this lock while preparing the template, so that the ledger does not advance mid-speculation.
        let _advance_guard = self.lock_advance_for_next_block(None, || self.advance_lock.read())?;
        // Retrieve the latest block as the previous block (for the next block).
        let previous_block = self.latest_block_snapshot();

        // Decouple the transmissions into ratifications, solutions, and transactions.
        let (ratifications, solutions, transactions) = decouple_transmissions(transmissions.into_iter())?;
        // Currently, we do not support ratifications from the memory pool.
        if !ratifications.is_empty() {
            return Err(anyhow!("Ratifications are currently unsupported from the memory pool").into());
        }
        // Construct the block template.
        let (header, ratifications, solutions, aborted_solution_ids, transactions, aborted_transaction_ids) = self
            .construct_block_template(
                &previous_block,
                BlockTemplateKind::Quorum(&subdag),
                ratifications,
                solutions,
                transactions,
                rng,
            )?;

        // Construct the new quorum block.
        Block::new_quorum(
            previous_block.hash(),
            header,
            subdag,
            ratifications,
            solutions,
            aborted_solution_ids,
            transactions,
            aborted_transaction_ids,
        )
        .map_err(|e| CheckBlockError::Other(e))
    }

    /// Returns a candidate for the next block in the ledger, with the current time as its timestamp.
    /// This candidate can then be passed to [`Ledger::advance_to_next_block`] to be added to the ledger.
    ///
    /// This function reads the current time after it waits for any advance of the ledger in progress.
    /// It does not apply the timestamp checks of [`Ledger::prepare_advance_to_next_beacon_block_with_timestamp`].
    ///
    /// Note, that beacon blocks are only used for testing purposes.
    /// Production code will most likely use [`Ledger::prepare_advance_to_next_quorum_block`] instead.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    pub fn prepare_advance_to_next_beacon_block<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        candidate_ratifications: Vec<Ratify<N>>,
        candidate_solutions: Vec<Solution<N>>,
        candidate_transactions: Vec<Transaction<N>>,
        rng: &mut R,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        self.prepare_advance_to_next_beacon_block_inner(
            private_key,
            candidate_ratifications,
            candidate_solutions,
            candidate_transactions,
            BlockTemplateKind::BeaconNow,
            rng,
        )
    }

    /// Returns a candidate for the next block in the ledger, with the given Unix timestamp.
    /// This candidate can then be passed to [`Ledger::advance_to_next_block`] to be added to the ledger.
    ///
    /// This function returns an error, before it builds the block, unless the timestamp is
    /// greater than `N::GENESIS_TIMESTAMP`, at least the previous block's timestamp,
    /// and at most 253402300799 (9999-12-31 23:59:59 UTC).
    ///
    /// A block with a timestamp later than the current time builds and can be added to the ledger,
    /// but [`Block::verify`] rejects it as in the future when given the current time.
    ///
    /// For deterministic quorum chains, see `deterministic_block_timestamp_start` in the options of `TestChainBuilder`.
    ///
    /// Note, that beacon blocks are only used for testing purposes.
    /// Production code will most likely use [`Ledger::prepare_advance_to_next_quorum_block`] instead.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    pub fn prepare_advance_to_next_beacon_block_with_timestamp<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        candidate_ratifications: Vec<Ratify<N>>,
        candidate_solutions: Vec<Solution<N>>,
        candidate_transactions: Vec<Transaction<N>>,
        timestamp: i64,
        rng: &mut R,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        self.prepare_advance_to_next_beacon_block_inner(
            private_key,
            candidate_ratifications,
            candidate_solutions,
            candidate_transactions,
            BlockTemplateKind::BeaconAt(timestamp),
            rng,
        )
    }

    /// Returns a candidate beacon block for the next block in the ledger.
    ///
    /// `kind` is [`BlockTemplateKind::BeaconNow`] or [`BlockTemplateKind::BeaconAt`].
    ///
    /// From `ConsensusVersion::V25` on, it first waits until the record commitments tree of the block store
    /// is ready, and fails if the tree stays behind.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    fn prepare_advance_to_next_beacon_block_inner<R: Rng + CryptoRng>(
        &self,
        private_key: &PrivateKey<N>,
        candidate_ratifications: Vec<Ratify<N>>,
        candidate_solutions: Vec<Solution<N>>,
        candidate_transactions: Vec<Transaction<N>>,
        kind: BlockTemplateKind<'_, N>,
        rng: &mut R,
    ) -> Result<Block<N>, CheckBlockError<N>> {
        // Currently, we do not support ratifications from the memory pool.
        if !candidate_ratifications.is_empty() {
            return Err(anyhow!("Ratifications are currently unsupported from the memory pool").into());
        }

        // Hold this lock while preparing the template, so that the ledger does not advance mid-speculation.
        let _advance_guard = self.lock_advance_for_next_block(None, || self.advance_lock.read())?;
        // Retrieve the latest block as the previous block (for the next block).
        let previous_block = self.latest_block_snapshot();

        // Check the given timestamp against the previous block.
        if let BlockTemplateKind::BeaconAt(timestamp) = kind {
            check_beacon_block_timestamp::<N>(timestamp, previous_block.timestamp())?;
        }

        // Construct the block template.
        let (header, ratifications, solutions, aborted_solution_ids, transactions, aborted_transaction_ids) = self
            .construct_block_template(
                &previous_block,
                kind,
                candidate_ratifications,
                candidate_solutions,
                candidate_transactions,
                rng,
            )?;

        // Construct the new beacon block.
        Block::new_beacon(
            private_key,
            previous_block.hash(),
            header,
            ratifications,
            solutions,
            aborted_solution_ids,
            transactions,
            aborted_transaction_ids,
            rng,
        )
        .map_err(|e| CheckBlockError::Other(e))
    }

    /// Adds the given block as the next block in the ledger.
    ///
    /// This function expects a valid block, that either was created by a trusted source, or successfully passed
    /// the blocks checks (e.g. [`Ledger::check_next_block`]).
    ///
    /// # Concurrency
    /// This function holds `advance_lock` for writing. So at most one call of this function runs at any time,
    /// and no check or preparation of a block (e.g., by [`Self::prepare_advance_to_next_beacon_block`] or
    /// [`Self::check_next_block`]) runs while the ledger advances.
    /// The plain getters, such as [`Self::latest_height`], do not wait for this function.
    /// While it runs, they can return the previous block while the stores and the caches already hold the new block.
    /// See the locking section of [`Ledger`].
    ///
    /// It is still possible that a *previously* valid block is rejected by a call to this function,
    /// if the ledger advanced between calling `prepare_advance_to_next_*_block` and passing it to this function.
    ///
    /// This function rejects a block below `ConsensusVersion::V25` whose header has a commitments root, and a
    /// block from that version on whose header has none, as [`Self::check_next_block`] does.
    /// It does not run the other checks of the block.
    ///
    /// From `ConsensusVersion::V25` on, this function first waits, without `advance_lock`, until the record
    /// commitments tree of the block store is ready, and fails if the tree stays behind.
    /// It does not wait for a block that is not the direct successor of the latest block.
    /// So the block store checks the commitments root in the header of every block from that version on.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    pub fn advance_to_next_block(&self, block: &Block<N>) -> Result<()> {
        // Hold this lock until the caches are updated, so that no other advance, check, or preparation runs.
        let _advance_guard = self.lock_advance_for_next_block(Some(block.height()), || self.advance_lock.write())?;
        // Only an advance changes the latest block, so it stays the same until the swap below.
        // The genesis check uses `rayon`, so it runs on a snapshot and not under the lock of `current_block`.
        let (current_height, current_is_genesis, current_epoch_hash) = {
            let LatestBlock { block: current_block, epoch_hash } = self.latest_snapshot();
            (current_block.height(), current_block.is_genesis()?, epoch_hash)
        };

        // Check again for any possible race conditions.
        if current_is_genesis {
            // current block is initialized as the genesis block, but the ledger will
            // also advance to it on startup.
            ensure!(
                current_height == block.height() || current_height + 1 == block.height(),
                "The given block is not the direct successor of the latest block"
            );
        } else {
            ensure!(block.height() != 0, "Non-genesis blocks cannot have height 0");
            ensure!(
                current_height + 1 == block.height(),
                "The given block is not the direct successor of the latest block"
            );
        }
        // A header has a commitments root from `ConsensusVersion::V25` on, and none below. A caller can advance
        // without a check. The block store compares the root with the root of its tree.
        let needs_root = N::CONSENSUS_VERSION(block.height())? >= ConsensusVersion::V25;
        match (block.header().commitments_root(), needs_root) {
            (Some(found), false) => {
                bail!("Commitments root is present in block {} (found '{found}', expected none)", block.height())
            }
            (None, true) => bail!("Commitments root is missing in block {}", block.height()),
            (None, false) | (Some(_), true) => (),
        }
        // Update the VM.
        self.vm.add_next_block(block).with_context(|| "Failed to add block to VM")?;
        // Copy the block before the caches change, to keep the time from the cache updates to the swap below short.
        let next_block = Arc::new(block.clone());

        // Update the cached committee from storage.
        if let Ok(current_committee) = self.vm.finalize_store().committee_store().current_committee() {
            *self.current_committee.write() = Some(current_committee);
        }

        // If the block is the start of a new epoch, or the epoch hash has not been set,
        // compute the epoch hash to publish with the block, and clear the epoch prover cache.
        let mut next_epoch_hash = current_epoch_hash;
        if block.height().is_multiple_of(N::NUM_BLOCKS_PER_EPOCH) || current_epoch_hash.is_none() {
            // Update and log the epoch hash.
            match self.get_epoch_hash(block.height()).ok() {
                Some(epoch_hash) => {
                    trace!("Updating the current epoch hash at block {} to '{epoch_hash}'", block.height());
                    next_epoch_hash = Some(epoch_hash);
                }
                None => {
                    error!("Failed to update the current epoch hash at block {}", block.height());
                }
            }
            // Clear the epoch provers cache. This is done because once the ledger enters a new epoch,
            // all solutions from the previous epoch are no longer relevant.
            // Note: solutions that land on exactly the epoch boundary are still considered part of the previous epoch,
            // because they were created prior to the advancement to the new epoch (using the previous epoch's puzzle).
            self.epoch_provers_cache.write().clear();
        } else {
            // If the block is not part of a new epoch, add the new provers to the epoch prover cache.
            if let Some(solutions) = block.solutions().as_deref() {
                let mut epoch_provers_cache = self.epoch_provers_cache.write();
                for (_, s) in solutions.iter() {
                    let _ = *epoch_provers_cache.entry(s.address()).and_modify(|e| *e += 1).or_insert(1);
                }
            }
        }

        // Update the current block and its epoch hash last, so that a getter never sees the new block
        // with the caches of the previous one.
        // The write lock is held only for the swap, not for the drop of the previous block.
        let next_block = LatestBlock { block: next_block, epoch_hash: next_epoch_hash };
        let previous_block = std::mem::replace(&mut *self.current_block.write(), next_block);
        drop(previous_block);

        Ok(())
    }
}

/// Splits candidate solutions into a collection of accepted ones and aborted ones.
pub fn split_candidate_solutions<T, F>(
    mut candidate_solutions: Vec<T>,
    max_solutions: usize,
    mut verification_fn: F,
) -> (Vec<T>, Vec<T>)
where
    T: Sized + Copy,
    F: FnMut(&mut T) -> bool,
{
    // Separate the candidate solutions into valid and aborted solutions.
    let mut valid_candidate_solutions = Vec::with_capacity(max_solutions);
    let mut aborted_candidate_solutions = Vec::new();
    // Reverse the candidate solutions in order to be able to chunk them more efficiently.
    candidate_solutions.reverse();
    // Verify the candidate solutions in chunks. This is done so that we can potentially
    // perform these operations in parallel while keeping the end result deterministic.
    let chunk_size = 16;
    while !candidate_solutions.is_empty() {
        // Check if the collection of valid solutions is full.
        if valid_candidate_solutions.len() >= max_solutions {
            // If that's the case, mark the rest of the candidates as aborted.
            aborted_candidate_solutions.extend(candidate_solutions.into_iter().rev());
            break;
        }

        // Split off a chunk of the candidate solutions.
        let mut candidates_chunk = if candidate_solutions.len() > chunk_size {
            candidate_solutions.split_off(candidate_solutions.len() - chunk_size)
        } else {
            std::mem::take(&mut candidate_solutions)
        };

        // Verify the solutions in the chunk.
        let verification_results = candidates_chunk.iter_mut().rev().map(|solution| {
            let verified = verification_fn(solution);
            (solution, verified)
        });

        // Process the results of the verification.
        for (solution, is_valid) in verification_results.into_iter() {
            if is_valid && valid_candidate_solutions.len() < max_solutions {
                valid_candidate_solutions.push(*solution);
            } else {
                aborted_candidate_solutions.push(*solution);
            }
        }
    }

    // The `aborted_candidate_solutions` can contain both verified and unverified solutions.
    // When `check_solution_mut` is used as `verification_fn`, these aborted solutions
    // may include both mutated and un-mutated variants. This occurs because the verification
    // check is skipped once the `max_solutions` limit is reached.
    //
    // This approach is SAFE because currently, only the `solutionID` of aborted solutions is stored.
    // However, if full aborted solutions need to be stored in the future, this logic will need to be revisited.
    (valid_candidate_solutions, aborted_candidate_solutions)
}

/// Returns an error if `timestamp` is not a valid timestamp for a beacon block after a block with `previous_timestamp`.
fn check_beacon_block_timestamp<N: Network>(timestamp: i64, previous_timestamp: i64) -> Result<()> {
    ensure!(
        timestamp > N::GENESIS_TIMESTAMP,
        "Beacon block timestamp {timestamp} is not after the genesis timestamp {}",
        N::GENESIS_TIMESTAMP
    );
    ensure!(
        timestamp <= MAX_BEACON_BLOCK_TIMESTAMP,
        "Beacon block timestamp {timestamp} is after the maximum timestamp {MAX_BEACON_BLOCK_TIMESTAMP}"
    );
    ensure!(
        timestamp >= previous_timestamp,
        "Beacon block timestamp {timestamp} is earlier than the previous block's timestamp {previous_timestamp}"
    );
    Ok(())
}

/// The kind of block that `Ledger::construct_block_template` builds, and the source of its timestamp.
enum BlockTemplateKind<'a, N: Network> {
    /// A quorum block, with the round, timestamp, limits, and subdag root of the given subdag.
    Quorum(&'a Subdag<N>),
    /// A beacon block, with the current time as its timestamp.
    BeaconNow,
    /// A beacon block, with the given Unix timestamp.
    BeaconAt(i64),
}

impl<'a, N: Network> BlockTemplateKind<'a, N> {
    /// Returns the subdag of a quorum block, or `None` for a beacon block.
    fn subdag(&self) -> Option<&'a Subdag<N>> {
        match self {
            Self::Quorum(subdag) => Some(subdag),
            Self::BeaconNow | Self::BeaconAt(_) => None,
        }
    }
}

impl<N: Network, C: ConsensusStorage<N>> Ledger<N, C> {
    /// Constructs a block template for the next block in the ledger.
    ///
    /// # Concurrency
    /// This function assumes that `previous_block` is the latest block of the ledger. To ensure this,
    /// hold `advance_lock` for reading while you take `previous_block` and call this function.
    /// Otherwise, the state root and the caches can be inconsistent with the previous block,
    /// and the returned block template can be invalid.
    ///
    /// # Panics
    /// This function panics if called from an async context.
    #[allow(clippy::type_complexity)]
    fn construct_block_template<R: Rng + CryptoRng>(
        &self,
        previous_block: &Block<N>,
        kind: BlockTemplateKind<'_, N>,
        candidate_ratifications: Vec<Ratify<N>>,
        candidate_solutions: Vec<Solution<N>>,
        candidate_transactions: Vec<Transaction<N>>,
        rng: &mut R,
    ) -> Result<
        (Header<N>, Ratifications<N>, Solutions<N>, Vec<SolutionID<N>>, Transactions<N>, Vec<N::TransactionID>),
        CheckBlockError<N>,
    > {
        let subdag = kind.subdag();
        // Compute the next height.
        let next_height = previous_block.height().saturating_add(1);

        // Construct the solutions.
        let (solutions, aborted_solutions, solutions_root, combined_proof_target) = match candidate_solutions.is_empty()
        {
            true => (None, vec![], Field::<N>::zero(), 0u128),
            // From V25, the prover puzzle is retired, so every candidate solution is aborted unverified.
            false if N::CONSENSUS_VERSION(next_height)? >= ConsensusVersion::V25 => {
                // Keep the first candidate for each solution ID, as `Block::check_subdag_transmissions` does.
                let mut seen_solution_ids = HashSet::with_capacity(candidate_solutions.len());
                let aborted_solutions = candidate_solutions
                    .into_iter()
                    .filter(|solution| seen_solution_ids.insert(solution.id()))
                    .collect();
                (None, aborted_solutions, Field::<N>::zero(), 0u128)
            }
            false => {
                // Retrieve the latest epoch hash.
                let cached_epoch_hash = self.current_block.read().epoch_hash;
                let latest_epoch_hash = match cached_epoch_hash {
                    Some(epoch_hash) => epoch_hash,
                    None => self.get_epoch_hash(previous_block.height())?,
                };
                // Retrieve the latest proof target.
                let latest_proof_target = previous_block.proof_target();
                // Separate the candidate solutions into valid and aborted solutions.
                let mut accepted_solutions: IndexMap<Address<N>, u64> = IndexMap::new();
                let (valid_candidate_solutions, aborted_candidate_solutions) =
                    split_candidate_solutions(candidate_solutions, N::MAX_SOLUTIONS, |solution| {
                        let prover_address = solution.address();
                        let num_accepted_solutions = accepted_solutions.get(&prover_address).copied().unwrap_or(0);
                        // Check if the prover has reached their solution limit.
                        if self.is_solution_limit_reached_at_timestamp(
                            &prover_address,
                            num_accepted_solutions,
                            previous_block.timestamp(),
                        ) {
                            return false;
                        }
                        // Check if the solution is valid and update the number of accepted solutions.
                        match self.puzzle().check_solution_mut(solution, latest_epoch_hash, latest_proof_target) {
                            // Increment the number of accepted solutions for the prover.
                            Ok(()) => {
                                *accepted_solutions.entry(prover_address).or_insert(0) += 1;
                                true
                            }
                            // The solution is invalid, so we do not increment the number of accepted solutions.
                            Err(_) => false,
                        }
                    });

                // Check if there are any valid solutions.
                match valid_candidate_solutions.is_empty() {
                    true => (None, aborted_candidate_solutions, Field::<N>::zero(), 0u128),
                    false => {
                        // Construct the solutions.
                        let solutions = PuzzleSolutions::new(valid_candidate_solutions)?;
                        // Compute the solutions root.
                        let solutions_root = solutions.to_accumulator_point()?;
                        // Compute the combined proof target.
                        let combined_proof_target = self.puzzle().get_combined_proof_target(&solutions)?;
                        // Output the solutions, solutions root, and combined proof target.
                        (Some(solutions), aborted_candidate_solutions, solutions_root, combined_proof_target)
                    }
                }
            }
        };
        // Prepare the solutions.
        let solutions = Solutions::from(solutions);

        // Construct the aborted solution IDs.
        let aborted_solution_ids = aborted_solutions.iter().map(Solution::id).collect::<Vec<_>>();

        // Retrieve the latest state root.
        let latest_state_root = self.latest_state_root();
        // Retrieve the latest cumulative proof target.
        let latest_cumulative_proof_target = previous_block.cumulative_proof_target();
        // Retrieve the latest coinbase target.
        let latest_coinbase_target = previous_block.coinbase_target();
        // Retrieve the latest cumulative weight.
        let latest_cumulative_weight = previous_block.cumulative_weight();
        // Retrieve the last coinbase target.
        let last_coinbase_target = previous_block.last_coinbase_target();
        // Retrieve the last coinbase timestamp.
        let last_coinbase_timestamp = previous_block.last_coinbase_timestamp();

        // Compute the next round number.
        let next_round = match subdag {
            Some(subdag) => {
                if previous_block.round() >= subdag.anchor_round() {
                    return Err(CheckBlockError::InvalidRound {
                        new: subdag.anchor_round(),
                        previous: previous_block.round(),
                    });
                }

                subdag.anchor_round()
            }
            None => previous_block.round().saturating_add(1),
        };
        // Determine the timestamp for the next block.
        let next_timestamp = match kind {
            BlockTemplateKind::Quorum(subdag) => {
                // Retrieve the previous committee lookback.
                let previous_committee_lookback = {
                    // Calculate the penultimate round, which is the round before the anchor round.
                    let penultimate_round = subdag.anchor_round().saturating_sub(1);
                    // Output the committee lookback for the penultimate round.
                    self.get_committee_lookback_for_round(penultimate_round)?
                        .ok_or(anyhow!("Failed to fetch committee lookback for round {penultimate_round}"))?
                };
                // Return the timestamp for the given committee lookback.
                subdag.timestamp(&previous_committee_lookback)
            }
            // The caller holds `advance_lock`, so the clock is read after any advance of the ledger.
            BlockTemplateKind::BeaconNow => OffsetDateTime::now_utc().unix_timestamp(),
            BlockTemplateKind::BeaconAt(timestamp) => timestamp,
        };

        // Calculate the next coinbase targets and timestamps.
        let (
            next_coinbase_target,
            next_proof_target,
            next_cumulative_proof_target,
            next_cumulative_weight,
            next_last_coinbase_target,
            next_last_coinbase_timestamp,
        ) = to_next_targets::<N>(
            N::CONSENSUS_VERSION(next_height)?,
            latest_cumulative_proof_target,
            combined_proof_target,
            latest_coinbase_target,
            latest_cumulative_weight,
            last_coinbase_target,
            last_coinbase_timestamp,
            next_timestamp,
        )?;

        // Calculate the coinbase reward.
        let coinbase_reward = coinbase_reward::<N>(
            next_height,
            next_timestamp,
            N::GENESIS_TIMESTAMP,
            N::STARTING_SUPPLY,
            N::REWARD_ANCHOR_TIME,
            N::ANCHOR_HEIGHT,
            N::BLOCK_TIME,
            combined_proof_target,
            u64::try_from(latest_cumulative_proof_target)
                .map_err(|e| anyhow!("Failed to convert cumulative proof target to u64 - {e}"))?,
            latest_coinbase_target,
        )?;

        // Determine if the block timestamp should be included.
        let next_block_timestamp =
            (next_height >= N::CONSENSUS_HEIGHT(ConsensusVersion::V12).unwrap_or_default()).then_some(next_timestamp);
        let (block_spend_limit, block_synthesis_limit) = if let Some(subdag) = subdag {
            (subdag.spend_limit(next_height), subdag.synthesis_limit(next_height))
        } else {
            (Subdag::<N>::min_spend_limit(next_height), Subdag::<N>::min_synthesis_limit(next_height))
        };
        // Construct the finalize state.
        let state = FinalizeGlobalState::new::<N>(
            next_round,
            next_height,
            next_block_timestamp,
            next_cumulative_weight,
            next_cumulative_proof_target,
            previous_block.hash(),
            block_spend_limit,
            block_synthesis_limit,
        )?;
        // Speculate over the ratifications, solutions, and transactions.
        let (ratifications, transactions, aborted_transaction_ids, ratified_finalize_operations) = self.vm.speculate(
            state,
            next_timestamp.saturating_sub(previous_block.timestamp()),
            Some(coinbase_reward),
            candidate_ratifications,
            &solutions,
            candidate_transactions.iter(),
            rng,
        )?;

        // Compute the ratifications root.
        let ratifications_root = ratifications.to_ratifications_root()?;

        // Construct the subdag root.
        let subdag_root = match subdag {
            Some(subdag) => subdag.to_subdag_root()?,
            None => Field::zero(),
        };

        // Determine the commitments root for the header.
        let commitments_root = self.next_commitments_root(next_height, &transactions)?;

        // Construct the metadata.
        let metadata = Metadata::new(
            N::ID,
            next_round,
            next_height,
            next_cumulative_weight,
            next_cumulative_proof_target,
            next_coinbase_target,
            next_proof_target,
            next_last_coinbase_target,
            next_last_coinbase_timestamp,
            next_timestamp,
        )?;

        // Construct the header.
        let header = Header::from(
            latest_state_root,
            transactions.to_transactions_root()?,
            transactions.to_finalize_root(ratified_finalize_operations)?,
            ratifications_root,
            solutions_root,
            subdag_root,
            commitments_root,
            metadata,
        )?;

        // Return the block template.
        Ok((header, ratifications, solutions, aborted_solution_ids, transactions, aborted_transaction_ids))
    }
}
