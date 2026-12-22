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

#![forbid(unsafe_code)]
#![warn(clippy::cast_possible_truncation)]

extern crate snarkvm_console as console;

mod bytes;
mod serialize;
mod string;

use console::{
    account::{Address, ComputeKeyCache},
    collections::blake2b_merkle_tree::Blake2bMerkleTree,
    network::SUBDAG_ROOT_PERSONALIZATION,
    prelude::*,
    program::SUBDAG_CERTIFICATES_DEPTH,
    types::Field,
};
use snarkvm_ledger_committee::Committee;
use snarkvm_ledger_narwhal_batch_certificate::BatchCertificate;
use snarkvm_ledger_narwhal_batch_header::BatchHeader;
use snarkvm_ledger_narwhal_transmission_id::TransmissionID;

use indexmap::IndexSet;
use std::collections::BTreeMap;

use rayon::prelude::*;

/// Returns `true` if the rounds are sequential.
fn is_sequential<T>(map: &BTreeMap<u64, T>) -> bool {
    let mut previous_round = None;
    for &round in map.keys() {
        match previous_round {
            Some(previous) if previous + 1 != round => return false,
            _ => previous_round = Some(round),
        }
    }
    true
}

/// Orders the given subDAG using the same left-to-right DFS traversal as the Narwhal block producer.
fn order_subdag_with_dfs<N: Network>(
    subdag: &BTreeMap<u64, IndexSet<BatchCertificate<N>>>,
) -> BTreeMap<u64, IndexSet<BatchCertificate<N>>> {
    use std::collections::HashSet;

    // Initialize a map for the certificates to commit.
    let mut commit = BTreeMap::<u64, IndexSet<_>>::new();
    // Initialize a set for the already ordered certificates.
    let mut already_ordered = HashSet::new();
    // Initialize a buffer for the certificates to order, starting with the leader certificate.
    let mut buffer =
        subdag.iter().next_back().map_or_else(Vec::new, |(_, leader)| leader.iter().cloned().collect::<Vec<_>>());
    // Iterate over the certificates to order.
    while let Some(certificate) = buffer.pop() {
        // Insert the certificate into the map.
        commit.entry(certificate.round()).or_default().insert(certificate.clone());
        // Iterate over the previous certificate IDs.
        // Note: Using '.rev()' preserves left-to-right order because the buffer is a LIFO stack.
        for previous_certificate_id in certificate.previous_certificate_ids().iter().rev() {
            // If the previous certificate is already ordered, continue.
            if already_ordered.contains(previous_certificate_id) {
                continue;
            }
            let Some(previous_certificate) = subdag
                .get(&certificate.round().saturating_sub(1))
                .and_then(|map| map.iter().find(|certificate| certificate.id() == *previous_certificate_id))
            else {
                // It is either ordered or below the GC round.
                continue;
            };
            // Insert the previous certificate into the set of already ordered certificates.
            already_ordered.insert(previous_certificate.id());
            // Insert the previous certificate into the buffer.
            buffer.push(previous_certificate.clone());
        }
    }
    commit
}

/// Checks that the given subDAG is not partitioned by traversing it starting from the leader.
///
/// Returns `true` if the DFS traversal using the given subdag structure matches the commit.
/// Note, this does not guarantee that the subDAG contains all batches it should, because this function has no knowledge of other blocks/subDAGs.
fn sanity_check_subdag_with_dfs<N: Network>(subdag: &BTreeMap<u64, IndexSet<BatchCertificate<N>>>) -> bool {
    // Return `true` if the subdag matches the commit.
    &order_subdag_with_dfs(subdag) == subdag
}

/// Returns `true` if the certificates match the canonical left-to-right DFS order.
fn is_subdag_ordered_with_dfs<N: Network>(subdag: &BTreeMap<u64, IndexSet<BatchCertificate<N>>>) -> bool {
    // Reconstruct the canonical certificate order.
    let ordered_subdag = order_subdag_with_dfs(subdag);
    // Compare each round and each certificate in insertion order.
    ordered_subdag.len() == subdag.len()
        && ordered_subdag.iter().zip_eq(subdag).all(
            |((expected_round, expected_certificates), (round, certificates))| {
                expected_round == round && expected_certificates.iter().eq(certificates)
            },
        )
}

/// Returns the weighted median timestamp of the given timestamps and stakes.
fn weighted_median(timestamps_and_stake: Vec<(i64, u64)>) -> i64 {
    let mut timestamps_and_stake = timestamps_and_stake;

    // Sort the timestamps.
    timestamps_and_stake.par_sort_unstable_by_key(|(timestamp, _)| *timestamp);

    // Calculate the total stake of the authors.
    let total_stake = timestamps_and_stake.iter().map(|(_, stake)| *stake).sum::<u64>();

    // Initialize the current timestamp and accumulated stake.
    let mut current_timestamp: i64 = 0;
    let mut accumulated_stake: u64 = 0;

    // Find the weighted median timestamp.
    for (timestamp, stake) in timestamps_and_stake.iter() {
        accumulated_stake = accumulated_stake.saturating_add(*stake);
        current_timestamp = *timestamp;
        if accumulated_stake.saturating_mul(2) >= total_stake {
            break;
        }
    }

    // Return the weighted median timestamp
    current_timestamp
}

#[derive(Clone)]
pub struct Subdag<N: Network> {
    /// The subdag of round certificates.
    subdag: BTreeMap<u64, IndexSet<BatchCertificate<N>>>,
}

impl<N: Network> PartialEq for Subdag<N> {
    fn eq(&self, other: &Self) -> bool {
        self.subdag == other.subdag
    }
}

impl<N: Network> Eq for Subdag<N> {}

impl<N: Network> Subdag<N> {
    /// Initializes a new subdag.
    pub fn from(subdag: BTreeMap<u64, IndexSet<BatchCertificate<N>>>) -> Result<Self> {
        // Ensure the subdag is not empty.
        ensure!(!subdag.is_empty(), "Subdag cannot be empty");
        // Ensure the subdag does not exceed the maximum number of rounds.
        ensure!(
            subdag.len() <= usize::try_from(Self::MAX_ROUNDS)?,
            "Subdag cannot exceed the maximum number of rounds"
        );
        // Ensure the anchor round is even.
        ensure!(subdag.iter().next_back().map_or(0, |(r, _)| *r).is_multiple_of(2), "Anchor round must be even");
        // Ensure there is only one leader certificate.
        ensure!(subdag.iter().next_back().map_or(0, |(_, c)| c.len()) == 1, "Subdag cannot have multiple leaders");
        // Ensure the rounds are sequential.
        ensure!(is_sequential(&subdag), "Subdag rounds must be sequential");
        // Ensure the subdag structure matches the commit.
        ensure!(sanity_check_subdag_with_dfs(&subdag), "Subdag structure does not match commit");
        // Ensure the leader certificate is an even round.
        Ok(Self { subdag })
    }

    /// Initializes a new subdag.
    pub fn from_unchecked(subdag: BTreeMap<u64, IndexSet<BatchCertificate<N>>>) -> Self {
        Self { subdag }
    }
}

impl<N: Network> Subdag<N> {
    /// The maximum number of rounds in a subdag (bounded up to GC depth).
    pub const MAX_ROUNDS: u64 = BatchHeader::<N>::MAX_GC_ROUNDS as u64;
}

impl<N: Network> Subdag<N> {
    /// Returns the anchor round.
    pub fn anchor_round(&self) -> u64 {
        self.subdag.iter().next_back().map_or(0, |(round, _)| *round)
    }

    /// Returns the certificate IDs of the subdag (from earliest round to latest round).
    pub fn certificate_ids(&self) -> impl Iterator<Item = Field<N>> + '_ {
        self.values().flatten().map(BatchCertificate::id)
    }

    /// Checks that the certificates are canonically ordered for the consensus rules at `block_height`.
    ///
    /// Before consensus V18, this preserves the historical order-insensitive behavior.
    /// Starting in V18, each round must match the left-to-right DFS order produced from the leader certificate.
    pub fn check_certificate_order(&self, block_height: u32) -> Result<()> {
        if block_height >= N::CONSENSUS_HEIGHT(ConsensusVersion::V18)? {
            ensure!(
                is_subdag_ordered_with_dfs(&self.subdag),
                "Subdag certificates are not canonically ordered in block {block_height}"
            );
        }
        Ok(())
    }

    /// Returns certificates in this subdag (from earliest round to latest round).
    pub fn certificates(&self) -> impl Iterator<Item = &BatchCertificate<N>> {
        self.values().flatten()
    }

    /// Returns the block spend limit for this subdag at `block_height`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn spend_limit(&self, block_height: u32) -> Option<u64> {
        if block_height >= N::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap() {
            // Compute the number of certificates in the subdag.
            let subdag_certificates_count = self.values().map(|certificates| certificates.len() as u64).sum::<u64>();
            // Compute the batch spend limit.
            let batch_spend_limit = BatchHeader::<N>::batch_spend_limit(block_height);
            // For each certificate in the subdag, we can spend up to the batch spend limit.
            Some(subdag_certificates_count.saturating_mul(batch_spend_limit))
        } else {
            None
        }
    }

    /// Returns the synthesis limit for this subdag at `block_height`.
    // Note: This limit refers to the total number of non-zero entries across all circuits in all deployments in the subdag.
    // It is enforced for every V18 block and for the first V19 block. `check_transaction` reads the
    // consensus version from the previous block, so the first V19 block would otherwise skip both
    // the V18 block-wide limit and the V19 per-transaction limits. From the second V19 block,
    // per-transaction variable and constraint limits apply instead.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn synthesis_limit(&self, block_height: u32) -> Option<u64> {
        if block_height >= N::CONSENSUS_HEIGHT(ConsensusVersion::V18).unwrap()
            && block_height <= N::CONSENSUS_HEIGHT(ConsensusVersion::V19).unwrap()
        {
            // One full round of consensus has a synthesis budget of 5 seconds.
            let synthesis_per_second_runtime = 5_f64 * N::SYNTHESIS_PER_SECOND_OF_RUNTIME as f64;
            // A certificate therefore has a synthesis budget of 5 seconds / MAX_CERTIFICATES.
            let synthesis_per_certificate = synthesis_per_second_runtime
                / consensus_config_value!(N, MAX_CERTIFICATES, block_height).unwrap() as f64;
            // Compute the number of certificates in the subdag.
            let subdag_certificates_count =
                self.values().map(|certificates| certificates.len() as u64).sum::<u64>() as f64;
            // The synthesis limit is the number of certificates times the synthesis budget per certificate.
            Some((synthesis_per_certificate * subdag_certificates_count) as u64)
        } else {
            None
        }
    }

    /// Returns a lower-bound certificate count for a subdag with `max_certificates` per round.
    ///
    /// For `N = max_certificates` written as `N = 3f + 1`, this is the integer `2 * (f + 1)`.
    /// In general (including `N = 3f + 1 + k` with `0 <= k < 3`), this is two rounds of the
    /// availability threshold: `2 * ((N + 2) / 3)`.
    #[inline]
    pub fn min_certificates(max_certificates: u16) -> u64 {
        let n = max_certificates as u64;
        // `(N + 2) / 3 = f + 1` when `N = 3f + 1 + k` with `0 <= k < 3`.
        n.saturating_add(2).saturating_div(3).saturating_mul(2)
    }

    /// Returns the block spend limit for a subdag with `min_certificates` at `block_height`.
    ///
    /// Used for beacon blocks, which have no subdag but must still enforce block-wide limits.
    #[inline]
    pub fn min_spend_limit(block_height: u32) -> Option<u64> {
        // unwrap: `CONSENSUS_HEIGHT` is defined for every `ConsensusVersion`.
        if block_height >= N::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap() {
            // unwrap: `MAX_CERTIFICATES` is defined for every consensus height.
            let max_certs = consensus_config_value!(N, MAX_CERTIFICATES, block_height).unwrap();
            Some(Self::min_certificates(max_certs).saturating_mul(BatchHeader::<N>::batch_spend_limit(block_height)))
        } else {
            None
        }
    }

    /// Returns the synthesis limit for a subdag with `min_certificates` at `block_height`.
    ///
    /// Used for beacon blocks, which have no subdag but must still enforce block-wide limits.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub fn min_synthesis_limit(block_height: u32) -> Option<u64> {
        // unwrap: `CONSENSUS_HEIGHT` is defined for every `ConsensusVersion`.
        if block_height >= N::CONSENSUS_HEIGHT(ConsensusVersion::V18).unwrap()
            && block_height <= N::CONSENSUS_HEIGHT(ConsensusVersion::V19).unwrap()
        {
            let synthesis_per_second_runtime = 5_f64 * N::SYNTHESIS_PER_SECOND_OF_RUNTIME as f64;
            // unwrap: `MAX_CERTIFICATES` is defined for every consensus height.
            let max_certificates = consensus_config_value!(N, MAX_CERTIFICATES, block_height).unwrap();
            let synthesis_per_certificate = synthesis_per_second_runtime / max_certificates as f64;
            Some((synthesis_per_certificate * Self::min_certificates(max_certificates) as f64) as u64)
        } else {
            None
        }
    }

    /// Returns the leader certificate.
    pub fn leader_certificate(&self) -> &BatchCertificate<N> {
        // Retrieve entry for the anchor round.
        let entry = self.subdag.iter().next_back();
        debug_assert!(entry.is_some(), "There must be at least one round of certificates");
        // Retrieve the certificates from the anchor round.
        let certificates = entry.expect("There must be one round in the subdag").1;
        debug_assert!(certificates.len() == 1, "There must be only one leader certificate, by definition");
        // Note: There is guaranteed to be only one leader certificate.
        certificates.iter().next().expect("There must be a leader certificate")
    }

    /// Returns the address of the leader.
    pub fn leader_address(&self) -> Address<N> {
        // Retrieve the leader address from the leader certificate.
        self.leader_certificate().author()
    }

    /// Returns the transmission IDs of the subdag (from earliest round to latest round).
    pub fn transmission_ids(&self) -> impl Iterator<Item = &TransmissionID<N>> {
        self.values().flatten().flat_map(BatchCertificate::transmission_ids)
    }

    /// Returns the timestamp of the anchor round, defined as the weighted median timestamp of the subdag.
    pub fn timestamp(&self, committee: &Committee<N>) -> i64 {
        // Retrieve the anchor round.
        let anchor_round = self.anchor_round();
        // Retrieve the timestamps and stakes of the certificates for `anchor_round` - 1.
        let timestamps_and_stakes = self
            .values()
            .flatten()
            .filter(|certificate| certificate.round() == anchor_round.saturating_sub(1))
            .map(|certificate| (certificate.timestamp(), committee.get_stake(certificate.author())))
            .collect::<Vec<_>>();

        // Return the weighted median timestamp.
        weighted_median(timestamps_and_stakes)
    }

    /// Returns the subdag root of the certificates.
    pub fn to_subdag_root(&self) -> Result<Field<N>> {
        // Prepare the leaves.
        let leaves = cfg_iter!(self.subdag)
            .map(|(_, certificates)| {
                certificates.iter().flat_map(|certificate| certificate.id().to_bits_le()).collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        // Compute the subdag root.
        Ok(*N::merkle_tree_bhp::<SUBDAG_CERTIFICATES_DEPTH>(&leaves)?.root())
    }

    /// Returns the digest subdag root of the certificates: the root of the BLAKE2b Merkle tree of depth
    /// `SUBDAG_CERTIFICATES_DEPTH`, under `SUBDAG_ROOT_PERSONALIZATION`, with one leaf for each round in order.
    /// The leaf of a round is the batch digest of each certificate of the round in order.
    pub fn to_subdag_digest_root(&self) -> Result<[u8; 64]> {
        // Prepare the leaves.
        let leaves = cfg_iter!(self.subdag)
            .map(|(_, certificates)| {
                let mut leaf = Vec::with_capacity(certificates.len() * 64);
                for certificate in certificates {
                    leaf.extend_from_slice(&certificate.batch_header().to_digest()?);
                }
                Ok(leaf)
            })
            .collect::<Result<Vec<_>>>()?;

        // Compute the subdag root.
        Blake2bMerkleTree::<SUBDAG_CERTIFICATES_DEPTH>::root_of(&SUBDAG_ROOT_PERSONALIZATION, &leaves)
    }
}

impl<N: Network> Deref for Subdag<N> {
    type Target = BTreeMap<u64, IndexSet<BatchCertificate<N>>>;

    /// Returns the batch certificates.
    fn deref(&self) -> &Self::Target {
        &self.subdag
    }
}

#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_helpers {
    use super::*;
    use console::{network::MainnetV0, prelude::TestRng};

    use snarkvm_ledger_narwhal_batch_certificate::test_helpers::*;

    use indexmap::{IndexSet, indexset};

    type CurrentNetwork = MainnetV0;

    /// Orders the given subDAG using the same left-to-right DFS traversal as the Narwhal block producer.
    pub fn order_subdag_with_dfs<N: Network>(
        subdag: &BTreeMap<u64, IndexSet<BatchCertificate<N>>>,
    ) -> BTreeMap<u64, IndexSet<BatchCertificate<N>>> {
        super::order_subdag_with_dfs(subdag)
    }

    /// Returns a sample subdag, sampled at random.
    pub fn sample_subdag(rng: &mut TestRng) -> Subdag<CurrentNetwork> {
        const F: usize = 1;
        const AVAILABILITY_THRESHOLD: usize = F + 1;
        const QUORUM_THRESHOLD: usize = 2 * F + 1;

        // Initialize the map for the subdag.
        let mut subdag = BTreeMap::<u64, IndexSet<_>>::new();

        // Initialize the starting round.
        let starting_round = {
            loop {
                let round = rng.random_range(2..u64::MAX);
                if round % 2 == 0 {
                    break round;
                }
            }
        };

        // Process the earliest round.
        let mut previous_certificate_ids = IndexSet::new();
        for _ in 0..AVAILABILITY_THRESHOLD {
            let certificate = sample_batch_certificate_for_round(starting_round, rng);
            previous_certificate_ids.insert(certificate.id());
            subdag.entry(starting_round).or_default().insert(certificate);
        }

        // Process the middle round.
        let mut previous_certificate_ids_2 = IndexSet::new();
        for _ in 0..QUORUM_THRESHOLD {
            let certificate = sample_batch_certificate_for_round_with_previous_certificate_ids(
                starting_round + 1,
                previous_certificate_ids.clone(),
                rng,
            );
            previous_certificate_ids_2.insert(certificate.id());
            subdag.entry(starting_round + 1).or_default().insert(certificate);
        }

        // Process the latest round.
        let certificate = sample_batch_certificate_for_round_with_previous_certificate_ids(
            starting_round + 2,
            previous_certificate_ids_2,
            rng,
        );
        subdag.insert(starting_round + 2, indexset![certificate]);

        // Return the subdag.
        Subdag::from(subdag).unwrap()
    }

    /// Returns a list of sample subdags, sampled at random.
    pub fn sample_subdags(rng: &mut TestRng) -> Vec<Subdag<CurrentNetwork>> {
        // Initialize a sample vector.
        let mut sample = Vec::with_capacity(10);
        // Append sample subdags.
        for _ in 0..10 {
            sample.push(sample_subdag(rng));
        }
        // Return the sample vector.
        sample
    }

    /// Constructs a subdag (via `from_unchecked`) that contains `cert_count` certificates
    /// placed in a single even-numbered round.  The DAG structure is not valid, but
    /// `spend_limit` only inspects certificate counts, so this is sufficient for unit tests.
    pub fn subdag_with_cert_count(cert_count: usize, rng: &mut TestRng) -> Subdag<CurrentNetwork> {
        let mut certs = IndexSet::new();
        for _ in 0..cert_count {
            // Round 2 is arbitrary; any even round keeps the anchor-round invariant if desired.
            certs.insert(sample_batch_certificate_for_round(2, rng));
        }
        let mut map = BTreeMap::new();
        map.insert(2u64, certs);
        Subdag::from_unchecked(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{account::Signature, network::ConsensusVersion, types::Scalar};
    use snarkvm_ledger_narwhal_batch_header::BatchHeader;

    use crate::test_helpers::subdag_with_cert_count;

    type CurrentNetwork = console::network::MainnetV0;

    const ITERATIONS: u64 = 100;

    #[test]
    fn test_max_certificates() {
        // Determine the maximum number of certificates in a block.
        let max_certificates_per_block =
            BatchHeader::<CurrentNetwork>::MAX_GC_ROUNDS * CurrentNetwork::LATEST_MAX_CERTIFICATES() as usize;

        // Note: The maximum number of certificates in a block must be able to be Merklized.
        assert!(
            max_certificates_per_block <= 2u32.checked_pow(SUBDAG_CERTIFICATES_DEPTH as u32).unwrap() as usize,
            "The maximum number of certificates in a block is too large"
        );
    }

    #[test]
    fn test_weighted_median_simple() {
        // Test a simple case with equal weights.
        let data = vec![(1, 10), (2, 10), (3, 10)];
        assert_eq!(weighted_median(data), 2);

        // Test a case with a single element.
        let data = vec![(5, 10)];
        assert_eq!(weighted_median(data), 5);

        // Test a case with an even number of elements
        let data = vec![(1, 10), (2, 30), (3, 20), (4, 40)];
        assert_eq!(weighted_median(data), 3);

        // Test a case with a skewed weight.
        let data = vec![(100, 100), (200, 10000), (300, 500)];
        assert_eq!(weighted_median(data), 200);

        // Test a case with a empty set.
        assert_eq!(weighted_median(vec![]), 0);

        // Test a case where there is possible truncation.
        let data = vec![(1, 1), (2, 1), (3, 1), (4, 1), (5, 1)];
        assert_eq!(weighted_median(data), 3);

        // Test a case where weights of 0 do not affect the median.
        let data = vec![(1, 10), (2, 0), (3, 0), (4, 0), (5, 20), (6, 0), (7, 10)];
        assert_eq!(weighted_median(data), 5);
    }

    #[test]
    fn test_weighted_median_range() {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            let data: Vec<(i64, u64)> =
                (0..10).map(|_| (rng.random_range(1..100), rng.random_range(10..100))).collect();
            let min = data.iter().min_by_key(|x| x.0).unwrap().0;
            let max = data.iter().max_by_key(|x| x.0).unwrap().0;
            let median = weighted_median(data);
            assert!(median >= min && median <= max);
        }
    }

    #[test]
    fn test_weighted_median_scaled_weights() {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            let data: Vec<(i64, u64)> =
                (0..10).map(|_| (rng.random_range(1..100), rng.random_range(10..100) * 2)).collect();
            let scaled_data: Vec<(i64, u64)> = data.iter().map(|&(t, s)| (t, s * 10)).collect();

            if weighted_median(data.clone()) != weighted_median(scaled_data.clone()) {
                println!("data: {data:?}");
                println!("scaled_data: {scaled_data:?}");
            }
            assert_eq!(weighted_median(data), weighted_median(scaled_data));
        }
    }

    #[test]
    fn test_certificate_order_consensus_gate() {
        let mut rng = TestRng::default();
        let canonical_subdag = test_helpers::sample_subdag(&mut rng);
        let canonical_root =
            canonical_subdag.to_subdag_root().expect("A valid sample subdag must have a computable root");

        // Reverse a round containing multiple certificates.
        let mut reordered_subdag = canonical_subdag.subdag.clone();
        let certificates = reordered_subdag
            .values_mut()
            .find(|certificates| certificates.len() > 1)
            .expect("The sample subdag must contain a round with multiple certificates");
        *certificates = certificates.iter().rev().cloned().collect();

        // The legacy structural check intentionally remains order-insensitive.
        let reordered_subdag =
            Subdag::from(reordered_subdag).expect("Legacy consensus must accept a structurally valid reordered subdag");
        let reordered_root =
            reordered_subdag.to_subdag_root().expect("A structurally valid subdag must have a computable root");
        assert_ne!(canonical_root, reordered_root, "The subdag root depends on certificate insertion order");

        // Enforce canonical certificate order only once V18 activates.
        let v18_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V18)
            .expect("Mainnet must define a V18 activation height");
        assert!(
            canonical_subdag.check_certificate_order(v18_height).is_ok(),
            "A canonically ordered subdag must be accepted"
        );
        if v18_height > 0 {
            assert!(
                reordered_subdag.check_certificate_order(v18_height - 1).is_ok(),
                "Legacy consensus must preserve the historical order-insensitive behavior"
            );
        }
        assert_eq!(
            reordered_subdag
                .check_certificate_order(v18_height)
                .expect_err("V18 must reject a non-canonically ordered subdag")
                .to_string(),
            format!("Subdag certificates are not canonically ordered in block {v18_height}")
        );
    }

    /// `synthesis_limit` must return `None` for any block height that predates V18.
    #[test]
    fn test_synthesis_limit_returns_none_before_v18() {
        let v18_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V18).unwrap();
        let mut rng = TestRng::default();
        let subdag = test_helpers::sample_subdag(&mut rng);

        assert!(subdag.synthesis_limit(0).is_none(), "height 0 must return None");
        if v18_height > 0 {
            assert!(subdag.synthesis_limit(v18_height - 1).is_none(), "height V18-1 must return None");
        }
    }

    /// `synthesis_limit` must return `Some` from V18 through the first V19 block.
    #[test]
    fn test_synthesis_limit_returns_some_from_v18_through_first_v19_block() {
        let v18_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V18).unwrap();
        let v19_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V19).unwrap();
        let mut rng = TestRng::default();
        let subdag = test_helpers::sample_subdag(&mut rng);

        assert!(subdag.synthesis_limit(v18_height).is_some(), "height V18 must return Some");
        assert!(
            subdag.synthesis_limit(v19_height).is_some(),
            "the first V19 block must retain the block-wide synthesis limit"
        );
        if v19_height > v18_height.saturating_add(1) {
            assert!(
                subdag.synthesis_limit(v18_height.saturating_add(1)).is_some(),
                "height V18+1 must return Some while still in V18"
            );
        }
    }

    /// `synthesis_limit` must return `None` after the first V19 block.
    #[test]
    fn test_synthesis_limit_returns_none_after_first_v19_block() {
        let v19_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V19).unwrap();
        // When V19 is unreleased (`u32::MAX`), there is no subsequent height to check.
        if v19_height == u32::MAX {
            return;
        }
        let mut rng = TestRng::default();
        let subdag = test_helpers::sample_subdag(&mut rng);

        assert!(subdag.synthesis_limit(v19_height.saturating_add(1)).is_none(), "height V19+1 must return None");
    }

    /// `spend_limit` must return `None` for any block height that predates V16.
    #[test]
    fn test_spend_limit_returns_none_before_v16() {
        let v16_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap();
        let mut rng = TestRng::default();
        let subdag = test_helpers::sample_subdag(&mut rng);

        assert!(subdag.spend_limit(0).is_none(), "height 0 must return None");
        if v16_height > 0 {
            assert!(subdag.spend_limit(v16_height - 1).is_none(), "height V16-1 must return None");
        }
    }

    /// `spend_limit` must return `Some` for any block height at or after V16.
    #[test]
    fn test_spend_limit_returns_some_at_and_after_v16() {
        let v16_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap();
        let mut rng = TestRng::default();
        let subdag = test_helpers::sample_subdag(&mut rng);

        assert!(subdag.spend_limit(v16_height).is_some(), "height V16 must return Some");
        assert!(subdag.spend_limit(v16_height.saturating_add(1)).is_some(), "height V16+1 must return Some");
        assert!(subdag.spend_limit(u32::MAX).is_some(), "u32::MAX must return Some");
    }

    /// A subdag with zero certificates must produce a spend limit of 0 at V16.
    #[test]
    fn test_spend_limit_zero_certificates() {
        let v16_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap();
        // from_unchecked bypasses structural validation; spend_limit only reads cert counts.
        let empty_subdag: Subdag<CurrentNetwork> = Subdag::from_unchecked(BTreeMap::new());
        assert_eq!(empty_subdag.spend_limit(v16_height), Some(0));
    }

    /// Doubling the number of certificates must double the spend limit.
    #[test]
    fn test_spend_limit_proportional_to_cert_count() {
        let v16_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap();
        let mut rng = TestRng::default();

        let n: usize = 10;
        let subdag_n = subdag_with_cert_count(n, &mut rng);
        let subdag_2n = subdag_with_cert_count(2 * n, &mut rng);

        let limit_n = subdag_n.spend_limit(v16_height).unwrap();
        let limit_2n = subdag_2n.spend_limit(v16_height).unwrap();

        assert!(limit_2n == 2 * limit_n, "limit_2n={limit_2n} limit_n={limit_n}");
    }

    /// `spend_limit` must be monotonically non-decreasing as certificate count grows.
    #[test]
    fn test_spend_limit_monotone_in_cert_count() {
        let v16_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V16).unwrap();
        let mut rng = TestRng::default();

        let mut previous = 0u64;
        for n in 0..=20 {
            let limit = subdag_with_cert_count(n, &mut rng).spend_limit(v16_height).unwrap();
            assert!(limit >= previous, "spend_limit must not decrease: n={n}, limit={limit}, previous={previous}");
            previous = limit;
        }
    }

    /// Minimum certificates must be equal to 2*(f+1) for N=3f+1+k with 0<=k<3.
    #[test]
    fn test_min_certificates() {
        for n in 1u16..=200 {
            let n_u64 = n as u64;
            let min_certs = n_u64.saturating_add(2).saturating_div(3).saturating_mul(2);
            let f = n_u64.saturating_sub(1) / 3;
            assert_eq!(min_certs, 2 * (f + 1), "min_certificates must equal 2*(f+1) for N={n}");
            assert_eq!(Subdag::<CurrentNetwork>::min_certificates(n), min_certs);
        }
    }

    /// The bytes of a subdag with two certificates at round 1 and the leader certificate at round 2, encoded as hex.
    const PINNED_SUBDAG_HEX: &str = "010200000001000000000000000200010140ea15565adc7867ce4b07ce7f7ae018e3506774fa03fe802ef1c09f219349011491bd71c3c68aac237fd153ee0120ea18ef86f578566a48f662dbb87b48c80d01000000000000001092d866000000002261cd1b0a685d78f942e283367d503ffa4f06b21e2ba28f92ecd2e5613236040100000002e023afa1c5184ea671ce8e41ea97fb83beb0796c21bed2a77c808b4947ff17047766554433221100efcdab896745230100006521aee7749866239f3a47f3dd33fdaf249fd64c01cb6973fa0574f61d851702a873a275ec0751072954dda8845958ec16524a5f073618f398ece5db8f0123003ab4ca050db50986cdef8488e88a81e3334643549ffb2b4f821fbf6796a4121193d217533c3597df44df85963349b5ffc3ec2ca2be33dace0633c353aaf8ac0c0100918ca052422c3afda39695da4e52b25298be63c5ac1b71f77891b001808ba10222c14b38621f6f6746930b38085d4e6160114499b7a2da09a3bdf7ab6d9e2202fe4178d26209f9aeb480001105db11c010a8b8efbaa1e2590a832a8d6ce1f40be6f6b6f4553920cc3c9587f5289b677222f4c152bf5666ca0bb751686b7fd30701018eb70425f24e428e95e5524e1e940d2f87cabe33a41c94a618580a89344eda09cef764eb9abd1170f3e9647f1fd2000de4775e831401095a7a83bb0d3b2c321201000000000000001192d866000000002261cd1b0a685d78f942e283367d503ffa4f06b21e2ba28f92ecd2e5613236040100000001887766554433221100112233445566778899aabbccddeeff00004e164b3911ae8a0f3df7144f54e088917ee7ce107781fd165c580125aea836032e81cb3bb4e47d3ff5fc31a645065631cc3c685c0bbdada792a0ec24d551b102fe4178d26209f9aeb480001105db11c010a8b8efbaa1e2590a832a8d6ce1f40be6f6b6f4553920cc3c9587f5289b677222f4c152bf5666ca0bb751686b7fd30701005ea64492d92d418e1f00941eaa65c072ab61ff23993a662a44173b58fbf56700ed4512e18b420930b0719d908495cd1dc7b98ee41424d990e3bea560256795043331797a1f45f18d9c18cfb940bc4fdb6d430f034a1a05ae3ec6ee5665ed820009d14d4a3d01532aa30a09d2e60a75f19f969aa29336791f8dd614e60a885c100200000000000000010001013f6e5fc69f4ac001448912697fde8177426ef1e49695f32c02e506839bb36a05e39f4cfabb2db4d1ca8cada3d7185398bda6fb847db328b92e12b126a8955b0202000000000000001292d866000000002261cd1b0a685d78f942e283367d503ffa4f06b21e2ba28f92ecd2e561323604030000000001887766554433221100112233445566778899aabbccddeeff02e023afa1c5184ea671ce8e41ea97fb83beb0796c21bed2a77c808b4947ff17047766554433221100efcdab8967452301020040ea15565adc7867ce4b07ce7f7ae018e3506774fa03fe802ef1c09f219349018eb70425f24e428e95e5524e1e940d2f87cabe33a41c94a618580a89344eda099226b6fffdd8ec94bc79c7e3d4994b2f4eed9b6b2fc8dbc8af91952f551c6502f1815e8b041bc31131ad693e851cad956c8bebff30ebabb3e8a6c257231e7c033331797a1f45f18d9c18cfb940bc4fdb6d430f034a1a05ae3ec6ee5665ed820009d14d4a3d01532aa30a09d2e60a75f19f969aa29336791f8dd614e60a885c1001006425f70f71824abb4d3d10dfb929c04be707498b586fac42094268bae437d70346194461f6bd5fda5d58f7cd2caa7c729284a925e3d574aa9529f01b5c8a57023ab4ca050db50986cdef8488e88a81e3334643549ffb2b4f821fbf6796a4121193d217533c3597df44df85963349b5ffc3ec2ca2be33dace0633c353aaf8ac0c";

    /// The subdag root of the subdag in [`PINNED_SUBDAG_HEX`].
    const PINNED_SUBDAG_ROOT: &str =
        "1977789481183907494829174560281284538298855711619556722255506837113826492584field";

    /// The batch digest of each certificate of the subdag in [`PINNED_SUBDAG_HEX`] in order, encoded as hex.
    const PINNED_BATCH_DIGESTS_HEX: [&str; 3] = [
        "d510d24b3de57b7565012586d5fc5dfbddd5f8d4753430646730cbdd7ac019afe6904bb520ac16ba718c6e77615582f1a0ea175f7d77ba2766d0ec5eba114beb",
        "3dc5076a6434c4f8a746afd2a64514877f5fd9bd58deb7196fe3eec3defe84d748ba390faf7d9bc3f9ece70b0bbad0f312f6d8960db9e18a0130cec600931629",
        "97c545eac6fd2b82ae90bf0a6810031fa66ce9ebdb03b1cfc2d368c1ed87e345c35f4a1501985dcd83007c4a15d3b457fa970f0838d4dd7fb067196fa3f19f26",
    ];

    /// The digest subdag root of the subdag in [`PINNED_SUBDAG_HEX`], encoded as hex.
    const PINNED_SUBDAG_DIGEST_ROOT_HEX: &str = "6dd159157ea32a470afe5426b09180462edcc2d98767fce3a21209ec88692d17a22f175566a66d507b149a5ef4f9a4b0310d7c73a2bd6701dbc3cc926e339f1b";

    /// The digest subdag root of a subdag without rounds, encoded as hex.
    const PINNED_EMPTY_SUBDAG_DIGEST_ROOT_HEX: &str = "032af665e04aa0a3732ea62028a64cf9631e1e673979fcaf0ff2d165994153c5aba86744ab50c5352aa58aa15500eb93d2307d10d88cf9612cb95797a6ba07bd";

    /// Returns the bytes encoded by the hex string `hex`.
    fn decode_hex(hex: &str) -> Vec<u8> {
        // The hex constants in these tests are well-formed, so `unwrap` does not panic.
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    /// Returns the lowercase hex string of the given bytes.
    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Returns the certificates of the subdag in [`PINNED_SUBDAG_HEX`] in order: two at round 1, then the leader.
    fn pinned_certificates() -> [BatchCertificate<CurrentNetwork>; 3] {
        // The pinned bytes encode a valid subdag with three certificates, so the `unwrap`s do not panic.
        let subdag = Subdag::<CurrentNetwork>::read_le(&decode_hex(PINNED_SUBDAG_HEX)[..]).unwrap();
        subdag.certificates().cloned().collect::<Vec<_>>().try_into().ok().unwrap()
    }

    /// Returns the subdag that holds the given certificates in the given rounds, without checks.
    fn subdag_of(rounds: &[(u64, &[&BatchCertificate<CurrentNetwork>])]) -> Subdag<CurrentNetwork> {
        Subdag::from_unchecked(
            rounds
                .iter()
                .map(|(round, certificates)| {
                    (*round, certificates.iter().map(|certificate| (*certificate).clone()).collect())
                })
                .collect(),
        )
    }

    /// Returns a signature that no key made, with the compute key of the author of the given certificate.
    fn sample_signature(
        certificate: &BatchCertificate<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Signature<CurrentNetwork> {
        Signature::from((Scalar::rand(rng), Scalar::rand(rng), certificate.batch_header().signature().compute_key()))
    }

    /// Returns the certificate with the contents of `certificate`, whose batch header holds the same batch ID and a
    /// timestamp that is one second later.
    fn with_later_timestamp(certificate: &BatchCertificate<CurrentNetwork>) -> BatchCertificate<CurrentNetwork> {
        let header = certificate.batch_header();
        let header = BatchHeader::from_unchecked(
            header.author(),
            header.batch_id(),
            header.round(),
            header.timestamp() + 1,
            header.committee_id(),
            header.transmission_ids().clone(),
            header.previous_certificate_ids().clone(),
            *header.signature(),
        );
        // The certificate holds a signature, so `unwrap` does not panic.
        BatchCertificate::from_unchecked(header, certificate.signatures().copied().collect()).unwrap()
    }

    #[test]
    fn test_pinned_subdag_digest_root() -> Result<()> {
        let bytes = decode_hex(PINNED_SUBDAG_HEX);
        let subdag = Subdag::<CurrentNetwork>::read_le(&bytes[..])?;
        assert_eq!(subdag.to_bytes_le()?, bytes);
        assert_eq!(subdag.keys().copied().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(subdag.to_subdag_root()?.to_string(), PINNED_SUBDAG_ROOT);

        // Check the batch digest of each certificate.
        let digests = subdag
            .certificates()
            .map(|certificate| certificate.batch_header().to_digest())
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(digests.iter().map(|digest| encode_hex(digest)).collect::<Vec<_>>(), PINNED_BATCH_DIGESTS_HEX);

        // Check the digest subdag root.
        let root = subdag.to_subdag_digest_root()?;
        assert_eq!(encode_hex(&root), PINNED_SUBDAG_DIGEST_ROOT_HEX);

        // The tree has one leaf for each round: the batch digest of each certificate of the round in order.
        let leaves = [[digests[0], digests[1]].concat(), digests[2].to_vec()];
        assert_eq!(root, Blake2bMerkleTree::<SUBDAG_CERTIFICATES_DEPTH>::root_of(b"AleoSubdagRoot00", &leaves)?);
        assert_eq!(SUBDAG_CERTIFICATES_DEPTH, 16);

        // A check outside of these tests reads these lines, which `--nocapture` shows, to recompute the values.
        println!("VECTOR subdag {PINNED_SUBDAG_HEX}");
        for (i, digest) in PINNED_BATCH_DIGESTS_HEX.iter().enumerate() {
            println!("VECTOR subdag.batch_digest.{i} {digest}");
        }
        println!("VECTOR subdag.digest_root {PINNED_SUBDAG_DIGEST_ROOT_HEX}");
        Ok(())
    }

    #[test]
    fn test_pinned_empty_subdag_digest_root() -> Result<()> {
        let root = Subdag::<CurrentNetwork>::from_unchecked(BTreeMap::new()).to_subdag_digest_root()?;
        assert_eq!(encode_hex(&root), PINNED_EMPTY_SUBDAG_DIGEST_ROOT_HEX);

        let no_leaves: [&[u8]; 0] = [];
        assert_eq!(root, Blake2bMerkleTree::<SUBDAG_CERTIFICATES_DEPTH>::root_of(b"AleoSubdagRoot00", &no_leaves)?);
        println!("VECTOR empty.subdag_root {PINNED_EMPTY_SUBDAG_DIGEST_ROOT_HEX}");
        Ok(())
    }

    #[test]
    fn test_subdag_digest_root_binds_the_certificates() -> Result<()> {
        let rng = &mut TestRng::default();

        let [a, b, leader] = pinned_certificates();
        let other = snarkvm_ledger_narwhal_batch_certificate::test_helpers::sample_batch_certificate_for_round(2, rng);
        let expected = subdag_of(&[(1, &[&a, &b]), (2, &[&leader])]).to_subdag_digest_root()?;
        assert_eq!(encode_hex(&expected), PINNED_SUBDAG_DIGEST_ROOT_HEX);

        let subdags = [
            // Two certificates of a round swap.
            subdag_of(&[(1, &[&b, &a]), (2, &[&leader])]),
            // A certificate moves to another round.
            subdag_of(&[(1, &[&a]), (2, &[&b, &leader])]),
            subdag_of(&[(1, &[&a]), (2, &[&leader, &b])]),
            // Each certificate has its own round.
            subdag_of(&[(1, &[&a]), (2, &[&b]), (3, &[&leader])]),
            // All certificates have one round.
            subdag_of(&[(1, &[&a, &b, &leader])]),
            // Two rounds swap.
            subdag_of(&[(1, &[&leader]), (2, &[&a, &b])]),
            // A certificate is appended to a round, or in a new round.
            subdag_of(&[(1, &[&a, &b, &other]), (2, &[&leader])]),
            subdag_of(&[(1, &[&a, &b]), (2, &[&leader, &other])]),
            subdag_of(&[(1, &[&a, &b]), (2, &[&leader]), (3, &[&other])]),
            // A certificate is replaced.
            subdag_of(&[(1, &[&a, &other]), (2, &[&leader])]),
            // A certificate or a round is removed.
            subdag_of(&[(1, &[&a]), (2, &[&leader])]),
            subdag_of(&[(1, &[&a, &b])]),
            subdag_of(&[(1, &[]), (2, &[&leader])]),
            subdag_of(&[]),
        ];
        let mut roots = subdags.iter().map(Subdag::to_subdag_digest_root).collect::<Result<Vec<_>>>()?;
        roots.push(expected);
        for (i, root) in roots.iter().enumerate() {
            assert!(!roots[i + 1..].contains(root), "root {i} is not unique");
        }
        Ok(())
    }

    #[test]
    fn test_subdag_digest_root_binds_the_batch_header_contents() -> Result<()> {
        let [a, b, leader] = pinned_certificates();
        let subdag = subdag_of(&[(1, &[&a, &b]), (2, &[&leader])]);

        // A certificate with another timestamp, which holds the batch ID of the original.
        let changed = with_later_timestamp(&b);
        assert_eq!(changed.id(), b.id());
        let changed_subdag = subdag_of(&[(1, &[&a, &changed]), (2, &[&leader])]);

        // The subdag root is over the batch IDs that the certificates hold. The digest subdag root is over the
        // contents of the batch headers.
        assert_eq!(changed_subdag.to_subdag_root()?, subdag.to_subdag_root()?);
        assert_ne!(changed_subdag.to_subdag_digest_root()?, subdag.to_subdag_digest_root()?);
        Ok(())
    }

    #[test]
    fn test_subdag_digest_root_does_not_bind_signatures_or_round_keys() -> Result<()> {
        let rng = &mut TestRng::default();

        let [a, b, leader] = pinned_certificates();
        let expected = subdag_of(&[(1, &[&a, &b]), (2, &[&leader])]).to_subdag_digest_root()?;

        // Replace the signatures of each certificate.
        let resigned = [&a, &b, &leader].map(|certificate| {
            let signatures = [sample_signature(certificate, rng), sample_signature(certificate, rng)];
            // The certificate holds two signatures, so `unwrap` does not panic.
            BatchCertificate::from_unchecked(certificate.batch_header().clone(), signatures.into_iter().collect())
                .unwrap()
        });
        for (certificate, resigned) in [&a, &b, &leader].into_iter().zip_eq(&resigned) {
            assert_ne!(certificate.to_bytes_le()?, resigned.to_bytes_le()?);
        }
        let subdag = subdag_of(&[(1, &[&resigned[0], &resigned[1]]), (2, &[&resigned[2]])]);
        assert_eq!(subdag.to_subdag_digest_root()?, expected);

        // A leaf does not hold the round under which the subdag holds its certificates. Each batch digest binds
        // the round of its batch header.
        let subdag = subdag_of(&[(7, &[&a, &b]), (9, &[&leader])]);
        assert_eq!(subdag.to_subdag_digest_root()?, expected);
        Ok(())
    }
}
