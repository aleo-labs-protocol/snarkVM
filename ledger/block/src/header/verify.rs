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

#![allow(clippy::too_many_arguments)]

use super::*;

impl<N: Network> Header<N> {
    /// Ensures the block header is correct.
    ///
    /// `expected_commitments_root` is the commitments root that the header must have, or `None` if it must have
    /// none. The caller computes it without the header.
    pub fn verify(
        &self,
        expected_previous_state_root: N::StateRoot,
        expected_transactions_root: Field<N>,
        expected_finalize_root: Field<N>,
        expected_ratifications_root: Field<N>,
        expected_solutions_root: Field<N>,
        expected_subdag_root: Field<N>,
        expected_commitments_root: Option<CommitmentsRoot<N>>,
        expected_round: u64,
        expected_height: u32,
        expected_cumulative_weight: u128,
        expected_cumulative_proof_target: u128,
        expected_coinbase_target: u64,
        expected_proof_target: u64,
        expected_last_coinbase_target: u64,
        expected_last_coinbase_timestamp: i64,
        expected_timestamp: i64,
        current_timestamp: i64,
    ) -> Result<()> {
        // Ensure the block header is well-formed.
        if let Err(err) = self.check_validity() {
            anyhow::bail!("Header is malformed in block {expected_height}: {err}");
        }

        // Ensure the previous state root is correct.
        ensure!(
            self.previous_state_root == expected_previous_state_root,
            "Previous state root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.previous_state_root,
            expected_previous_state_root
        );
        // Ensure the transactions root is correct.
        ensure!(
            self.transactions_root == expected_transactions_root,
            "Transactions root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.transactions_root,
            expected_transactions_root
        );
        // Ensure the finalize root is correct.
        ensure!(
            self.finalize_root == expected_finalize_root,
            "Finalize root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.finalize_root,
            expected_finalize_root
        );
        // Ensure the ratifications root is correct.
        ensure!(
            self.ratifications_root == expected_ratifications_root,
            "Ratifications root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.ratifications_root,
            expected_ratifications_root
        );
        // Ensure the solutions root is correct.
        ensure!(
            self.solutions_root == expected_solutions_root,
            "Solutions root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.solutions_root,
            expected_solutions_root
        );
        // Ensure the subdag root is correct.
        ensure!(
            self.subdag_root == expected_subdag_root,
            "Subdag root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.subdag_root,
            expected_subdag_root
        );
        // Ensure the commitments root is correct.
        match (self.commitments_root, expected_commitments_root) {
            (None, None) => (),
            (Some(found), None) => {
                bail!("Commitments root is present in block {expected_height} (found '{found}', expected none)")
            }
            (None, Some(expected)) => {
                bail!("Commitments root is missing in block {expected_height} (expected '{expected}')")
            }
            (Some(found), Some(expected)) => ensure!(
                found == expected,
                "Commitments root is incorrect in block {expected_height} (found '{found}', expected '{expected}')"
            ),
        }
        // Ensure the block metadata is correct.
        self.metadata.verify(
            expected_round,
            expected_height,
            expected_cumulative_weight,
            expected_cumulative_proof_target,
            expected_coinbase_target,
            expected_proof_target,
            expected_last_coinbase_target,
            expected_last_coinbase_timestamp,
            expected_timestamp,
            current_timestamp,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    /// Verifies `header` against its own fields, and against `expected_commitments_root`.
    fn verify_with(
        header: &Header<CurrentNetwork>,
        expected_commitments_root: Option<CommitmentsRoot<CurrentNetwork>>,
    ) -> Result<()> {
        header.verify(
            header.previous_state_root(),
            header.transactions_root(),
            header.finalize_root(),
            header.ratifications_root(),
            header.solutions_root(),
            header.subdag_root(),
            expected_commitments_root,
            header.round(),
            header.height(),
            header.cumulative_weight(),
            header.cumulative_proof_target(),
            header.coinbase_target(),
            header.proof_target(),
            header.last_coinbase_target(),
            header.last_coinbase_timestamp(),
            header.timestamp(),
            header.timestamp(),
        )
    }

    #[test]
    fn test_verify_commitments_root() -> Result<()> {
        let rng = &mut TestRng::default();

        let header_v1 = crate::header::test_helpers::pinned_v1_header();
        let header_v2 = crate::header::test_helpers::sample_block_header_v2(rng);
        let commitments_root = header_v2.commitments_root().unwrap();
        let other_root = CommitmentsRoot::rand(rng);
        assert_ne!(commitments_root, other_root);

        // A header verifies only against its own commitments root, or against none if it has none.
        verify_with(&header_v1, None)?;
        verify_with(&header_v2, Some(commitments_root))?;

        let error = verify_with(&header_v1, Some(commitments_root)).unwrap_err();
        assert!(error.to_string().contains("Commitments root is missing"), "{error}");
        let error = verify_with(&header_v2, None).unwrap_err();
        assert!(error.to_string().contains("Commitments root is present"), "{error}");
        let error = verify_with(&header_v2, Some(other_root)).unwrap_err();
        assert!(error.to_string().contains("Commitments root is incorrect"), "{error}");
        Ok(())
    }
}
