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
    /// Ensures the block header is correct. Rejects a version 2 header.
    pub fn verify(
        &self,
        expected_previous_state_root: N::StateRoot,
        expected_transactions_root: Field<N>,
        expected_finalize_root: Field<N>,
        expected_ratifications_root: Field<N>,
        expected_solutions_root: Field<N>,
        expected_subdag_root: Field<N>,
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

        // Retrieve the roots of the version 1 header.
        let HeaderRoots::V1 { transactions_root, finalize_root, ratifications_root, solutions_root, subdag_root } =
            &self.roots
        else {
            bail!("Header version {} is not supported in block {expected_height}", self.version());
        };

        // Ensure the previous state root is correct.
        ensure!(
            self.previous_state_root == expected_previous_state_root,
            "Previous state root is incorrect in block {expected_height} (found '{}', expected '{}')",
            self.previous_state_root,
            expected_previous_state_root
        );
        // Ensure the transactions root is correct.
        ensure!(
            *transactions_root == expected_transactions_root,
            "Transactions root is incorrect in block {expected_height} (found '{}', expected '{}')",
            transactions_root,
            expected_transactions_root
        );
        // Ensure the finalize root is correct.
        ensure!(
            *finalize_root == expected_finalize_root,
            "Finalize root is incorrect in block {expected_height} (found '{}', expected '{}')",
            finalize_root,
            expected_finalize_root
        );
        // Ensure the ratifications root is correct.
        ensure!(
            *ratifications_root == expected_ratifications_root,
            "Ratifications root is incorrect in block {expected_height} (found '{}', expected '{}')",
            ratifications_root,
            expected_ratifications_root
        );
        // Ensure the solutions root is correct.
        ensure!(
            *solutions_root == expected_solutions_root,
            "Solutions root is incorrect in block {expected_height} (found '{}', expected '{}')",
            solutions_root,
            expected_solutions_root
        );
        // Ensure the subdag root is correct.
        ensure!(
            *subdag_root == expected_subdag_root,
            "Subdag root is incorrect in block {expected_height} (found '{}', expected '{}')",
            subdag_root,
            expected_subdag_root
        );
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
    use crate::header::test_helpers::{pinned_v1_header, pinned_v2_header, sample_block_header_v2};

    type CurrentNetwork = console::network::MainnetV0;

    /// Verifies `header` against the previous state root and the metadata of `expected`, and the given roots.
    fn verify(
        header: &Header<CurrentNetwork>,
        expected: &Header<CurrentNetwork>,
        expected_roots: [Field<CurrentNetwork>; 5],
    ) -> Result<()> {
        header.verify(
            expected.previous_state_root(),
            expected_roots[0],
            expected_roots[1],
            expected_roots[2],
            expected_roots[3],
            expected_roots[4],
            expected.round(),
            expected.height(),
            expected.cumulative_weight(),
            expected.cumulative_proof_target(),
            expected.coinbase_target(),
            expected.proof_target(),
            expected.last_coinbase_target(),
            expected.last_coinbase_timestamp(),
            expected.timestamp(),
            expected.timestamp(),
        )
    }

    /// Returns the roots of a version 1 header.
    fn roots_of(header: &Header<CurrentNetwork>) -> Result<[Field<CurrentNetwork>; 5]> {
        Ok([
            header.transactions_root().to_legacy_field()?,
            header.finalize_root().to_legacy_field()?,
            header.ratifications_root().to_legacy_field()?,
            header.solutions_root().to_legacy_field()?,
            header.subdag_root().to_legacy_field()?,
        ])
    }

    #[test]
    fn test_verify_version_1() -> Result<()> {
        let rng = &mut TestRng::default();

        let header = pinned_v1_header();
        let roots = roots_of(&header)?;

        // The header verifies against its own values.
        verify(&header, &header, roots)?;

        // The header does not verify against another root.
        let messages = [
            "Transactions root is incorrect in block 1000000",
            "Finalize root is incorrect in block 1000000",
            "Ratifications root is incorrect in block 1000000",
            "Solutions root is incorrect in block 1000000",
            "Subdag root is incorrect in block 1000000",
        ];
        for (index, message) in messages.into_iter().enumerate() {
            let mut expected_roots = roots;
            expected_roots[index] = Field::rand(rng);
            let error = verify(&header, &header, expected_roots).unwrap_err();
            let found_and_expected = format!("(found '{}', expected '{}')", roots[index], expected_roots[index]);
            assert_eq!(error.to_string(), format!("{message} {found_and_expected}"));
        }
        Ok(())
    }

    #[test]
    fn test_verify_rejects_version_2() -> Result<()> {
        let rng = &mut TestRng::default();

        // The version 1 header with the same previous state root and metadata verifies against these values.
        let header_v1 = pinned_v1_header();
        let roots = roots_of(&header_v1)?;
        verify(&header_v1, &header_v1, roots)?;

        let header_v2 = pinned_v2_header();
        assert_eq!(header_v2.previous_state_root(), header_v1.previous_state_root());
        assert_eq!(header_v2.metadata(), header_v1.metadata());
        let error = verify(&header_v2, &header_v1, roots).unwrap_err();
        assert_eq!(error.to_string(), "Header is malformed in block 1000000: Block header version 2 is not supported");

        // A version 2 header does not verify against any roots.
        let header_v2 = sample_block_header_v2(rng);
        assert!(verify(&header_v2, &header_v2, roots).is_err());
        assert!(verify(&header_v2, &header_v2, [Field::zero(); 5]).is_err());
        assert!(verify(&header_v2, &header_v2, core::array::from_fn(|_| Field::rand(rng))).is_err());
        Ok(())
    }
}
