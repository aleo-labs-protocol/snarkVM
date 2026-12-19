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

impl<N: Network> Solutions<N> {
    /// Returns the solutions root.
    pub fn to_solutions_root(&self) -> Result<Field<N>> {
        match &self.solutions {
            Some(solutions) => solutions.to_accumulator_point(),
            None => Ok(Field::<N>::zero()),
        }
    }

    /// Returns the digest solutions root: the BLAKE2b-512 digest, under `SOLUTIONS_ROOT_PERSONALIZATION`, of the
    /// number of solutions as a `u32`, then the bytes of each solution in order.
    ///
    /// The absence of solutions has the digest of the number 0.
    pub fn to_solutions_digest_root(&self) -> Result<[u8; 64]> {
        let mut hasher = Blake2b512::new(&SOLUTIONS_ROOT_PERSONALIZATION);
        // Write the number of solutions.
        u32::try_from(self.len())?.write_le(&mut hasher)?;
        // Write the solutions.
        if let Some(solutions) = &self.solutions {
            for solution in solutions.values() {
                solution.write_le(&mut hasher)?;
            }
        }
        Ok(hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::account::Address;
    use snarkvm_ledger_puzzle::{PartialSolution, Solution};

    type CurrentNetwork = console::network::MainnetV0;

    /// The digest solutions root of a block without solutions, encoded as hex.
    const PINNED_NO_SOLUTIONS_DIGEST_ROOT_HEX: &str = "29aed43654e9f1e4ae2b57f58971bf6d2676a0636dc1751fbc21918ab78cf3eb62e1cbe218091178e812c49397ca7b6992a41d2bc050a6806e2746de80e64d20";

    /// The digest solutions root of `pinned_solution(1, 100)`, `pinned_solution(2, 200)` and
    /// `pinned_solution(3, 300)` in order, encoded as hex.
    const PINNED_SOLUTIONS_DIGEST_ROOT_HEX: &str = "384115c09c154ba7e1e7b78d285a136a164be9ca75afa27dc64b6a4934070ba3fea82313366e1ba1c430480ce08c6658fe3c0e3c98dbe994efb4eb5fd1dabf9d";

    /// Returns the solutions that hold the given solutions in order.
    fn solutions_of(solutions: &[Solution<CurrentNetwork>]) -> Result<Solutions<CurrentNetwork>> {
        Solutions::new(PuzzleSolutions::new(solutions.to_vec())?)
    }

    /// Returns the solution with the given counter and target, for a fixed epoch hash and address.
    fn pinned_solution(counter: u64, target: u64) -> Result<Solution<CurrentNetwork>> {
        let epoch_hash = <CurrentNetwork as Network>::BlockHash::from_legacy_field(Field::from_u64(7));
        let address = Address::new(CurrentNetwork::g_powers()[0]);
        Ok(Solution::new(PartialSolution::new(epoch_hash, address, counter)?, target))
    }

    /// Returns the digest solutions root, from the number of solutions and the bytes of each solution.
    fn expected_digest_root(solutions: &[Solution<CurrentNetwork>]) -> Result<(Vec<u8>, [u8; 64])> {
        let mut preimage = u32::try_from(solutions.len())?.to_le_bytes().to_vec();
        for solution in solutions {
            // The bytes of a solution are the epoch hash, the address, the counter and the target.
            let bytes = [
                solution.epoch_hash().to_bytes_le()?,
                solution.address().to_bytes_le()?,
                solution.counter().to_le_bytes().to_vec(),
                solution.target().to_le_bytes().to_vec(),
            ]
            .concat();
            assert_eq!(bytes, solution.to_bytes_le()?);
            preimage.extend_from_slice(&bytes);
        }
        let root = Blake2b512::hash(&preimage, b"AleoSolutionsRt0");
        Ok((preimage, root))
    }

    #[test]
    fn test_pinned_solutions_digest_root() -> Result<()> {
        let solutions = [pinned_solution(1, 100)?, pinned_solution(2, 200)?, pinned_solution(3, 300)?];
        let root = solutions_of(&solutions)?.to_solutions_digest_root()?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_SOLUTIONS_DIGEST_ROOT_HEX);

        let (preimage, expected) = expected_digest_root(&solutions)?;
        assert_eq!(preimage.len(), 4 + 3 * (32 + 32 + 8 + 8));
        assert_eq!(root, expected);
        crate::test_helpers::print_vector("synthetic.solutions_preimage", &preimage);
        crate::test_helpers::print_vector("synthetic.solutions_root", &root);
        Ok(())
    }

    #[test]
    fn test_pinned_no_solutions_digest_root() -> Result<()> {
        // The absence of solutions has the digest of the number 0.
        let root = Solutions::<CurrentNetwork>::from(None).to_solutions_digest_root()?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_NO_SOLUTIONS_DIGEST_ROOT_HEX);
        assert_eq!(root, Blake2b512::hash(&[0u8; 4], b"AleoSolutionsRt0"));
        assert_eq!(root, expected_digest_root(&[])?.1);
        // It is not the digest of an empty input.
        assert_ne!(root, Blake2b512::hash(&[], b"AleoSolutionsRt0"));

        // The mainnet genesis block has no solutions.
        if let Some(block) = crate::test_helpers::shipped_genesis_block() {
            assert_eq!(block.solutions().len(), 0);
            assert_eq!(block.solutions().to_solutions_digest_root()?, root);
        }
        crate::test_helpers::print_vector("mainnet_genesis.solutions_root", &root);
        Ok(())
    }

    #[test]
    fn test_solutions_digest_root_is_the_digest_of_the_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        let solutions = crate::solutions::serialize::tests::sample_solutions(rng);
        let list: Vec<_> = solutions.iter().flat_map(|solutions| solutions.values()).copied().collect();
        assert_eq!(list.len(), solutions.len());
        assert_eq!(solutions.to_solutions_digest_root()?, expected_digest_root(&list)?.1);
        Ok(())
    }

    #[test]
    fn test_solutions_digest_root_binds_each_solution() -> Result<()> {
        let [a, b, c, d] =
            [pinned_solution(1, 100)?, pinned_solution(2, 200)?, pinned_solution(3, 300)?, pinned_solution(4, 400)?];
        let solutions = solutions_of(&[a, b, c])?;

        // A solution with another target has the same solution ID.
        let other_target = Solution::new(*b.partial_solution(), b.target() + 1);
        assert_eq!(other_target.id(), b.id());
        let other_address = Address::new(CurrentNetwork::g_powers()[1]);
        let other_epoch_hash = <CurrentNetwork as Network>::BlockHash::from_legacy_field(Field::from_u64(8));

        let lists = [
            vec![a, b, c],
            // The target of a solution changes.
            vec![a, other_target, c],
            // The counter, the address and the epoch hash of a solution change.
            vec![a, pinned_solution(5, 200)?, c],
            vec![a, Solution::new(PartialSolution::new(b.epoch_hash(), other_address, b.counter())?, b.target()), c],
            vec![a, Solution::new(PartialSolution::new(other_epoch_hash, b.address(), b.counter())?, b.target()), c],
            // Two solutions swap.
            vec![a, c, b],
            vec![b, a, c],
            // A solution is appended.
            vec![a, b, c, d],
            // A solution is removed.
            vec![a, b],
            vec![b, c],
            vec![a],
        ];
        let mut roots =
            lists.iter().map(|list| solutions_of(list)?.to_solutions_digest_root()).collect::<Result<Vec<_>>>()?;
        // There are no solutions.
        roots.push(Solutions::<CurrentNetwork>::from(None).to_solutions_digest_root()?);
        for (i, root) in roots.iter().enumerate() {
            assert!(!roots[i + 1..].contains(root), "root {i} is not unique");
        }

        // The solutions root is over the solution IDs, and does not change with the target.
        assert_eq!(solutions_of(&lists[1])?.to_solutions_root()?, solutions.to_solutions_root()?);
        assert_ne!(solutions_of(&lists[5])?.to_solutions_root()?, solutions.to_solutions_root()?);
        Ok(())
    }
}
