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

use snarkvm_console_collections::{
    blake2s_merkle_tree::{Blake2sMerklePath, Blake2sMerkleTree},
    merkle_tree::MerklePath,
};
use snarkvm_console_network::BHPMerkleTree;

/// The depth of the Merkle tree for the blocks.
pub const BLOCKS_DEPTH: u8 = 32;
/// The depth of the Merkle tree for record commitments.
pub const COMMITMENTS_DEPTH: u8 = 32;
/// The BLAKE2s personalization of the Merkle tree for record commitments.
pub const COMMITMENTS_PERSONALIZATION: [u8; 8] = *b"Aleo_RCT";
/// The depth of the Merkle tree for the block header.
pub const HEADER_DEPTH: u8 = 3;
/// The depth of the Merkle tree for finalize operations in a transaction.
/// A transaction can include at most `2^FINALIZE_ID_DEPTH` finalize operations total (across *all* transitions).
/// Note that `MAX_WRITES * MAX_TRANSITIONS` can exceed that Merkle-tree capacity.
pub const FINALIZE_ID_DEPTH: u8 = TRANSACTION_DEPTH + 4; // '+ 4' is to support an average of 16 finalize operations per transition.
/// The depth of the Merkle tree for finalize operations in a block.
pub const FINALIZE_OPERATIONS_DEPTH: u8 = TRANSACTIONS_DEPTH;
/// The depth of the Merkle tree for the ratifications in a block.
pub const RATIFICATIONS_DEPTH: u8 = 16;
/// The depth the Merkle tree for the subdag certificates in a block.
pub const SUBDAG_CERTIFICATES_DEPTH: u8 = 16;
/// The depth of the Merkle tree for transactions in a block.
/// Note: The technical limit is 2^20 - 1 transactions, to allow compatibility with the
/// finalize operations tree, which requires 1 leaf for the ratified finalize ID.
pub const TRANSACTIONS_DEPTH: u8 = 20;
/// The depth of the Merkle tree for the transaction.
pub const TRANSACTION_DEPTH: u8 = 5;
/// The depth of the Merkle tree for the transition.
pub const TRANSITION_DEPTH: u8 = 5;

/// The Merkle tree for the block state.
pub type BlockTree<N> = BHPMerkleTree<N, BLOCKS_DEPTH>;
/// The Merkle path for the state tree blocks.
pub type BlockPath<N> = MerklePath<N, BLOCKS_DEPTH>;

/// The Merkle tree for record commitments, built with [`COMMITMENTS_PERSONALIZATION`].
/// Its leaves are 32-byte record commitments, in the order they are appended.
pub type CommitmentsTree = Blake2sMerkleTree<COMMITMENTS_DEPTH>;
/// The Merkle path for a record commitment in the Merkle tree for record commitments.
pub type CommitmentsPath = Blake2sMerklePath<COMMITMENTS_DEPTH>;

/// The Merkle tree for the block header.
pub type HeaderTree<N> = BHPMerkleTree<N, HEADER_DEPTH>;
/// The Merkle path for the block header.
pub type HeaderPath<N> = MerklePath<N, HEADER_DEPTH>;

/// The Merkle tree for ratifications in a block.
pub type RatificationsTree<N> = BHPMerkleTree<N, RATIFICATIONS_DEPTH>;
/// The Merkle path for a ratification in a block.
pub type RatificationsPath<N> = MerklePath<N, RATIFICATIONS_DEPTH>;

/// The Merkle tree for transactions in a block.
pub type TransactionsTree<N> = BHPMerkleTree<N, TRANSACTIONS_DEPTH>;
/// The Merkle path for a transaction in a block.
pub type TransactionsPath<N> = MerklePath<N, TRANSACTIONS_DEPTH>;

/// The Merkle tree for the transaction.
pub type TransactionTree<N> = BHPMerkleTree<N, TRANSACTION_DEPTH>;
/// The Merkle path for a function or transition in the transaction.
pub type TransactionPath<N> = MerklePath<N, TRANSACTION_DEPTH>;

/// The Merkle tree for the execution.
pub type ExecutionTree<N> = BHPMerkleTree<N, TRANSACTION_DEPTH>;
/// The Merkle tree for the deployment.
pub type DeploymentTree<N> = BHPMerkleTree<N, TRANSACTION_DEPTH>;

/// The Merkle tree for the transition.
pub type TransitionTree<N> = BHPMerkleTree<N, TRANSITION_DEPTH>;
/// The Merkle path for an input or output ID in the transition.
pub type TransitionPath<N> = MerklePath<N, TRANSITION_DEPTH>;

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::Network;

    type CurrentNetwork = snarkvm_console_network::MainnetV0;

    #[test]
    fn test_transaction_depth_is_correct() {
        // We ensure 2^TRANSACTION_DEPTH - 1 == MAX_FUNCTIONS.
        // The "- 1" is for the fee transition.
        assert_eq!((2u32.checked_pow(TRANSACTION_DEPTH as u32).unwrap() - 1) as usize, CurrentNetwork::MAX_FUNCTIONS);
    }

    #[test]
    fn test_commitments_tree_roots_are_pinned() {
        // Computed with an independent Python implementation: leaf `i` is 32 bytes of `i + 1`, and the node at
        // `height + 1` is `hashlib.blake2s(left + right, digest_size=32, salt=bytes([height]) + bytes(7),
        // person=b"Aleo_RCT")`.
        let expected_roots = [
            (0u8, "0e9aa2ecb2d174a0ea2df266413048403b33603c1d4463a4708299f5f63cc12f"),
            (1, "fc7bdcc5bdd7efff98cd1679451ef3fd22e37eda000db164a6bd07ae901d27b3"),
            (2, "4b5ce073a3e8ace2ddd62480736dcb039a534cbec2ec1955129568bdc89bca5d"),
            (3, "43342e26978591c68a865a1586aa6e44fed788017544319a0c41c67cda8c6e33"),
            (5, "20ca81a58fac681660f80af99fb8f3b47e4e30174cd27a069ecf7e813bf8986e"),
            (9, "2916784749e6ab60029df97db5fe5817ebf5edf70a4edaa396257928d96193ce"),
        ];
        for (num_leaves, expected_root) in expected_roots {
            let leaves = (1..=num_leaves).map(|byte| [byte; 32]).collect::<Vec<_>>();
            let tree = CommitmentsTree::new(COMMITMENTS_PERSONALIZATION, &leaves).unwrap();
            let root = tree.root().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            assert_eq!(root, expected_root);

            // Every leaf has a path of `COMMITMENTS_DEPTH` siblings to the root.
            for (leaf_index, leaf) in leaves.iter().enumerate() {
                let path: CommitmentsPath = tree.prove(leaf_index, leaf).unwrap();
                assert_eq!(path.siblings().len(), COMMITMENTS_DEPTH as usize);
                assert!(path.verify(&COMMITMENTS_PERSONALIZATION, tree.root(), leaf));
            }
        }
    }

    #[test]
    fn test_transition_depth_is_correct() {
        // We ensure 2^TRANSITION_DEPTH == (MAX_INPUTS + MAX_OUTPUTS).
        assert_eq!(
            2u32.checked_pow(TRANSITION_DEPTH as u32).unwrap() as usize,
            CurrentNetwork::MAX_INPUTS + CurrentNetwork::MAX_OUTPUTS
        );
    }
}
