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

use snarkvm_console_collections::merkle_tree::MerklePath;
use snarkvm_console_network::BHPMerkleTree;

/// The depth of the Merkle tree for the blocks.
pub const BLOCKS_DEPTH: u8 = 32;
/// The depth of the Merkle tree for the record commitments.
/// The ledger can hold at most `2^COMMITMENTS_DEPTH` record commitments.
pub const COMMITMENTS_DEPTH: u8 = 32;
/// The depth of the Merkle tree for the record commitments output by the transitions of one execution.
/// It holds the record outputs of every transition of an execution but the last, which is
/// `(MAX_FUNCTIONS - 1) * MAX_OUTPUTS` commitments at most.
pub const LOCAL_COMMITMENTS_DEPTH: u8 = 10;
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

/// The Merkle tree for the record commitments.
/// Its leaves are the record commitments, as `commitment.to_bits_le()`, in the order they appear on chain.
pub type CommitmentsTree<N> = BHPMerkleTree<N, COMMITMENTS_DEPTH>;
/// The Merkle path for a record commitment in the record commitments tree.
pub type CommitmentsPath<N> = MerklePath<N, COMMITMENTS_DEPTH>;

/// The Merkle tree for the record commitments output by the transitions of one execution.
/// Its leaves are the record commitments, as `commitment.to_bits_le()`, in transition order and then output order.
pub type LocalCommitmentsTree<N> = BHPMerkleTree<N, LOCAL_COMMITMENTS_DEPTH>;
/// The Merkle path for a record commitment in the local record commitments tree.
pub type LocalCommitmentsPath<N> = MerklePath<N, LOCAL_COMMITMENTS_DEPTH>;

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
    fn test_local_commitments_depth_is_correct() {
        // A transition's local commitments tree holds the record outputs of the transitions before it in its
        // execution. An execution has fewer than `2^TRANSACTION_DEPTH` transitions (`Transaction::check_execution_size`),
        // which is at most `MAX_FUNCTIONS`, and each transition has at most `MAX_OUTPUTS` outputs.
        let max_local_commitments = (CurrentNetwork::MAX_FUNCTIONS - 1) * CurrentNetwork::MAX_OUTPUTS;
        assert_eq!(max_local_commitments, 480);
        let capacity = 2u32.checked_pow(LOCAL_COMMITMENTS_DEPTH as u32).unwrap() as usize;
        assert!(max_local_commitments <= capacity);
        // The record outputs of all `MAX_FUNCTIONS` transitions also fit.
        assert!(CurrentNetwork::MAX_FUNCTIONS * CurrentNetwork::MAX_OUTPUTS <= capacity);
        // The local commitments tree is no deeper than the record commitments tree it shares a path with.
        const { assert!(LOCAL_COMMITMENTS_DEPTH < COMMITMENTS_DEPTH) };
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
