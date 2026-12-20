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

impl<N: Network> Transactions<N> {
    /// Returns the finalize root of the transactions.
    pub fn to_finalize_root(&self, ratified_finalize_operations: Vec<FinalizeOperation<N>>) -> Result<Field<N>> {
        // Prepare the ratified finalize ID - a Merkle tree composed of the ratified finalize operations.
        let ratified_finalize_id = *N::merkle_tree_bhp::<FINALIZE_ID_DEPTH>(
            &ratified_finalize_operations.iter().map(ToBits::to_bits_le).collect::<Vec<_>>(),
        )?
        .root();

        // Prepare the leaves, composed of:
        // | transaction_0 finalize ID, ..., transaction_n finalize ID | ratified finalize ID |
        let leaves = self
            .iter()
            .map(|tx| tx.to_finalize_id().map(|id| id.to_bits_le()))
            .chain(std::iter::once(Ok(ratified_finalize_id.to_bits_le())))
            .collect::<Result<Vec<_>>>()?;

        // Compute the finalize root.
        // Note: This call will ensure the number of finalize operations is within the size of the Merkle tree.
        Ok(*N::merkle_tree_bhp::<FINALIZE_OPERATIONS_DEPTH>(&leaves)?.root())
    }

    /// Returns the digest finalize root of the transactions: the root of the BLAKE2b Merkle tree of depth
    /// `FINALIZE_OPERATIONS_DEPTH`, under `FINALIZE_ROOT_PERSONALIZATION`, whose leaves are the digest finalize ID
    /// of each transaction in order, then the digest finalize ID of the ratified finalize operations.
    pub fn to_finalize_digest_root(&self, ratified_finalize_operations: &[FinalizeOperation<N>]) -> Result<[u8; 64]> {
        // Prepare the ratified finalize ID.
        let ratified_finalize_id = ConfirmedTransaction::finalize_digest_id(ratified_finalize_operations);

        // Prepare the leaves, composed of:
        // | transaction_0 finalize ID, ..., transaction_n finalize ID | ratified finalize ID |
        let leaves = self
            .iter()
            .map(ConfirmedTransaction::to_finalize_digest_id)
            .chain(std::iter::once(ratified_finalize_id))
            .collect::<Result<Vec<_>>>()?;

        // Compute the finalize root.
        Blake2bMerkleTree::<FINALIZE_OPERATIONS_DEPTH>::root_of(&FINALIZE_ROOT_PERSONALIZATION, &leaves)
    }
}

impl<N: Network> Transactions<N> {
    /// Returns the transactions root, by computing the root for a Merkle tree of the transaction inclusion roots.
    pub fn to_transactions_root(&self) -> Result<Field<N>> {
        Ok(*self.to_tree()?.root())
    }

    /// Returns the digest transactions root: the root of the BLAKE2b Merkle tree of depth `TRANSACTIONS_DEPTH`,
    /// under `TRANSACTIONS_ROOT_PERSONALIZATION`, whose leaves are the digest leaf of each transaction in order.
    pub fn to_transactions_digest_root(&self) -> Result<[u8; 64]> {
        // Ensure the number of transactions is within the allowed range.
        ensure!(
            self.transactions.len() <= Self::MAX_TRANSACTIONS,
            "Block cannot exceed {} transactions, found {}",
            Self::MAX_TRANSACTIONS,
            self.transactions.len()
        );
        // Prepare the leaves.
        let leaves =
            cfg_values!(self.transactions).map(ConfirmedTransaction::to_digest_leaf).collect::<Result<Vec<_>>>()?;
        // Compute the transactions root.
        Blake2bMerkleTree::<TRANSACTIONS_DEPTH>::root_of(&TRANSACTIONS_ROOT_PERSONALIZATION, &leaves)
    }

    /// Returns the Merkle path for the transactions leaf.
    pub fn to_path(&self, transaction_id: N::TransactionID) -> Result<TransactionsPath<N>> {
        match self.transactions.get_full(&transaction_id) {
            Some((transaction_index, _, transaction)) => {
                self.to_tree()?.prove(transaction_index, &transaction.inclusion_root()?.to_bits_le())
            }
            None => bail!("The transaction '{transaction_id}' is not in the block transactions"),
        }
    }

    /// The Merkle tree of transaction inclusion roots for the block.
    pub fn to_tree(&self) -> Result<TransactionsTree<N>> {
        Self::transactions_tree(&self.transactions)
    }

    /// Returns the Merkle tree for the given transactions.
    fn transactions_tree(
        transactions: &IndexMap<N::TransactionID, ConfirmedTransaction<N>>,
    ) -> Result<TransactionsTree<N>> {
        // Ensure the number of transactions is within the allowed range.
        ensure!(
            transactions.len() <= Self::MAX_TRANSACTIONS,
            "Block cannot exceed {} transactions, found {}",
            Self::MAX_TRANSACTIONS,
            transactions.len()
        );
        // Prepare the leaves.
        let leaves = transactions
            .values()
            .map(|transaction| transaction.inclusion_root().map(|root| root.to_bits_le()))
            .collect::<Result<Vec<_>>>()?;
        // Compute the transactions tree.
        N::merkle_tree_bhp::<TRANSACTIONS_DEPTH>(&leaves)
    }
}

/// The commitments inclusion tree packs the record commitments of a block into the shape of the transactions
/// tree, so that the record inclusion circuit opens a commitment in it with a state path:
/// - Each group of `2^TRANSITION_DEPTH` record leaves forms the transition tree of a pseudo transition, whose
///   transition commitment is zero.
/// - Each group of `2^TRANSACTION_DEPTH` pseudo transition IDs forms the transaction tree of a pseudo transaction,
///   whose leaves are execution leaves.
/// - The roots of the pseudo transactions are the leaves of a transactions tree.
impl<N: Network> Transactions<N> {
    /// The number of record leaves in the transition tree of a pseudo transition.
    const COMMITMENTS_PER_TRANSITION: usize = usize::pow(2, TRANSITION_DEPTH as u32);
    /// The maximum number of record leaves in the commitments inclusion tree.
    pub const MAX_COMMITMENTS_INCLUSION_LEAVES: usize =
        Self::COMMITMENTS_PER_TRANSITION * Self::TRANSITIONS_PER_TRANSACTION * usize::pow(2, TRANSACTIONS_DEPTH as u32);
    /// The number of pseudo transition IDs in the transaction tree of a pseudo transaction.
    const TRANSITIONS_PER_TRANSACTION: usize = usize::pow(2, TRANSACTION_DEPTH as u32);

    /// Returns the transition commitment of a pseudo transition.
    fn commitments_tcm() -> Field<N> {
        Field::zero()
    }

    /// Returns the leaves of the commitments inclusion tree of the transactions: the transition leaf of each output
    /// with a record commitment, in the order of the transactions, then of the transitions of each transaction
    /// with the fee last, then of the outputs of each transition. A rejected transaction contributes the outputs
    /// of its fee.
    pub fn to_commitments_inclusion_leaves(&self) -> Result<Vec<TransitionLeaf<N>>> {
        Self::commitments_inclusion_leaves(self.transitions().flat_map(Transition::outputs))
    }

    /// Returns the leaves of the commitments inclusion tree for the outputs with a record commitment among the
    /// given outputs, in order. Each leaf is the transition leaf of its output, at the index of its position in
    /// its group.
    pub fn commitments_inclusion_leaves<'a>(
        outputs: impl IntoIterator<Item = &'a Output<N>>,
    ) -> Result<Vec<TransitionLeaf<N>>> {
        outputs
            .into_iter()
            .filter(|output| output.commitment().is_some())
            .enumerate()
            .map(|(position, output)| {
                Ok(output.to_transition_leaf(u8::try_from(position % Self::COMMITMENTS_PER_TRANSITION)?))
            })
            .collect()
    }

    /// Returns the commitments inclusion root of the transactions: the root of the commitments inclusion tree of
    /// [`Self::to_commitments_inclusion_leaves`].
    pub fn to_commitments_inclusion_root(&self) -> Result<Field<N>> {
        Self::commitments_inclusion_root(&self.to_commitments_inclusion_leaves()?)
    }

    /// Returns the root of the commitments inclusion tree of the given leaves.
    pub fn commitments_inclusion_root(leaves: &[TransitionLeaf<N>]) -> Result<Field<N>> {
        let transition_ids = Self::commitments_transition_ids(leaves)?;
        Ok(*Self::commitments_transactions_tree(&transition_ids)?.root())
    }

    /// Returns the state path to the root of `block_tree` for the record with the given commitment, in the
    /// commitments inclusion tree of the transactions, under the given version 2 block header.
    pub fn to_commitments_state_path(
        &self,
        commitment: &Field<N>,
        header: &Header<N>,
        previous_inclusion_hash: Field<N>,
        block_tree: &BlockTree<N>,
    ) -> Result<StatePath<N>> {
        let leaves = self.to_commitments_inclusion_leaves()?;
        Self::commitments_state_path(&leaves, commitment, header, previous_inclusion_hash, block_tree)
    }

    /// Returns the state path to the root of `block_tree` for the record with the given commitment, in the
    /// commitments inclusion tree of the given leaves, under the given version 2 block header.
    ///
    /// The header's inclusion header tree holds the root of the commitments inclusion tree in leaf 1. The block's
    /// leaf in `block_tree` is at the index of the block height, and is the BHP-1024 hash of
    /// `previous_inclusion_hash` and the inclusion header root.
    pub fn commitments_state_path(
        leaves: &[TransitionLeaf<N>],
        commitment: &Field<N>,
        header: &Header<N>,
        previous_inclusion_hash: Field<N>,
        block_tree: &BlockTree<N>,
    ) -> Result<StatePath<N>> {
        // Ensure the block header is a version 2 header.
        ensure!(header.version() == 2, "A version {} block header has no commitments inclusion tree", header.version());
        // Find the position of the record leaf.
        let Some(position) = leaves.iter().position(|leaf| leaf.id() == *commitment) else {
            bail!("The commitment '{commitment}' is not in the commitments inclusion tree");
        };
        let transition_index = position / Self::COMMITMENTS_PER_TRANSITION;
        let transaction_index = transition_index / Self::TRANSITIONS_PER_TRANSACTION;

        // Construct the transition root, transition path and transition leaf.
        let Some(transition_group) = leaves.chunks(Self::COMMITMENTS_PER_TRANSITION).nth(transition_index) else {
            bail!("The commitments inclusion tree has no transition at index {transition_index}");
        };
        let transition_tree = Self::commitments_transition_tree(transition_group)?;
        let transition_leaf = leaves[position];
        let transition_path = transition_tree.prove(transition_leaf.index() as usize, &transition_leaf.to_bits_le())?;
        let transition_root = *transition_tree.root();

        // Construct the transaction ID, transaction path and transaction leaf.
        let transition_ids = Self::commitments_transition_ids(leaves)?;
        let Some(transaction_group) = transition_ids.chunks(Self::TRANSITIONS_PER_TRANSACTION).nth(transaction_index)
        else {
            bail!("The commitments inclusion tree has no transaction at index {transaction_index}");
        };
        let transaction_tree = Self::commitments_transaction_tree(transaction_group)?;
        let transaction_leaf = TransactionLeaf::new_execution(
            u16::try_from(transition_index % Self::TRANSITIONS_PER_TRANSACTION)?,
            transition_ids[transition_index],
        );
        let transaction_path =
            transaction_tree.prove(transaction_leaf.index() as usize, &transaction_leaf.to_bits_le())?;
        let transaction_id = *transaction_tree.root();

        // Construct the transactions path.
        let transactions_tree = Self::commitments_transactions_tree(&transition_ids)?;
        let transactions_path = transactions_tree.prove(transaction_index, &transaction_id.to_bits_le())?;
        let transactions_inclusion_root = *transactions_tree.root();

        // Construct the header root, header path and header leaf.
        let header_root = header.to_inclusion_root(transactions_inclusion_root)?;
        let header_path = header.to_inclusion_path(transactions_inclusion_root)?;
        let header_leaf = header.to_inclusion_leaf(transactions_inclusion_root)?;

        // Construct the block hash and block path.
        let block_hash = Block::<N>::compute_inclusion_hash(previous_inclusion_hash, header_root)?;
        let block_path = block_tree.prove(usize::try_from(header.height())?, &block_hash.to_bits_le())?;

        Ok(StatePath::from(
            (*block_tree.root()).into(),
            block_path,
            block_hash,
            previous_inclusion_hash,
            header_root,
            header_path,
            header_leaf,
            transactions_path,
            transaction_id,
            transaction_path,
            transaction_leaf,
            transition_root,
            Self::commitments_tcm(),
            transition_path,
            transition_leaf,
        ))
    }

    /// Returns the ID of each pseudo transition of the commitments inclusion tree of the given leaves: the
    /// BHP-512 hash of the root of the transition tree of its group of leaves, then `commitments_tcm`.
    fn commitments_transition_ids(leaves: &[TransitionLeaf<N>]) -> Result<Vec<Field<N>>> {
        // Ensure the number of leaves is within the allowed range.
        ensure!(
            leaves.len() <= Self::MAX_COMMITMENTS_INCLUSION_LEAVES,
            "The commitments inclusion tree cannot exceed {} leaves, found {}",
            Self::MAX_COMMITMENTS_INCLUSION_LEAVES,
            leaves.len()
        );
        cfg_chunks!(leaves, Self::COMMITMENTS_PER_TRANSITION)
            .map(|group| {
                let transition_root = *Self::commitments_transition_tree(group)?.root();
                N::hash_bhp512(&(transition_root, Self::commitments_tcm()).to_bits_le())
            })
            .collect()
    }

    /// Returns the transition tree of a pseudo transition, whose leaves are the given record leaves.
    fn commitments_transition_tree(group: &[TransitionLeaf<N>]) -> Result<TransitionTree<N>> {
        N::merkle_tree_bhp::<TRANSITION_DEPTH>(&group.iter().map(ToBits::to_bits_le).collect::<Vec<_>>())
    }

    /// Returns the transaction tree of a pseudo transaction, whose leaf at each index is the execution leaf of the
    /// pseudo transition ID at that index.
    fn commitments_transaction_tree(transition_ids: &[Field<N>]) -> Result<TransactionTree<N>> {
        let leaves = transition_ids
            .iter()
            .enumerate()
            .map(|(index, id)| Ok(TransactionLeaf::new_execution(u16::try_from(index)?, *id).to_bits_le()))
            .collect::<Result<Vec<_>>>()?;
        N::merkle_tree_bhp::<TRANSACTION_DEPTH>(&leaves)
    }

    /// Returns the transactions tree of the commitments inclusion tree, whose leaves are the roots of the
    /// transaction trees of the pseudo transactions of the given pseudo transition IDs.
    fn commitments_transactions_tree(transition_ids: &[Field<N>]) -> Result<TransactionsTree<N>> {
        let leaves = cfg_chunks!(transition_ids, Self::TRANSITIONS_PER_TRANSACTION)
            .map(|group| Ok(Self::commitments_transaction_tree(group)?.root().to_bits_le()))
            .collect::<Result<Vec<_>>>()?;
        N::merkle_tree_bhp::<TRANSACTIONS_DEPTH>(&leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Execution, Fee};
    use console::{
        algorithms::Blake2b512,
        network::MainnetV0,
        program::{Plaintext, ProgramID, Value},
    };

    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_transactions_depth() {
        // Ensure the log2 relationship between depth and the maximum number of transactions.
        // Note: This test uses 'checked_sub' to ensure the depth is not zero.
        assert_eq!(
            2usize.pow(TRANSACTIONS_DEPTH as u32).checked_sub(1).expect("Invalid depth"),
            Transactions::<CurrentNetwork>::MAX_TRANSACTIONS
        );
    }

    /// The digest transactions root of a block without transactions, encoded as hex.
    const PINNED_EMPTY_TRANSACTIONS_DIGEST_ROOT_HEX: &str = "798f7ab038605327f8a7e96b51f0a4e573d25787080e1c2bac3752e31dca502bca8431bd45050d5985944de3eea7c9a9c8b1755971ec9be23c42fa577167a5a9";

    /// The digest finalize ID of an empty list of finalize operations, encoded as hex.
    const PINNED_EMPTY_FINALIZE_DIGEST_ID_HEX: &str = "e5714238971a6bca3ae84217172ce8c41254192b24e520d576dd17131ac918e3d0b9a8ba1460aaf5d0aeb90846d721ac89094556888b316e934f900320660db6";

    /// The digest finalize root of a block without transactions and without ratified finalize operations, encoded
    /// as hex.
    const PINNED_EMPTY_FINALIZE_DIGEST_ROOT_HEX: &str = "eb52993fed84308465f38d186c83db5a097736f3e98dae096e1af9d7fa0499086e5b51346e61b18cd24cf36035b7c3731fb86f58ee8590c83b4a8eb8b99cf17e";

    /// The digest transactions root of the mainnet genesis block, encoded as hex.
    const PINNED_GENESIS_TRANSACTIONS_DIGEST_ROOT_HEX: &str = "6b685cda6c4fbf6853d7d0463f134ea4370175663b0c0345448a488e632a07275df2513889d9f3a75ec9079f6c18e91a017b8122536044f04f7dddd5d4b6b842";

    /// The digest finalize root of the transactions of the mainnet genesis block with an empty list of ratified
    /// finalize operations, encoded as hex.
    const PINNED_GENESIS_FINALIZE_DIGEST_ROOT_HEX: &str = "a21a6868638b0a09274502ae28b0a497843f046f36edf1ac9b0c76c9a552b22364ddf314e09b90292d252dd6570b37dacec78d13cec17420bcc305770644b76a";

    /// The digest finalize root of `sample_finalize_transactions` with `sample_finalize_operations(100, 2)` as the
    /// ratified finalize operations, encoded as hex.
    const PINNED_FINALIZE_DIGEST_ROOT_HEX: &str = "1294e8eff3c348f30e63d92316c2b2e8625e9ac1c9d04d86b3cb04340a204b14d90ce1d34afb20b56ed0c62b6f1b9275531f00f8d82b89ed52eb82b5734498d8";

    /// The digest finalize ID of `sample_digest_finalize_operations`, encoded as hex.
    const PINNED_DIGEST_OPERATIONS_FINALIZE_DIGEST_ID_HEX: &str = "86c2558becf4558313617b96a066319cf2a9071f96d3c4a98613f9d7fe623970a8d48be4b12375d0a1224ff7fd5e6d39455331cff320d1f95ccdd78577725dff";

    /// The digest finalize root of a block without transactions, with `sample_digest_finalize_operations` as the
    /// ratified finalize operations, encoded as hex.
    const PINNED_DIGEST_OPERATIONS_FINALIZE_DIGEST_ROOT_HEX: &str = "e865603717e3b99711433a975cc7896b4cf31f45998a948fde40ea6e45ccf9736b3b49e07f1bf9571fc40daf124b49eaa08080d5881e3b484cbd4bbbb7caa047";

    /// The number of bytes in the digest leaf of an accepted transaction: the variant, the index and the digest ID.
    const ACCEPTED_LEAF_SIZE: usize = 1 + 4 + 64;
    /// The number of bytes in the digest leaf of a rejected transaction, which also holds the rejected digest.
    const REJECTED_LEAF_SIZE: usize = ACCEPTED_LEAF_SIZE + 64;

    /// Returns the leaf of the confirmed transaction in the digest Merkle tree for transactions, from the bytes of
    /// the transaction and of the rejected deployment or execution, without their proofs.
    fn expected_leaf(confirmed: &ConfirmedTransaction<CurrentNetwork>) -> Result<Vec<u8>> {
        let confirmed = &without_proofs(confirmed)?;
        // The preimage of the digest ID: the network ID, then the bytes of the transaction, without the 32 bytes
        // of the ID that follow the version and the variant.
        let bytes = confirmed.transaction().to_bytes_le()?;
        let preimage = [&CurrentNetwork::ID.to_le_bytes()[..], &bytes[..2], &bytes[34..]].concat();
        let digest = Blake2b512::hash(&preimage, b"AleoTransaction0");

        let variant = match confirmed {
            ConfirmedTransaction::AcceptedDeploy(..) => 0u8,
            ConfirmedTransaction::AcceptedExecute(..) => 1u8,
            ConfirmedTransaction::RejectedDeploy(..) => 2u8,
            ConfirmedTransaction::RejectedExecute(..) => 3u8,
        };
        let rejected = match rejected_bytes(confirmed)? {
            Some(bytes) => Blake2b512::hash(&bytes, b"AleoRejectedTx00").to_vec(),
            None => vec![],
        };
        Ok([&[variant][..], &confirmed.index().to_le_bytes()[..], &digest[..], &rejected[..]].concat())
    }

    /// Returns the bytes of the rejected deployment or execution of the confirmed transaction, without the proof of
    /// the execution, if the confirmed transaction is rejected.
    fn rejected_bytes(confirmed: &ConfirmedTransaction<CurrentNetwork>) -> Result<Option<Vec<u8>>> {
        without_proofs(confirmed)?.to_rejected().map(ToBytes::to_bytes_le).transpose()
    }

    /// Returns the confirmed transaction with the contents of `confirmed`, without any proof.
    fn without_proofs(
        confirmed: &ConfirmedTransaction<CurrentNetwork>,
    ) -> Result<ConfirmedTransaction<CurrentNetwork>> {
        let without_proof =
            |fee: &Fee<CurrentNetwork>| Fee::from_unchecked(fee.transition().clone(), fee.global_state_root(), None);
        let execution_without_proof = |execution: &Execution<CurrentNetwork>| {
            Execution::from(execution.transitions().cloned(), execution.global_state_root(), None)
        };
        let transaction = match confirmed.transaction() {
            Transaction::Deploy(id, deployment_id, owner, deployment, fee) => {
                Transaction::Deploy(*id, *deployment_id, *owner, deployment.clone(), without_proof(fee))
            }
            Transaction::Execute(id, execution_id, execution, fee) => Transaction::Execute(
                *id,
                *execution_id,
                Box::new(execution_without_proof(execution)?),
                fee.as_ref().map(without_proof),
            ),
            Transaction::Fee(id, fee) => Transaction::Fee(*id, without_proof(fee)),
        };
        Ok(match confirmed {
            ConfirmedTransaction::AcceptedDeploy(index, _, operations) => {
                ConfirmedTransaction::AcceptedDeploy(*index, transaction, operations.clone())
            }
            ConfirmedTransaction::AcceptedExecute(index, _, operations) => {
                ConfirmedTransaction::AcceptedExecute(*index, transaction, operations.clone())
            }
            ConfirmedTransaction::RejectedDeploy(index, _, rejected, operations) => {
                ConfirmedTransaction::RejectedDeploy(*index, transaction, rejected.clone(), operations.clone())
            }
            ConfirmedTransaction::RejectedExecute(index, _, rejected, operations) => {
                let Rejected::Execution(execution) = rejected else { bail!("Expected a rejected execution") };
                let rejected = Rejected::new_execution(execution_without_proof(execution)?);
                ConfirmedTransaction::RejectedExecute(*index, transaction, rejected, operations.clone())
            }
        })
    }

    /// Returns the confirmed transaction with the contents of `confirmed`, and with the given index.
    fn with_index(
        confirmed: &ConfirmedTransaction<CurrentNetwork>,
        index: u32,
    ) -> ConfirmedTransaction<CurrentNetwork> {
        match confirmed.clone() {
            ConfirmedTransaction::AcceptedDeploy(_, transaction, operations) => {
                ConfirmedTransaction::AcceptedDeploy(index, transaction, operations)
            }
            ConfirmedTransaction::AcceptedExecute(_, transaction, operations) => {
                ConfirmedTransaction::AcceptedExecute(index, transaction, operations)
            }
            ConfirmedTransaction::RejectedDeploy(_, transaction, rejected, operations) => {
                ConfirmedTransaction::RejectedDeploy(index, transaction, rejected, operations)
            }
            ConfirmedTransaction::RejectedExecute(_, transaction, rejected, operations) => {
                ConfirmedTransaction::RejectedExecute(index, transaction, rejected, operations)
            }
        }
    }

    /// Returns the confirmed transaction with the contents of `confirmed`, and with the given finalize operations.
    fn with_finalize_operations(
        confirmed: &ConfirmedTransaction<CurrentNetwork>,
        operations: Vec<FinalizeOperation<CurrentNetwork>>,
    ) -> ConfirmedTransaction<CurrentNetwork> {
        match confirmed.clone() {
            ConfirmedTransaction::AcceptedDeploy(index, transaction, _) => {
                ConfirmedTransaction::AcceptedDeploy(index, transaction, operations)
            }
            ConfirmedTransaction::AcceptedExecute(index, transaction, _) => {
                ConfirmedTransaction::AcceptedExecute(index, transaction, operations)
            }
            ConfirmedTransaction::RejectedDeploy(index, transaction, rejected, _) => {
                ConfirmedTransaction::RejectedDeploy(index, transaction, rejected, operations)
            }
            ConfirmedTransaction::RejectedExecute(index, transaction, rejected, _) => {
                ConfirmedTransaction::RejectedExecute(index, transaction, rejected, operations)
            }
        }
    }

    /// Returns one confirmed transaction of each kind, at the indices 0 to 3.
    fn sample_each_kind(rng: &mut TestRng) -> Vec<ConfirmedTransaction<CurrentNetwork>> {
        use crate::transactions::confirmed::test_helpers::*;
        vec![
            sample_accepted_deploy(0, 2, Uniform::rand(rng), false, false, rng),
            sample_accepted_execute(1, false, rng),
            sample_rejected_deploy(2, 2, Uniform::rand(rng), false, true, rng),
            sample_rejected_execute(3, false, rng),
        ]
    }

    /// Returns `count` finalize operations, of each variant in turn, whose IDs count up from `start`.
    fn sample_finalize_operations(start: u64, count: u64) -> Vec<FinalizeOperation<CurrentNetwork>> {
        let id = |i: u64| Field::from_u64(start + i);
        (0..count)
            .map(|i| match i % 6 {
                0 => FinalizeOperation::InitializeMapping(id(i)),
                1 => FinalizeOperation::InsertKeyValue(id(i), id(i + 1000), id(i + 2000)),
                2 => FinalizeOperation::UpdateKeyValue(id(i), id(i + 1000), id(i + 2000)),
                3 => FinalizeOperation::RemoveKeyValue(id(i), id(i + 1000)),
                4 => FinalizeOperation::ReplaceMapping(id(i)),
                _ => FinalizeOperation::RemoveMapping(id(i)),
            })
            .collect()
    }

    /// Returns the digest mapping ID, then the digest key ID and the digest value ID of the first key and of
    /// the second key, of `sample_digest_finalize_operations`.
    ///
    /// The mapping is `tickets` of `lottery.aleo`. The first key is `9876543210u64` and its value is `17field`.
    /// The second key is `{ a: 1u8, b: 17field }` and its value is the same struct.
    fn sample_digest_ids() -> Result<[[u8; 64]; 5]> {
        type Operation = FinalizeOperation<CurrentNetwork>;

        let program_id = ProgramID::from_str("lottery.aleo")?;
        let mapping_name = Identifier::from_str("tickets")?;
        let key_id = |key: &str| Operation::digest_key_id(&program_id, &mapping_name, &Plaintext::from_str(key)?);
        let value_id = |key_id: &[u8; 64], value: &str| Operation::digest_value_id(key_id, &Value::from_str(value)?);

        let mapping_id = Operation::digest_mapping_id(&program_id, &mapping_name)?;
        let first_key_id = key_id("9876543210u64")?;
        let second_key_id = key_id("{ a: 1u8, b: 17field }")?;
        Ok([
            mapping_id,
            first_key_id,
            value_id(&first_key_id, "17field")?,
            second_key_id,
            value_id(&second_key_id, "{ a: 1u8, b: 17field }")?,
        ])
    }

    /// Returns one digest finalize operation of each variant, in the order of the variants, with the IDs of
    /// `sample_digest_ids`. The insert and the remove are at the first key, and the update is at the second key.
    fn sample_digest_finalize_operations() -> Result<Vec<FinalizeOperation<CurrentNetwork>>> {
        let [mapping_id, first_key_id, first_value_id, second_key_id, second_value_id] = sample_digest_ids()?;
        Ok(vec![
            FinalizeOperation::InitializeMappingDigest(mapping_id),
            FinalizeOperation::InsertKeyValueDigest(mapping_id, first_key_id, first_value_id),
            FinalizeOperation::UpdateKeyValueDigest(mapping_id, second_key_id, second_value_id),
            FinalizeOperation::RemoveKeyValueDigest(mapping_id, first_key_id),
            FinalizeOperation::ReplaceMappingDigest(mapping_id),
            FinalizeOperation::RemoveMappingDigest(mapping_id),
        ])
    }

    /// Returns the transactions of the block, with 0, 1, 3 and 7 finalize operations in place of their own.
    fn sample_finalize_transactions(block: &crate::Block<CurrentNetwork>) -> Transactions<CurrentNetwork> {
        let counts = [0, 1, 3, 7];
        assert_eq!(block.transactions().len(), counts.len());
        block
            .transactions()
            .iter()
            .zip_eq(counts)
            .enumerate()
            .map(|(i, (confirmed, count))| {
                with_finalize_operations(confirmed, sample_finalize_operations(10 * i as u64, count))
            })
            .collect()
    }

    /// Returns the digest finalize root, from the bytes of the finalize operations of each transaction and of the
    /// ratified finalize operations. Prints the leaves of each tree under `name`, if there is one.
    fn expected_finalize_digest_root(
        transactions: &Transactions<CurrentNetwork>,
        ratified_finalize_operations: &[FinalizeOperation<CurrentNetwork>],
        name: Option<&str>,
    ) -> Result<[u8; 64]> {
        let lists = transactions
            .iter()
            .map(|confirmed| confirmed.finalize_operations().as_slice())
            .chain([ratified_finalize_operations]);

        let mut finalize_ids = Vec::new();
        for (i, operations) in lists.enumerate() {
            let leaves = operations.iter().map(ToBytes::to_bytes_le).collect::<Result<Vec<_>>>()?;
            if let Some(name) = name {
                let count = u32::try_from(leaves.len())?.to_le_bytes();
                crate::test_helpers::print_vector(&format!("{name}.finalize_tree.{i}.leaf.count"), &count);
                for (j, leaf) in leaves.iter().enumerate() {
                    crate::test_helpers::print_vector(&format!("{name}.finalize_tree.{i}.leaf.{j}"), leaf);
                }
            }
            finalize_ids.push(Blake2bMerkleTree::<FINALIZE_ID_DEPTH>::root_of(b"AleoFinOpsRoot00", &leaves)?);
        }
        if let Some(name) = name {
            let count = u32::try_from(finalize_ids.len())?.to_le_bytes();
            crate::test_helpers::print_vector(&format!("{name}.finalize_tree.count"), &count);
        }
        Blake2bMerkleTree::<FINALIZE_OPERATIONS_DEPTH>::root_of(b"AleoFinalizeRt00", &finalize_ids)
    }

    #[test]
    fn test_transactions_tree_does_not_depend_on_the_form_of_the_ids() -> Result<()> {
        let rng = &mut TestRng::default();

        let lists = [
            Transactions::from(&[]),
            crate::transactions::test_helpers::sample_block_transactions(rng),
            Transactions::from(&sample_each_kind(rng)),
        ];
        for transactions in lists {
            let candidate = crate::transactions::test_helpers::with_digest_ids(&transactions);
            assert_eq!(candidate.len(), transactions.len());

            // The leaves are the roots of the transaction trees.
            let leaves = transactions
                .iter()
                .map(|confirmed| confirmed.transaction().to_root().map(|root| root.to_bits_le()))
                .collect::<Result<Vec<_>>>()?;
            let root = *CurrentNetwork::merkle_tree_bhp::<TRANSACTIONS_DEPTH>(&leaves)?.root();
            assert_eq!(transactions.to_transactions_root()?, root);
            assert_eq!(candidate.to_transactions_root()?, root);

            for (legacy, digest) in transactions.iter().zip_eq(candidate.iter()) {
                // The transaction with a digest ID has the leaf and the path of the transaction with a legacy ID.
                assert!(legacy.id().to_legacy_field().is_ok());
                assert!(digest.id().to_legacy_field().is_err());
                let leaf = legacy.inclusion_root()?;
                assert_eq!(digest.inclusion_root()?, leaf);
                let path = transactions.to_path(legacy.id())?;
                assert_eq!(candidate.to_path(digest.id())?, path);
                assert!(CurrentNetwork::verify_merkle_path_bhp(&path, &root, &leaf.to_bits_le()));

                // An ID of the other form is not in the transactions.
                assert!(transactions.to_path(digest.id()).is_err());
                assert!(candidate.to_path(legacy.id()).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_tree_depths() {
        assert_eq!(TRANSACTIONS_DEPTH, 20);
        assert_eq!(FINALIZE_OPERATIONS_DEPTH, 20);
        assert_eq!(FINALIZE_ID_DEPTH, 9);
    }

    #[test]
    fn test_transactions_digest_root_is_the_root_of_the_leaves() -> Result<()> {
        let rng = &mut TestRng::default();

        let confirmed = sample_each_kind(rng);
        let transactions = Transactions::from(&confirmed);
        assert_eq!(transactions.len(), 4);

        let leaves = confirmed.iter().map(expected_leaf).collect::<Result<Vec<_>>>()?;
        assert_eq!(leaves[0].len(), ACCEPTED_LEAF_SIZE);
        assert_eq!(leaves[1].len(), ACCEPTED_LEAF_SIZE);
        assert_eq!(leaves[2].len(), REJECTED_LEAF_SIZE);
        assert_eq!(leaves[3].len(), REJECTED_LEAF_SIZE);
        for (confirmed, leaf) in confirmed.iter().zip_eq(&leaves) {
            assert_eq!(confirmed.to_digest_leaf()?, *leaf);
            assert_eq!(leaf[5..69], confirmed.transaction().to_digest_id_bytes()?);
        }

        let expected = Blake2bMerkleTree::<TRANSACTIONS_DEPTH>::root_of(b"AleoTxsRoot00000", &leaves)?;
        let root = transactions.to_transactions_digest_root()?;
        assert_eq!(root, expected);

        // Print the inputs of each leaf: the preimage of the digest ID, and the bytes of the rejected deployment or
        // execution, which are empty for an accepted transaction.
        let count = u32::try_from(leaves.len())?.to_le_bytes();
        crate::test_helpers::print_vector("synthetic.transactions_leaf.count", &count);
        for (i, (confirmed, leaf)) in confirmed.iter().zip_eq(&leaves).enumerate() {
            let mut preimage = Vec::new();
            confirmed.transaction().write_digest_preimage(&mut preimage)?;
            let rejected = rejected_bytes(confirmed)?.unwrap_or_default();
            crate::test_helpers::print_vector(&format!("synthetic.transaction_preimage.{i}"), &preimage);
            crate::test_helpers::print_vector(&format!("synthetic.rejected.{i}"), &rejected);
            crate::test_helpers::print_vector(&format!("synthetic.transactions_leaf.{i}"), leaf);
        }
        crate::test_helpers::print_vector("synthetic.transactions_root", &root);
        Ok(())
    }

    #[test]
    fn test_digest_leaf_has_a_fixed_size() -> Result<()> {
        let samples = crate::transactions::confirmed::test_helpers::sample_confirmed_transactions();
        let (mut num_rejected_deploys, mut num_rejected_executes) = (0, 0);
        for confirmed in &samples {
            let leaf = confirmed.to_digest_leaf()?;
            assert_eq!(leaf, expected_leaf(confirmed)?);
            match rejected_bytes(confirmed)? {
                // The leaf of a rejected transaction ends with the digest of the rejected deployment or execution.
                Some(bytes) => {
                    assert_eq!(leaf.len(), REJECTED_LEAF_SIZE);
                    assert!(bytes.len() > 64);
                    assert_eq!(leaf[ACCEPTED_LEAF_SIZE..], Blake2b512::hash(&bytes, b"AleoRejectedTx00"));
                    match confirmed {
                        ConfirmedTransaction::RejectedDeploy(..) => num_rejected_deploys += 1,
                        _ => num_rejected_executes += 1,
                    }
                }
                None => assert_eq!(leaf.len(), ACCEPTED_LEAF_SIZE),
            }
        }
        assert!(num_rejected_deploys > 0 && num_rejected_executes > 0);
        assert!(num_rejected_deploys + num_rejected_executes < samples.len());
        Ok(())
    }

    #[test]
    fn test_digest_leaf_binds_the_rejected_deployment_or_execution() -> Result<()> {
        let rng = &mut TestRng::default();

        let confirmed = sample_each_kind(rng);
        let (rejected_deploy, rejected_execute) = (&confirmed[2], &confirmed[3]);

        // The same fee transaction at the same index, with another rejected deployment.
        let ConfirmedTransaction::RejectedDeploy(index, fee_transaction, rejected, operations) = rejected_deploy else {
            bail!("Expected a rejected deploy transaction");
        };
        let other_rejected =
            crate::rejected::test_helpers::sample_rejected_deployment(2, Uniform::rand(rng), false, rng);
        assert_ne!(*rejected, other_rejected);
        let other_rejected_deploy =
            ConfirmedTransaction::RejectedDeploy(*index, fee_transaction.clone(), other_rejected, operations.clone());

        // The same fee transaction at the same index, with another rejected execution.
        let ConfirmedTransaction::RejectedExecute(index, fee_transaction, rejected, operations) = rejected_execute
        else {
            bail!("Expected a rejected execute transaction");
        };
        let Rejected::Execution(execution) = rejected else { bail!("Expected a rejected execution") };
        let other_rejected = Rejected::new_execution(Execution::from(
            execution.transitions().cloned(),
            Field::<CurrentNetwork>::rand(rng).into(),
            execution.proof().cloned(),
        )?);
        assert_ne!(*rejected, other_rejected);
        let other_rejected_execute =
            ConfirmedTransaction::RejectedExecute(*index, fee_transaction.clone(), other_rejected, operations.clone());

        for (confirmed, other) in
            [(rejected_deploy, &other_rejected_deploy), (rejected_execute, &other_rejected_execute)]
        {
            let (leaf, other_leaf) = (confirmed.to_digest_leaf()?, other.to_digest_leaf()?);
            assert_eq!(other_leaf, expected_leaf(other)?);
            // The leaves differ in the digest of the rejected deployment or execution only.
            assert_eq!(leaf[..ACCEPTED_LEAF_SIZE], other_leaf[..ACCEPTED_LEAF_SIZE]);
            assert_ne!(leaf[ACCEPTED_LEAF_SIZE..], other_leaf[ACCEPTED_LEAF_SIZE..]);
        }

        // The leaf does not change with the proof of the rejected execution.
        let proofless = without_proofs(rejected_execute)?;
        assert_ne!(proofless.to_rejected(), rejected_execute.to_rejected());
        assert_eq!(proofless.to_digest_leaf()?, rejected_execute.to_digest_leaf()?);
        Ok(())
    }

    #[test]
    fn test_transactions_digest_root_does_not_bind_proofs_or_finalize_operations() -> Result<()> {
        let rng = &mut TestRng::default();

        let confirmed = sample_each_kind(rng);
        let expected = Transactions::from(&confirmed).to_transactions_digest_root()?;

        // Remove the proofs: of each transaction, and of the rejected execution.
        let proofless = confirmed.iter().map(without_proofs).collect::<Result<Vec<_>>>()?;
        for (confirmed, proofless) in confirmed.iter().zip_eq(&proofless) {
            assert_ne!(confirmed.to_bytes_le()?, proofless.to_bytes_le()?);
        }
        let Some(Rejected::Execution(execution)) = confirmed[3].to_rejected() else {
            bail!("Expected a rejected execution");
        };
        assert!(execution.proof().is_some());
        assert_eq!(Transactions::from(&proofless).to_transactions_digest_root()?, expected);

        // Replace the finalize operations.
        let other_operations: Vec<_> = confirmed
            .iter()
            .map(|confirmed| with_finalize_operations(confirmed, sample_finalize_operations(0, 3)))
            .collect();
        let other_operations = Transactions::from(&other_operations);
        assert_eq!(other_operations.to_transactions_digest_root()?, expected);
        // The digest finalize root binds them.
        assert_ne!(
            other_operations.to_finalize_digest_root(&[])?,
            Transactions::from(&confirmed).to_finalize_digest_root(&[])?
        );
        Ok(())
    }

    #[test]
    fn test_transactions_digest_root_binds_each_transaction() -> Result<()> {
        let rng = &mut TestRng::default();

        let confirmed = sample_each_kind(rng);
        let [deploy, execute, rejected_deploy, rejected_execute] = &confirmed[..] else {
            bail!("Expected four transactions");
        };
        let other = crate::transactions::confirmed::test_helpers::sample_accepted_execute(4, true, rng);

        // The same fee transaction, with another rejected execution, with another rejected deployment, and as an
        // accepted transaction.
        let ConfirmedTransaction::RejectedExecute(index, fee_transaction, _, operations) = rejected_execute else {
            bail!("Expected a rejected execute transaction");
        };
        let Some(Rejected::Execution(execution)) = rejected_execute.to_rejected() else {
            bail!("Expected a rejected execution");
        };
        let other_root = Field::<CurrentNetwork>::rand(rng).into();
        let other_rejected = Rejected::new_execution(Execution::from(
            execution.transitions().cloned(),
            other_root,
            execution.proof().cloned(),
        )?);
        let other_rejected_execute =
            ConfirmedTransaction::RejectedExecute(*index, fee_transaction.clone(), other_rejected, operations.clone());
        let Some(rejected_deployment) = rejected_deploy.to_rejected() else { bail!("Expected a rejected deployment") };
        let as_rejected_deploy = ConfirmedTransaction::RejectedDeploy(
            *index,
            fee_transaction.clone(),
            rejected_deployment.clone(),
            operations.clone(),
        );
        let as_accepted = ConfirmedTransaction::AcceptedExecute(*index, fee_transaction.clone(), operations.clone());

        let lists = [
            confirmed.clone(),
            // A transaction is replaced.
            vec![deploy.clone(), with_index(&other, 1), rejected_deploy.clone(), rejected_execute.clone()],
            // Two transactions swap, with and without their indices.
            vec![deploy.clone(), rejected_deploy.clone(), execute.clone(), rejected_execute.clone()],
            vec![deploy.clone(), with_index(rejected_deploy, 1), with_index(execute, 2), rejected_execute.clone()],
            // A transaction has another index.
            vec![deploy.clone(), with_index(execute, 5), rejected_deploy.clone(), rejected_execute.clone()],
            // A transaction is appended.
            [confirmed.clone(), vec![other.clone()]].concat(),
            // A transaction is removed.
            confirmed[..3].to_vec(),
            confirmed[1..].to_vec(),
            // The rejected execution is another one, under the same fee transaction.
            vec![deploy.clone(), execute.clone(), rejected_deploy.clone(), other_rejected_execute.clone()],
            // The rejected execution is a rejected deployment, under the same fee transaction.
            vec![deploy.clone(), execute.clone(), rejected_deploy.clone(), as_rejected_deploy],
            // The fee transaction of the rejected execution is an accepted transaction.
            vec![deploy.clone(), execute.clone(), rejected_deploy.clone(), as_accepted],
            vec![],
        ];
        let roots = lists
            .iter()
            .map(|list| Transactions::from(list).to_transactions_digest_root())
            .collect::<Result<Vec<_>>>()?;
        for (i, root) in roots.iter().enumerate() {
            assert!(!roots[i + 1..].contains(root), "root {i} is not unique");
        }

        // The transactions root is over the ID of each transaction, which is the ID of the fee transaction for a
        // rejected transaction. It does not change with the rejected execution, with the index, or with the kind.
        let expected = Transactions::from(&confirmed).to_transactions_root()?;
        for i in [4, 8, 9, 10] {
            assert_eq!(Transactions::from(&lists[i]).to_transactions_root()?, expected, "list {i}");
        }
        Ok(())
    }

    #[test]
    fn test_pinned_empty_digest_roots() -> Result<()> {
        let transactions = Transactions::<CurrentNetwork>::from(&[]);
        let no_leaves: [&[u8]; 0] = [];

        let root = transactions.to_transactions_digest_root()?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_EMPTY_TRANSACTIONS_DIGEST_ROOT_HEX);
        assert_eq!(root, Blake2bMerkleTree::<TRANSACTIONS_DEPTH>::root_of(b"AleoTxsRoot00000", &no_leaves)?);

        // An empty list of finalize operations has a digest finalize ID.
        let finalize_id = ConfirmedTransaction::<CurrentNetwork>::finalize_digest_id(&[])?;
        assert_eq!(crate::test_helpers::encode_hex(&finalize_id), PINNED_EMPTY_FINALIZE_DIGEST_ID_HEX);
        assert_eq!(finalize_id, Blake2bMerkleTree::<FINALIZE_ID_DEPTH>::root_of(b"AleoFinOpsRoot00", &no_leaves)?);

        // The tree of a block without transactions has one leaf, for the ratified finalize operations.
        let finalize_root = transactions.to_finalize_digest_root(&[])?;
        assert_eq!(crate::test_helpers::encode_hex(&finalize_root), PINNED_EMPTY_FINALIZE_DIGEST_ROOT_HEX);
        assert_eq!(
            finalize_root,
            Blake2bMerkleTree::<FINALIZE_OPERATIONS_DEPTH>::root_of(b"AleoFinalizeRt00", &[finalize_id])?
        );

        crate::test_helpers::print_vector("empty.transactions_root", &root);
        crate::test_helpers::print_vector("empty.finalize_id", &finalize_id);
        crate::test_helpers::print_vector("empty.finalize_root", &finalize_root);
        Ok(())
    }

    #[test]
    fn test_mainnet_genesis_digest_roots_are_pinned() -> Result<()> {
        let Some(block) = crate::test_helpers::shipped_genesis_block() else { return Ok(()) };
        let transactions = block.transactions();
        assert_eq!(transactions.len(), 4);

        // Check the digest transactions root.
        let leaves = transactions.iter().map(expected_leaf).collect::<Result<Vec<_>>>()?;
        let root = transactions.to_transactions_digest_root()?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_GENESIS_TRANSACTIONS_DIGEST_ROOT_HEX);
        assert_eq!(root, Blake2bMerkleTree::<TRANSACTIONS_DEPTH>::root_of(b"AleoTxsRoot00000", &leaves)?);

        let count = u32::try_from(leaves.len())?.to_le_bytes();
        crate::test_helpers::print_vector("mainnet_genesis.transactions_leaf.count", &count);
        for (i, leaf) in leaves.iter().enumerate() {
            crate::test_helpers::print_vector(&format!("mainnet_genesis.transactions_leaf.{i}"), leaf);
        }
        crate::test_helpers::print_vector("mainnet_genesis.transactions_root", &root);

        // Check the digest finalize root. Each transaction has two finalize operations. The block does not hold
        // the ratified finalize operations, and this root has none.
        assert!(transactions.iter().all(|confirmed| confirmed.num_finalize() == 2));
        let finalize_root = transactions.to_finalize_digest_root(&[])?;
        assert_eq!(crate::test_helpers::encode_hex(&finalize_root), PINNED_GENESIS_FINALIZE_DIGEST_ROOT_HEX);
        assert_eq!(finalize_root, expected_finalize_digest_root(transactions, &[], Some("mainnet_genesis"))?);
        crate::test_helpers::print_vector("mainnet_genesis.finalize_root", &finalize_root);
        Ok(())
    }

    #[test]
    fn test_pinned_finalize_digest_root() -> Result<()> {
        let Some(block) = crate::test_helpers::shipped_genesis_block() else { return Ok(()) };
        let transactions = sample_finalize_transactions(&block);
        let ratified = sample_finalize_operations(100, 2);

        let root = transactions.to_finalize_digest_root(&ratified)?;
        assert_eq!(crate::test_helpers::encode_hex(&root), PINNED_FINALIZE_DIGEST_ROOT_HEX);
        assert_eq!(root, expected_finalize_digest_root(&transactions, &ratified, Some("synthetic"))?);
        crate::test_helpers::print_vector("synthetic.finalize_root", &root);

        // The digest finalize ID of a transaction is the root of the tree of its finalize operations.
        for confirmed in transactions.iter() {
            let leaves =
                confirmed.finalize_operations().iter().map(ToBytes::to_bytes_le).collect::<Result<Vec<_>>>()?;
            assert_eq!(
                confirmed.to_finalize_digest_id()?,
                Blake2bMerkleTree::<FINALIZE_ID_DEPTH>::root_of(b"AleoFinOpsRoot00", &leaves)?
            );
        }
        Ok(())
    }

    #[test]
    fn test_pinned_finalize_digest_id_of_digest_operations() -> Result<()> {
        let rng = &mut TestRng::default();

        let [mapping_id, first_key_id, first_value_id, second_key_id, second_value_id] = sample_digest_ids()?;
        let operations = sample_digest_finalize_operations()?;

        // The leaf of a digest finalize operation is its variant, then each of its IDs.
        let leaves = [
            [&[6u8][..], &mapping_id].concat(),
            [&[7u8][..], &mapping_id, &first_key_id, &first_value_id].concat(),
            [&[8u8][..], &mapping_id, &second_key_id, &second_value_id].concat(),
            [&[9u8][..], &mapping_id, &first_key_id].concat(),
            [&[10u8][..], &mapping_id].concat(),
            [&[11u8][..], &mapping_id].concat(),
        ];
        for ((operation, leaf), size) in operations.iter().zip_eq(&leaves).zip_eq([65, 193, 193, 129, 65, 65]) {
            assert_eq!(&operation.to_bytes_le()?, leaf);
            assert_eq!(leaf.len(), size);
        }

        // Check the digest finalize ID.
        let finalize_id = ConfirmedTransaction::finalize_digest_id(&operations)?;
        assert_eq!(crate::test_helpers::encode_hex(&finalize_id), PINNED_DIGEST_OPERATIONS_FINALIZE_DIGEST_ID_HEX);
        assert_eq!(finalize_id, Blake2bMerkleTree::<FINALIZE_ID_DEPTH>::root_of(b"AleoFinOpsRoot00", &leaves)?);

        // A transaction with the digest finalize operations has this digest finalize ID.
        for confirmed in sample_each_kind(rng) {
            assert_eq!(with_finalize_operations(&confirmed, operations.clone()).to_finalize_digest_id()?, finalize_id);
        }

        // Check the digest finalize root.
        let finalize_root = Transactions::<CurrentNetwork>::from(&[]).to_finalize_digest_root(&operations)?;
        assert_eq!(crate::test_helpers::encode_hex(&finalize_root), PINNED_DIGEST_OPERATIONS_FINALIZE_DIGEST_ROOT_HEX);
        assert_eq!(
            finalize_root,
            Blake2bMerkleTree::<FINALIZE_OPERATIONS_DEPTH>::root_of(b"AleoFinalizeRt00", &[finalize_id])?
        );

        crate::test_helpers::print_vector("digest_operations.finalize_id", &finalize_id);
        crate::test_helpers::print_vector("digest_operations.finalize_root", &finalize_root);
        Ok(())
    }

    #[test]
    fn test_finalize_digest_id_binds_each_digest_id() -> Result<()> {
        let operations = sample_digest_finalize_operations()?;
        let finalize_id = ConfirmedTransaction::<CurrentNetwork>::finalize_digest_id(&operations)?;

        // Change one byte of the operation at each index, at the first and at the last byte of each ID.
        for (i, operation) in operations.iter().enumerate() {
            let bytes = operation.to_bytes_le()?;
            for index in (1..bytes.len()).filter(|index| matches!(index % 64, 0 | 1)) {
                let mut bytes = bytes.clone();
                bytes[index] ^= 1;
                let mut operations = operations.clone();
                operations[i] = FinalizeOperation::read_le_any_form(&bytes[..])?;
                assert_ne!(finalize_id, ConfirmedTransaction::<CurrentNetwork>::finalize_digest_id(&operations)?);
            }
        }

        // A digest operation and its legacy mirror have different leaves.
        let legacy = sample_finalize_operations(0, 6);
        for (legacy, digest) in legacy.iter().zip_eq(&operations) {
            assert_eq!(legacy.to_bytes_le()?[0] + 6, digest.to_bytes_le()?[0]);
        }
        assert_ne!(finalize_id, ConfirmedTransaction::<CurrentNetwork>::finalize_digest_id(&legacy)?);
        Ok(())
    }

    #[test]
    fn test_finalize_digest_root_binds_each_finalize_operation() -> Result<()> {
        let rng = &mut TestRng::default();

        let confirmed = sample_each_kind(rng);
        // Returns the transactions with the given finalize operations.
        let with_operations = |lists: [&[FinalizeOperation<CurrentNetwork>]; 4]| -> Transactions<CurrentNetwork> {
            confirmed
                .iter()
                .zip_eq(lists)
                .map(|(confirmed, operations)| with_finalize_operations(confirmed, operations.to_vec()))
                .collect()
        };
        let o = sample_finalize_operations(0, 7);
        let other = sample_finalize_operations(50, 1);
        let transactions = with_operations([&o[0..2], &o[2..5], &[], &o[5..6]]);
        let ratified = sample_finalize_operations(100, 2);
        let reversed: Vec<_> = ratified.iter().rev().copied().collect();

        let roots = [
            transactions.to_finalize_digest_root(&ratified)?,
            // A finalize operation of a transaction is replaced.
            with_operations([&o[0..2], &[o[2], other[0], o[4]], &[], &o[5..6]]).to_finalize_digest_root(&ratified)?,
            // Two finalize operations of a transaction swap.
            with_operations([&[o[1], o[0]], &o[2..5], &[], &o[5..6]]).to_finalize_digest_root(&ratified)?,
            // A finalize operation is appended to a transaction.
            with_operations([&o[0..2], &o[2..5], &[], &o[5..7]]).to_finalize_digest_root(&ratified)?,
            with_operations([&o[0..2], &o[2..5], &other, &o[5..6]]).to_finalize_digest_root(&ratified)?,
            // A finalize operation is removed from a transaction.
            with_operations([&o[0..2], &o[2..4], &[], &o[5..6]]).to_finalize_digest_root(&ratified)?,
            // The finalize operations of two transactions swap.
            with_operations([&o[2..5], &o[0..2], &[], &o[5..6]]).to_finalize_digest_root(&ratified)?,
            // A finalize operation moves to the transaction before, and to the transaction after.
            with_operations([&o[0..3], &o[3..5], &[], &o[5..6]]).to_finalize_digest_root(&ratified)?,
            with_operations([&o[0..2], &o[2..4], &o[4..5], &o[5..6]]).to_finalize_digest_root(&ratified)?,
            // The ratified finalize operations change, swap, grow and are absent.
            transactions.to_finalize_digest_root(&sample_finalize_operations(101, 2))?,
            transactions.to_finalize_digest_root(&reversed)?,
            transactions.to_finalize_digest_root(&sample_finalize_operations(100, 3))?,
            transactions.to_finalize_digest_root(&ratified[..1])?,
            transactions.to_finalize_digest_root(&[])?,
            // The finalize operations of the last transaction are the ratified finalize operations.
            Transactions::from(&transactions.iter().take(3).cloned().collect::<Vec<_>>())
                .to_finalize_digest_root(&o[5..6])?,
        ];
        for (i, root) in roots.iter().enumerate() {
            assert!(!roots[i + 1..].contains(root), "root {i} is not unique");
        }

        // The root is the root of the tree of the finalize operations.
        assert_eq!(roots[0], expected_finalize_digest_root(&transactions, &ratified, None)?);
        Ok(())
    }

    /// The root of the commitments inclusion tree of `pinned_record_outputs`.
    const PINNED_COMMITMENTS_INCLUSION_ROOT: &str =
        "5583950781629683007249002997389698020523016524914392570940396128087280645624field";

    /// The root of the commitments inclusion tree of the mainnet genesis block.
    const PINNED_GENESIS_COMMITMENTS_INCLUSION_ROOT: &str =
        "3354540825040947065091133143033639576981952700583366154748919164412067954124field";

    /// Returns record outputs with the commitments 1, 2 and 3, then a record output with a dynamic ID and the
    /// commitment 4.
    fn pinned_record_outputs() -> Vec<Output<CurrentNetwork>> {
        let field = Field::<CurrentNetwork>::from_u64;
        vec![
            Output::Record(field(1), field(11), None, None),
            Output::Record(field(2), field(12), None, None),
            Output::Record(field(3), field(13), None, None),
            Output::RecordWithDynamicID(field(4), field(14), None, None, field(24)),
        ]
    }

    #[test]
    fn test_commitments_inclusion_capacity() {
        // The tree holds 2^30 record leaves.
        assert_eq!(Transactions::<CurrentNetwork>::MAX_COMMITMENTS_INCLUSION_LEAVES, 1 << 30);
        // A block holds at most this many record outputs, which is below the capacity.
        let max_records = Transactions::<CurrentNetwork>::MAX_TRANSACTIONS
            * Transaction::<CurrentNetwork>::MAX_TRANSITIONS
            * CurrentNetwork::MAX_OUTPUTS;
        assert_eq!(max_records, (1 << 29) - (1 << 9));
        assert!(max_records < Transactions::<CurrentNetwork>::MAX_COMMITMENTS_INCLUSION_LEAVES);
    }

    #[test]
    fn test_commitments_inclusion_leaves_are_the_records_of_the_transactions() -> Result<()> {
        let rng = &mut TestRng::default();

        let confirmed = crate::transactions::confirmed::test_helpers::sample_confirmed_transactions();
        let lists = [
            Transactions::from(&confirmed),
            Transactions::from(&sample_each_kind(rng)),
            crate::transactions::test_helpers::sample_block_transactions(rng),
        ];
        for transactions in lists {
            let leaves = transactions.to_commitments_inclusion_leaves()?;
            assert!(!leaves.is_empty());

            // The leaves hold the commitments of the transactions, in order.
            let commitments = transactions.commitments().copied().collect::<Vec<_>>();
            assert_eq!(leaves.iter().map(TransitionLeaf::id).collect::<Vec<_>>(), commitments);
            // Each leaf is the transition leaf of its record output, at its position in its group.
            let outputs = transactions
                .transitions()
                .flat_map(Transition::outputs)
                .filter(|output| output.commitment().is_some())
                .collect::<Vec<_>>();
            for (position, (leaf, output)) in leaves.iter().zip_eq(&outputs).enumerate() {
                assert_eq!(*leaf, output.to_transition_leaf(u8::try_from(position % 32)?));
                assert_eq!(leaf.variant(), 3);
            }

            // The leaves do not depend on the form of the transaction IDs.
            let candidate = crate::transactions::test_helpers::with_digest_ids(&transactions);
            assert_eq!(candidate.to_commitments_inclusion_leaves()?, leaves);
            assert_eq!(candidate.to_commitments_inclusion_root()?, transactions.to_commitments_inclusion_root()?);
        }
        Ok(())
    }

    #[test]
    fn test_commitments_inclusion_leaves_of_a_rejected_transaction_are_the_records_of_its_fee() -> Result<()> {
        let rng = &mut TestRng::default();

        let mut num_rejected_records = 0;
        for confirmed in sample_each_kind(rng).into_iter().filter(|confirmed| !confirmed.is_accepted()) {
            let transactions = Transactions::from(std::slice::from_ref(&confirmed));
            let leaves = transactions.to_commitments_inclusion_leaves()?;
            // The leaves hold the records of the fee.
            let Transaction::Fee(_, fee) = confirmed.transaction() else { bail!("Expected a fee transaction") };
            let fee_commitments = fee.transition().commitments().copied().collect::<Vec<_>>();
            assert_eq!(leaves.iter().map(TransitionLeaf::id).collect::<Vec<_>>(), fee_commitments);
            // The leaves do not hold the records of the rejected deployment or execution.
            let Some(rejected) = confirmed.to_rejected() else { bail!("Expected a rejected transaction") };
            if let Some(execution) = rejected.execution() {
                for commitment in execution.transitions().flat_map(Transition::commitments) {
                    assert!(!leaves.iter().any(|leaf| leaf.id() == *commitment));
                    num_rejected_records += 1;
                }
            }
        }
        // The rejected execution holds a record.
        assert!(num_rejected_records > 0);
        Ok(())
    }

    #[test]
    fn test_commitments_inclusion_leaves_skip_other_outputs() -> Result<()> {
        let rng = &mut TestRng::default();

        let (first, second) = (Field::<CurrentNetwork>::rand(rng), Field::rand(rng));
        let outputs = [
            Output::Public(Field::rand(rng), None),
            Output::Record(first, Field::rand(rng), None, None),
            Output::ExternalRecord(Field::rand(rng)),
            Output::ExternalRecordWithDynamicID(Field::rand(rng), Field::rand(rng)),
            Output::DynamicRecord(Field::rand(rng)),
            Output::Record(second, Field::rand(rng), None, None),
        ];
        let leaves = Transactions::commitments_inclusion_leaves(&outputs)?;
        assert_eq!(leaves, [TransitionLeaf::new(0, 3, first), TransitionLeaf::new(1, 3, second)]);
        Ok(())
    }

    #[test]
    fn test_pinned_commitments_inclusion_root() -> Result<()> {
        let outputs = pinned_record_outputs();
        let leaves = Transactions::commitments_inclusion_leaves(&outputs)?;
        // The record with a dynamic ID has a leaf of version 2.
        assert_eq!(leaves.iter().map(TransitionLeaf::version).collect::<Vec<_>>(), [1, 1, 1, 2]);

        let root = Transactions::commitments_inclusion_root(&leaves)?;
        assert_eq!(root.to_string(), PINNED_COMMITMENTS_INCLUSION_ROOT);
        assert_eq!(root, crate::transactions::test_helpers::expected_commitments_inclusion_root(&leaves)?);
        // The root is deterministic.
        assert_eq!(Transactions::commitments_inclusion_root(&leaves)?, root);

        // Another order of the records gives another root.
        let reversed = outputs.iter().rev().collect::<Vec<_>>();
        let reversed_root =
            Transactions::commitments_inclusion_root(&Transactions::commitments_inclusion_leaves(reversed)?)?;
        assert_ne!(reversed_root, root);
        // A record without its dynamic ID gives another root.
        let mut static_outputs = outputs.clone();
        static_outputs[3] = Output::Record(Field::from_u64(4), Field::from_u64(14), None, None);
        let static_root =
            Transactions::commitments_inclusion_root(&Transactions::commitments_inclusion_leaves(&static_outputs)?)?;
        assert_ne!(static_root, root);
        // Each prefix of the records gives another root.
        for length in 0..leaves.len() {
            assert_ne!(Transactions::commitments_inclusion_root(&leaves[..length])?, root);
        }
        Ok(())
    }

    #[test]
    fn test_pinned_commitments_inclusion_root_of_the_mainnet_genesis_block() -> Result<()> {
        let Some(genesis) = crate::test_helpers::shipped_genesis_block() else { return Ok(()) };
        let root = genesis.transactions().to_commitments_inclusion_root()?;
        assert_eq!(root.to_string(), PINNED_GENESIS_COMMITMENTS_INCLUSION_ROOT);
        assert_eq!(genesis.commitments_inclusion_root()?, root);
        assert_eq!(
            root,
            crate::transactions::test_helpers::expected_commitments_inclusion_root(
                &genesis.transactions().to_commitments_inclusion_leaves()?
            )?
        );
        // The root is not the transactions root.
        assert_ne!(root, genesis.transactions().to_transactions_root()?);
        Ok(())
    }

    #[test]
    fn test_commitments_inclusion_root_of_no_records_is_the_empty_transactions_root() -> Result<()> {
        let empty = Transactions::<CurrentNetwork>::from(&[]);
        assert!(empty.to_commitments_inclusion_leaves()?.is_empty());
        let root = empty.to_commitments_inclusion_root()?;
        assert_eq!(root, empty.to_transactions_root()?);
        assert_eq!(root, *CurrentNetwork::merkle_tree_bhp::<TRANSACTIONS_DEPTH>(&[])?.root());
        assert_eq!(Transactions::commitments_inclusion_root(&[])?, root);
        Ok(())
    }
}
