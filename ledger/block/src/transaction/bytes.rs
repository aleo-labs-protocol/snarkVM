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

impl<N: Network> FromBytes for Transaction<N> {
    /// Reads the transaction from the buffer, recomputing the transaction ID unless `unchecked` is set.
    #[inline]
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid transaction version"));
        }

        // Read the variant.
        let variant = u8::read_le(&mut reader)?;
        // Match the variant.
        let (id, transaction) = match variant {
            0 => {
                // Read the ID.
                let id = N::TransactionID::read_le(&mut reader)?;
                // Read the owner.
                let owner = ProgramOwner::read_le(&mut reader)?;
                // Read the deployment.
                let deployment = Deployment::read_le_with_unchecked(&mut reader, unchecked)?;
                // Read the fee.
                let fee = Fee::read_le_with_unchecked(&mut reader, unchecked)?;

                // Initialize the transaction.
                let transaction = match unchecked {
                    true => deployment
                        .to_deployment_id()
                        .map(|deployment_id| Self::Deploy(id, deployment_id, owner, Box::new(deployment), fee)),
                    false => Self::from_deployment(owner, deployment, fee),
                }
                .map_err(|e| error(e.to_string()))?;
                // Return the ID and the transaction.
                (id, transaction)
            }
            1 => {
                // Read the ID.
                let id = N::TransactionID::read_le(&mut reader)?;
                // Read the execution.
                let execution = Execution::read_le_with_unchecked(&mut reader, unchecked)?;

                // Read the fee variant.
                let fee_variant = u8::read_le(&mut reader)?;
                // Read the fee.
                let fee = match fee_variant {
                    0u8 => None,
                    1u8 => Some(Fee::read_le_with_unchecked(&mut reader, unchecked)?),
                    _ => return Err(error("Invalid fee variant")),
                };

                // Initialize the transaction.
                let transaction = match unchecked {
                    true => execution
                        .to_execution_id()
                        .map(|execution_id| Self::Execute(id, execution_id, Box::new(execution), fee)),
                    false => Self::from_execution(execution, fee),
                }
                .map_err(|e| error(e.to_string()))?;
                // Return the ID and the transaction.
                (id, transaction)
            }
            2 => {
                // Read the ID.
                let id = N::TransactionID::read_le(&mut reader)?;
                // Read the fee.
                let fee = Fee::read_le_with_unchecked(&mut reader, unchecked)?;

                // Initialize the transaction.
                let transaction = match unchecked {
                    true => Ok(Self::Fee(id, fee)),
                    false => Self::from_fee(fee),
                }
                .map_err(|e| error(e.to_string()))?;
                // Return the ID and the transaction.
                (id, transaction)
            }
            3.. => return Err(error("Invalid transaction variant")),
        };

        // Ensure the transaction ID matches.
        match transaction.id() == id {
            // Return the transaction.
            true => Ok(transaction),
            false => Err(error("Transaction ID mismatch")),
        }
    }

    /// Reads the transaction from the buffer.
    #[inline]
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the transaction from the buffer without checking the data, trusting the stored transaction ID.
    #[inline]
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for Transaction<N> {
    /// Writes the transaction to the buffer.
    #[inline]
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.write_le_internal(writer, true)
    }
}

impl<N: Network> Transaction<N> {
    /// Returns the digest ID of the transaction: the BLAKE2b-512 digest, under `TRANSACTION_ID_PERSONALIZATION`, of
    /// the network ID, then the bytes that `ToBytes::write_le` writes for the transaction without its transaction
    /// ID, with the proof of the execution and the proof of the fee written as absent.
    ///
    /// The digest ID does not depend on the transaction ID that the transaction holds, on the proof of the
    /// execution, or on the proof of the fee. It depends on every other byte that `ToBytes::write_le` writes.
    pub fn to_digest_id(&self) -> Result<N::TransactionID> {
        Ok(N::TransactionID::from_digest(self.to_digest_id_bytes()?))
    }

    /// Returns the 64 bytes of the digest ID of the transaction.
    pub(crate) fn to_digest_id_bytes(&self) -> Result<[u8; 64]> {
        let mut hasher = Blake2b512::new(&TRANSACTION_ID_PERSONALIZATION);
        self.write_digest_preimage(&mut hasher)?;
        Ok(hasher.finalize())
    }

    /// Writes the preimage of the digest ID to the buffer: the network ID, then the bytes that `ToBytes::write_le`
    /// writes for the transaction without its transaction ID, with the proof of the execution and the proof of
    /// the fee written as absent.
    pub(crate) fn write_digest_preimage<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the network ID.
        N::ID.write_le(&mut writer)?;
        // Write the transaction.
        self.write_le_internal(writer, false)
    }

    /// Writes the transaction to the buffer. If `include_id_and_proofs` is `false`, this writes no transaction ID,
    /// and it writes the proof of the execution and the proof of the fee as absent.
    fn write_le_internal<W: Write>(&self, mut writer: W, include_id_and_proofs: bool) -> IoResult<()> {
        // Write the version.
        1u8.write_le(&mut writer)?;

        // Write the transaction.
        // Note: We purposefully do not write out the deployment or execution ID,
        // and instead recompute it when reconstructing the transaction, to ensure there was no malleability.
        match self {
            Self::Deploy(id, _, owner, deployment, fee) => {
                // Write the variant.
                0u8.write_le(&mut writer)?;
                // Write the ID.
                if include_id_and_proofs {
                    id.write_le(&mut writer)?;
                }
                // Write the owner.
                owner.write_le(&mut writer)?;
                // Write the deployment.
                deployment.write_le(&mut writer)?;
                // Write the fee.
                fee.write_le_internal(&mut writer, include_id_and_proofs)
            }
            Self::Execute(id, _, execution, fee) => {
                // Write the variant.
                1u8.write_le(&mut writer)?;
                // Write the ID.
                if include_id_and_proofs {
                    id.write_le(&mut writer)?;
                }
                // Write the execution.
                execution.write_le_internal(&mut writer, include_id_and_proofs)?;
                // Write the fee.
                match fee {
                    None => 0u8.write_le(&mut writer),
                    Some(fee) => {
                        1u8.write_le(&mut writer)?;
                        fee.write_le_internal(&mut writer, include_id_and_proofs)
                    }
                }
            }
            Self::Fee(id, fee) => {
                // Write the variant.
                2u8.write_le(&mut writer)?;
                // Write the ID.
                if include_id_and_proofs {
                    id.write_le(&mut writer)?;
                }
                // Write the fee.
                fee.write_le_internal(&mut writer, include_id_and_proofs)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::types::Address;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_bytes() -> Result<()> {
        let rng = &mut TestRng::default();

        for expected in [
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, false, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
        ]
        .into_iter()
        {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le()?;
            assert_eq!(expected, Transaction::read_le(&expected_bytes[..])?);
            assert_eq!(expected, Transaction::read_le_unchecked(&expected_bytes[..])?);
        }
        Ok(())
    }

    #[test]
    fn test_unchecked_trusts_id() -> Result<()> {
        let rng = &mut TestRng::default();

        for transaction in [
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_fee_public_transaction(rng),
        ] {
            let mut bytes = transaction.to_bytes_le()?;
            let id = <CurrentNetwork as Network>::TransactionID::from_legacy_field(Field::rand(rng));
            bytes[2..34].copy_from_slice(&id.to_bytes_le()?);

            assert!(Transaction::<CurrentNetwork>::read_le(&bytes[..]).is_err());
            let candidate = Transaction::<CurrentNetwork>::read_le_unchecked(&bytes[..])?;
            assert_eq!(candidate.id(), id);
            assert_eq!(candidate.to_bytes_le()?, bytes);
        }
        Ok(())
    }

    #[test]
    fn test_digest_id_is_rejected() -> Result<()> {
        let rng = &mut TestRng::default();

        for transaction in [
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_fee_public_transaction(rng),
        ] {
            // Replace the 32-byte ID with a 65-byte digest ID.
            let expected = transaction.to_bytes_le()?;
            let id = <CurrentNetwork as Network>::TransactionID::from_digest([rng.random(); 64]);
            let bytes = [&expected[..2], &id.to_bytes_le()?[..], &expected[34..]].concat();

            // A checked read and an unchecked read both reject the ID.
            assert!(Transaction::<CurrentNetwork>::read_le(&bytes[..]).is_err());
            assert!(Transaction::<CurrentNetwork>::read_le_unchecked(&bytes[..]).is_err());

            // A transaction that holds the ID writes these bytes, and has the inclusion root of its contents.
            let candidate = match transaction.clone() {
                Transaction::Deploy(_, deployment_id, owner, deployment, fee) => {
                    Transaction::Deploy(id, deployment_id, owner, deployment, fee)
                }
                Transaction::Execute(_, execution_id, execution, fee) => {
                    Transaction::Execute(id, execution_id, execution, fee)
                }
                Transaction::Fee(_, fee) => Transaction::Fee(id, fee),
            };
            assert_eq!(candidate.id(), id);
            assert_eq!(candidate.to_bytes_le()?, bytes);
            assert_eq!(candidate.inclusion_root()?, transaction.to_root()?);
            assert_eq!(transaction.inclusion_root()?, transaction.to_root()?);
        }
        Ok(())
    }

    /// Returns the transaction with the ID and the contents of `transaction`, without the proof of its execution
    /// and the proof of its fee.
    fn without_proofs<N: Network>(transaction: &Transaction<N>) -> Result<Transaction<N>> {
        let without_proof = |fee: &Fee<N>| Fee::from_unchecked(fee.transition().clone(), fee.global_state_root(), None);
        Ok(match transaction {
            Transaction::Deploy(id, deployment_id, owner, deployment, fee) => {
                Transaction::Deploy(*id, *deployment_id, *owner, deployment.clone(), without_proof(fee))
            }
            Transaction::Execute(id, execution_id, execution, fee) => {
                let execution = Execution::from(execution.transitions().cloned(), execution.global_state_root(), None)?;
                Transaction::Execute(*id, *execution_id, Box::new(execution), fee.as_ref().map(without_proof))
            }
            Transaction::Fee(id, fee) => Transaction::Fee(*id, without_proof(fee)),
        })
    }

    /// Returns the number of proofs in the transaction.
    fn num_proofs<N: Network>(transaction: &Transaction<N>) -> usize {
        let (execution, fee) = match transaction {
            Transaction::Deploy(_, _, _, _, fee) | Transaction::Fee(_, fee) => (None, Some(fee)),
            Transaction::Execute(_, _, execution, fee) => (Some(execution), fee.as_ref()),
        };
        usize::from(execution.is_some_and(|execution| execution.proof().is_some()))
            + usize::from(fee.is_some_and(|fee| fee.proof().is_some()))
    }

    /// Checks the digest ID of the transaction against the bytes of the transaction without its proofs.
    /// Returns the preimage of the digest ID, and the 64 bytes of the digest ID.
    fn check_digest_id<N: Network>(transaction: &Transaction<N>) -> Result<(Vec<u8>, [u8; 64])> {
        // The transaction holds a legacy ID, which is the 32 bytes after the version and the variant.
        let proofless = without_proofs(transaction)?;
        let bytes = proofless.to_bytes_le()?;
        assert_eq!(bytes[2..34], transaction.id().to_bytes_le()?[..]);

        // The preimage is the network ID, then the bytes of the transaction without its proofs and its ID.
        let mut preimage = Vec::new();
        transaction.write_digest_preimage(&mut preimage)?;
        assert_eq!(preimage, [&N::ID.to_le_bytes()[..], &bytes[..2], &bytes[34..]].concat());

        // The digest ID is the digest of the preimage.
        let digest = Blake2b512::hash(&preimage, b"AleoTransaction0");
        let digest_id = transaction.to_digest_id()?;
        assert_eq!(digest_id, N::TransactionID::from_digest(digest));
        assert_eq!(transaction.to_digest_id_bytes()?, digest);

        // The transaction without its proofs has the same digest ID, and other bytes if there is a proof.
        assert_eq!(proofless.to_digest_id()?, digest_id);
        assert_eq!(proofless.to_bytes_le()? != transaction.to_bytes_le()?, num_proofs(transaction) > 0);

        // The digest ID is not the ID that the transaction holds.
        assert_ne!(digest_id, transaction.id());
        assert!(digest_id.to_legacy_field().is_err());
        Ok((preimage, digest))
    }

    /// Checks the digest ID of each transaction of the shipped genesis block of `N` against `expected`, in hex.
    /// Under `dev-network`, whose genesis targets reject the block, it checks nothing.
    fn check_shipped_genesis_digest_ids<N: Network>(name: &str, expected: &[&str]) -> Result<()> {
        // `dev-network` lowers the consensus heights and the genesis targets together.
        if N::CONSENSUS_VERSION_HEIGHTS() != &N::_CONSENSUS_VERSION_HEIGHTS {
            return Ok(());
        }
        let block = crate::Block::<N>::read_le(N::genesis_bytes())?;
        let transactions = block.transactions();
        assert_eq!(transactions.len(), expected.len());
        crate::test_helpers::print_vector(
            &format!("{name}_genesis.transaction_preimage.count"),
            &u32::try_from(expected.len())?.to_le_bytes(),
        );

        let mut digests = Vec::with_capacity(expected.len());
        for (index, transaction) in transactions.iter().enumerate() {
            assert_eq!(num_proofs(transaction), 2);
            let (preimage, digest) = check_digest_id(transaction)?;
            crate::test_helpers::print_vector(&format!("{name}_genesis.transaction_preimage.{index}"), &preimage);
            crate::test_helpers::print_vector(&format!("{name}_genesis.transaction_digest_id.{index}"), &digest);
            digests.push(crate::test_helpers::encode_hex(&digest));
        }
        assert_eq!(digests, expected);
        Ok(())
    }

    /// Returns the transaction that `transaction` becomes when one bit of its bytes changes. The bit is in the
    /// one place where the bytes hold `needle`, at or after `offset` in `needle`.
    ///
    /// The result is read without checks, so it holds the IDs that `transaction` holds.
    fn flip_bit_in(
        transaction: &Transaction<CurrentNetwork>,
        needle: &[u8],
        offset: usize,
    ) -> Result<Transaction<CurrentNetwork>> {
        let bytes = transaction.to_bytes_le()?;
        let starts: Vec<_> =
            bytes.windows(needle.len()).enumerate().filter(|(_, window)| *window == needle).map(|(i, _)| i).collect();
        assert_eq!(starts.len(), 1, "The bytes must hold the needle in one place");

        for index in starts[0] + offset..starts[0] + needle.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[index] ^= 1 << bit;
                if let Ok(candidate) = Transaction::read_le_unchecked(&changed[..])
                    && candidate.to_bytes_le()? == changed
                {
                    return Ok(candidate);
                }
            }
        }
        bail!("No bit of the needle can change")
    }

    /// Returns the transition with the ID, the program ID, the function name, the inputs and the outputs of
    /// `transition`, and with the given values.
    fn transition_with(
        transition: &Transition<CurrentNetwork>,
        inputs: Vec<crate::Input<CurrentNetwork>>,
        tpk: Group<CurrentNetwork>,
        tcm: Field<CurrentNetwork>,
        scm: Field<CurrentNetwork>,
    ) -> Transition<CurrentNetwork> {
        Transition::new_unchecked(
            *transition.id(),
            *transition.program_id(),
            *transition.function_name(),
            inputs,
            transition.outputs().to_vec(),
            tpk,
            tcm,
            scm,
        )
    }

    /// Returns the execute transaction with the IDs of `transaction`, and with the given contents.
    fn execute_with(
        transaction: &Transaction<CurrentNetwork>,
        transitions: Vec<Transition<CurrentNetwork>>,
        global_state_root: <CurrentNetwork as Network>::StateRoot,
        fee: Option<Fee<CurrentNetwork>>,
    ) -> Result<Transaction<CurrentNetwork>> {
        let Transaction::Execute(id, execution_id, execution, _) = transaction else {
            bail!("Expected an execute transaction");
        };
        let execution = Execution::from(transitions.into_iter(), global_state_root, execution.proof().cloned())?;
        Ok(Transaction::Execute(*id, *execution_id, Box::new(execution), fee))
    }

    /// Returns the ID that the transaction has today, recomputed from its contents: from the function tree and
    /// the commitment of each transition, and from the deployment tree or the transition IDs.
    fn recompute_legacy_id(transaction: &Transaction<CurrentNetwork>) -> Result<Field<CurrentNetwork>> {
        let recompute = |transition: &Transition<CurrentNetwork>| {
            Transition::new(
                *transition.program_id(),
                *transition.function_name(),
                transition.inputs().to_vec(),
                transition.outputs().to_vec(),
                *transition.tpk(),
                *transition.tcm(),
                *transition.scm(),
            )
        };
        let recompute_fee = |fee: &Fee<CurrentNetwork>| {
            Ok::<_, Error>(Fee::from_unchecked(recompute(fee.transition())?, fee.global_state_root(), None))
        };
        let tree = match transaction {
            Transaction::Deploy(_, _, _, deployment, fee) => {
                Transaction::transaction_tree(Transaction::deployment_tree(deployment)?, Some(&recompute_fee(fee)?))?
            }
            Transaction::Execute(_, _, execution, fee) => {
                let transitions = execution.transitions().map(recompute).collect::<Result<Vec<_>>>()?;
                let fee = fee.as_ref().map(recompute_fee).transpose()?;
                Transaction::transaction_tree(Transaction::transitions_tree(transitions.iter())?, fee.as_ref())?
            }
            Transaction::Fee(_, fee) => Transaction::fee_tree(&recompute_fee(fee)?)?,
        };
        Ok(*tree.root())
    }

    #[test]
    fn test_digest_id_is_the_digest_of_the_bytes_without_id_and_proofs() -> Result<()> {
        let rng = &mut TestRng::default();

        let transactions = [
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(3, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            crate::test_helpers::sample_genesis_block_and_transaction(rng).1,
            crate::transaction::test_helpers::sample_private_fee_transaction(rng),
            crate::transaction::test_helpers::sample_fee_public_transaction(rng),
        ];
        // The samples hold each kind of transaction, and an execution without a fee.
        assert_eq!(transactions.iter().filter(|transaction| transaction.is_deploy()).count(), 5);
        assert_eq!(transactions.iter().filter(|transaction| transaction.is_fee()).count(), 2);
        assert_eq!(transactions.iter().map(num_proofs).collect::<Vec<_>>(), [1, 1, 1, 1, 1, 2, 2, 1, 1, 1]);
        assert!(matches!(transactions[7], Transaction::Execute(_, _, _, None)));

        let mut digests = Vec::new();
        for transaction in &transactions {
            // Check the ID that the transaction holds is its ID today.
            assert_eq!(transaction.id().to_legacy_field()?, recompute_legacy_id(transaction)?);
            // Check the digest ID.
            digests.push(check_digest_id(transaction)?.1);
        }
        // Each transaction has its own digest ID.
        for (i, digest) in digests.iter().enumerate() {
            assert!(!digests[i + 1..].contains(digest), "digest ID {i} is not unique");
        }
        Ok(())
    }

    #[test]
    fn test_mainnet_genesis_digest_ids_are_pinned() -> Result<()> {
        check_shipped_genesis_digest_ids::<console::network::MainnetV0>("mainnet", &[
            "c6ecb2f398195cb61af6e09403ce428e67c67dfbd9f4d8bf1d8a9f8d3c67ac084358e6c0aad8b415d049d6cd5b43f4b949ff9b92896ea8d83542c8d5ec3e8009",
            "77ba98ee2636e4054fe50fc81e7b785176f0bf1be2f719e46acb6245ca0fd4bcfaa1904a59ddf18e75959ad87980d2206d0b84afb193113d2b9f1edf8e028196",
            "2fa47d631b99522fb9a72ba6c5b11c866833d92b0fc8deac9f64fffda8abc2980afcd3afad0ee6275416c0fef9f95dc5cb9688c1e523589f2c024269e6bbe44e",
            "0dc036ff93e4bcf092feeeffb9a76002859e5172972c4578d1a36fa5e4aa4df804b704337c24b33ffebdd63ed0a64c5b34222658568325ee33a9c3dbb88d828f",
        ])
    }

    #[test]
    fn test_testnet_genesis_digest_ids_are_pinned() -> Result<()> {
        check_shipped_genesis_digest_ids::<console::network::TestnetV0>("testnet", &[
            "8231efc5c09734a484633672941c9858b598ff5e56e49cc46406db492123bfb24410e5cd9555d5f06105b5a69b71ed392352335463e23d4c48e76edc638f0896",
            "5156126bf068323f92ba42a15eddd1d71d2d10daa38594a085080143b32d0f2e0e8c3a70c601634fec6197351a8d9cf28dfd19ff9457c0865a9829ede4d6bbd7",
            "e7248262c7c22d8518c95e509ebded97ce2105bdbf63b4f002624ea20f4cce68a62281af829103b85714faa48226cf903c28e3ffb59082882bd96e41b0062e22",
            "e44a2ef32f977788356807a614abd60a4dc4444d8a359fb592cb7aa67d2fff4764b82b02d8199903be14d87bca34ba2b87e8c1b74b6ee3c0a6caa9b75fbe37d3",
        ])
    }

    #[test]
    fn test_digest_id_does_not_bind_proofs_or_held_ids() -> Result<()> {
        let rng = &mut TestRng::default();

        // Swap the proof of the execution and the proof of the fee.
        let transaction = crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0);
        let Transaction::Execute(id, execution_id, execution, Some(fee)) = &transaction else {
            bail!("Expected an execute transaction with a fee");
        };
        assert_ne!(execution.proof(), fee.proof());
        let swapped_execution =
            Execution::from(execution.transitions().cloned(), execution.global_state_root(), fee.proof().cloned())?;
        let swapped_fee =
            Fee::from_unchecked(fee.transition().clone(), fee.global_state_root(), execution.proof().cloned());
        let swapped = Transaction::Execute(*id, *execution_id, Box::new(swapped_execution), Some(swapped_fee));
        assert_ne!(swapped.to_bytes_le()?, transaction.to_bytes_le()?);
        assert_eq!(swapped.to_digest_id()?, transaction.to_digest_id()?);

        // Replace the transaction ID and the execution ID that the transaction holds.
        let other_id = <CurrentNetwork as Network>::TransactionID::from_legacy_field(Field::rand(rng));
        let other = Transaction::Execute(other_id, Field::rand(rng), execution.clone(), Some(fee.clone()));
        assert_ne!(other.to_bytes_le()?, transaction.to_bytes_le()?);
        assert_eq!(other.to_digest_id()?, transaction.to_digest_id()?);
        // Hold the digest ID itself.
        let digest_id = transaction.to_digest_id()?;
        let other = Transaction::Execute(digest_id, *execution_id, execution.clone(), Some(fee.clone()));
        assert_eq!(other.id(), digest_id);
        assert_eq!(other.to_digest_id()?, digest_id);

        // Replace the proof of the fee of a deploy transaction and of a fee transaction.
        let deploy =
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, false, rng);
        let fee_transaction = crate::transaction::test_helpers::sample_fee_public_transaction(rng);
        for transaction in [deploy, fee_transaction] {
            let other_fee = |fee: &Fee<CurrentNetwork>| {
                assert_ne!(fee.proof(), execution.proof());
                Fee::from_unchecked(fee.transition().clone(), fee.global_state_root(), execution.proof().cloned())
            };
            let other = match &transaction {
                Transaction::Deploy(id, deployment_id, owner, deployment, fee) => {
                    Transaction::Deploy(*id, *deployment_id, *owner, deployment.clone(), other_fee(fee))
                }
                Transaction::Fee(id, fee) => Transaction::Fee(*id, other_fee(fee)),
                Transaction::Execute(..) => bail!("Expected a deploy transaction or a fee transaction"),
            };
            assert_ne!(other.to_bytes_le()?, transaction.to_bytes_le()?);
            assert_eq!(other.to_digest_id()?, transaction.to_digest_id()?);
        }
        Ok(())
    }

    #[test]
    fn test_digest_id_binds_the_network() -> Result<()> {
        use console::network::TestnetV0;

        let rng = &mut TestRng::default();

        for transaction in [
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            crate::transaction::test_helpers::sample_private_fee_transaction(rng),
        ] {
            // The transaction has the same bytes on both networks.
            let bytes = transaction.to_bytes_le()?;
            let testnet_transaction = Transaction::<TestnetV0>::read_le_unchecked(&bytes[..])?;
            assert_eq!(testnet_transaction.to_bytes_le()?, bytes);

            // The preimages differ in the network ID only.
            let (preimage, digest) = check_digest_id(&transaction)?;
            let (testnet_preimage, testnet_digest) = check_digest_id(&testnet_transaction)?;
            assert_eq!((&preimage[..2], &testnet_preimage[..2]), (&[0u8, 0][..], &[1u8, 0][..]));
            assert_eq!(preimage[2..], testnet_preimage[2..]);
            assert_ne!(digest, testnet_digest);
        }
        Ok(())
    }

    #[test]
    fn test_digest_id_binds_the_contents_of_an_execute_transaction() -> Result<()> {
        use console::program::{Literal, Plaintext};

        let rng = &mut TestRng::default();

        for is_fee_private in [true, false] {
            let transaction =
                crate::transaction::test_helpers::sample_execution_transaction_with_fee(is_fee_private, rng, 0);
            let Transaction::Execute(_, _, execution, Some(fee)) = &transaction else {
                bail!("Expected an execute transaction with a fee");
            };
            let transitions: Vec<_> = execution.transitions().cloned().collect();
            let (root, first) = (execution.global_state_root(), &transitions[0]);
            let (inputs, tpk, tcm, scm) = (first.inputs().to_vec(), *first.tpk(), *first.tcm(), *first.scm());
            let other_root: <CurrentNetwork as Network>::StateRoot = Field::<CurrentNetwork>::rand(rng).into();
            // Returns the transaction with the given first transition.
            let with_first = |first: Transition<CurrentNetwork>| {
                let transitions = [vec![first], transitions[1..].to_vec()].concat();
                execute_with(&transaction, transitions, root, Some(fee.clone()))
            };
            // Returns the transaction with the given fee transition and global state root of the fee.
            let with_fee = |transition: Transition<CurrentNetwork>, fee_root| {
                let fee = Fee::from_unchecked(transition, fee_root, fee.proof().cloned());
                execute_with(&transaction, transitions.clone(), root, Some(fee))
            };

            // The control has the digest ID of the transaction.
            let control = with_fee(fee.transition().clone(), fee.global_state_root())?;
            assert_eq!(control, transaction);

            // Replace the amount in a public input of the fee, and keep the ID of the input.
            let with_fee_amount = |index: usize| {
                let fee_transition = fee.transition();
                let mut fee_inputs = fee_transition.inputs().to_vec();
                let crate::Input::Public(id, Some(Plaintext::Literal(Literal::U64(amount), _))) = &fee_inputs[index]
                else {
                    bail!("Expected a public `u64` input");
                };
                let other_amount = Plaintext::from(Literal::U64(U64::new(**amount + 1)));
                fee_inputs[index] = crate::Input::Public(*id, Some(other_amount));
                let fee_transition = transition_with(
                    fee_transition,
                    fee_inputs,
                    *fee_transition.tpk(),
                    *fee_transition.tcm(),
                    *fee_transition.scm(),
                );
                with_fee(fee_transition, fee.global_state_root())
            };
            // The base amount and the priority amount are the last two inputs but one of the fee.
            let num_fee_inputs = fee.transition().inputs().len();
            let other_base_amount = with_fee_amount(num_fee_inputs - 3)?;
            let other_priority_amount = with_fee_amount(num_fee_inputs - 2)?;
            assert_eq!(*other_base_amount.base_fee_amount()?, *transaction.base_fee_amount()? + 1);
            assert_eq!(*other_priority_amount.priority_fee_amount()?, *transaction.priority_fee_amount()? + 1);

            // Change one bit of the ciphertext of a record.
            let (_, record) = transaction.records().next().ok_or_else(|| anyhow!("Expected a record"))?;
            let other_record = flip_bit_in(&transaction, &record.to_bytes_le()?, 0)?;
            assert_ne!(other_record.records().next().map(|(_, record)| record), Some(record));

            // Each change keeps the ID that the transaction has today, or does not.
            let changes = [
                // The global state root of the execution, and of the fee.
                (execute_with(&transaction, transitions.clone(), other_root, Some(fee.clone()))?, true),
                (with_fee(fee.transition().clone(), other_root)?, true),
                // The public key, the commitment and the signer commitment of a transition.
                (with_first(transition_with(first, inputs.clone(), Group::rand(rng), tcm, scm))?, true),
                (with_first(transition_with(first, inputs.clone(), tpk, Field::rand(rng), scm))?, false),
                (with_first(transition_with(first, inputs.clone(), tpk, tcm, Field::rand(rng)))?, true),
                // The ciphertext of a record.
                (other_record, true),
                // The base amount and the priority amount of the fee, under the ID of the input.
                (other_base_amount, true),
                (other_priority_amount, true),
                // The fee is absent.
                (execute_with(&transaction, transitions.clone(), root, None)?, false),
            ];
            let legacy_id = transaction.id().to_legacy_field()?;
            let mut digests = vec![transaction.to_digest_id()?];
            for (i, (changed, keeps_legacy_id)) in changes.iter().enumerate() {
                assert_eq!(changed.id(), transaction.id());
                assert_ne!(changed.to_bytes_le()?, transaction.to_bytes_le()?);
                assert_eq!(recompute_legacy_id(changed)? == legacy_id, *keeps_legacy_id, "change {i}");
                // Each change gives another digest ID.
                let digest = changed.to_digest_id()?;
                assert!(!digests.contains(&digest), "change {i}");
                digests.push(digest);
            }
        }
        Ok(())
    }

    #[test]
    fn test_digest_id_binds_the_contents_of_a_deploy_transaction() -> Result<()> {
        let rng = &mut TestRng::default();

        // A version 1 deployment does not have the hash of its bytes in its ID today, and a version 2 deployment
        // does.
        for (version, has_translation_keys) in [(1, false), (2, false), (2, true)] {
            let transaction = crate::transaction::test_helpers::sample_deployment_transaction(
                version,
                Uniform::rand(rng),
                has_translation_keys,
                false,
                rng,
            );
            let Transaction::Deploy(id, deployment_id, owner, deployment, fee) = &transaction else {
                bail!("Expected a deploy transaction");
            };
            // The last entry is the key of a record if the deployment has translation keys.
            let (_, (verifying_key, certificate)) =
                deployment.verifying_keys().last().ok_or_else(|| anyhow!("Expected a verifying key"))?;
            assert_eq!(deployment.translation_verifying_keys().is_some(), has_translation_keys);

            // Replace the address of the program owner, and the edition.
            let other_owner = ProgramOwner::from(Address::rand(rng), *owner.signature());
            let mut other_deployment = deployment.clone();
            other_deployment.set_edition_raw(deployment.edition().wrapping_add(1));

            // Each change keeps the ID that the transaction has today, or does not.
            let binds_bytes = version != 1;
            let changes = [
                // One bit of the signature of the program owner.
                (flip_bit_in(&transaction, &owner.signature().to_bytes_le()?, 0)?, true),
                // The address of the program owner.
                (Transaction::Deploy(*id, *deployment_id, other_owner, deployment.clone(), fee.clone()), true),
                // One bit of a certificate.
                (flip_bit_in(&transaction, &certificate.to_bytes_le()?, 0)?, !binds_bytes),
                // One bit of a verifying key.
                (flip_bit_in(&transaction, &verifying_key.to_bytes_le()?, 0)?, !binds_bytes),
                // The edition.
                (Transaction::Deploy(*id, *deployment_id, *owner, other_deployment, fee.clone()), !binds_bytes),
            ];
            let legacy_id = transaction.id().to_legacy_field()?;
            let mut digests = vec![transaction.to_digest_id()?];
            for (i, (changed, keeps_legacy_id)) in changes.iter().enumerate() {
                assert_eq!(changed.id(), transaction.id());
                assert_ne!(changed.to_bytes_le()?, transaction.to_bytes_le()?);
                assert_eq!(
                    recompute_legacy_id(changed)? == legacy_id,
                    *keeps_legacy_id,
                    "version {version}, change {i}"
                );
                // Each change gives another digest ID.
                let digest = changed.to_digest_id()?;
                assert!(!digests.contains(&digest), "version {version}, change {i}");
                digests.push(digest);
            }
        }
        Ok(())
    }
}
