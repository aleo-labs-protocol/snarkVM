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
use snarkvm_synthesizer_snark::{Proof, pq_padding::PaddingKind};

impl<N: Network> Transaction<N> {
    /// Returns this execution transaction with its execution proof and fee proof padded to about
    /// `execution_proof_size` and `fee_proof_size` bytes, as version 2 proofs.
    ///
    /// A size of zero, or one the unpadded proof already reaches, leaves that proof unpadded. Existing
    /// padding is replaced. The transaction ID, the execution ID and every transition ID are unchanged,
    /// as none of them depends on the proofs; the serialized bytes, and so the transmission checksum, change.
    ///
    /// Fails for a deployment or fee transaction, or if the padded transaction exceeds the maximum
    /// transaction size.
    pub fn with_padded_proofs<R: Rng + CryptoRng>(
        &self,
        execution_proof_size: usize,
        fee_proof_size: usize,
        kind: PaddingKind,
        rng: &mut R,
    ) -> Result<Self> {
        let Self::Execute(id, execution_id, execution, fee) = self else {
            bail!("Only an execution transaction can have its proofs padded (transaction '{}')", self.id());
        };
        let pad = |proof: Option<&Proof<N>>, size: usize, rng: &mut R| -> Result<Option<Proof<N>>> {
            proof.map(|proof| proof.clone().padded_to_size(size, kind, rng)).transpose()
        };
        // Pad the execution proof.
        let execution = Execution::from(
            execution.transitions().cloned(),
            execution.global_state_root(),
            pad(execution.proof(), execution_proof_size, rng)?,
        )?;
        // Pad the fee proof.
        let fee = match fee {
            Some(fee) => Some(Fee::from(
                fee.transition().clone(),
                fee.global_state_root(),
                pad(fee.proof(), fee_proof_size, rng)?,
            )?),
            None => None,
        };
        // Construct the padded transaction, and ensure its IDs are unchanged.
        let padded = Self::from_execution(execution, fee)?;
        let Self::Execute(padded_id, padded_execution_id, ..) = &padded else {
            bail!("Padding changed the transaction type of '{id}'");
        };
        ensure!(
            padded_id == id && padded_execution_id == execution_id,
            "Padding changed the IDs of transaction '{id}'"
        );
        // Ensure the padded transaction is within the maximum transaction size.
        let size = padded.to_bytes_le()?.len();
        ensure!(
            size <= N::LATEST_MAX_TRANSACTION_SIZE(),
            "The padded transaction '{id}' is {size} bytes, more than the maximum of {} bytes",
            N::LATEST_MAX_TRANSACTION_SIZE()
        );
        Ok(padded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;
    use snarkvm_ledger_narwhal_data::Data;

    type CurrentNetwork = MainnetV0;

    /// The IDs and commitments a transaction carries, other than its bytes.
    fn ids(transaction: &Transaction<CurrentNetwork>) -> Vec<Field<CurrentNetwork>> {
        let mut ids = vec![*transaction.id(), transaction.to_root().unwrap()];
        if let Transaction::Execute(_, execution_id, execution, fee) = transaction {
            ids.push(*execution_id);
            ids.push(execution.to_execution_id().unwrap());
            ids.extend(execution.transitions().map(|transition| **transition.id()));
            ids.extend(execution.transitions().map(|transition| *transition.tcm()));
            if let Some(fee) = fee {
                ids.push(**fee.id());
                ids.push(fee.deployment_or_execution_id().unwrap());
                ids.push(*fee.global_state_root());
            }
            ids.push(*execution.global_state_root());
        }
        ids.extend(transaction.transition_ids().map(|id| **id));
        ids.extend(transaction.output_ids().copied());
        ids.extend(transaction.input_ids().copied());
        ids
    }

    #[test]
    fn test_padding_leaves_ids_unchanged() -> Result<()> {
        let rng = &mut TestRng::default();
        for is_fee_private in [false, true] {
            let transaction =
                crate::transaction::test_helpers::sample_execution_transaction_with_fee(is_fee_private, rng, 0);
            for kind in [PaddingKind::Field, PaddingKind::Bytes] {
                let padded = transaction.with_padded_proofs(200_000, 100_000, kind, rng)?;
                // Every ID and commitment is unchanged.
                assert_eq!(ids(&padded), ids(&transaction));
                // The transaction leaf of the fee is unchanged.
                let fee_id = **padded.fee_transition().unwrap().id();
                assert_eq!(padded.to_leaf(&fee_id)?, transaction.to_leaf(&fee_id)?);
                // Both proofs are padded to about the requested sizes.
                let Transaction::Execute(_, _, execution, Some(fee)) = &padded else { unreachable!() };
                let execution_proof_size = execution.proof().unwrap().to_bytes_le()?.len();
                let fee_proof_size = fee.proof().unwrap().to_bytes_le()?.len();
                assert!((200_000 - 32..=200_000).contains(&execution_proof_size));
                assert!((100_000 - 32..=100_000).contains(&fee_proof_size));
                // The bytes change, and so does the transmission checksum, which commits to them.
                let bytes = padded.to_bytes_le()?;
                assert!(bytes.len() > transaction.to_bytes_le()?.len() + 290_000);
                let checksum = |bytes: Vec<u8>| {
                    Data::<Transaction<CurrentNetwork>>::Buffer(bytes.into()).to_checksum::<CurrentNetwork>()
                };
                assert_ne!(checksum(bytes.clone())?, checksum(transaction.to_bytes_le()?)?);
                // The padded transaction round trips as bytes, unchecked bytes, JSON and bincode.
                assert_eq!(Transaction::read_le(&bytes[..])?, padded);
                assert_eq!(Transaction::read_le_unchecked(&bytes[..])?, padded);
                assert_eq!(
                    serde_json::from_str::<Transaction<CurrentNetwork>>(&serde_json::to_string(&padded)?)?,
                    padded
                );
                assert_eq!(bincode::deserialize::<Transaction<CurrentNetwork>>(&bincode::serialize(&padded)?)?, padded);
                // A re-serialized copy hashes to the same checksum.
                assert_eq!(
                    checksum(Transaction::<CurrentNetwork>::read_le(&bytes[..])?.to_bytes_le()?)?,
                    checksum(bytes)?
                );
                // Padding to zero restores the original transaction.
                assert_eq!(padded.with_padded_proofs(0, 0, kind, rng)?, transaction);
            }
        }
        Ok(())
    }

    #[test]
    fn test_padding_size_limits() {
        let rng = &mut TestRng::default();
        let transaction = crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0);
        // Two proofs of half the maximum transaction size do not fit.
        let half = CurrentNetwork::LATEST_MAX_TRANSACTION_SIZE() / 2;
        assert!(transaction.with_padded_proofs(half, half, PaddingKind::Field, rng).is_err());
        // A fee transaction cannot be padded.
        let fee_transaction = crate::transaction::test_helpers::sample_fee_public_transaction(rng);
        assert!(fee_transaction.with_padded_proofs(1_000, 1_000, PaddingKind::Field, rng).is_err());
    }
}
