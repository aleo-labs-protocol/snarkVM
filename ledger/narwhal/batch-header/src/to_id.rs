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

impl<N: Network> BatchHeader<N> {
    /// Returns the batch ID.
    pub fn to_id(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&self.unsigned_batch_bytes()?.to_bits_le())
    }

    /// Returns the canonical unsigned batch contents in author signing order.
    pub fn unsigned_batch_bytes(&self) -> Result<Vec<u8>> {
        Self::encode_batch_contents(
            self.genesis,
            self.author,
            self.round,
            self.timestamp,
            self.committee_id,
            &self.transmission_ids,
            &self.previous_certificate_ids,
        )
    }
}

impl<N: Network> BatchHeader<N> {
    /// Returns the batch ID.
    pub fn compute_batch_id(
        author: Address<N>,
        round: u64,
        timestamp: i64,
        committee_id: Field<N>,
        transmission_ids: &IndexSet<TransmissionID<N>>,
        previous_certificate_ids: &IndexSet<Field<N>>,
    ) -> Result<Field<N>> {
        let preimage = Self::encode_batch_contents(
            None,
            author.into(),
            round,
            timestamp,
            committee_id,
            transmission_ids,
            previous_certificate_ids,
        )?;
        N::hash_bhp1024(&preimage.to_bits_le())
    }

    /// Encodes the unsigned batch used for the ID and for transparent consensus signatures.
    pub(super) fn encode_batch_contents(
        genesis: Option<N::BlockHash>,
        author: ValidatorIdentity<N>,
        round: u64,
        timestamp: i64,
        committee_id: Field<N>,
        transmission_ids: &IndexSet<TransmissionID<N>>,
        previous_certificate_ids: &IndexSet<Field<N>>,
    ) -> Result<Vec<u8>> {
        let mut preimage = Vec::new();
        if let Some(genesis) = genesis {
            genesis.write_le(&mut preimage)?;
        }
        // Insert the author.
        match author {
            ValidatorIdentity::Legacy(a) => a.write_le(&mut preimage)?,
            ValidatorIdentity::Transparent(_) => author.write_le(&mut preimage)?,
        }
        // Insert the round number.
        round.write_le(&mut preimage)?;
        // Insert the timestamp.
        timestamp.write_le(&mut preimage)?;
        // Insert the committee ID.
        committee_id.write_le(&mut preimage)?;
        // Insert the number of transmissions.
        u32::try_from(transmission_ids.len())?.write_le(&mut preimage)?;
        // Insert the transmission IDs.
        for transmission_id in transmission_ids {
            transmission_id.write_le(&mut preimage)?;
        }
        // Insert the number of previous certificate IDs.
        u32::try_from(previous_certificate_ids.len())?.write_le(&mut preimage)?;
        // Insert the previous certificate IDs.
        for certificate_id in previous_certificate_ids {
            // Insert the certificate ID.
            certificate_id.write_le(&mut preimage)?;
        }
        Ok(preimage)
    }
}
