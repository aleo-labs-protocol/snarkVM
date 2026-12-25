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
        Self::compute_batch_id(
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
        let mut preimage = Vec::new();
        // Insert the author.
        author.write_le(&mut preimage)?;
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
        // Hash the preimage.
        N::hash_bhp1024(&preimage.to_bits_le())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// The batch ID of [`PinnedInputs::new`].
    pub(crate) const PINNED_BATCH_ID: &str =
        "3663991836294360813928360902621917147402797374315467214969053452407511006264field";

    const SOLUTION_ID: u64 = 0x0123_4567_89ab_cdef;
    const SOLUTION_CHECKSUM: u128 = 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff;
    const TRANSACTION_ID: &str = "31415926535897932384626433832795028841971693993751058209749445923field";
    const TRANSACTION_CHECKSUM: u128 = 0xffee_ddcc_bbaa_9988_7766_5544_3322_1100;

    /// Returns the field element that `string` encodes.
    fn field(string: &str) -> Field<CurrentNetwork> {
        // The field literals in these tests are well-formed, so `unwrap` does not panic.
        Field::from_str(string).unwrap()
    }

    /// The inputs of a batch ID.
    pub(crate) struct PinnedInputs {
        pub(crate) author: Address<CurrentNetwork>,
        pub(crate) round: u64,
        pub(crate) timestamp: i64,
        pub(crate) committee_id: Field<CurrentNetwork>,
        pub(crate) transmission_ids: Vec<TransmissionID<CurrentNetwork>>,
        pub(crate) previous_certificate_ids: Vec<Field<CurrentNetwork>>,
    }

    impl PinnedInputs {
        /// Returns the pinned inputs.
        pub(crate) fn new() -> Self {
            Self {
                // The address literal is well-formed, so `unwrap` does not panic.
                author: Address::from_str("aleo1zjgm6uwrc692cgml69f7uqfqagvwlph40ptx5j8kvtdms76geqxs2g6suk").unwrap(),
                round: 4,
                timestamp: 1_700_000_000,
                committee_id: field("1234567890123456789012345678901234567890123456789012345678901234567890field"),
                transmission_ids: vec![
                    TransmissionID::Solution(SOLUTION_ID.into(), SOLUTION_CHECKSUM),
                    TransmissionID::Transaction(field(TRANSACTION_ID).into(), TRANSACTION_CHECKSUM),
                ],
                previous_certificate_ids: vec![
                    field("1111111111111111111111111111111111111111111111111111111111111111111111field"),
                    field("2222222222222222222222222222222222222222222222222222222222222222222222field"),
                ],
            }
        }

        /// Returns the batch ID of the inputs.
        fn batch_id(&self) -> Field<CurrentNetwork> {
            // Each list holds fewer than `u32::MAX` IDs, so `unwrap` does not panic.
            BatchHeader::compute_batch_id(
                self.author,
                self.round,
                self.timestamp,
                self.committee_id,
                &self.transmission_ids.iter().copied().collect(),
                &self.previous_certificate_ids.iter().copied().collect(),
            )
            .unwrap()
        }
    }

    #[test]
    fn test_batch_id_is_pinned() {
        let pinned = PinnedInputs::new().batch_id();
        assert_eq!(pinned.to_string(), PINNED_BATCH_ID);

        // Check the batch ID with a ratification, the variant that the pinned inputs lack.
        let mut inputs = PinnedInputs::new();
        inputs.transmission_ids.insert(0, TransmissionID::Ratification);
        let with_ratification = inputs.batch_id();
        assert_eq!(
            with_ratification.to_string(),
            "6099986248299155962821914102225134302047712568692943480189583662521180845410field"
        );

        // A change to any input, or to the order of either list of IDs, gives another batch ID.
        let changes: [fn(&mut PinnedInputs); 15] = [
            |inputs| inputs.author = Address::zero(),
            |inputs| inputs.round += 1,
            |inputs| inputs.timestamp += 1,
            |inputs| inputs.committee_id += Field::one(),
            |inputs| inputs.transmission_ids[0] = TransmissionID::Solution((SOLUTION_ID + 1).into(), SOLUTION_CHECKSUM),
            |inputs| inputs.transmission_ids[0] = TransmissionID::Solution(SOLUTION_ID.into(), SOLUTION_CHECKSUM + 1),
            |inputs| {
                let transaction_id = (field(TRANSACTION_ID) + Field::one()).into();
                inputs.transmission_ids[1] = TransmissionID::Transaction(transaction_id, TRANSACTION_CHECKSUM);
            },
            |inputs| {
                let transaction_id = field(TRANSACTION_ID).into();
                inputs.transmission_ids[1] = TransmissionID::Transaction(transaction_id, TRANSACTION_CHECKSUM - 1);
            },
            |inputs| inputs.transmission_ids.swap(0, 1),
            |inputs| inputs.transmission_ids.push(TransmissionID::Ratification),
            |inputs| {
                inputs.transmission_ids.remove(0);
            },
            |inputs| inputs.transmission_ids.clear(),
            |inputs| inputs.previous_certificate_ids[0] += Field::one(),
            |inputs| inputs.previous_certificate_ids.swap(0, 1),
            |inputs| {
                inputs.previous_certificate_ids.pop();
            },
        ];
        let mut batch_ids = IndexSet::from([pinned, with_ratification]);
        for change in changes {
            let mut inputs = PinnedInputs::new();
            change(&mut inputs);
            batch_ids.insert(inputs.batch_id());
        }
        assert_eq!(batch_ids.len(), changes.len() + 2);
    }
}
