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

impl<N: Network> Committee<N> {
    /// Returns the committee ID.
    pub fn to_id(&self) -> Result<Field<N>> {
        Self::compute_committee_id(self.starting_round, &self.members, self.total_stake)
    }
}

impl<N: Network> Committee<N> {
    /// Returns the commmitee ID.
    pub fn compute_committee_id(
        starting_round: u64,
        members: &IndexMap<Address<N>, (u64, bool, u8)>,
        total_stake: u64,
    ) -> Result<Field<N>> {
        let mut preimage = Vec::new();
        // Insert the starting_round.
        starting_round.write_le(&mut preimage)?;
        // Write the number of members.
        u16::try_from(members.len())?.write_le(&mut preimage)?;
        // Write the members.
        for (address, (stake, is_open, commission)) in members {
            // Write the address.
            address.write_le(&mut preimage)?;
            // Write the stake.
            stake.write_le(&mut preimage)?;
            // Write the is_open flag.
            is_open.write_le(&mut preimage)?;
            // Write the commission.
            commission.write_le(&mut preimage)?;
        }
        // Insert the total stake.
        total_stake.write_le(&mut preimage)?;
        // Hash the preimage.
        N::hash_bhp1024(&preimage.to_bits_le())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// A committee member, as `(address, stake, is_open, commission)`.
    type Member = (&'static str, u64, bool, u8);

    /// The starting round of the pinned committee.
    const STARTING_ROUND: u64 = 2;

    /// The members of the pinned committee.
    const MEMBERS: [Member; 3] = [
        ("aleo1zjgm6uwrc692cgml69f7uqfqagvwlph40ptx5j8kvtdms76geqxs2g6suk", MIN_VALIDATOR_STAKE, true, 0),
        ("aleo1emmkf6u6h5ghpulfv3l3l5sqphj8wh5rzsqsjkn6swas6wevxgfq5063jl", MIN_VALIDATOR_STAKE + 1, false, 100),
        ("aleo1uw05e74m9k6drj5v4k3awxznnz76d7uy0kej3wfwz2cjd2y4tvpq043jk4", 2 * MIN_VALIDATOR_STAKE, true, 5),
    ];

    /// Returns the committee with the given starting round and members.
    fn committee(starting_round: u64, members: &[Member]) -> Committee<CurrentNetwork> {
        // The address literals in these tests are well-formed, so `unwrap` does not panic.
        let members = members
            .iter()
            .map(|(address, stake, is_open, commission)| {
                (Address::from_str(address).unwrap(), (*stake, *is_open, *commission))
            })
            .collect();
        // Each test passes three members with enough stake and a commission of at most 100, so `unwrap` does not panic.
        Committee::new(starting_round, members).unwrap()
    }

    /// Returns the pinned committee.
    pub(crate) fn pinned_committee() -> Committee<CurrentNetwork> {
        committee(STARTING_ROUND, &MEMBERS)
    }

    #[test]
    fn test_committee_id_is_pinned() {
        let pinned = pinned_committee();
        assert_eq!(
            pinned.id().to_string(),
            "4605387627982638778007332259288311795419752317099590382722403088176722583900field"
        );
        assert_eq!(pinned.id(), pinned.to_id().unwrap());
        assert_eq!(pinned.total_stake(), 4 * MIN_VALIDATOR_STAKE + 1);
        let members = pinned.members();
        assert_eq!(
            pinned.id(),
            Committee::compute_committee_id(STARTING_ROUND, members, pinned.total_stake()).unwrap()
        );

        // A change to the starting round, to a member or to the order of the members gives another committee ID.
        let changes: [fn(&mut u64, &mut [Member; 3]); 7] = [
            |starting_round, _| *starting_round += 1,
            |_, members| members[0].0 = "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc",
            |_, members| members[0].1 += 1,
            // The total stake stays the same.
            |_, members| {
                members[1].1 -= 1;
                members[2].1 += 1;
            },
            |_, members| members[0].2 = false,
            |_, members| members[0].3 = 1,
            |_, members| members.swap(0, 1),
        ];
        let mut ids = HashSet::from([pinned.id()]);
        for change in changes {
            let (mut starting_round, mut members) = (STARTING_ROUND, MEMBERS);
            change(&mut starting_round, &mut members);
            ids.insert(committee(starting_round, &members).id());
        }
        // So does a change to the total stake alone.
        ids.insert(Committee::compute_committee_id(STARTING_ROUND, members, pinned.total_stake() + 1).unwrap());
        assert_eq!(ids.len(), changes.len() + 2);
    }
}
