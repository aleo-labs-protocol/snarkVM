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

mod bytes;
mod serialize;
mod string;

use console::{network::prelude::*, types::Address};
use snarkvm_ledger_committee::Committee;

use indexmap::IndexMap;

type Variant = u8;
/// A helper type to represent the public balances.
type PublicBalances<N> = IndexMap<Address<N>, u64>;
/// A helper type to represent the bonded balances, as a
/// mapping of `staker_address` to `(validator_address, withdrawal_address, amount)`.
type BondedBalances<N> = IndexMap<Address<N>, (Address<N>, Address<N>, u64)>;

// Note: The size of the `Ratify` object is 32 bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum Ratify<N: Network> {
    /// The genesis.
    Genesis(Box<Committee<N>>, Box<PublicBalances<N>>, Box<BondedBalances<N>>),
    /// The block reward.
    BlockReward(u64),
    /// The puzzle reward.
    PuzzleReward(u64),
}

impl<N: Network> Ratify<N> {
    /// Returns the ratification ID.
    pub fn to_id(&self) -> Result<N::RatificationID> {
        Ok(N::hash_bhp1024(&self.to_bytes_le()?.to_bits_le())?.into())
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    pub(crate) fn sample_ratifications(rng: &mut TestRng) -> Vec<Ratify<CurrentNetwork>> {
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee(rng);
        let mut public_balances = PublicBalances::new();
        for (address, _) in committee.members().iter() {
            public_balances.insert(*address, rng.random());
        }
        let bonded_balances = committee
            .members()
            .iter()
            .map(|(address, (amount, _, _))| (*address, (*address, *address, *amount)))
            .collect();

        vec![
            Ratify::Genesis(Box::new(committee), Box::new(public_balances), Box::new(bonded_balances)),
            Ratify::BlockReward(rng.random()),
            Ratify::PuzzleReward(rng.random()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_ratify_size() {
        assert_eq!(std::mem::size_of::<Ratify<console::network::MainnetV0>>(), 32);
    }

    /// Checks that the committee of the shipped genesis block of `N` has the pinned ID, and that the ID is the one
    /// computed from the committee. Under `dev-network`, whose genesis targets reject the block, it checks nothing.
    fn check_shipped_genesis_committee<N: Network>(expected_id: &str, expected_num_members: usize) {
        // `dev-network` lowers the consensus heights and the genesis targets together.
        if N::CONSENSUS_VERSION_HEIGHTS() != &N::_CONSENSUS_VERSION_HEIGHTS {
            return;
        }
        let block = crate::Block::<N>::read_le(N::genesis_bytes()).unwrap();

        // The genesis block holds one ratification, which holds the genesis committee.
        let ratifications = block.ratifications().iter().collect::<Vec<_>>();
        let [Ratify::Genesis(committee, _, _)] = ratifications[..] else {
            panic!("the genesis block must hold one genesis ratification")
        };
        assert_eq!(committee.starting_round(), 0);
        assert_eq!(committee.num_members(), expected_num_members);

        // Check the committee ID.
        assert_eq!(committee.id().to_string(), expected_id);
        assert_eq!(committee.id(), committee.to_id().unwrap());
        let (members, total_stake) = (committee.members(), committee.total_stake());
        assert_eq!(committee.id(), Committee::compute_committee_id(0, members, total_stake).unwrap());
    }

    #[test]
    fn test_mainnet_genesis_committee_id_is_pinned() {
        check_shipped_genesis_committee::<console::network::MainnetV0>(
            "467679028616010701921921406826615984928584722269934597477718907592294556067field",
            16,
        );
    }

    #[test]
    fn test_testnet_genesis_committee_id_is_pinned() {
        check_shipped_genesis_committee::<console::network::TestnetV0>(
            "3933649052753313847739264874790471171576184615606116831712269969488063736687field",
            15,
        );
    }
}
