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

#![allow(clippy::redundant_closure)]

#[cfg(test)]
use console::account::ShortIdentity;
use console::{
    account::{Address, Identity},
    network::Network,
    prelude::{cfg_into_iter, cfg_iter, cfg_reduce},
    program::{Identifier, Literal, Plaintext, Value},
    types::{Boolean, U8, U64},
};
use snarkvm_ledger_committee::Committee;

use anyhow::{Result, bail, ensure};
use indexmap::{IndexMap, indexmap};
use std::str::FromStr;

use rayon::prelude::*;

pub(crate) const COMMITTEE_COUNT_KEY: &str = "aleo1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3ljyzc";
pub(crate) const DELEGATOR_COUNT_KEY: &str = "aleo1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqanmpl0";

/// Returns the committee given the committee map from finalize storage.
pub fn committee_and_delegated_maps_into_committee<N: Network>(
    starting_round: u64,
    committee_map: Vec<(Plaintext<N>, Value<N>)>,
    delegated_map: Vec<(Plaintext<N>, Value<N>)>,
) -> Result<Committee<N>> {
    Committee::new_typed(starting_round, committee_members(&committee_map, &delegated_map)?)
}

fn committee_members<N: Network>(
    committee_map: &[(Plaintext<N>, Value<N>)],
    delegated_map: &[(Plaintext<N>, Value<N>)],
) -> Result<IndexMap<Identity<N>, (u64, bool, u8)>> {
    // Prepare the identifiers.
    let is_open_identifier: Identifier<N> = Identifier::from_str("is_open")?;
    let commission_identifier: Identifier<N> = Identifier::from_str("commission")?;

    let mut delegated = std::collections::HashMap::with_capacity(delegated_map.len());
    for (key, value) in delegated_map {
        ensure!(delegated.insert(mixed_staker_address(key)?, value).is_none(), "Duplicate delegated stake");
    }

    // Extract the committee members.
    committee_map
        .iter()
        .map(|(key, value)| {
            // Extract the address from the key.
            let address = mixed_staker_address(key)?;

            // Extract the committee state from the value.
            let (is_open, commission) = match value {
                Value::Plaintext(Plaintext::Struct(state, _)) => {
                    // Extract the is_open flag from the value.
                    let is_open = match state.get(&is_open_identifier) {
                        Some(Plaintext::Literal(Literal::Boolean(is_open), _)) => **is_open,
                        _ => bail!("Invalid committee state (missing boolean) - {value}"),
                    };
                    // Extract the commission from the value.
                    let commission = match state.get(&commission_identifier) {
                        Some(Plaintext::Literal(Literal::U8(commission), _)) => **commission,
                        _ => bail!("Invalid committee state (missing commission) - {value}"),
                    };
                    // Return the committee state.
                    (is_open, commission)
                }
                _ => bail!("Invalid committee value (missing struct) - {value}"),
            };

            let Some(Value::Plaintext(Plaintext::Literal(Literal::U64(microcredits), _))) = delegated.get(&address)
            else {
                bail!("Missing microcredits for committee member - {address}");
            };
            Ok((address, (**microcredits, is_open, commission)))
        })
        .collect()
}

/// Returns the stakers given the bonded map from finalize storage.
pub fn bonded_map_into_stakers<N: Network>(
    bonded_map: Vec<(Plaintext<N>, Value<N>)>,
) -> Result<IndexMap<Identity<N>, (Identity<N>, u64)>> {
    // Prepare the identifiers.
    let validator_identifier = Identifier::from_str("validator")?;
    let microcredits_identifier = Identifier::from_str("microcredits")?;

    // Convert the given key and value into a staker entry.
    let convert = |key, value| -> Result<_> {
        // Extract the staker from the key.
        let address = mixed_staker_address(&key)?;
        // Extract the bonded state from the value.
        match &value {
            Value::Plaintext(Plaintext::Struct(state, _)) => {
                // Extract the validator from the value.
                let validator = match state.get(&validator_identifier) {
                    Some(key) => mixed_staker_address(key)?,
                    _ => bail!("Invalid bonded state (missing validator) - {value}"),
                };
                // Extract the microcredits from the value.
                let microcredits = match state.get(&microcredits_identifier) {
                    Some(Plaintext::Literal(Literal::U64(microcredits), _)) => **microcredits,
                    _ => bail!("Invalid bonded state (missing microcredits) - {value}"),
                };
                // Return the bonded state.
                Ok((address, (validator, microcredits)))
            }
            _ => bail!("Invalid bonded value (missing struct) - {value}"),
        }
    };

    // Convert the bonded map into stakers.
    let mut stakers = IndexMap::with_capacity(bonded_map.len());
    for (key, value) in bonded_map {
        let (owner, position) = convert(key, value)?;
        ensure!(stakers.insert(owner, position).is_none(), "Duplicate bonded position");
    }
    Ok(stakers)
}

/// Checks that the given committee from committee storage matches the given stakers.
pub fn ensure_stakers_matches<N: Network>(
    committee: &Committee<N>,
    stakers: &IndexMap<Identity<N>, (Identity<N>, u64)>,
) -> Result<()> {
    // Construct the validator map.
    let validator_map: IndexMap<_, _> = cfg_reduce!(
        cfg_into_iter!(stakers)
            .map(|(_, (validator, microcredits))| {
                if committee.members().contains_key(validator) {
                    Some(indexmap! {*validator => *microcredits})
                } else {
                    None
                }
            })
            .flatten(),
        || IndexMap::new(),
        |mut acc, e| {
            for (validator, microcredits) in e {
                let entry: &mut u64 = acc.entry(validator).or_default();
                *entry = entry.saturating_add(microcredits);
            }
            acc
        }
    );

    // Compute the total microcredits.
    let total_microcredits =
        cfg_reduce!(cfg_iter!(validator_map).map(|(_, microcredits)| *microcredits), || 0u64, |a, b| {
            // Add the staker's microcredits to the total microcredits.
            a.saturating_add(b)
        });

    // Ensure the committee and committee map match.
    ensure!(committee.members().len() == validator_map.len(), "Committee and validator map length do not match");
    // Ensure the total microcredits match.
    ensure!(committee.total_stake() == total_microcredits, "Committee and validator map total stake do not match");

    // Iterate over the committee and ensure the committee and validators match.
    for (validator, (microcredits, _, _)) in committee.members() {
        let candidate_microcredits = validator_map.get(validator);
        ensure!(candidate_microcredits.is_some(), "A validator is missing in finalize storage");
        ensure!(
            *microcredits == *candidate_microcredits.unwrap(),
            "Committee contains an incorrect 'microcredits' amount from stakers"
        );
    }

    Ok(())
}

/// Returns the next committee, given the current committee and stakers.
pub fn to_next_committee<N: Network>(
    current_committee: &Committee<N>,
    next_round: u64,
    next_delegated: &IndexMap<Identity<N>, u64>,
) -> Result<Committee<N>> {
    if current_committee.has_short_identity_members() {
        let members = current_committee
            .members()
            .iter()
            .map(|(validator, (_, is_open, commission))| {
                let stake = next_delegated
                    .get(validator)
                    .ok_or_else(|| anyhow::anyhow!("Missing rewarded stake for committee member - {validator}"))?;
                Ok((*validator, (*stake, *is_open, *commission)))
            })
            .collect::<Result<_>>()?;
        return Committee::new_typed(next_round, members);
    }

    // Return the next committee.
    Committee::new_typed(
        next_round,
        cfg_iter!(next_delegated)
            .flat_map(|(delegatee, microcredits)| {
                let Some((_, is_open, commission)) = current_committee.members().get(delegatee) else {
                    // Do nothing, as the delegatee is not part of the committee.
                    return None;
                };
                Some((*delegatee, (*microcredits, *is_open, *commission)))
            })
            .collect(),
    )
}

pub fn to_next_delegated<N: Network>(
    next_stakers: &IndexMap<Identity<N>, (Identity<N>, u64)>,
) -> IndexMap<Identity<N>, u64> {
    // Construct the delegated map.
    let delegated_map: IndexMap<Identity<N>, u64> = cfg_reduce!(
        cfg_into_iter!(next_stakers).map(|(_, (delegatee, microcredits))| indexmap! {*delegatee => *microcredits}),
        || IndexMap::new(),
        |mut acc, e| {
            for (delegatee, microcredits) in e {
                let entry: &mut u64 = acc.entry(delegatee).or_default();
                *entry = entry.saturating_add(microcredits);
            }
            acc
        }
    );

    delegated_map
}

/// Returns the committee map, bonded map, and delegated map, given the committee and stakers.
pub fn to_next_committee_bonded_delegated_map<N: Network>(
    next_committee: &Committee<N>,
    next_stakers: &IndexMap<Identity<N>, (Identity<N>, u64)>,
    next_delegated: &IndexMap<Identity<N>, u64>,
) -> (Vec<(Plaintext<N>, Value<N>)>, Vec<(Plaintext<N>, Value<N>)>, Vec<(Plaintext<N>, Value<N>)>) {
    // Prepare the identifiers.
    let validator_identifier = Identifier::from_str("validator").expect("Failed to parse 'validator'");
    let microcredits_identifier = Identifier::from_str("microcredits").expect("Failed to parse 'microcredits'");
    let is_open_identifier = Identifier::from_str("is_open").expect("Failed to parse 'is_open'");
    let commission_identifier = Identifier::from_str("commission").expect("Failed to parse 'commission'");

    // Construct the committee map.
    let committee_map = cfg_iter!(next_committee.members())
        .map(|(validator, (_, is_open, commission))| {
            // Construct the committee state.
            let committee_state = indexmap! {
                is_open_identifier => Plaintext::from(Literal::Boolean(Boolean::new(*is_open))),
                commission_identifier => Plaintext::from(Literal::U8(U8::new(*commission))),
            };
            // Return the committee state.
            (Plaintext::from(*validator), Value::Plaintext(Plaintext::Struct(committee_state, Default::default())))
        })
        .collect::<Vec<_>>();

    // Construct the bonded map.
    let bonded_map = cfg_iter!(next_stakers)
        .map(|(staker, (validator, microcredits))| {
            // Construct the bonded state.
            let bonded_state = indexmap! {
                validator_identifier => Plaintext::from(*validator),
                microcredits_identifier => Plaintext::from(Literal::U64(U64::new(*microcredits))),
            };
            // Return the bonded state.
            (Plaintext::from(*staker), Value::Plaintext(Plaintext::Struct(bonded_state, Default::default())))
        })
        .collect::<Vec<_>>();

    // Construct the delegated map.
    let delegated_map = cfg_iter!(next_delegated)
        .map(|(delegatee, microcredits)| {
            (
                Plaintext::from(*delegatee),
                Value::Plaintext(Plaintext::Literal(Literal::U64(U64::new(*microcredits)), Default::default())),
            )
        })
        .collect::<Vec<_>>();

    (committee_map, bonded_map, delegated_map)
}

/// Returns the withdraw map, given the withdrawal addresses.
pub fn to_next_withdraw_map<N: Network>(
    withdrawal_addresses: &IndexMap<Address<N>, Address<N>>,
) -> Vec<(Plaintext<N>, Value<N>)> {
    cfg_iter!(withdrawal_addresses)
        .map(|(staker, withdraw_address)| {
            (
                Plaintext::from(Literal::from(*staker)),
                Value::Plaintext(Plaintext::Literal(Literal::from(*withdraw_address), Default::default())),
            )
        })
        .collect::<Vec<_>>()
}

type StakingMapping<N> = Vec<(Plaintext<N>, Value<N>)>;

#[derive(Clone)]
pub(crate) struct StakingMappings<N: Network> {
    pub committee: StakingMapping<N>,
    pub bonded: StakingMapping<N>,
    pub delegated: StakingMapping<N>,
}

impl<N: Network> StakingMappings<N> {
    #[cfg(all(test, feature = "dev-network"))]
    fn add_legacy_validator(&mut self, address: Address<N>, amount: u64) -> Result<()> {
        let key = Plaintext::from(Literal::from(address));
        self.committee.push((key.clone(), "{ is_open: true, commission: 0u8 }".parse()?));
        self.bonded.push((key.clone(), format!("{{ validator: {address}, microcredits: {amount}u64 }}").parse()?));
        self.delegated.push((key, Value::from(Literal::U64(U64::new(amount)))));
        Ok(())
    }

    pub(crate) fn into_stakes(
        self,
        round: u64,
        active: bool,
    ) -> Result<(Committee<N>, IndexMap<Identity<N>, (Identity<N>, u64)>)> {
        use Identity::{New, Old};
        let mut stakers = bonded_map_into_stakers(self.bonded)?;
        let mut members = committee_members(&self.committee, &self.delegated)?;
        ensure!(members.len() == self.committee.len(), "Duplicate committee member");
        let mixed = members.keys().any(|id| matches!(id, New(_)))
            || stakers.iter().any(|(owner, (target, _))| matches!(owner, New(_)) || matches!(target, New(_)))
            || self.delegated.iter().any(|(key, _)| {
                matches!(key, Plaintext::Literal(Literal::Address(console::account::Identity::New(_)), _))
            });
        if mixed {
            ensure!(active, "Native staking is inactive");
            let mut totals = IndexMap::<Identity<N>, u64>::new();
            for (validator, stake) in stakers.values() {
                ensure!(*stake > 0, "Invalid bond");
                let total = totals.entry(*validator).or_default();
                *total = total.checked_add(*stake).ok_or_else(|| anyhow::anyhow!("Delegated stake overflow"))?;
            }
            for (key, value) in self.delegated {
                let Value::Plaintext(Plaintext::Literal(Literal::U64(amount), _)) = value else {
                    bail!("Invalid delegated amount")
                };
                ensure!(
                    totals.swap_remove(&mixed_staker_address(&key)?).unwrap_or_default() == *amount,
                    "Inconsistent delegated stake"
                );
            }
            ensure!(totals.is_empty(), "Missing delegated stake");
            let order = |id: &Identity<N>| match id {
                Old(a) => (None, Some(a.to_x_coordinate())),
                New(a) => (Some(*a), None),
            };
            members.sort_by_cached_key(|key, _| order(key));
            stakers.sort_by_cached_key(|key, _| order(key));
        }
        Ok((Committee::new_typed(round, members)?, stakers))
    }
}

#[cfg(test)]
pub(crate) fn short_identity_staker_key<N: Network>(address: ShortIdentity) -> Plaintext<N> {
    Plaintext::from(Identity::New(address))
}

pub(crate) fn mixed_staker_address<N: Network>(key: &Plaintext<N>) -> Result<Identity<N>> {
    match key {
        Plaintext::Literal(Literal::Address(address), _) => Ok(*address),
        _ => bail!("Native staking key must be an address"),
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use crate::vm::TestRng;
    use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};

    use rand::{CryptoRng, RngExt};

    /// Returns the stakers, given the map of `(validator, (microcredits, is_open, commission))` entries.
    /// This method simulates the existence of delegators for the members.
    pub(crate) fn to_stakers<N: Network, R: CryptoRng>(
        members: &IndexMap<Identity<N>, (u64, bool, u8)>,
        rng: &mut R,
    ) -> IndexMap<Identity<N>, (Identity<N>, u64)> {
        members
            .into_iter()
            .flat_map(|(validator, (microcredits, _, _))| {
                // Keep a tally of the remaining microcredits.
                let remaining_microcredits = microcredits.saturating_sub(MIN_VALIDATOR_STAKE);
                // Set the staker amount to `MIN_DELEGATOR_STAKE` microcredits.
                let staker_amount = MIN_DELEGATOR_STAKE;
                // Determine the number of iterations.
                let num_iterations = (remaining_microcredits / staker_amount).saturating_sub(1);

                // Construct the map of stakers.
                let rngs = (0..num_iterations).map(|_| TestRng::from_seed(rng.random())).collect::<Vec<_>>();
                let mut stakers: IndexMap<_, _> = cfg_into_iter!(rngs)
                    .map(|mut rng| {
                        // Sample a random staker.
                        let staker = Identity::Old(Address::<N>::new(rng.random()));
                        // Output the staker.
                        (staker, (*validator, staker_amount))
                    })
                    .collect();

                // Insert the validator.
                stakers.insert(*validator, (*validator, MIN_VALIDATOR_STAKE));

                // Insert the last staker.
                let final_amount = remaining_microcredits.saturating_sub(num_iterations * staker_amount);
                if final_amount > 0 {
                    let staker = Identity::Old(Address::<N>::new(rng.random()));
                    stakers.insert(staker, (*validator, final_amount));
                }
                // Return the stakers.
                stakers
            })
            .collect()
    }

    /// Returns the validator delegation totals, given the map of `(validator, (microcredits, is_open, commission))` entries.
    /// This method simulates the existence of delegators for the members.
    pub(crate) fn to_delegations<N: Network>(
        members: &IndexMap<Identity<N>, (u64, bool, u8)>,
    ) -> IndexMap<Identity<N>, u64> {
        members.into_iter().map(|(validator, (microcredits, _, _))| (*validator, *microcredits)).collect()
    }

    /// Returns the withdrawal addresses, given the stakers.
    /// This method simulates the existence of unique withdrawal addresses for the stakers.
    pub(crate) fn to_withdraw_addresses<N: Network, R: CryptoRng>(
        stakers: &IndexMap<Identity<N>, (Identity<N>, u64)>,
        rng: &mut R,
    ) -> IndexMap<Address<N>, Address<N>> {
        stakers
            .into_iter()
            .map(|(staker, _)| {
                // Sample a random withdraw address.
                let withdraw_address = Address::<N>::new(rng.random());
                // Return the withdraw address.
                (staker.legacy().expect("Legacy fixture"), withdraw_address)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::prelude::TestRng;

    #[allow(unused_imports)]
    use rayon::prelude::*;
    use std::str::FromStr;

    /// Returns the committee map, given the map of `(validator, (microcredits, is_open, commission))` entries.
    fn to_committee_map<N: Network>(members: &IndexMap<Identity<N>, (u64, bool, u8)>) -> Vec<(Plaintext<N>, Value<N>)> {
        members
            .par_iter()
            .map(|(validator, (_, is_open, commission))| {
                let is_open = Boolean::<N>::new(*is_open);
                let commission = U8::<N>::new(*commission);
                (
                    Plaintext::from(*validator),
                    Value::from_str(&format!("{{ is_open: {is_open}, commission: {commission} }}")).unwrap(),
                )
            })
            .collect()
    }

    /// Returns the delegated map, given the map of `(validator, (microcredits, is_open, commission))` entries.
    fn to_delegated_map<N: Network>(members: &IndexMap<Identity<N>, (u64, bool, u8)>) -> Vec<(Plaintext<N>, Value<N>)> {
        members
            .par_iter()
            .map(|(validator, (microcredits, _, _))| {
                (
                    Plaintext::from(*validator),
                    Value::Plaintext(Plaintext::Literal(Literal::U64(U64::new(*microcredits)), Default::default())),
                )
            })
            .collect()
    }

    /// Returns the bonded map, given the staker, validator and microcredits.
    fn to_bonded_map<N: Network>(stakers: &IndexMap<Identity<N>, (Identity<N>, u64)>) -> Vec<(Plaintext<N>, Value<N>)> {
        // Prepare the identifiers.
        let validator_identifier = Identifier::from_str("validator").expect("Failed to parse 'validator'");
        let microcredits_identifier = Identifier::from_str("microcredits").expect("Failed to parse 'microcredits'");

        stakers
            .par_iter()
            .map(|(staker, (validator, microcredits))| {
                // Construct the bonded state.
                let bonded_state = indexmap! {
                    validator_identifier => Plaintext::from(*validator),
                    microcredits_identifier => Plaintext::from(Literal::U64(U64::new(*microcredits))),
                };
                // Return the bonded state.
                (Plaintext::from(*staker), Value::Plaintext(Plaintext::Struct(bonded_state, Default::default())))
            })
            .collect()
    }

    /// Returns the withdrawal addresses given the withdraw map from finalize storage.
    pub fn withdraw_map_to_withdrawal_addresses<N: Network>(
        withdraw_map: Vec<(Plaintext<N>, Value<N>)>,
    ) -> Result<IndexMap<Address<N>, Address<N>>> {
        // Convert the given key and value into a staker entry.
        let convert = |key, value| {
            // Extract the staker from the key.
            let staker = match key {
                Plaintext::Literal(Literal::Address(console::account::Identity::Old(address)), _) => address,
                _ => bail!("Invalid withdraw key (missing staker) - {key}"),
            };

            // Extract the withdrawal address from the value.
            let withdrawal_address = match value {
                Value::Plaintext(Plaintext::Literal(Literal::Address(console::account::Identity::Old(address)), _)) => {
                    address
                }
                _ => bail!("Invalid withdraw value (missing address) - {key}"),
            };

            Ok((staker, withdrawal_address))
        };

        // Convert the withdraw map into withdrawal addresses.
        withdraw_map.into_iter().map(|(key, value)| convert(key, value)).collect::<Result<IndexMap<_, _>>>()
    }

    #[test]
    fn test_committee_and_delegated_maps_into_committee() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);

        // Initialize the committee map.
        let committee_map = to_committee_map(committee.members());

        // Initialize the delegated map.
        let delegated_map = to_delegated_map(committee.members());

        // Start a timer.
        let timer = std::time::Instant::now();
        // Convert the committee map into a committee.
        let candidate_committee =
            committee_and_delegated_maps_into_committee(committee.starting_round(), committee_map, delegated_map)
                .unwrap();
        println!("committee_and_delegated_maps_into_committee: {}ms", timer.elapsed().as_millis());
        assert_eq!(candidate_committee, committee);
    }

    #[cfg(feature = "dev-network")]
    #[test]
    fn test_mixed_staking_rewards_preserve_origins_and_predelegations() -> Result<()> {
        use crate::vm::staking_rewards;
        use rand::RngExt;
        use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};

        type N = console::network::MainnetV0;
        let mut rng = TestRng::default();
        let legacy_a = Address::<N>::new(rng.random());
        let legacy_b = Address::<N>::new(rng.random());
        let short_identity = |byte| {
            let mut bytes = [byte; ShortIdentity::SIZE_IN_BYTES];
            bytes[0] = 1;
            ShortIdentity::try_from(bytes)
        };
        let new_validator = short_identity(1)?;
        let new_other = short_identity(2)?;
        let new_staker = short_identity(3)?;
        let new_future = short_identity(4)?;
        let new_waiting = short_identity(5)?;
        let validator = Identity::<N>::New(new_validator);
        let other = Identity::<N>::New(new_other);
        let staker = Identity::<N>::New(new_staker);
        let future = Identity::<N>::New(new_future);
        let waiting = Identity::<N>::New(new_waiting);
        let self_stake = 100_000_000;
        let delegated = MIN_VALIDATOR_STAKE - self_stake;
        let bond = |validator, amount| -> Result<Value<N>> {
            Ok(Value::Plaintext(Plaintext::Struct(
                indexmap! {
                    "validator".parse()? => short_identity_staker_key(validator),
                    "microcredits".parse()? => Plaintext::from(Literal::U64(U64::new(amount))),
                },
                Default::default(),
            )))
        };
        let credits = |amount| Value::<N>::from(Literal::U64(U64::new(amount)));
        let raw = StakingMappings::<N> {
            committee: vec![
                (short_identity_staker_key(new_other), "{ is_open: false, commission: 0u8 }".parse()?),
                (short_identity_staker_key(new_validator), "{ is_open: true, commission: 10u8 }".parse()?),
            ],
            bonded: vec![
                (short_identity_staker_key(new_waiting), bond(new_future, MIN_DELEGATOR_STAKE)?),
                (short_identity_staker_key(new_other), bond(new_other, MIN_VALIDATOR_STAKE)?),
                (short_identity_staker_key(new_staker), bond(new_validator, delegated)?),
                (short_identity_staker_key(new_validator), bond(new_validator, self_stake)?),
            ],
            delegated: vec![
                (short_identity_staker_key(new_other), credits(MIN_VALIDATOR_STAKE)),
                (short_identity_staker_key(new_future), credits(MIN_DELEGATOR_STAKE)),
                (short_identity_staker_key(new_validator), credits(MIN_VALIDATOR_STAKE)),
                (short_identity_staker_key(short_identity(6)?), credits(0)),
            ],
        };
        let mut raw = raw;
        for address in [legacy_a, legacy_b] {
            raw.add_legacy_validator(address, MIN_VALIDATOR_STAKE)?;
        }
        let (committee, current_stakers) = raw.into_stakes(10, true)?;
        assert_eq!(committee.total_stake(), 4 * MIN_VALIDATOR_STAKE);
        assert!(committee.members().contains_key(&other));
        let legacy_a = Identity::Old(legacy_a);
        ensure_stakers_matches(&committee, &current_stakers)?;
        let rewarded = staking_rewards(&current_stakers, &committee, 400_000_000);
        assert_eq!(rewarded[&legacy_a], (legacy_a, MIN_VALIDATOR_STAKE + 100_000_000));
        assert_eq!(rewarded[&validator], (validator, self_stake + 10_000_900));
        assert_eq!(rewarded[&staker], (validator, delegated + 89_999_100));
        assert_eq!(rewarded[&waiting], (future, MIN_DELEGATOR_STAKE));

        let next_delegated = to_next_delegated(&rewarded);
        let next_committee = to_next_committee(&committee, 12, &next_delegated)?;
        assert!(next_committee.members().keys().eq(committee.members().keys()));
        let (members, bonds, totals) =
            to_next_committee_bonded_delegated_map(&next_committee, &rewarded, &next_delegated);
        let reparsed = committee_and_delegated_maps_into_committee(12, members, totals)?;
        assert_eq!(reparsed, next_committee);
        assert_eq!(bonded_map_into_stakers(bonds)?, rewarded);
        assert_eq!(reparsed.members()[&validator], (MIN_VALIDATOR_STAKE + 100_000_000, true, 10));
        assert!(!reparsed.members().contains_key(&future));
        Ok(())
    }

    /// Compares the balances of a mixed committee with separate arithmetic over consecutive blocks.
    #[test]
    fn test_mixed_staking_rewards_match_independent_accounts() -> Result<()> {
        use crate::vm::staking_rewards;
        use rand::RngExt;
        use snarkvm_ledger_committee::{MIN_DELEGATOR_STAKE, MIN_VALIDATOR_STAKE};

        type N = console::network::MainnetV0;
        const BLOCKS: u64 = 50;
        const BLOCK_REWARD: u64 = 400_000_007;

        /// The account of one staker. `validator` is the index of the validator that holds the bond.
        struct Account {
            identity: Identity<N>,
            validator: usize,
            stake: u128,
        }

        let rng = &mut TestRng::default();
        let mut next_byte = 0;
        let mut sample_identity = |is_short: bool, rng: &mut TestRng| {
            next_byte += 1;
            match is_short {
                true => Identity::<N>::New(ShortIdentity::from_spend(
                    &[next_byte; 64],
                    console::account::ReceiveHash::ZERO_TAG,
                )),
                false => Identity::Old(Address::new(rng.random())),
            }
        };

        // The kinds alternate, and the last validator holds more than a quarter of the stake.
        let commissions = [0u8, 7, 33, 100, 50, 10];
        let mut accounts = Vec::new();
        for validator in 0..commissions.len() {
            let stake = match validator + 1 == commissions.len() {
                true => 6 * MIN_VALIDATOR_STAKE,
                false => MIN_VALIDATOR_STAKE + rng.random_range(0..MIN_VALIDATOR_STAKE / 10),
            };
            accounts.push(Account {
                identity: sample_identity(validator % 2 == 0, rng),
                validator,
                stake: stake.into(),
            });
        }
        // Every validator has a delegator of each kind, and one of each kind below the delegator minimum.
        for validator in 0..commissions.len() {
            for is_short in [false, true] {
                for stake in [rng.random_range(MIN_DELEGATOR_STAKE..MIN_VALIDATOR_STAKE / 10), MIN_DELEGATOR_STAKE - 1]
                {
                    accounts.push(Account { identity: sample_identity(is_short, rng), validator, stake: stake.into() });
                }
            }
        }

        let sum_for = |accounts: &[Account], validator: usize| -> u128 {
            accounts.iter().filter(|account| account.validator == validator).map(|account| account.stake).sum()
        };
        let mut stakers = accounts
            .iter()
            .map(|account| {
                Ok((account.identity, (accounts[account.validator].identity, u64::try_from(account.stake)?)))
            })
            .collect::<Result<IndexMap<_, _>>>()?;
        let members = commissions.iter().enumerate().map(|(index, commission)| {
            Ok((accounts[index].identity, (u64::try_from(sum_for(&accounts, index))?, true, *commission)))
        });
        let mut committee = Committee::<N>::new_typed(1, members.collect::<Result<_>>()?)?;

        for block in 0..BLOCKS {
            // Compute the next accounts from the rules alone.
            let total: u128 = accounts.iter().map(|account| account.stake).sum();
            let mut paid = 0;
            for (validator, commission) in commissions.iter().enumerate() {
                let validator_stake = sum_for(&accounts, validator);
                if validator_stake > total / 4 {
                    continue;
                }
                let percent = u128::from(*commission);
                let delegated = validator_stake - accounts[validator].stake;
                for (index, account) in accounts.iter_mut().enumerate() {
                    if account.validator != validator {
                        continue;
                    }
                    let share = u128::from(BLOCK_REWARD) * account.stake / total;
                    let reward = match index == validator {
                        true => share + u128::from(BLOCK_REWARD) * delegated / total * percent / 100,
                        false if account.stake < u128::from(MIN_DELEGATOR_STAKE) => 0,
                        false => share - share * percent / 100,
                    };
                    account.stake += reward;
                    paid += reward;
                }
            }
            assert!(paid > 0);

            // Run the finalization steps, including the round trip through the mapping values.
            let rewarded = staking_rewards(&stakers, &committee, BLOCK_REWARD);
            let next_delegated = to_next_delegated(&rewarded);
            let next_committee = to_next_committee(&committee, 2 * (block + 1) + 1, &next_delegated)?;
            let (members, bonds, totals) =
                to_next_committee_bonded_delegated_map(&next_committee, &rewarded, &next_delegated);
            committee = committee_and_delegated_maps_into_committee(next_committee.starting_round(), members, totals)?;
            stakers = bonded_map_into_stakers(bonds)?;
            assert_eq!(committee, next_committee);
            ensure_stakers_matches(&committee, &stakers)?;

            // Each owner, each vote weight and the total supply agree.
            assert_eq!(stakers.len(), accounts.len());
            for account in &accounts {
                let expected = (accounts[account.validator].identity, u64::try_from(account.stake)?);
                assert_eq!(stakers[&account.identity], expected, "{} in block {block}", account.identity);
            }
            for validator in 0..commissions.len() {
                let stake = committee.get_stake(accounts[validator].identity);
                assert_eq!(u128::from(stake), sum_for(&accounts, validator));
            }
            assert_eq!(u128::from(committee.total_stake()), total + paid);
        }
        Ok(())
    }

    #[cfg(feature = "dev-network")]
    #[test]
    fn test_legacy_delegator_earns_commission_adjusted_short_identity_rewards() -> Result<()> {
        use crate::vm::{staking_rewards, staking_rewards_historical_mapping};
        use rand::RngExt;
        use snarkvm_ledger_committee::MIN_VALIDATOR_STAKE;

        type N = console::network::MainnetV0;
        let rng = &mut TestRng::fixed(1200);
        let legacy_staker = Address::<N>::new(rng.random());
        let new_validator = ShortIdentity::from_spend(&[1; 64], console::account::ReceiveHash::ZERO_TAG);
        let new_staker = ShortIdentity::from_spend(&[2; 64], console::account::ReceiveHash::ZERO_TAG);
        let validator = Identity::<N>::New(new_validator);
        let staker = Identity::<N>::New(new_staker);
        let self_stake = MIN_VALIDATOR_STAKE / 2;
        let delegation = MIN_VALIDATOR_STAKE / 4;
        let validator_key = short_identity_staker_key(new_validator);
        let legacy_key = Plaintext::from(Identity::Old(legacy_staker));
        let bond = |amount| -> Result<Value<N>> {
            Ok(Value::from(Plaintext::Struct(
                indexmap! {
                    "validator".parse()? => validator_key.clone(),
                    "microcredits".parse()? => Plaintext::from(Literal::U64(U64::new(amount))),
                },
                Default::default(),
            )))
        };
        let mut raw = StakingMappings {
            committee: vec![(validator_key.clone(), "{ is_open: true, commission: 20u8 }".parse()?)],
            bonded: vec![
                (validator_key.clone(), bond(self_stake)?),
                (legacy_key.clone(), bond(delegation)?),
                (short_identity_staker_key(new_staker), bond(delegation)?),
            ],
            delegated: vec![(validator_key.clone(), Value::from(Literal::U64(U64::new(MIN_VALIDATOR_STAKE))))],
        };
        for _ in 0..3 {
            raw.add_legacy_validator(Address::new(rng.random()), MIN_VALIDATOR_STAKE)?;
        }
        assert!(raw.clone().into_stakes(10, false).is_err());
        let mut duplicate = raw.clone();
        duplicate.bonded.push(raw.bonded[1].clone());
        assert!(duplicate.into_stakes(10, true).is_err());
        let mut inconsistent = raw.clone();
        inconsistent.delegated[0].1 = Value::from(Literal::U64(U64::new(delegation)));
        assert!(inconsistent.into_stakes(10, true).is_err());
        let (committee, current_stakers) = raw.clone().into_stakes(10, true)?;
        raw.bonded.reverse();
        let (_, reversed) = raw.clone().into_stakes(10, true)?;
        assert!(current_stakers.keys().eq(reversed.keys()));
        let legacy_staker = Identity::Old(legacy_staker);
        assert_eq!(current_stakers.len(), 6);
        ensure_stakers_matches(&committee, &current_stakers)?;

        let rewarded = staking_rewards(&current_stakers, &committee, 400_000_000);
        let rewards = staking_rewards_historical_mapping(&current_stakers, &rewarded);
        assert_eq!(rewards[&legacy_staker], (validator, 20_000_000));
        assert_eq!(rewards[&staker], (validator, 20_000_000));
        assert_eq!(rewards[&validator], (validator, 60_000_000));
        let next_delegated = to_next_delegated(&rewarded);
        let next_committee = to_next_committee(&committee, 12, &next_delegated)?;
        let (_, bonds, _) = to_next_committee_bonded_delegated_map(&next_committee, &rewarded, &next_delegated);
        assert!(bonds.contains(&(legacy_key, bond(delegation + 20_000_000)?)));
        assert_eq!(next_committee.get_stake(validator), MIN_VALIDATOR_STAKE + 100_000_000);
        raw.committee.remove(0);
        raw.bonded.retain(|(key, _)| key != &validator_key);
        raw.delegated[0].1 = Value::from(Literal::U64(U64::new(2 * delegation)));
        let (committee, current_stakers) = raw.into_stakes(14, true)?;
        ensure_stakers_matches(&committee, &current_stakers)?;
        let rewarded = staking_rewards(&current_stakers, &committee, 400_000_000);
        assert_eq!(rewarded[&legacy_staker], (validator, delegation));
        assert_eq!(rewarded[&staker], (validator, delegation));
        assert_eq!(to_next_delegated(&rewarded)[&validator], 2 * delegation);
        Ok(())
    }

    #[test]
    fn test_mixed_staker_key_is_canonical() -> Result<()> {
        use rand::RngExt;

        type N = console::network::MainnetV0;
        let address = Address::<N>::new(TestRng::fixed(33).random());
        let legacy = Identity::Old(address);
        let key = Plaintext::from(legacy);
        assert_eq!(key, Plaintext::from(Literal::from(address)));
        assert_eq!(mixed_staker_address(&key)?, legacy);
        let id = ShortIdentity::from_spend(&[1; 64], console::account::ReceiveHash::ZERO_TAG);
        let short_identity = short_identity_staker_key::<N>(id);
        assert_ne!(short_identity, key);
        assert_eq!(mixed_staker_address(&short_identity)?, Identity::New(id));
        assert!(mixed_staker_address(&Plaintext::<N>::from(Literal::U64(U64::new(0)))).is_err());
        Ok(())
    }

    #[test]
    fn test_bonded_map_into_stakers() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);
        // Convert the committee into stakers.
        let expected_stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);
        // Initialize the bonded map.
        let bonded_map = to_bonded_map(&expected_stakers);

        // Start a timer.
        let timer = std::time::Instant::now();
        // Convert the bonded map into stakers.
        let candidate_stakers = bonded_map_into_stakers(bonded_map).unwrap();
        println!("bonded_map_into_stakers: {}ms", timer.elapsed().as_millis());
        assert_eq!(candidate_stakers.len(), expected_stakers.len());
        assert_eq!(candidate_stakers, expected_stakers);
    }

    #[test]
    fn test_ensure_stakers_matches() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);
        // Convert the committee into stakers.
        let stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the stakers matches.
        let result = ensure_stakers_matches(&committee, &stakers);
        println!("ensure_stakers_matches: {}ms", timer.elapsed().as_millis());
        assert!(result.is_ok());
    }

    #[test]
    fn test_to_next_committee() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee_for_round_and_size(1, 25, rng);
        // Convert the committee into stakers.
        let _stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);
        // Convert the committee into delegations.
        let delegations = crate::committee::test_helpers::to_delegations(committee.members());

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the next committee matches the current committee.
        // Note: We can perform this check, in this specific case only, because we did not apply staking rewards.
        let next_committee = to_next_committee(&committee, committee.starting_round() + 1, &delegations).unwrap();
        println!("to_next_committee: {}ms", timer.elapsed().as_millis());
        assert_eq!(committee.starting_round() + 1, next_committee.starting_round());
        assert_eq!(committee.members(), next_committee.members());
    }

    #[test]
    fn test_to_next_committee_bonded_delegated_map() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee(rng);
        // Convert the committee into stakers.
        let stakers: IndexMap<Identity<console::network::MainnetV0>, (Identity<console::network::MainnetV0>, u64)> =
            crate::committee::test_helpers::to_stakers(committee.members(), rng);
        // Convert the committee into delegations.
        let delegations = crate::committee::test_helpers::to_delegations(committee.members());

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the next committee matches the current committee.
        // Note: We can perform this check, in this specific case only, because we did not apply staking rewards.
        let (committee_map, bonded_map, _) = to_next_committee_bonded_delegated_map(&committee, &stakers, &delegations);
        println!("to_next_committee_bonded_delegated_map: {}ms", timer.elapsed().as_millis());
        assert_eq!(committee_map, to_committee_map(committee.members()));
        assert_eq!(bonded_map, to_bonded_map(&stakers));
    }

    #[test]
    fn test_to_withdraw_map() {
        let rng = &mut TestRng::default();

        // Sample a committee.
        let committee = snarkvm_ledger_committee::test_helpers::sample_committee(rng);
        // Convert the committee into stakers.
        let stakers = crate::committee::test_helpers::to_stakers(committee.members(), rng);

        // Construct the withdraw addresses.
        let withdrawal_addresses = crate::committee::test_helpers::to_withdraw_addresses(&stakers, rng);

        // Start a timer.
        let timer = std::time::Instant::now();
        // Ensure the withdrawal map is correct.
        let withdrawal_map = to_next_withdraw_map(&withdrawal_addresses);
        println!("to_next_withdraw_map: {}ms", timer.elapsed().as_millis());
        assert_eq!(withdrawal_addresses, withdraw_map_to_withdrawal_addresses(withdrawal_map).unwrap());
    }
}
