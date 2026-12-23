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
    pub(super) fn write_member<W: Write>(id: &ValidatorIdentity<N>, mixed: bool, mut writer: W) -> IoResult<()> {
        match id {
            ValidatorIdentity::Legacy(address) => {
                if mixed {
                    0u8.write_le(&mut writer)?;
                }
                address.write_le(writer)
            }
            ValidatorIdentity::Transparent(address) => {
                1u8.write_le(&mut writer)?;
                address.write_le(writer)
            }
        }
    }
}

impl<N: Network> FromBytes for Committee<N> {
    /// Reads the committee from the buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 && version != 2 {
            return Err(error("Invalid committee version"));
        }

        // Read the committee ID.
        let id = Field::read_le(&mut reader)?;
        // Read the starting round.
        let starting_round = u64::read_le(&mut reader)?;
        // Read the number of members.
        let num_members = u16::read_le(&mut reader)?;
        // Ensure the number of members is within the allowed limit.
        if num_members > Self::max_committee_size() {
            return Err(error(format!(
                "Committee cannot exceed {} members, found {num_members}",
                Self::max_committee_size(),
            )));
        }

        // The fixed-width legacy roster can decode its curve points in parallel.
        let members = if version == 1 {
            let width = Address::<N>::size_in_bytes() + 8 + 1 + 1;
            let mut bytes = vec![0; usize::from(num_members) * width];
            reader.read_exact(&mut bytes)?;
            cfg_chunks!(bytes, width)
                .map(|mut chunk| {
                    let id = ValidatorIdentity::Legacy(Address::read_le(&mut chunk)?);
                    let state = (u64::read_le(&mut chunk)?, bool::read_le(&mut chunk)?, u8::read_le(&mut chunk)?);
                    Ok((id, state))
                })
                .collect::<IoResult<IndexMap<_, _>>>()?
        } else {
            let mut members = IndexMap::with_capacity(usize::from(num_members));
            for _ in 0..num_members {
                let member = match u8::read_le(&mut reader)? {
                    0 => ValidatorIdentity::Legacy(Address::read_le(&mut reader)?),
                    1 => ValidatorIdentity::Transparent(TAddress::read_le(&mut reader)?),
                    _ => return Err(error("Invalid committee member tag")),
                };
                let state = (u64::read_le(&mut reader)?, bool::read_le(&mut reader)?, u8::read_le(&mut reader)?);
                if members.insert(member, state).is_some() {
                    return Err(error("Duplicate committee member"));
                }
            }
            members
        };
        let total_stake = u64::read_le(&mut reader)?;
        let committee = Self::new_typed(starting_round, members).map_err(|e| error(e.to_string()))?;
        if version == 2 && !committee.has_transparent_members() {
            return Err(error("Expected a transparent committee member"));
        }
        if committee.id() != id {
            return Err(error("Invalid committee ID during deserialization"));
        }
        // Ensure the total stake matches.
        match committee.total_stake() == total_stake {
            true => Ok(committee),
            false => Err(error("Invalid total stake in committee during deserialization")),
        }
    }
}

impl<N: Network> ToBytes for Committee<N> {
    /// Writes the committee to the buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        let version = if self.has_transparent_members() { 2u8 } else { 1 };
        version.write_le(&mut writer)?;
        // Write the committee ID.
        self.id().write_le(&mut writer)?;
        // Write the starting round.
        self.starting_round.write_le(&mut writer)?;
        // Write the number of members.
        u16::try_from(self.members.len()).map_err(|e| error(e.to_string()))?.write_le(&mut writer)?;
        // Write the members.
        for (address, (stake, is_open, commission)) in &self.members {
            // Write the address.
            Self::write_member(address, version == 2, &mut writer)?;
            // Write the stake.
            stake.write_le(&mut writer)?;
            // Write the is_open flag.
            is_open.write_le(&mut writer)?;
            // Write the commission.
            commission.write_le(&mut writer)?;
        }
        // Write the total stake.
        self.total_stake.write_le(&mut writer)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transparent_committee_history() -> Result<()> {
        use console::{
            account::{MlDsa65SigningKey, P521SigningKey, ValidatorIdentity, p521_builtin_public_key},
            network::TestnetV0,
        };
        let t = TAddress::from_ml_dsa_65_public_key(&MlDsa65SigningKey::from_seed(&[42; 32]).public_key())?;
        let mut scalar = [0; 66];
        scalar[65] = 3;
        let p521 = P521SigningKey::from_slice(&scalar)?;
        let p521 = TAddress::from_p521_public_key(&p521_builtin_public_key(&p521))?;
        let mut members = IndexMap::new();
        let rng = &mut TestRng::fixed(717);
        for _ in 0..4 {
            members.insert(Address::<TestnetV0>::new(rng.random()), (MIN_VALIDATOR_STAKE, true, 0));
        }
        let mut legacy_payload = 2u64.to_bytes_le()?;
        4u16.write_le(&mut legacy_payload)?;
        for address in members.keys() {
            address.write_le(&mut legacy_payload)?;
            MIN_VALIDATOR_STAKE.write_le(&mut legacy_payload)?;
            legacy_payload.extend_from_slice(&[1, 0]);
        }
        (4 * MIN_VALIDATOR_STAKE).write_le(&mut legacy_payload)?;
        let legacy_id = TestnetV0::hash_bhp1024(&legacy_payload.to_bits_le())?;
        let legacy = Committee::new(2, members)?;
        assert_eq!(legacy.id(), legacy_id);
        assert_eq!(legacy.to_bytes_le()?, [vec![1], legacy_id.to_bytes_le()?, legacy_payload].concat());
        let mut members = legacy.members().clone();
        members.insert(ValidatorIdentity::Transparent(t), (MIN_VALIDATOR_STAKE, false, 0));
        members.insert(ValidatorIdentity::Transparent(p521), (MIN_VALIDATOR_STAKE, true, 1));
        let typed = Committee::new_typed(2, members);
        assert_eq!(legacy.to_bytes_le()?[0], 1);
        let typed = typed?;
        assert_ne!(typed.id(), legacy.id());
        assert_eq!(typed.to_id()?, typed.id());
        assert!(typed.contains_validator_identity(&ValidatorIdentity::Transparent(t))?);
        assert!(typed.contains_validator_identity(&ValidatorIdentity::Transparent(p521))?);
        assert!(!legacy.contains_validator_identity(&ValidatorIdentity::Transparent(p521))?);
        let bytes = typed.to_bytes_le()?;
        let mut expected = vec![2];
        typed.id().write_le(&mut expected)?;
        2u64.write_le(&mut expected)?;
        6u16.write_le(&mut expected)?;
        for (member, (stake, open, commission)) in typed.members() {
            match member {
                ValidatorIdentity::Legacy(a) => {
                    expected.push(0);
                    a.write_le(&mut expected)?;
                }
                ValidatorIdentity::Transparent(a) => {
                    expected.push(1);
                    expected.extend_from_slice(a.as_bytes());
                }
            }
            expected.extend_from_slice(&stake.to_le_bytes());
            expected.extend_from_slice(&[u8::from(*open), *commission]);
        }
        expected.extend_from_slice(&(6 * MIN_VALIDATOR_STAKE).to_le_bytes());
        assert_eq!(bytes, expected);
        assert_eq!(typed, Committee::read_le(&bytes[..])?);
        let mut invalid_tag = bytes.clone();
        let first_member = 1 + typed.id().to_bytes_le()?.len() + 8 + 2;
        invalid_tag[first_member] = 2;
        assert!(Committee::<TestnetV0>::read_le(&invalid_tag[..]).is_err());
        assert_eq!(typed, serde_json::from_str(&serde_json::to_string(&typed)?)?);
        let mut malformed = bytes;
        let last = malformed.len() - 1;
        malformed[last] ^= 1;
        assert!(Committee::<TestnetV0>::read_le(&malformed[..]).is_err());
        Ok(())
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_committees(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, Committee::read_le(&expected_bytes[..]).unwrap());
        }
    }
}
