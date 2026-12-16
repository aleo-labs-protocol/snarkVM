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

impl<N: Network> FromBytes for Committee<N> {
    /// Reads the committee from the buffer.
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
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

        // Calculate the number of bytes per member. Each member is a (address, stake, is_open, commission) tuple.
        let member_byte_size = Address::<N>::size_in_bytes() + 8 + 1 + 1;
        // Read the member bytes.
        let mut member_bytes = vec![0u8; num_members as usize * member_byte_size];
        reader.read_exact(&mut member_bytes)?;
        // Read the members.
        let members = cfg_chunks!(member_bytes, member_byte_size)
            .map(|mut bytes| {
                // Read the address.
                let member = Address::<N>::read_le(&mut bytes)?;
                // Read the stake.
                let stake = u64::read_le(&mut bytes)?;
                // Read the is_open flag.
                let is_open = bool::read_le(&mut bytes)?;
                // Read the commission.
                let commission = u8::read_le(&mut bytes)?;
                // Insert the member and (stake, is_open).
                Ok((member, (stake, is_open, commission)))
            })
            .collect::<Result<IndexMap<_, _>, std::io::Error>>()?;

        // Read the total stake.
        let total_stake = u64::read_le(&mut reader)?;
        // Construct the committee.
        let committee = Self::new(starting_round, members).map_err(|e| error(e.to_string()))?;
        // Ensure the committee ID matches.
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
        1u8.write_le(&mut writer)?;
        // Write the committee ID.
        self.id().write_le(&mut writer)?;
        // Write the starting round.
        self.starting_round.write_le(&mut writer)?;
        // Write the number of members.
        u16::try_from(self.members.len()).map_err(|e| error(e.to_string()))?.write_le(&mut writer)?;
        // Write the members.
        for (address, (stake, is_open, commission)) in &self.members {
            // Write the address.
            address.write_le(&mut writer)?;
            // Write the stake.
            stake.write_le(&mut writer)?;
            // Write the is_open flag.
            is_open.write_le(&mut writer)?;
            // Write the commission.
            commission.write_le(&mut writer)?;
        }
        // Write the total stake.
        self.total_stake.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_committees(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, Committee::read_le(&expected_bytes[..]).unwrap());
        }
    }

    /// The bytes of the pinned committee, encoded as hex.
    const PINNED_COMMITTEE_HEX: &str = "015ca17df3d780d47b586dfaa4c7d33ebb0daf00f9bff54b5c8440fe28998e2e0a020000000000000003001491bd71c3c68aac237fd153ee0120ea18ef86f578566a48f662dbb87b48c80d00a0724e180900000100cef764eb9abd1170f3e9647f1fd2000de4775e831401095a7a83bb0d3b2c321201a0724e180900000064e39f4cfabb2db4d1ca8cada3d7185398bda6fb847db328b92e12b126a8955b020040e59c3012000001050180ca3961240000";

    /// Returns the bytes that the hex string `hex` encodes.
    fn decode_hex(hex: &str) -> Vec<u8> {
        // The hex constants in these tests are well-formed, so `unwrap` does not panic.
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn test_committee_bytes_are_pinned() {
        let expected_bytes = decode_hex(PINNED_COMMITTEE_HEX);
        let committee = crate::to_id::tests::pinned_committee();
        assert_eq!(committee.to_bytes_le().unwrap(), expected_bytes);
        assert_eq!(committee, Committee::read_le(&expected_bytes[..]).unwrap());

        // The committee has no unchecked reader. Both entry points reject version 2, and a stored committee ID that
        // they do not compute. The stored committee ID follows the version byte.
        let mut version_2 = expected_bytes.clone();
        version_2[0] = 2;
        let mut other_id = expected_bytes.clone();
        other_id[1] ^= 1;
        for (bytes, expected_error) in
            [(version_2, "Invalid committee version"), (other_id, "Invalid committee ID during deserialization")]
        {
            for unchecked in [false, true] {
                let error = Committee::<CurrentNetwork>::read_le_with_unchecked(&bytes[..], unchecked).unwrap_err();
                assert_eq!(error.to_string(), expected_error);
            }
        }
    }
}
