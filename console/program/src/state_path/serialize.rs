// Copyright (c) 2019-2027 Provable Inc.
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

impl<N: Network> Serialize for StatePath<N> {
    /// Serializes the state path into string or bytes.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match serializer.is_human_readable() {
            true => serializer.collect_str(self),
            false => ToBytesSerializer::serialize_with_size_encoding(self, serializer),
        }
    }
}

impl<'de, N: Network> Deserialize<'de> for StatePath<N> {
    /// Deserializes the state path from a string or bytes.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match deserializer.is_human_readable() {
            true => FromStr::from_str(&String::deserialize(deserializer)?).map_err(de::Error::custom),
            false => FromBytesDeserializer::<Self>::deserialize_with_size_encoding(deserializer, "state path"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_collections::merkle_tree::MerklePath;
    use snarkvm_console_network::MainnetV0;
    use snarkvm_console_types::U64;

    type CurrentNetwork = MainnetV0;

    const ITERATIONS: usize = 100;

    /// Returns a Merkle path with a random leaf index and random siblings.
    fn sample_merkle_path<const DEPTH: u8>(rng: &mut TestRng) -> MerklePath<CurrentNetwork, DEPTH> {
        let leaf_index = U64::new(u64::rand(rng) >> (64 - DEPTH));
        let siblings = (0..DEPTH).map(|_| Field::rand(rng)).collect();
        // The leaf index is less than `2^DEPTH`, and the path has `DEPTH` siblings.
        MerklePath::try_from((leaf_index, siblings)).unwrap()
    }

    fn check_merkle_path_serde_json<const DEPTH: u8>(rng: &mut TestRng) -> Result<()> {
        let expected = sample_merkle_path::<DEPTH>(rng);

        // Serialize
        let expected_bytes = expected.to_bytes_le()?;
        assert_eq!(8 + 32 * DEPTH as usize, expected_bytes.len());
        let candidate_string = serde_json::to_string(&expected)?;
        assert_eq!(candidate_string, serde_json::to_string(&expected_bytes)?);

        // Deserialize
        assert_eq!(expected, serde_json::from_str(&candidate_string)?);

        // Check that one missing byte is rejected.
        let short = serde_json::to_string(&expected_bytes[..expected_bytes.len() - 1])?;
        assert!(serde_json::from_str::<MerklePath<CurrentNetwork, DEPTH>>(&short).is_err());

        // Check that one extra byte is rejected.
        let long = serde_json::to_string(&[&expected_bytes[..], &[0u8]].concat())?;
        assert!(serde_json::from_str::<MerklePath<CurrentNetwork, DEPTH>>(&long).is_err());
        Ok(())
    }

    #[test]
    fn test_merkle_path_serde_json() -> Result<()> {
        let rng = &mut TestRng::default();
        check_merkle_path_serde_json::<{ HEADER_DEPTH }>(rng)?;
        check_merkle_path_serde_json::<{ BLOCKS_DEPTH }>(rng)?;
        check_merkle_path_serde_json::<42>(rng)
    }

    #[test]
    fn test_merkle_path_serde_json_rejects_other_depth() -> Result<()> {
        let rng = &mut TestRng::default();
        let shallow = sample_merkle_path::<32>(rng);
        // Extend the shallower path, so that the leaf index is valid at both depths.
        let siblings = shallow.siblings().iter().copied().chain((32..42).map(|_| Field::rand(rng))).collect();
        let deep = MerklePath::<CurrentNetwork, 42>::try_from((shallow.leaf_index(), siblings))?;

        // Check that a deeper path is rejected.
        let deep = serde_json::to_string(&deep)?;
        assert!(serde_json::from_str::<MerklePath<CurrentNetwork, 32>>(&deep).is_err());

        // Check that a shallower path is rejected.
        let shallow = serde_json::to_string(&shallow)?;
        assert!(serde_json::from_str::<MerklePath<CurrentNetwork, 42>>(&shallow).is_err());
        Ok(())
    }

    #[test]
    fn test_serde_json() -> Result<()> {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            // Sample the state path.
            let expected = crate::state_path::test_helpers::sample_global_state_path::<CurrentNetwork>(None, &mut rng)?;

            // Serialize
            let expected_string = &expected.to_string();
            let candidate_string = serde_json::to_string(&expected)?;
            assert_eq!(expected_string, serde_json::Value::from_str(&candidate_string)?.as_str().unwrap());

            // Deserialize
            assert_eq!(expected, StatePath::from_str(expected_string)?);
            assert_eq!(expected, serde_json::from_str(&candidate_string)?);
        }
        Ok(())
    }

    #[test]
    fn test_bincode() -> Result<()> {
        let mut rng = TestRng::default();

        for _ in 0..ITERATIONS {
            // Sample the state path.
            let expected = crate::state_path::test_helpers::sample_global_state_path::<CurrentNetwork>(None, &mut rng)?;

            // Serialize
            let expected_bytes = expected.to_bytes_le()?;
            let expected_bytes_with_size_encoding = bincode::serialize(&expected)?;
            assert_eq!(&expected_bytes[..], &expected_bytes_with_size_encoding[8..]);

            // Deserialize
            assert_eq!(expected, StatePath::read_le(&expected_bytes[..])?);
            assert_eq!(expected, bincode::deserialize(&expected_bytes_with_size_encoding[..])?);
        }
        Ok(())
    }
}
