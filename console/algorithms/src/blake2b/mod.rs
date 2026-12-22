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

use snarkvm_console_types::environment::prelude::*;

/// A streaming BLAKE2b hasher with a 64-byte digest, as specified in
/// [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693).
///
/// The hasher uses no key and no salt. An all-zero personalization gives unpersonalized BLAKE2b-512.
pub struct Blake2b512(blake2b_simd::State);

impl Blake2b512 {
    /// Initializes a hasher with the given personalization.
    pub fn new(personalization: &[u8; 16]) -> Self {
        Self(Self::params(personalization).to_state())
    }

    /// Returns the BLAKE2b-512 digest of the given input under the given personalization.
    pub fn hash(input: &[u8], personalization: &[u8; 16]) -> [u8; 64] {
        *Self::params(personalization).hash(input).as_array()
    }

    /// Returns the digest of the bytes written to the hasher.
    pub fn finalize(self) -> [u8; 64] {
        *self.0.finalize().as_array()
    }

    /// Returns the parameters for a 64-byte digest under the given personalization.
    fn params(personalization: &[u8; 16]) -> blake2b_simd::Params {
        let mut params = blake2b_simd::Params::new();
        params.hash_length(64).personal(personalization);
        params
    }
}

impl Write for Blake2b512 {
    /// Absorbs all of `buf`, and returns its length.
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNPERSONALIZED: &[u8; 16] = &[0u8; 16];
    const PERSONALIZATION: &[u8; 16] = b"0123456789abcdef";

    /// Returns `len` bytes, where byte `i` is `i % 251`.
    fn sample_input(len: usize) -> Vec<u8> {
        (0u8..251).cycle().take(len).collect()
    }

    /// Checks the one-shot digest and the streaming digest of `input` against `expected`, in hex.
    fn check_digest(input: &[u8], personalization: &[u8; 16], expected: &str) -> Result<()> {
        assert_eq!(hex::encode(Blake2b512::hash(input, personalization)), expected);

        let mut hasher = Blake2b512::new(personalization);
        hasher.write_all(input)?;
        assert_eq!(hex::encode(hasher.finalize()), expected);
        Ok(())
    }

    #[test]
    fn test_rfc_7693_abc() -> Result<()> {
        // The vector of RFC 7693, Appendix A.
        check_digest(
            b"abc",
            UNPERSONALIZED,
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        )
    }

    #[test]
    fn test_empty_input() -> Result<()> {
        check_digest(
            b"",
            UNPERSONALIZED,
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
        )
    }

    #[test]
    fn test_personalized_vectors() -> Result<()> {
        // Each digest is `hashlib.blake2b(data, digest_size=64, person=b"0123456789abcdef").hexdigest()` in
        // Python, where `data = bytes(i % 251 for i in range(length))`.
        let vectors = [
            (
                0,
                "33adf6008b7464fdd96a484496adddf0656f068ec58dccd8ab3d4ab1dd0bbf35\
                 720604496ce96e53dca603fd7f9e3c858a5dda33d4c05b6e02d8ecea580983e4",
            ),
            (
                1,
                "9952f2b9263566a08babe63d11d236b218bf6a960ec735961798f88835f72c7a\
                 2de8cb3e46a02bc8ab88f413e049053a61f2fb83020dd0f77e8ac5bffca391bc",
            ),
            (
                127,
                "38f9c5f380279bae7f243055dd4b31a8d3e027572da0bc99d0d35dedbafef2a3\
                 ae993f8d9eb48e90064561c9e714c275a5ad850832850027a119c69bc4ce825b",
            ),
            (
                128,
                "22206e2da20466ddf11b0f3f4398ad370ab02f3cad7b4c94915b0a399a6ef399\
                 8ccd02513acd6a3021601972f7d6dee8e86ab869b8e4cb52acbe8e066eaa7536",
            ),
            (
                129,
                "7edba1ca492e2cf85ce3f06899ff3fa5c04969ad92830c109bd2b1e4372a73c7\
                 7ecf1a1e69c3e248dc5d6c52a9aaeccaca10a9bc18951c7434b9ba922b0f82c5",
            ),
            (
                1000,
                "3ccaacfd4817a7145987740634e1ed89d05c5f4776d82077f79736de91c55a82\
                 2a34ecc127688ed4d60ce1369645444e3bdd9f9e45bb66c19021d2a0ea7e2b9d",
            ),
        ];
        for (length, expected) in vectors {
            check_digest(&sample_input(length), PERSONALIZATION, expected)?;
        }
        Ok(())
    }

    #[test]
    fn test_streaming_matches_one_shot_at_every_split() -> Result<()> {
        let input = sample_input(300);
        let expected = Blake2b512::hash(&input, PERSONALIZATION);

        for split in 0..=input.len() {
            let (head, tail) = input.split_at(split);
            let mut hasher = Blake2b512::new(PERSONALIZATION);
            hasher.write_all(head)?;
            hasher.write_all(tail)?;
            assert_eq!(hasher.finalize(), expected, "split at {split}");
        }
        Ok(())
    }

    #[test]
    fn test_streaming_matches_one_shot_for_mixed_writes() -> Result<()> {
        let input = sample_input(1000);
        let expected = Blake2b512::hash(&input, PERSONALIZATION);

        let mut hasher = Blake2b512::new(PERSONALIZATION);
        let mut remaining = input.as_slice();
        for size in [1, 0, 127, 128, 129, 2, 256, 64, 293] {
            let (chunk, rest) = remaining.split_at(size);
            assert_eq!(hasher.write(chunk)?, size);
            remaining = rest;
        }
        assert!(remaining.is_empty());
        assert_eq!(hasher.finalize(), expected);
        Ok(())
    }

    #[test]
    fn test_write_le_streams_into_hasher() -> Result<()> {
        let (a, b) = (0x0123_4567_89ab_cdefu64, u128::MAX - 1);

        let mut hasher = Blake2b512::new(PERSONALIZATION);
        a.write_le(&mut hasher)?;
        b.write_le(&mut hasher)?;

        let bytes = [a.to_bytes_le()?, b.to_bytes_le()?].concat();
        assert_eq!(hasher.finalize(), Blake2b512::hash(&bytes, PERSONALIZATION));
        Ok(())
    }

    #[test]
    fn test_personalizations_give_different_digests() {
        let input = sample_input(300);

        // Collect the digests under the all-zero personalization, and under each personalization with one nonzero byte.
        let mut digests = vec![Blake2b512::hash(&input, UNPERSONALIZED)];
        for i in 0..16 {
            let mut personalization = [0u8; 16];
            personalization[i] = 1;
            digests.push(Blake2b512::hash(&input, &personalization));
        }

        for (i, a) in digests.iter().enumerate() {
            for b in &digests[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
