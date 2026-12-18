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
    /// Reads the batch header either with or without checks on the data, decoding the
    /// signature's compute key only if `cache` holds no earlier decode of the same bytes.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        let batch = Self::read_le_with_cache_uncounted(reader, unchecked, cache)?;
        // Count the verified signature in the cache.
        if !unchecked {
            cache.count_verification(&batch.signature.compute_key());
        }
        Ok(batch)
    }

    /// Reads the batch header as `read_le_with_cache` does, but leaves its signature uncounted in `cache`.
    ///
    /// A reader of data that encloses the header calls it, and counts the signature once that data passes its
    /// remaining checks.
    pub fn read_le_with_cache_uncounted<R: Read>(
        mut reader: R,
        unchecked: bool,
        cache: &mut ComputeKeyCache<N>,
    ) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid batch header version"));
        }

        // Read the batch ID.
        let batch_id = Field::read_le(&mut reader)?;
        // Read the author.
        let author = Address::read_le(&mut reader)?;
        // Read the round number.
        let round = u64::read_le(&mut reader)?;
        // Read the timestamp.
        let timestamp = i64::read_le(&mut reader)?;
        // Read the committee ID.
        let committee_id = Field::read_le(&mut reader)?;

        // Read the number of transmission IDs.
        let num_transmission_ids = u32::read_le(&mut reader)?;
        // Ensure the number of transmission IDs is within bounds.
        if num_transmission_ids as usize > Self::MAX_TRANSMISSIONS_PER_BATCH {
            return Err(error(format!(
                "Number of transmission IDs ({num_transmission_ids}) exceeds the maximum ({})",
                Self::MAX_TRANSMISSIONS_PER_BATCH,
            )));
        }
        // Read the transmission IDs.
        let mut transmission_ids = IndexSet::new();
        for _ in 0..num_transmission_ids {
            // Insert the transmission ID.
            transmission_ids.insert(TransmissionID::read_le(&mut reader)?);
        }
        // Ensure no transmission ID was repeated. A repeat is absorbed by the set
        // before the batch ID is computed over it, so it leaves the batch ID and
        // the signature intact while changing the bytes -- a second encoding of
        // one batch header.
        if transmission_ids.len() != num_transmission_ids as usize {
            return Err(error("Duplicate transmission ID in batch header"));
        }

        // Read the number of previous certificate IDs.
        let num_previous_certificate_ids = u16::read_le(&mut reader)?;
        // Ensure the number of previous certificate IDs is within bounds.
        if num_previous_certificate_ids > N::LATEST_MAX_CERTIFICATES() {
            return Err(error(format!(
                "Number of previous certificate IDs ({num_previous_certificate_ids}) exceeds the maximum.",
            )));
        }

        // Read the previous certificate IDs.
        let mut previous_certificate_ids = IndexSet::with_capacity(num_previous_certificate_ids as usize);
        for _ in 0..num_previous_certificate_ids {
            previous_certificate_ids.insert(Field::read_le(&mut reader)?);
        }
        // Ensure no previous certificate ID was repeated, for the same reason.
        if previous_certificate_ids.len() != num_previous_certificate_ids as usize {
            return Err(error("Duplicate previous certificate ID in batch header"));
        }

        // Read the signature.
        let signature = Signature::read_le_with_cache(&mut reader, unchecked, cache)?;

        // Construct the batch.
        let batch = if unchecked {
            Self::from_unchecked(
                author,
                batch_id,
                round,
                timestamp,
                committee_id,
                transmission_ids,
                previous_certificate_ids,
                signature,
            )
        } else {
            Self::from_internal(
                author,
                round,
                timestamp,
                committee_id,
                transmission_ids,
                previous_certificate_ids,
                signature,
                Some(cache),
            )
            .map_err(io_error)?
        };

        // Ensure the batch ID matches.
        if batch.batch_id != batch_id {
            return Err(error("Invalid batch ID"));
        }
        Ok(batch)
    }
}

impl<N: Network> FromBytes for BatchHeader<N> {
    /// Read the batch header either with or without checks on the data.
    fn read_le_with_unchecked<R: Read>(reader: R, unchecked: bool) -> IoResult<Self> {
        Self::read_le_with_cache(reader, unchecked, &mut ComputeKeyCache::default())
    }

    /// Reads the batch header from the buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    /// Reads the batch header from the buffer *without* performing any checks
    /// for consistency/correctness.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }
}

impl<N: Network> ToBytes for BatchHeader<N> {
    /// Writes the batch header to the buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        1u8.write_le(&mut writer)?;
        // Write the batch ID.
        self.batch_id.write_le(&mut writer)?;
        // Write the author.
        self.author.write_le(&mut writer)?;
        // Write the round number.
        self.round.write_le(&mut writer)?;
        // Write the timestamp.
        self.timestamp.write_le(&mut writer)?;
        // Write the committee ID.
        self.committee_id.write_le(&mut writer)?;
        // Write the number of transmission IDs.
        u32::try_from(self.transmission_ids.len()).map_err(|e| error(e.to_string()))?.write_le(&mut writer)?;
        // Write the transmission IDs.
        for transmission_id in &self.transmission_ids {
            // Write the transmission ID.
            transmission_id.write_le(&mut writer)?;
        }
        // Write the number of previous certificate IDs.
        u16::try_from(self.previous_certificate_ids.len()).map_err(|e| error(e.to_string()))?.write_le(&mut writer)?;
        // Write the previous certificate IDs.
        for certificate_id in &self.previous_certificate_ids {
            // Write the certificate ID.
            certificate_id.write_le(&mut writer)?;
        }
        // Write the signature.
        self.signature.write_le(&mut writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::account::ComputeKey;

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_headers(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, BatchHeader::read_le(&expected_bytes[..]).unwrap());
            assert_eq!(expected, BatchHeader::read_le_unchecked(&expected_bytes[..]).unwrap());
        }
    }

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_cached_reads_reject_bad_signatures() {
        let rng = &mut TestRng::default();
        let author = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let headers: Vec<_> = (0..8)
            .map(|_| {
                crate::test_helpers::sample_batch_header_for_round_and_key_with_previous_certificate_ids(
                    2,
                    &author,
                    (0..4).map(|_| Field::rand(rng)).collect(),
                    rng,
                )
            })
            .collect();
        let mut cache = ComputeKeyCache::default();
        for header in &headers {
            let bytes = header.to_bytes_le().unwrap();
            assert_eq!(header, &BatchHeader::read_le_with_cache(&bytes[..], false, &mut cache).unwrap());
        }
        assert!(cache.has_pk_sig_table(&ComputeKey::try_from(&author).unwrap()));

        // With the author's table built, a bad response and another signer are still rejected.
        let header = &headers[0];
        let exact = header.to_bytes_le().unwrap();
        let signature_at = exact.len() - Signature::<CurrentNetwork>::size_in_bytes();
        let mut bad_response = exact.clone();
        bad_response[signature_at + 32] ^= 1;
        let mut other_signer = exact.clone();
        let other = PrivateKey::<CurrentNetwork>::new(rng).unwrap().sign(&[header.batch_id()], rng).unwrap();
        other_signer[signature_at..].copy_from_slice(&other.to_bytes_le().unwrap());
        for bytes in [bad_response, other_signer] {
            assert!(BatchHeader::<CurrentNetwork>::read_le_with_cache(&bytes[..], false, &mut cache).is_err());
        }
    }

    #[test]
    fn test_rejected_headers_build_no_tables() {
        let rng = &mut TestRng::default();
        let author = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let header = crate::test_helpers::sample_batch_header_for_round_and_key_with_previous_certificate_ids(
            2,
            &author,
            (0..4).map(|_| Field::rand(rng)).collect(),
            rng,
        );
        // A wrong serialized batch ID, after the version byte. The signature still covers the computed ID.
        let mut bad_batch_id = header.to_bytes_le().unwrap();
        bad_batch_id[1..33].copy_from_slice(&Field::<CurrentNetwork>::rand(rng).to_bytes_le().unwrap());

        let mut cache = ComputeKeyCache::default();
        for _ in 0..8 {
            assert!(BatchHeader::<CurrentNetwork>::read_le_with_cache(&bad_batch_id[..], false, &mut cache).is_err());
        }
        assert!(!cache.has_pk_sig_table(&ComputeKey::try_from(&author).unwrap()));
    }

    #[test]
    fn test_signature_errors_with_cache_match_signature_reader() {
        let rng = &mut TestRng::default();
        let header = crate::test_helpers::sample_batch_header(rng);
        let exact = header.to_bytes_le().unwrap();
        let signature_at = exact.len() - Signature::<CurrentNetwork>::size_in_bytes();

        // A non-canonical challenge, and an x-coordinate past the field modulus in `pk_sig`.
        let mut bad_challenge = exact.clone();
        bad_challenge[signature_at..signature_at + 32].fill(0xFF);
        let mut bad_compute_key = exact.clone();
        bad_compute_key[signature_at + 64..signature_at + 96].fill(0xFF);

        for unchecked in [false, true] {
            // The cache holds the author's compute key before any bad read.
            let mut cache = ComputeKeyCache::default();
            assert_eq!(header, BatchHeader::read_le_with_cache(&exact[..], unchecked, &mut cache).unwrap());
            for bytes in [&exact, &bad_challenge, &bad_compute_key] {
                for end in [signature_at, signature_at + 1, signature_at + 65, signature_at + 96, bytes.len()] {
                    if bytes == &exact && end == bytes.len() {
                        continue;
                    }
                    let header_error =
                        BatchHeader::<CurrentNetwork>::read_le_with_cache(&bytes[..end], unchecked, &mut cache)
                            .unwrap_err();
                    let signature_error =
                        Signature::<CurrentNetwork>::read_le_with_unchecked(&bytes[signature_at..end], unchecked)
                            .unwrap_err();
                    assert_eq!(header_error.kind(), signature_error.kind());
                    assert_eq!(header_error.to_string(), signature_error.to_string());
                }
            }
            assert_eq!(cache.len(), 1);
        }
    }

    /// Offset of the transmission-ID count: version, batch ID, author, round,
    /// timestamp, committee ID.
    fn transmission_count_offset() -> usize {
        1 + Field::<CurrentNetwork>::size_in_bytes()
            + Address::<CurrentNetwork>::size_in_bytes()
            + 8
            + 8
            + Field::<CurrentNetwork>::size_in_bytes()
    }

    /// Repeats `entry` inside a count-prefixed run, bumping the count to match.
    fn repeat_entry(bytes: &[u8], count_at: usize, count_width: usize, entry_at: usize, entry_len: usize) -> Vec<u8> {
        let mut out = bytes.to_vec();
        let count = match count_width {
            2 => u16::from_le_bytes([bytes[count_at], bytes[count_at + 1]]) as u64,
            _ => u32::from_le_bytes([bytes[count_at], bytes[count_at + 1], bytes[count_at + 2], bytes[count_at + 3]])
                as u64,
        };
        match count_width {
            2 => out[count_at..count_at + 2].copy_from_slice(&(u16::try_from(count).unwrap() + 1).to_le_bytes()),
            _ => out[count_at..count_at + 4].copy_from_slice(&(u32::try_from(count).unwrap() + 1).to_le_bytes()),
        }
        let entry = bytes[entry_at..entry_at + entry_len].to_vec();
        out.splice(entry_at + entry_len..entry_at + entry_len, entry);
        out
    }

    #[test]
    fn test_duplicate_transmission_id_is_rejected() {
        let rng = &mut TestRng::default();
        let header = crate::test_helpers::sample_batch_header(rng);
        let exact = header.to_bytes_le().unwrap();

        // The honest encoding must keep working, or the rejection below would be
        // refusing our own output.
        assert_eq!(header, BatchHeader::read_le(&exact[..]).unwrap());

        let first = header.transmission_ids().iter().next().expect("a sampled header has transmission IDs");
        let first_len = first.to_bytes_le().unwrap().len();
        let padded = repeat_entry(&exact, transmission_count_offset(), 4, transmission_count_offset() + 4, first_len);
        assert_ne!(padded, exact);

        // A repeat is absorbed by the set before the batch ID is computed, so it
        // leaves the batch ID and the signature intact. Only the bytes differ.
        assert!(
            BatchHeader::<CurrentNetwork>::read_le(&padded[..]).is_err(),
            "a batch header repeating a transmission ID must be rejected"
        );
    }

    #[test]
    fn test_duplicate_previous_certificate_id_is_rejected() {
        let rng = &mut TestRng::default();
        let header = crate::test_helpers::sample_batch_header_for_round(2, rng);
        let exact = header.to_bytes_le().unwrap();
        assert_eq!(header, BatchHeader::read_le(&exact[..]).unwrap());
        assert!(!header.previous_certificate_ids().is_empty(), "round 2 must carry previous certificates");

        // The previous-certificate count follows the transmission IDs, which are
        // variable width, so its offset is measured rather than assumed.
        let transmissions_len: usize = header.transmission_ids().iter().map(|id| id.to_bytes_le().unwrap().len()).sum();
        let count_at = transmission_count_offset() + 4 + transmissions_len;
        let field_len = Field::<CurrentNetwork>::size_in_bytes();
        assert_eq!(
            u16::from_le_bytes([exact[count_at], exact[count_at + 1]]) as usize,
            header.previous_certificate_ids().len(),
            "offset arithmetic is wrong if this fails"
        );

        let padded = repeat_entry(&exact, count_at, 2, count_at + 2, field_len);
        assert_ne!(padded, exact);
        assert!(
            BatchHeader::<CurrentNetwork>::read_le(&padded[..]).is_err(),
            "a batch header repeating a previous certificate ID must be rejected"
        );
    }

    /// The bytes of a batch header that holds the inputs of the pinned batch ID, encoded as hex.
    const PINNED_BATCH_HEADER_HEX: &str = "01383c59d084a13499e8b68b273bbf821d02b6d364cc5084eea8a6718df2be19081491bd71c3c68aac237fd153ee0120ea18ef86f578566a48f662dbb87b48c80d040000000000000000f1536500000000d20a3fce96f1cfaccb9869d7c22f162fba394466378926f42d4cecca2d0000000200000001efcdab8967452301ffeeddccbbaa998877665544332211000223adc52a8b7cd425ba6fa60b7a0e3d5c6725a317f49c31d82d5e4c000000000000112233445566778899aabbccddeeff0200c7711cc7711cc7715cc79e72158142921ff6e24e7d61dd0cfc7da136290000008ee3388ee3388ee3b88e3de52a0285243fecc59dfac2ba19f8fb426d52000000319d0c4f099a833b0b83e3c08889ddcaaa8c656af53b0e9972d8d70939ebb203336e8faab97d8efd20f24ccacf6f6f735926c6c7bca802c09e2d3073b11520013ab4ca050db50986cdef8488e88a81e3334643549ffb2b4f821fbf6796a4121193d217533c3597df44df85963349b5ffc3ec2ca2be33dace0633c353aaf8ac0c";

    /// The JSON string of the batch header in [`PINNED_BATCH_HEADER_HEX`].
    const PINNED_BATCH_HEADER_JSON: &str = r#"{"batch_id":"3663991836294360813928360902621917147402797374315467214969053452407511006264field","author":"aleo1zjgm6uwrc692cgml69f7uqfqagvwlph40ptx5j8kvtdms76geqxs2g6suk","round":4,"timestamp":1700000000,"committee_id":"1234567890123456789012345678901234567890123456789012345678901234567890field","transmission_ids":["solution1alx6hzt8g53szynjj9s.88962710306127702866241727433142015","at1ywku225t0n2ztwn05c9h5r3at3njtgch7jwrrkpdtexqqqqqqqqqds22g2.340193404210632335760508365704335069440"],"previous_certificate_ids":["1111111111111111111111111111111111111111111111111111111111111111111111field","2222222222222222222222222222222222222222222222222222222222222222222222field"],"signature":"sign1xxwscncfn2pnkzuru0qg3zwae24gcet275asaxtjmrtsjw0tkgpnxm5042uhmrhayreyejk0dahhxkfxcmrme2qzcz0z6vrnky2jqqf6kn9q2rd4pxrvmmuy3r5g4q0rxdryx4yllv45lqslhanedfqjzxfay96n8s6e0h6ym7zevv6fkhlu8mpv52lr8kkwqceux5a2lzkqcj3swm4"}"#;

    /// Returns the bytes that the hex string `hex` encodes.
    fn decode_hex(hex: &str) -> Vec<u8> {
        // The hex constants in these tests are well-formed, so `unwrap` does not panic.
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn test_batch_header_bytes_are_pinned() {
        use crate::to_id::tests::{PINNED_BATCH_ID, PinnedInputs};

        let expected_bytes = decode_hex(PINNED_BATCH_HEADER_HEX);
        let header = BatchHeader::<CurrentNetwork>::read_le(&expected_bytes[..]).unwrap();

        // The header holds the pinned inputs and their batch ID.
        let inputs = PinnedInputs::new();
        assert_eq!(header.batch_id().to_string(), PINNED_BATCH_ID);
        assert_eq!(header.batch_id(), header.to_id().unwrap());
        assert_eq!(header.author(), inputs.author);
        assert_eq!(header.round(), inputs.round);
        assert_eq!(header.timestamp(), inputs.timestamp);
        assert_eq!(header.committee_id(), inputs.committee_id);
        assert!(header.transmission_ids().iter().eq(&inputs.transmission_ids));
        assert!(header.previous_certificate_ids().iter().eq(&inputs.previous_certificate_ids));

        // The header re-encodes to the pinned bytes after either reader, and to the pinned JSON string.
        assert_eq!(header.to_bytes_le().unwrap(), expected_bytes);
        let unchecked_header = BatchHeader::<CurrentNetwork>::read_le_unchecked(&expected_bytes[..]).unwrap();
        assert_eq!(unchecked_header.to_bytes_le().unwrap(), expected_bytes);
        assert_eq!(header.to_string(), PINNED_BATCH_HEADER_JSON);
        let json_header = BatchHeader::<CurrentNetwork>::from_str(PINNED_BATCH_HEADER_JSON).unwrap();
        assert_eq!(json_header.to_bytes_le().unwrap(), expected_bytes);
    }

    #[test]
    fn test_pinned_batch_header_with_changed_version_or_batch_id() {
        let expected_bytes = decode_hex(PINNED_BATCH_HEADER_HEX);

        // Both readers reject version 2.
        let mut version_2 = expected_bytes.clone();
        version_2[0] = 2;
        for unchecked in [false, true] {
            let error = BatchHeader::<CurrentNetwork>::read_le_with_unchecked(&version_2[..], unchecked).unwrap_err();
            assert_eq!(error.to_string(), "Invalid batch header version");
        }

        // The stored batch ID follows the version byte. The checked reader rejects one that it does not compute.
        let mut other_batch_id = expected_bytes.clone();
        other_batch_id[1] ^= 1;
        let error = BatchHeader::<CurrentNetwork>::read_le(&other_batch_id[..]).unwrap_err();
        assert_eq!(error.to_string(), "Invalid batch ID");

        // The unchecked reader computes no batch ID, and keeps the stored one.
        let header = BatchHeader::<CurrentNetwork>::read_le_unchecked(&other_batch_id[..]).unwrap();
        assert_ne!(header.batch_id(), header.to_id().unwrap());
        assert_eq!(header.to_bytes_le().unwrap(), other_batch_id);
    }
}
