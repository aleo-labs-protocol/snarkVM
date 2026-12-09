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

impl<N: Network> FromBytes for BatchHeader<N> {
    /// Reads the batch header either with or without checks on the data.
    ///
    /// The author's address resolves through the validator key registry, and is decoded only if
    /// it is not registered.
    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 2 {
            return Err(error("Invalid batch header version"));
        }

        // Read the batch ID.
        let batch_id = Field::read_le(&mut reader)?;
        // Read the author.
        let author = ValidatorKeyRegistry::<N>::global().read_address(&mut reader, unchecked)?;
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
        let signature = ValidatorSignature::read_le(&mut reader)?;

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
            Self::from(author, round, timestamp, committee_id, transmission_ids, previous_certificate_ids, signature)
                .map_err(io_error)?
        };

        // Ensure the batch ID matches.
        if batch.batch_id != batch_id {
            return Err(error("Invalid batch ID"));
        }
        Ok(batch)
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
        2u8.write_le(&mut writer)?;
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
    use console::account::PrivateKey;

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

    /// Returns a header by a fresh author whose signing key is not in the registry.
    fn sample_unregistered_header(rng: &mut TestRng) -> BatchHeader<CurrentNetwork> {
        let author = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        let signing_key = ValidatorSigningKey::from_seed(rng.random());
        let transmission_ids = snarkvm_ledger_narwhal_transmission_id::test_helpers::sample_transmission_ids(rng)
            .into_iter()
            .collect::<IndexSet<_>>();
        BatchHeader::new_with_signing_key(
            author,
            &signing_key,
            2,
            0,
            Field::rand(rng),
            transmission_ids,
            (0..4).map(|_| Field::rand(rng)).collect(),
            rng,
        )
        .unwrap()
    }

    #[test]
    fn test_reads_reject_bad_signatures() {
        let rng = &mut TestRng::default();
        let header = crate::test_helpers::sample_batch_header(rng);
        let exact = header.to_bytes_le().unwrap();
        let signature_at = exact.len() - ValidatorSignature::size_in_bytes();
        assert_eq!(&exact[signature_at..], header.signature().as_bytes());

        // A flipped bit anywhere in the signature is rejected by a checked read.
        for offset in [0, 1, 100, ValidatorSignature::size_in_bytes() - 1] {
            let mut tampered = exact.clone();
            tampered[signature_at + offset] ^= 1;
            assert!(BatchHeader::<CurrentNetwork>::read_le(&tampered[..]).is_err(), "offset {offset}");
            // An unchecked read does not verify.
            assert!(BatchHeader::<CurrentNetwork>::read_le_unchecked(&tampered[..]).is_ok());
        }

        // A valid signature on the same batch ID by another registered validator is rejected.
        let other = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let other_signature =
            ValidatorSigningKey::from_private_key(&other).unwrap().sign_batch_id(header.batch_id(), rng).unwrap();
        let mut other_signer = exact.clone();
        other_signer[signature_at..].copy_from_slice(other_signature.as_bytes());
        assert!(BatchHeader::<CurrentNetwork>::read_le(&other_signer[..]).is_err());
        assert!(
            BatchHeader::<CurrentNetwork>::from(
                header.author(),
                header.round(),
                header.timestamp(),
                header.committee_id(),
                header.transmission_ids().clone(),
                header.previous_certificate_ids().clone(),
                other_signature,
            )
            .is_err()
        );
    }

    #[test]
    fn test_unregistered_author_is_rejected() {
        let rng = &mut TestRng::default();
        let header = sample_unregistered_header(rng);
        let bytes = header.to_bytes_le().unwrap();
        assert!(BatchHeader::<CurrentNetwork>::read_le(&bytes[..]).is_err());
        assert_eq!(header, BatchHeader::read_le_unchecked(&bytes[..]).unwrap());
    }

    #[test]
    fn test_old_version_is_rejected() {
        let rng = &mut TestRng::default();
        let mut bytes = crate::test_helpers::sample_batch_header(rng).to_bytes_le().unwrap();
        bytes[0] = 1;
        assert!(BatchHeader::<CurrentNetwork>::read_le(&bytes[..]).is_err());
        assert!(BatchHeader::<CurrentNetwork>::read_le_unchecked(&bytes[..]).is_err());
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
}
