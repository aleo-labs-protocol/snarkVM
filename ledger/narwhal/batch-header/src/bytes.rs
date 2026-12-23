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
use console::account::IdentitySignature;

/// The first occurrence of each validator key in a version 3 subdag carries a full signature.
/// A reference names an earlier key, including its scheme and receiving commitment. The table
/// belongs to one subdag and conveys no trust in the keys or signatures.
#[derive(Default)]
pub struct SubdagKeys(IndexSet<Vec<u8>>);

impl SubdagKeys {
    const REFERENCE: u8 = 3;

    fn prefix(signature: &IdentitySignature) -> &[u8] {
        let len = signature.as_bytes().len() - if signature.is_ml_dsa_65() { 3309 } else { 132 };
        &signature.as_bytes()[..len]
    }

    pub fn write<N: Network>(&mut self, signature: &ValidatorSignature<N>, mut writer: impl Write) -> IoResult<()> {
        if let ValidatorSignature::Transparent(sig) = signature {
            let prefix = Self::prefix(sig);
            if let Some(index) = self.0.get_index_of(prefix) {
                Self::REFERENCE.write_le(&mut writer)?;
                u16::try_from(index).map_err(io_error)?.write_le(&mut writer)?;
                return writer.write_all(&sig.as_bytes()[prefix.len()..]);
            }
            self.insert(prefix)?;
        }
        signature.write_le(writer)
    }

    fn insert(&mut self, prefix: &[u8]) -> IoResult<()> {
        if self.0.len() > usize::from(u16::MAX) || !self.0.insert(prefix.to_vec()) {
            return Err(error("Excess or repeated validator key in subdag"));
        }
        Ok(())
    }

    pub fn read<N: Network>(
        &mut self,
        mut reader: impl Read,
        unchecked: bool,
        cache: &mut ComputeKeyCache<N>,
    ) -> IoResult<ValidatorSignature<N>> {
        let tag = u8::read_le(&mut reader)?;
        if tag == Self::REFERENCE {
            let index = usize::from(u16::read_le(&mut reader)?);
            let prefix = self.0.get_index(index).ok_or_else(|| error("Unknown subdag validator key"))?;
            let signature = IdentitySignature::read_le(prefix.as_slice().chain(reader))?;
            return Ok(ValidatorSignature::Transparent(signature));
        }
        let signature = ValidatorSignature::read_le_with_cache([tag].as_slice().chain(reader), unchecked, cache)?;
        if let ValidatorSignature::Transparent(sig) = &signature {
            self.insert(Self::prefix(sig))?;
        }
        Ok(signature)
    }
}

/// Reads a batch from a frame whose length is known to the enclosing format.
pub struct BatchFrame<T>(pub T);

impl<T: FromBytes> FromBytes for BatchFrame<T> {
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, false)
    }

    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_unchecked(reader, true)
    }

    fn read_le_with_unchecked<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        let version = [u8::read_le(&mut reader)?];
        let batch = T::read_le_with_unchecked(version.as_slice().chain(&mut reader), unchecked)?;
        if version == [2] && reader.read(&mut [0])? != 0 {
            return Err(error("Trailing bytes in batch frame"));
        }
        Ok(Self(batch))
    }
}

impl<N: Network> BatchHeader<N> {
    /// Reads the batch header either with or without checks on the data, decoding the
    /// signature's compute key only if `cache` holds no earlier decode of the same bytes.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        let batch = Self::read_le_with_cache_uncounted(reader, unchecked, cache)?;
        // Count the verified signature in the cache.
        if !unchecked && let Some(signature) = batch.signature() {
            cache.count_verification(&signature.compute_key());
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
        Self::read_for_certificate(&mut reader, unchecked, false, cache, None)
    }

    /// A subdag can defer identity checks until the ledger has the historical committee.
    #[doc(hidden)]
    pub fn read_for_certificate<R: Read>(
        mut reader: R,
        unchecked: bool,
        defer: bool,
        cache: &mut ComputeKeyCache<N>,
        keys: Option<&mut SubdagKeys>,
    ) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        let genesis = match version {
            1 => None,
            2 => Some(N::BlockHash::read_le(&mut reader)?),
            _ => return Err(error("Invalid batch header version")),
        };

        // Read the batch ID.
        let batch_id = Field::read_le(&mut reader)?;
        // Read the author.
        let author = if genesis.is_some() {
            match ValidatorIdentity::read_le(&mut reader)? {
                author @ ValidatorIdentity::Transparent(_) => author,
                _ => return Err(error("Expected a new identity in a version 2 batch header")),
            }
        } else {
            ValidatorIdentity::Legacy(Address::read_le(&mut reader)?)
        };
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

        let batch = if let Some(genesis) = genesis {
            let signature = match keys {
                Some(keys) => keys.read(&mut reader, unchecked, cache)?,
                None => ValidatorSignature::read_le(&mut reader)?,
            };
            if unchecked || defer {
                Self::check_batch_bounds(round, &transmission_ids, &previous_certificate_ids).map_err(io_error)?;
                if signature.identity().map_err(io_error)? != author {
                    return Err(error("Invalid batch author identity"));
                }
                return Ok(Self {
                    author,
                    batch_id,
                    round,
                    timestamp,
                    committee_id,
                    transmission_ids,
                    previous_certificate_ids,
                    signature,
                    genesis: Some(genesis),
                });
            }
            Self::from_transparent(
                author,
                genesis,
                round,
                timestamp,
                committee_id,
                transmission_ids,
                previous_certificate_ids,
                signature,
            )
            .map_err(io_error)?
        } else {
            let author = author.legacy().map_err(io_error)?;
            let signature = Signature::read_le_with_cache(&mut reader, unchecked, cache)?;
            if unchecked {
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
            }
        };

        // Ensure the batch ID matches.
        if batch.batch_id != batch_id {
            return Err(error("Invalid batch ID"));
        }
        Ok(batch)
    }
}

impl<N: Network> FromBytes for BatchHeader<N> {
    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Ok(BatchFrame::read_le(bytes)?.0)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Ok(BatchFrame::read_le_unchecked(bytes)?.0)
    }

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
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.write_for_certificate(writer, None)
    }
}

impl<N: Network> BatchHeader<N> {
    #[doc(hidden)]
    pub fn write_for_certificate(&self, mut writer: impl Write, keys: Option<&mut SubdagKeys>) -> IoResult<()> {
        // Write the version.
        if let Some(genesis) = self.genesis_hash() {
            2u8.write_le(&mut writer)?;
            genesis.write_le(&mut writer)?;
        } else {
            1u8.write_le(&mut writer)?;
        }
        // Write the batch ID.
        self.batch_id.write_le(&mut writer)?;
        // Write the author.
        match self.author {
            ValidatorIdentity::Legacy(a) => a.write_le(&mut writer)?,
            ValidatorIdentity::Transparent(_) => self.author.write_le(&mut writer)?,
        }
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
        match self.signature() {
            Some(signature) => signature.write_le(&mut writer),
            None => match keys {
                Some(keys) => keys.write(&self.signature, writer),
                None => self.signature.write_le(writer),
            },
        }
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
}
