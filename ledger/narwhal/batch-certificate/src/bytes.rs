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
use snarkvm_ledger_narwhal_batch_header::SubdagKeys;

impl<N: Network> BatchCertificate<N> {
    /// Reads the batch certificate either with or without checks on the data, decoding each
    /// compute key only if `cache` holds no earlier decode of the same bytes.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        Self::read_le_internal(reader, unchecked, false, Some(cache), None)
    }

    /// Defers version-2 verification until the enclosing subdag passes membership and stake checks.
    pub fn read_for_subdag<R: Read>(
        reader: R,
        unchecked: bool,
        cache: &mut ComputeKeyCache<N>,
        keys: Option<&mut SubdagKeys>,
    ) -> IoResult<Self> {
        Self::read_le_internal(reader, unchecked, true, Some(cache), keys)
    }

    /// Reads the batch certificate either with or without checks on the data, through `cache` if there is one.
    fn read_le_internal<R: Read>(
        mut reader: R,
        unchecked: bool,
        defer: bool,
        mut cache: Option<&mut ComputeKeyCache<N>>,
        mut keys: Option<&mut SubdagKeys>,
    ) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        let genesis = match version {
            1 => None,
            2 => Some(N::BlockHash::read_le(&mut reader)?),
            _ => return Err(error("Invalid batch certificate version")),
        };

        let batch_header = match cache.as_deref_mut() {
            Some(cache) => BatchHeader::read_for_certificate(
                &mut reader,
                unchecked,
                defer && genesis.is_some(),
                cache,
                keys.as_deref_mut(),
            )?,
            None => BatchHeader::read_le_with_unchecked(&mut reader, unchecked)?,
        };
        let certificate = if let Some(genesis) = genesis {
            let num_signatures = Self::read_signature_count(&mut reader)?;
            let mut signatures = IndexSet::with_capacity(num_signatures as usize);
            for _ in 0..num_signatures {
                let signature = match cache.as_deref_mut() {
                    Some(cache) => match keys.as_deref_mut() {
                        Some(keys) => keys.read(&mut reader, unchecked, cache)?,
                        None => AccountSignature::read_le_with_cache(&mut reader, unchecked, cache)?,
                    },
                    None => AccountSignature::read_le(&mut reader)?,
                };
                if !signatures.insert(signature) {
                    return Err(error("Duplicate signature in batch certificate"));
                }
            }

            if unchecked || defer {
                return Self::from_short_identity(batch_header, genesis, signatures, None, false).map_err(error);
            }
            Self::from_short_identity(batch_header, genesis, signatures, cache.as_deref(), true).map_err(error)?
        } else {
            let signatures = Self::read_signatures(&mut reader, unchecked, cache.as_deref_mut())?;
            if unchecked {
                return Self::from_unchecked(batch_header, signatures).map_err(error);
            }
            Self::from_internal(batch_header, signatures, cache.as_deref()).map_err(error)?
        };
        // Both unchecked and deferred typed reads return above. A checked header has authenticated its author.
        let _ = certificate.verified_author.set(());
        // Count the verified signatures in the cache.
        if let Some(cache) = cache {
            if let Some(signature) = certificate.batch_header().signature() {
                cache.count_verification(&signature.compute_key());
            }
            for signature in certificate.legacy_signatures() {
                cache.count_verification(&signature.compute_key());
            }
        }
        Ok(certificate)
    }

    /// Reads the signatures of a batch certificate, through `cache` if there is one.
    fn read_signatures<R: Read>(
        mut reader: R,
        unchecked: bool,
        cache: Option<&mut ComputeKeyCache<N>>,
    ) -> IoResult<IndexSet<Signature<N>>> {
        let num_signatures = Self::read_signature_count(&mut reader)?;
        // Read the signature bytes.
        let mut signature_bytes = vec![0u8; num_signatures as usize * Signature::<N>::size_in_bytes()];
        reader.read_exact(&mut signature_bytes)?;
        // Read the signatures. A cached read is serial, because a rayon fork-join costs more than
        // reads whose compute keys are cached. Without a cache, every read decodes its compute key.
        let signatures = match cache {
            Some(cache) => {
                let mut signatures = IndexSet::with_capacity(num_signatures as usize);
                for data in signature_bytes.chunks_exact(Signature::<N>::size_in_bytes()) {
                    signatures.insert(Signature::read_le_with_cache(data, unchecked, cache)?);
                }
                signatures
            }
            None => cfg_chunks!(signature_bytes, Signature::<N>::size_in_bytes())
                .map(|data| Signature::read_le_with_unchecked(data, unchecked))
                .collect::<Result<IndexSet<_>, _>>()?,
        };
        // Ensure no signature was repeated. The set absorbs a repeat, so it would
        // otherwise give one certificate a second encoding.
        if signatures.len() != num_signatures as usize {
            return Err(error("Duplicate signature in batch certificate"));
        }
        Ok(signatures)
    }

    fn read_signature_count<R: Read>(mut reader: R) -> IoResult<u16> {
        // Read the number of signatures.
        let num_signatures = u16::read_le(&mut reader)?;
        // Ensure the number of signatures is within bounds.
        if num_signatures > Self::max_signatures() {
            return Err(error(format!(
                "Number of signatures ({num_signatures}) exceeds the maximum ({})",
                Self::max_signatures()
            )));
        }
        Ok(num_signatures)
    }
}

impl<N: Network> FromBytes for BatchCertificate<N> {
    fn from_bytes_le(bytes: &[u8]) -> Result<Self> {
        Ok(BatchFrame::read_le(bytes)?.0)
    }

    fn from_bytes_le_unchecked(bytes: &[u8]) -> Result<Self> {
        Ok(BatchFrame::read_le_unchecked(bytes)?.0)
    }

    /// Reads the batch certificate from the buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_internal(reader, false, false, None, None)
    }

    /// Reads the batch certificate from the buffer.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_internal(reader, true, false, None, None)
    }
}

impl<N: Network> ToBytes for BatchCertificate<N> {
    /// Writes the batch certificate to the buffer.
    fn write_le<W: Write>(&self, writer: W) -> IoResult<()> {
        self.write_for_subdag(writer, None)
    }
}

impl<N: Network> BatchCertificate<N> {
    #[doc(hidden)]
    pub fn write_for_subdag(&self, mut writer: impl Write, mut keys: Option<&mut SubdagKeys>) -> IoResult<()> {
        // Write the version.
        if let Some(genesis) = self.genesis_hash() {
            2u8.write_le(&mut writer)?;
            genesis.write_le(&mut writer)?;
        } else {
            1u8.write_le(&mut writer)?;
        }
        // Write the batch header.
        self.batch_header.write_for_certificate(&mut writer, keys.as_deref_mut())?;
        // Write the number of signatures.
        u16::try_from(self.signatures.len()).map_err(error)?.write_le(&mut writer)?;
        // Write the signatures.
        if self.genesis_hash().is_some() {
            for signature in self.validator_signatures() {
                match keys.as_deref_mut() {
                    Some(keys) => keys.write(signature, &mut writer)?,
                    None => signature.write_le(&mut writer)?,
                }
            }
        } else {
            for signature in self.legacy_signatures() {
                signature.write_le(&mut writer)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// Offset of the first signature: version, batch header, signature count.
    fn signatures_offset(certificate: &BatchCertificate<CurrentNetwork>) -> usize {
        1 + certificate.batch_header().to_bytes_le().unwrap().len() + 2
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_certificates(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, BatchCertificate::read_le(&expected_bytes[..]).unwrap());
            assert_eq!(expected, BatchCertificate::read_le_unchecked(&expected_bytes[..]).unwrap());
        }
    }

    /// Returns the `Debug` output of every compute key in `certificate`, which shows `sk_prf`.
    fn compute_key_debug(certificate: &BatchCertificate<CurrentNetwork>) -> Vec<String> {
        certificate
            .batch_header()
            .signature()
            .into_iter()
            .chain(certificate.legacy_signatures())
            .map(|signature| format!("{:?}", signature.compute_key()))
            .collect()
    }

    #[test]
    fn test_bytes_with_cache() {
        use console::account::PrivateKey;

        let rng = &mut TestRng::default();
        let committee: Vec<_> = (0..5).map(|_| PrivateKey::new(rng).unwrap()).collect();
        // Each member authors one certificate, and the others sign it.
        let certificates: Vec<_> = (0..committee.len())
            .map(|i| {
                let signers: Vec<_> = committee.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, k)| *k).collect();
                crate::test_helpers::sample_batch_certificate_for_round_with_committee(
                    rng.random(),
                    (0..10).map(|_| Field::rand(rng)).collect(),
                    &committee[i],
                    &signers,
                    rng,
                )
            })
            .collect();

        let mut cache = ComputeKeyCache::default();
        for unchecked in [false, true, false, true] {
            for certificate in &certificates {
                let bytes = certificate.to_bytes_le().unwrap();
                let cold = BatchCertificate::read_le_with_unchecked(&bytes[..], unchecked).unwrap();
                let cached = BatchCertificate::read_le_with_cache(&bytes[..], unchecked, &mut cache).unwrap();
                assert_eq!(certificate, &cached);
                assert_eq!(compute_key_debug(&cold), compute_key_debug(&cached));
            }
        }
        // One entry per committee member.
        assert_eq!(cache.len(), committee.len());
        // Each member signed enough checked reads for the cache to build its `pk_sig` table.
        for private_key in &committee {
            let compute_key = console::account::ComputeKey::try_from(private_key).unwrap();
            assert!(cache.has_pk_sig_table(&compute_key));
        }

        // A warm cache still rejects a wrong signature on the checked path and a bad compute key on both paths.
        let exact = certificates[0].to_bytes_le().unwrap();
        let signatures_at = signatures_offset(&certificates[0]);
        let mut bad_response = exact.clone();
        bad_response[signatures_at + 32] ^= 1;
        let mut bad_compute_key = exact.clone();
        bad_compute_key[signatures_at + 64..signatures_at + 96].fill(0xFF);
        assert!(BatchCertificate::read_le_with_cache(&bad_response[..], false, &mut cache).is_err());
        assert!(BatchCertificate::read_le_with_cache(&bad_response[..], true, &mut cache).is_ok());
        assert!(BatchCertificate::read_le_with_cache(&bad_compute_key[..], false, &mut cache).is_err());
        assert!(BatchCertificate::read_le_with_cache(&bad_compute_key[..], true, &mut cache).is_err());
        assert_eq!(cache.len(), committee.len());
    }

    #[test]
    fn test_rejected_certificates_build_no_tables() {
        let rng = &mut TestRng::default();
        let certificate = crate::test_helpers::sample_batch_certificate(rng);
        let mut bad_response = certificate.to_bytes_le().unwrap();
        let signatures_at = signatures_offset(&certificate);
        // The last signature's response, so every other signature verifies.
        let last_at = bad_response.len() - Signature::<CurrentNetwork>::size_in_bytes();
        assert!(last_at > signatures_at, "a sampled certificate carries several signatures");
        bad_response[last_at + 32] ^= 1;

        let mut cache = ComputeKeyCache::default();
        for _ in 0..8 {
            assert!(
                BatchCertificate::<CurrentNetwork>::read_le_with_cache(&bad_response[..], false, &mut cache).is_err()
            );
        }
        for signature in certificate.legacy_signatures() {
            assert!(!cache.has_pk_sig_table(&signature.compute_key()));
        }
        // The header passes its own checks on every read.
        assert!(
            !cache.has_pk_sig_table(&certificate.batch_header().signature().expect("legacy signature").compute_key())
        );
    }

    #[test]
    fn test_first_invalid_signature_sets_the_cached_error() {
        let rng = &mut TestRng::default();
        let certificate = crate::test_helpers::sample_batch_certificate(rng);
        let exact = certificate.to_bytes_le().unwrap();
        let width = Signature::<CurrentNetwork>::size_in_bytes();
        let signatures_at = signatures_offset(&certificate);
        let last_at = exact.len() - width;
        assert!(last_at > signatures_at, "a sampled certificate carries several signatures");

        // Two x-coordinates with no point in the subgroup, which fail with different messages.
        let mut invalid = (1u64..)
            .map(Field::<CurrentNetwork>::from_u64)
            .filter(|x| console::types::Group::<CurrentNetwork>::from_x_coordinate(*x).is_err());
        // The filter is over an unbounded range in which most x-coordinates are invalid, so the `unwrap`s cannot panic.
        let (x, y) = (invalid.next().unwrap().to_bytes_le().unwrap(), invalid.next().unwrap().to_bytes_le().unwrap());

        // An invalid `pk_sig` in the first signature and in the last.
        let mut bytes = exact.clone();
        bytes[signatures_at + 64..signatures_at + 96].copy_from_slice(&x);
        bytes[last_at + 64..last_at + 96].copy_from_slice(&y);

        for unchecked in [false, true] {
            let read = |at: usize| {
                Signature::<CurrentNetwork>::read_le_with_unchecked(&bytes[at..at + width], unchecked)
                    .unwrap_err()
                    .to_string()
            };
            let (first, last) = (read(signatures_at), read(last_at));
            assert_ne!(first, last);
            let error = BatchCertificate::<CurrentNetwork>::read_le_with_cache(
                &bytes[..],
                unchecked,
                &mut ComputeKeyCache::default(),
            )
            .unwrap_err()
            .to_string();
            assert_eq!(error, first);
            // The parallel read without a cache may report either error.
            let error = BatchCertificate::<CurrentNetwork>::read_le_with_unchecked(&bytes[..], unchecked)
                .unwrap_err()
                .to_string();
            assert!(error == first || error == last);
        }
    }

    #[test]
    fn test_duplicate_signature_is_rejected() {
        let rng = &mut TestRng::default();
        let certificate = crate::test_helpers::sample_batch_certificate(rng);
        let exact = certificate.to_bytes_le().unwrap();

        // The honest encoding must keep working.
        assert_eq!(certificate, BatchCertificate::read_le(&exact[..]).unwrap());

        // The two-byte signature count precedes the signatures.
        let signatures_at = signatures_offset(&certificate);
        let count_at = signatures_at - 2;
        let count = u16::from_le_bytes([exact[count_at], exact[count_at + 1]]) as usize;
        assert_eq!(count, certificate.legacy_signatures().count(), "offset arithmetic is wrong if this fails");
        assert!(count > 0, "a sampled certificate carries signatures");

        let width = certificate.legacy_signatures().next().unwrap().to_bytes_le().unwrap().len();
        let mut padded = exact.clone();
        padded[count_at..count_at + 2].copy_from_slice(&(u16::try_from(count).unwrap() + 1).to_le_bytes());
        let first = exact[signatures_at..signatures_at + width].to_vec();
        padded.splice(signatures_at + width..signatures_at + width, first);
        assert_ne!(padded, exact);

        // The set absorbs the repeat, so the certificate is unchanged and only
        // its bytes differ.
        assert!(
            BatchCertificate::<CurrentNetwork>::read_le(&padded[..]).is_err(),
            "a certificate repeating a signature must be rejected"
        );
    }
}
