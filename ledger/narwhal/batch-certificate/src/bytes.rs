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

impl<N: Network> BatchCertificate<N> {
    /// Reads the batch certificate either with or without checks on the data, decoding each
    /// compute key only if `cache` holds no earlier decode of the same bytes.
    pub fn read_le_with_cache<R: Read>(reader: R, unchecked: bool, cache: &mut ComputeKeyCache<N>) -> IoResult<Self> {
        Self::read_le_internal(reader, unchecked, Some(cache))
    }

    /// Reads the batch certificate either with or without checks on the data, through `cache` if there is one.
    fn read_le_internal<R: Read>(
        mut reader: R,
        unchecked: bool,
        mut cache: Option<&mut ComputeKeyCache<N>>,
    ) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 1 {
            return Err(error("Invalid batch certificate version"));
        }

        // Read the batch header and signatures.
        let batch_header = match cache.as_deref_mut() {
            Some(cache) => BatchHeader::read_le_with_cache_uncounted(&mut reader, unchecked, cache)?,
            None => BatchHeader::read_le_with_unchecked(&mut reader, unchecked)?,
        };
        let signatures = Self::read_signatures(&mut reader, unchecked, cache.as_deref_mut())?;

        // Return the batch certificate, performing the additional checks only if `unchecked` is false.
        if unchecked {
            return Self::from_unchecked(batch_header, signatures).map_err(error);
        }
        let certificate = Self::from_internal(batch_header, signatures, cache.as_deref()).map_err(error)?;
        // Count the verified signatures in the cache.
        if let Some(cache) = cache {
            cache.count_verification(&certificate.batch_header().signature().compute_key());
            for signature in certificate.signatures() {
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
        // Read the number of signatures.
        let num_signatures = u16::read_le(&mut reader)?;
        // Ensure the number of signatures is within bounds.
        if num_signatures > Self::max_signatures() {
            return Err(error(format!(
                "Number of signatures ({num_signatures}) exceeds the maximum ({})",
                Self::max_signatures()
            )));
        }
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
}

impl<N: Network> FromBytes for BatchCertificate<N> {
    /// Reads the batch certificate from the buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_internal(reader, false, None)
    }

    /// Reads the batch certificate from the buffer.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_internal(reader, true, None)
    }
}

impl<N: Network> ToBytes for BatchCertificate<N> {
    /// Writes the batch certificate to the buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        1u8.write_le(&mut writer)?;
        // Write the batch header.
        self.batch_header.write_le(&mut writer)?;
        // Write the number of signatures.
        u16::try_from(self.signatures.len()).map_err(error)?.write_le(&mut writer)?;
        // Write the signatures.
        for signature in self.signatures.iter() {
            // Write the signature.
            signature.write_le(&mut writer)?;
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
        std::iter::once(certificate.batch_header().signature())
            .chain(certificate.signatures())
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
        for signature in certificate.signatures() {
            assert!(!cache.has_pk_sig_table(&signature.compute_key()));
        }
        // The header passes its own checks on every read.
        assert!(!cache.has_pk_sig_table(&certificate.batch_header().signature().compute_key()));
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
        assert_eq!(count, certificate.signatures().count(), "offset arithmetic is wrong if this fails");
        assert!(count > 0, "a sampled certificate carries signatures");

        let width = certificate.signatures().next().unwrap().to_bytes_le().unwrap().len();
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

    /// The bytes of a batch certificate with one signature, encoded as hex. Its batch header is in round 4, and holds
    /// a solution ID, a transaction ID and two previous certificate IDs.
    const PINNED_BATCH_CERTIFICATE_HEX: &str = "0101383c59d084a13499e8b68b273bbf821d02b6d364cc5084eea8a6718df2be19081491bd71c3c68aac237fd153ee0120ea18ef86f578566a48f662dbb87b48c80d040000000000000000f1536500000000d20a3fce96f1cfaccb9869d7c22f162fba394466378926f42d4cecca2d0000000200000001efcdab8967452301ffeeddccbbaa998877665544332211000223adc52a8b7cd425ba6fa60b7a0e3d5c6725a317f49c31d82d5e4c000000000000112233445566778899aabbccddeeff0200c7711cc7711cc7715cc79e72158142921ff6e24e7d61dd0cfc7da136290000008ee3388ee3388ee3b88e3de52a0285243fecc59dfac2ba19f8fb426d52000000319d0c4f099a833b0b83e3c08889ddcaaa8c656af53b0e9972d8d70939ebb203336e8faab97d8efd20f24ccacf6f6f735926c6c7bca802c09e2d3073b11520013ab4ca050db50986cdef8488e88a81e3334643549ffb2b4f821fbf6796a4121193d217533c3597df44df85963349b5ffc3ec2ca2be33dace0633c353aaf8ac0c0100237a031a6a48c40fb20bc09d26d9bc2cfc18e8045d6096e5adc9229542591f033bdcf00775d1d3420ec2ed7a879ac6eb7ae7453ca37831327861ab3551265b00fe4178d26209f9aeb480001105db11c010a8b8efbaa1e2590a832a8d6ce1f40be6f6b6f4553920cc3c9587f5289b677222f4c152bf5666ca0bb751686b7fd307";

    /// The JSON string of the batch certificate in [`PINNED_BATCH_CERTIFICATE_HEX`].
    const PINNED_BATCH_CERTIFICATE_JSON: &str = r#"{"batch_header":{"batch_id":"3663991836294360813928360902621917147402797374315467214969053452407511006264field","author":"aleo1zjgm6uwrc692cgml69f7uqfqagvwlph40ptx5j8kvtdms76geqxs2g6suk","round":4,"timestamp":1700000000,"committee_id":"1234567890123456789012345678901234567890123456789012345678901234567890field","transmission_ids":["solution1alx6hzt8g53szynjj9s.88962710306127702866241727433142015","at1ywku225t0n2ztwn05c9h5r3at3njtgch7jwrrkpdtexqqqqqqqqqds22g2.340193404210632335760508365704335069440"],"previous_certificate_ids":["1111111111111111111111111111111111111111111111111111111111111111111111field","2222222222222222222222222222222222222222222222222222222222222222222222field"],"signature":"sign1xxwscncfn2pnkzuru0qg3zwae24gcet275asaxtjmrtsjw0tkgpnxm5042uhmrhayreyejk0dahhxkfxcmrme2qzcz0z6vrnky2jqqf6kn9q2rd4pxrvmmuy3r5g4q0rxdryx4yllv45lqslhanedfqjzxfay96n8s6e0h6ym7zevv6fkhlu8mpv52lr8kkwqceux5a2lzkqcj3swm4"},"signatures":["sign1ydaqxxn2frzqlvstczwjdkdu9n7p36qyt4sfdeddey3f2sjerupnhh8sqa6ar56zpmpw6758ntrwk7h8g572x7p3xfuxr2e42yn9kq87g9udycsflxhtfqqqzyzakywqzz5t3ma65839jz5r92xkec05p0n0ddh525ujpnpujkrl22ymvaez9axp22l4vek2pwm4z6rt0lfswukx9qv"]}"#;

    /// Returns the bytes that the hex string `hex` encodes.
    fn decode_hex(hex: &str) -> Vec<u8> {
        // The hex constants in these tests are well-formed, so `unwrap` does not panic.
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn test_batch_certificate_bytes_are_pinned() {
        let expected_bytes = decode_hex(PINNED_BATCH_CERTIFICATE_HEX);
        let certificate = BatchCertificate::<CurrentNetwork>::read_le(&expected_bytes[..]).unwrap();

        // Check the certificate ID, which is the batch ID, and the committee ID.
        assert_eq!(
            certificate.id().to_string(),
            "3663991836294360813928360902621917147402797374315467214969053452407511006264field"
        );
        assert_eq!(certificate.id(), certificate.batch_id());
        assert_eq!(certificate.id(), certificate.batch_header().to_id().unwrap());
        assert_eq!(
            certificate.committee_id().to_string(),
            "1234567890123456789012345678901234567890123456789012345678901234567890field"
        );

        // Check the author and the signer.
        assert_eq!(certificate.author().to_string(), "aleo1zjgm6uwrc692cgml69f7uqfqagvwlph40ptx5j8kvtdms76geqxs2g6suk");
        let signers = certificate.signers().iter().map(|signer| signer.to_string()).collect::<Vec<_>>();
        assert_eq!(signers, ["aleo1emmkf6u6h5ghpulfv3l3l5sqphj8wh5rzsqsjkn6swas6wevxgfq5063jl"]);

        // The certificate re-encodes to the pinned bytes after either reader, and to the pinned JSON string.
        assert_eq!(certificate.to_bytes_le().unwrap(), expected_bytes);
        let unchecked_certificate = BatchCertificate::<CurrentNetwork>::read_le_unchecked(&expected_bytes[..]).unwrap();
        assert_eq!(unchecked_certificate.to_bytes_le().unwrap(), expected_bytes);
        assert_eq!(certificate.to_string(), PINNED_BATCH_CERTIFICATE_JSON);
        let json_certificate = BatchCertificate::<CurrentNetwork>::from_str(PINNED_BATCH_CERTIFICATE_JSON).unwrap();
        assert_eq!(json_certificate.to_bytes_le().unwrap(), expected_bytes);
    }

    #[test]
    fn test_pinned_batch_certificate_with_changed_version_or_batch_id() {
        let expected_bytes = decode_hex(PINNED_BATCH_CERTIFICATE_HEX);

        // Both readers reject version 2 of the certificate, and of the batch header that follows its version byte.
        for (version_at, expected_error) in
            [(0, "Invalid batch certificate version"), (1, "Invalid batch header version")]
        {
            let mut version_2 = expected_bytes.clone();
            version_2[version_at] = 2;
            for unchecked in [false, true] {
                let error = BatchCertificate::<CurrentNetwork>::read_le_with_unchecked(&version_2[..], unchecked);
                assert_eq!(error.unwrap_err().to_string(), expected_error);
            }
        }

        // The stored batch ID follows the two version bytes. The checked reader rejects one that it does not compute.
        let mut other_batch_id = expected_bytes.clone();
        other_batch_id[2] ^= 1;
        let error = BatchCertificate::<CurrentNetwork>::read_le(&other_batch_id[..]).unwrap_err();
        assert_eq!(error.to_string(), "Invalid batch ID");

        // The unchecked reader computes no batch ID, and keeps the stored one as the certificate ID.
        let certificate = BatchCertificate::<CurrentNetwork>::read_le_unchecked(&other_batch_id[..]).unwrap();
        assert_ne!(certificate.id(), certificate.batch_header().to_id().unwrap());
        assert_eq!(certificate.to_bytes_le().unwrap(), other_batch_id);
    }
}
