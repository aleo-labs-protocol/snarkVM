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
    /// Reads the batch certificate either with or without checks on the data.
    fn read_le_internal<R: Read>(mut reader: R, unchecked: bool) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if version != 2 {
            return Err(error("Invalid batch certificate version"));
        }

        // Read the batch header and signatures.
        let batch_header = BatchHeader::read_le_with_unchecked(&mut reader, unchecked)?;
        let signatures = Self::read_signatures(&mut reader, unchecked)?;

        // Return the batch certificate, performing the additional checks only if `unchecked` is false.
        match unchecked {
            true => Self::from_unchecked(batch_header, signatures).map_err(error),
            false => Self::from(batch_header, signatures).map_err(error),
        }
    }

    /// Reads the endorsements of a batch certificate.
    ///
    /// Each signer's address resolves through the validator key registry, and is decoded only if it
    /// is not registered.
    fn read_signatures<R: Read>(mut reader: R, unchecked: bool) -> IoResult<IndexMap<Address<N>, ValidatorSignature>> {
        // Read the number of signatures.
        let num_signatures = u16::read_le(&mut reader)?;
        // Ensure the number of signatures is within bounds.
        if num_signatures > Self::max_signatures() {
            return Err(error(format!(
                "Number of signatures ({num_signatures}) exceeds the maximum ({})",
                Self::max_signatures()
            )));
        }
        // Read the signers and their signatures.
        let registry = ValidatorKeyRegistry::<N>::global();
        let mut signatures = IndexMap::with_capacity(num_signatures as usize);
        for _ in 0..num_signatures {
            let signer = registry.read_address(&mut reader, unchecked)?;
            let signature = ValidatorSignature::read_le(&mut reader)?;
            // Ensure no signer was repeated. The map keeps one signature per signer, so a repeat would
            // otherwise give one certificate a second encoding, or count one signer twice.
            if signatures.insert(signer, signature).is_some() {
                return Err(error(format!("Duplicate signer '{signer}' in batch certificate")));
            }
        }
        Ok(signatures)
    }
}

impl<N: Network> FromBytes for BatchCertificate<N> {
    /// Reads the batch certificate from the buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_internal(reader, false)
    }

    /// Reads the batch certificate from the buffer.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_internal(reader, true)
    }
}

impl<N: Network> ToBytes for BatchCertificate<N> {
    /// Writes the batch certificate to the buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        2u8.write_le(&mut writer)?;
        // Write the batch header.
        self.batch_header.write_le(&mut writer)?;
        // Write the number of signatures.
        u16::try_from(self.signatures.len()).map_err(error)?.write_le(&mut writer)?;
        // Write each signer and its signature.
        for (signer, signature) in &self.signatures {
            signer.write_le(&mut writer)?;
            signature.write_le(&mut writer)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    /// The size of one endorsement: the signer's address and the signature.
    fn endorsement_size() -> usize {
        Address::<CurrentNetwork>::size_in_bytes() + ValidatorSignature::size_in_bytes()
    }

    /// Offset of the first endorsement: version, batch header, signature count.
    fn signatures_offset(certificate: &BatchCertificate<CurrentNetwork>) -> usize {
        1 + certificate.batch_header().to_bytes_le().unwrap().len() + 2
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_batch_certificates(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(
                expected_bytes.len(),
                signatures_offset(&expected) + expected.signatures().len() * endorsement_size()
            );
            assert_eq!(expected, BatchCertificate::read_le(&expected_bytes[..]).unwrap());
            assert_eq!(expected, BatchCertificate::read_le_unchecked(&expected_bytes[..]).unwrap());
        }
    }

    #[test]
    fn test_reads_reject_bad_signatures() {
        let rng = &mut TestRng::default();
        let certificate = crate::test_helpers::sample_batch_certificate(rng);
        let exact = certificate.to_bytes_le().unwrap();
        let signatures_at = signatures_offset(&certificate);
        let address_size = Address::<CurrentNetwork>::size_in_bytes();

        // A flipped bit in the first or the last signature fails a checked read only.
        for signature_at in [signatures_at + address_size, exact.len() - ValidatorSignature::size_in_bytes()] {
            let mut tampered = exact.clone();
            tampered[signature_at + 7] ^= 1;
            assert!(BatchCertificate::<CurrentNetwork>::read_le(&tampered[..]).is_err());
            assert!(BatchCertificate::<CurrentNetwork>::read_le_unchecked(&tampered[..]).is_ok());
        }

        // Swapping the signers of two endorsements attributes each signature to the wrong signer.
        let mut swapped = exact.clone();
        let second_at = signatures_at + endorsement_size();
        let first_signer = exact[signatures_at..signatures_at + address_size].to_vec();
        swapped[signatures_at..signatures_at + address_size]
            .copy_from_slice(&exact[second_at..second_at + address_size]);
        swapped[second_at..second_at + address_size].copy_from_slice(&first_signer);
        assert!(BatchCertificate::<CurrentNetwork>::read_le(&swapped[..]).is_err());

        // An old version is rejected.
        let mut old_version = exact;
        old_version[0] = 1;
        assert!(BatchCertificate::<CurrentNetwork>::read_le_unchecked(&old_version[..]).is_err());
    }

    #[test]
    fn test_duplicate_signer_is_rejected() {
        let rng = &mut TestRng::default();
        let certificate = crate::test_helpers::sample_batch_certificate(rng);
        let exact = certificate.to_bytes_le().unwrap();

        // The honest encoding must keep working.
        assert_eq!(certificate, BatchCertificate::read_le(&exact[..]).unwrap());

        // The two-byte signature count precedes the endorsements.
        let signatures_at = signatures_offset(&certificate);
        let count_at = signatures_at - 2;
        let count = u16::from_le_bytes([exact[count_at], exact[count_at + 1]]) as usize;
        assert_eq!(count, certificate.signatures().count(), "offset arithmetic is wrong if this fails");
        assert!(count > 0, "a sampled certificate carries signatures");

        // Repeat the first endorsement byte for byte.
        let first = exact[signatures_at..signatures_at + endorsement_size()].to_vec();
        let mut padded = exact.clone();
        padded[count_at..count_at + 2].copy_from_slice(&(u16::try_from(count).unwrap() + 1).to_le_bytes());
        padded.extend_from_slice(&first);
        assert_ne!(padded, exact);

        for unchecked in [false, true] {
            assert!(
                BatchCertificate::<CurrentNetwork>::read_le_with_unchecked(&padded[..], unchecked).is_err(),
                "a certificate repeating a signer must be rejected"
            );
        }
    }

    #[test]
    fn test_duplicate_signer_with_distinct_signatures_is_rejected() {
        use console::account::PrivateKey;

        let rng = &mut TestRng::default();
        let committee: Vec<_> = (0..4).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
        let certificate = crate::test_helpers::sample_batch_certificate_for_round_with_committee(
            rng.random(),
            (0..10).map(|_| Field::rand(rng)).collect(),
            &committee[0],
            &committee[1..],
            rng,
        );
        let exact = certificate.to_bytes_le().unwrap();
        let count_at = signatures_offset(&certificate) - 2;

        // A second valid signature by the first endorser, which differs from its first because signing is randomized.
        let (signer, signature) = crate::test_helpers::endorse(&committee[1], certificate.batch_id(), rng);
        assert_ne!(certificate.signatures().find(|(address, _)| **address == signer).unwrap().1, &signature);
        let mut padded = exact.clone();
        let count = certificate.signatures().len();
        padded[count_at..count_at + 2].copy_from_slice(&(u16::try_from(count).unwrap() + 1).to_le_bytes());
        signer.write_le(&mut padded).unwrap();
        signature.write_le(&mut padded).unwrap();

        for unchecked in [false, true] {
            assert!(BatchCertificate::<CurrentNetwork>::read_le_with_unchecked(&padded[..], unchecked).is_err());
        }
    }
}
