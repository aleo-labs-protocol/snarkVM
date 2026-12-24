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

impl<N: Network> Subdag<N> {
    // Within one certificate, a key can occur only once.
    fn wire_version(typed: usize) -> u8 {
        match typed {
            0 => 1,
            1 => 2,
            _ => 3,
        }
    }

    /// Reads the subDAG either with or without checks on the data, decoding each compute key
    /// only if `cache` holds no earlier decode of the same bytes.
    pub fn read_le_with_cache<R: Read>(
        mut reader: R,
        unchecked: bool,
        cache: &mut ComputeKeyCache<N>,
    ) -> IoResult<Self> {
        // Read the version.
        let version = u8::read_le(&mut reader)?;
        // Ensure the version is valid.
        if !(1..=3).contains(&version) {
            return Err(error(format!("Invalid subdag version ({version})")));
        }

        // Read the number of rounds.
        let num_rounds = u32::read_le(&mut reader)?;
        // Ensure the number of rounds is within bounds.
        if num_rounds as u64 > Self::MAX_ROUNDS {
            return Err(error(format!("Number of rounds ({num_rounds}) exceeds the maximum ({})", Self::MAX_ROUNDS)));
        }
        // Read the round certificates.
        let mut subdag = BTreeMap::new();
        let mut typed = 0usize;
        let mut keys = (version == 3).then(SubdagKeys::default);
        // The writer emits rounds in `BTreeMap` order, so an encoding whose rounds
        // are not strictly ascending is a second encoding of the same subdag: the
        // map would sort and deduplicate it back into the canonical one.
        let mut previous_round: Option<u64> = None;
        for _ in 0..num_rounds {
            // Read the round.
            let round = u64::read_le(&mut reader)?;
            if let Some(previous) = previous_round
                && round <= previous
            {
                return Err(error(format!("Subdag round {round} does not follow {previous} in ascending order")));
            }
            previous_round = Some(round);
            // Read the number of certificates.
            let num_certificates = u16::read_le(&mut reader)?;
            // Ensure the number of certificates is within bounds.
            if num_certificates > N::LATEST_MAX_CERTIFICATES() {
                return Err(error(format!("Number of certificates ({num_certificates}) exceeds the maximum.",)));
            }
            // Read the certificates.
            let mut certificates = IndexSet::with_capacity(num_certificates as usize);
            for _ in 0..num_certificates {
                let cert = BatchCertificate::read_for_subdag(&mut reader, unchecked, cache, keys.as_mut())?;
                typed += usize::from(cert.genesis_hash().is_some());
                certificates.insert(cert);
            }
            // Ensure no certificate was repeated within the round.
            if certificates.len() != num_certificates as usize {
                return Err(error(format!("Duplicate certificate in subdag round {round}")));
            }
            // Insert the round and certificates.
            subdag.insert(round, certificates);
        }

        if Self::wire_version(typed) != version {
            return Err(error("Noncanonical subdag version"));
        }
        // Return the subdag.
        if unchecked {
            let subdag = Self::from_unchecked(subdag);
            subdag.check_typed_certificate_structure().map_err(error)?;
            Ok(subdag)
        } else {
            Self::from(subdag).map_err(error)
        }
    }
}
impl<N: Network> FromBytes for Subdag<N> {
    /// Reads the subDAG from the given buffer.
    fn read_le<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_cache(reader, false, &mut ComputeKeyCache::default())
    }

    /// Reads the subDAG from the given buffer without performing any checks on the data.
    fn read_le_unchecked<R: Read>(reader: R) -> IoResult<Self> {
        Self::read_le_with_cache(reader, true, &mut ComputeKeyCache::default())
    }
}

impl<N: Network> ToBytes for Subdag<N> {
    /// Writes the subdag to the buffer.
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        // Write the version.
        let typed = self.certificates().filter(|c| c.genesis_hash().is_some()).take(2).count();
        let version = Self::wire_version(typed);
        version.write_le(&mut writer)?;
        let mut keys = (version == 3).then(SubdagKeys::default);
        // Write the number of rounds.
        u32::try_from(self.subdag.len()).map_err(error)?.write_le(&mut writer)?;
        // Write the round certificates.
        for (round, certificates) in &self.subdag {
            // Write the round.
            round.write_le(&mut writer)?;
            // Write the number of certificates.
            u16::try_from(certificates.len()).map_err(error)?.write_le(&mut writer)?;
            // Write the certificates.
            for certificate in certificates {
                // Write the certificate.
                certificate.write_for_subdag(&mut writer, keys.as_mut())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "slow"]
    fn test_compact_subdag_40_validators() -> Result<()> {
        use console::{
            account::{MlDsa65SigningKey, ReceiveHash, ValidatorSigningKey},
            network::TestnetV0,
        };
        use std::time::Instant;
        type N = TestnetV0;

        let keys = (1u8..=40)
            .map(|seed| {
                ValidatorSigningKey::<N>::MlDsa65(
                    Box::new(MlDsa65SigningKey::from_seed(&[seed; 32])),
                    ReceiveHash::ZERO_TAG,
                )
            })
            .collect::<Vec<_>>();
        let genesis = Field::<N>::from_u64(29).into();
        let make_certificate = |index: usize, round, parents| -> Result<BatchCertificate<N>> {
            let rng = &mut TestRng::fixed(u64::try_from(index)? + round * 40);
            let header = BatchHeader::new_with_signer(
                &keys[index],
                genesis,
                round,
                15,
                Field::from_u64(16),
                IndexSet::new(),
                parents,
                rng,
            )?;
            // The author and 26 distinct peers make up a quorum of 40 equal stakes.
            let votes = (1..=26)
                .map(|offset| header.sign_endorsement(&keys[(index + offset) % keys.len()], genesis, rng))
                .collect::<Result<Vec<_>>>()?;
            BatchCertificate::from_with_signatures(header, genesis, votes)
        };
        let previous = (0..keys.len())
            .into_par_iter()
            .map(|i| make_certificate(i, 1, IndexSet::new()))
            .collect::<Result<Vec<_>>>()?;
        let leader = make_certificate(0, 2, previous.iter().map(BatchCertificate::id).collect())?;
        let subdag =
            Subdag::from(BTreeMap::from([(1, previous.into_iter().collect()), (2, [leader].into_iter().collect())]))?;
        let mut full_size = 5 + 2 * 10;
        for cert in subdag.certificates() {
            full_size += cert.to_bytes_le()?.len();
        }
        let encoded = subdag.to_bytes_le()?;
        assert_eq!(full_size - encoded.len(), (41 * 27 - 40) * (2017 - 3));
        let start = Instant::now();
        let decoded = Subdag::<N>::from_bytes_le(&encoded)?;
        let decode_time = start.elapsed();
        let certificates = decoded.certificates().collect::<Vec<_>>();
        assert_eq!(certificates.len(), 41);
        let start = Instant::now();
        certificates.par_iter().try_for_each(|cert| cert.verify_signatures(genesis))?;
        let verify_time = start.elapsed();
        let start = Instant::now();
        certificates.par_iter().try_for_each(|cert| cert.verify_signatures(genesis))?;
        let cached_time = start.elapsed();
        assert_eq!(decoded.to_bytes_le()?, encoded);
        eprintln!(
            "40 validators, 1107 signatures, {full_size} full bytes, {} compact bytes, decode {decode_time:?}, verify {verify_time:?}, cached {cached_time:?}",
            encoded.len()
        );
        Ok(())
    }

    #[test]
    fn test_compact_subdag_separates_receive_hashes() -> Result<()> {
        use console::{
            account::{AccountSignature, IdentitySignature, IdentitySigningKey, MlDsa65SigningKey, ReceiveHash},
            network::TestnetV0,
        };

        let key = MlDsa65SigningKey::from_seed(&[19; 32]);
        let mut writer = SubdagKeys::default();
        let mut reader = SubdagKeys::default();
        let mut cache = ComputeKeyCache::default();
        for (tag, index) in [(1, None), (2, None), (2, Some(1)), (1, Some(0))] {
            let sig = IdentitySignature::sign_builtin(
                IdentitySigningKey::MlDsa65(&key),
                ReceiveHash::public_only([tag; 64]),
                b"subdag key table",
            )?;
            let expected = match index {
                Some(index) => [&[3, index, 0][..], sig.parts().2].concat(),
                None => sig.to_bytes_le()?,
            };
            let entry = AccountSignature::<TestnetV0>::New(sig);
            let mut bytes = Vec::new();
            writer.write(&entry, &mut bytes)?;
            assert_eq!(bytes, expected);
            assert_eq!(reader.read(bytes.as_slice(), false, &mut cache)?, entry);
        }
        Ok(())
    }

    #[test]
    fn test_compact_subdag_signatures() -> Result<()> {
        use console::{
            account::{MlDsa65SigningKey, P521SigningKey, ReceiveHash, ValidatorSigningKey},
            network::TestnetV0,
        };
        type N = TestnetV0;
        let rng = &mut TestRng::fixed(86);
        let mut scalar = [0; 66];
        scalar[65] = 12;
        let keys = [
            ValidatorSigningKey::<N>::MlDsa65(
                Box::new(MlDsa65SigningKey::from_seed(&[42; 32])),
                ReceiveHash::public_only([3; 64]),
            ),
            ValidatorSigningKey::P521(Box::new(P521SigningKey::from_slice(&scalar)?), ReceiveHash::ZERO_TAG),
        ];
        let genesis = Field::<N>::from_u64(13).into();
        let mut rounds = BTreeMap::new();
        let mut previous = IndexSet::new();
        let mut expanded = vec![2];
        2u32.write_le(&mut expanded)?;
        for round in 1u64..=2 {
            let i = usize::from(round == 2);
            let header = BatchHeader::new_with_signer(
                &keys[i],
                genesis,
                round,
                15,
                Field::from_u64(16),
                IndexSet::new(),
                previous,
                rng,
            )?;
            let vote = header.sign_endorsement(&keys[1 - i], genesis, rng)?;
            let cert = BatchCertificate::from_with_signatures(header, genesis, [vote])?;
            previous = [cert.id()].into_iter().collect();
            round.write_le(&mut expanded)?;
            1u16.write_le(&mut expanded)?;
            cert.write_le(&mut expanded)?;
            rounds.insert(round, [cert].into_iter().collect());
        }
        let subdag = Subdag::from(rounds)?;
        let bytes = subdag.to_bytes_le()?;
        assert_eq!(bytes[0], 3);
        assert_eq!(expanded.len() - bytes.len(), 2017 + 132 - 6);
        for decoded in [Subdag::<N>::from_bytes_le(&bytes)?, Subdag::<N>::from_bytes_le_unchecked(&bytes)?] {
            assert_eq!(decoded.to_bytes_le()?, bytes);
            for (cert, original) in decoded.certificates().zip_eq(subdag.certificates()) {
                assert_eq!(cert.to_bytes_le()?, original.to_bytes_le()?);
                cert.verify_signatures(genesis)?;
            }
        }
        // A repeated full key is noncanonical. A reference is valid only after its first full signature.
        expanded[0] = 3;
        assert!(Subdag::<N>::from_bytes_le(&expanded).is_err());
        let mut bad = bytes.clone();
        let pos = bytes.len() - 3309 - 3;
        assert_eq!(&bytes[pos..pos + 3], &[3, 0, 0]);
        bad[pos + 1] = 2;
        assert!(Subdag::<N>::from_bytes_le(&bad).is_err());
        assert!(Subdag::<N>::from_bytes_le_unchecked(&bad).is_err());
        assert!(Subdag::<N>::from_bytes_le(&bytes[..bytes.len() - 1]).is_err());
        let mut bad = bytes.clone();
        bad[pos + 3] ^= 1;
        let bad = Subdag::<N>::from_bytes_le(&bad)?;
        let last = bad.certificates().last().ok_or_else(|| anyhow!("Missing leader"))?;
        assert!(last.verify_signatures(genesis).is_err());
        Ok(())
    }

    #[test]
    fn test_short_identity_certificate_preserves_its_signed_round() -> Result<()> {
        use console::{
            account::{P521SigningKey, PrivateKey, ValidatorSigningKey},
            network::TestnetV0,
        };

        type N = TestnetV0;
        let rng = &mut TestRng::fixed(66);
        let mut scalar = [0; 66];
        scalar[65] = 12;
        let author = ValidatorSigningKey::P521(
            Box::new(P521SigningKey::from_slice(&scalar)?),
            console::account::ReceiveHash::from_digest([13; 64]),
        );
        let endorser = ValidatorSigningKey::Legacy(PrivateKey::<N>::try_from(Field::from_u64(13))?);
        let genesis: <N as Network>::BlockHash = Field::<N>::from_u64(14).into();
        let header = BatchHeader::new_with_signer(
            &author,
            genesis,
            10,
            15,
            Field::from_u64(16),
            IndexSet::new(),
            [Field::from_u64(17)].into_iter().collect(),
            rng,
        )?;
        let mut header_bytes = header.to_bytes_le()?;
        let author_offset = 1 + genesis.to_bytes_le()?.len() + Field::<N>::size_in_bytes();
        assert_eq!(header_bytes[author_offset], 1);
        for invalid in [0, 2, 128] {
            header_bytes[author_offset] = invalid;
            assert!(BatchHeader::<N>::from_bytes_le_unchecked(&header_bytes).is_err());
        }
        let vote = header.sign_endorsement(&endorser, genesis, rng)?;
        let certificate = BatchCertificate::from_with_signatures(header, genesis, [vote])?;
        let certificates: IndexSet<_> = [certificate].into_iter().collect();

        let subdag = Subdag::from(BTreeMap::from([(10, certificates.clone())]))?;
        let bytes = subdag.to_bytes_le()?;
        assert_eq!(bytes[0], 2);
        let mut alternate = bytes.clone();
        alternate[0] = 1;
        assert!(Subdag::<N>::from_bytes_le(&alternate).is_err());
        assert_eq!(Subdag::<N>::from_bytes_le(&bytes)?, subdag);
        assert_eq!(Subdag::<N>::from_bytes_le_unchecked(&bytes)?, subdag);

        let wrong_round = Subdag::from_unchecked(BTreeMap::from([(12, certificates)]));
        let bytes = wrong_round.to_bytes_le()?;
        assert!(Subdag::<N>::from_bytes_le(&bytes).is_err());
        assert!(Subdag::<N>::from_bytes_le_unchecked(&bytes).is_err());
        assert!(serde_json::from_value::<Subdag<N>>(serde_json::to_value(wrong_round)?).is_err());
        Ok(())
    }

    #[test]
    fn test_bytes() {
        let rng = &mut TestRng::default();

        for expected in crate::test_helpers::sample_subdags(rng) {
            // Check the byte representation.
            let expected_bytes = expected.to_bytes_le().unwrap();
            assert_eq!(expected, Subdag::read_le(&expected_bytes[..]).unwrap());
            assert_eq!(expected, Subdag::read_le_unchecked(&expected_bytes[..]).unwrap());
        }
    }

    /// Encodes a subdag from its parts, so a test can control the round order
    /// and repeat a certificate -- neither of which `to_bytes_le` will produce.
    fn encode(rounds: &[(u64, Vec<BatchCertificate<console::network::MainnetV0>>)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        1u8.write_le(&mut bytes).unwrap();
        u32::try_from(rounds.len()).unwrap().write_le(&mut bytes).unwrap();
        for (round, certificates) in rounds {
            round.write_le(&mut bytes).unwrap();
            u16::try_from(certificates.len()).unwrap().write_le(&mut bytes).unwrap();
            for certificate in certificates {
                certificate.write_le(&mut bytes).unwrap();
            }
        }
        bytes
    }

    #[test]
    fn test_descending_rounds_are_rejected() {
        let rng = &mut TestRng::default();
        let subdag = crate::test_helpers::sample_subdag(rng);
        let rounds: Vec<(u64, Vec<_>)> =
            subdag.iter().map(|(round, certs)| (*round, certs.iter().cloned().collect())).collect();
        assert!(rounds.len() >= 2, "need at least two rounds to reverse");

        // Ascending is what `to_bytes_le` emits, and it must keep working.
        let ascending = encode(&rounds);
        assert_eq!(ascending, subdag.to_bytes_le().unwrap());
        assert_eq!(subdag, Subdag::read_le(&ascending[..]).unwrap());

        // The map would sort this back into the encoding above, so accepting it
        // would give one subdag two encodings.
        let mut reversed = rounds.clone();
        reversed.reverse();
        let descending = encode(&reversed);
        assert_ne!(descending, ascending);
        assert!(
            Subdag::<console::network::MainnetV0>::read_le(&descending[..]).is_err(),
            "a subdag whose rounds are not ascending must be rejected"
        );
    }

    #[test]
    fn test_duplicate_certificate_in_a_round_is_rejected() {
        let rng = &mut TestRng::default();
        let subdag = crate::test_helpers::sample_subdag(rng);
        let mut rounds: Vec<(u64, Vec<_>)> =
            subdag.iter().map(|(round, certs)| (*round, certs.iter().cloned().collect())).collect();

        // Repeat the first certificate of the first round. The set absorbs it, so
        // the subdag is unchanged and only its bytes differ.
        let first = rounds[0].1.first().expect("a sampled round carries certificates").clone();
        rounds[0].1.push(first);

        let padded = encode(&rounds);
        assert_ne!(padded, subdag.to_bytes_le().unwrap());
        assert!(
            Subdag::<console::network::MainnetV0>::read_le(&padded[..]).is_err(),
            "a subdag repeating a certificate within a round must be rejected"
        );
    }
}
