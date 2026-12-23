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

#![forbid(unsafe_code)]
#![warn(clippy::cast_possible_truncation)]

extern crate snarkvm_console as console;

mod bytes;
mod serialize;
mod string;

use console::{
    account::{ComputeKeyCache, Signature, TAddress, ValidatorIdentity, ValidatorSignature},
    prelude::*,
    types::Field,
};
use snarkvm_ledger_narwhal_batch_header::{BatchFrame, BatchHeader};
use snarkvm_ledger_narwhal_transmission_id::TransmissionID;

use core::hash::{Hash, Hasher};
use indexmap::IndexSet;
use std::{collections::HashSet, sync::OnceLock};

use rayon::prelude::*;

#[derive(Clone)]
pub struct BatchCertificate<N: Network> {
    /// The batch header.
    batch_header: BatchHeader<N>,
    /// The signatures for the batch ID from the committee.
    signatures: IndexSet<ValidatorSignature<N>>,
    /// The local chain selector. A version-2 header also commits to this hash in the batch ID.
    genesis: Option<N::BlockHash>,
    /// The recovered address of each signer, in the same order as `signatures`.
    ///
    /// This is derived data, cached because recovering a signer address is expensive: it is a
    /// fixed-base scalar multiplication per signature (see `Signature::to_address`), and the
    /// same addresses were previously recomputed at every point that needed them.
    ///
    /// It is populated eagerly by `from`, which already recovers the addresses in order to
    /// validate them, and lazily on first use otherwise (see `signers`). It is never
    /// serialized, and it takes no part in `PartialEq`, `Eq`, or `Hash`, all of which are
    /// keyed on the batch ID alone.
    signers: OnceLock<Vec<ValidatorIdentity<N>>>,
    /// Set only after validating the immutable header contents and author signature.
    verified_author: OnceLock<()>,
    /// Set only after verifying all endorsements on this immutable batch.
    verified_endorsements: OnceLock<()>,
}

impl<N: Network> BatchCertificate<N> {
    /// The maximum number of signatures in a batch certificate.
    pub fn max_signatures() -> u16 {
        N::LATEST_MAX_CERTIFICATES()
    }
}

impl<N: Network> BatchCertificate<N> {
    /// Initializes a new batch certificate.
    pub fn from(batch_header: BatchHeader<N>, signatures: IndexSet<Signature<N>>) -> Result<Self> {
        Self::from_internal(batch_header, signatures, None)
    }

    /// Creates a certificate from endorsements of any supported signing scheme.
    pub fn from_with_signatures(
        batch_header: BatchHeader<N>,
        genesis: N::BlockHash,
        signatures: impl IntoIterator<Item = ValidatorSignature<N>>,
    ) -> Result<Self> {
        let mut endorsements = IndexSet::new();
        for signature in signatures {
            ensure!(endorsements.len() < Self::max_signatures() as usize, "Invalid number of signatures");
            ensure!(endorsements.insert(signature), "Duplicate signature in batch certificate");
        }

        if batch_header.genesis_hash().is_none() && endorsements.iter().all(|signature| signature.as_legacy().is_some())
        {
            let signatures = endorsements.iter().filter_map(ValidatorSignature::as_legacy).copied().collect();
            return Self::from(batch_header, signatures);
        }
        batch_header.verify_author(genesis)?;
        Self::from_transparent(batch_header, genesis, endorsements, None, true)
    }

    /// Checks the participants of a v2 certificate and caches their identities.
    fn from_transparent(
        batch_header: BatchHeader<N>,
        genesis: N::BlockHash,
        signatures: IndexSet<ValidatorSignature<N>>,
        cache: Option<&ComputeKeyCache<N>>,
        verify: bool,
    ) -> Result<Self> {
        ensure!(!signatures.is_empty(), "Batch certificate must contain signatures");
        ensure!(signatures.len() <= Self::max_signatures() as usize, "Invalid number of signatures");
        ensure!(
            batch_header.genesis_hash().is_some() || signatures.iter().any(|signature| signature.as_legacy().is_none()),
            "A v2 certificate must contain a transparent signature"
        );
        batch_header.check_genesis(genesis)?;

        let mut unique = HashSet::with_capacity(signatures.len() + 1);
        unique.insert(batch_header.author());
        let mut signers = Vec::with_capacity(signatures.len());
        for signature in &signatures {
            let identity = signature.identity()?;
            ensure!(unique.insert(identity), "Duplicate or self endorsement in batch certificate");
            signers.push(identity);
        }
        let certificate = Self {
            batch_header,
            signatures,
            genesis: Some(genesis),
            signers: OnceLock::from(signers),
            verified_author: OnceLock::new(),
            verified_endorsements: OnceLock::new(),
        };
        if verify {
            certificate.verify_endorsements(genesis, cache)?;
            let _ = certificate.verified_author.set(());
        }
        Ok(certificate)
    }

    fn verify_endorsements(&self, genesis: N::BlockHash, cache: Option<&ComputeKeyCache<N>>) -> Result<()> {
        if self.verified_endorsements.get().is_some() {
            return Ok(());
        }
        let signatures = self.signatures.iter().collect::<Vec<_>>();
        cfg_iter!(signatures).try_for_each(|signature| -> Result<()> {
            match (cache, signature.as_legacy()) {
                (Some(cache), Some(signature)) => {
                    ensure!(
                        cache.verify_and_recover_signer(signature, &[self.batch_id()]).is_some(),
                        "Invalid batch certificate signature"
                    );
                }
                _ => {
                    self.batch_header.verify_endorsement(signature, genesis)?;
                }
            }
            Ok(())
        })?;
        let _ = self.verified_endorsements.set(());
        Ok(())
    }

    /// Initializes a new batch certificate, verifying its signatures through `cache` if there is one.
    ///
    /// The caller counts the verifications in `cache` once the certificate passes its remaining checks.
    fn from_internal(
        batch_header: BatchHeader<N>,
        signatures: IndexSet<Signature<N>>,
        cache: Option<&ComputeKeyCache<N>>,
    ) -> Result<Self> {
        ensure!(batch_header.genesis_hash().is_none(), "A transparent header requires a v2 certificate");
        // Ensure that the number of signatures is within bounds.
        ensure!(signatures.len() <= Self::max_signatures() as usize, "Invalid number of signatures");

        // Collect the signatures so that they can be verified in parallel.
        let signature_list = signatures.iter().collect::<Vec<_>>();

        // Verify each signature and recover its signer's address, in the same order as `signatures`.
        // The addresses are cached on the certificate so that `signers` need not recompute them.
        let batch_id = batch_header.batch_id();
        let signers = cfg_iter!(signature_list)
            .map(|signature| {
                match cache {
                    Some(cache) => cache.verify_and_recover_signer(signature, &[batch_id]),
                    None => signature.verify_and_recover_signer(&[batch_id]),
                }
                .map(ValidatorIdentity::Legacy)
                .ok_or_else(|| anyhow!("Invalid batch certificate signature"))
            })
            .collect::<Result<Vec<_>>>()?;

        // Ensure that the signature is from a unique signer and not from the author.
        let signature_authors = signers.iter().copied().collect::<HashSet<_>>();
        ensure!(
            !signature_authors.contains(&batch_header.author()),
            "The author's signature was included in the signers"
        );
        ensure!(signature_authors.len() == signatures.len(), "A duplicate author was found in the set of signatures");

        // Drop the borrows of `signatures` before handing it over.
        drop(signature_list);

        // Return the batch certificate.
        let certificate = Self::from_unchecked(batch_header, signatures)?;
        // Cache the addresses recovered above. `from_unchecked` always returns an empty cache,
        // so this cannot fail.
        let _ = certificate.signers.set(signers);
        let _ = certificate.verified_endorsements.set(());
        Ok(certificate)
    }

    /// Initializes a new batch certificate.
    pub fn from_unchecked(batch_header: BatchHeader<N>, signatures: IndexSet<Signature<N>>) -> Result<Self> {
        // Ensure the signatures are not empty.
        ensure!(!signatures.is_empty(), "Batch certificate must contain signatures");
        // Return the batch certificate. Note the signer cache starts out empty here, and is
        // populated on first use by `signers`.
        ensure!(batch_header.genesis_hash().is_none(), "A transparent header requires a v2 certificate");
        Ok(Self {
            batch_header,
            signatures: signatures.into_iter().map(ValidatorSignature::Legacy).collect(),
            genesis: None,
            signers: OnceLock::new(),
            verified_author: OnceLock::new(),
            verified_endorsements: OnceLock::new(),
        })
    }
}

impl<N: Network> PartialEq for BatchCertificate<N> {
    fn eq(&self, other: &Self) -> bool {
        self.batch_id() == other.batch_id()
    }
}

impl<N: Network> Eq for BatchCertificate<N> {}

impl<N: Network> Hash for BatchCertificate<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.batch_header.batch_id().hash(state);
    }
}

impl<N: Network> BatchCertificate<N> {
    /// Returns the certificate ID.
    pub const fn id(&self) -> Field<N> {
        self.batch_header.batch_id()
    }

    /// Returns the batch header.
    pub const fn batch_header(&self) -> &BatchHeader<N> {
        &self.batch_header
    }

    /// Returns the batch ID.
    pub const fn batch_id(&self) -> Field<N> {
        self.batch_header().batch_id()
    }

    /// Returns the author.
    pub const fn author(&self) -> ValidatorIdentity<N> {
        self.batch_header().author()
    }

    /// Returns the round.
    pub const fn round(&self) -> u64 {
        self.batch_header().round()
    }

    /// Returns the timestamp of the batch header.
    pub fn timestamp(&self) -> i64 {
        self.batch_header().timestamp()
    }

    /// Returns the committee ID.
    pub const fn committee_id(&self) -> Field<N> {
        self.batch_header().committee_id()
    }

    /// Returns the transmission IDs.
    pub const fn transmission_ids(&self) -> &IndexSet<TransmissionID<N>> {
        self.batch_header().transmission_ids()
    }

    /// Returns the batch certificate IDs for the previous round.
    pub const fn previous_certificate_ids(&self) -> &IndexSet<Field<N>> {
        self.batch_header().previous_certificate_ids()
    }

    /// Returns the legacy endorsements of this batch.
    pub fn legacy_signatures(&self) -> Box<dyn '_ + ExactSizeIterator<Item = &Signature<N>>> {
        let remaining = if self.genesis.is_none() {
            self.signatures.len()
        } else {
            self.signatures.iter().filter(|signature| signature.as_legacy().is_some()).count()
        };
        Box::new(LegacySignatures { signatures: self.signatures.iter(), remaining })
    }

    /// Returns all endorsements of this batch in wire order.
    pub fn validator_signatures(&self) -> impl ExactSizeIterator<Item = &ValidatorSignature<N>> {
        self.signatures.iter()
    }

    /// Returns the author's typed identity.
    pub fn author_identity(&self) -> ValidatorIdentity<N> {
        self.batch_header.author_identity()
    }

    /// Returns the exact transparent origin of the author, if present.
    pub fn author_origin(&self) -> Option<&TAddress> {
        self.batch_header.author_origin()
    }

    /// Returns the full signer identities in endorsement order.
    pub fn signer_identities(&self) -> impl ExactSizeIterator<Item = ValidatorIdentity<N>> + '_ {
        self.signers().iter().copied()
    }

    /// Returns the version-2 certificate's chain selector.
    pub const fn genesis_hash(&self) -> Option<N::BlockHash> {
        self.genesis
    }

    /// Verifies the header, batch ID and all endorsements, including deferred storage and subdag reads.
    pub fn verify_signatures(&self, genesis: N::BlockHash) -> Result<()> {
        ensure!(self.genesis.is_none_or(|g| g == genesis), "Incorrect certificate genesis");
        ensure!(self.signatures.len() <= Self::max_signatures() as usize, "Invalid number of signatures");
        if self.verified_author.get().is_none() {
            self.batch_header.verify_author(genesis)?;
            let _ = self.verified_author.set(());
        }
        if self.verified_endorsements.get().is_none() {
            let mut unique = HashSet::with_capacity(self.signatures.len() + 1);
            unique.insert(self.author());
            ensure!(self.signer_identities().all(|id| unique.insert(id)), "Duplicate or self endorsement");
            self.verify_endorsements(genesis, None)?;
        }
        Ok(())
    }

    /// Returns the claimed identities in `validator_signatures` order, excluding the author.
    /// A deferred read still requires `verify_signatures` before trusting these identities.
    pub fn signers(&self) -> &[ValidatorIdentity<N>] {
        self.signers
            .get_or_init(|| self.legacy_signatures().map(|s| ValidatorIdentity::Legacy(s.to_address())).collect())
    }
}

struct LegacySignatures<'a, N: Network> {
    signatures: indexmap::set::Iter<'a, ValidatorSignature<N>>,
    remaining: usize,
}

impl<'a, N: Network> Iterator for LegacySignatures<'a, N> {
    type Item = &'a Signature<N>;

    fn next(&mut self) -> Option<Self::Item> {
        let signature = self.signatures.find_map(ValidatorSignature::as_legacy)?;
        self.remaining -= 1;
        Some(signature)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<N: Network> ExactSizeIterator for LegacySignatures<'_, N> {}

#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_helpers {
    use super::*;
    use console::{account::PrivateKey, network::MainnetV0, prelude::TestRng, types::Field};

    use indexmap::IndexSet;

    type CurrentNetwork = MainnetV0;

    /// Returns a sample batch certificate, sampled at random.
    pub fn sample_batch_certificate(rng: &mut TestRng) -> BatchCertificate<CurrentNetwork> {
        sample_batch_certificate_for_round(rng.random(), rng)
    }

    /// Returns a sample batch certificate with a given round; the rest is sampled at random.
    pub fn sample_batch_certificate_for_round(round: u64, rng: &mut TestRng) -> BatchCertificate<CurrentNetwork> {
        // Sample certificate IDs.
        let certificate_ids = (0..10).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<IndexSet<_>>();
        // Return the batch certificate.
        sample_batch_certificate_for_round_with_previous_certificate_ids(round, certificate_ids, rng)
    }

    /// Returns a sample batch certificate with a given round and the given certificate ids as predecessors; the rest is sampled at random.
    pub fn sample_batch_certificate_for_round_with_previous_certificate_ids(
        round: u64,
        previous_certificate_ids: IndexSet<Field<CurrentNetwork>>,
        rng: &mut TestRng,
    ) -> BatchCertificate<CurrentNetwork> {
        let committee: Vec<_> = (0..5).map(|_| PrivateKey::new(rng).unwrap()).collect();
        sample_batch_certificate_for_round_with_committee(
            round,
            previous_certificate_ids,
            &committee[0],
            &committee[1..],
            rng,
        )
    }

    /// Same as `sample_batch_certificate_for_round_with_previous_certificate_ids`, but also allows you to set the private keys that sign the certificate.
    pub fn sample_batch_certificate_for_round_with_committee(
        round: u64,
        previous_certificate_ids: IndexSet<Field<CurrentNetwork>>,
        author: &PrivateKey<CurrentNetwork>,
        signers: &[PrivateKey<CurrentNetwork>],
        rng: &mut TestRng,
    ) -> BatchCertificate<CurrentNetwork> {
        // Sample a batch header.
        let batch_header =
            snarkvm_ledger_narwhal_batch_header::test_helpers::sample_batch_header_for_round_and_key_with_previous_certificate_ids(
                round,
                author,
                previous_certificate_ids,
                rng,
            );
        // Generate the endorsements.
        let signatures: IndexSet<_> =
            signers.iter().map(|private_key| private_key.sign(&[batch_header.batch_id()], rng).unwrap()).collect();

        // Return the batch certificate.
        BatchCertificate::from(batch_header, signatures).unwrap()
    }

    /// Returns a list of sample batch certificates, sampled at random.
    pub fn sample_batch_certificates(rng: &mut TestRng) -> IndexSet<BatchCertificate<CurrentNetwork>> {
        // Initialize a sample vector.
        let mut sample = IndexSet::with_capacity(10);
        // Append sample batch certificates.
        for _ in 0..10 {
            sample.insert(sample_batch_certificate(rng));
        }
        // Return the sample vector.
        sample
    }

    /// Returns a sample batch certificate with previous certificates, sampled at random.
    pub fn sample_batch_certificate_with_previous_certificates(
        round: u64,
        rng: &mut TestRng,
    ) -> (BatchCertificate<CurrentNetwork>, Vec<BatchCertificate<CurrentNetwork>>) {
        assert!(round > 1, "Round must be greater than 1");

        // Initialize the round parameters.
        let previous_round = round - 1; // <- This must be an even number, for `BFT::update_dag` to behave correctly below.
        let current_round = round;

        assert_eq!(previous_round % 2, 0, "Previous round must be even");

        // Sample the previous certificates.
        let previous_certificates = vec![
            sample_batch_certificate_for_round(previous_round, rng),
            sample_batch_certificate_for_round(previous_round, rng),
            sample_batch_certificate_for_round(previous_round, rng),
            sample_batch_certificate_for_round(previous_round, rng),
        ];
        // Construct the previous certificate IDs.
        let previous_certificate_ids: IndexSet<_> = previous_certificates.iter().map(|c| c.id()).collect();
        // Sample the leader certificate.
        let certificate = sample_batch_certificate_for_round_with_previous_certificate_ids(
            current_round,
            previous_certificate_ids,
            rng,
        );

        (certificate, previous_certificates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::{account::PrivateKey, network::MainnetV0, prelude::TestRng, types::Field};

    type CurrentNetwork = MainnetV0;

    /// Recovers the signer addresses the naive way, which is what `signers` replaces.
    fn recompute_signers(certificate: &BatchCertificate<CurrentNetwork>) -> Vec<ValidatorIdentity<CurrentNetwork>> {
        certificate.legacy_signatures().map(|signature| ValidatorIdentity::Legacy(signature.to_address())).collect()
    }

    #[test]
    fn test_signers_matches_recomputation() {
        let rng = &mut TestRng::default();

        for _ in 0..8 {
            let certificate = test_helpers::sample_batch_certificate(rng);
            // The cache was populated eagerly by `from`; it must agree with recomputation,
            // and must preserve the order of `signatures`.
            assert_eq!(certificate.signers(), recompute_signers(&certificate));
        }
    }

    #[test]
    fn test_from_rejects_invalid_signers() {
        let rng = &mut TestRng::default();

        let committee: Vec<_> = (0..5).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
        let batch_header =
            snarkvm_ledger_narwhal_batch_header::test_helpers::sample_batch_header_for_round_and_key_with_previous_certificate_ids(
                rng.random(),
                &committee[0],
                (0..10).map(|_| Field::rand(rng)).collect(),
                rng,
            );
        let batch_id = batch_header.batch_id();
        let endorse = |signers: &[PrivateKey<CurrentNetwork>], message: Field<CurrentNetwork>, rng: &mut TestRng| {
            signers.iter().map(|private_key| private_key.sign(&[message], rng).unwrap()).collect::<IndexSet<_>>()
        };

        // An honest endorsement set is accepted.
        assert!(BatchCertificate::from(batch_header.clone(), endorse(&committee[1..], batch_id, rng)).is_ok());

        // A signature over another message is rejected, wherever it sits in the set.
        for position in 1..committee.len() {
            let mut signatures = endorse(&committee[1..], batch_id, rng);
            let forged = committee[position].sign(&[Field::rand(rng)], rng).unwrap();
            signatures.replace_index(position - 1, forged).unwrap();
            assert!(BatchCertificate::from(batch_header.clone(), signatures).is_err());
        }

        // The author's own signature is rejected.
        assert!(BatchCertificate::from(batch_header.clone(), endorse(&committee, batch_id, rng)).is_err());

        // Two signatures from one signer are rejected.
        let mut signatures = endorse(&committee[1..], batch_id, rng);
        signatures.insert(committee[1].sign(&[batch_id], rng).unwrap());
        assert!(BatchCertificate::from(batch_header, signatures).is_err());
    }

    #[test]
    fn test_signers_excludes_the_author() {
        let rng = &mut TestRng::default();

        let certificate = test_helpers::sample_batch_certificate(rng);
        assert!(!certificate.signers().is_empty());
        // `from` rejects a certificate whose author signed it, so the author must never appear.
        assert!(!certificate.signers().contains(&certificate.author()));
    }

    #[test]
    fn test_signers_is_lazily_populated_after_deserialization() {
        let rng = &mut TestRng::default();

        let certificate = test_helpers::sample_batch_certificate(rng);
        let expected = certificate.signers().to_vec();

        // `read_le_unchecked` goes through `from_unchecked`, which leaves the cache empty, so
        // this exercises the lazy path rather than the one populated by `from`.
        let bytes = certificate.to_bytes_le().unwrap();
        let recovered = BatchCertificate::<CurrentNetwork>::read_le_unchecked(&bytes[..]).unwrap();
        assert!(recovered.signers.get().is_none(), "the cache should start out empty");

        assert_eq!(recovered.signers(), expected);
        // A second call must return the same cached value.
        assert_eq!(recovered.signers(), expected);
    }

    #[test]
    fn test_signers_survives_cloning() {
        let rng = &mut TestRng::default();

        let certificate = test_helpers::sample_batch_certificate(rng);
        let expected = certificate.signers().to_vec();

        // Cloning a populated certificate carries the cache over.
        assert_eq!(certificate.clone().signers(), expected);

        // Cloning an unpopulated one leaves it unpopulated, and it still resolves correctly.
        let bytes = certificate.to_bytes_le().unwrap();
        let unpopulated = BatchCertificate::<CurrentNetwork>::read_le_unchecked(&bytes[..]).unwrap();
        let cloned = unpopulated.clone();
        assert!(cloned.signers.get().is_none(), "cloning must not populate the cache");
        assert_eq!(cloned.signers(), expected);
    }
}

#[cfg(test)]
mod validator_tests {
    use super::*;
    use console::{
        account::{MlDsa65SigningKey, P521SigningKey, PrivateKey, ValidatorSigningContext, ValidatorSigningKey},
        network::TestnetV0,
    };

    type N = TestnetV0;

    fn signing_keys() -> Result<[ValidatorSigningKey<N>; 6]> {
        let p521 = |scalar| {
            let mut key = [0; 66];
            key[65] = scalar;
            Ok::<_, Error>(ValidatorSigningKey::P521(
                Box::new(P521SigningKey::from_slice(&key)?),
                console::account::KemBinding::ml_kem_768([13; 64]),
            ))
        };
        let ml_dsa = |seed| {
            ValidatorSigningKey::MlDsa65(
                Box::new(MlDsa65SigningKey::from_seed(&[seed; 32])),
                console::account::KemBinding::ml_kem_768([13; 64]),
            )
        };
        let legacy = |seed| PrivateKey::try_from(Field::from_u64(seed)).map(ValidatorSigningKey::Legacy);
        Ok([legacy(3)?, p521(4)?, ml_dsa(5), legacy(6)?, p521(7)?, ml_dsa(8)])
    }

    #[test]
    fn test_p521_high_s_containers() -> Result<()> {
        let rng = &mut TestRng::fixed(98);
        let [_, author, _, _, voter, _] = signing_keys()?;
        let genesis = Field::<N>::from_u64(11).into();
        let header = BatchHeader::new_with_signer(
            &author,
            genesis,
            1,
            193,
            Field::from_u64(17),
            IndexSet::new(),
            IndexSet::new(),
            rng,
        )?;
        let vote = header.sign_endorsement(&voter, genesis, rng)?;
        let original = BatchCertificate::from_with_signatures(header.clone(), genesis, [vote.clone()])?;
        let author_s = [
            1, 119, 251, 35, 97, 176, 190, 217, 202, 7, 27, 111, 58, 157, 21, 110, 168, 49, 93, 129, 73, 232, 166, 79,
            135, 139, 47, 60, 191, 123, 92, 158, 63, 134, 232, 98, 82, 189, 35, 218, 147, 72, 251, 110, 232, 165, 110,
            98, 114, 183, 145, 233, 136, 34, 201, 253, 77, 169, 48, 178, 156, 168, 66, 27, 33, 76,
        ];
        let voter_s = [
            1, 211, 9, 24, 188, 233, 182, 124, 153, 189, 220, 69, 216, 45, 40, 111, 76, 40, 129, 158, 85, 104, 226, 15,
            118, 183, 108, 3, 168, 119, 113, 189, 51, 161, 232, 127, 10, 167, 235, 133, 176, 118, 240, 153, 231, 168,
            13, 191, 163, 234, 65, 244, 124, 160, 121, 93, 251, 74, 208, 122, 135, 253, 170, 124, 137, 176,
        ];
        let mut bytes = header.to_bytes_le()?;
        let start = bytes.len() - author_s.len();
        bytes[start..].copy_from_slice(&author_s);
        let alternate = BatchHeader::<N>::from_bytes_le(&bytes)?;
        alternate.verify_author(genesis)?;
        assert_ne!(alternate.validator_signature(), header.validator_signature());
        assert_eq!(alternate.batch_id(), header.batch_id());

        let mut bytes = BatchCertificate::from_with_signatures(alternate, genesis, [vote])?.to_bytes_le()?;
        let start = bytes.len() - voter_s.len();
        bytes[start..].copy_from_slice(&voter_s);
        assert_ne!(original.to_bytes_le()?, bytes);
        for certificate in
            [BatchCertificate::<N>::from_bytes_le(&bytes)?, BatchCertificate::from_bytes_le_unchecked(&bytes)?]
        {
            certificate.verify_signatures(genesis)?;
            assert_eq!(certificate.id(), original.id());
            assert_eq!(certificate.to_bytes_le()?, bytes);
        }
        Ok(())
    }

    #[test]
    fn test_validator_certificate_signing_and_encoding() -> Result<()> {
        let rng = &mut TestRng::fixed(75);
        let keys = signing_keys()?;
        let genesis = Field::<N>::from_u64(11).into();
        let committee_id = Field::from_u64(17);
        for (author_index, author) in keys[..3].iter().enumerate() {
            let header = BatchHeader::new_with_signer(
                author,
                genesis,
                1,
                193,
                committee_id,
                IndexSet::new(),
                IndexSet::new(),
                rng,
            );
            let header = header?;
            assert_eq!(header.author_identity(), author.identity()?);
            assert_eq!(header.to_bytes_le()?[0], if author_index == 0 { 1 } else { 2 });
            if let ValidatorIdentity::Transparent(id) = author.identity()? {
                let mut expected = vec![2];
                genesis.write_le(&mut expected)?;
                header.batch_id().write_le(&mut expected)?;
                expected.push(1);
                expected.extend_from_slice(id.as_bytes());
                expected.extend_from_slice(&1u64.to_le_bytes());
                expected.extend_from_slice(&193i64.to_le_bytes());
                committee_id.write_le(&mut expected)?;
                expected.extend_from_slice(&[0; 6]);
                header.validator_signature().write_le(&mut expected)?;
                assert_eq!(header.to_bytes_le()?, expected);
            }
            let same_scheme = &keys[author_index + 3..=author_index + 3];
            let all_schemes = &keys[3..];
            for voters in [same_scheme, all_schemes] {
                let endorsements =
                    voters.iter().map(|key| header.sign_endorsement(key, genesis, rng)).collect::<Result<Vec<_>>>()?;
                let certificate =
                    BatchCertificate::from_with_signatures(header.clone(), genesis, endorsements.clone())?;
                let identities = voters.iter().map(ValidatorSigningKey::identity).collect::<Result<Vec<_>>>()?;
                let bytes = certificate.to_bytes_le()?;
                let version = if author_index == 0 && voters.len() == 1 { 1 } else { 2 };
                assert_eq!(bytes[0], version);
                if version == 1 {
                    let mut legacy = vec![1u8];
                    header.write_le(&mut legacy)?;
                    1u16.write_le(&mut legacy)?;
                    endorsements[0]
                        .as_legacy()
                        .ok_or_else(|| anyhow!("Expected Schnorr endorsement"))?
                        .write_le(&mut legacy)?;
                    assert_eq!(bytes, legacy);
                } else {
                    let mut expected = vec![2];
                    genesis.write_le(&mut expected)?;
                    header.write_le(&mut expected)?;
                    u16::try_from(voters.len())?.write_le(&mut expected)?;
                    for sig in &endorsements {
                        if let Some(schnorr) = sig.as_legacy() {
                            expected.push(0);
                            schnorr.write_le(&mut expected)?;
                        } else {
                            sig.write_le(&mut expected)?;
                        }
                    }
                    assert_eq!(bytes, expected);
                }
                let bincode = bincode::serialize(&certificate)?;
                let json = serde_json::to_string(&certificate)?;
                for decoded in [
                    BatchCertificate::from_bytes_le(&bytes)?,
                    BatchCertificate::from_bytes_le_unchecked(&bytes)?,
                    bincode::deserialize(&bincode)?,
                    serde_json::from_str(&json)?,
                ] {
                    assert_eq!(decoded.batch_header(), &header);
                    assert_eq!(decoded.signer_identities().collect::<Vec<_>>(), identities);
                    assert_eq!(decoded.to_bytes_le()?, bytes);
                    decoded.verify_signatures(genesis)?;
                    assert!(decoded.verified_author.get().is_some());
                    decoded.verify_signatures(genesis)?;
                    if version == 2 {
                        assert!(decoded.verify_signatures(Field::<N>::from_u64(12).into()).is_err());
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_validator_certificate_rejects_invalid_votes_and_wire_data() -> Result<()> {
        let rng = &mut TestRng::fixed(76);
        let [legacy, p521, ml_dsa, _, _, _] = signing_keys()?;
        let genesis = Field::<N>::from_u64(19).into();
        let other_genesis: <N as Network>::BlockHash = Field::<N>::from_u64(20).into();
        let committee_id = Field::from_u64(21);
        let round = 13;
        let parents = [Field::from_u64(22), Field::from_u64(23)].into_iter().collect();
        let transmissions = [
            TransmissionID::Transaction(Field::<N>::from_u64(24).into(), 100),
            TransmissionID::Transaction(Field::<N>::from_u64(25).into(), 101),
        ]
        .into_iter()
        .collect();
        let header =
            BatchHeader::new_with_signer(&p521, genesis, round, 28, committee_id, transmissions, parents, rng)?;
        let mut bytes = header.to_bytes_le()?;
        bytes[1..33].copy_from_slice(&other_genesis.to_bytes_le()?);
        assert!(BatchHeader::<N>::from_bytes_le(&bytes).is_err());
        let unchecked = BatchHeader::<N>::from_bytes_le_unchecked(&bytes)?;
        assert!(unchecked.verify_author(other_genesis).is_err());
        let vote = header.sign_endorsement(&ml_dsa, genesis, rng)?;
        let legacy_vote = header.sign_endorsement(&legacy, genesis, rng)?;
        let batch_id = header.batch_id();

        assert!(header.verify_endorsement(header.validator_signature(), genesis).is_err());
        assert!(header.verify_endorsement(&vote, other_genesis).is_err());
        let self_vote = header.sign_endorsement(&p521, genesis, rng)?;
        assert!(BatchCertificate::from_with_signatures(header.clone(), genesis, [self_vote]).is_err());
        assert!(BatchCertificate::from_with_signatures(header.clone(), genesis, [vote.clone(), vote.clone()]).is_err());
        let second_legacy_vote = header.sign_endorsement(&legacy, genesis, rng)?;
        assert_ne!(legacy_vote, second_legacy_vote);
        assert!(
            BatchCertificate::from_with_signatures(header.clone(), genesis, [
                legacy_vote.clone(),
                second_legacy_vote.clone()
            ])
            .is_err()
        );

        let wrong_contents =
            ml_dsa.sign(&ValidatorSigningContext::BatchEndorsement { batch_id: batch_id + Field::one() }, rng)?;
        assert!(header.verify_endorsement(&wrong_contents, genesis).is_err());

        let certificate = BatchCertificate::from_with_signatures(header, genesis, [legacy_vote, vote.clone()])?;
        assert!(certificate.verify_signatures(other_genesis).is_err());
        let bytes = certificate.to_bytes_le()?;
        assert!(bytes.ends_with(&vote.to_bytes_le()?));
        assert_eq!(BatchCertificate::<N>::from_bytes_le(&bytes)?.to_bytes_le()?, bytes);
        let estimate_width = vote.to_bytes_le()?.len();
        let mut wrong_scheme = bytes.clone();
        wrong_scheme[bytes.len() - estimate_width] = 2;
        let mut wrong_key = bytes.clone();
        wrong_key[bytes.len() - estimate_width + 1] ^= 1;
        let mut duplicate_signer = bytes.clone();
        duplicate_signer.truncate(bytes.len() - estimate_width);
        second_legacy_vote.write_le(&mut duplicate_signer)?;
        assert!(BatchCertificate::<N>::from_bytes_le(&wrong_key).is_err());
        let unchecked = BatchCertificate::<N>::from_bytes_le_unchecked(&wrong_key)?;
        assert!(unchecked.verify_signatures(genesis).is_err());
        assert_eq!(unchecked.signers().len(), 2);
        assert_eq!(unchecked.validator_signatures().len(), 2);
        let json = serde_json::to_value(&certificate)?;
        assert!(json["signatures"][0].as_str().is_some_and(|s| s.starts_with("sign1")));
        assert!(json["signatures"][1].as_str().is_some_and(|s| s.starts_with("signid1")));
        assert!(json["batch_header"]["signature"].is_string());
        for bad in [&wrong_scheme[..], &duplicate_signer[..], &bytes[..bytes.len() - 1]] {
            assert!(BatchCertificate::<N>::from_bytes_le(bad).is_err());
            assert!(BatchCertificate::<N>::from_bytes_le_unchecked(bad).is_err());
            assert!(bincode::deserialize::<BatchCertificate<N>>(&bincode::serialize(bad)?).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(BatchCertificate::<N>::from_bytes_le(&trailing).is_err());
        assert!(BatchCertificate::<N>::from_bytes_le_unchecked(&trailing).is_err());
        assert!(bincode::deserialize::<BatchCertificate<N>>(&bincode::serialize(&trailing)?).is_err());
        let mut json = serde_json::to_value(&certificate)?;
        json["signatures"][1] = json["signatures"][0].clone();
        assert!(serde_json::from_value::<BatchCertificate<N>>(json).is_err());
        Ok(())
    }
}
