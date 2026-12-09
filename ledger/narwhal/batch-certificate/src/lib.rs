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

use console::{account::Address, prelude::*, types::Field};
use snarkvm_ledger_narwhal_batch_header::BatchHeader;
use snarkvm_ledger_narwhal_transmission_id::TransmissionID;
use snarkvm_ledger_narwhal_validator_signature::{ValidatorKeyRegistry, ValidatorSignature};

use core::hash::{Hash, Hasher};
use indexmap::{IndexMap, IndexSet, map};

use rayon::prelude::*;

#[derive(Clone)]
pub struct BatchCertificate<N: Network> {
    /// The batch header.
    batch_header: BatchHeader<N>,
    /// The endorsements of the batch ID: each signer's address and signature.
    ///
    /// Keying the endorsements by signer allows one signature per signer. The author's signature is
    /// in the batch header, and the author is never a key here.
    signatures: IndexMap<Address<N>, ValidatorSignature>,
}

impl<N: Network> BatchCertificate<N> {
    /// The maximum number of signatures in a batch certificate.
    pub fn max_signatures() -> u16 {
        N::LATEST_MAX_CERTIFICATES()
    }
}

impl<N: Network> BatchCertificate<N> {
    /// Initializes a new batch certificate, verifying each endorsement against the validator key registry.
    pub fn from(batch_header: BatchHeader<N>, signatures: IndexMap<Address<N>, ValidatorSignature>) -> Result<Self> {
        // Ensure that the number of signatures is within bounds.
        ensure!(signatures.len() <= Self::max_signatures() as usize, "Invalid number of signatures");
        // Ensure that the author did not endorse its own batch.
        ensure!(!signatures.contains_key(&batch_header.author()), "The author's signature was included in the signers");

        // Verify each signature.
        let batch_id = batch_header.batch_id();
        let registry = ValidatorKeyRegistry::<N>::global();
        let entries = signatures.iter().collect::<Vec<_>>();
        cfg_iter!(entries).try_for_each(|(signer, signature)| {
            registry
                .verify_batch_id(signer, batch_id, signature)
                .map_err(|error| anyhow!("Invalid batch certificate signature: {error}"))
        })?;

        // Return the batch certificate.
        Self::from_unchecked(batch_header, signatures)
    }

    /// Initializes a new batch certificate.
    pub fn from_unchecked(
        batch_header: BatchHeader<N>,
        signatures: IndexMap<Address<N>, ValidatorSignature>,
    ) -> Result<Self> {
        // Ensure the signatures are not empty.
        ensure!(!signatures.is_empty(), "Batch certificate must contain signatures");
        // Return the batch certificate.
        Ok(Self { batch_header, signatures })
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
    pub const fn author(&self) -> Address<N> {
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

    /// Returns the endorsements of the batch ID: each signer's address and signature.
    ///
    /// Note that this does **not** include the certificate's author, whose signature is in the batch header.
    pub fn signatures(&self) -> map::Iter<'_, Address<N>, ValidatorSignature> {
        self.signatures.iter()
    }

    /// Returns the address of each endorsing signer, in the same order as `signatures`.
    ///
    /// Note that this does **not** include the certificate's author; use `author` for that.
    pub fn signers(&self) -> map::Keys<'_, Address<N>, ValidatorSignature> {
        self.signatures.keys()
    }
}

#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_helpers {
    use super::*;
    use console::{account::PrivateKey, network::MainnetV0, prelude::TestRng, types::Field};
    use snarkvm_ledger_narwhal_validator_signature::ValidatorSigningKey;

    use indexmap::{IndexMap, IndexSet};

    type CurrentNetwork = MainnetV0;

    /// Returns the address of `private_key` and its signature on `batch_id`, made with the validator
    /// signing key that `private_key` derives.
    pub fn endorse<N: Network, R: Rng + CryptoRng>(
        private_key: &PrivateKey<N>,
        batch_id: Field<N>,
        rng: &mut R,
    ) -> (Address<N>, ValidatorSignature) {
        let signature =
            ValidatorSigningKey::from_private_key(private_key).unwrap().sign_batch_id(batch_id, rng).unwrap();
        (Address::try_from(private_key).unwrap(), signature)
    }

    /// Returns the endorsements of `batch_id` by each of `signers`.
    pub fn endorse_all<N: Network, R: Rng + CryptoRng>(
        signers: &[PrivateKey<N>],
        batch_id: Field<N>,
        rng: &mut R,
    ) -> IndexMap<Address<N>, ValidatorSignature> {
        signers.iter().map(|private_key| endorse(private_key, batch_id, rng)).collect()
    }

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
        let signatures = endorse_all(signers, batch_header.batch_id(), rng);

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
    use crate::test_helpers::{endorse, endorse_all};
    use console::{account::PrivateKey, network::MainnetV0, prelude::TestRng, types::Field};
    use snarkvm_ledger_narwhal_validator_signature::ValidatorSigningKey;

    type CurrentNetwork = MainnetV0;

    /// Returns a committee of five, and a batch header by its first member.
    fn sample_header(rng: &mut TestRng) -> (Vec<PrivateKey<CurrentNetwork>>, BatchHeader<CurrentNetwork>) {
        let committee: Vec<_> = (0..5).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
        let batch_header =
            snarkvm_ledger_narwhal_batch_header::test_helpers::sample_batch_header_for_round_and_key_with_previous_certificate_ids(
                rng.random(),
                &committee[0],
                (0..10).map(|_| Field::rand(rng)).collect(),
                rng,
            );
        (committee, batch_header)
    }

    #[test]
    fn test_from_rejects_invalid_signatures() {
        let rng = &mut TestRng::default();
        let (committee, batch_header) = sample_header(rng);
        let batch_id = batch_header.batch_id();

        // An honest endorsement set is accepted.
        assert!(BatchCertificate::from(batch_header.clone(), endorse_all(&committee[1..], batch_id, rng)).is_ok());

        // A signature over another message is rejected, wherever it sits in the set.
        for position in 1..committee.len() {
            let mut signatures = endorse_all(&committee[1..], batch_id, rng);
            let (signer, forged) = endorse(&committee[position], Field::rand(rng), rng);
            signatures.insert(signer, forged);
            assert!(BatchCertificate::from(batch_header.clone(), signatures).is_err());
        }

        // A valid signature by one member, attributed to another member, is rejected.
        let mut signatures = endorse_all(&committee[1..], batch_id, rng);
        let (_, mislabelled) = endorse(&committee[2], batch_id, rng);
        signatures.insert(Address::try_from(&committee[1]).unwrap(), mislabelled);
        assert!(BatchCertificate::from(batch_header.clone(), signatures).is_err());

        // A flipped bit in one signature is rejected.
        let mut signatures = endorse_all(&committee[1..], batch_id, rng);
        let (signer, signature) = signatures.pop().unwrap();
        let mut bytes = signature.as_bytes().to_vec();
        bytes[100] ^= 1;
        signatures.insert(signer, ValidatorSignature::from_encoded(bytes).unwrap());
        assert!(BatchCertificate::from(batch_header.clone(), signatures).is_err());

        // A signer without a registered key is rejected, even though its signature is well formed.
        let mut signatures = endorse_all(&committee[1..], batch_id, rng);
        let outsider = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        let outsider_signature = ValidatorSigningKey::from_seed(rng.random()).sign_batch_id(batch_id, rng).unwrap();
        signatures.insert(outsider, outsider_signature);
        assert!(BatchCertificate::from(batch_header.clone(), signatures).is_err());

        // The author's own signature is rejected.
        assert!(BatchCertificate::from(batch_header, endorse_all(&committee, batch_id, rng)).is_err());
    }

    #[test]
    fn test_one_signature_per_signer() {
        let rng = &mut TestRng::default();
        let (committee, batch_header) = sample_header(rng);
        let batch_id = batch_header.batch_id();

        // Signing is randomized, so one signer gives two different valid signatures.
        let (signer, first) = endorse(&committee[1], batch_id, rng);
        let (_, second) = endorse(&committee[1], batch_id, rng);
        assert_ne!(first, second);

        // A second signature from the same signer replaces the first rather than adding a signer.
        let mut signatures = endorse_all(&committee[1..], batch_id, rng);
        let count = signatures.len();
        signatures.insert(signer, first);
        signatures.insert(signer, second.clone());
        assert_eq!(signatures.len(), count);
        let certificate = BatchCertificate::from(batch_header, signatures).unwrap();
        assert_eq!(certificate.signers().count(), committee.len() - 1);
        assert_eq!(certificate.signatures().find(|(address, _)| **address == signer).unwrap().1, &second);
    }

    #[test]
    fn test_signers_excludes_the_author() {
        let rng = &mut TestRng::default();

        let certificate = test_helpers::sample_batch_certificate(rng);
        assert!(certificate.signers().len() > 0);
        // `from` rejects a certificate whose author signed it, so the author must never appear.
        assert!(!certificate.signers().any(|signer| *signer == certificate.author()));
    }

    #[test]
    fn test_signers_match_signatures() {
        let rng = &mut TestRng::default();

        let certificate = test_helpers::sample_batch_certificate(rng);
        let bytes = certificate.to_bytes_le().unwrap();
        for recovered in [
            BatchCertificate::<CurrentNetwork>::read_le(&bytes[..]).unwrap(),
            BatchCertificate::<CurrentNetwork>::read_le_unchecked(&bytes[..]).unwrap(),
        ] {
            assert!(recovered.signers().eq(certificate.signers()));
            assert!(recovered.signatures().eq(certificate.signatures()));
            assert!(recovered.signers().eq(recovered.signatures().map(|(signer, _)| signer)));
        }
    }
}
