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

mod bytes;
pub(super) mod serialize;

use super::*;
use console::{
    account::{PrivateKey, ProoflessDomain, Signature},
    types::Address,
};

/// The version byte that starts the body of every proof-less transaction.
const BODY_VERSION: u8 = 1;
/// The fixed part of the minimum base fee, in microcredits.
pub(super) const OPERATION_COST: u64 = 1_000;
/// The kind byte of an Aleo account address. It precedes the signer in the body and every address in
/// the payload of a built-in transaction, and it is the tag of the authorization.
/// Kinds `1` and `2` are reserved for addresses that are not Aleo accounts.
pub(super) const LEGACY_SIGNER_KIND: u8 = 0;
/// The byte size of an account signature: two scalars and a compute key.
pub(super) const LEGACY_SIGNATURE_SIZE: usize = 128;
/// The byte size of the authorization envelope: the kind byte, the address and the signature.
pub(super) const LEGACY_AUTHORIZATION_SIZE: usize = 1 + 32 + LEGACY_SIGNATURE_SIZE;
/// The byte size of the start of a transaction: the version byte, the variant byte and the 32-byte
/// transaction ID.
const TRANSACTION_PREFIX_SIZE: usize = 34;

/// The fields that the body of every proof-less transaction holds beside its payload.
///
/// A proof-less transaction is a signed intent: an account signature authorizes it in place of a
/// proof. Its body is this header and a payload, and its ID commits to the body alone. A proof-less
/// execution is the proof-less transaction whose payload is a call of a program function.
///
/// The header gives every proof-less transaction one replay rule (the chain, a known state root, an
/// expiry height and a salt) and one fee rule. A transaction variant supplies its payload, its
/// signature domain (a `ProoflessDomain`) and its intent domain (see `intent_field`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentHeader<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: Address<N>,
}

impl<N: Network> IntentHeader<N> {
    /// Initializes a header for this network, with a base fee of zero.
    pub fn new(
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        priority_fee: u64,
        salt: [u8; 32],
        signer: Address<N>,
    ) -> Self {
        Self { network: N::ID, genesis, state_root, expires_at, base_fee: 0, priority_fee, salt, signer }
    }

    /// Returns the checked sum of the base and priority fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        let amount = self
            .base_fee
            .checked_add(self.priority_fee)
            .ok_or_else(|| anyhow!("Proof-less transaction fee overflow"))?;
        ensure!(amount <= N::MAX_FEE, "Proof-less transaction fee exceeds the maximum limit");
        Ok(amount)
    }

    /// Checks the fields that do not depend on ledger state: the network, the nonzero expiry height
    /// and the fee sum.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.network == N::ID, "Proof-less transaction network ID mismatch");
        ensure!(self.expires_at != 0, "Proof-less transaction expiry height is zero");
        self.total_fee()?;
        Ok(())
    }
}

/// Returns the minimum base fee of a proof-less transaction whose body is `body_size` bytes:
/// `OPERATION_COST`, plus the storage charge of the wire encoding of the transaction under the execution
/// storage schedule, plus `compute_charge`, the compute charge of the payload.
///
/// The base fee has a fixed size in the body, so `body_size` does not depend on it.
pub(super) fn intent_minimum_base_fee<N: Network>(body_size: usize, compute_charge: u64) -> Result<u64> {
    let size = u64::try_from(TRANSACTION_PREFIX_SIZE + body_size + LEGACY_AUTHORIZATION_SIZE)?;
    let storage_cost = if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
        size
    } else {
        size.checked_mul(size).ok_or_else(|| anyhow!("Proof-less transaction storage charge overflow"))?
            / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
    };
    OPERATION_COST
        .checked_add(storage_cost)
        .and_then(|fee| fee.checked_add(compute_charge))
        .ok_or_else(|| anyhow!("Proof-less transaction minimum base fee overflow"))
}

/// Returns the commitment to the unsigned intent whose body bytes are `body`. The only leaf of the
/// transaction stores it, so it fixes the transaction ID. `intent_domain` prefixes the body; each
/// transaction variant has its own, so a body of one variant gives no ID of another.
pub(super) fn intent_field<N: Network>(intent_domain: &[u8], body: &[u8]) -> Result<Field<N>> {
    N::hash_bhp1024(&to_bits_le![intent_domain, body])
}

/// The authorization of a proof-less transaction. Only Aleo account signatures exist today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum IntentAuthorization<N: Network> {
    /// A signature of the signer over `Signature::proofless_message` of the body bytes, under the
    /// signature domain of the transaction variant.
    Legacy(Signature<N>),
}

impl<N: Network> IntentAuthorization<N> {
    /// Signs the body bytes `body` under `domain` with the Aleo account key of `signer`. The signature
    /// is over `Signature::proofless_message`, which starts with a domain field that no message of
    /// `Signature::sign`, `sign_bytes` or `sign_bits` starts with.
    pub(super) fn sign_legacy<R: Rng + CryptoRng>(
        domain: ProoflessDomain,
        signer: &Address<N>,
        body: &[u8],
        key: &PrivateKey<N>,
        rng: &mut R,
    ) -> Result<Self> {
        ensure!(*signer == Address::try_from(key)?, "Legacy key does not match the signer");
        Ok(Self::Legacy(Signature::sign_proofless(key, domain, body, rng)?))
    }

    /// Verifies the authorization of the body bytes `body` by `signer`, under `domain`.
    pub(super) fn verify(&self, domain: ProoflessDomain, signer: &Address<N>, body: &[u8]) -> Result<()> {
        match self {
            Self::Legacy(signature) => {
                let message = Signature::proofless_message(domain, body)?;
                ensure!(signature.verify(signer, &message), "Invalid legacy proof-less transaction signature");
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::network::MainnetV0;

    type CurrentNetwork = MainnetV0;

    /// Returns a random header whose signer is the address of `key`.
    fn sample_header(key: &PrivateKey<CurrentNetwork>, rng: &mut TestRng) -> IntentHeader<CurrentNetwork> {
        let mut header = IntentHeader::new(
            Field::<CurrentNetwork>::rand(rng).into(),
            Field::<CurrentNetwork>::rand(rng).into(),
            rng.random_range(1..u32::MAX),
            rng.random_range(0..1_000_000),
            rng.random(),
            Address::try_from(key).unwrap(),
        );
        header.base_fee = rng.random_range(0..1_000_000);
        header
    }

    #[test]
    fn test_body_round_trip_with_any_payload() {
        let rng = &mut TestRng::default();
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let header = sample_header(&key, rng);
        header.validate().unwrap();

        // The payload follows the version byte, the network ID and the genesis hash, whatever its type.
        for payload in [u64::MIN, 12, u64::MAX] {
            let mut body = Vec::new();
            header.write_body(&payload, &mut body).unwrap();
            assert_eq!(body.len(), 35 + 8 + 117);
            assert_eq!(body[0], BODY_VERSION);
            assert_eq!(body[35..43], payload.to_le_bytes());

            let (decoded, decoded_payload) = IntentHeader::<CurrentNetwork>::read_body::<u64, _>(&body[..]).unwrap();
            assert_eq!((decoded, decoded_payload), (header, payload));

            // Another version byte or signer kind has no encoding.
            let signer_kind = body.len() - 33;
            for (offset, byte) in [(0, 0), (0, 2), (signer_kind, 1), (signer_kind, 2)] {
                let mut changed = body.clone();
                changed[offset] = byte;
                assert!(IntentHeader::<CurrentNetwork>::read_body::<u64, _>(&changed[..]).is_err());
            }
        }
    }

    #[test]
    fn test_intent_field_depends_on_the_intent_domain() {
        let rng = &mut TestRng::default();
        let body: Vec<u8> = (0..100).map(|_| rng.random()).collect();
        let field = intent_field::<CurrentNetwork>(b"aleo/proofless/intent/v1", &body).unwrap();
        assert_eq!(field, intent_field::<CurrentNetwork>(b"aleo/proofless/intent/v1", &body).unwrap());
        assert_ne!(field, intent_field::<CurrentNetwork>(b"aleo/builtin/intent/v1", &body).unwrap());
    }

    #[test]
    fn test_authorization_is_bound_to_the_domain_the_signer_and_the_body() {
        let rng = &mut TestRng::default();
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let signer = Address::try_from(&key).unwrap();
        let other = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
        let body: Vec<u8> = (0..100).map(|_| rng.random()).collect();

        for (domain, other_domain) in [
            (ProoflessDomain::Execution, ProoflessDomain::Builtin),
            (ProoflessDomain::Builtin, ProoflessDomain::Execution),
        ] {
            let authorization = IntentAuthorization::sign_legacy(domain, &signer, &body, &key, rng).unwrap();
            authorization.verify(domain, &signer, &body).unwrap();
            assert!(authorization.verify(other_domain, &signer, &body).is_err());
            assert!(authorization.verify(domain, &other, &body).is_err());
            assert!(authorization.verify(domain, &signer, &body[1..]).is_err());
            // A key signs only for its own address.
            assert!(IntentAuthorization::sign_legacy(domain, &other, &body, &key, rng).is_err());

            // The authorization holds the signer, and a read refuses another signer.
            let mut bytes = Vec::new();
            authorization.write_le(&signer, &mut bytes).unwrap();
            assert_eq!(bytes.len(), LEGACY_AUTHORIZATION_SIZE);
            assert_eq!(IntentAuthorization::read_le(&signer, &bytes[..]).unwrap(), authorization);
            assert!(IntentAuthorization::read_le(&other, &bytes[..]).is_err());
        }
    }

    #[test]
    fn test_minimum_base_fee_is_the_operation_cost_the_size_and_the_compute_charge() {
        // The transaction holds 34 bytes before the body and 161 bytes of authorization after it.
        assert_eq!(intent_minimum_base_fee::<CurrentNetwork>(0, 0).unwrap(), 1_000 + 34 + 161);
        assert_eq!(intent_minimum_base_fee::<CurrentNetwork>(230, 1_305).unwrap(), 1_000 + 425 + 1_305);
        assert!(intent_minimum_base_fee::<CurrentNetwork>(230, u64::MAX).is_err());
    }
}
