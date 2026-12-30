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
    account::{
        AccountSignature,
        IdentitySignature,
        IdentitySigningKey,
        IntentDomain,
        MlDsa65SigningKey,
        P521SigningKey,
        PrivateKey,
        ReceiveHash,
        ShortIdentity,
        Signature,
    },
    program::{Identifier, Literal, Plaintext, ProgramID},
    types::{Address, Boolean, U8, U64},
};

/// The version byte that starts the body of every signed transaction.
const BODY_VERSION: u8 = 1;
/// The fixed part of the minimum base fee, in microcredits.
pub(super) const OPERATION_COST: u64 = 1_000;
/// The byte size of an account signature: two scalars and a compute key.
pub(super) const LEGACY_SIGNATURE_SIZE: usize = 128;
/// The byte size of the authorization envelope: the kind byte, the address and the signature.
pub(super) const LEGACY_AUTHORIZATION_SIZE: usize = 1 + 32 + LEGACY_SIGNATURE_SIZE;
/// The byte size of the start of a transaction: the version byte, the variant byte and the 32-byte
/// transaction ID.
const TRANSACTION_PREFIX_SIZE: usize = 34;

/// The fields that the body of every signed transaction holds beside its payload.
///
/// A signed transaction is a signed intent: an account signature authorizes it in place of a
/// proof. Its body is this header and a payload, and its ID commits to the body alone. A signed
/// execution is the signed transaction whose payload is a call of a program function.
///
/// The header gives every signed transaction one replay rule (the chain, a known state root, an
/// expiry height and a salt) and one fee rule. A transaction variant supplies its payload, its
/// signature domain (a `IntentDomain`) and its intent domain (see `intent_field`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentHeader<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: Identity<N>,
}

impl<N: Network> IntentHeader<N> {
    /// Initializes a header for this network, with a base fee of zero.
    pub fn new(
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        priority_fee: u64,
        salt: [u8; 32],
        signer: impl Into<Identity<N>>,
    ) -> Self {
        Self { network: N::ID, genesis, state_root, expires_at, base_fee: 0, priority_fee, salt, signer: signer.into() }
    }

    /// Returns the checked sum of the base and priority fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        let amount =
            self.base_fee.checked_add(self.priority_fee).ok_or_else(|| anyhow!("Signed transaction fee overflow"))?;
        ensure!(amount <= N::MAX_FEE, "Signed transaction fee exceeds the maximum limit");
        Ok(amount)
    }

    /// Checks the fields that do not depend on ledger state: the network, the nonzero expiry height
    /// and the fee sum.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.network == N::ID, "Signed transaction network ID mismatch");
        ensure!(self.expires_at != 0, "Signed transaction expiry height is zero");
        self.total_fee()?;
        Ok(())
    }
}

fn intent_storage_cost<N: Network>(body_size: usize, scheme: BuiltinScheme) -> Result<u64> {
    let size = u64::try_from(TRANSACTION_PREFIX_SIZE + body_size + scheme.authorization_size())?;
    let storage_cost = if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
        size
    } else {
        size.checked_mul(size).ok_or_else(|| anyhow!("Signed transaction storage charge overflow"))?
            / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
    };
    Ok(storage_cost)
}

/// Returns the minimum base fee of a signed transaction whose body is `body_size` bytes:
/// `OPERATION_COST`, plus the storage charge of the wire encoding of the transaction under the execution
/// storage schedule, plus `compute_charge`, the compute charge of the payload.
///
/// The base fee has a fixed size in the body, so `body_size` does not depend on it.
pub(super) fn intent_minimum_base_fee<N: Network>(
    body_size: usize,
    compute_charge: u64,
    scheme: BuiltinScheme,
) -> Result<u64> {
    let storage_cost = intent_storage_cost::<N>(body_size, scheme)?;
    OPERATION_COST
        .checked_add(storage_cost)
        .and_then(|fee| fee.checked_add(compute_charge))
        .ok_or_else(|| anyhow!("Signed transaction minimum base fee overflow"))
}

/// Returns the commitment to the unsigned intent whose body bytes are `body`. The only leaf of the
/// transaction stores it, so it fixes the transaction ID. `intent_domain` prefixes the body; each
/// transaction variant has its own, so a body of one variant gives no ID of another.
pub(super) fn intent_field<N: Network>(intent_domain: &[u8], body: &[u8]) -> Result<Field<N>> {
    N::hash_bhp1024(&to_bits_le![intent_domain, body])
}

/// The signer is repeated before the signature on the intent wire. Its kind selects
/// the signature format. An old signature has no additional scheme byte here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct IntentAuthorization<N: Network>(AccountSignature<N>);

impl<N: Network> IntentAuthorization<N> {
    /// The freeze vote includes a duration, which makes it the largest vote.
    fn check_body_size(domain: IntentDomain, signer: &Identity<N>, body: &[u8]) -> Result<()> {
        if domain == IntentDomain::Builtin {
            const HASH_BYTES: usize = 32;
            const SALT_BYTES: usize = 32;
            const HEADER_BYTES: usize = size_of::<u8>()
                + size_of::<u16>()
                + 2 * HASH_BYTES
                + SALT_BYTES
                + size_of::<u32>()
                + 2 * size_of::<u64>();
            const KIND_BYTES: usize = size_of::<u8>();
            const FREEZE_VOTE_BYTES: usize =
                size_of::<u16>() + 2 * size_of::<u8>() + 2 * size_of::<u32>() + size_of::<u64>();
            const ACTION_AND_COUNT_BYTES: usize = 2 * size_of::<u8>();
            const ENTRY_BYTES: usize = KIND_BYTES + ShortIdentity::SIZE_IN_BYTES + IdentitySignature::ML_DSA_SIZE;
            let signer_bytes = KIND_BYTES
                + match signer {
                    Identity::Old(_) => Address::<N>::size_in_bytes(),
                    Identity::New(_) => ShortIdentity::SIZE_IN_BYTES,
                };
            let max = HEADER_BYTES
                + signer_bytes
                + ACTION_AND_COUNT_BYTES
                + FREEZE_VOTE_BYTES
                + MAX_PROTOCOL_VOTE_ENTRIES * ENTRY_BYTES;
            ensure!(body.len() <= max, "Built-in body exceeds maximum size");
        }
        Ok(())
    }

    /// Signs the body bytes `body` under `domain` with the Aleo account key of `signer`. The signature
    /// is over `Signature::intent_message`, which starts with a domain field that no message of
    /// `Signature::sign`, `sign_bytes` or `sign_bits` starts with.
    pub(super) fn sign_legacy<R: Rng + CryptoRng>(
        domain: IntentDomain,
        signer: &Identity<N>,
        body: &[u8],
        key: &PrivateKey<N>,
        rng: &mut R,
    ) -> Result<Self> {
        Self::check_body_size(domain, signer, body)?;
        ensure!(*signer == Identity::Old(Address::try_from(key)?), "Legacy key does not match the signer");
        Ok(Self(AccountSignature::Old(Signature::sign_intent(key, domain, body, rng)?)))
    }

    /// Verifies the authorization of the body bytes `body` by `signer`, under `domain`.
    pub(super) fn verify(&self, domain: IntentDomain, signer: &Identity<N>, body: &[u8]) -> Result<()> {
        Self::check_body_size(domain, signer, body)?;
        match (&self.0, signer) {
            (AccountSignature::Old(signature), Identity::Old(address)) => {
                let valid = match domain {
                    IntentDomain::Builtin => signature.verify_builtin(address, body)?,
                    IntentDomain::Execution => signature.verify(address, &Signature::intent_message(domain, body)?),
                };
                ensure!(valid, "Invalid legacy signed transaction signature");
                Ok(())
            }
            (AccountSignature::New(signature), Identity::New(address)) => match domain {
                IntentDomain::Builtin => signature.verify_builtin(*address, body),
                IntentDomain::Execution => signature.verify_execution(*address, body),
            },
            _ => bail!("Authorization kind does not match the signer"),
        }
    }

    pub(super) fn scheme(&self) -> BuiltinScheme {
        match &self.0 {
            AccountSignature::Old(_) => BuiltinScheme::Legacy,
            AccountSignature::New(s) if s.is_ml_dsa_65() => BuiltinScheme::MlDsa65,
            AccountSignature::New(_) => BuiltinScheme::P521,
        }
    }
}

/// The authorization scheme is revealed by the signature, independently of the identity version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinScheme {
    Legacy,
    MlDsa65,
    P521,
}

impl BuiltinScheme {
    fn authorization_size(self) -> usize {
        match self {
            Self::Legacy => LEGACY_AUTHORIZATION_SIZE,
            Self::MlDsa65 => 1 + ShortIdentity::SIZE_IN_BYTES + IdentitySignature::ML_DSA_SIZE,
            Self::P521 => 1 + ShortIdentity::SIZE_IN_BYTES + IdentitySignature::P521_SIZE,
        }
    }
}

/// The payload of a signed intent determines both its transaction variant and signing domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentAction<N: Network> {
    ProtocolVote(Box<ProtocolVote<N>>),
    Call(SignedCall<N>),
}

impl<N: Network> IntentAction<N> {
    fn credits(function: SignedFunction, inputs: Vec<Plaintext<N>>) -> Self {
        let function_name =
            Identifier::from_str(function.name()).expect("The six credits function names are valid identifiers");
        Self::Call(SignedCall { program_id: ProgramID::credits(), edition: 0, function_name, inputs })
    }

    pub fn transfer_public(recipient: Identity<N>, amount: u64) -> Self {
        Self::credits(SignedFunction::TransferPublic, vec![
            Plaintext::from(recipient),
            Plaintext::from(Literal::U64(U64::new(amount))),
        ])
    }

    pub fn bond_validator(withdrawal: Identity<N>, amount: u64, commission: u8) -> Self {
        Self::credits(SignedFunction::BondValidator, vec![
            Plaintext::from(withdrawal),
            Plaintext::from(Literal::U64(U64::new(amount))),
            Plaintext::from(Literal::U8(U8::new(commission))),
        ])
    }

    pub fn bond_public(validator: Identity<N>, withdrawal: Identity<N>, amount: u64) -> Self {
        Self::credits(SignedFunction::BondPublic, vec![
            Plaintext::from(validator),
            Plaintext::from(withdrawal),
            Plaintext::from(Literal::U64(U64::new(amount))),
        ])
    }

    pub fn unbond_public(staker: Identity<N>, amount: u64) -> Self {
        Self::credits(SignedFunction::UnbondPublic, vec![
            Plaintext::from(staker),
            Plaintext::from(Literal::U64(U64::new(amount))),
        ])
    }

    pub fn claim_unbond_public(staker: Identity<N>) -> Self {
        Self::credits(SignedFunction::ClaimUnbondPublic, vec![Plaintext::from(staker)])
    }

    pub fn set_validator_state(is_open: bool) -> Self {
        Self::credits(SignedFunction::SetValidatorState, vec![Plaintext::from(Literal::Boolean(Boolean::new(is_open)))])
    }
}

/// The canonical unsigned intent for a signed transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentBody<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: Identity<N>,
    pub action: IntentAction<N>,
}

impl<N: Network> IntentBody<N> {
    /// Quotes the higher fee across both signature schemes when only the short identity is known.
    pub fn minimum_base_fee(&self) -> Result<u64> {
        match self.signer {
            Identity::Old(_) => self.minimum_base_fee_for(BuiltinScheme::Legacy),
            Identity::New(_) => Ok(self
                .minimum_base_fee_for(BuiltinScheme::P521)?
                .max(self.minimum_base_fee_for(BuiltinScheme::MlDsa65)?)),
        }
    }

    /// Returns the storage charge for the transaction with this authorization.
    pub fn storage_cost(&self, scheme: BuiltinScheme) -> Result<u64> {
        intent_storage_cost::<N>(self.to_bytes_le()?.len(), scheme)
    }

    /// Quotes the exact minimum at the latest consensus version for the authorization the wallet will attach.
    pub fn minimum_base_fee_for(&self, scheme: BuiltinScheme) -> Result<u64> {
        self.minimum_base_fee_at(scheme, ConsensusVersion::latest())
    }

    /// Quotes the exact minimum in a block at `consensus_version` for the authorization the wallet will attach.
    pub fn minimum_base_fee_at(&self, scheme: BuiltinScheme, consensus_version: ConsensusVersion) -> Result<u64> {
        ensure!(
            matches!(self.signer, Identity::Old(_)) == (scheme == BuiltinScheme::Legacy),
            "Signer and signature scheme disagree"
        );
        intent_minimum_base_fee::<N>(self.to_bytes_le()?.len(), self.finalize_cost_at(consensus_version)?, scheme)
    }

    pub(super) fn header(&self) -> IntentHeader<N> {
        IntentHeader {
            network: self.network,
            genesis: self.genesis,
            state_root: self.state_root,
            expires_at: self.expires_at,
            base_fee: self.base_fee,
            priority_fee: self.priority_fee,
            salt: self.salt,
            signer: self.signer,
        }
    }

    /// Returns the compute charge at the latest consensus version.
    pub fn finalize_cost(&self) -> Result<u64> {
        self.finalize_cost_at(ConsensusVersion::latest())
    }

    /// Returns the compute charge in a block at `consensus_version`.
    pub fn finalize_cost_at(&self, consensus_version: ConsensusVersion) -> Result<u64> {
        match &self.action {
            IntentAction::Call(call) => Ok(call.function()?.compute_charge_at(consensus_version)),
            IntentAction::ProtocolVote(vote) => {
                vote.check_entries()?;
                Ok(vote.compute_charge())
            }
        }
    }

    /// Returns `true` if the signer, an input of the call or a voter is a short identity.
    pub fn contains_identity(&self) -> bool {
        matches!(self.signer, Identity::New(_))
            || match &self.action {
                IntentAction::Call(call) => call.inputs.iter().any(Plaintext::contains_identity),
                IntentAction::ProtocolVote(vote) => {
                    vote.entries.iter().any(|(voter, _)| matches!(voter, Identity::New(_)))
                }
            }
    }

    pub fn total_fee(&self) -> Result<u64> {
        self.header().total_fee()
    }

    /// Returns the commitment to the unsigned intent stored in the transaction leaf.
    pub fn intent_field(&self) -> Result<Field<N>> {
        let domain: &[u8] = match self.domain() {
            IntentDomain::Builtin => b"aleo/builtin/intent/v1",
            IntentDomain::Execution => b"aleo/signed_execution/intent/v1",
        };
        N::hash_bhp1024(&to_bits_le![domain, self.to_bytes_le()?])
    }

    pub const fn domain(&self) -> IntentDomain {
        match self.action {
            IntentAction::ProtocolVote(_) => IntentDomain::Builtin,
            IntentAction::Call(_) => IntentDomain::Execution,
        }
    }

    pub fn function_name(&self) -> Result<&'static str> {
        match &self.action {
            IntentAction::ProtocolVote(vote) => {
                vote.check_entries()?;
                Ok("protocol_vote")
            }
            IntentAction::Call(call) => Ok(call.function()?.name()),
        }
    }

    fn validate(&self) -> Result<()> {
        self.function_name()?;
        self.header().validate()
    }
}

/// A signed transaction with authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIntent<N: Network> {
    pub body: IntentBody<N>,
    pub(super) authorization: IntentAuthorization<N>,
}

impl<N: Network> SignedIntent<N> {
    /// Signs a public call from a legacy Aleo account.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: IntentBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        let authorization =
            IntentAuthorization::sign_legacy(body.domain(), &body.signer, &body.to_bytes_le()?, key, rng)?;
        Ok(Self { body, authorization })
    }

    /// Signs a public call from a P-521 short identity.
    pub fn sign_p521(body: IntentBody<N>, key: &P521SigningKey) -> Result<Self> {
        Self::sign_p521_with_binding(body, key, ReceiveHash::ZERO_TAG)
    }

    /// Signs for the identity selected by the key and receiving commitment.
    pub fn sign_p521_with_binding(body: IntentBody<N>, key: &P521SigningKey, binding: ReceiveHash) -> Result<Self> {
        Self::sign_identity(body, IdentitySigningKey::P521(key), binding)
    }

    pub fn sign_ml_dsa_65(body: IntentBody<N>, key: &MlDsa65SigningKey) -> Result<Self> {
        Self::sign_ml_dsa_65_with_binding(body, key, ReceiveHash::ZERO_TAG)
    }

    /// Signs for the identity selected by the key and receiving commitment.
    pub fn sign_ml_dsa_65_with_binding(
        body: IntentBody<N>,
        key: &MlDsa65SigningKey,
        binding: ReceiveHash,
    ) -> Result<Self> {
        Self::sign_identity(body, IdentitySigningKey::MlDsa65(key), binding)
    }

    /// The wallet needs only the public KEM commitment when signing.
    pub fn sign_identity(body: IntentBody<N>, key: IdentitySigningKey<'_>, kem: ReceiveHash) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == Identity::New(ShortIdentity::from_signer(key, kem)), "Key does not match signer");
        let bytes = body.to_bytes_le()?;
        IntentAuthorization::check_body_size(body.domain(), &body.signer, &bytes)?;
        let signature = match body.domain() {
            IntentDomain::Builtin => IdentitySignature::sign_builtin(key, kem, &bytes)?,
            IntentDomain::Execution => IdentitySignature::sign_execution(key, kem, &bytes)?,
        };
        Ok(Self { body, authorization: IntentAuthorization(AccountSignature::New(signature)) })
    }

    pub fn scheme(&self) -> BuiltinScheme {
        self.authorization.scheme()
    }

    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        self.authorization.verify(self.body.domain(), &self.body.signer, &self.body.to_bytes_le()?)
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
        let field = intent_field::<CurrentNetwork>(b"aleo/signed_execution/intent/v1", &body).unwrap();
        assert_eq!(field, intent_field::<CurrentNetwork>(b"aleo/signed_execution/intent/v1", &body).unwrap());
        assert_ne!(field, intent_field::<CurrentNetwork>(b"aleo/builtin/intent/v1", &body).unwrap());
    }

    #[test]
    fn test_signer_kind_is_the_only_authorization_tag() -> Result<()> {
        let key = MlDsa65SigningKey::from_seed(&[42; 32]);
        let sig = IdentitySignature::sign_builtin(IdentitySigningKey::MlDsa65(&key), ReceiveHash::ZERO_TAG, b"vote")?;
        let signer = Identity::<CurrentNetwork>::New(sig.identity());
        let expected = [&[1][..], sig.identity().as_bytes(), sig.as_bytes()].concat();
        let authorization = IntentAuthorization(AccountSignature::New(sig));
        let mut wire = Vec::new();
        authorization.write_le(&signer, &mut wire)?;
        assert_eq!(wire, expected);
        assert_eq!(IntentAuthorization::read_le(&signer, &wire[..])?, authorization);
        let other = Identity::<CurrentNetwork>::New(ShortIdentity::from_spend(&[3; 64], ReceiveHash::ZERO_TAG));
        assert!(IntentAuthorization::read_le(&other, &wire[..]).is_err());
        let old = Identity::<CurrentNetwork>::Old(Address::rand(&mut TestRng::fixed(48)));
        assert!(authorization.write_le(&old, Vec::new()).is_err());
        assert!(IntentAuthorization::read_le(&old, &wire[..]).is_err());
        for kind in [2, 255] {
            wire[0] = kind;
            assert!(IntentAuthorization::read_le(&signer, &wire[..]).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_builtin_body_bounds() -> Result<()> {
        let rng = &mut TestRng::default();
        let signer = Identity::<CurrentNetwork>::Old(Address::rand(rng));
        let new = Identity::New(ShortIdentity::from_spend(&[1; 64], ReceiveHash::ZERO_TAG));
        for (signer, max) in [(signer, 345_262), (new, 345_295)] {
            let bytes = vec![0; max + 1];
            IntentAuthorization::check_body_size(IntentDomain::Builtin, &signer, &bytes[..max])?;
            assert!(IntentAuthorization::check_body_size(IntentDomain::Builtin, &signer, &bytes).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_authorization_is_bound_to_the_domain_the_signer_and_the_body() {
        let rng = &mut TestRng::default();
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let signer = Identity::Old(Address::try_from(&key).unwrap());
        let other = Identity::Old(Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap());
        let body: Vec<u8> = (0..100).map(|_| rng.random()).collect();

        for (domain, other_domain) in
            [(IntentDomain::Execution, IntentDomain::Builtin), (IntentDomain::Builtin, IntentDomain::Execution)]
        {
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
        assert_eq!(intent_minimum_base_fee::<CurrentNetwork>(0, 0, BuiltinScheme::Legacy).unwrap(), 1_000 + 34 + 161);
        assert_eq!(
            intent_minimum_base_fee::<CurrentNetwork>(230, 1_305, BuiltinScheme::Legacy).unwrap(),
            1_000 + 425 + 1_305
        );
        assert!(intent_minimum_base_fee::<CurrentNetwork>(230, u64::MAX, BuiltinScheme::Legacy).is_err());
    }
}
