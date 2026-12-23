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

/// The consensus version from which a block may contain proof-less executions.
pub const PROOFLESS_EXECUTION_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

/// The version byte that starts every proof-less execution body.
const CALL_VERSION: u8 = 1;
/// The domain that prefixes the body bytes in the transaction leaf.
const INTENT_DOMAIN: &[u8] = b"aleo/proofless/intent/v1";
/// The fixed part of the minimum base fee, in microcredits.
const OPERATION_COST: u64 = 1_000;
/// The compute charge of `bond_validator`, in microcredits. See `ProoflessCall::compute_charge`.
const BOND_VALIDATOR_COMPUTE_CHARGE: u64 = 4_702;
/// The compute charge of `bond_public`, in microcredits.
const BOND_PUBLIC_COMPUTE_CHARGE: u64 = 4_102;
/// The compute charge of `unbond_public`, in microcredits.
const UNBOND_PUBLIC_COMPUTE_CHARGE: u64 = 9_397;
/// The compute charge of `claim_unbond_public`, in microcredits.
const CLAIM_UNBOND_PUBLIC_COMPUTE_CHARGE: u64 = 1_735;
/// The compute charge of `set_validator_state`, in microcredits.
const SET_VALIDATOR_STATE_COMPUTE_CHARGE: u64 = 714;
/// The compute charge of `transfer_public`, in microcredits.
const TRANSFER_PUBLIC_COMPUTE_CHARGE: u64 = 1_305;
/// The kind byte of an Aleo account address. It precedes the signer and every address argument in
/// the body, and it is the tag of the authorization.
/// Kinds `1` and `2` are reserved for addresses that are not Aleo accounts.
const LEGACY_SIGNER_KIND: u8 = 0;
/// The byte size of an account signature: two scalars and a compute key.
const LEGACY_SIGNATURE_SIZE: usize = 128;
/// The byte size of the authorization envelope: the kind byte, the address and the signature.
const LEGACY_AUTHORIZATION_SIZE: usize = 1 + 32 + LEGACY_SIGNATURE_SIZE;
/// The function tag of `bond_validator`. Tags `0..=2` are reserved.
const BOND_VALIDATOR_TAG: u8 = 3;
/// The function tag of `bond_public`.
const BOND_PUBLIC_TAG: u8 = 4;
/// The function tag of `unbond_public`.
const UNBOND_PUBLIC_TAG: u8 = 5;
/// The function tag of `claim_unbond_public`.
const CLAIM_UNBOND_PUBLIC_TAG: u8 = 6;
/// The function tag of `set_validator_state`.
const SET_VALIDATOR_STATE_TAG: u8 = 7;
/// The function tag of `transfer_public`. Tags `8..=10` and `12` are reserved.
const TRANSFER_PUBLIC_TAG: u8 = 11;
/// The least amount, in microcredits, that the bodies of `credits.aleo/bond_validator` and
/// `credits.aleo/bond_public` accept.
const MIN_BOND_AMOUNT: u64 = 1_000_000;
/// The greatest commission, in percent, that the body of `credits.aleo/bond_validator` accepts.
const MAX_COMMISSION: u8 = 100;

/// The typed arguments to a proof-less call.
///
/// The node runs the finalize scope of the `credits.aleo` function of the same name on the signer and
/// these arguments, and `validate` checks what the body of that function asserts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProoflessCall<N: Network> {
    /// Bonds `amount` microcredits of the signer to itself as a validator, with `withdrawal` as its
    /// withdrawal address and `commission` percent as its commission.
    BondValidator { withdrawal: Address<N>, amount: u64, commission: u8 },
    /// Bonds `amount` microcredits of the signer to `validator`, with `withdrawal` as the signer's
    /// withdrawal address.
    BondPublic { validator: Address<N>, withdrawal: Address<N>, amount: u64 },
    /// Unbonds `amount` microcredits of `staker`. The signer is a withdrawal address: the staker's,
    /// or that of the staker's validator.
    UnbondPublic { staker: Address<N>, amount: u64 },
    /// Moves the unbonded microcredits of `staker` to its withdrawal address.
    ClaimUnbondPublic { staker: Address<N> },
    /// Opens the signer, a validator, to new stakers, or closes it.
    SetValidatorState { is_open: bool },
    /// Moves `amount` microcredits from the signer's public balance to `recipient`.
    TransferPublic { recipient: Address<N>, amount: u64 },
}

impl<N: Network> ProoflessCall<N> {
    /// Returns the function tag written in the body.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::BondValidator { .. } => BOND_VALIDATOR_TAG,
            Self::BondPublic { .. } => BOND_PUBLIC_TAG,
            Self::UnbondPublic { .. } => UNBOND_PUBLIC_TAG,
            Self::ClaimUnbondPublic { .. } => CLAIM_UNBOND_PUBLIC_TAG,
            Self::SetValidatorState { .. } => SET_VALIDATOR_STATE_TAG,
            Self::TransferPublic { .. } => TRANSFER_PUBLIC_TAG,
        }
    }

    /// Returns the name of the `credits.aleo` function this action mirrors.
    pub const fn function_name(&self) -> &'static str {
        match self {
            Self::BondValidator { .. } => "bond_validator",
            Self::BondPublic { .. } => "bond_public",
            Self::UnbondPublic { .. } => "unbond_public",
            Self::ClaimUnbondPublic { .. } => "claim_unbond_public",
            Self::SetValidatorState { .. } => "set_validator_state",
            Self::TransferPublic { .. } => "transfer_public",
        }
    }

    /// Returns the consensus version from which a block may contain a proof-less execution with this action.
    pub const fn consensus_version(&self) -> ConsensusVersion {
        match self {
            Self::BondValidator { .. }
            | Self::BondPublic { .. }
            | Self::UnbondPublic { .. }
            | Self::ClaimUnbondPublic { .. }
            | Self::SetValidatorState { .. }
            | Self::TransferPublic { .. } => PROOFLESS_EXECUTION_CONSENSUS_VERSION,
        }
    }

    /// Returns the compute charge in microcredits: what an execution of one transition of the
    /// mirrored `credits.aleo` function pays in its base fee for the function's finalize scope. That
    /// is the finalize cost of the scope, divided by `N::ARC_0005_COMPUTE_DISCOUNT`, and it equals
    /// the compute spend of the action.
    ///
    /// The charges are those of every consensus version from `PROOFLESS_EXECUTION_CONSENSUS_VERSION` to the
    /// latest. A consensus version that changes the finalize cost of one of these scopes must make
    /// the charge depend on the consensus version, or the charge will differ from what an execution
    /// pays.
    pub fn compute_charge(&self) -> u64 {
        match self {
            Self::BondValidator { .. } => BOND_VALIDATOR_COMPUTE_CHARGE,
            Self::BondPublic { .. } => BOND_PUBLIC_COMPUTE_CHARGE,
            Self::UnbondPublic { .. } => UNBOND_PUBLIC_COMPUTE_CHARGE,
            Self::ClaimUnbondPublic { .. } => CLAIM_UNBOND_PUBLIC_COMPUTE_CHARGE,
            Self::SetValidatorState { .. } => SET_VALIDATOR_STATE_COMPUTE_CHARGE,
            Self::TransferPublic { .. } => TRANSFER_PUBLIC_COMPUTE_CHARGE,
        }
    }

    /// Checks the arguments against `signer`, without ledger state. For a staking action, these
    /// are the assertions in the body of the `credits.aleo` function, which no proof enforces here.
    ///
    /// The body of each of these functions and this method must assert the same conditions.
    pub fn validate(&self, signer: &Address<N>) -> Result<()> {
        match self {
            Self::BondValidator { withdrawal, amount, commission } => {
                ensure!(signer != withdrawal, "The withdrawal address of a validator must not be the validator");
                ensure!(*amount >= MIN_BOND_AMOUNT, "The bond amount is below {MIN_BOND_AMOUNT} microcredits");
                ensure!(*commission <= MAX_COMMISSION, "The commission exceeds {MAX_COMMISSION} percent");
            }
            Self::BondPublic { validator, amount, .. } => {
                ensure!(*amount >= MIN_BOND_AMOUNT, "The bond amount is below {MIN_BOND_AMOUNT} microcredits");
                ensure!(signer != validator, "A validator must bond to itself with 'bond_validator'");
            }
            Self::UnbondPublic { .. }
            | Self::ClaimUnbondPublic { .. }
            | Self::SetValidatorState { .. }
            | Self::TransferPublic { .. } => {}
        }
        Ok(())
    }
}

/// The canonical unsigned intent for a proof-less call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessBody<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: Address<N>,
    pub action: ProoflessCall<N>,
}

impl<N: Network> ProoflessBody<N> {
    /// Initializes a body for this network, at the minimum base fee.
    pub fn new(
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        priority_fee: u64,
        salt: [u8; 32],
        signer: Address<N>,
        action: ProoflessCall<N>,
    ) -> Result<Self> {
        let body =
            Self { network: N::ID, genesis, state_root, expires_at, base_fee: 0, priority_fee, salt, signer, action };
        // The base fee has a fixed size in the encoding, so the minimum does not depend on it.
        Ok(Self { base_fee: body.minimum_base_fee()?, ..body })
    }

    /// Returns the minimum base fee for the complete transaction: `OPERATION_COST`, plus the
    /// storage charge of the wire encoding under the execution storage schedule, plus the compute
    /// charge of the action (see [`ProoflessCall::compute_charge`]).
    pub fn minimum_base_fee(&self) -> Result<u64> {
        // The transaction header holds the version byte, the variant byte and a 32-byte transaction ID.
        let size = u64::try_from(34 + self.to_bytes_le()?.len() + LEGACY_AUTHORIZATION_SIZE)?;
        let storage_cost = if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
            size
        } else {
            size.checked_mul(size).ok_or_else(|| anyhow!("Proof-less execution storage charge overflow"))?
                / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
        };
        OPERATION_COST
            .checked_add(storage_cost)
            .and_then(|fee| fee.checked_add(self.action.compute_charge()))
            .ok_or_else(|| anyhow!("Proof-less execution minimum base fee overflow"))
    }

    /// Returns the checked sum of the base and priority fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        let amount =
            self.base_fee.checked_add(self.priority_fee).ok_or_else(|| anyhow!("Proof-less execution fee overflow"))?;
        ensure!(amount <= N::MAX_FEE, "Proof-less execution fee exceeds the maximum limit");
        Ok(amount)
    }

    /// Returns the commitment to the unsigned intent stored in the transaction leaf.
    pub fn intent_field(&self) -> Result<Field<N>> {
        N::hash_bhp1024(&to_bits_le![INTENT_DOMAIN, self.to_bytes_le()?])
    }

    /// Returns the name of the `credits.aleo` function this body mirrors.
    pub const fn function_name(&self) -> &'static str {
        self.action.function_name()
    }

    /// Checks the fields that do not depend on ledger state.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.network == N::ID, "Proof-less execution network ID mismatch");
        ensure!(self.expires_at != 0, "Proof-less execution expiry height is zero");
        self.total_fee()?;
        self.action.validate(&self.signer)
    }
}

/// The authorization of a proof-less execution. Only Aleo account signatures exist today.
#[derive(Clone, Debug, PartialEq, Eq)]
enum IntentAuthorization<N: Network> {
    /// A signature of the signer over `Signature::proofless_message` of the body bytes.
    Legacy(Signature<N>),
}

/// A proof-less call with one authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessExecution<N: Network> {
    pub body: ProoflessBody<N>,
    authorization: IntentAuthorization<N>,
}

impl<N: Network> ProoflessExecution<N> {
    /// Signs a proof-less execution with the Aleo account key of the body's signer. The signature is over
    /// `Signature::proofless_message` of the body bytes, which starts with a domain field that no
    /// message of `Signature::sign`, `sign_bytes` or `sign_bits` starts with.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: ProoflessBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == Address::try_from(key)?, "Legacy key does not match the signer");
        let signature = Signature::sign_proofless(key, ProoflessDomain::Execution, &body.to_bytes_le()?, rng)?;
        Ok(Self { body, authorization: IntentAuthorization::Legacy(signature) })
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        match &self.authorization {
            IntentAuthorization::Legacy(signature) => {
                ensure!(
                    signature.verify(
                        &self.body.signer,
                        &Signature::proofless_message(ProoflessDomain::Execution, &self.body.to_bytes_le()?)?
                    ),
                    "Invalid legacy proof-less execution signature"
                );
                Ok(())
            }
        }
    }
}
