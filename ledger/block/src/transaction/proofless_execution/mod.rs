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
    program::{Identifier, Literal, Plaintext, ProgramID},
    types::Address,
};

/// The consensus version from which a block may contain proof-less executions.
pub const PROOFLESS_EXECUTION_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

/// The version byte that starts every proof-less execution body.
const BODY_VERSION: u8 = 1;
/// The domain that prefixes the body bytes in the transaction leaf.
const INTENT_DOMAIN: &[u8] = b"aleo/proofless/intent/v1";
/// The fixed part of the minimum base fee, in microcredits.
const OPERATION_COST: u64 = 1_000;
/// The compute charge of `bond_validator`, in microcredits. See `ProoflessFunction::compute_charge`.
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
/// The kind byte of an Aleo account address. It precedes the signer in the body, and it is the tag of
/// the authorization.
/// Kinds `1` and `2` are reserved for addresses that are not Aleo accounts.
const LEGACY_SIGNER_KIND: u8 = 0;
/// The byte size of an account signature: two scalars and a compute key.
const LEGACY_SIGNATURE_SIZE: usize = 128;
/// The byte size of the authorization envelope: the kind byte, the address and the signature.
const LEGACY_AUTHORIZATION_SIZE: usize = 1 + 32 + LEGACY_SIGNATURE_SIZE;
/// The least amount, in microcredits, that the bodies of `credits.aleo/bond_validator` and
/// `credits.aleo/bond_public` accept.
const MIN_BOND_AMOUNT: u64 = 1_000_000;
/// The greatest commission, in percent, that the body of `credits.aleo/bond_validator` accepts.
const MAX_COMMISSION: u8 = 100;

/// A program function that a proof-less execution may call. Each is a function of `credits.aleo`.
///
/// The encoding of a proof-less execution names any program function. This is the set that a block
/// accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProoflessFunction {
    /// `credits.aleo/bond_validator`.
    BondValidator,
    /// `credits.aleo/bond_public`.
    BondPublic,
    /// `credits.aleo/unbond_public`.
    UnbondPublic,
    /// `credits.aleo/claim_unbond_public`.
    ClaimUnbondPublic,
    /// `credits.aleo/set_validator_state`.
    SetValidatorState,
    /// `credits.aleo/transfer_public`.
    TransferPublic,
}

impl ProoflessFunction {
    /// Every function that a proof-less execution may call.
    pub const ALL: [Self; 6] = [
        Self::BondValidator,
        Self::BondPublic,
        Self::UnbondPublic,
        Self::ClaimUnbondPublic,
        Self::SetValidatorState,
        Self::TransferPublic,
    ];

    /// Returns the function that `program_id/function_name` names, or `None` if a proof-less execution
    /// may not call it.
    pub fn find<N: Network>(program_id: &ProgramID<N>, function_name: &Identifier<N>) -> Option<Self> {
        if *program_id != ProgramID::credits() {
            return None;
        }
        let function_name = function_name.to_string();
        Self::ALL.into_iter().find(|function| function.name() == function_name)
    }

    /// Returns the name of the function in `credits.aleo`.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::BondValidator => "bond_validator",
            Self::BondPublic => "bond_public",
            Self::UnbondPublic => "unbond_public",
            Self::ClaimUnbondPublic => "claim_unbond_public",
            Self::SetValidatorState => "set_validator_state",
            Self::TransferPublic => "transfer_public",
        }
    }

    /// Returns the consensus version from which a block may contain a proof-less execution of this function.
    pub const fn consensus_version(&self) -> ConsensusVersion {
        match self {
            Self::BondValidator
            | Self::BondPublic
            | Self::UnbondPublic
            | Self::ClaimUnbondPublic
            | Self::SetValidatorState
            | Self::TransferPublic => PROOFLESS_EXECUTION_CONSENSUS_VERSION,
        }
    }

    /// Returns the compute charge in microcredits: what an execution of one transition of the function
    /// pays in its base fee for the function's finalize scope. That is the finalize cost of the scope,
    /// divided by `N::ARC_0005_COMPUTE_DISCOUNT`, and it equals the compute spend of the call.
    ///
    /// The charges are those of every consensus version from `PROOFLESS_EXECUTION_CONSENSUS_VERSION` to
    /// the latest. A consensus version that changes the finalize cost of one of these scopes must make
    /// the charge depend on the consensus version, or the charge will differ from what an execution
    /// pays.
    pub const fn compute_charge(&self) -> u64 {
        match self {
            Self::BondValidator => BOND_VALIDATOR_COMPUTE_CHARGE,
            Self::BondPublic => BOND_PUBLIC_COMPUTE_CHARGE,
            Self::UnbondPublic => UNBOND_PUBLIC_COMPUTE_CHARGE,
            Self::ClaimUnbondPublic => CLAIM_UNBOND_PUBLIC_COMPUTE_CHARGE,
            Self::SetValidatorState => SET_VALIDATOR_STATE_COMPUTE_CHARGE,
            Self::TransferPublic => TRANSFER_PUBLIC_COMPUTE_CHARGE,
        }
    }

    /// Checks the inputs of a call of this function by `signer`, without ledger state: the inputs
    /// match the inputs of the function in number, order and type, and they pass the assertions in
    /// the body of the function, which no proof enforces here.
    ///
    /// The inputs and the body of each of these functions and this method must agree.
    pub fn check_inputs<N: Network>(&self, signer: &Address<N>, inputs: &[Plaintext<N>]) -> Result<()> {
        use Literal::{Address as A, Boolean as B, U8, U64};

        let literals = inputs
            .iter()
            .map(|input| match input {
                Plaintext::Literal(literal, _) => Ok(literal),
                _ => bail!("An input of 'credits.aleo/{}' is not a literal", self.name()),
            })
            .collect::<Result<Vec<_>>>()?;
        match (self, literals.as_slice()) {
            (Self::BondValidator, [A(withdrawal), U64(amount), U8(commission)]) => {
                ensure!(signer != withdrawal, "The withdrawal address of a validator must not be the validator");
                ensure!(**amount >= MIN_BOND_AMOUNT, "The bond amount is below {MIN_BOND_AMOUNT} microcredits");
                ensure!(**commission <= MAX_COMMISSION, "The commission exceeds {MAX_COMMISSION} percent");
            }
            (Self::BondPublic, [A(validator), A(_), U64(amount)]) => {
                ensure!(**amount >= MIN_BOND_AMOUNT, "The bond amount is below {MIN_BOND_AMOUNT} microcredits");
                ensure!(signer != validator, "A validator must bond to itself with 'bond_validator'");
            }
            (Self::UnbondPublic, [A(_), U64(_)])
            | (Self::ClaimUnbondPublic, [A(_)])
            | (Self::SetValidatorState, [B(_)])
            | (Self::TransferPublic, [A(_), U64(_)]) => {}
            _ => bail!("The inputs do not match the inputs of 'credits.aleo/{}'", self.name()),
        }
        Ok(())
    }
}

/// A call of a program function: the program and its edition, the function, and the inputs of the
/// function in order. Every input is public. The signer of the body is the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessCall<N: Network> {
    pub program_id: ProgramID<N>,
    /// The edition of the program that the call is for. A block accepts the call only while the
    /// program is at this edition.
    pub edition: u16,
    pub function_name: Identifier<N>,
    pub inputs: Vec<Plaintext<N>>,
}

impl<N: Network> ProoflessCall<N> {
    /// Initializes a call of `program_id/function_name` at `edition` with the given inputs.
    pub fn new(
        program_id: ProgramID<N>,
        edition: u16,
        function_name: Identifier<N>,
        inputs: Vec<Plaintext<N>>,
    ) -> Result<Self> {
        ensure!(inputs.len() <= N::MAX_INPUTS, "A proof-less call holds at most {} inputs", N::MAX_INPUTS);
        Ok(Self { program_id, edition, function_name, inputs })
    }

    /// Returns the function that the call names, if a proof-less execution may call it.
    pub fn function(&self) -> Result<ProoflessFunction> {
        ProoflessFunction::find(&self.program_id, &self.function_name)
            .ok_or_else(|| anyhow!("A proof-less execution may not call '{}/{}'", self.program_id, self.function_name))
    }

    /// Checks the call without ledger state: a proof-less execution may call the function, and the
    /// inputs pass `ProoflessFunction::check_inputs` for a call by `signer`.
    pub fn validate(&self, signer: &Address<N>) -> Result<()> {
        self.function()?.check_inputs(signer, &self.inputs)
    }
}

/// The canonical unsigned intent for a proof-less execution.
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
    pub call: ProoflessCall<N>,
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
        call: ProoflessCall<N>,
    ) -> Result<Self> {
        let body =
            Self { network: N::ID, genesis, state_root, expires_at, base_fee: 0, priority_fee, salt, signer, call };
        // The base fee has a fixed size in the encoding, so the minimum does not depend on it.
        Ok(Self { base_fee: body.minimum_base_fee()?, ..body })
    }

    /// Returns the minimum base fee for the complete transaction: `OPERATION_COST`, plus the
    /// storage charge of the wire encoding under the execution storage schedule, plus the compute
    /// charge of the function (see [`ProoflessFunction::compute_charge`]). A call that a proof-less
    /// execution may not make has no minimum base fee.
    pub fn minimum_base_fee(&self) -> Result<u64> {
        let compute_charge = self.call.function()?.compute_charge();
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
            .and_then(|fee| fee.checked_add(compute_charge))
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

    /// Checks the fields beside the call that do not depend on ledger state: the network, the
    /// nonzero expiry height and the fee sum.
    pub fn validate_header(&self) -> Result<()> {
        ensure!(self.network == N::ID, "Proof-less execution network ID mismatch");
        ensure!(self.expires_at != 0, "Proof-less execution expiry height is zero");
        self.total_fee()?;
        Ok(())
    }

    /// Checks everything that does not depend on ledger state: `validate_header`, and the call (see
    /// [`ProoflessCall::validate`]).
    pub fn validate(&self) -> Result<()> {
        self.validate_header()?;
        self.call.validate(&self.signer)
    }
}

/// The authorization of a proof-less execution. Only Aleo account signatures exist today.
#[derive(Clone, Debug, PartialEq, Eq)]
enum IntentAuthorization<N: Network> {
    /// A signature of the signer over `Signature::proofless_message` of the body bytes.
    Legacy(Signature<N>),
}

/// A proof-less execution: a call of a program function, with one authorization for the call and its
/// fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessExecution<N: Network> {
    pub body: ProoflessBody<N>,
    authorization: IntentAuthorization<N>,
}

impl<N: Network> ProoflessExecution<N> {
    /// Signs a proof-less execution with the Aleo account key of the body's signer. The signature is
    /// over `Signature::proofless_message` of the body bytes, which starts with a domain field that
    /// no message of `Signature::sign`, `sign_bytes` or `sign_bits` starts with.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: ProoflessBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == Address::try_from(key)?, "Legacy key does not match the signer");
        let signature = Signature::sign_proofless(key, ProoflessDomain::Execution, &body.to_bytes_le()?, rng)?;
        Ok(Self { body, authorization: IntentAuthorization::Legacy(signature) })
    }

    /// Verifies the authorization of the body, after `ProoflessBody::validate_header`. This does not
    /// check the call: a proof-less execution of a function outside the allowed set passes.
    pub fn verify_authorization(&self) -> Result<()> {
        self.body.validate_header()?;
        match &self.authorization {
            IntentAuthorization::Legacy(signature) => {
                let message = Signature::proofless_message(ProoflessDomain::Execution, &self.body.to_bytes_le()?)?;
                ensure!(signature.verify(&self.body.signer, &message), "Invalid legacy proof-less execution signature");
                Ok(())
            }
        }
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        self.verify_authorization()
    }
}
