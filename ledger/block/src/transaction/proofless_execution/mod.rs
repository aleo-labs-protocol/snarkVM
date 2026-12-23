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

use super::{
    intent::{IntentAuthorization, intent_field, intent_minimum_base_fee},
    *,
};
use console::{
    account::{PrivateKey, ProoflessDomain},
    program::{Identifier, Plaintext, ProgramID},
};

/// The consensus version from which a block may contain proof-less executions.
pub const PROOFLESS_EXECUTION_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

/// The domain that prefixes the body bytes in the transaction leaf.
const INTENT_DOMAIN: &[u8] = b"aleo/proofless/intent/v1";
/// The compute charge of `bond_validator`, in microcredits. See `ProoflessFunction::compute_charge`.
const BOND_VALIDATOR_COMPUTE_CHARGE: u64 = 5_943;
/// The compute charge of `bond_public`, in microcredits.
const BOND_PUBLIC_COMPUTE_CHARGE: u64 = 5_211;
/// The compute charge of `unbond_public`, in microcredits.
const UNBOND_PUBLIC_COMPUTE_CHARGE: u64 = 11_245;
/// The compute charge of `claim_unbond_public`, in microcredits.
const CLAIM_UNBOND_PUBLIC_COMPUTE_CHARGE: u64 = 1_920;
/// The compute charge of `set_validator_state`, in microcredits.
const SET_VALIDATOR_STATE_COMPUTE_CHARGE: u64 = 859;
/// The compute charge of `transfer_public`, in microcredits.
const TRANSFER_PUBLIC_COMPUTE_CHARGE: u64 = 1_596;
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
}

/// A call of a program function: the program and its edition, the function, and the inputs of the
/// function in order. Every input is public. The signer of the body is the signer and the caller of
/// the function.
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
}

/// The canonical unsigned intent for a proof-less execution: the header of a proof-less transaction and
/// the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessBody<N: Network> {
    pub header: IntentHeader<N>,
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
        signer: impl Into<BuiltinAddress<N>>,
        call: ProoflessCall<N>,
    ) -> Result<Self> {
        let header = IntentHeader::new(genesis, state_root, expires_at, priority_fee, salt, signer);
        let mut body = Self { header, call };
        body.header.base_fee = body.minimum_base_fee()?;
        Ok(body)
    }

    /// Returns the minimum base fee for the complete transaction (see `intent_minimum_base_fee`), with
    /// the compute charge of the function (see [`ProoflessFunction::compute_charge`]). A call that a
    /// proof-less execution may not make has no minimum base fee.
    pub fn minimum_base_fee(&self) -> Result<u64> {
        let scheme = match self.header.signer {
            BuiltinAddress::Legacy(_) => BuiltinScheme::Legacy,
            BuiltinAddress::Transparent(_) => BuiltinScheme::MlDsa65,
        };
        self.minimum_base_fee_for(scheme)
    }

    pub fn minimum_base_fee_for(&self, scheme: BuiltinScheme) -> Result<u64> {
        ensure!(
            matches!(self.header.signer, BuiltinAddress::Legacy(_)) == (scheme == BuiltinScheme::Legacy),
            "Signer and signature scheme disagree"
        );
        intent_minimum_base_fee::<N>(self.to_bytes_le()?.len(), self.call.function()?.compute_charge(), scheme)
    }

    /// Returns the checked sum of the base and priority fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        self.header.total_fee()
    }

    /// Returns the commitment to the unsigned intent stored in the transaction leaf.
    pub fn intent_field(&self) -> Result<Field<N>> {
        intent_field(INTENT_DOMAIN, &self.to_bytes_le()?)
    }

    /// Checks everything that does not depend on ledger state: `IntentHeader::validate`, and that a
    /// proof-less execution may call the function.
    ///
    /// This does not check the inputs of the call, nor what the body of the function asserts about them:
    /// the program defines both, and the VM evaluates the body of the function against the program that it
    /// holds (see `VM::check_transaction`).
    pub fn validate(&self) -> Result<()> {
        self.header.validate()?;
        self.call.function()?;
        Ok(())
    }
}

/// A proof-less execution: a call of a program function, with one authorization for the call and its
/// fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProoflessExecution<N: Network> {
    pub body: ProoflessBody<N>,
    pub(super) authorization: IntentAuthorization<N>,
}

impl<N: Network> ProoflessExecution<N> {
    pub fn minimum_base_fee(&self) -> Result<u64> {
        self.body.minimum_base_fee_for(self.authorization.scheme())
    }

    /// Signs a proof-less execution with the Aleo account key of the body's signer, under
    /// `ProoflessDomain::Execution` (see `IntentAuthorization::sign_legacy`).
    pub fn sign_legacy<R: Rng + CryptoRng>(body: ProoflessBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        let authorization = IntentAuthorization::sign_legacy(
            ProoflessDomain::Execution,
            &body.header.signer,
            &body.to_bytes_le()?,
            key,
            rng,
        )?;
        Ok(Self { body, authorization })
    }

    /// Verifies the authorization of the body, after `IntentHeader::validate`. This does not check the
    /// call: a proof-less execution of a function outside the allowed set passes.
    pub fn verify_authorization(&self) -> Result<()> {
        let body = &self.body;
        body.header.validate()?;
        self.authorization.verify(ProoflessDomain::Execution, &body.header.signer, &body.to_bytes_le()?)
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        self.verify_authorization()
    }
}
