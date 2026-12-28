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
mod vote;
pub use vote::*;

use super::{
    intent::{IntentAuthorization, intent_field, intent_minimum_base_fee},
    *,
};
use console::{
    account::{IntentDomain, PrivateKey, Signature},
    types::Address,
};

/// The domain that prefixes the body bytes in the transaction leaf.
const INTENT_DOMAIN: &[u8] = b"aleo/builtin/intent/v1";
/// The fixed part of the compute cost of `protocol_vote`, before the compute discount.
const PROTOCOL_VOTE_FIXED_COST: u64 = 24_820;
// Per-entry compute costs before the discount, including signature verification and stake reads.
const LEGACY_VOTE_COST: u64 = 67_490;
const ML_DSA_65_VOTE_COST: u64 = 115_000;
const P521_VOTE_COST: u64 = 540_000;
/// The tag of `protocol_vote`. It starts the payload of the body. No other tag has an encoding.
const PROTOCOL_VOTE_TAG: u8 = 12;

/// The action of a built-in transaction. The node runs an action in its own code: no program function
/// defines it, and a signed execution cannot make it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuiltinAction<N: Network> {
    /// Submits validators' signatures over a vote on a protocol control, tallied against the committee.
    ProtocolVote(Box<ProtocolVote<N>>),
}

impl<N: Network> BuiltinAction<N> {
    /// Returns the tag of the action.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::ProtocolVote(..) => PROTOCOL_VOTE_TAG,
        }
    }

    /// Returns the name of the action. The JSON body carries it as its `function`, and a rejected
    /// built-in transaction stores it in its rejected reason.
    pub const fn function_name(&self) -> &'static str {
        match self {
            Self::ProtocolVote(..) => "protocol_vote",
        }
    }

    /// Returns the consensus version from which a block may contain this action.
    pub const fn consensus_version(&self) -> ConsensusVersion {
        match self {
            Self::ProtocolVote(vote) => vote.vote.consensus_version(),
        }
    }

    /// Returns the compute charge in microcredits, which equals the compute spend of the action.
    ///
    /// A protocol vote has no finalize scope. Add the cost of each voter's signing scheme to
    /// `PROTOCOL_VOTE_FIXED_COST`, then divide the total by `N::ARC_0005_COMPUTE_DISCOUNT`.
    ///
    /// The charge is that of every consensus version from the version of the action to the latest. A
    /// consensus version that changes the cost of a command that a vote is priced by must make the
    /// charge depend on the consensus version, or the charge will differ from the compute spend.
    pub fn compute_charge(&self) -> u64 {
        match self {
            Self::ProtocolVote(vote) => vote.compute_charge(),
        }
    }

    /// Checks the action without ledger state. A vote carries at most `MAX_PROTOCOL_VOTE_ENTRIES`
    /// entries, which is what its encoding can hold.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ProtocolVote(vote) => vote.check_entries(),
        }
    }
}

/// The canonical unsigned intent for a built-in transaction: the header of a signed transaction and
/// the action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltinBody<N: Network> {
    pub header: IntentHeader<N>,
    pub action: BuiltinAction<N>,
}

impl<N: Network> BuiltinBody<N> {
    /// Initializes a body for this network, at the minimum base fee.
    pub fn new(
        genesis: N::BlockHash,
        state_root: N::StateRoot,
        expires_at: u32,
        priority_fee: u64,
        salt: [u8; 32],
        signer: impl Into<Identity<N>>,
        action: BuiltinAction<N>,
    ) -> Result<Self> {
        let header = IntentHeader::new(genesis, state_root, expires_at, priority_fee, salt, signer);
        let mut body = Self { header, action };
        body.header.base_fee = body.minimum_base_fee()?;
        Ok(body)
    }

    /// Returns the minimum base fee for the complete transaction (see `intent_minimum_base_fee`), with
    /// the compute charge of the action (see [`BuiltinAction::compute_charge`]).
    pub fn minimum_base_fee(&self) -> Result<u64> {
        let scheme = match self.header.signer {
            Identity::Old(_) => BuiltinScheme::Legacy,
            Identity::New(_) => BuiltinScheme::MlDsa65,
        };
        self.minimum_base_fee_for(scheme)
    }

    pub fn minimum_base_fee_for(&self, scheme: BuiltinScheme) -> Result<u64> {
        ensure!(
            matches!(self.header.signer, Identity::Old(_)) == (scheme == BuiltinScheme::Legacy),
            "Signer and signature scheme disagree"
        );
        intent_minimum_base_fee::<N>(self.to_bytes_le()?.len(), self.action.compute_charge(), scheme)
    }

    /// Returns `true` if the signer or a voter is a short identity.
    pub fn contains_identity(&self) -> bool {
        let BuiltinAction::ProtocolVote(vote) = &self.action;
        matches!(self.header.signer, Identity::New(_))
            || vote.entries.iter().any(|(voter, _)| matches!(voter, Identity::New(_)))
    }

    /// Returns the commitment to the unsigned intent stored in the transaction leaf.
    pub fn intent_field(&self) -> Result<Field<N>> {
        intent_field(INTENT_DOMAIN, &self.to_bytes_le()?)
    }

    /// Returns the name of the action. See [`BuiltinAction::function_name`].
    pub const fn function_name(&self) -> &'static str {
        self.action.function_name()
    }

    /// Checks everything that does not depend on ledger state: `IntentHeader::validate` and
    /// [`BuiltinAction::validate`].
    pub fn validate(&self) -> Result<()> {
        self.header.validate()?;
        self.action.validate()
    }
}

/// A built-in transaction: an action, with one authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBuiltin<N: Network> {
    pub body: BuiltinBody<N>,
    pub(super) authorization: IntentAuthorization<N>,
}

impl<N: Network> SignedBuiltin<N> {
    pub fn minimum_base_fee(&self) -> Result<u64> {
        self.body.minimum_base_fee_for(self.authorization.scheme())
    }

    /// Signs a built-in transaction with the Aleo account key of the body's signer, under
    /// `IntentDomain::Builtin` (see `IntentAuthorization::sign_legacy`).
    pub fn sign_legacy<R: Rng + CryptoRng>(body: BuiltinBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        let authorization = IntentAuthorization::sign_legacy(
            IntentDomain::Builtin,
            &body.header.signer,
            &body.to_bytes_le()?,
            key,
            rng,
        )?;
        Ok(Self { body, authorization })
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        let body = &self.body;
        body.validate()?;
        self.authorization.verify(IntentDomain::Builtin, &body.header.signer, &body.to_bytes_le()?)
    }
}

impl<N: Network> ProtocolVote<N> {
    pub(super) fn compute_charge(&self) -> u64 {
        use console::account::AccountSignature;
        let total = self.entries.iter().fold(PROTOCOL_VOTE_FIXED_COST, |total, (_, signature)| {
            total.saturating_add(match signature {
                AccountSignature::Old(_) => LEGACY_VOTE_COST,
                AccountSignature::New(s) if s.is_ml_dsa_65() => ML_DSA_65_VOTE_COST,
                AccountSignature::New(_) => P521_VOTE_COST,
            })
        });
        total / N::ARC_0005_COMPUTE_DISCOUNT
    }
}
