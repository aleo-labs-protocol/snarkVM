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
    account::{PrivateKey, Signature},
    types::Address,
};

/// The consensus version from which a block may contain built-in transactions.
pub const BUILTIN_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V25;

/// The version byte that starts every built-in body.
const CALL_VERSION: u8 = 1;
/// The domain that prefixes the body bytes in the transaction leaf.
const INTENT_DOMAIN: &[u8] = b"aleo/builtin/intent/v1";
/// The fixed part of the minimum base fee, in microcredits.
const OPERATION_COST: u64 = 1_000;
/// The signer-kind byte and the authorization tag of an Aleo account signer.
/// Kinds `1` and `2` are reserved for signers that are not Aleo accounts.
const LEGACY_SIGNER_KIND: u8 = 0;
/// The byte size of an account signature: two scalars and a compute key.
const LEGACY_SIGNATURE_SIZE: usize = 128;
/// The byte size of the authorization envelope: the kind byte, the address and the signature.
const LEGACY_AUTHORIZATION_SIZE: usize = 1 + 32 + LEGACY_SIGNATURE_SIZE;
/// The function tag of `transfer_public`. Tags `0..=10` and `12` are reserved.
const TRANSFER_PUBLIC_TAG: u8 = 11;

/// The typed arguments to a built-in public call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinAction<N: Network> {
    /// Moves `amount` microcredits from the signer's public balance to `recipient`.
    TransferPublic { recipient: Address<N>, amount: u64 },
}

impl<N: Network> BuiltinAction<N> {
    /// Returns the function tag written in the body.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::TransferPublic { .. } => TRANSFER_PUBLIC_TAG,
        }
    }

    /// Returns the name of the `credits.aleo` function this action mirrors.
    pub const fn function_name(&self) -> &'static str {
        match self {
            Self::TransferPublic { .. } => "transfer_public",
        }
    }

    /// Returns the consensus version from which a block may contain a built-in transaction with this action.
    pub const fn consensus_version(&self) -> ConsensusVersion {
        match self {
            Self::TransferPublic { .. } => BUILTIN_CONSENSUS_VERSION,
        }
    }
}

/// The canonical unsigned intent for a built-in public call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltinBody<N: Network> {
    pub network: u16,
    pub genesis: N::BlockHash,
    pub state_root: N::StateRoot,
    pub expires_at: u32,
    pub base_fee: u64,
    pub priority_fee: u64,
    pub salt: [u8; 32],
    pub signer: Address<N>,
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
        signer: Address<N>,
        action: BuiltinAction<N>,
    ) -> Result<Self> {
        let body =
            Self { network: N::ID, genesis, state_root, expires_at, base_fee: 0, priority_fee, salt, signer, action };
        // The base fee has a fixed size in the encoding, so the minimum does not depend on it.
        Ok(Self { base_fee: body.minimum_base_fee()?, ..body })
    }

    /// Returns the minimum base fee for the complete transaction: `OPERATION_COST` plus the storage
    /// charge of the wire encoding, under the execution storage schedule.
    pub fn minimum_base_fee(&self) -> Result<u64> {
        // The transaction header holds the version byte, the variant byte and a 32-byte transaction ID.
        let size = u64::try_from(34 + self.to_bytes_le()?.len() + LEGACY_AUTHORIZATION_SIZE)?;
        let storage_cost = if size <= N::EXECUTION_STORAGE_PENALTY_THRESHOLD {
            size
        } else {
            size.checked_mul(size).ok_or_else(|| anyhow!("Built-in storage charge overflow"))?
                / N::EXECUTION_STORAGE_FEE_SCALING_FACTOR
        };
        Ok(OPERATION_COST + storage_cost)
    }

    /// Returns the checked sum of the base and priority fees in microcredits.
    pub fn total_fee(&self) -> Result<u64> {
        let amount = self.base_fee.checked_add(self.priority_fee).ok_or_else(|| anyhow!("Built-in fee overflow"))?;
        ensure!(amount <= N::MAX_FEE, "Built-in fee exceeds the maximum limit");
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
    fn validate(&self) -> Result<()> {
        ensure!(self.network == N::ID, "Built-in network ID mismatch");
        ensure!(self.expires_at != 0, "Built-in expiry height is zero");
        self.total_fee()?;
        Ok(())
    }
}

/// The authorization of a built-in call. Only Aleo account signatures exist today.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BuiltinAuthorization<N: Network> {
    /// A signature of the signer over `Signature::builtin_message` of the body bytes.
    Legacy(Signature<N>),
}

/// A built-in public call with one authorization for the action and its fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBuiltin<N: Network> {
    pub body: BuiltinBody<N>,
    authorization: BuiltinAuthorization<N>,
}

impl<N: Network> SignedBuiltin<N> {
    /// Signs a built-in call with the Aleo account key of the body's signer. The signature is over
    /// `Signature::builtin_message` of the body bytes, which starts with a domain field that no
    /// message of `Signature::sign`, `sign_bytes` or `sign_bits` starts with.
    pub fn sign_legacy<R: Rng + CryptoRng>(body: BuiltinBody<N>, key: &PrivateKey<N>, rng: &mut R) -> Result<Self> {
        body.validate()?;
        ensure!(body.signer == Address::try_from(key)?, "Legacy key does not match the signer");
        let signature = Signature::sign_builtin(key, &body.to_bytes_le()?, rng)?;
        Ok(Self { body, authorization: BuiltinAuthorization::Legacy(signature) })
    }

    /// Verifies the intent and its authorization. Inclusion checks use the candidate ledger state.
    pub fn verify(&self) -> Result<()> {
        self.body.validate()?;
        match &self.authorization {
            BuiltinAuthorization::Legacy(signature) => {
                ensure!(
                    signature.verify(&self.body.signer, &Signature::builtin_message(&self.body.to_bytes_le()?)?),
                    "Invalid legacy built-in signature"
                );
                Ok(())
            }
        }
    }
}
