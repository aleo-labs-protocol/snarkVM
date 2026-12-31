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
mod serialize;
mod string;

use crate::{InclusionRoot, Input, Output, Transition};
use console::{
    account::Signature,
    network::prelude::*,
    program::{Argument, Literal, Plaintext},
    types::{Address, Field, U64},
};
use snarkvm_synthesizer_snark::Proof;

/// The authorization of a fee transition.
#[derive(Clone, PartialEq, Eq)]
pub enum FeeAuthorization<N: Network> {
    /// No authorization.
    None,
    /// A Varuna proof of the fee transition.
    Proof(Box<Proof<N>>),
    /// The account signature of the request that produced the fee transition, and the transition view key `tvk` of
    /// that request. Only a `fee_public` transition takes this kind.
    Signature(Box<(Signature<N>, Field<N>)>),
}

impl<N: Network> FeeAuthorization<N> {
    /// Initializes a signature authorization from the request signature and the transition view key `tvk`.
    pub fn new_signature(signature: Signature<N>, tvk: Field<N>) -> Self {
        Self::Signature(Box::new((signature, tvk)))
    }

    /// Returns the proof, if the authorization is a proof.
    pub const fn proof(&self) -> Option<&Proof<N>> {
        match self {
            Self::Proof(proof) => Some(&**proof),
            _ => None,
        }
    }

    /// Returns the signature and the transition view key, if the authorization is a signature.
    pub const fn signature(&self) -> Option<(&Signature<N>, &Field<N>)> {
        match self {
            Self::Signature(signature) => Some((&signature.0, &signature.1)),
            _ => None,
        }
    }

    /// Returns `true` if the authorization is a signature.
    pub const fn is_signature(&self) -> bool {
        matches!(self, Self::Signature(..))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Fee<N: Network> {
    /// The transition.
    transition: Transition<N>,
    /// The inclusion root.
    inclusion_root: InclusionRoot<N>,
    /// The authorization.
    authorization: FeeAuthorization<N>,
}

impl<N: Network> Fee<N> {
    /// Initializes a new `Fee` instance with the given transition, inclusion root, and authorization.
    pub fn from(
        transition: Transition<N>,
        inclusion_root: InclusionRoot<N>,
        authorization: FeeAuthorization<N>,
    ) -> Result<Self> {
        // Ensure the transition is correct for a fee function.
        ensure!(transition.is_fee_private() || transition.is_fee_public(), "Invalid fee transition locator");
        // A `fee_private` transition spends a record, which only a proof authorizes.
        ensure!(
            !(transition.is_fee_private() && authorization.is_signature()),
            "A 'fee_private' transition cannot be authorized by a signature"
        );
        Ok(Self::from_unchecked(transition, inclusion_root, authorization))
    }

    /// Initializes a new `Fee` instance with the given transition, inclusion root, and authorization.
    pub const fn from_unchecked(
        transition: Transition<N>,
        inclusion_root: InclusionRoot<N>,
        authorization: FeeAuthorization<N>,
    ) -> Self {
        Self { transition, inclusion_root, authorization }
    }
}

impl<N: Network> Fee<N> {
    /// Returns `true` if this is a `fee_private` transition.
    #[inline]
    pub fn is_fee_private(&self) -> bool {
        self.transition.is_fee_private()
    }

    /// Returns `true` if this is a `fee_public` transition.
    #[inline]
    pub fn is_fee_public(&self) -> bool {
        self.transition.is_fee_public()
    }
}

impl<N: Network> Fee<N> {
    /// Returns 'true' if the fee amount is zero.
    pub fn is_zero(&self) -> Result<bool> {
        self.amount().map(|amount| amount.is_zero())
    }

    /// Returns the payer, if the fee is public.
    pub fn payer(&self) -> Option<Address<N>> {
        // Retrieve the payer.
        match self.transition.outputs().last() {
            Some(Output::Future(_, Some(future))) => match future.arguments().first() {
                Some(Argument::Plaintext(Plaintext::Literal(
                    Literal::Address(console::account::Identity::Old(address)),
                    _,
                ))) => Some(*address),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the amount (in microcredits).
    pub fn amount(&self) -> Result<U64<N>> {
        // Retrieve the base fee amount.
        let base_fee_amount = self.base_amount()?;
        // Retrieve the priority fee amount.
        let priority_fee_amount = self.priority_amount()?;
        // Return the amount.
        // Note: Use of saturating add is safe, as the sum cannot exceed a u64.
        Ok(U64::new(base_fee_amount.saturating_add(*priority_fee_amount)))
    }

    /// Returns the base amount (in microcredits).
    pub fn base_amount(&self) -> Result<U64<N>> {
        // Determine the indexes for the base fee.
        // Note: Checking whether the `output` is a `Record` or `Future` is a faster way to determine if the fee is private or public respectively.
        let base_fee_index: usize = match self.transition.outputs().last() {
            Some(output) => match output {
                Output::Record(..) => 1,
                Output::Future(..) => 0,
                _ => bail!("Unexpected output in fee transition"),
            },
            None => bail!("Missing output in fee transition"),
        };
        // Retrieve the base fee (in microcredits) as a plaintext value.
        match self.transition.inputs().get(base_fee_index) {
            Some(Input::Public(_, Some(Plaintext::Literal(Literal::U64(microcredits), _)))) => Ok(*microcredits),
            _ => bail!("Failed to retrieve the base fee (in microcredits) from the fee transition"),
        }
    }

    /// Returns the base amount (in microcredits).
    pub fn priority_amount(&self) -> Result<U64<N>> {
        // Determine the indexes for the priority fee.
        // Note: Checking whether the `output` is a `Record` or `Future` is a faster way to determine if the fee is private or public respectively.
        let priority_fee_index: usize = match self.transition.outputs().last() {
            Some(output) => match output {
                Output::Record(..) => 2,
                Output::Future(..) => 1,
                _ => bail!("Unexpected output in fee transition"),
            },
            None => bail!("Missing output in fee transition"),
        };
        // Retrieve the priority fee (in microcredits) as a plaintext value.
        match self.transition.inputs().get(priority_fee_index) {
            Some(Input::Public(_, Some(Plaintext::Literal(Literal::U64(microcredits), _)))) => Ok(*microcredits),
            _ => bail!("Failed to retrieve the priority fee (in microcredits) from the fee transition"),
        }
    }

    /// Returns the deployment or execution ID.
    pub fn deployment_or_execution_id(&self) -> Result<Field<N>> {
        // Determine the input index for the deployment or execution ID.
        // Note: Checking whether the `output` is a `Record` or `Future` is a faster way to determine if the fee is private or public respectively.
        let input_index = match self.transition.outputs().last() {
            Some(output) => match output {
                Output::Record(..) => 3,
                Output::Future(..) => 2,
                _ => bail!("Unexpected output in fee transition"),
            },
            None => bail!("Missing output in fee transition"),
        };
        // Retrieve the deployment or execution ID as a plaintext value.
        match self.transition.inputs().get(input_index) {
            Some(Input::Public(_, Some(Plaintext::Literal(Literal::Field(id), _)))) => Ok(*id),
            _ => bail!("Failed to retrieve the deployment or execution ID from the fee transition"),
        }
    }

    /// Returns the number of finalize operations.
    pub fn num_finalize_operations(&self) -> usize {
        // These values are empirically determined for performance.
        match self.is_fee_public() {
            true => 1,
            false => 0,
        }
    }

    /// Returns the transition ID.
    pub fn transition_id(&self) -> &N::TransitionID {
        self.transition.id()
    }

    /// Returns the transition.
    pub const fn transition(&self) -> &Transition<N> {
        &self.transition
    }

    /// Returns the transition, consuming self in the process.
    pub fn into_transition(self) -> Transition<N> {
        self.transition
    }

    /// Returns the inclusion root.
    pub const fn inclusion_root(&self) -> InclusionRoot<N> {
        self.inclusion_root
    }

    /// Returns the authorization.
    pub const fn authorization(&self) -> &FeeAuthorization<N> {
        &self.authorization
    }

    /// Returns the proof, if the fee is authorized by a proof.
    pub const fn proof(&self) -> Option<&Proof<N>> {
        self.authorization.proof()
    }

    /// Returns the signature and the transition view key, if the fee is authorized by a signature.
    pub const fn signature(&self) -> Option<(&Signature<N>, &Field<N>)> {
        self.authorization.signature()
    }
}

impl<N: Network> Deref for Fee<N> {
    type Target = Transition<N>;

    fn deref(&self) -> &Self::Target {
        &self.transition
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;
    use console::types::Field;
    use snarkvm_algorithms::snark::varuna::VarunaVersion;
    use snarkvm_ledger_query::Query;
    use snarkvm_ledger_store::{BlockStore, StorageMode, helpers::memory::BlockMemory};
    use snarkvm_synthesizer_process::Process;

    use std::sync::OnceLock;

    type CurrentNetwork = console::network::MainnetV0;
    type CurrentAleo = snarkvm_circuit::network::AleoV0;

    /// Returns `fee` with a record commitments root in place of its root, with the same field element.
    pub(crate) fn with_commitments_root(fee: &Fee<CurrentNetwork>) -> Fee<CurrentNetwork> {
        let root = InclusionRoot::Commitments(fee.inclusion_root().to_field().into());
        Fee::from_unchecked(fee.transition().clone(), root, fee.authorization().clone())
    }

    /// Returns a private fee for a fixed ID.
    ///
    /// Every call returns the same fee. It does not depend on `_rng`, and `_rng` is not advanced.
    pub fn sample_fee_private_hardcoded(_rng: &mut TestRng) -> Fee<CurrentNetwork> {
        static INSTANCE: OnceLock<Fee<CurrentNetwork>> = OnceLock::new();
        INSTANCE
            .get_or_init(|| {
                let key = crate::test_helpers::genesis_fixture_key();
                crate::test_helpers::sample_fixture("fee-private", &key, |rng| {
                    // Sample a deployment or execution ID.
                    let deployment_or_execution_id = Field::rand(rng);
                    // Sample a fee.
                    sample_fee_private(deployment_or_execution_id, rng)
                })
            })
            .clone()
    }

    /// Samples a random private fee.
    pub fn sample_fee_private(
        deployment_or_execution_id: Field<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Fee<CurrentNetwork> {
        // Sample the genesis block, transaction, and private key.
        let (block, transaction, private_key) = crate::test_helpers::sample_genesis_block_and_components(rng);
        // Retrieve a credits record.
        let credits = transaction.records().next().unwrap().1.clone();
        // Decrypt the record.
        let credits = credits.decrypt(&private_key.try_into().unwrap()).unwrap();
        // Sample a base fee in microcredits.
        let base_fee_in_microcredits = 10_000_000;
        // Sample a priority fee in microcredits.
        let priority_fee_in_microcredits = 1_000;

        // Initialize the process.
        let process = Process::load().unwrap();
        // Authorize the fee.
        let authorization = process
            .authorize_fee_private::<CurrentAleo, _>(
                &private_key,
                credits,
                base_fee_in_microcredits,
                priority_fee_in_microcredits,
                deployment_or_execution_id,
                rng,
            )
            .unwrap();

        // Construct the fee trace.
        let (_, mut trace) = process.execute::<CurrentAleo, _>(authorization, rng).unwrap();

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        // Insert the block into the block store.
        // Note: This is a testing-only hack to adhere to Rust's dependency cycle rules.
        block_store.insert(&FromStr::from_str(&block.to_string()).unwrap()).unwrap();

        // Prepare the assignments.
        trace.prepare(&Query::from(block_store)).unwrap();
        // Compute the proof and construct the fee.
        let fee = trace.prove_fee::<CurrentAleo, _>(VarunaVersion::V1, rng).unwrap();

        // Convert the fee.
        // Note: This is a testing-only hack to adhere to Rust's dependency cycle rules.
        Fee::from_str(&fee.to_string()).unwrap()
    }

    /// Returns a public fee for a fixed ID.
    ///
    /// Every call returns the same fee. It does not depend on `_rng`, and `_rng` is not advanced.
    pub fn sample_fee_public_hardcoded(_rng: &mut TestRng) -> Fee<CurrentNetwork> {
        static INSTANCE: OnceLock<Fee<CurrentNetwork>> = OnceLock::new();
        INSTANCE
            .get_or_init(|| {
                let key = crate::test_helpers::genesis_fixture_key();
                crate::test_helpers::sample_fixture("fee-public", &key, |rng| {
                    // Sample a deployment or execution ID.
                    let deployment_or_execution_id = Field::rand(rng);
                    // Sample a fee.
                    sample_fee_public(deployment_or_execution_id, rng)
                })
            })
            .clone()
    }

    /// Samples a random public fee.
    pub fn sample_fee_public(
        deployment_or_execution_id: Field<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Fee<CurrentNetwork> {
        sample_fee_public_pair(deployment_or_execution_id, rng).0
    }

    /// Returns a public fee authorized by a signature for a fixed ID.
    ///
    /// Every call returns the same fee. It does not depend on `_rng`, and `_rng` is not advanced.
    pub fn sample_fee_public_signature_hardcoded(_rng: &mut TestRng) -> Fee<CurrentNetwork> {
        static INSTANCE: OnceLock<Fee<CurrentNetwork>> = OnceLock::new();
        INSTANCE
            .get_or_init(|| {
                let key = crate::test_helpers::genesis_fixture_key();
                crate::test_helpers::sample_fixture("fee-public-signature", &key, |rng| {
                    // Sample a deployment or execution ID.
                    let deployment_or_execution_id = Field::rand(rng);
                    // Sample a fee.
                    sample_fee_public_signature(deployment_or_execution_id, rng)
                })
            })
            .clone()
    }

    /// Samples a random public fee authorized by a signature.
    pub fn sample_fee_public_signature(
        deployment_or_execution_id: Field<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Fee<CurrentNetwork> {
        sample_fee_public_kinds(deployment_or_execution_id, false, rng).1
    }

    /// Samples a public fee authorized by a proof and the same fee authorized by a signature, over one transition.
    pub fn sample_fee_public_pair(
        deployment_or_execution_id: Field<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> (Fee<CurrentNetwork>, Fee<CurrentNetwork>) {
        let (proof_fee, signature_fee) = sample_fee_public_kinds(deployment_or_execution_id, true, rng);
        // The proof fee is present, because the call asks for it.
        (proof_fee.unwrap(), signature_fee)
    }

    /// Samples a public fee authorized by a signature. If `with_proof` is set, also returns the same fee authorized by
    /// a proof, over the same transition.
    fn sample_fee_public_kinds(
        deployment_or_execution_id: Field<CurrentNetwork>,
        with_proof: bool,
        rng: &mut TestRng,
    ) -> (Option<Fee<CurrentNetwork>>, Fee<CurrentNetwork>) {
        // Sample the genesis block and private key.
        let (block, _, private_key) = crate::test_helpers::sample_genesis_block_and_components(rng);
        // Set the base fee amount.
        let base_fee = 10_000_000;
        // Set the priority fee amount.
        let priority_fee = 1_000;

        // Initialize the process.
        let process = Process::load().unwrap();
        // Authorize the fee.
        let authorization = process
            .authorize_fee_public::<CurrentAleo, _>(
                &private_key,
                base_fee,
                priority_fee,
                deployment_or_execution_id,
                rng,
            )
            .unwrap();
        // Retrieve the signed request.
        let request = authorization.peek_next().unwrap();
        // Construct the fee trace.
        let (_, mut trace) = process.execute::<CurrentAleo, _>(authorization, rng).unwrap();

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();
        // Insert the block into the block store.
        // Note: This is a testing-only hack to adhere to Rust's dependency cycle rules.
        block_store.insert(&FromStr::from_str(&block.to_string()).unwrap()).unwrap();

        // Prepare the assignments.
        trace.prepare(&Query::from(block_store)).unwrap();
        // Compute the proof and construct the fee, if requested.
        let proof_fee = with_proof.then(|| trace.prove_fee::<CurrentAleo, _>(VarunaVersion::V1, rng).unwrap());
        // Sign the fee.
        let signature_fee = trace.sign_fee(&request).unwrap();

        // Convert the fees.
        // Note: This is a testing-only hack to adhere to Rust's dependency cycle rules.
        let proof_fee = proof_fee.map(|fee| Fee::from_str(&fee.to_string()).unwrap());
        (proof_fee, Fee::from_str(&signature_fee.to_string()).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transaction;

    type CurrentNetwork = console::network::MainnetV0;

    /// Every kind that carries data is boxed, so the signature kind does not enlarge `Fee` or `Transaction`: the
    /// authorization is a tag and a pointer, and is no larger than the optional proof alone.
    #[test]
    fn check_fee_authorization_size() {
        use std::mem::size_of;

        assert_eq!(size_of::<FeeAuthorization<CurrentNetwork>>(), 16);
        assert!(size_of::<FeeAuthorization<CurrentNetwork>>() <= size_of::<Option<Proof<CurrentNetwork>>>());
        // A `Fee` holds nothing of the signature inline.
        assert!(
            size_of::<Fee<CurrentNetwork>>()
                < size_of::<Transition<CurrentNetwork>>()
                    + size_of::<<CurrentNetwork as Network>::StateRoot>()
                    + size_of::<(Signature<CurrentNetwork>, Field<CurrentNetwork>)>()
        );
    }

    /// A proof fee and a signature fee over one transition give the same transaction ID, because the transaction
    /// ID covers transition IDs only.
    #[test]
    fn test_transaction_id_is_independent_of_authorization() {
        let rng = &mut TestRng::default();

        let (proof_fee, signature_fee) = test_helpers::sample_fee_public_pair(Field::rand(rng), rng);
        assert_eq!(proof_fee.transition(), signature_fee.transition());
        assert_ne!(proof_fee, signature_fee);
        assert!(proof_fee.proof().is_some() && proof_fee.signature().is_none());
        assert!(signature_fee.signature().is_some() && signature_fee.proof().is_none());

        // The fee transactions.
        let proof_transaction = Transaction::from_fee(proof_fee.clone()).unwrap();
        let signature_transaction = Transaction::from_fee(signature_fee.clone()).unwrap();
        assert_eq!(proof_transaction.id(), signature_transaction.id());

        // The execution transactions.
        let execution = crate::transaction::test_helpers::sample_execution(rng, 0);
        let proof_transaction = Transaction::from_execution(execution.clone(), Some(proof_fee)).unwrap();
        let signature_transaction = Transaction::from_execution(execution, Some(signature_fee)).unwrap();
        assert_eq!(proof_transaction.id(), signature_transaction.id());
    }

    /// `Fee::from` refuses the signature kind for `fee_private`.
    #[test]
    fn test_from_refuses_signature_for_fee_private() {
        let rng = &mut TestRng::default();

        let private_fee = test_helpers::sample_fee_private_hardcoded(rng);
        let signature_fee = test_helpers::sample_fee_public_signature_hardcoded(rng);

        let result = Fee::<CurrentNetwork>::from(
            private_fee.transition().clone(),
            private_fee.inclusion_root(),
            signature_fee.authorization().clone(),
        );
        assert_eq!(result.unwrap_err().to_string(), "A 'fee_private' transition cannot be authorized by a signature");

        // The proof kind and no authorization are accepted for both functions.
        for transition in [private_fee.transition(), signature_fee.transition()] {
            assert!(Fee::from(transition.clone(), Default::default(), private_fee.authorization().clone()).is_ok());
            assert!(Fee::from(transition.clone(), Default::default(), FeeAuthorization::None).is_ok());
        }
        assert!(
            Fee::from(signature_fee.transition().clone(), Default::default(), signature_fee.authorization().clone())
                .is_ok()
        );
    }
}
