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

mod deployment;
pub use deployment::*;

mod execution;
pub use execution::*;

mod fee;
pub use fee::*;

mod inclusion_root;
pub use inclusion_root::*;

mod builtin;
pub use builtin::*;

mod intent;
pub use console::account::Identity;
pub(crate) use intent::serialize::{TransactionJson, check_fields};
pub use intent::{BuiltinScheme, IntentAction, IntentBody, IntentHeader, SignedIntent};

mod signed_execution;
pub use signed_execution::*;

mod bytes;
mod merkle;
mod serialize;
mod string;

use crate::Transition;
use console::{
    network::prelude::*,
    program::{
        Ciphertext,
        DeploymentTree,
        ExecutionTree,
        ProgramOwner,
        Record,
        TRANSACTION_DEPTH,
        TransactionLeaf,
        TransactionPath,
        TransactionTree,
    },
    types::{Field, Group, U64},
};

type DeploymentID<N> = Field<N>;
type ExecutionID<N> = Field<N>;

#[derive(Clone, PartialEq, Eq)]
pub enum Transaction<N: Network> {
    /// The deploy transaction publishes an Aleo program to the network.
    Deploy(N::TransactionID, DeploymentID<N>, ProgramOwner<N>, Box<Deployment<N>>, Fee<N>),
    /// The execute transaction represents a call to an Aleo program.
    Execute(N::TransactionID, ExecutionID<N>, Box<Execution<N>>, Option<Fee<N>>),
    /// The fee transaction represents a fee paid to the network, used for rejected transactions.
    Fee(N::TransactionID, Fee<N>),
    /// The built-in transaction authorizes an action that the node runs in its own code, and its fee, with one
    /// account signature.
    Builtin(N::TransactionID, Box<SignedBuiltin<N>>),
    /// The signed execution authorizes a call of a program function and its fee with one account signature,
    /// in place of a proof.
    SignedExecution(N::TransactionID, Box<SignedExecution<N>>),
}

impl<N: Network> Transaction<N> {
    /// Initializes a new deployment transaction.
    pub fn from_deployment(owner: ProgramOwner<N>, deployment: Deployment<N>, fee: Fee<N>) -> Result<Self> {
        // Ensure the transaction is not empty.
        ensure!(!deployment.program().functions().is_empty(), "Attempted to create an empty deployment transaction");
        // Compute the deployment tree.
        let deployment_tree = Self::deployment_tree(&deployment)?;
        // Compute the deployment ID.
        let deployment_id = *deployment_tree.root();
        // Compute the transaction ID
        let transaction_id = *Self::transaction_tree(deployment_tree, Some(&fee))?.root();
        // Ensure the owner signed the correct transaction ID.
        ensure!(owner.verify(deployment_id), "Attempted to create a deployment transaction with an invalid owner");
        // Ensure the owner matches the program owner in the deployment, if it exists.
        if let Some(program_owner) = deployment.program_owner() {
            ensure!(
                owner.address() == program_owner,
                "Attempted to create a deployment transaction with a provided owner '{}' and deployment owner '{}' that do not match",
                owner.address(),
                program_owner
            )
        }
        // Construct the deployment transaction.
        Ok(Self::Deploy(transaction_id.into(), deployment_id, owner, Box::new(deployment), fee))
    }

    /// Initializes a new execution transaction.
    pub fn from_execution(execution: Execution<N>, fee: Option<Fee<N>>) -> Result<Self> {
        // Ensure the transaction is not empty.
        ensure!(!execution.is_empty(), "Attempted to create an empty execution transaction");
        // Compute the execution tree.
        let execution_tree = Self::execution_tree(&execution)?;
        // Compute the execution ID.
        let execution_id = *execution_tree.root();
        // Compute the transaction ID.
        let transaction_id = *Self::transaction_tree(execution_tree, fee.as_ref())?.root();
        // Construct the execution transaction.
        Ok(Self::Execute(transaction_id.into(), execution_id, Box::new(execution), fee))
    }

    /// Initializes a new fee transaction.
    pub fn from_fee(fee: Fee<N>) -> Result<Self> {
        // Ensure the fee is nonzero.
        ensure!(!fee.is_zero()?, "Attempted to create a zero fee transaction");
        // Compute the transaction ID.
        let id = *Self::fee_tree(&fee)?.root();
        // Construct the execution transaction.
        Ok(Self::Fee(id.into(), fee))
    }

    /// Converts a signed wallet intent into its typed transaction.
    pub fn from_intent(signed: SignedIntent<N>) -> Result<Self> {
        let header = signed.body.header();
        match signed.body.action {
            IntentAction::Call(call) => Self::from_signed_execution(SignedExecution {
                body: SignedExecutionBody { header, call },
                authorization: signed.authorization,
            }),
            IntentAction::ProtocolVote(vote) => Self::from_builtin(SignedBuiltin {
                body: BuiltinBody { header, action: BuiltinAction::ProtocolVote(vote) },
                authorization: signed.authorization,
            }),
        }
    }

    pub const fn is_signed(&self) -> bool {
        self.is_builtin() || self.is_signed_execution()
    }

    /// Initializes a new built-in transaction from a signed intent, verifying it and its signature.
    pub fn from_builtin(signed: SignedBuiltin<N>) -> Result<Self> {
        signed.verify()?;
        // Compute the transaction ID.
        let id = *Self::builtin_tree(&signed.body)?.root();
        // Construct the built-in transaction.
        Ok(Self::Builtin(id.into(), Box::new(signed)))
    }

    /// Initializes a new signed execution from a signed intent, verifying its signature. This does not
    /// check the call (see `SignedExecution::verify_authorization`); `VM::check_transaction` does.
    pub fn from_signed_execution(signed: SignedExecution<N>) -> Result<Self> {
        signed.verify_authorization()?;
        // Compute the transaction ID.
        let id = *Self::signed_execution_tree(&signed.body)?.root();
        // Construct the signed execution.
        Ok(Self::SignedExecution(id.into(), Box::new(signed)))
    }
}

impl<N: Network> Transaction<N> {
    /// Returns `true` if the transaction is a deploy transaction.
    #[inline]
    pub const fn is_deploy(&self) -> bool {
        matches!(self, Self::Deploy(..))
    }

    /// Returns `true` if the transaction is an execute transaction.
    #[inline]
    pub const fn is_execute(&self) -> bool {
        matches!(self, Self::Execute(..))
    }

    /// Returns `true` if the transaction is a fee transaction.
    #[inline]
    pub const fn is_fee(&self) -> bool {
        matches!(self, Self::Fee(..))
    }

    /// Returns `true` if the transaction is a built-in transaction.
    #[inline]
    pub const fn is_builtin(&self) -> bool {
        matches!(self, Self::Builtin(..))
    }

    /// Returns `true` if the transaction is a signed execution.
    #[inline]
    pub const fn is_signed_execution(&self) -> bool {
        matches!(self, Self::SignedExecution(..))
    }
}

impl<N: Network> Transaction<N> {
    /// Returns `true` if this transaction contains a call to `credits.aleo/split`.
    #[inline]
    pub fn contains_split(&self) -> bool {
        match self {
            // Case 1 - The transaction contains a transition that calls 'credits.aleo/split'.
            Transaction::Execute(_, _, execution, _) => execution.transitions().any(|transition| transition.is_split()),
            // Otherwise, return 'false'.
            _ => false,
        }
    }

    /// Returns `true` if this transaction contains a call to `credits.aleo/upgrade`.
    #[inline]
    pub fn contains_upgrade(&self) -> bool {
        match self {
            // Case 1 - The transaction contains a transition that calls 'credits.aleo/upgrade'.
            Transaction::Execute(_, _, execution, _) => {
                execution.transitions().any(|transition| transition.is_upgrade())
            }
            // Otherwise, return 'false'.
            _ => false,
        }
    }
}

impl<N: Network> Transaction<N> {
    /// Returns `Some(owner)` if the transaction is a deployment. Otherwise, returns `None`.
    #[inline]
    pub fn owner(&self) -> Option<&ProgramOwner<N>> {
        match self {
            Self::Deploy(_, _, owner, _, _) => Some(owner),
            _ => None,
        }
    }

    /// Returns `Some(deployment)` if the transaction is a deployment. Otherwise, returns `None`.
    #[inline]
    pub fn deployment(&self) -> Option<&Deployment<N>> {
        match self {
            Self::Deploy(_, _, _, deployment, _) => Some(deployment.as_ref()),
            _ => None,
        }
    }

    /// Returns `Some(execution)` if the transaction is an execution. Otherwise, returns `None`.
    #[inline]
    pub fn execution(&self) -> Option<&Execution<N>> {
        match self {
            Self::Execute(_, _, execution, _) => Some(execution),
            _ => None,
        }
    }

    /// Returns `Some(signed)` if the transaction is a built-in transaction. Otherwise, returns `None`.
    #[inline]
    pub fn builtin(&self) -> Option<&SignedBuiltin<N>> {
        match self {
            Self::Builtin(_, signed) => Some(signed),
            _ => None,
        }
    }

    /// Returns `Some(signed)` if the transaction is a signed execution. Otherwise, returns `None`.
    #[inline]
    pub fn signed_execution(&self) -> Option<&SignedExecution<N>> {
        match self {
            Self::SignedExecution(_, signed) => Some(signed),
            _ => None,
        }
    }

    /// Returns the protocol vote if the transaction is a `protocol_vote` built-in transaction. Otherwise, returns
    /// `None`.
    #[inline]
    pub fn protocol_vote(&self) -> Option<&ProtocolVote<N>> {
        match self {
            Self::Builtin(_, signed) => match &signed.body.action {
                BuiltinAction::ProtocolVote(vote) => Some(vote),
            },
            _ => None,
        }
    }

    /// Returns the roots that the transaction refers to: the inclusion roots of its execution and of its fee, or
    /// the global state root in the body of its built-in transaction or signed execution.
    pub fn inclusion_roots(&self) -> impl Iterator<Item = InclusionRoot<N>> + use<N> {
        let roots = match self {
            Self::Deploy(_, _, _, _, fee) | Self::Fee(_, fee) => [Some(fee.inclusion_root()), None],
            Self::Execute(_, _, execution, fee) => {
                [Some(execution.inclusion_root()), fee.as_ref().map(Fee::inclusion_root)]
            }
            Self::Builtin(_, signed) => [Some(InclusionRoot::State(signed.body.header.state_root)), None],
            Self::SignedExecution(_, signed) => [Some(InclusionRoot::State(signed.body.header.state_root)), None],
        };
        roots.into_iter().flatten()
    }

    /// Returns the header of the body, if the transaction is a signed transaction: one that an account
    /// signature authorizes in place of a proof.
    pub fn intent_header(&self) -> Option<&IntentHeader<N>> {
        match self {
            Self::Deploy(..) | Self::Execute(..) | Self::Fee(..) => None,
            Self::Builtin(_, signed) => Some(&signed.body.header),
            Self::SignedExecution(_, signed) => Some(&signed.body.header),
        }
    }
}

/// A helper enum for iterators and consuming iterators over a transaction.
enum IterWrap<T, I1: Iterator<Item = T>, I2: Iterator<Item = T>, I3: Iterator<Item = T>> {
    Deploy(I1),
    Execute(I2),
    Fee(I3),
}

impl<T, I1: Iterator<Item = T>, I2: Iterator<Item = T>, I3: Iterator<Item = T>> Iterator for IterWrap<T, I1, I2, I3> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deploy(iter) => iter.next(),
            Self::Execute(iter) => iter.next(),
            Self::Fee(iter) => iter.next(),
        }
    }
}

impl<T, I1: DoubleEndedIterator<Item = T>, I2: DoubleEndedIterator<Item = T>, I3: DoubleEndedIterator<Item = T>>
    DoubleEndedIterator for IterWrap<T, I1, I2, I3>
{
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deploy(iter) => iter.next_back(),
            Self::Execute(iter) => iter.next_back(),
            Self::Fee(iter) => iter.next_back(),
        }
    }
}

impl<N: Network> Transaction<N> {
    /// Returns the transaction ID.
    pub const fn id(&self) -> N::TransactionID {
        match self {
            Self::Deploy(id, ..) => *id,
            Self::Execute(id, ..) => *id,
            Self::Fee(id, ..) | Self::Builtin(id, ..) | Self::SignedExecution(id, ..) => *id,
        }
    }

    /// Returns the transaction total fee.
    pub fn fee_amount(&self) -> Result<U64<N>> {
        match self {
            Self::Deploy(_, _, _, _, fee) => fee.amount(),
            Self::Execute(_, _, _, Some(fee)) => fee.amount(),
            Self::Execute(_, _, _, None) => Ok(U64::zero()),
            Self::Fee(_, fee) => fee.amount(),
            Self::Builtin(_, signed) => Ok(U64::new(signed.body.header.total_fee()?)),
            Self::SignedExecution(_, signed) => Ok(U64::new(signed.body.header.total_fee()?)),
        }
    }

    /// Returns the transaction base fee.
    pub fn base_fee_amount(&self) -> Result<U64<N>> {
        match self {
            Self::Deploy(_, _, _, _, fee) => fee.base_amount(),
            Self::Execute(_, _, _, Some(fee)) => fee.base_amount(),
            Self::Execute(_, _, _, None) => Ok(U64::zero()),
            Self::Fee(_, fee) => fee.base_amount(),
            Self::Builtin(_, signed) => Ok(U64::new(signed.body.header.base_fee)),
            Self::SignedExecution(_, signed) => Ok(U64::new(signed.body.header.base_fee)),
        }
    }

    /// Returns the transaction priority fee.
    pub fn priority_fee_amount(&self) -> Result<U64<N>> {
        match self {
            Self::Deploy(_, _, _, _, fee) => fee.priority_amount(),
            Self::Execute(_, _, _, Some(fee)) => fee.priority_amount(),
            Self::Execute(_, _, _, None) => Ok(U64::zero()),
            Self::Fee(_, fee) => fee.priority_amount(),
            Self::Builtin(_, signed) => Ok(U64::new(signed.body.header.priority_fee)),
            Self::SignedExecution(_, signed) => Ok(U64::new(signed.body.header.priority_fee)),
        }
    }

    /// Returns the fee transition. A built-in transaction and a signed execution pay their fee without a
    /// transition.
    pub fn fee_transition(&self) -> Option<Fee<N>> {
        match self {
            Self::Deploy(_, _, _, _, fee) => Some(fee.clone()),
            Self::Execute(_, _, _, fee) => fee.clone(),
            Self::Fee(_, fee) => Some(fee.clone()),
            Self::Builtin(..) | Self::SignedExecution(..) => None,
        }
    }
}

impl<N: Network> Transaction<N> {
    /// Returns `true` if the transaction contains the given transition ID.
    pub fn contains_transition(&self, transition_id: &N::TransitionID) -> bool {
        match self {
            // Check the fee.
            Self::Deploy(_, _, _, _, fee) => fee.id() == transition_id,
            // Check the execution and fee.
            Self::Execute(_, _, execution, fee) => {
                execution.contains_transition(transition_id)
                    || fee.as_ref().is_some_and(|fee| fee.id() == transition_id)
            }
            // Check the fee.
            Self::Fee(_, fee) => fee.id() == transition_id,
            // A built-in transaction and a signed execution have no transitions.
            Self::Builtin(..) | Self::SignedExecution(..) => false,
        }
    }

    /// Returns `true` if the transaction contains the given serial number.
    pub fn contains_serial_number(&self, serial_number: &Field<N>) -> bool {
        self.transitions().any(|transition| transition.contains_serial_number(serial_number))
    }

    /// Returns `true` if the transaction contains the given commitment.
    pub fn contains_commitment(&self, commitment: &Field<N>) -> bool {
        self.transitions().any(|transition| transition.contains_commitment(commitment))
    }
}

impl<N: Network> Transaction<N> {
    /// Returns the transition with the corresponding transition ID, if it exists.
    pub fn find_transition(&self, transition_id: &N::TransitionID) -> Option<&Transition<N>> {
        match self {
            // Check the fee.
            Self::Deploy(_, _, _, _, fee) => match fee.id() == transition_id {
                true => Some(fee.transition()),
                false => None,
            },
            // Check the execution and fee.
            Self::Execute(_, _, execution, fee) => execution.get_transition(transition_id).or_else(|| {
                fee.as_ref().and_then(|fee| match fee.id() == transition_id {
                    true => Some(fee.transition()),
                    false => None,
                })
            }),
            // Check the fee.
            Self::Fee(_, fee) => match fee.id() == transition_id {
                true => Some(fee.transition()),
                false => None,
            },
            // A built-in transaction and a signed execution have no transitions.
            Self::Builtin(..) | Self::SignedExecution(..) => None,
        }
    }

    /// Returns the transition for the given serial number, if it exists.
    pub fn find_transition_for_serial_number(&self, serial_number: &Field<N>) -> Option<&Transition<N>> {
        self.transitions().find(|transition| transition.contains_serial_number(serial_number))
    }

    /// Returns the transition for the given commitment, if it exists.
    pub fn find_transition_for_commitment(&self, commitment: &Field<N>) -> Option<&Transition<N>> {
        self.transitions().find(|transition| transition.contains_commitment(commitment))
    }

    /// Returns the record with the corresponding commitment, if it exists.
    pub fn find_record(&self, commitment: &Field<N>) -> Option<&Record<N, Ciphertext<N>>> {
        self.transitions().find_map(|transition| transition.find_record(commitment))
    }
}

impl<N: Network> Transaction<N> {
    /// Returns an iterator over the transition IDs, for all transitions.
    pub fn transition_ids(&self) -> impl '_ + DoubleEndedIterator<Item = &N::TransitionID> {
        self.transitions().map(Transition::id)
    }

    /// Returns an iterator over all transitions.
    pub fn transitions(&self) -> impl '_ + DoubleEndedIterator<Item = &Transition<N>> {
        match self {
            Self::Deploy(_, _, _, _, fee) => IterWrap::Deploy(Some(fee.transition()).into_iter()),
            Self::Execute(_, _, execution, fee) => {
                IterWrap::Execute(execution.transitions().chain(fee.as_ref().map(|fee| fee.transition())))
            }
            Self::Fee(_, fee) => IterWrap::Fee(Some(fee.transition()).into_iter()),
            Self::Builtin(..) | Self::SignedExecution(..) => IterWrap::Fee(None.into_iter()),
        }
    }

    /* Input */

    /// Returns an iterator over the input IDs, for all transition inputs that are records.
    pub fn input_ids(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transitions().flat_map(Transition::input_ids)
    }

    /// Returns an iterator over the serial numbers, for all transition inputs that are records.
    pub fn serial_numbers(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transitions().flat_map(Transition::serial_numbers)
    }

    /// Returns an iterator over the tags, for all transition inputs that are records.
    pub fn tags(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transitions().flat_map(Transition::tags)
    }

    /* Output */

    /// Returns an iterator over the output IDs, for all transition inputs that are records.
    pub fn output_ids(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transitions().flat_map(Transition::output_ids)
    }

    /// Returns an iterator over the commitments, for all transition outputs that are records.
    pub fn commitments(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transitions().flat_map(Transition::commitments)
    }

    /// Returns an iterator over the records, for all transition outputs that are records.
    pub fn records(&self) -> impl '_ + Iterator<Item = (&Field<N>, &Record<N, Ciphertext<N>>)> {
        self.transitions().flat_map(Transition::records)
    }

    /// Returns an iterator over the nonces, for all transition outputs that are records.
    pub fn nonces(&self) -> impl '_ + Iterator<Item = &Group<N>> {
        self.transitions().flat_map(Transition::nonces)
    }

    /// Returns an iterator over the transition public keys, for all transitions.
    pub fn transition_public_keys(&self) -> impl '_ + DoubleEndedIterator<Item = &Group<N>> {
        self.transitions().map(Transition::tpk)
    }

    /// Returns an iterator over the transition commitments, for all transitions.
    pub fn transition_commitments(&self) -> impl '_ + DoubleEndedIterator<Item = &Field<N>> {
        self.transitions().map(Transition::tcm)
    }
}

impl<N: Network> Transaction<N> {
    /// Returns a consuming iterator over the transition IDs, for all transitions.
    pub fn into_transition_ids(self) -> impl Iterator<Item = N::TransitionID> {
        self.into_transitions().map(Transition::into_id)
    }

    /// Returns a consuming iterator over all transitions.
    pub fn into_transitions(self) -> impl DoubleEndedIterator<Item = Transition<N>> {
        match self {
            Self::Deploy(_, _, _, _, fee) => IterWrap::Deploy(Some(fee.into_transition()).into_iter()),
            Self::Execute(_, _, execution, fee) => {
                IterWrap::Execute(execution.into_transitions().chain(fee.map(|fee| fee.into_transition())))
            }
            Self::Fee(_, fee) => IterWrap::Fee(Some(fee.into_transition()).into_iter()),
            Self::Builtin(..) | Self::SignedExecution(..) => IterWrap::Fee(None.into_iter()),
        }
    }

    /// Returns a consuming iterator over the transition public keys, for all transitions.
    pub fn into_transition_public_keys(self) -> impl DoubleEndedIterator<Item = Group<N>> {
        self.into_transitions().map(Transition::into_tpk)
    }

    /// Returns a consuming iterator over the tags, for all transition inputs that are records.
    pub fn into_tags(self) -> impl Iterator<Item = Field<N>> {
        self.into_transitions().flat_map(Transition::into_tags)
    }

    /// Returns a consuming iterator over the serial numbers, for all transition inputs that are records.
    pub fn into_serial_numbers(self) -> impl Iterator<Item = Field<N>> {
        self.into_transitions().flat_map(Transition::into_serial_numbers)
    }

    /// Returns a consuming iterator over the commitments, for all transition outputs that are records.
    pub fn into_commitments(self) -> impl Iterator<Item = Field<N>> {
        self.into_transitions().flat_map(Transition::into_commitments)
    }

    /// Returns a consuming iterator over the records, for all transition outputs that are records.
    pub fn into_records(self) -> impl Iterator<Item = (Field<N>, Record<N, Ciphertext<N>>)> {
        self.into_transitions().flat_map(Transition::into_records)
    }

    /// Returns a consuming iterator over the nonces, for all transition outputs that are records.
    pub fn into_nonces(self) -> impl Iterator<Item = Group<N>> {
        self.into_transitions().flat_map(Transition::into_nonces)
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;
    use console::{
        account::PrivateKey,
        network::MainnetV0,
        program::{Identifier, Literal, Plaintext, ProgramID, ProgramOwner},
        types::Address,
    };

    pub(crate) use super::{
        execution::test_helpers::{sample_execution, with_commitments_root as execution_with_commitments_root},
        fee::test_helpers::with_commitments_root as fee_with_commitments_root,
    };

    type CurrentNetwork = MainnetV0;

    /// Samples a random deployment and the private key that signs its program owner.
    pub(crate) fn sample_deployment_and_private_key(
        version: u8,
        edition: u16,
        has_translation_keys: bool,
        rng: &mut TestRng,
    ) -> (Deployment<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
        // Sample a private key.
        let private_key = PrivateKey::new(rng).unwrap();
        // Sample a deployment.
        let deployment = match (version, has_translation_keys) {
            (1, false) => crate::transaction::deployment::test_helpers::sample_deployment_v1(edition, rng),
            (2, false) => {
                let mut deployment =
                    crate::transaction::deployment::test_helpers::sample_deployment_v2_without_translation_keys(
                        edition, rng,
                    );
                // Set the program owner to the address of the private key.
                deployment.set_program_owner_raw(Some(Address::try_from(&private_key).unwrap()));
                deployment
            }
            (2, true) => {
                let mut deployment =
                    crate::transaction::deployment::test_helpers::sample_deployment_v2_with_translation_keys(
                        edition, rng,
                    );
                // Set the program owner to the address of the private key.
                deployment.set_program_owner_raw(Some(Address::try_from(&private_key).unwrap()));
                deployment
            }
            (3, _) => {
                // V3 is an amendment - uses the same program as V2 but with new VKs and no program_owner.
                crate::transaction::deployment::test_helpers::sample_deployment_v3(edition, rng)
            }
            _ => panic!("Invalid deployment version ({version}) or translation keys combination."),
        };

        (deployment, private_key)
    }

    /// Samples a random deployment transaction with a private or public fee.
    ///
    /// For version 1, the n-th call on a thread for an edition and a fee kind returns the n-th such transaction,
    /// which is the same in every test process of the binary. It does not depend on `rng`, and `rng` is not advanced.
    /// A version 1 deployment has edition 0 or 1, so the test processes can share these transactions.
    pub fn sample_deployment_transaction(
        version: u8,
        edition: u16,
        has_translation_keys: bool,
        is_fee_private: bool,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        if version != 1 || has_translation_keys {
            return build_deployment_transaction(version, edition, has_translation_keys, is_fee_private, rng);
        }
        let edition = edition % 2;
        let name = format!("deploy-v1-edition-{edition}-private-fee-{is_fee_private}");
        crate::test_helpers::sample_nth_fixture(&name, &crate::test_helpers::genesis_fixture_key(), |rng| {
            build_deployment_transaction(version, edition, has_translation_keys, is_fee_private, rng)
        })
    }

    /// Builds a deployment transaction with a private or public fee.
    fn build_deployment_transaction(
        version: u8,
        edition: u16,
        has_translation_keys: bool,
        is_fee_private: bool,
        rng: &mut TestRng,
    ) -> Transaction<CurrentNetwork> {
        // Sample a deployment and the private key that signs its program owner.
        let (deployment, private_key) = sample_deployment_and_private_key(version, edition, has_translation_keys, rng);

        // Compute the deployment ID.
        let deployment_id = deployment.to_deployment_id().unwrap();
        // Construct a program owner (the transaction signer).
        let owner = ProgramOwner::new(&private_key, deployment_id, rng).unwrap();

        // Sample the fee.
        let fee = match is_fee_private {
            true => crate::transaction::fee::test_helpers::sample_fee_private(deployment_id, rng),
            false => crate::transaction::fee::test_helpers::sample_fee_public(deployment_id, rng),
        };

        // Construct a deployment transaction.
        Transaction::from_deployment(owner, deployment, fee).unwrap()
    }

    /// Returns an execution transaction with a private or public fee.
    ///
    /// The n-th call on a thread for a fee kind returns the n-th such transaction,
    /// which is the same in every test process of the binary. It does not depend on `_rng`, and `_rng` is not advanced.
    pub fn sample_execution_transaction_with_fee(
        is_fee_private: bool,
        _rng: &mut TestRng,
        index: usize,
    ) -> Transaction<CurrentNetwork> {
        let name = format!("execute-{index}-private-fee-{is_fee_private}");
        crate::test_helpers::sample_nth_fixture(&name, &crate::test_helpers::genesis_fixture_key(), |rng| {
            build_execution_transaction_with_fee(is_fee_private, rng, index)
        })
    }

    /// Builds an execution transaction with a private or public fee.
    pub(crate) fn build_execution_transaction_with_fee(
        is_fee_private: bool,
        rng: &mut TestRng,
        index: usize,
    ) -> Transaction<CurrentNetwork> {
        // Sample an execution.
        let execution = sample_execution(rng, index);
        // Compute the execution ID.
        let execution_id = execution.to_execution_id().unwrap();

        // Sample the fee.
        let fee = match is_fee_private {
            true => crate::transaction::fee::test_helpers::sample_fee_private(execution_id, rng),
            false => crate::transaction::fee::test_helpers::sample_fee_public(execution_id, rng),
        };

        // Construct an execution transaction.
        Transaction::from_execution(execution, Some(fee)).unwrap()
    }

    /// Returns the fee transaction of `sample_fee_private_hardcoded`.
    pub fn sample_private_fee_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        // Sample a fee.
        let fee = crate::transaction::fee::test_helpers::sample_fee_private_hardcoded(rng);
        // Construct a fee transaction.
        Transaction::from_fee(fee).unwrap()
    }

    /// Returns the fee transaction of `sample_fee_public_hardcoded`.
    pub fn sample_fee_public_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        // Sample a fee.
        let fee = crate::transaction::fee::test_helpers::sample_fee_public_hardcoded(rng);
        // Construct a fee transaction.
        Transaction::from_fee(fee).unwrap()
    }

    /// Samples a built-in transaction of `protocol_vote` from a random signer, with two entries.
    pub fn sample_builtin_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        let vote = ProofSwitchVote {
            network_id: CurrentNetwork::ID,
            system: ProofSystem::Varuna,
            action: ProofSwitchVote::ACTION_DISABLE,
            nonce: rng.random(),
            expires: rng.random(),
        };
        let fields = vote.to_fields::<CurrentNetwork>().unwrap();
        let entries = (0..2)
            .map(|_| {
                let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
                (Address::try_from(&key).unwrap(), key.sign(&fields, rng).unwrap())
            })
            .collect();
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let body = BuiltinBody::new(
            Field::<CurrentNetwork>::rand(rng).into(),
            Field::<CurrentNetwork>::rand(rng).into(),
            rng.random_range(1..u32::MAX),
            rng.random_range(0..1_000_000),
            rng.random(),
            Address::try_from(&key).unwrap(),
            BuiltinAction::ProtocolVote(Box::new(ProtocolVote::new_legacy(vote, entries).unwrap())),
        )
        .unwrap();
        Transaction::from_builtin(SignedBuiltin::sign_legacy(body, &key, rng).unwrap()).unwrap()
    }

    /// Samples a signed execution of `credits.aleo/transfer_public` from a random signer to a random
    /// recipient.
    pub fn sample_signed_execution_transaction(rng: &mut TestRng) -> Transaction<CurrentNetwork> {
        let key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let inputs = vec![
            Plaintext::from(Literal::Address(console::account::Identity::Old(Uniform::rand(rng)))),
            Plaintext::from(Literal::U64(U64::new(rng.random()))),
        ];
        let function_name = Identifier::from_str("transfer_public").unwrap();
        let body = SignedExecutionBody::new(
            Field::<CurrentNetwork>::rand(rng).into(),
            Field::<CurrentNetwork>::rand(rng).into(),
            rng.random_range(1..u32::MAX),
            rng.random_range(0..1_000_000),
            rng.random(),
            Address::try_from(&key).unwrap(),
            SignedCall::new(ProgramID::credits(), 0, function_name, inputs).unwrap(),
        )
        .unwrap();
        Transaction::from_signed_execution(SignedExecution::sign_legacy(body, &key, rng).unwrap()).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = console::network::MainnetV0;

    #[test]
    fn test_shared_samples_do_not_advance_rng() {
        let rng = &mut TestRng::fixed(1);
        crate::test_helpers::sample_genesis_block_and_components(rng);
        test_helpers::sample_fee_public_transaction(rng);
        test_helpers::sample_execution_transaction_with_fee(false, rng, 0);
        test_helpers::sample_deployment_transaction(1, 0, false, false, rng);
        assert_eq!(u64::rand(rng), u64::rand(&mut TestRng::fixed(1)));
    }

    #[test]
    fn test_shared_samples_follow_the_call_order_of_a_thread() {
        // Samples the first two public-fee transactions of a thread, for an execution and for a version 1 deployment.
        fn sample() -> [Transaction<CurrentNetwork>; 4] {
            let rng = &mut TestRng::default();
            [
                test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
                test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
                test_helpers::sample_deployment_transaction(1, 1, false, false, rng),
                test_helpers::sample_deployment_transaction(1, 1, false, false, rng),
            ]
        }

        // Two samples of one kind on one thread are different transactions.
        let samples = std::thread::spawn(sample).join().expect("The sampling thread panicked");
        assert_ne!(samples[0].id(), samples[1].id());
        assert_ne!(samples[2].id(), samples[3].id());
        // Another new thread gets the same transactions in the same order.
        let other_samples = std::thread::spawn(sample).join().expect("The sampling thread panicked");
        assert_eq!(samples, other_samples);
    }

    #[test]
    fn test_transaction_id() -> Result<()> {
        let rng = &mut TestRng::default();

        // Transaction IDs are created using `transaction_tree`.
        for expected in [
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(1, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), false, false, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, true, rng),
            crate::transaction::test_helpers::sample_deployment_transaction(2, Uniform::rand(rng), true, false, rng),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(true, rng, 0),
            crate::transaction::test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
        ]
        .into_iter()
        {
            match expected {
                // Compare against transaction IDs created using `deployment_tree`.
                Transaction::Deploy(transaction_id, deployment_id, _, ref deployment, _) => {
                    let expected_transaction_id = *expected.clone().to_tree()?.root();
                    assert_eq!(expected_transaction_id, *transaction_id);
                    let expected_deployment_id = *Transaction::deployment_tree(deployment)?.root();
                    assert_eq!(expected_deployment_id, deployment_id);
                }
                // Compare against transaction IDs created using `execution_tree`.
                Transaction::Execute(transaction_id, execution_id, ref execution, _) => {
                    let expected_transaction_id = *expected.clone().to_tree()?.root();
                    assert_eq!(expected_transaction_id, *transaction_id);
                    let expected_execution_id = *Transaction::execution_tree(execution)?.root();
                    assert_eq!(expected_execution_id, execution_id);
                }
                _ => panic!("Unexpected test case."),
            };
        }

        Ok(())
    }

    #[test]
    fn test_inclusion_roots() {
        let rng = &mut TestRng::default();

        let builtin = test_helpers::sample_builtin_transaction(rng);
        let roots: Vec<_> = builtin.inclusion_roots().collect();
        assert_eq!(roots, [InclusionRoot::State(builtin.builtin().unwrap().body.header.state_root)]);

        let signed_execution = test_helpers::sample_signed_execution_transaction(rng);
        let roots: Vec<_> = signed_execution.inclusion_roots().collect();
        assert_eq!(roots, [InclusionRoot::State(signed_execution.signed_execution().unwrap().body.header.state_root)]);

        for transaction in [
            test_helpers::sample_deployment_transaction(1, 0, false, false, rng),
            test_helpers::sample_execution_transaction_with_fee(false, rng, 0),
            test_helpers::sample_fee_public_transaction(rng),
        ] {
            let expected: Vec<_> = transaction
                .execution()
                .map(|execution| execution.inclusion_root())
                .into_iter()
                .chain(transaction.fee_transition().map(|fee| fee.inclusion_root()))
                .collect();
            assert_eq!(transaction.inclusion_roots().collect::<Vec<_>>(), expected);
        }
    }

    /// The bytes, the JSON and the bincode encoding of a transaction record the kind of the root of its execution and
    /// of its fee. The transaction ID does not cover the root, so it is the ID of the transaction with the global
    /// state root.
    #[test]
    fn test_bytes_and_serde_with_commitments_root() -> Result<()> {
        use test_helpers::{execution_with_commitments_root, fee_with_commitments_root};

        let rng = &mut TestRng::default();

        // Each pair is a transaction, and the same transaction with one record commitments root.
        let mut pairs = Vec::new();
        let transaction = test_helpers::sample_deployment_transaction(1, 0, false, false, rng);
        let Transaction::Deploy(_, _, owner, deployment, fee) = &transaction else { bail!("Expected a deployment") };
        let mutated = Transaction::from_deployment(*owner, (**deployment).clone(), fee_with_commitments_root(fee))?;
        pairs.push((transaction, mutated));
        let transaction = test_helpers::sample_execution_transaction_with_fee(false, rng, 0);
        let Transaction::Execute(_, _, execution, Some(fee)) = &transaction else { bail!("Expected an execution") };
        let mutated = Transaction::from_execution((**execution).clone(), Some(fee_with_commitments_root(fee)))?;
        pairs.push((transaction.clone(), mutated));
        let mutated = Transaction::from_execution(execution_with_commitments_root(execution), Some(fee.clone()))?;
        pairs.push((transaction, mutated));
        let transaction = test_helpers::sample_fee_public_transaction(rng);
        let Transaction::Fee(_, fee) = &transaction else { bail!("Expected a fee") };
        let mutated = Transaction::from_fee(fee_with_commitments_root(fee))?;
        pairs.push((transaction, mutated));

        for (transaction, mutated) in pairs {
            assert_ne!(transaction, mutated);
            assert_eq!(transaction.id(), mutated.id());

            // The bytes differ in one byte: the version of the execution or of the fee.
            let bytes = transaction.to_bytes_le()?;
            let mutated_bytes = mutated.to_bytes_le()?;
            assert_eq!(bytes.len(), mutated_bytes.len());
            let differences: Vec<_> =
                bytes.iter().zip_eq(&mutated_bytes).filter(|(byte, mutated_byte)| byte != mutated_byte).collect();
            assert_eq!(differences, [(&1u8, &2u8)]);

            // Each encoding reads back as the transaction with the record commitments root.
            assert_eq!(mutated, Transaction::read_le(&mutated_bytes[..])?);
            assert_eq!(mutated, Transaction::read_le_unchecked(&mutated_bytes[..])?);
            assert_eq!(mutated, serde_json::from_str(&serde_json::to_string(&mutated)?)?);
            assert_eq!(mutated, Transaction::from_str(&mutated.to_string())?);
            assert_eq!(mutated, bincode::deserialize(&bincode::serialize(&mutated)?)?);
        }
        Ok(())
    }
}
