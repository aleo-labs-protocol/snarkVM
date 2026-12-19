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
#![allow(clippy::too_many_arguments)]
#![warn(clippy::cast_possible_truncation)]
#![cfg_attr(test, allow(clippy::single_element_loop))]

extern crate snarkvm_console as console;

pub mod header;
pub use header::*;

mod helpers;
pub use helpers::*;

pub mod ratifications;
pub use ratifications::*;

pub mod ratify;
pub use ratify::*;

pub mod solutions;
pub use solutions::*;

pub mod transaction;
pub use transaction::*;

pub mod transactions;
pub use transactions::*;

pub mod transition;
pub use transition::*;

mod bytes;
mod genesis;
mod serialize;
mod string;
mod verify;

use console::{
    account::{ComputeKeyCache, PrivateKey},
    algorithms::Blake2b512,
    network::{BLOCK_HASH_PERSONALIZATION, prelude::*},
    program::{Ciphertext, Record},
    types::{Field, Group, U64},
};
use snarkvm_ledger_authority::Authority;
use snarkvm_ledger_committee::Committee;
use snarkvm_ledger_narwhal_data::Data;
use snarkvm_ledger_narwhal_subdag::Subdag;
use snarkvm_ledger_narwhal_transmission_id::TransmissionID;
use snarkvm_ledger_puzzle::{PuzzleSolutions, Solution, SolutionID};

#[derive(Clone, PartialEq, Eq)]
pub struct Block<N: Network> {
    /// The hash of this block.
    block_hash: N::BlockHash,
    /// The hash of the previous block.
    previous_hash: N::BlockHash,
    /// The header of this block.
    header: Header<N>,
    /// The authority for this block.
    authority: Authority<N>,
    /// The ratifications in this block.
    ratifications: Ratifications<N>,
    /// The solutions in the block.
    solutions: Solutions<N>,
    /// The aborted solution IDs in this block.
    aborted_solution_ids: Vec<SolutionID<N>>,
    /// The transactions in this block.
    transactions: Transactions<N>,
    /// The aborted transaction IDs in this block.
    aborted_transaction_ids: Vec<N::TransactionID>,
}

impl<N: Network> Block<N> {
    /// Initializes a new beacon block from the given previous block hash, block header,
    /// ratifications, solutions, transactions, and aborted transaction IDs.
    pub fn new_beacon<R: Rng + CryptoRng>(
        private_key: &PrivateKey<N>,
        previous_hash: N::BlockHash,
        header: Header<N>,
        ratifications: Ratifications<N>,
        solutions: Solutions<N>,
        aborted_solution_ids: Vec<SolutionID<N>>,
        transactions: Transactions<N>,
        aborted_transaction_ids: Vec<N::TransactionID>,
        rng: &mut R,
    ) -> Result<Self> {
        // Compute the block hash.
        let block_hash = Self::compute_inclusion_hash(previous_hash.to_legacy_field()?, header.to_root()?)?;
        // Construct the beacon authority.
        let authority = Authority::new_beacon(private_key, block_hash, rng)?;
        // Construct the block.
        Self::from(
            previous_hash,
            header,
            authority,
            ratifications,
            solutions,
            aborted_solution_ids,
            transactions,
            aborted_transaction_ids,
        )
    }

    /// Initializes a new quorum block from the given previous block hash, block header,
    /// subdag, ratifications, solutions, transactions, and aborted transaction IDs.
    pub fn new_quorum(
        previous_hash: N::BlockHash,
        header: Header<N>,
        subdag: Subdag<N>,
        ratifications: Ratifications<N>,
        solutions: Solutions<N>,
        aborted_solution_ids: Vec<SolutionID<N>>,
        transactions: Transactions<N>,
        aborted_transaction_ids: Vec<N::TransactionID>,
    ) -> Result<Self> {
        // Construct the beacon authority.
        let authority = Authority::new_quorum(subdag);
        // Construct the block.
        Self::from(
            previous_hash,
            header,
            authority,
            ratifications,
            solutions,
            aborted_solution_ids,
            transactions,
            aborted_transaction_ids,
        )
    }

    /// Initializes a new block from the given previous block hash, block header, authority,
    /// ratifications, solutions, aborted solution IDs, transactions, and aborted transaction IDs.
    fn from(
        previous_hash: N::BlockHash,
        header: Header<N>,
        authority: Authority<N>,
        ratifications: Ratifications<N>,
        solutions: Solutions<N>,
        aborted_solution_ids: Vec<SolutionID<N>>,
        transactions: Transactions<N>,
        aborted_transaction_ids: Vec<N::TransactionID>,
    ) -> Result<Self> {
        // Ensure the number of aborted solutions IDs is within the allowed range.
        if aborted_solution_ids.len() > Solutions::<N>::max_aborted_solutions() {
            bail!(
                "Cannot initialize a block with {} aborted solutions IDs which exceed the maximum {}",
                aborted_solution_ids.len(),
                Solutions::<N>::max_aborted_solutions()
            );
        }

        // Ensure the number of transactions is within the allowed range.
        if transactions.len() > Transactions::<N>::MAX_TRANSACTIONS {
            bail!(
                "Cannot initialize a block with {} confirmed transactions which exceed the maximum {}",
                transactions.len(),
                Transactions::<N>::MAX_TRANSACTIONS
            );
        }

        // Here we do not check that the number of solutions is within the allowed range,
        // because that was already done when constructing [`Solutions`] values,
        // specifically in [`PuzzleSolutions::new()`].

        // Ensure the number of aborted transaction IDs is within the allowed range.
        if aborted_transaction_ids.len() > Transactions::<N>::max_aborted_transactions() {
            bail!(
                "Cannot initialize a block with {} aborted transaction IDs which exceed the maximum {}",
                aborted_transaction_ids.len(),
                Transactions::<N>::max_aborted_transactions()
            );
        }

        // Compute the block hash.
        let block_hash = Self::compute_inclusion_hash(previous_hash.to_legacy_field()?, header.to_root()?)?;

        // Verify the authority.
        match &authority {
            Authority::Beacon(signature) => {
                // Derive the signer address.
                let address = signature.to_address();
                // Ensure the signature is valid.
                ensure!(signature.verify(&address, &[block_hash]), "Invalid signature for block {}", header.height());
            }
            Authority::Quorum(subdag) => {
                // Ensure the certificates follow the canonical order for this consensus version.
                subdag.check_certificate_order(header.height())?;
                // Ensure the transmission IDs from the subdag correspond to the block.
                Self::check_subdag_transmissions(
                    subdag,
                    &solutions,
                    &aborted_solution_ids,
                    &transactions,
                    &aborted_transaction_ids,
                )?;
            }
        }

        // Ensure that coinbase accumulator matches the solutions.
        if header.solutions_root() != HeaderRoot::Legacy(solutions.to_solutions_root()?) {
            bail!("The solutions root in the block does not correspond to the solutions");
        }

        // Ensure that the subdag root matches the authority.
        let subdag_root = match &authority {
            Authority::Beacon(_) => Field::<N>::zero(),
            Authority::Quorum(subdag) => subdag.to_subdag_root()?,
        };
        if header.subdag_root() != HeaderRoot::Legacy(subdag_root) {
            bail!("The subdag root in the block does not correspond to the authority");
        }

        // Return the block.
        Self::from_unchecked(
            N::BlockHash::from_legacy_field(block_hash),
            previous_hash,
            header,
            authority,
            ratifications,
            solutions,
            aborted_solution_ids,
            transactions,
            aborted_transaction_ids,
        )
    }

    /// Initializes a new block from the given block hash, previous block hash, block header,
    /// authority, ratifications, solutions, transactions, and aborted transaction IDs.
    ///
    /// This function does *not* perform any checks on the given data, and should only be called
    /// if the inputs are trusted.
    pub fn from_unchecked(
        block_hash: N::BlockHash,
        previous_hash: N::BlockHash,
        header: Header<N>,
        authority: Authority<N>,
        ratifications: Ratifications<N>,
        solutions: Solutions<N>,
        aborted_solution_ids: Vec<SolutionID<N>>,
        transactions: Transactions<N>,
        aborted_transaction_ids: Vec<N::TransactionID>,
    ) -> Result<Self> {
        // Return the block.
        Ok(Self {
            block_hash,
            previous_hash,
            header,
            authority,
            ratifications,
            solutions,
            aborted_solution_ids,
            transactions,
            aborted_transaction_ids,
        })
    }
}

impl<N: Network> Block<N> {
    /// Returns the inclusion hash of a block, which is the block's leaf in the block tree: the BHP-1024 hash of
    /// the bits of the previous block's inclusion hash, then the bits of the block's inclusion header root.
    ///
    /// The field of a legacy block hash is the inclusion hash of its block, from the field of the legacy previous
    /// block hash and `Header::to_root`.
    pub fn compute_inclusion_hash(
        previous_inclusion_hash: Field<N>,
        inclusion_header_root: Field<N>,
    ) -> Result<Field<N>> {
        N::hash_bhp1024(&to_bits_le![previous_inclusion_hash, inclusion_header_root])
    }

    /// Returns the digest hash of the block with the given previous block hash and version 2 block header: the
    /// BLAKE2b-512 digest, under `BLOCK_HASH_PERSONALIZATION`, of the network ID, then the bytes of the previous
    /// block hash, then the bytes of the block header.
    ///
    /// Returns an error for a block header of any other version.
    pub fn compute_digest_hash(previous_hash: N::BlockHash, header: &Header<N>) -> Result<N::BlockHash> {
        // Ensure the block header is a version 2 header.
        ensure!(header.version() == 2, "A version {} block header has no digest block hash", header.version());

        let mut hasher = Blake2b512::new(&BLOCK_HASH_PERSONALIZATION);
        // Write the network ID.
        N::ID.write_le(&mut hasher)?;
        // Write the previous block hash.
        previous_hash.write_le(&mut hasher)?;
        // Write the block header.
        header.write_le(&mut hasher)?;
        Ok(N::BlockHash::from_digest(hasher.finalize()))
    }
}

impl<N: Network> Block<N> {
    /// Returns the block hash.
    pub const fn hash(&self) -> N::BlockHash {
        self.block_hash
    }

    /// Returns the block's leaf in the block tree. Returns an error if the block hash is a digest.
    pub fn inclusion_hash(&self) -> Result<Field<N>> {
        self.block_hash.to_legacy_field()
    }

    /// Returns the root of the commitments inclusion tree of the records in the block, which
    /// `Transactions::to_commitments_inclusion_root` defines.
    pub fn commitments_inclusion_root(&self) -> Result<Field<N>> {
        self.transactions.to_commitments_inclusion_root()
    }

    /// Returns the previous block hash.
    pub const fn previous_hash(&self) -> N::BlockHash {
        self.previous_hash
    }

    /// Returns the authority.
    pub const fn authority(&self) -> &Authority<N> {
        &self.authority
    }

    /// Returns the ratifications in this block.
    pub const fn ratifications(&self) -> &Ratifications<N> {
        &self.ratifications
    }

    /// Returns the solutions in the block.
    pub const fn solutions(&self) -> &Solutions<N> {
        &self.solutions
    }

    /// Returns the aborted solution IDs in this block.
    pub const fn aborted_solution_ids(&self) -> &Vec<SolutionID<N>> {
        &self.aborted_solution_ids
    }

    /// Returns the transactions in this block.
    pub const fn transactions(&self) -> &Transactions<N> {
        &self.transactions
    }

    /// Returns the aborted transaction IDs in this block.
    pub const fn aborted_transaction_ids(&self) -> &Vec<N::TransactionID> {
        &self.aborted_transaction_ids
    }
}

impl<N: Network> Block<N> {
    /// Returns the block header.
    pub const fn header(&self) -> &Header<N> {
        &self.header
    }

    /// Returns the previous state root from the block header.
    pub const fn previous_state_root(&self) -> N::StateRoot {
        self.header.previous_state_root()
    }

    /// Returns the transactions root in the block header.
    pub const fn transactions_root(&self) -> HeaderRoot<N> {
        self.header.transactions_root()
    }

    /// Returns the finalize root in the block header.
    pub const fn finalize_root(&self) -> HeaderRoot<N> {
        self.header.finalize_root()
    }

    /// Returns the ratifications root in the block header.
    pub const fn ratifications_root(&self) -> HeaderRoot<N> {
        self.header.ratifications_root()
    }

    /// Returns the solutions root in the block header.
    pub const fn solutions_root(&self) -> HeaderRoot<N> {
        self.header.solutions_root()
    }

    /// Returns the metadata in the block header.
    pub const fn metadata(&self) -> &Metadata<N> {
        self.header.metadata()
    }

    /// Returns the network ID of this block.
    pub const fn network(&self) -> u16 {
        self.header.network()
    }

    /// Returns the height of this block.
    pub const fn height(&self) -> u32 {
        self.header.height()
    }

    /// Returns the round number of this block.
    pub const fn round(&self) -> u64 {
        self.header.round()
    }

    /// Returns the epoch number of this block.
    pub const fn epoch_number(&self) -> u32 {
        self.height() / N::NUM_BLOCKS_PER_EPOCH
    }

    /// Returns the cumulative weight for this block.
    pub const fn cumulative_weight(&self) -> u128 {
        self.header.cumulative_weight()
    }

    /// Returns the cumulative proof target for this block.
    pub const fn cumulative_proof_target(&self) -> u128 {
        self.header.cumulative_proof_target()
    }

    /// Returns the coinbase target for this block.
    pub const fn coinbase_target(&self) -> u64 {
        self.header.coinbase_target()
    }

    /// Returns the proof target for this block.
    pub const fn proof_target(&self) -> u64 {
        self.header.proof_target()
    }

    /// Returns the coinbase target of the last coinbase.
    pub const fn last_coinbase_target(&self) -> u64 {
        self.header.last_coinbase_target()
    }

    /// Returns the block timestamp of the last coinbase.
    pub const fn last_coinbase_timestamp(&self) -> i64 {
        self.header.last_coinbase_timestamp()
    }

    /// Returns the Unix timestamp (UTC) for this block.
    pub const fn timestamp(&self) -> i64 {
        self.header.timestamp()
    }
}

impl<N: Network> Block<N> {
    /// Returns `true` if the block contains the given transition ID.
    pub fn contains_transition(&self, transition_id: &N::TransitionID) -> bool {
        self.transactions.contains_transition(transition_id)
    }

    /// Returns `true` if the block contains the given serial number.
    pub fn contains_serial_number(&self, serial_number: &Field<N>) -> bool {
        self.transactions.contains_serial_number(serial_number)
    }

    /// Returns `true` if the block contains the given commitment.
    pub fn contains_commitment(&self, commitment: &Field<N>) -> bool {
        self.transactions.contains_commitment(commitment)
    }
}

impl<N: Network> Block<N> {
    /// Returns the solution with the given solution ID, if it exists.
    pub fn get_solution(&self, solution_id: &SolutionID<N>) -> Option<&Solution<N>> {
        self.solutions.as_ref().and_then(|solution| solution.get_solution(solution_id))
    }

    /// Returns the transaction with the given transaction ID, if it exists.
    pub fn get_transaction(&self, transaction_id: &N::TransactionID) -> Option<&Transaction<N>> {
        self.transactions.get(transaction_id).map(|t| t.deref())
    }

    /// Returns the confirmed transaction with the given transaction ID, if it exists.
    pub fn get_confirmed_transaction(&self, transaction_id: &N::TransactionID) -> Option<&ConfirmedTransaction<N>> {
        self.transactions.get(transaction_id)
    }
}

impl<N: Network> Block<N> {
    /// Returns the transaction with the given transition ID, if it exists.
    pub fn find_transaction_for_transition_id(&self, transition_id: &N::TransitionID) -> Option<&Transaction<N>> {
        self.transactions.find_transaction_for_transition_id(transition_id)
    }

    /// Returns the transaction with the given serial number, if it exists.
    pub fn find_transaction_for_serial_number(&self, serial_number: &Field<N>) -> Option<&Transaction<N>> {
        self.transactions.find_transaction_for_serial_number(serial_number)
    }

    /// Returns the transaction with the given commitment, if it exists.
    pub fn find_transaction_for_commitment(&self, commitment: &Field<N>) -> Option<&Transaction<N>> {
        self.transactions.find_transaction_for_commitment(commitment)
    }

    /// Returns the transition with the corresponding transition ID, if it exists.
    pub fn find_transition(&self, transition_id: &N::TransitionID) -> Option<&Transition<N>> {
        self.transactions.find_transition(transition_id)
    }

    /// Returns the transition for the given serial number, if it exists.
    pub fn find_transition_for_serial_number(&self, serial_number: &Field<N>) -> Option<&Transition<N>> {
        self.transactions.find_transition_for_serial_number(serial_number)
    }

    /// Returns the transition for the given commitment, if it exists.
    pub fn find_transition_for_commitment(&self, commitment: &Field<N>) -> Option<&Transition<N>> {
        self.transactions.find_transition_for_commitment(commitment)
    }

    /// Returns the record with the corresponding commitment, if it exists.
    pub fn find_record(&self, commitment: &Field<N>) -> Option<&Record<N, Ciphertext<N>>> {
        self.transactions.find_record(commitment)
    }
}

impl<N: Network> Block<N> {
    /// Returns an iterator over the solution IDs in this block.
    pub fn solution_ids(&self) -> Option<impl '_ + Iterator<Item = &SolutionID<N>>> {
        self.solutions.as_ref().map(|solution| solution.solution_ids())
    }

    /// Returns an iterator over the transaction IDs, for all transactions in `self`.
    pub fn transaction_ids(&self) -> impl '_ + Iterator<Item = &N::TransactionID> {
        self.transactions.transaction_ids()
    }

    /// Returns an iterator over all transactions in `self` that are accepted deploy transactions.
    pub fn deployments(&self) -> impl '_ + Iterator<Item = &ConfirmedTransaction<N>> {
        self.transactions.deployments()
    }

    /// Returns an iterator over all transactions in `self` that are accepted execute transactions.
    pub fn executions(&self) -> impl '_ + Iterator<Item = &ConfirmedTransaction<N>> {
        self.transactions.executions()
    }

    /// Returns an iterator over all transitions.
    pub fn transitions(&self) -> impl '_ + Iterator<Item = &Transition<N>> {
        self.transactions.transitions()
    }

    /// Returns an iterator over the transition IDs, for all transitions.
    pub fn transition_ids(&self) -> impl '_ + Iterator<Item = &N::TransitionID> {
        self.transactions.transition_ids()
    }

    /// Returns an iterator over the transition public keys, for all transactions.
    pub fn transition_public_keys(&self) -> impl '_ + Iterator<Item = &Group<N>> {
        self.transactions.transition_public_keys()
    }

    /// Returns an iterator over the transition commitments, for all transactions.
    pub fn transition_commitments(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transactions.transition_commitments()
    }

    /// Returns an iterator over the tags, for all transition inputs that are records.
    pub fn tags(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transactions.tags()
    }

    /// Returns an iterator over the input IDs, for all transition inputs that are records.
    pub fn input_ids(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transactions.input_ids()
    }

    /// Returns an iterator over the serial numbers, for all transition inputs that are records.
    pub fn serial_numbers(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transactions.serial_numbers()
    }

    /// Returns an iterator over the output IDs, for all transition inputs that are records.
    pub fn output_ids(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transactions.output_ids()
    }

    /// Returns an iterator over the commitments, for all transition outputs that are records.
    pub fn commitments(&self) -> impl '_ + Iterator<Item = &Field<N>> {
        self.transactions.commitments()
    }

    /// Returns an iterator over the records, for all transition outputs that are records.
    pub fn records(&self) -> impl '_ + Iterator<Item = (&Field<N>, &Record<N, Ciphertext<N>>)> {
        self.transactions.records()
    }

    /// Returns an iterator over the nonces, for all transition outputs that are records.
    pub fn nonces(&self) -> impl '_ + Iterator<Item = &Group<N>> {
        self.transactions.nonces()
    }

    /// Returns an iterator over the transaction fee amounts, for all transactions.
    pub fn transaction_fee_amounts(&self) -> impl '_ + Iterator<Item = Result<U64<N>>> {
        self.transactions.transaction_fee_amounts()
    }
}

impl<N: Network> Block<N> {
    /// Returns a consuming iterator over the transaction IDs, for all transactions in `self`.
    pub fn into_transaction_ids(self) -> impl Iterator<Item = N::TransactionID> {
        self.transactions.into_transaction_ids()
    }

    /// Returns a consuming iterator over all transactions in `self` that are accepted deploy transactions.
    pub fn into_deployments(self) -> impl Iterator<Item = ConfirmedTransaction<N>> {
        self.transactions.into_deployments()
    }

    /// Returns a consuming iterator over all transactions in `self` that are accepted execute transactions.
    pub fn into_executions(self) -> impl Iterator<Item = ConfirmedTransaction<N>> {
        self.transactions.into_executions()
    }

    /// Returns a consuming iterator over all transitions.
    pub fn into_transitions(self) -> impl Iterator<Item = Transition<N>> {
        self.transactions.into_transitions()
    }

    /// Returns a consuming iterator over the transition IDs, for all transitions.
    pub fn into_transition_ids(self) -> impl Iterator<Item = N::TransitionID> {
        self.transactions.into_transition_ids()
    }

    /// Returns a consuming iterator over the transition public keys, for all transactions.
    pub fn into_transition_public_keys(self) -> impl Iterator<Item = Group<N>> {
        self.transactions.into_transition_public_keys()
    }

    /// Returns a consuming iterator over the tags, for all transition inputs that are records.
    pub fn into_tags(self) -> impl Iterator<Item = Field<N>> {
        self.transactions.into_tags()
    }

    /// Returns a consuming iterator over the serial numbers, for all transition inputs that are records.
    pub fn into_serial_numbers(self) -> impl Iterator<Item = Field<N>> {
        self.transactions.into_serial_numbers()
    }

    /// Returns a consuming iterator over the commitments, for all transition outputs that are records.
    pub fn into_commitments(self) -> impl Iterator<Item = Field<N>> {
        self.transactions.into_commitments()
    }

    /// Returns a consuming iterator over the records, for all transition outputs that are records.
    pub fn into_records(self) -> impl Iterator<Item = (Field<N>, Record<N, Ciphertext<N>>)> {
        self.transactions.into_records()
    }

    /// Returns a consuming iterator over the nonces, for all transition outputs that are records.
    pub fn into_nonces(self) -> impl Iterator<Item = Group<N>> {
        self.transactions.into_nonces()
    }
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;

    use snarkvm_algorithms::snark::varuna::VarunaVersion;
    use snarkvm_console::account::{Address, PrivateKey};
    use snarkvm_ledger_query::Query;
    use snarkvm_ledger_store::{BlockStore, StorageMode, helpers::memory::BlockMemory};
    use snarkvm_synthesizer_process::Process;
    use snarkvm_utilities::{PrettyUnwrap, load_or_build_fixture};

    use std::{cell::RefCell, collections::HashMap, sync::OnceLock};

    type CurrentNetwork = console::network::MainnetV0;
    type CurrentAleo = snarkvm_circuit::network::AleoV0;

    /// Returns the fixture `name` of the running test binary, which `build` builds from an RNG that `name` seeds.
    ///
    /// The test processes of one binary share the fixture through a file beside the binary.
    /// `key` holds the inputs of `build` that are not in `name`.
    pub(crate) fn sample_fixture<T: FromBytes + ToBytes>(
        name: &str,
        key: &[u8],
        build: impl FnOnce(&mut TestRng) -> T,
    ) -> T {
        // Hash the name (FNV-1a), so that each fixture has its own random values.
        let seed = name
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3));
        load_or_build_fixture(&format!("block-{name}"), key, |_| true, || build(&mut TestRng::from_seed(seed)))
    }

    /// Returns the fixture `{name}-{n}` for the n-th call with `name` on this thread.
    ///
    /// Two calls on one thread return different fixtures, and every thread gets the same fixtures in the same order.
    /// So a thread that a test starts gets the fixtures that the test thread got. Sample on the test thread
    /// where two samples must be different.
    pub(crate) fn sample_nth_fixture<T: FromBytes + ToBytes>(
        name: &str,
        key: &[u8],
        build: impl FnOnce(&mut TestRng) -> T,
    ) -> T {
        thread_local! {
            static CALLS: RefCell<HashMap<String, usize>> = RefCell::new(HashMap::new());
        }
        let call = CALLS.with_borrow_mut(|calls| {
            let calls = calls.entry(name.to_string()).or_default();
            *calls += 1;
            *calls - 1
        });
        sample_fixture(&format!("{name}-{call}"), key, build)
    }

    /// Returns the key of the fixtures that hold a proof for the genesis block: the hash of that block.
    pub(crate) fn genesis_fixture_key() -> Vec<u8> {
        genesis_fixture().0.hash().to_string().into_bytes()
    }

    /// Returns the genesis block, the transaction of the genesis block, and the genesis private key.
    ///
    /// The test processes of one binary share them through a file beside the binary.
    fn genesis_fixture() -> &'static (Block<CurrentNetwork>, Transaction<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
        static INSTANCE: OnceLock<(Block<CurrentNetwork>, Transaction<CurrentNetwork>, PrivateKey<CurrentNetwork>)> =
            OnceLock::new();
        INSTANCE.get_or_init(|| {
            let (private_key, block) = sample_fixture("genesis", &[], |rng| {
                let (block, _, private_key) = sample_genesis_block_and_components_raw(rng);
                (private_key, block)
            });
            // The genesis block holds one transaction, so `unwrap` does not panic.
            let transaction = block.transactions().iter().next().unwrap().deref().clone();
            (block, transaction, private_key)
        })
    }

    /// Returns the shipped genesis block, or `None` under `dev-network`, whose genesis targets reject it.
    pub(crate) fn shipped_genesis_block() -> Option<Block<CurrentNetwork>> {
        let block = Block::read_le(CurrentNetwork::genesis_bytes());
        // `dev-network` lowers the consensus heights and the genesis targets together.
        if CurrentNetwork::CONSENSUS_VERSION_HEIGHTS() == &CurrentNetwork::_CONSENSUS_VERSION_HEIGHTS {
            Some(block.expect("a build without dev-network must decode the shipped genesis block"))
        } else {
            let error = block.expect_err("a dev-network build must reject the shipped genesis block").to_string();
            assert!(error.contains("Invalid coinbase target for genesis block"), "{error}");
            None
        }
    }

    /// Returns the genesis block of `sample_genesis_block_and_components`.
    pub(crate) fn sample_genesis_block(rng: &mut TestRng) -> Block<CurrentNetwork> {
        // Sample the genesis block and components.
        let (block, _, _) = sample_genesis_block_and_components(rng);
        // Return the block.
        block
    }

    /// Returns the genesis block and the transaction of `sample_genesis_block_and_components`.
    pub(crate) fn sample_genesis_block_and_transaction(
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, Transaction<CurrentNetwork>) {
        // Sample the genesis block and components.
        let (block, transaction, _) = sample_genesis_block_and_components(rng);
        // Return the block and transaction.
        (block, transaction)
    }

    /// Returns the genesis block, the transaction of the genesis block, and the genesis private key.
    ///
    /// Every call returns the same values. They do not depend on `_rng`, and `_rng` is not advanced.
    pub(crate) fn sample_genesis_block_and_components(
        _rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, Transaction<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
        genesis_fixture().clone()
    }

    /// Samples a random genesis block, the transaction from the genesis block, and the genesis private key.
    fn sample_genesis_block_and_components_raw(
        rng: &mut TestRng,
    ) -> (Block<CurrentNetwork>, Transaction<CurrentNetwork>, PrivateKey<CurrentNetwork>) {
        // Sample the genesis private key.
        let private_key = PrivateKey::new(rng).unwrap();
        let address = Address::<CurrentNetwork>::try_from(private_key).unwrap();

        // Prepare the locator.
        let locator = ("credits.aleo", "transfer_public_to_private");
        // Prepare the amount for each call to the function.
        let amount = 100_000_000u64;
        // Prepare the function inputs.
        let inputs = [address.to_string(), format!("{amount}_u64")];

        // Initialize the process.
        let process = Process::load().unwrap();
        // Authorize the function.
        let authorization =
            process.authorize::<CurrentAleo, _>(&private_key, locator.0, locator.1, inputs.iter(), rng).unwrap();
        // Execute the function.
        let (_, mut trace) = process.execute::<CurrentAleo, _>(authorization, rng).unwrap();

        // Initialize a new block store.
        let block_store = BlockStore::<CurrentNetwork, BlockMemory<_>>::open(StorageMode::new_test(None)).unwrap();

        // Prepare the assignments.
        trace.prepare(&Query::from(block_store)).unwrap();
        // Compute the proof and construct the execution.
        let execution = trace.prove_execution::<CurrentAleo, _>(locator.0, VarunaVersion::V1, rng).unwrap();
        // Convert the execution.
        // Note: This is a testing-only hack to adhere to Rust's dependency cycle rules.
        let execution = Execution::from_str(&execution.to_string()).unwrap();

        // Construct the transaction.
        let transaction = Transaction::from_execution(execution, None).unwrap();
        // Prepare the confirmed transaction.
        let confirmed = ConfirmedTransaction::accepted_execute(0, transaction.clone(), vec![]).unwrap();
        // Prepare the transactions.
        let transactions = Transactions::from_iter([confirmed]);

        // Construct the ratifications.
        let ratifications = Ratifications::try_from(vec![]).unwrap();

        // Prepare the block header. The block is not a valid genesis block, which `Header::genesis` would reject.
        let header = Header::from(
            Field::<CurrentNetwork>::zero().into(),
            transactions.to_transactions_root().unwrap(),
            transactions.to_finalize_root(vec![]).unwrap(),
            ratifications.to_ratifications_root().unwrap(),
            Field::zero(),
            Field::zero(),
            Metadata::genesis().unwrap(),
        )
        .unwrap();
        // Prepare the previous block hash.
        let previous_hash = <CurrentNetwork as Network>::BlockHash::default();

        // Construct the block.
        let block = Block::new_beacon(
            &private_key,
            previous_hash,
            header,
            ratifications,
            None.into(),
            vec![],
            transactions,
            vec![],
            rng,
        )
        .unwrap();
        assert!(block.header().is_genesis().pretty_unwrap(), "Failed to initialize a genesis block");
        // Return the block, transaction, and private key.
        (block, transaction, private_key)
    }

    /// Returns the lowercase hex string of the given bytes.
    pub(crate) fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Prints the given bytes under the given name, as the line `VECTOR <name> <hex>`.
    ///
    /// A check outside of these tests reads the lines, which `--nocapture` shows, to recompute the pinned values.
    pub(crate) fn print_vector(name: &str, bytes: &[u8]) {
        println!("VECTOR {name} {}", encode_hex(bytes));
    }

    pub(crate) fn sample_metadata() -> Metadata<CurrentNetwork> {
        let network = CurrentNetwork::ID;
        let round = u64::MAX;
        let height = u32::MAX;
        let cumulative_weight = u128::MAX - 1;
        let cumulative_proof_target = u128::MAX - 1;
        let coinbase_target = u64::MAX;
        let proof_target = u64::MAX - 1;
        let last_coinbase_target = u64::MAX;
        let timestamp = i64::MAX - 1;
        let last_coinbase_timestamp = timestamp - 1;

        Metadata::new(
            network,
            round,
            height,
            cumulative_weight,
            cumulative_proof_target,
            coinbase_target,
            proof_target,
            last_coinbase_target,
            last_coinbase_timestamp,
            timestamp,
        )
        .pretty_unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use console::{
        network::MainnetV0,
        program::{
            BlockPath,
            HEADER_DEPTH,
            HeaderLeaf,
            HeaderPath,
            Plaintext,
            StatePath,
            TRANSITION_DEPTH,
            TransactionLeaf,
            TransactionPath,
            TransactionsPath,
            TransitionLeaf,
            TransitionPath,
        },
    };
    use snarkvm_synthesizer_process::InclusionAssignment;

    use indexmap::IndexMap;
    type CurrentNetwork = MainnetV0;

    #[test]
    fn test_find_transaction_for_transition_id() {
        let rng = &mut TestRng::default();

        let (block, transaction) = crate::test_helpers::sample_genesis_block_and_transaction(rng);
        let transactions = block.transactions();

        // Retrieve the transitions.
        let transitions = transaction.transitions().collect::<Vec<_>>();
        assert!(!transitions.is_empty());

        // Ensure the transaction is found.
        for transition in transitions {
            assert_eq!(block.find_transaction_for_transition_id(transition.id()), Some(&transaction));
            assert_eq!(transactions.find_transaction_for_transition_id(transition.id()), Some(&transaction));
        }

        // Ensure the transaction is not found.
        for _ in 0..10 {
            let transition_id = &rng.random();
            assert_eq!(block.find_transaction_for_transition_id(transition_id), None);
            assert_eq!(transactions.find_transaction_for_transition_id(transition_id), None);
        }
    }

    #[test]
    fn test_find_transaction_for_commitment() {
        let rng = &mut TestRng::default();

        let (block, transaction) = crate::test_helpers::sample_genesis_block_and_transaction(rng);
        let transactions = block.transactions();

        // Retrieve the commitments.
        let commitments = transaction.commitments().collect::<Vec<_>>();
        assert!(!commitments.is_empty());

        // Ensure the commitments are found.
        for commitment in commitments {
            assert_eq!(block.find_transaction_for_commitment(commitment), Some(&transaction));
            assert_eq!(transactions.find_transaction_for_commitment(commitment), Some(&transaction));
        }

        // Ensure the commitments are not found.
        for _ in 0..10 {
            let commitment = &rng.random();
            assert_eq!(block.find_transaction_for_commitment(commitment), None);
            assert_eq!(transactions.find_transaction_for_commitment(commitment), None);
        }
    }

    #[test]
    fn test_find_transition() {
        let rng = &mut TestRng::default();

        let (block, transaction) = crate::test_helpers::sample_genesis_block_and_transaction(rng);
        let transactions = block.transactions();

        // Retrieve the transitions.
        let transitions = transaction.transitions().collect::<Vec<_>>();
        assert!(!transitions.is_empty());

        // Ensure the transitions are found.
        for transition in transitions {
            assert_eq!(block.find_transition(transition.id()), Some(transition));
            assert_eq!(transactions.find_transition(transition.id()), Some(transition));
            assert_eq!(transaction.find_transition(transition.id()), Some(transition));
        }

        // Ensure the transitions are not found.
        for _ in 0..10 {
            let transition_id = &rng.random();
            assert_eq!(block.find_transition(transition_id), None);
            assert_eq!(transactions.find_transition(transition_id), None);
            assert_eq!(transaction.find_transition(transition_id), None);
        }
    }

    #[test]
    fn test_find_transition_for_commitment() {
        let rng = &mut TestRng::default();

        let (block, transaction) = crate::test_helpers::sample_genesis_block_and_transaction(rng);
        let transactions = block.transactions();

        // Retrieve the transitions.
        let transitions = transaction.transitions().collect::<Vec<_>>();
        assert!(!transitions.is_empty());

        for transition in transitions {
            // Retrieve the commitments.
            let commitments = transition.commitments().collect::<Vec<_>>();
            assert!(!commitments.is_empty());

            // Ensure the commitments are found.
            for commitment in commitments {
                assert_eq!(block.find_transition_for_commitment(commitment), Some(transition));
                assert_eq!(transactions.find_transition_for_commitment(commitment), Some(transition));
                assert_eq!(transaction.find_transition_for_commitment(commitment), Some(transition));
            }
        }

        // Ensure the commitments are not found.
        for _ in 0..10 {
            let commitment = &rng.random();
            assert_eq!(block.find_transition_for_commitment(commitment), None);
            assert_eq!(transactions.find_transition_for_commitment(commitment), None);
            assert_eq!(transaction.find_transition_for_commitment(commitment), None);
        }
    }

    #[test]
    fn test_find_record() {
        let rng = &mut TestRng::default();

        let (block, transaction) = crate::test_helpers::sample_genesis_block_and_transaction(rng);
        let transactions = block.transactions();

        // Retrieve the records.
        let records = transaction.records().collect::<IndexMap<_, _>>();
        assert!(!records.is_empty());

        // Ensure the records are found.
        for (commitment, record) in records {
            assert_eq!(block.find_record(commitment), Some(record));
            assert_eq!(transactions.find_record(commitment), Some(record));
            assert_eq!(transaction.find_record(commitment), Some(record));
        }

        // Ensure the records are not found.
        for _ in 0..10 {
            let commitment = &rng.random();
            assert_eq!(block.find_record(commitment), None);
            assert_eq!(transactions.find_record(commitment), None);
            assert_eq!(transaction.find_record(commitment), None);
        }
    }

    #[test]
    fn test_serde_metadata() {
        let metadata = crate::test_helpers::sample_metadata();
        let json_metadata = serde_json::to_string(&metadata).unwrap();
        let deserialized_metadata: Metadata<CurrentNetwork> = serde_json::from_str(&json_metadata).unwrap();
        assert_eq!(metadata, deserialized_metadata);
    }

    /// The digest hash of the block with the legacy previous hash `pinned_legacy_previous_hash` and the header in
    /// `PINNED_V2_HEADER_HEX`, encoded as hex.
    const PINNED_DIGEST_HASH_AFTER_LEGACY_HEX: &str = "59b278ca41b536d595a88dca99607819863a9f46a333e45388a1bf7c3c4db60096b1306c69d2711c0422dc3a256e2ef19b91fca96188f586bb51788f3466da41";

    /// The digest hash of the block with the digest previous hash `pinned_digest_previous_hash` and the header in
    /// `PINNED_V2_HEADER_HEX`, encoded as hex.
    const PINNED_DIGEST_HASH_AFTER_DIGEST_HEX: &str = "4595c3fefe615e368e6c0e04ae9a2898b3c51447a7d736ad72ad67da82835a21e5347f61d2e4df8acb88639ffd8df985611bb55dd8dbf669837ff999a57a1935";

    /// The digest hash in `PINNED_DIGEST_HASH_AFTER_LEGACY_HEX`, as a string.
    const PINNED_DIGEST_HASH_AFTER_LEGACY: &str = "ab1txe83jjpk5mdt9dg3h9fjcrcrxrr486x5ve7g5ug5xlhc0zdkcqfdvfsd35ayuguqs3dcw39dch0rxu3lj5krz84s6a4z7y0x3nd5sgsr9h4y";

    type BlockHash = <CurrentNetwork as Network>::BlockHash;

    /// Returns a legacy block hash.
    fn pinned_legacy_previous_hash() -> BlockHash {
        BlockHash::from_legacy_field(Field::from_u64(1234567890))
    }

    /// Returns a digest block hash.
    fn pinned_digest_previous_hash() -> BlockHash {
        BlockHash::from_digest(crate::header::test_helpers::byte_pattern::<64>(200, 3))
    }

    /// Returns the digest hash of the block with the given previous block hash and the given bytes of a block
    /// header, on the network with the given ID.
    fn expected_digest_hash(network_id: u16, previous_hash: &[u8], header: &[u8]) -> [u8; 64] {
        Blake2b512::hash(&[&network_id.to_le_bytes()[..], previous_hash, header].concat(), b"AleoBlockHash000")
    }

    #[test]
    fn test_pinned_digest_hash() -> Result<()> {
        use crate::header::test_helpers::{
            PINNED_V2_HEADER_HEX,
            V2_HEADER_SIZE_IN_BYTES,
            decode_hex,
            pinned_v2_header,
        };

        let header = pinned_v2_header();
        let header_bytes = decode_hex(PINNED_V2_HEADER_HEX);
        assert_eq!(header.to_bytes_le()?, header_bytes);
        assert_eq!((header.version(), header_bytes.len()), (2, V2_HEADER_SIZE_IN_BYTES));
        test_helpers::print_vector("block_hash.header", &header_bytes);

        for (name, previous_hash, size, pinned) in [
            ("legacy", pinned_legacy_previous_hash(), 32, PINNED_DIGEST_HASH_AFTER_LEGACY_HEX),
            ("digest", pinned_digest_previous_hash(), 65, PINNED_DIGEST_HASH_AFTER_DIGEST_HEX),
        ] {
            let previous_hash_bytes = previous_hash.to_bytes_le()?;
            assert_eq!(previous_hash_bytes.len(), size);

            let expected = expected_digest_hash(0, &previous_hash_bytes, &header_bytes);
            let hash = Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &header)?;
            assert_eq!(hash, BlockHash::from_digest(expected));
            assert_eq!(test_helpers::encode_hex(&expected), pinned);
            // A digest block hash has no field element.
            assert!(hash.to_legacy_field().is_err());

            test_helpers::print_vector(&format!("block_hash.previous_hash.{name}"), &previous_hash_bytes);
            test_helpers::print_vector(&format!("block_hash.{name}"), &expected);
        }

        let hash = Block::<CurrentNetwork>::compute_digest_hash(pinned_legacy_previous_hash(), &header)?;
        assert_eq!(hash.to_string(), PINNED_DIGEST_HASH_AFTER_LEGACY);
        Ok(())
    }

    #[test]
    fn test_digest_hash_rejects_a_version_1_header() {
        let rng = &mut TestRng::default();

        let headers = [
            crate::header::test_helpers::pinned_v1_header(),
            crate::header::test_helpers::sample_block_header_v1(rng),
            *test_helpers::sample_genesis_block(rng).header(),
        ];
        for header in headers {
            assert_eq!(header.version(), 1);
            for previous_hash in [pinned_legacy_previous_hash(), pinned_digest_previous_hash()] {
                let error = Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &header).unwrap_err();
                assert_eq!(error.to_string(), "A version 1 block header has no digest block hash");
            }
        }
    }

    /// Returns a version 2 block header of `N` with fixed roots, at a height above 0, whose metadata holds the
    /// given values in the order of `Metadata::new`, after the network ID.
    fn header_v2_of<N: Network>(
        roots: [u8; 7],
        values: (u64, u32, u128, u128, u64, u64, u64, i64, i64),
    ) -> Result<Header<N>> {
        let root = |start: u8| crate::header::test_helpers::byte_pattern::<64>(start, 1);
        let (round, height, weight, cumulative_proof_target, coinbase_target, proof_target, last_target, last, now) =
            values;
        Header::from_digest_roots(
            Field::<N>::from_u64(u64::from(roots[0])).into(),
            root(roots[1]),
            root(roots[2]),
            root(roots[3]),
            root(roots[4]),
            root(roots[5]),
            [roots[6]; 32],
            Metadata::new(
                N::ID,
                round,
                height,
                weight,
                cumulative_proof_target,
                coinbase_target,
                proof_target,
                last_target,
                last,
                now,
            )?,
        )
    }

    /// The roots and the metadata values of a header that `header_v2_of` returns on each network.
    const ROOTS: [u8; 7] = [10, 20, 30, 40, 50, 60, 70];
    const VALUES: (u64, u32, u128, u128, u64, u64, u64, i64, i64) =
        (1000, 500, 7, 8, u64::MAX - 10, u64::MAX - 20, u64::MAX - 30, i64::MAX - 40, i64::MAX - 50);

    #[test]
    fn test_digest_hash_binds_the_network() -> Result<()> {
        use console::network::TestnetV0;

        let mainnet_header = header_v2_of::<CurrentNetwork>(ROOTS, VALUES)?;
        let testnet_header = header_v2_of::<TestnetV0>(ROOTS, VALUES)?;

        // The bytes of the two headers differ in the network ID of the metadata only.
        let mainnet_bytes = mainnet_header.to_bytes_le()?;
        let testnet_bytes = testnet_header.to_bytes_le()?;
        let differences: Vec<_> = (0..mainnet_bytes.len()).filter(|i| mainnet_bytes[*i] != testnet_bytes[*i]).collect();
        assert_eq!(differences, [1 + 32 + 5 * 64 + 32 + 1]);

        // The same previous hash, on both networks.
        let digest = crate::header::test_helpers::byte_pattern::<64>(200, 3);
        let mainnet_previous_hash = BlockHash::from_digest(digest);
        let testnet_previous_hash = <TestnetV0 as Network>::BlockHash::from_digest(digest);
        let previous_hash_bytes = mainnet_previous_hash.to_bytes_le()?;
        assert_eq!(testnet_previous_hash.to_bytes_le()?, previous_hash_bytes);

        let mainnet_hash = Block::<CurrentNetwork>::compute_digest_hash(mainnet_previous_hash, &mainnet_header)?;
        let testnet_hash = Block::<TestnetV0>::compute_digest_hash(testnet_previous_hash, &testnet_header)?;
        assert_eq!(mainnet_hash, BlockHash::from_digest(expected_digest_hash(0, &previous_hash_bytes, &mainnet_bytes)));
        assert_eq!(
            testnet_hash,
            <TestnetV0 as Network>::BlockHash::from_digest(expected_digest_hash(
                1,
                &previous_hash_bytes,
                &testnet_bytes
            ))
        );

        // The hash binds the network ID apart from the header: each of the four inputs has its own digest.
        let digests = [
            expected_digest_hash(0, &previous_hash_bytes, &mainnet_bytes),
            expected_digest_hash(1, &previous_hash_bytes, &mainnet_bytes),
            expected_digest_hash(0, &previous_hash_bytes, &testnet_bytes),
            expected_digest_hash(1, &previous_hash_bytes, &testnet_bytes),
        ];
        for (i, digest) in digests.iter().enumerate() {
            assert!(!digests[i + 1..].contains(digest), "digest {i} is not unique");
        }
        Ok(())
    }

    #[test]
    fn test_digest_hash_binds_the_previous_hash_and_each_header_field() -> Result<()> {
        let header = header_v2_of::<CurrentNetwork>(ROOTS, VALUES)?;
        let previous_hash = pinned_digest_previous_hash();
        let mut hashes = vec![Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &header)?];

        // Change the previous hash: another digest, a legacy hash, and the legacy hash of the first 31 bytes.
        let previous_hash_bytes = previous_hash.to_bytes_le()?;
        let mut other_digest = crate::header::test_helpers::byte_pattern::<64>(200, 3);
        other_digest[63] ^= 1;
        let truncated = BlockHash::read_le(&[&previous_hash_bytes[..31], &[0u8][..]].concat()[..])?;
        assert!(truncated.to_legacy_field().is_ok());
        for other in [BlockHash::from_digest(other_digest), pinned_legacy_previous_hash(), truncated] {
            hashes.push(Block::<CurrentNetwork>::compute_digest_hash(other, &header)?);
        }

        // Change the previous state root and each of the six roots.
        for i in 0..ROOTS.len() {
            let mut roots = ROOTS;
            roots[i] += 1;
            let other = header_v2_of::<CurrentNetwork>(roots, VALUES)?;
            hashes.push(Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &other)?);
        }
        // Give one root the value of another.
        let other = header_v2_of::<CurrentNetwork>([10, 30, 20, 40, 50, 60, 70], VALUES)?;
        hashes.push(Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &other)?);

        // Change each value of the metadata.
        let (round, height, weight, cumulative_proof_target, coinbase_target, proof_target, last_target, last, now) =
            VALUES;
        for values in [
            (round + 1, height, weight, cumulative_proof_target, coinbase_target, proof_target, last_target, last, now),
            (round, height + 1, weight, cumulative_proof_target, coinbase_target, proof_target, last_target, last, now),
            (round, height, weight + 1, cumulative_proof_target, coinbase_target, proof_target, last_target, last, now),
            (round, height, weight, cumulative_proof_target + 1, coinbase_target, proof_target, last_target, last, now),
            (round, height, weight, cumulative_proof_target, coinbase_target + 1, proof_target, last_target, last, now),
            (round, height, weight, cumulative_proof_target, coinbase_target, proof_target + 1, last_target, last, now),
            (round, height, weight, cumulative_proof_target, coinbase_target, proof_target, last_target + 1, last, now),
            (round, height, weight, cumulative_proof_target, coinbase_target, proof_target, last_target, last + 1, now),
            (round, height, weight, cumulative_proof_target, coinbase_target, proof_target, last_target, last, now + 1),
            // Two values of the metadata swap.
            (round, height, cumulative_proof_target, weight, coinbase_target, proof_target, last_target, last, now),
        ] {
            let other = header_v2_of::<CurrentNetwork>(ROOTS, values)?;
            assert_ne!(other, header);
            hashes.push(Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &other)?);
        }

        // Change one bit of each byte of the six roots, and read the header that the bytes encode.
        let header_bytes = header.to_bytes_le()?;
        for index in 1 + 32..1 + 32 + 5 * 64 + 32 {
            let mut changed = header_bytes.clone();
            changed[index] ^= 1;
            let other = Header::<CurrentNetwork>::read_le_any_version(&changed[..])?;
            assert_eq!(other.to_bytes_le()?, changed);
            hashes.push(Block::<CurrentNetwork>::compute_digest_hash(previous_hash, &other)?);
        }

        // Each change gives another hash.
        assert_eq!(hashes.len(), 1 + 3 + 7 + 1 + 10 + 352);
        let unique: std::collections::HashSet<_> = hashes.iter().map(|hash| hash.to_string()).collect();
        assert_eq!(unique.len(), hashes.len());
        Ok(())
    }

    type CurrentAleo = snarkvm_circuit::network::AleoV0;

    /// The numbers of constants, public variables, private variables and constraints of a circuit.
    type Counts = (u64, u64, u64, u64);

    /// The size of the circuit of `StatePath::verify` in constant, public and private mode, which the tests of
    /// that circuit pin.
    const STATE_PATH_VERIFY_COUNTS: [Counts; 3] =
        [(112709, 1, 2, 2), (29450, 453, 130867, 131522), (29450, 1, 131319, 131522)];

    /// The numbers of public variables, private variables, constraints and nonzeros of an assignment.
    type AssignmentCounts = (u64, u64, u64, (u64, u64, u64));

    /// The size of the record inclusion circuit.
    const INCLUSION_CIRCUIT_COUNTS: AssignmentCounts = (6, 134624, 134838, (290347, 173863, 241146));

    /// A block of a test chain.
    struct ChainBlock {
        /// The header of the block.
        header: Header<CurrentNetwork>,
        /// The transactions of the block.
        transactions: Transactions<CurrentNetwork>,
        /// The inclusion hash of the previous block.
        previous_inclusion_hash: Field<CurrentNetwork>,
        /// The inclusion hash of the block.
        inclusion_hash: Field<CurrentNetwork>,
        /// The leaves of the commitments inclusion tree, for a block whose inclusion header holds its root.
        commitments_inclusion_leaves: Option<Vec<TransitionLeaf<CurrentNetwork>>>,
    }

    /// A test chain: its blocks in the order of their heights, and the block tree of their inclusion hashes.
    struct Chain {
        blocks: Vec<ChainBlock>,
        tree: console::program::BlockTree<CurrentNetwork>,
    }

    impl Chain {
        /// Returns a chain without blocks.
        fn new() -> Result<Self> {
            Ok(Self { blocks: Vec::new(), tree: CurrentNetwork::merkle_tree_bhp(&[])? })
        }

        /// Returns the height of the next block.
        fn next_height(&self) -> Result<u32> {
            Ok(u32::try_from(self.blocks.len())?)
        }

        /// Returns the inclusion hash of the latest block, or zero for a chain without blocks.
        fn latest_inclusion_hash(&self) -> Field<CurrentNetwork> {
            self.blocks.last().map_or(Field::zero(), |block| block.inclusion_hash)
        }

        /// Returns the metadata of the next block, which is not a genesis block.
        fn next_metadata(&self) -> Result<Metadata<CurrentNetwork>> {
            let height = self.next_height()?;
            Metadata::new(
                CurrentNetwork::ID,
                u64::from(height) * 2,
                height,
                0,
                u128::from(height) * 1000,
                CurrentNetwork::GENESIS_COINBASE_TARGET,
                CurrentNetwork::GENESIS_PROOF_TARGET + 1,
                CurrentNetwork::GENESIS_COINBASE_TARGET,
                CurrentNetwork::GENESIS_TIMESTAMP + i64::from(height - 1) * 100,
                CurrentNetwork::GENESIS_TIMESTAMP + i64::from(height) * 100,
            )
        }

        /// Appends a block with the given header and transactions. Its leaf in the block tree is its inclusion hash.
        fn push(&mut self, header: Header<CurrentNetwork>, transactions: Transactions<CurrentNetwork>) -> Result<()> {
            let previous_inclusion_hash = self.latest_inclusion_hash();
            let header_root = header.to_inclusion_root(transactions.to_transactions_root()?)?;
            let inclusion_hash = Block::<CurrentNetwork>::compute_inclusion_hash(previous_inclusion_hash, header_root)?;
            self.tree.append(&[inclusion_hash.to_bits_le()])?;
            self.blocks.push(ChainBlock {
                header,
                transactions,
                previous_inclusion_hash,
                inclusion_hash,
                commitments_inclusion_leaves: None,
            });
            Ok(())
        }

        /// Appends a block with a version 2 header for the given transactions, whose inclusion header holds the
        /// root of the commitments inclusion tree of the given leaves.
        fn push_packed(
            &mut self,
            transactions: Transactions<CurrentNetwork>,
            leaves: Vec<TransitionLeaf<CurrentNetwork>>,
        ) -> Result<()> {
            let header = self.next_digest_header(&transactions)?;
            let previous_inclusion_hash = self.latest_inclusion_hash();
            let transactions_inclusion_root = Transactions::commitments_inclusion_root(&leaves)?;
            let header_root = header.to_inclusion_root(transactions_inclusion_root)?;
            let inclusion_hash = Block::<CurrentNetwork>::compute_inclusion_hash(previous_inclusion_hash, header_root)?;
            self.tree.append(&[inclusion_hash.to_bits_le()])?;
            self.blocks.push(ChainBlock {
                header,
                transactions,
                previous_inclusion_hash,
                inclusion_hash,
                commitments_inclusion_leaves: Some(leaves),
            });
            Ok(())
        }

        /// Appends a block with a version 1 header and the given transactions.
        fn push_legacy(&mut self, transactions: Transactions<CurrentNetwork>) -> Result<()> {
            let header = Header::from(
                (*self.tree.root()).into(),
                transactions.to_transactions_root()?,
                transactions.to_finalize_root(vec![])?,
                Ratifications::<CurrentNetwork>::try_from(vec![])?.to_ratifications_root()?,
                Field::zero(),
                Field::zero(),
                self.next_metadata()?,
            )?;
            self.push(header, transactions)
        }

        /// Appends a block with a version 2 header and the given transactions, which hold digest IDs.
        fn push_digest(&mut self, transactions: Transactions<CurrentNetwork>) -> Result<()> {
            let header = self.next_digest_header(&transactions)?;
            self.push(header, transactions)
        }

        /// Returns the version 2 header of the next block, which holds the given transactions.
        fn next_digest_header(&self, transactions: &Transactions<CurrentNetwork>) -> Result<Header<CurrentNetwork>> {
            Header::from_digest_roots(
                (*self.tree.root()).into(),
                transactions.to_transactions_digest_root()?,
                transactions.to_finalize_digest_root(&[])?,
                Ratifications::<CurrentNetwork>::try_from(vec![])?.to_ratifications_digest_root()?,
                Solutions::<CurrentNetwork>::from(None).to_solutions_digest_root()?,
                [0u8; 64],
                [0u8; 32],
                self.next_metadata()?,
            )
        }

        /// Returns the block tree of the blocks below `height`, then a block with the given inclusion hash.
        fn tree_with(
            &self,
            height: u32,
            inclusion_hash: Field<CurrentNetwork>,
        ) -> Result<console::program::BlockTree<CurrentNetwork>> {
            let mut leaves: Vec<_> =
                self.blocks[..height as usize].iter().map(|block| block.inclusion_hash.to_bits_le()).collect();
            leaves.push(inclusion_hash.to_bits_le());
            CurrentNetwork::merkle_tree_bhp(&leaves)
        }

        /// Returns the state path to the root of the block tree, for the record with the given commitment in the
        /// block at the given height.
        fn state_path(&self, height: u32, commitment: &Field<CurrentNetwork>) -> Result<StatePath<CurrentNetwork>> {
            let block = &self.blocks[height as usize];
            let Some(transaction) = block.transactions.find_transaction_for_commitment(commitment) else {
                bail!("The transaction for commitment '{commitment}' is not in block {height}");
            };
            let Some(transition) = block.transactions.find_transition_for_commitment(commitment) else {
                bail!("The transition for commitment '{commitment}' is not in block {height}");
            };

            // Construct the block path.
            let block_path = self.tree.prove(height as usize, &block.inclusion_hash.to_bits_le())?;

            // Construct the header root, header path and header leaf.
            let transactions_inclusion_root = block.transactions.to_transactions_root()?;
            let header_root = block.header.to_inclusion_root(transactions_inclusion_root)?;
            let header_leaf = block.header.to_inclusion_leaf(transactions_inclusion_root)?;
            let header_path = block.header.to_inclusion_path(transactions_inclusion_root)?;

            // Construct the transactions path, transaction path and transaction leaf.
            let transactions_path = block.transactions.to_path(transaction.id())?;
            let transaction_leaf = transaction.to_leaf(transition.id())?;
            let transaction_path = transaction.to_path(&transaction_leaf)?;

            // Construct the transition root, transition path and transition leaf.
            let transition_root = transition.to_root()?;
            let transition_leaf = transition.to_leaf(commitment, false)?;
            let transition_path = transition.to_path(&transition_leaf)?;

            Ok(StatePath::from(
                (*self.tree.root()).into(),
                block_path,
                block.inclusion_hash,
                block.previous_inclusion_hash,
                header_root,
                header_path,
                header_leaf,
                transactions_path,
                transaction.inclusion_root()?,
                transaction_path,
                transaction_leaf,
                transition_root,
                *transition.tcm(),
                transition_path,
                transition_leaf,
            ))
        }

        /// Returns the state path to the root of the block tree, for the record with the given commitment in the
        /// commitments inclusion tree of the block at the given height.
        fn packed_state_path(
            &self,
            height: u32,
            commitment: &Field<CurrentNetwork>,
        ) -> Result<StatePath<CurrentNetwork>> {
            let block = &self.blocks[height as usize];
            let Some(leaves) = &block.commitments_inclusion_leaves else {
                bail!("Block {height} has no commitments inclusion tree");
            };
            Transactions::commitments_state_path(
                leaves,
                commitment,
                &block.header,
                block.previous_inclusion_hash,
                &self.tree,
            )
        }
    }

    /// Returns the chain of the given genesis block, then a block with a version 1 header and no transactions,
    /// then a block with a version 2 header and the given transactions.
    fn sample_chain(genesis: &Block<CurrentNetwork>, transactions: &Transactions<CurrentNetwork>) -> Result<Chain> {
        let mut chain = Chain::new()?;
        chain.push(*genesis.header(), genesis.transactions().clone())?;
        chain.push_legacy(Transactions::from(&[]))?;
        chain.push_digest(crate::transactions::test_helpers::with_digest_ids(transactions))?;
        assert_eq!(chain.blocks.iter().map(|block| block.header.version()).collect::<Vec<_>>(), [1, 1, 2]);
        Ok(chain)
    }

    /// Returns the commitment of the first record in the transactions.
    fn first_commitment(transactions: &Transactions<CurrentNetwork>) -> Result<Field<CurrentNetwork>> {
        match transactions.commitments().next() {
            Some(commitment) => Ok(*commitment),
            None => bail!("The transactions hold no record"),
        }
    }

    /// Returns the state path with the values of `state_path` from the transactions path down, and with the
    /// given values above the transactions path.
    fn with_upper_values(
        state_path: &StatePath<CurrentNetwork>,
        global_state_root: Field<CurrentNetwork>,
        block_path: BlockPath<CurrentNetwork>,
        block_hash: Field<CurrentNetwork>,
        previous_block_hash: Field<CurrentNetwork>,
        header_root: Field<CurrentNetwork>,
        header_path: HeaderPath<CurrentNetwork>,
        header_leaf: HeaderLeaf<CurrentNetwork>,
    ) -> StatePath<CurrentNetwork> {
        StatePath::from(
            global_state_root.into(),
            block_path,
            block_hash,
            previous_block_hash,
            header_root,
            header_path,
            header_leaf,
            state_path.transactions_path().clone(),
            *state_path.transaction_id(),
            state_path.transaction_path().clone(),
            *state_path.transaction_leaf(),
            *state_path.transition_root(),
            *state_path.tcm(),
            state_path.transition_path().clone(),
            *state_path.transition_leaf(),
        )
    }

    /// Runs the circuit of `StatePath::verify` on the state path in the given mode. Returns the value that the
    /// circuit returns, and the size of the circuit.
    fn verify_in_circuit(
        mode: snarkvm_circuit::Mode,
        state_path: &StatePath<CurrentNetwork>,
        is_global: bool,
        local_state_root: Field<CurrentNetwork>,
    ) -> (bool, Counts) {
        use snarkvm_circuit::{Eject, Environment, Inject};

        let result = CurrentAleo::scope("StatePath::verify", || {
            let is_global = snarkvm_circuit::Boolean::<CurrentAleo>::new(mode, is_global);
            let local_state_root = snarkvm_circuit::Field::<CurrentAleo>::new(mode, local_state_root);
            let state_path = snarkvm_circuit::StatePath::<CurrentAleo>::new(mode, state_path.clone());
            let is_valid = state_path.verify(&is_global, &local_state_root);
            assert!(CurrentAleo::is_satisfied_in_scope());
            let counts = (
                CurrentAleo::num_constants_in_scope(),
                CurrentAleo::num_public_in_scope(),
                CurrentAleo::num_private_in_scope(),
                CurrentAleo::num_constraints_in_scope(),
            );
            (is_valid.eject_value(), counts)
        });
        CurrentAleo::reset();
        result
    }

    /// Synthesizes the record inclusion circuit for a global state path and a record with the commitment of the
    /// state path. Returns whether the assignment satisfies every constraint, and the size of the circuit.
    fn synthesize_inclusion_circuit(
        state_path: &StatePath<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<(bool, AssignmentCounts)> {
        // The height of the block of the record is the index of its leaf in the block tree.
        let height = u32::try_from(*state_path.block_path().leaf_index())?;
        let is_record_block_height_reached = height >= CurrentNetwork::INCLUSION_UPGRADE_HEIGHT()?;
        synthesize_inclusion_circuit_with(state_path, is_record_block_height_reached, rng)
    }

    /// Synthesizes the record inclusion circuit for a global state path, a record with the commitment of the
    /// state path, and the given claim that the height of the block of the record is at or above the upgrade
    /// height. Returns whether the assignment satisfies every constraint, and the size of the circuit.
    fn synthesize_inclusion_circuit_with(
        state_path: &StatePath<CurrentNetwork>,
        is_record_block_height_reached: bool,
        rng: &mut TestRng,
    ) -> Result<(bool, AssignmentCounts)> {
        let commitment = state_path.transition_leaf().id();
        let gamma = Group::rand(rng);
        let serial_number =
            Record::<CurrentNetwork, Plaintext<CurrentNetwork>>::serial_number_from_gamma(&gamma, commitment)?;
        let upgrade_block_height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT()?;
        let assignment = InclusionAssignment::new(
            state_path.clone(),
            commitment,
            gamma,
            serial_number,
            is_record_block_height_reached,
            upgrade_block_height,
            Field::zero(),
            true,
        )
        .to_circuit_assignment::<CurrentAleo>()?;

        let is_satisfied = assignment.constraints().iter().all(|constraint| {
            let (a, b, c) = constraint.to_terms();
            a.value() * b.value() == c.value()
        });
        let counts = (
            assignment.num_public(),
            assignment.num_private(),
            assignment.num_constraints(),
            assignment.num_nonzeros(),
        );
        Ok((is_satisfied, counts))
    }

    /// Checks that `Block::compute_inclusion_hash` gives the hash of the block from the previous block hash and
    /// the header root.
    fn check_legacy_inclusion_hash<N: Network>(block: &Block<N>) -> Result<()> {
        let previous_hash = block.previous_hash().to_legacy_field()?;
        let header_root = block.header().to_root()?;
        let inclusion_hash = Block::<N>::compute_inclusion_hash(previous_hash, header_root)?;
        assert_eq!(N::BlockHash::from_legacy_field(inclusion_hash), block.hash());
        assert_eq!(inclusion_hash, block.inclusion_hash()?);

        // The hash is the BHP-1024 hash of the bits of the previous hash, then the bits of the header root.
        let preimage = [previous_hash.to_bits_le(), header_root.to_bits_le()].concat();
        assert_eq!(inclusion_hash, N::hash_bhp1024(&preimage)?);
        // The order of the two values matters.
        assert_ne!(inclusion_hash, Block::<N>::compute_inclusion_hash(header_root, previous_hash)?);
        Ok(())
    }

    #[test]
    fn test_inclusion_hash_of_a_legacy_block_is_its_block_hash() -> Result<()> {
        use console::network::TestnetV0;

        let rng = &mut TestRng::default();

        check_legacy_inclusion_hash(&test_helpers::sample_genesis_block(rng))?;
        // `dev-network` lowers the consensus heights and the genesis targets together, and rejects the blocks.
        if CurrentNetwork::CONSENSUS_VERSION_HEIGHTS() == &CurrentNetwork::_CONSENSUS_VERSION_HEIGHTS {
            check_legacy_inclusion_hash(&Block::<CurrentNetwork>::read_le(CurrentNetwork::genesis_bytes())?)?;
            check_legacy_inclusion_hash(&Block::<TestnetV0>::read_le(TestnetV0::genesis_bytes())?)?;
        }
        Ok(())
    }

    #[test]
    fn test_state_path_of_the_mainnet_genesis_block_is_pinned() -> Result<()> {
        let Some(genesis) = test_helpers::shipped_genesis_block() else { return Ok(()) };
        let commitment = first_commitment(genesis.transactions())?;

        // The chain of the genesis block gives the state path that the block store gives.
        let mut chain = Chain::new()?;
        chain.push(*genesis.header(), genesis.transactions().clone())?;
        let state_path = chain.state_path(0, &commitment)?;
        state_path.verify(true, Field::zero())?;
        let pinned = [
            state_path.header_leaf().to_string(),
            state_path.header_root().to_string(),
            BlockHash::from_legacy_field(state_path.previous_block_hash()).to_string(),
            BlockHash::from_legacy_field(state_path.block_hash()).to_string(),
            state_path.global_state_root().to_string(),
        ];
        let expected = [
            r#"{"index":1,"id":"4035423126578141205530950321011047260434062165156342052517186048435222015114field"}"#,
            "2227386594187512237581951525019978123088085426471246430815004990606438230585field",
            "ab1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5g436j",
            "ab19dklwl9vp63zu3hwg57wyhvmqf92fx5g8x0t6dr72py8r87pxupqfne5t9",
            "sr18tykp3znsstgwlj2j4nxhzftued7xwalrn7fse2srhfm7g2gmups7h8hrn",
        ];
        assert_eq!(pinned.iter().map(String::as_str).collect::<Vec<_>>(), expected);
        Ok(())
    }

    /// Checks the state path of each record in a block with a version 2 header that holds the given
    /// transactions, after the given genesis block and a block with a version 1 header.
    /// Returns the state path of the first record.
    fn check_state_paths_of_a_version_2_block(
        genesis: &Block<CurrentNetwork>,
        transactions: &Transactions<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<StatePath<CurrentNetwork>> {
        use snarkvm_circuit::Mode;

        let chain = sample_chain(genesis, transactions)?;
        // The inclusion hash of a block with a version 1 header is its block hash.
        assert_eq!(chain.blocks[0].inclusion_hash, genesis.inclusion_hash()?);
        let block = &chain.blocks[2];
        // The header holds digest roots, and each transaction holds a digest ID.
        assert!(block.header.to_root().is_err());
        assert!(block.header.transactions_root().to_legacy_field().is_err());
        assert!(block.transactions.transaction_ids().all(|id| id.to_legacy_field().is_err()));
        let commitments = block.transactions.commitments().copied().collect::<Vec<_>>();
        assert!(!commitments.is_empty());

        // The circuit has a burn-in round, which allocates more constants.
        let legacy_commitment = first_commitment(genesis.transactions())?;
        let legacy_path = chain.state_path(0, &legacy_commitment)?;
        legacy_path.verify(true, Field::zero())?;
        verify_in_circuit(Mode::Private, &legacy_path, true, Field::zero());

        // The size of the circuits for a record in the block with the version 1 header.
        let legacy_counts = [Mode::Constant, Mode::Public, Mode::Private].map(|mode| {
            let (is_valid, counts) = verify_in_circuit(mode, &legacy_path, true, Field::zero());
            assert!(is_valid);
            counts
        });
        assert_eq!(legacy_counts, STATE_PATH_VERIFY_COUNTS);
        let (is_satisfied, legacy_inclusion_counts) = synthesize_inclusion_circuit(&legacy_path, rng)?;
        assert!(is_satisfied);
        assert_eq!(legacy_inclusion_counts, INCLUSION_CIRCUIT_COUNTS);

        for (i, commitment) in commitments.iter().enumerate() {
            let state_path = chain.state_path(2, commitment)?;
            assert_eq!(state_path.transition_leaf().id(), *commitment);
            assert_eq!(*state_path.block_path().leaf_index(), 2);
            assert_eq!(*state_path.header_path().leaf_index(), 1);
            assert_eq!(state_path.block_hash(), block.inclusion_hash);
            assert_eq!(state_path.previous_block_hash(), chain.blocks[1].inclusion_hash);
            assert_eq!(*state_path.global_state_root(), *chain.tree.root());
            // The transaction's node is the root of its transaction tree, which is its legacy ID.
            let local_state_root = *state_path.transaction_id();
            assert!(transactions.transaction_ids().any(|id| id.to_legacy_field().ok() == Some(local_state_root)));

            // The console verifier accepts the state path to the global state root, and to the local state root.
            state_path.verify(true, Field::zero())?;
            state_path.verify(false, local_state_root)?;
            assert!(state_path.verify(false, Field::zero()).is_err());

            // The state path survives its byte form and its string form.
            assert_eq!(StatePath::read_le(&state_path.to_bytes_le()?[..])?, state_path);
            assert_eq!(StatePath::from_str(&state_path.to_string())?, state_path);

            // The circuits are costly, so they run for the first record only.
            if i > 0 {
                continue;
            }

            // The circuit of `StatePath::verify` accepts the state path, and has the size that it has for a
            // record in a block with a version 1 header.
            let counts = [Mode::Constant, Mode::Public, Mode::Private].map(|mode| {
                let (is_valid, counts) = verify_in_circuit(mode, &state_path, true, Field::zero());
                assert!(is_valid, "{mode}");
                counts
            });
            assert_eq!(counts, legacy_counts);
            let (is_valid, local_counts) = verify_in_circuit(Mode::Private, &state_path, false, local_state_root);
            assert!(is_valid);
            assert_eq!(local_counts, legacy_counts[2]);
            let (is_valid, _) = verify_in_circuit(Mode::Private, &state_path, false, Field::zero());
            assert!(!is_valid);

            // The state path satisfies the record inclusion circuit, which has the same size.
            let (is_satisfied, inclusion_counts) = synthesize_inclusion_circuit(&state_path, rng)?;
            assert!(is_satisfied);
            assert_eq!(inclusion_counts, legacy_inclusion_counts);
        }
        chain.state_path(2, &commitments[0])
    }

    #[test]
    fn test_state_path_of_a_version_2_block() -> Result<()> {
        let rng = &mut TestRng::default();

        let genesis = test_helpers::sample_genesis_block(rng);
        check_state_paths_of_a_version_2_block(&genesis, genesis.transactions(), rng)?;
        Ok(())
    }

    #[test]
    fn test_state_path_of_a_version_2_block_with_the_mainnet_genesis_transactions() -> Result<()> {
        let rng = &mut TestRng::default();

        let Some(genesis) = test_helpers::shipped_genesis_block() else { return Ok(()) };
        assert_eq!(genesis.commitments().count(), 4);
        let state_path = check_state_paths_of_a_version_2_block(&genesis, genesis.transactions(), rng)?;

        // The values of the state path above the transactions path are pinned. The header leaf holds the
        // transactions root of the genesis block, which holds the same transactions.
        let pinned = [
            state_path.header_leaf().to_string(),
            state_path.header_root().to_string(),
            state_path.previous_block_hash().to_string(),
            state_path.block_hash().to_string(),
            state_path.global_state_root().to_string(),
        ];
        let expected = [
            r#"{"index":1,"id":"4035423126578141205530950321011047260434062165156342052517186048435222015114field"}"#,
            "7394034974915778129330002172054898305204405848747248081741295853285519150883field",
            "5169548741990012669692479895058284219793223836276595647209416393550002339765field",
            "5400600093323122182265130157404332086066280612379894519224581160581398474477field",
            "sr1d5z0r0vhlsvgfp5csm3h5znep6eqmq4rlldhctkwek74enryuv9s7e9te8",
        ];
        assert_eq!(pinned.iter().map(String::as_str).collect::<Vec<_>>(), expected);
        Ok(())
    }

    /// Checks that the console verifier rejects the state path with an error that contains `message`, that the
    /// circuit of `StatePath::verify` returns `false` for it, and that it does not satisfy the record inclusion
    /// circuit.
    fn check_rejected(state_path: &StatePath<CurrentNetwork>, message: &str, rng: &mut TestRng) -> Result<()> {
        let error = state_path.verify(true, Field::zero()).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");

        let (is_valid, counts) = verify_in_circuit(snarkvm_circuit::Mode::Private, state_path, true, Field::zero());
        assert!(!is_valid, "{message}");
        assert_eq!(counts, STATE_PATH_VERIFY_COUNTS[2]);

        let (is_satisfied, counts) = synthesize_inclusion_circuit(state_path, rng)?;
        assert!(!is_satisfied, "{message}");
        assert_eq!(counts, INCLUSION_CIRCUIT_COUNTS);
        Ok(())
    }

    #[test]
    fn test_state_path_of_a_version_2_block_rejects_other_values() -> Result<()> {
        let rng = &mut TestRng::default();

        let genesis = test_helpers::sample_genesis_block(rng);
        let chain = sample_chain(&genesis, genesis.transactions())?;
        let block = &chain.blocks[2];
        let commitment = first_commitment(&block.transactions)?;
        let state_path = chain.state_path(2, &commitment)?;
        let transactions_inclusion_root = block.transactions.to_transactions_root()?;
        assert_eq!(state_path.header_leaf().id(), transactions_inclusion_root);

        // The circuit has a burn-in round, which allocates more constants.
        verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());
        // The control is accepted.
        state_path.verify(true, Field::zero())?;
        let (is_valid, counts) = verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());
        assert!(is_valid);
        assert_eq!(counts, STATE_PATH_VERIFY_COUNTS[2]);
        assert!(synthesize_inclusion_circuit(&state_path, rng)?.0);

        // Returns the state path of the record for a block with the given header root, header path and header
        // leaf, whose inclusion hash is in the block tree at the height of the block.
        let with_header_values = |header_root, header_path, header_leaf| {
            let inclusion_hash =
                Block::<CurrentNetwork>::compute_inclusion_hash(block.previous_inclusion_hash, header_root)?;
            let tree = chain.tree_with(2, inclusion_hash)?;
            Ok::<_, Error>(with_upper_values(
                &state_path,
                *tree.root(),
                tree.prove(2, &inclusion_hash.to_bits_le())?,
                inclusion_hash,
                block.previous_inclusion_hash,
                header_root,
                header_path,
                header_leaf,
            ))
        };
        // The values of the control give the control.
        let control =
            with_header_values(*state_path.header_root(), state_path.header_path().clone(), *state_path.header_leaf())?;
        assert_eq!(control, state_path);

        // The leaf at index 1 holds the digest transactions root, truncated to a field.
        let digest = block.header.transactions_root().to_digest()?;
        assert_eq!(digest, block.transactions.to_transactions_digest_root()?);
        let truncated = Field::<CurrentNetwork>::from_bits_le(
            &digest.to_bits_le()[..Field::<CurrentNetwork>::size_in_data_bits()],
        )?;
        let candidate = with_header_values(
            block.header.to_inclusion_root(truncated)?,
            block.header.to_inclusion_path(truncated)?,
            block.header.to_inclusion_leaf(truncated)?,
        )?;
        assert_eq!(candidate.header_leaf(), &HeaderLeaf::new(1, truncated));
        check_rejected(&candidate, "Transaction '", rng)?;

        // The transactions inclusion root is in the leaf at index 2.
        let zero = Field::<CurrentNetwork>::zero();
        let metadata_hash = block.header.metadata().to_hash()?;
        let leaf_ids = [
            *block.header.previous_state_root(),
            zero,
            transactions_inclusion_root,
            zero,
            zero,
            zero,
            zero,
            metadata_hash,
        ];
        let mut leaves = Vec::with_capacity(leaf_ids.len());
        for (index, id) in leaf_ids.into_iter().enumerate() {
            leaves.push(HeaderLeaf::<CurrentNetwork>::new(u8::try_from(index)?, id).to_bits_le());
        }
        let header_tree = CurrentNetwork::merkle_tree_bhp::<HEADER_DEPTH>(&leaves)?;
        let header_leaf = HeaderLeaf::new(2, transactions_inclusion_root);
        let candidate =
            with_header_values(*header_tree.root(), header_tree.prove(2, &header_leaf.to_bits_le())?, header_leaf)?;
        check_rejected(&candidate, "Header leaf index must be 1", rng)?;

        // Returns the state path of the control with the given block path and previous block hash.
        let with_block_values = |block_path, previous_block_hash| {
            with_upper_values(
                &state_path,
                *state_path.global_state_root(),
                block_path,
                state_path.block_hash(),
                previous_block_hash,
                *state_path.header_root(),
                state_path.header_path().clone(),
                *state_path.header_leaf(),
            )
        };

        // The previous inclusion hash is another hash: the inclusion hash of the block two heights below, the
        // inclusion hash of the block itself, and zero.
        for previous_block_hash in [chain.blocks[0].inclusion_hash, block.inclusion_hash, zero] {
            let candidate = with_block_values(state_path.block_path().clone(), previous_block_hash);
            check_rejected(&candidate, "Double-check the previous block hash and block header root", rng)?;
        }

        // The leaf in the block tree is at another height.
        for height in [1u64, 3] {
            let block_path = BlockPath::try_from((U64::new(height), state_path.block_path().siblings().to_vec()))?;
            let candidate = with_block_values(block_path, state_path.previous_block_hash());
            check_rejected(&candidate, "(a block hash) does not belong to", rng)?;
        }
        // The block path is the path of the block one height below.
        let block_path = chain.tree.prove(1, &chain.blocks[1].inclusion_hash.to_bits_le())?;
        let candidate = with_block_values(block_path, state_path.previous_block_hash());
        check_rejected(&candidate, "(a block hash) does not belong to", rng)?;
        Ok(())
    }

    #[test]
    fn test_state_paths_across_two_version_2_blocks() -> Result<()> {
        let rng = &mut TestRng::default();

        let genesis = test_helpers::sample_genesis_block(rng);
        let mut chain = sample_chain(&genesis, genesis.transactions())?;
        let commitment = first_commitment(&chain.blocks[2].transactions)?;
        let state_root = *chain.tree.root();
        let state_path = chain.state_path(2, &commitment)?;

        // Append a second block with a version 2 header, which holds another transaction.
        let confirmed = crate::transactions::confirmed::test_helpers::sample_accepted_execute(0, true, rng);
        let transactions = crate::transactions::test_helpers::with_digest_ids(&Transactions::from(&[confirmed]));
        chain.push_digest(transactions)?;
        assert_eq!(chain.blocks.iter().map(|block| block.header.version()).collect::<Vec<_>>(), [1, 1, 2, 2]);
        let (first, second) = (&chain.blocks[2], &chain.blocks[3]);

        // The inclusion hashes chain from the hash of the block with the version 1 header.
        assert_eq!(first.previous_inclusion_hash, chain.blocks[1].inclusion_hash);
        assert_eq!(second.previous_inclusion_hash, first.inclusion_hash);
        for block in [first, second] {
            let header_root = block.header.to_inclusion_root(block.transactions.to_transactions_root()?)?;
            let preimage = [block.previous_inclusion_hash.to_bits_le(), header_root.to_bits_le()].concat();
            assert_eq!(block.inclusion_hash, CurrentNetwork::hash_bhp1024(&preimage)?);
        }
        // The second header holds the root of the block tree that ends in the first block.
        assert_eq!(*second.header.previous_state_root(), state_root);
        assert_ne!(*chain.tree.root(), state_root);

        // The digest hashes chain apart from the inclusion hashes.
        let legacy_hash = BlockHash::from_legacy_field(first.previous_inclusion_hash);
        let first_hash = Block::<CurrentNetwork>::compute_digest_hash(legacy_hash, &first.header)?;
        let second_hash = Block::<CurrentNetwork>::compute_digest_hash(first_hash, &second.header)?;
        assert!(first_hash.to_legacy_field().is_err() && second_hash.to_legacy_field().is_err());

        // The circuit has a burn-in round, which allocates more constants.
        verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());

        // The state path to the root after the first block stays valid, and is not a path to the latest root.
        state_path.verify(true, Field::zero())?;
        assert_eq!(*state_path.global_state_root(), state_root);

        // A record in each block has a state path to the latest root.
        let other_commitment = first_commitment(&second.transactions)?;
        for (height, commitment) in [(2, commitment), (3, other_commitment)] {
            let state_path = chain.state_path(height, &commitment)?;
            assert_eq!(*state_path.global_state_root(), *chain.tree.root());
            assert_eq!(*state_path.block_path().leaf_index(), u64::from(height));
            state_path.verify(true, Field::zero())?;
            state_path.verify(false, *state_path.transaction_id())?;

            let (is_valid, counts) =
                verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());
            assert!(is_valid);
            assert_eq!(counts, STATE_PATH_VERIFY_COUNTS[2]);
            assert!(synthesize_inclusion_circuit(&state_path, rng)?.0);
        }

        // The state path of the record in the first block does not verify with the hashes of the second block.
        let state_path = chain.state_path(2, &commitment)?;
        let candidate = with_upper_values(
            &state_path,
            *chain.tree.root(),
            chain.tree.prove(3, &second.inclusion_hash.to_bits_le())?,
            second.inclusion_hash,
            second.previous_inclusion_hash,
            *state_path.header_root(),
            state_path.header_path().clone(),
            *state_path.header_leaf(),
        );
        check_rejected(&candidate, "Double-check the previous block hash and block header root", rng)
    }

    /// Returns the chain of the given genesis block, then a block with a version 1 header and no transactions,
    /// then a block with a version 2 header and the given transactions, whose inclusion header holds the
    /// commitments inclusion root of the transactions.
    fn sample_packed_chain(
        genesis: &Block<CurrentNetwork>,
        transactions: &Transactions<CurrentNetwork>,
    ) -> Result<Chain> {
        let mut chain = Chain::new()?;
        chain.push(*genesis.header(), genesis.transactions().clone())?;
        chain.push_legacy(Transactions::from(&[]))?;
        let leaves = transactions.to_commitments_inclusion_leaves()?;
        chain.push_packed(crate::transactions::test_helpers::with_digest_ids(transactions), leaves)?;
        assert_eq!(chain.blocks.iter().map(|block| block.header.version()).collect::<Vec<_>>(), [1, 1, 2]);
        Ok(chain)
    }

    /// Returns the state path with the values of `state_path` above the transactions path, and with the given
    /// values from the transactions path down.
    fn with_lower_values(
        state_path: &StatePath<CurrentNetwork>,
        transactions_path: TransactionsPath<CurrentNetwork>,
        transaction_id: Field<CurrentNetwork>,
        transaction_path: TransactionPath<CurrentNetwork>,
        transaction_leaf: TransactionLeaf<CurrentNetwork>,
        transition_root: Field<CurrentNetwork>,
        tcm: Field<CurrentNetwork>,
        transition_path: TransitionPath<CurrentNetwork>,
        transition_leaf: TransitionLeaf<CurrentNetwork>,
    ) -> StatePath<CurrentNetwork> {
        StatePath::from(
            state_path.global_state_root(),
            state_path.block_path().clone(),
            state_path.block_hash(),
            state_path.previous_block_hash(),
            *state_path.header_root(),
            state_path.header_path().clone(),
            *state_path.header_leaf(),
            transactions_path,
            transaction_id,
            transaction_path,
            transaction_leaf,
            transition_root,
            tcm,
            transition_path,
            transition_leaf,
        )
    }

    /// Returns the state path of the control with the given transition values.
    fn with_transition_values(
        state_path: &StatePath<CurrentNetwork>,
        transition_root: Field<CurrentNetwork>,
        tcm: Field<CurrentNetwork>,
        transition_path: TransitionPath<CurrentNetwork>,
        transition_leaf: TransitionLeaf<CurrentNetwork>,
    ) -> StatePath<CurrentNetwork> {
        with_lower_values(
            state_path,
            state_path.transactions_path().clone(),
            *state_path.transaction_id(),
            state_path.transaction_path().clone(),
            *state_path.transaction_leaf(),
            transition_root,
            tcm,
            transition_path,
            transition_leaf,
        )
    }

    /// Checks the position of the record leaf of the state path in the commitments inclusion tree, and the values
    /// that the record inclusion circuit pins.
    fn check_packed_position(state_path: &StatePath<CurrentNetwork>, position: usize) -> Result<()> {
        let leaf = state_path.transition_leaf();
        assert_eq!(leaf.variant(), 3);
        assert_eq!(usize::from(leaf.index()), position % 32);
        assert_eq!(*state_path.transition_path().leaf_index(), u64::try_from(position % 32)?);
        assert_eq!(*state_path.tcm(), Field::zero());
        let transaction_leaf = state_path.transaction_leaf();
        assert_eq!(transaction_leaf.variant(), 1);
        assert_eq!(usize::from(transaction_leaf.index()), (position / 32) % 32);
        assert_eq!(*state_path.transaction_path().leaf_index(), u64::try_from((position / 32) % 32)?);
        assert_eq!(
            transaction_leaf.id(),
            CurrentNetwork::hash_bhp512(&to_bits_le![*state_path.transition_root(), Field::<CurrentNetwork>::zero()])?
        );
        assert_eq!(*state_path.transactions_path().leaf_index(), u64::try_from(position / 1024)?);
        assert_eq!(*state_path.header_path().leaf_index(), 1);
        assert_eq!(state_path.header_leaf().index(), 1);
        Ok(())
    }

    /// Checks the state path of each record in a block with a version 2 header whose inclusion header holds the
    /// commitments inclusion root of the given transactions, after the given genesis block and a block with a
    /// version 1 header. Returns the state path of the first record.
    fn check_packed_state_paths_of_a_version_2_block(
        genesis: &Block<CurrentNetwork>,
        transactions: &Transactions<CurrentNetwork>,
        rng: &mut TestRng,
    ) -> Result<StatePath<CurrentNetwork>> {
        use snarkvm_circuit::Mode;

        let chain = sample_packed_chain(genesis, transactions)?;
        let block = &chain.blocks[2];
        let commitments = transactions.commitments().copied().collect::<Vec<_>>();
        assert!(!commitments.is_empty());
        // The leaf at index 1 of the inclusion header holds the commitments inclusion root, which is not the root
        // of the transactions tree.
        let commitments_inclusion_root = transactions.to_commitments_inclusion_root()?;
        assert_ne!(commitments_inclusion_root, transactions.to_transactions_root()?);
        let header_root = block.header.to_inclusion_root(commitments_inclusion_root)?;
        assert_eq!(
            block.inclusion_hash,
            Block::<CurrentNetwork>::compute_inclusion_hash(block.previous_inclusion_hash, header_root)?
        );

        // The circuit has a burn-in round, which allocates more constants.
        let first_path = chain.packed_state_path(2, &commitments[0])?;
        verify_in_circuit(Mode::Private, &first_path, true, Field::zero());

        for (position, commitment) in commitments.iter().enumerate() {
            let state_path = chain.packed_state_path(2, commitment)?;
            // The transactions of the block give the same state path.
            let candidate = block.transactions.to_commitments_state_path(
                commitment,
                &block.header,
                block.previous_inclusion_hash,
                &chain.tree,
            )?;
            assert_eq!(candidate, state_path);

            assert_eq!(state_path.transition_leaf().id(), *commitment);
            check_packed_position(&state_path, position)?;
            assert_eq!(state_path.header_leaf(), &HeaderLeaf::new(1, commitments_inclusion_root));
            assert_eq!(*state_path.header_root(), header_root);
            assert_eq!(*state_path.block_path().leaf_index(), 2);
            assert_eq!(state_path.block_hash(), block.inclusion_hash);
            assert_eq!(state_path.previous_block_hash(), chain.blocks[1].inclusion_hash);
            assert_eq!(*state_path.global_state_root(), *chain.tree.root());

            // The console verifier accepts the state path to the global state root, and to the local state root,
            // which is the root of the pseudo transaction.
            let local_state_root = *state_path.transaction_id();
            state_path.verify(true, Field::zero())?;
            state_path.verify(false, local_state_root)?;
            assert!(state_path.verify(false, Field::zero()).is_err());

            // The state path survives its byte form and its string form.
            assert_eq!(StatePath::read_le(&state_path.to_bytes_le()?[..])?, state_path);
            assert_eq!(StatePath::from_str(&state_path.to_string())?, state_path);

            // The circuits are costly, so they run for the first record only.
            if position > 0 {
                continue;
            }

            // The circuit of `StatePath::verify` accepts the state path, and has the size that it has for a
            // record in a block with a version 1 header.
            let counts = [Mode::Constant, Mode::Public, Mode::Private].map(|mode| {
                let (is_valid, counts) = verify_in_circuit(mode, &state_path, true, Field::zero());
                assert!(is_valid, "{mode}");
                counts
            });
            assert_eq!(counts, STATE_PATH_VERIFY_COUNTS);
            let (is_valid, local_counts) = verify_in_circuit(Mode::Private, &state_path, false, local_state_root);
            assert!(is_valid);
            assert_eq!(local_counts, STATE_PATH_VERIFY_COUNTS[2]);

            // The state path satisfies the record inclusion circuit, which has the same size.
            let (is_satisfied, inclusion_counts) = synthesize_inclusion_circuit(&state_path, rng)?;
            assert!(is_satisfied);
            assert_eq!(inclusion_counts, INCLUSION_CIRCUIT_COUNTS);
        }
        Ok(first_path)
    }

    #[test]
    fn test_packed_state_path_of_a_version_2_block() -> Result<()> {
        let rng = &mut TestRng::default();

        let genesis = test_helpers::sample_genesis_block(rng);
        check_packed_state_paths_of_a_version_2_block(&genesis, genesis.transactions(), rng)?;
        Ok(())
    }

    #[test]
    fn test_packed_state_path_of_a_version_2_block_with_the_mainnet_genesis_transactions() -> Result<()> {
        let rng = &mut TestRng::default();

        let Some(genesis) = test_helpers::shipped_genesis_block() else { return Ok(()) };
        assert_eq!(genesis.commitments().count(), 4);
        let state_path = check_packed_state_paths_of_a_version_2_block(&genesis, genesis.transactions(), rng)?;

        // The values of the state path above the transactions path are pinned.
        let pinned = [
            state_path.header_leaf().to_string(),
            state_path.header_root().to_string(),
            state_path.previous_block_hash().to_string(),
            state_path.block_hash().to_string(),
            state_path.global_state_root().to_string(),
        ];
        let expected = [
            r#"{"index":1,"id":"3354540825040947065091133143033639576981952700583366154748919164412067954124field"}"#,
            "2216641283284648702802556575391224707986903079284869670271533010670395608028field",
            "5169548741990012669692479895058284219793223836276595647209416393550002339765field",
            "7371197690907038474345230075717446727580622499496197120794451181408590650311field",
            "sr14ezlem766w3njast0vy98d8e3lnljyqplf8cmmc2m83yp6smrsps90xmc8",
        ];
        assert_eq!(pinned.iter().map(String::as_str).collect::<Vec<_>>(), expected);
        Ok(())
    }

    #[test]
    fn test_packed_state_paths_across_two_version_2_blocks() -> Result<()> {
        let rng = &mut TestRng::default();

        let genesis = test_helpers::sample_genesis_block(rng);
        let mut chain = sample_packed_chain(&genesis, genesis.transactions())?;
        let state_root = *chain.tree.root();

        // The second packed block holds a rejected execution, whose fee outputs a record.
        let confirmed = crate::transactions::confirmed::test_helpers::sample_rejected_execute(0, true, rng);
        let transactions = Transactions::from(&[confirmed]);
        let Some(commitment) = genesis
            .transactions()
            .commitments()
            .copied()
            .find(|commitment| !transactions.contains_commitment(commitment))
        else {
            bail!("The genesis transactions hold no record that the second block does not hold");
        };
        let Some(other_commitment) = transactions
            .commitments()
            .copied()
            .find(|commitment| !genesis.transactions().contains_commitment(commitment))
        else {
            bail!("The second block holds no record that the genesis transactions do not hold");
        };
        let state_path = chain.packed_state_path(2, &commitment)?;

        // Append the second packed block.
        let leaves = transactions.to_commitments_inclusion_leaves()?;
        chain.push_packed(crate::transactions::test_helpers::with_digest_ids(&transactions), leaves)?;
        assert_eq!(chain.blocks.iter().map(|block| block.header.version()).collect::<Vec<_>>(), [1, 1, 2, 2]);
        let (first, second) = (&chain.blocks[2], &chain.blocks[3]);
        assert_eq!(second.previous_inclusion_hash, first.inclusion_hash);
        // The second header holds the root of the block tree that ends in the first block.
        assert_eq!(*second.header.previous_state_root(), state_root);

        // The circuit has a burn-in round, which allocates more constants.
        verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());

        // The state path to the root after the first block stays valid.
        state_path.verify(true, Field::zero())?;
        assert_eq!(*state_path.global_state_root(), state_root);

        // A record in each block has a state path to the latest root.
        for (height, commitment) in [(2, commitment), (3, other_commitment)] {
            let state_path = chain.packed_state_path(height, &commitment)?;
            assert_eq!(*state_path.global_state_root(), *chain.tree.root());
            // The index of the block's leaf in the block tree is the block height.
            assert_eq!(*state_path.block_path().leaf_index(), u64::from(height));
            state_path.verify(true, Field::zero())?;
            state_path.verify(false, *state_path.transaction_id())?;

            let (is_valid, counts) =
                verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());
            assert!(is_valid);
            assert_eq!(counts, STATE_PATH_VERIFY_COUNTS[2]);
            assert_eq!(synthesize_inclusion_circuit(&state_path, rng)?, (true, INCLUSION_CIRCUIT_COUNTS));

            // The record inclusion circuit compares the index of the block's leaf with the upgrade height.
            let is_record_block_height_reached = height >= CurrentNetwork::INCLUSION_UPGRADE_HEIGHT()?;
            let (is_satisfied, counts) =
                synthesize_inclusion_circuit_with(&state_path, !is_record_block_height_reached, rng)?;
            assert!(!is_satisfied);
            assert_eq!(counts, INCLUSION_CIRCUIT_COUNTS);
        }

        // A commitment of one block is not in the commitments inclusion tree of the other block.
        let message = "is not in the commitments inclusion tree";
        assert!(chain.packed_state_path(2, &other_commitment).unwrap_err().to_string().contains(message));
        assert!(chain.packed_state_path(3, &commitment).unwrap_err().to_string().contains(message));

        // The values of the record in the second block below the transactions path do not verify under the first
        // block.
        let first_path = chain.packed_state_path(2, &commitment)?;
        let second_path = chain.packed_state_path(3, &other_commitment)?;
        let candidate = with_lower_values(
            &first_path,
            second_path.transactions_path().clone(),
            *second_path.transaction_id(),
            second_path.transaction_path().clone(),
            *second_path.transaction_leaf(),
            *second_path.transition_root(),
            *second_path.tcm(),
            second_path.transition_path().clone(),
            *second_path.transition_leaf(),
        );
        check_rejected(&candidate, "(a header leaf)", rng)?;

        // The state path of the record in the first block does not verify with the hashes of the second block.
        let candidate = with_upper_values(
            &first_path,
            *chain.tree.root(),
            chain.tree.prove(3, &second.inclusion_hash.to_bits_le())?,
            second.inclusion_hash,
            second.previous_inclusion_hash,
            *first_path.header_root(),
            first_path.header_path().clone(),
            *first_path.header_leaf(),
        );
        check_rejected(&candidate, "Double-check the previous block hash and block header root", rng)
    }

    #[test]
    fn test_packed_state_paths_of_many_groups() -> Result<()> {
        use snarkvm_circuit::Mode;

        let rng = &mut TestRng::default();

        // 1060 records fill 33 pseudo transitions and 4 records of a 34th, and the first pseudo transaction and 2
        // pseudo transitions of a second.
        let outputs = (0..1060)
            .map(|_| Output::Record(Field::rand(rng), Field::rand(rng), None, None))
            .collect::<Vec<Output<CurrentNetwork>>>();
        let leaves = Transactions::commitments_inclusion_leaves(&outputs)?;
        assert_eq!(leaves.len(), 1060);
        let root = Transactions::commitments_inclusion_root(&leaves)?;
        assert_eq!(root, crate::transactions::test_helpers::expected_commitments_inclusion_root(&leaves)?);

        let genesis = test_helpers::sample_genesis_block(rng);
        let mut chain = Chain::new()?;
        chain.push(*genesis.header(), genesis.transactions().clone())?;
        chain.push_legacy(Transactions::from(&[]))?;
        chain.push_packed(Transactions::from(&[]), leaves.clone())?;

        // The circuit has a burn-in round, which allocates more constants.
        let first_path = chain.packed_state_path(2, &leaves[0].id())?;
        verify_in_circuit(Mode::Private, &first_path, true, Field::zero());

        let positions = [0, 1, 31, 32, 33, 1023, 1024, 1055, 1056, 1059];
        for position in positions {
            let state_path = chain.packed_state_path(2, &leaves[position].id())?;
            assert_eq!(state_path.transition_leaf(), &leaves[position]);
            check_packed_position(&state_path, position)?;
            assert_eq!(state_path.header_leaf(), &HeaderLeaf::new(1, root));
            state_path.verify(true, Field::zero())?;

            // The circuits are costly, so they run for the first and the last record only.
            if position == 0 || position == leaves.len() - 1 {
                let (is_valid, counts) = verify_in_circuit(Mode::Private, &state_path, true, Field::zero());
                assert!(is_valid);
                assert_eq!(counts, STATE_PATH_VERIFY_COUNTS[2]);
                assert_eq!(synthesize_inclusion_circuit(&state_path, rng)?, (true, INCLUSION_CIRCUIT_COUNTS));
            }
        }
        Ok(())
    }

    #[test]
    fn test_packed_state_path_rejects_other_values() -> Result<()> {
        use console::program::{TRANSACTION_DEPTH, TRANSACTIONS_DEPTH};

        let rng = &mut TestRng::default();

        // 37 records fill one pseudo transition and 5 records of a second, in one pseudo transaction.
        let outputs = (0..37)
            .map(|_| Output::Record(Field::rand(rng), Field::rand(rng), None, None))
            .collect::<Vec<Output<CurrentNetwork>>>();
        let leaves = Transactions::commitments_inclusion_leaves(&outputs)?;
        let genesis = test_helpers::sample_genesis_block(rng);
        let mut chain = Chain::new()?;
        chain.push(*genesis.header(), genesis.transactions().clone())?;
        chain.push_legacy(Transactions::from(&[]))?;
        chain.push_packed(Transactions::from(&[]), leaves.clone())?;

        // The state path of the last record, which is the fifth record of the second pseudo transition.
        let group = &leaves[32..];
        let state_path = chain.packed_state_path(2, &leaves[36].id())?;
        assert_eq!(state_path.transition_leaf().index(), 4);
        assert_eq!(state_path.transaction_leaf().index(), 1);
        let transition_leaf = *state_path.transition_leaf();
        let transition_root = *state_path.transition_root();
        let tcm = *state_path.tcm();

        // The circuit has a burn-in round, which allocates more constants.
        verify_in_circuit(snarkvm_circuit::Mode::Private, &state_path, true, Field::zero());
        // The control is accepted.
        state_path.verify(true, Field::zero())?;
        let control = with_transition_values(
            &state_path,
            transition_root,
            tcm,
            state_path.transition_path().clone(),
            transition_leaf,
        );
        assert_eq!(control, state_path);
        assert_eq!(synthesize_inclusion_circuit(&state_path, rng)?, (true, INCLUSION_CIRCUIT_COUNTS));

        let index = u64::from(transition_leaf.index());
        let siblings = state_path.transition_path().siblings().to_vec();
        let other_index = |leaf: TransitionLeaf<CurrentNetwork>, index: u8| {
            TransitionLeaf::from(leaf.version(), index, leaf.variant(), leaf.id())
        };

        // Another commitment at the position of the record.
        let leaf = TransitionLeaf::new(transition_leaf.index(), 3, transition_leaf.id() + Field::one());
        let candidate =
            with_transition_values(&state_path, transition_root, tcm, state_path.transition_path().clone(), leaf);
        check_rejected(&candidate, "(an input or output ID) does not belong to", rng)?;
        // The commitment of another record in the block, with the path of the record.
        let leaf = other_index(leaves[0], transition_leaf.index())?;
        let candidate =
            with_transition_values(&state_path, transition_root, tcm, state_path.transition_path().clone(), leaf);
        check_rejected(&candidate, "(an input or output ID) does not belong to", rng)?;
        let leaf = other_index(group[0], transition_leaf.index())?;
        let candidate =
            with_transition_values(&state_path, transition_root, tcm, state_path.transition_path().clone(), leaf);
        check_rejected(&candidate, "(an input or output ID) does not belong to", rng)?;

        // The record leaf at another index, with the path of the record.
        let leaf = other_index(transition_leaf, transition_leaf.index() - 1)?;
        let candidate =
            with_transition_values(&state_path, transition_root, tcm, state_path.transition_path().clone(), leaf);
        check_rejected(&candidate, "(an input or output ID) does not belong to", rng)?;
        // The record leaf, with the path at another position.
        for other in [index - 1, index + 1] {
            let path = TransitionPath::try_from((U64::new(other), siblings.clone()))?;
            let candidate = with_transition_values(&state_path, transition_root, tcm, path, transition_leaf);
            check_rejected(&candidate, "(an input or output ID) does not belong to", rng)?;
        }

        // The record leaf at the first padding position, with the path of a transition tree that holds it there.
        let leaf = other_index(transition_leaf, 5)?;
        let bits = group.iter().chain(std::iter::once(&leaf)).map(ToBits::to_bits_le).collect::<Vec<_>>();
        let tree = CurrentNetwork::merkle_tree_bhp::<TRANSITION_DEPTH>(&bits)?;
        let path = tree.prove(5, &leaf.to_bits_le())?;
        let candidate = with_transition_values(&state_path, transition_root, tcm, path.clone(), leaf);
        check_rejected(&candidate, "(an input or output ID) does not belong to", rng)?;
        // The same, with the root of that transition tree.
        let candidate = with_transition_values(&state_path, *tree.root(), tcm, path, leaf);
        check_rejected(&candidate, "Double-check the tcm and transition root", rng)?;

        // The pseudo transaction at the padding position 1 of the transactions tree.
        let transactions_path =
            TransactionsPath::try_from((U64::new(1), state_path.transactions_path().siblings().to_vec()))?;
        let candidate = with_lower_values(
            &state_path,
            transactions_path,
            *state_path.transaction_id(),
            state_path.transaction_path().clone(),
            *state_path.transaction_leaf(),
            transition_root,
            tcm,
            state_path.transition_path().clone(),
            transition_leaf,
        );
        check_rejected(&candidate, "(a header leaf)", rng)?;
        // The pseudo transition at the padding position 2 of the transaction tree.
        let transaction_leaf = TransactionLeaf::new_execution(2, state_path.transaction_leaf().id());
        let transaction_path =
            TransactionPath::try_from((U64::new(2), state_path.transaction_path().siblings().to_vec()))?;
        let candidate = with_lower_values(
            &state_path,
            state_path.transactions_path().clone(),
            *state_path.transaction_id(),
            transaction_path,
            transaction_leaf,
            transition_root,
            tcm,
            state_path.transition_path().clone(),
            transition_leaf,
        );
        check_rejected(&candidate, "(a function or transition) does not belong to", rng)?;
        assert_eq!(TRANSACTION_DEPTH, 5);
        assert_eq!(TRANSACTIONS_DEPTH, 20);

        // Another transition commitment.
        for other in [Field::one(), Field::rand(rng)] {
            let candidate = with_transition_values(
                &state_path,
                transition_root,
                other,
                state_path.transition_path().clone(),
                transition_leaf,
            );
            check_rejected(&candidate, "Double-check the tcm and transition root", rng)?;
        }

        // A commitment that is not in the block has no state path.
        let error = chain.packed_state_path(2, &Field::rand(rng)).unwrap_err().to_string();
        assert!(error.contains("is not in the commitments inclusion tree"), "{error}");
        // A block with a version 1 header has no commitments inclusion tree.
        let error = Transactions::commitments_state_path(
            &leaves,
            &leaves[0].id(),
            &chain.blocks[1].header,
            chain.blocks[0].inclusion_hash,
            &chain.tree,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(error, "A version 1 block header has no commitments inclusion tree");
        Ok(())
    }

    #[test]
    fn test_packed_block_without_records() -> Result<()> {
        let rng = &mut TestRng::default();

        let genesis = test_helpers::sample_genesis_block(rng);
        let empty = Transactions::<CurrentNetwork>::from(&[]);

        // A packed block without records has the inclusion hash of a version 2 block without transactions.
        let mut packed = Chain::new()?;
        packed.push(*genesis.header(), genesis.transactions().clone())?;
        packed.push_packed(empty.clone(), empty.to_commitments_inclusion_leaves()?)?;
        let mut digest = Chain::new()?;
        digest.push(*genesis.header(), genesis.transactions().clone())?;
        digest.push_digest(empty)?;
        assert_eq!(packed.blocks[1].inclusion_hash, digest.blocks[1].inclusion_hash);
        assert_eq!(*packed.tree.root(), *digest.tree.root());

        // The block has no state path.
        let error = packed.packed_state_path(1, &Field::rand(rng)).unwrap_err().to_string();
        assert!(error.contains("is not in the commitments inclusion tree"), "{error}");
        Ok(())
    }
}
