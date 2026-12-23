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

//! The deployment freeze (ARC-0048, "Deployment Freeze by Validator Vote").
//!
//! Validators vote by signing a `freeze_vote` payload offline (see [`FreezeVote`]); anyone
//! submits signatures from a quorum of stake to `aleo_protocol_controls.aleo/submit_votes`. From
//! [`DEPLOYMENT_FREEZE_CONSENSUS_VERSION`],
//! consensus reads one committed value, `aleo_protocol_controls.aleo/freeze[0u8]`, and rejects every
//! deployment in a block at height `H` with `start <= H < end`, charging its fee and never
//! verifying it.
//!
//! Quorum is evaluated when a submission is finalized, against the committee and delegated stake at
//! that time. Once a freeze passes, it stays in effect until its recorded `end` or a thaw: later
//! changes to committee membership or stake do not revoke or recalculate it. A renewal or a thaw
//! needs a quorum under the committee and stake when it is finalized.
//!
//! The program, `aleo_protocol_controls.aleo`, holds protocol controls that validators vote on. The
//! deployment freeze is its only control today; it is named generally so that other freezes can be
//! added to it in a later network upgrade. The program and Leo source are in
//! `parameters/src/aleo_protocol_controls/`. Its build script pins the Leo release, and the compiled
//! program is committed. `test_leo_constants_match` checks the source's constants against the ones here.
//! The program is built into the protocol, like `credits.aleo`: every [`Process`] loads it at edition
//! 0, with the network parameter verifying key of `submit_votes`, and it is never deployed.
//! Provers can preload the published proving key through the network's parameter loader or synthesize it.
//! Its name contains "aleo", which every deployment has been refused since `ConsensusVersion::V7`,
//! so no deployed program can share its ID.
//!
//! Before [`DEPLOYMENT_FREEZE_CONSENSUS_VERSION`] the program is loaded but unusable: the VM refuses
//! a transaction that executes it or a deployment that imports it, and its mappings do not exist
//! until the VM initializes them in the first block of that version. So until then a node behaves as
//! one without the program.
//!
//! From [`DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`] the signatures travel in a `protocol_vote`
//! built-in transaction, which the VM tallies natively against the committee, with no proof, and
//! the VM refuses a transaction that executes the program. [`apply_freeze_vote`] holds the rules of
//! `submit_votes` on the vote message and the freeze window for that path. Blocks up to the first
//! of that version may hold executions of `submit_votes`, so the program and its verifying key
//! stay loaded.
//!
//! The same mappings hold one more control per [`ProofSystem`]: its proof switch (ARC-0053), under
//! the key [`ProofSystem::control_key`]. Validators sign a [`ProofSwitchVote`] that names a system
//! offline; anyone submits the signatures in a `protocol_vote` built-in transaction, which the VM
//! tallies natively against the committee, with no proof. `varuna` is the only system, under key
//! `1u8`. From [`PROOF_SWITCH_CONSENSUS_VERSION`], consensus reads `freeze[1u8]` and, while
//! `start <= H < end`, rejects every execution with a signed fee in a block at height `H`, charging
//! its fee and never verifying it, and freezes every deployment. The program's `submit_votes`
//! touches only key `0u8`; the Leo source is unchanged.

use console::{
    account::{Address, PrivateKey, Signature},
    network::{ConsensusVersion, prelude::*},
    program::{Identifier, Literal, Plaintext, ProgramID, Value},
    types::Field,
};
use rand::SeedableRng;
use rand_chacha::ChaChaRng;
use snarkvm_ledger_store::{FinalizeStorage, FinalizeStore};
use snarkvm_synthesizer_program::{Program, StackTrait};
use snarkvm_synthesizer_snark::VerifyingKey;

use crate::{Process, Stack};

/// The consensus version from which the deployment freeze is enforced.
///
/// This is the only place the version is named. Renumbering the freeze means changing this
/// constant and the version table in `console/network/src/consensus_heights.rs`.
pub const DEPLOYMENT_FREEZE_CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V24;

pub use snarkvm_ledger_block::PROOF_SWITCH_CONSENSUS_VERSION;

/// The program ID of the protocol controls program, which holds the deployment freeze and the proof switch.
pub const PROTOCOL_CONTROLS_PROGRAM_ID: &str = "aleo_protocol_controls.aleo";
pub use console::network::PROTOCOL_CONTROLS_PROGRAM_SOURCE;
/// The name of the program's only function.
pub const SUBMIT_VOTES_FUNCTION: &str = "submit_votes";

/// The mapping that holds a freeze window per control. These are the only values consensus reads.
pub const FREEZE_MAPPING: &str = "freeze";
/// The mapping that holds a vote nonce per control. A nonce increases by one each time a vote on
/// its control passes.
pub const NONCE_MAPPING: &str = "nonce";
pub use snarkvm_ledger_block::{
    ACTION_FREEZE,
    ACTION_THAW,
    DEPLOYMENT_FREEZE_KEY,
    DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION,
    FREEZE_DELAY,
    FreezeVote,
    MAX_FREEZE_BLOCKS,
    MAX_PROTOCOL_VOTE_ENTRIES,
    ProofSwitchVote,
    ProofSystem,
    ProtocolVote,
    ProtocolVoteMessage,
};

/// The length of the committee list `submit_votes` takes.
pub const COMMITTEE_LIST_LENGTH: usize = 64;

/// Returns the committee list a submission carries, and the number of members: the members sorted
/// by their `field` cast (the order the program checks with `lt`), padded to `COMMITTEE_LIST_LENGTH`
/// with the zero address. Fails if the committee is empty, too large, or lists a member twice.
pub fn committee_list<N: Network>(members: impl IntoIterator<Item = Address<N>>) -> Result<(Vec<Address<N>>, u32)> {
    let mut members =
        members.into_iter().map(|address| Ok((address.to_field()?, address))).collect::<Result<Vec<_>>>()?;
    // `Field::cmp` compares field elements as integers, as the program's `lt` does.
    members.sort_by_key(|(field, _)| *field);
    ensure!(members.windows(2).all(|pair| pair[0].0 < pair[1].0), "The committee has a duplicate member");
    let count = members.len();
    ensure!(count > 0, "The committee is empty");
    ensure!(
        count <= COMMITTEE_LIST_LENGTH,
        "The committee has {count} members, more than the {COMMITTEE_LIST_LENGTH} a submission can list"
    );
    let mut list: Vec<Address<N>> = members.into_iter().map(|(_, address)| address).collect();
    list.resize(COMMITTEE_LIST_LENGTH, Address::zero());
    Ok((list, u32::try_from(count)?))
}

/// Returns a valid signature by a fixed throwaway key. It fills the slots of `submit_votes` that are
/// not signed: the program checks only the slots whose mask bit is set.
pub fn filler_signature<N: Network>() -> Result<Signature<N>> {
    let rng = &mut ChaChaRng::seed_from_u64(0);
    PrivateKey::<N>::new(rng)?.sign(&[Field::zero()], rng)
}

/// Lays out signatures against a committee list: for each slot whose member `signature_of` returns a
/// signature for, sets the slot's mask bit and puts the signature there. Other slots get the filler.
pub fn signed_slots<N: Network>(
    list: &[Address<N>],
    mut signature_of: impl FnMut(&Address<N>) -> Option<Signature<N>>,
) -> Result<(u64, Vec<Signature<N>>)> {
    ensure!(list.len() <= COMMITTEE_LIST_LENGTH, "The committee list is longer than {COMMITTEE_LIST_LENGTH}");
    let filler = filler_signature::<N>()?;
    let mut mask = 0u64;
    let signatures = list
        .iter()
        .enumerate()
        .map(|(slot, member)| match signature_of(member) {
            Some(signature) => {
                mask |= 1 << slot;
                signature
            }
            None => filler,
        })
        .collect();
    Ok((mask, signatures))
}

/// Returns the inputs of `submit_votes`, in order: the committee list (padded with the zero address),
/// the member count, the mask of signed slots, the signatures (padded with the filler), and the payload.
pub fn submit_votes_inputs<N: Network>(
    list: &[Address<N>],
    count: u32,
    mask: u64,
    signatures: &[Signature<N>],
    payload: &str,
) -> Result<Vec<Value<N>>> {
    ensure!(list.len() <= COMMITTEE_LIST_LENGTH, "The committee list is longer than {COMMITTEE_LIST_LENGTH}");
    ensure!(signatures.len() <= COMMITTEE_LIST_LENGTH, "There are more than {COMMITTEE_LIST_LENGTH} signatures");
    let filler = filler_signature::<N>()?;
    let list = list.iter().copied().chain(std::iter::repeat(Address::zero())).take(COMMITTEE_LIST_LENGTH);
    let signatures = signatures.iter().copied().chain(std::iter::repeat(filler)).take(COMMITTEE_LIST_LENGTH);
    Ok(vec![
        Value::from_str(&array_literal(list))?,
        Value::from_str(&format!("{count}u32"))?,
        Value::from_str(&format!("{mask}u64"))?,
        Value::from_str(&array_literal(signatures))?,
        Value::from_str(payload.trim())?,
    ])
}

/// Formats elements as an Aleo array literal.
fn array_literal<T: Display>(elements: impl IntoIterator<Item = T>) -> String {
    format!("[{}]", elements.into_iter().map(|element| element.to_string()).collect::<Vec<_>>().join(", "))
}

/// Returns the program ID of the freeze program.
pub fn protocol_controls_program_id<N: Network>() -> ProgramID<N> {
    // This is a well-formed program ID, so parsing cannot fail.
    ProgramID::from_str(PROTOCOL_CONTROLS_PROGRAM_ID).expect("aleo_protocol_controls.aleo is a valid program ID")
}

/// Returns the freeze program.
pub fn protocol_controls_program<N: Network>() -> Result<Program<N>> {
    Program::from_str(PROTOCOL_CONTROLS_PROGRAM_SOURCE)
}

/// Returns `true` if the program is built into the protocol: `credits.aleo` or the freeze program.
/// A built-in program is loaded by every [`Process`] and can never be deployed, upgraded or amended.
pub fn is_built_in_program<N: Network>(program_id: &ProgramID<N>) -> bool {
    *program_id == ProgramID::credits() || *program_id == protocol_controls_program_id::<N>()
}

/// Returns the network parameter verifying key of `submit_votes`.
pub fn submit_votes_verifying_key<N: Network>() -> Result<VerifyingKey<N>> {
    let key = N::get_protocol_controls_verifying_key(SUBMIT_VOTES_FUNCTION.to_string())?;
    // Built-in program keys follow the credits convention: constants are excluded from this count.
    // This count is used for deployments, and built-in programs are never deployed.
    let num_variables = key.circuit_info.num_public_and_private_variables as u64;
    Ok(VerifyingKey::new(key.clone(), num_variables))
}

/// Builds the protocol controls stack, with the network parameters' verifying key unless
/// `with_verifying_key` is false (for web contexts, which load no keys). The process must already
/// hold `credits.aleo`.
///
/// No proving key is loaded. Callers can preload the published key; otherwise execution synthesizes it.
pub(crate) fn protocol_controls_stack<N: Network>(process: &Process<N>, with_verifying_key: bool) -> Result<Stack<N>> {
    let stack = Stack::new(process, &protocol_controls_program()?)?;
    if with_verifying_key {
        stack.insert_verifying_key(&Identifier::from_str(SUBMIT_VOTES_FUNCTION)?, submit_votes_verifying_key()?)?;
    }
    Ok(stack)
}

/// Returns `true` if the freeze rule is enforced at the given block height.
pub fn is_deployment_freeze_enforced<N: Network>(block_height: u32) -> bool {
    N::CONSENSUS_VERSION(block_height).is_ok_and(|version| version >= DEPLOYMENT_FREEZE_CONSENSUS_VERSION)
}

/// Returns `true` if the proof switch is enforced at the given block height.
pub fn is_proof_switch_enforced<N: Network>(block_height: u32) -> bool {
    N::CONSENSUS_VERSION(block_height).is_ok_and(|version| version >= PROOF_SWITCH_CONSENSUS_VERSION)
}

/// The value of `aleo_protocol_controls.aleo/freeze[key]`: the deployment freeze under
/// [`DEPLOYMENT_FREEZE_KEY`], the switch of a proof system under [`ProofSystem::control_key`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FreezeWindow {
    /// The first frozen height.
    pub start: u32,
    /// The first height after the freeze. Zero means not frozen.
    pub end: u32,
}

impl FreezeWindow {
    /// Parses the freeze window from the mapping value.
    pub fn from_value<N: Network>(value: &Value<N>) -> Result<Self> {
        let Value::Plaintext(Plaintext::Struct(members, _)) = value else {
            bail!("The freeze window value is not a struct: {value}");
        };
        let get = |name: &str| -> Result<u32> {
            match members.get(&Identifier::from_str(name)?) {
                Some(Plaintext::Literal(Literal::U32(value), _)) => Ok(**value),
                _ => bail!("The freeze window value has no u32 member '{name}'"),
            }
        };
        Ok(Self { start: get("start")?, end: get("end")? })
    }

    /// Returns the window as the program's `freeze_window` struct value.
    pub fn to_value<N: Network>(&self) -> Result<Value<N>> {
        Value::from_str(&format!("{{ start: {}u32, end: {}u32 }}", self.start, self.end))
    }

    /// Returns `true` if deployments are frozen in the block at the given height.
    /// This is the consensus rule: `start <= height < end`.
    pub const fn is_frozen_at(&self, block_height: u32) -> bool {
        self.start <= block_height && block_height < self.end
    }

    /// Returns `true` if a node should turn deployments away when building or admitting for the
    /// block at the given height. This is node policy, not consensus: it applies from the block
    /// after the freeze passes (before `start`, during `FREEZE_DELAY`) until `end`.
    pub const fn is_policy_active_at(&self, block_height: u32) -> bool {
        block_height < self.end
    }
}

/// Returns what a deployment freeze vote writes if it passes in the block at `block_height`: the new
/// `freeze[0u8]` and the new `nonce[0u8]`. `nonce` and `window` are the values under that key when
/// the vote is tallied, with an absent nonce as `0` and an absent window as `{ start: 0, end: 0 }`.
/// Returns `None` if the vote fails on its message or on that state.
///
/// These are the rules of the finalize scope of `submit_votes`, other than its checks of the
/// committee list and its tally: the vote is for this network, has not expired, is on the current
/// nonce, and has a valid action and duration. A thaw writes `{ start: 0, end: 0 }`. A freeze ends
/// `vote.duration` blocks after `block_height`; it keeps the start of a window that has not ended,
/// and otherwise starts [`FREEZE_DELAY`] blocks after `block_height`.
///
/// That scope adds `FREEZE_DELAY` and `vote.duration` to the block height, and one to the nonce,
/// for every action and before it selects a result, so it fails if any of the three overflows, for
/// a thaw too. This function does the same.
///
/// `submit_votes` settles the votes that executions carry, and this function those that built-in
/// transactions carry from [`DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION`], so the two must agree on
/// every input.
pub fn apply_freeze_vote<N: Network>(
    vote: &FreezeVote,
    block_height: u32,
    nonce: u64,
    window: FreezeWindow,
) -> Option<(FreezeWindow, u64)> {
    if vote.network_id != N::ID || block_height >= vote.expires || vote.nonce != nonce || vote.validate().is_err() {
        return None;
    }
    let delayed_start = block_height.checked_add(FREEZE_DELAY)?;
    let end = block_height.checked_add(vote.duration)?;
    let next_nonce = nonce.checked_add(1)?;
    let window = match vote.action == ACTION_FREEZE {
        true => FreezeWindow { start: if block_height < window.end { window.start } else { delayed_start }, end },
        false => FreezeWindow { start: 0, end: 0 },
    };
    Some((window, next_nonce))
}

/// Returns `true` if a `protocol_vote` built-in transaction may carry the deployment freeze vote in
/// the block at the given height.
pub fn is_deployment_freeze_vote_builtin<N: Network>(block_height: u32) -> bool {
    N::CONSENSUS_VERSION(block_height).is_ok_and(|version| version >= DEPLOYMENT_FREEZE_VOTE_CONSENSUS_VERSION)
}

/// Returns `true` if `block_height` is the first height of [`DEPLOYMENT_FREEZE_CONSENSUS_VERSION`],
/// where the VM initializes the freeze program's mappings.
pub fn is_deployment_freeze_activation_height<N: Network>(block_height: u32) -> bool {
    is_deployment_freeze_enforced::<N>(block_height)
        && (block_height == 0 || !is_deployment_freeze_enforced::<N>(block_height - 1))
}

/// Reads the committed freeze window that applies to the block at `block_height`.
///
/// Returns `None` if the freeze rule is not enforced at that height or no freeze has been set. The
/// read uses committed finalize state (`get_value_confirmed`), so it ignores writes made earlier in
/// the block being built or checked. In the activation block the mapping does not exist yet, which
/// also reads as `None`.
pub fn read_deployment_freeze<N: Network, P: FinalizeStorage<N>>(
    store: &FinalizeStore<N, P>,
    block_height: u32,
) -> Result<Option<FreezeWindow>> {
    // Before the freeze version, there is no freeze.
    if !is_deployment_freeze_enforced::<N>(block_height) {
        return Ok(None);
    }
    read_freeze_window(store, DEPLOYMENT_FREEZE_KEY)
}

/// Reads the committed switch window of `system` that applies to the block at `block_height`.
///
/// Returns `None` if the proof switch is not enforced at that height or no vote on the system has
/// passed. Like [`read_deployment_freeze`], the read uses committed finalize state.
pub fn read_proof_switch<N: Network, P: FinalizeStorage<N>>(
    store: &FinalizeStore<N, P>,
    block_height: u32,
    system: ProofSystem,
) -> Result<Option<FreezeWindow>> {
    // Before the proof switch version, no proof system is disabled.
    if !is_proof_switch_enforced::<N>(block_height) {
        return Ok(None);
    }
    read_freeze_window(store, system.control_key())
}

/// Returns the mapping key of a control: [`DEPLOYMENT_FREEZE_KEY`] for the deployment freeze,
/// [`ProofSystem::control_key`] for the switch of a proof system.
pub fn control_key<N: Network>(key: u8) -> Plaintext<N> {
    Plaintext::from(Literal::U8(console::types::U8::new(key)))
}

/// Reads the committed `freeze[key]`.
fn read_freeze_window<N: Network, P: FinalizeStorage<N>>(
    store: &FinalizeStore<N, P>,
    key: u8,
) -> Result<Option<FreezeWindow>> {
    let program_id = protocol_controls_program_id::<N>();
    match store.get_value_confirmed(program_id, Identifier::from_str(FREEZE_MAPPING)?, &control_key(key))? {
        Some(value) => Ok(Some(FreezeWindow::from_value(&value)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cost::minimum_cost_in_microcredits_v3, finalize::finalize_function_scope};
    use console::{network::MainnetV0, types::U64};
    use snarkvm_ledger_store::{StorageMode, helpers::memory::FinalizeMemory};
    use snarkvm_synthesizer_program::{FinalizeGlobalState, FinalizeOperation, FinalizeStoreTrait};
    use snarkvm_synthesizer_snark::ProvingKey;

    type CurrentNetwork = MainnetV0;

    const PROTOCOL_CONTROLS_PROGRAM_CHECKSUM: &str =
        include_str!("../../../parameters/src/aleo_protocol_controls/program.checksum");

    fn program() -> Program<CurrentNetwork> {
        Program::from_str(PROTOCOL_CONTROLS_PROGRAM_SOURCE).unwrap()
    }

    /// Synthesizes the verifying key of `submit_votes` for the network of `A`, from a process that
    /// holds only `credits.aleo`, so the committed key is not used.
    fn synthesize_submit_votes_verifying_key<A: circuit::Aleo>(rng: &mut TestRng) -> Vec<u8> {
        let process = Process::<A::Network> {
            universal_srs: snarkvm_synthesizer_snark::UniversalSRS::load().unwrap(),
            stacks: Default::default(),
            old_stacks: Default::default(),
            lock: Default::default(),
        };
        process.lock().add_stack(Stack::new(&process, &Program::credits().unwrap()).unwrap());
        let stack = Stack::new(&process, &protocol_controls_program().unwrap()).unwrap();
        let name = Identifier::from_str(SUBMIT_VOTES_FUNCTION).unwrap();
        stack.synthesize_key::<A, _>(&name, rng).unwrap();
        stack.get_verifying_key(&name).unwrap().to_bytes_le().unwrap()
    }

    /// The program checksum, in hex, as recorded in `parameters/src/aleo_protocol_controls/program.checksum`.
    fn program_checksum_hex() -> String {
        program().to_checksum().iter().map(|byte| format!("{:02x}", **byte)).collect::<String>() + "\n"
    }

    /// Checks the network's verifying key against a fresh synthesis.
    fn check_verifying_key<A: circuit::Aleo>() {
        let rng = &mut TestRng::default();
        let bytes = synthesize_submit_votes_verifying_key::<A>(rng);
        let synthesized = VerifyingKey::<A::Network>::from_bytes_le(&bytes).expect("the synthesized key serializes");
        let published = A::Network::get_protocol_controls_verifying_key(SUBMIT_VOTES_FUNCTION.to_string())
            .expect("the network exposes the verifying key");
        let loaded = submit_votes_verifying_key::<A::Network>().expect("the key loads");
        assert_eq!(synthesized.num_variables(), 831_647);
        assert_eq!(loaded.num_variables(), 692_597);
        assert_eq!(synthesized.deref(), published.as_ref());
        assert_eq!(loaded.deref(), published.as_ref());
    }

    /// The published verifying keys match fresh synthesis on both networks.
    #[test]
    #[ignore = "slow: synthesizes a 693K-constraint circuit on each network; CI runs it on merge"]
    fn test_verifying_keys_match_program() {
        check_verifying_key::<circuit::network::AleoV0>();
        check_verifying_key::<circuit::network::AleoTestnetV0>();
        assert_eq!(PROTOCOL_CONTROLS_PROGRAM_CHECKSUM, program_checksum_hex());
    }

    /// The network parameters' verifying keys were synthesized from the current program. This fast
    /// check runs on every change: a program edit without regenerated keys fails here. The full
    /// check against a fresh synthesis is `test_verifying_keys_match_program`.
    #[test]
    fn test_verifying_keys_are_for_this_program() {
        assert_eq!(
            PROTOCOL_CONTROLS_PROGRAM_CHECKSUM,
            program_checksum_hex(),
            "The program changed; regenerate its parameters with the setup example"
        );
    }

    /// Executing the built-in program preserves a caller-supplied published proving key.
    #[test]
    #[ignore = "slow: loads the published proving keys and executes the circuit on both networks"]
    fn test_protocol_controls_proving_keys_load_from_parameters() {
        fn check<A: circuit::Aleo>() {
            let rng = &mut TestRng::default();
            let process = Process::<A::Network>::load().expect("the built-in programs load");
            let program_id = protocol_controls_program_id::<A::Network>();
            let stack = process.get_stack(program_id).expect("the program is built in");
            let function = Identifier::from_str(SUBMIT_VOTES_FUNCTION).expect("the function name is valid");
            assert!(!stack.contains_proving_key(&function));
            let published = A::Network::get_protocol_controls_proving_key(SUBMIT_VOTES_FUNCTION.to_string())
                .expect("the network exposes the proving key");
            process
                .insert_proving_key(&program_id, &function, ProvingKey::new(published.clone()))
                .expect("the caller supplies the published key");
            let vote = FreezeVote {
                network_id: A::Network::ID,
                action: ACTION_FREEZE,
                duration: 200,
                nonce: 0,
                expires: 1_000,
            };
            let inputs = submit_votes_inputs::<A::Network>(&[], 0, 0, &[], &vote.literal())
                .expect("the unsigned payload has valid types");
            let caller = PrivateKey::new(rng).expect("the caller key is valid");
            let authorization = process
                .authorize::<A, _>(&caller, program_id, function, inputs.iter(), rng)
                .expect("the call authorizes");
            process.execute::<A, _>(authorization, rng).expect("the off-chain call executes");
            let key = stack.get_proving_key(&function).expect("the supplied proving key is held");
            assert!(std::ptr::eq(key.deref(), published.as_ref()));
            let verifier = A::Network::get_protocol_controls_verifying_key(SUBMIT_VOTES_FUNCTION.to_string())
                .expect("the network exposes the verifying key");
            assert_eq!(key.circuit_verifying_key, **verifier);
            assert!(stack.contains_proving_key(&function));
        }
        check::<circuit::network::AleoV0>();
        check::<circuit::network::AleoTestnetV0>();
    }

    #[test]
    #[ignore = "slow: executes and synthesizes the circuit on both networks"]
    fn test_protocol_controls_execution_synthesizes_missing_key() {
        fn check<A: circuit::Aleo>() {
            let rng = &mut TestRng::default();
            let process = Process::<A::Network>::load().expect("the built-in programs load");
            let program_id = protocol_controls_program_id::<A::Network>();
            let stack = process.get_stack(program_id).expect("the program is built in");
            let function = Identifier::from_str(SUBMIT_VOTES_FUNCTION).expect("the function name is valid");
            assert!(!stack.contains_proving_key(&function));
            let vote = FreezeVote {
                network_id: A::Network::ID,
                action: ACTION_FREEZE,
                duration: 200,
                nonce: 0,
                expires: 1_000,
            };
            let inputs = submit_votes_inputs::<A::Network>(&[], 0, 0, &[], &vote.literal())
                .expect("the unsigned payload has valid types");
            let caller = PrivateKey::new(rng).expect("the caller key is valid");
            let authorization = process
                .authorize::<A, _>(&caller, program_id, function, inputs.iter(), rng)
                .expect("the call authorizes");
            process.execute::<A, _>(authorization, rng).expect("the off-chain call executes");
            assert!(stack.contains_proving_key(&function));
            let verifier = stack.get_verifying_key(&function).expect("execution stores the synthesized key");
            assert_eq!(verifier.num_variables(), 831_647);
            let published = A::Network::get_protocol_controls_verifying_key(SUBMIT_VOTES_FUNCTION.to_string())
                .expect("the network exposes the verifying key");
            assert_eq!(verifier.deref(), published.as_ref());
        }
        check::<circuit::network::AleoV0>();
        check::<circuit::network::AleoTestnetV0>();
    }

    /// The program is built in: every process loads it, at edition 0, with the network parameters'
    /// verifying key, and it cannot be added again or replaced.
    #[test]
    fn test_process_loads_built_in_program() {
        let process = Process::<CurrentNetwork>::load().unwrap();
        let program_id = protocol_controls_program_id::<CurrentNetwork>();
        assert!(is_built_in_program(&program_id));
        assert!(is_built_in_program::<CurrentNetwork>(&ProgramID::credits()));
        assert!(!is_built_in_program::<CurrentNetwork>(&ProgramID::from_str("other.aleo").unwrap()));
        let stack = process.get_stack(program_id).unwrap();
        assert_eq!(*stack.program_edition(), 0);
        assert_eq!(*stack.program(), program());
        let name = Identifier::from_str(SUBMIT_VOTES_FUNCTION).unwrap();
        assert_eq!(stack.get_verifying_key(&name).unwrap(), submit_votes_verifying_key().unwrap());
        assert!(!stack.contains_proving_key(&name));
        // The name contains "aleo", which every deployment has been refused since V7.
        assert!(program().check_program_naming_structure().is_err());
        // Adding the program again is a no-op, and a new stack for it is refused.
        process.lock().add_program(&program()).unwrap();
        assert!(Stack::new(&process, &program()).is_err());
    }

    /// `FreezeVote` has the members of the program's `freeze_vote` struct, in order, and its literal
    /// parses back.
    #[test]
    fn test_freeze_vote_matches_program() {
        let source = PROTOCOL_CONTROLS_PROGRAM_SOURCE;
        let vote = FreezeVote { network_id: 0, action: ACTION_FREEZE, duration: 1, nonce: 2, expires: 3 };
        assert_eq!(FreezeVote::parse::<CurrentNetwork>(&vote.literal()).unwrap(), vote);
        let members = FreezeVote::MEMBERS.to_vec();
        let struct_members: Vec<&str> = source
            .split("struct freeze_vote:")
            .nth(1)
            .unwrap()
            .lines()
            .skip(1)
            .take_while(|line| line.trim_start().contains(" as "))
            .map(|line| line.trim().split(' ').next().unwrap())
            .collect();
        assert_eq!(members, struct_members);
    }

    /// The constants in the Leo source are the ones here. The compiled program has them only as literals.
    #[test]
    fn test_leo_constants_match() {
        let source = include_str!("../../../parameters/src/aleo_protocol_controls/leo/src/main.leo");
        // `const NAME: u32 = 60u32;` -> `60u32`
        let constant = |name: &str| -> String {
            let prefix = format!("const {name}: ");
            let line =
                source.lines().find(|line| line.starts_with(&prefix)).unwrap_or_else(|| panic!("no const {name}"));
            line.split(" = ").nth(1).unwrap().trim_end_matches(';').to_string()
        };
        assert_eq!(constant("FREEZE_DELAY"), format!("{FREEZE_DELAY}u32"));
        assert_eq!(constant("MAX_FREEZE_BLOCKS"), format!("{MAX_FREEZE_BLOCKS}u32"));
        assert_eq!(constant("COMMITTEE_LIST_LENGTH"), format!("{COMMITTEE_LIST_LENGTH}u32"));
        assert_eq!(constant("ACTION_FREEZE"), format!("{ACTION_FREEZE}u8"));
        assert_eq!(constant("ACTION_THAW"), format!("{ACTION_THAW}u8"));
        // The mask has a bit for each slot of the list.
        assert_eq!(COMMITTEE_LIST_LENGTH, u64::BITS as usize);
        assert!(PROTOCOL_CONTROLS_PROGRAM_SOURCE.contains("input r2 as u64.public;"));
        assert!(PROTOCOL_CONTROLS_PROGRAM_SOURCE.contains(&format!("[address; {COMMITTEE_LIST_LENGTH}u32]")));
    }

    /// The program loads into a process, and `submit_votes`'s finalize fits under the
    /// transaction spend limit with a full-length committee list.
    /// The finalize cost of a function is static (every command is priced, whatever the list
    /// length), so this is the cost of every submission.
    #[test]
    fn test_submit_votes_finalize_cost_fits_spend_limit() {
        let program = program();
        let process = Process::<CurrentNetwork>::load().unwrap();
        let stack = process.get_stack(protocol_controls_program_id::<CurrentNetwork>()).unwrap();
        let limit = CurrentNetwork::TRANSACTION_SPEND_LIMIT.last().unwrap().1;
        let name = Identifier::from_str("submit_votes").unwrap();
        let cost = minimum_cost_in_microcredits_v3(&*stack, &name, Some(ConsensusVersion::latest())).unwrap();
        let function = program.get_function(&name).unwrap();
        let finalize = function.finalize_logic().unwrap().clone();
        println!(
            "submit_votes: finalize cost {cost} microcredits (limit {limit}), {} function instructions, {} finalize commands, {} writes",
            function.instructions().len(),
            finalize.commands().len(),
            finalize.num_writes()
        );
        assert!(cost <= limit, "submit_votes costs {cost}, over the limit {limit}");
        let size = program.to_bytes_le().unwrap().len();
        let max_size = CurrentNetwork::MAX_PROGRAM_SIZE.last().unwrap().1;
        println!("program size: {size} bytes (limit {max_size})");
        assert!(size <= max_size);
    }

    /// A vote signed the way `snarkos account sign --message '<literal>'` signs (the literal parsed
    /// as a `Value`, then `to_fields`) verifies with `sign.verify` on the program's `freeze_vote`
    /// struct, both when evaluated and in the circuit. A different signer, value or member order
    /// does not.
    #[test]
    fn test_account_sign_payload_verifies_in_program() {
        use circuit::network::AleoV0;
        use console::account::{Address, PrivateKey, Signature};

        let rng = &mut TestRng::default();
        let program = Program::<CurrentNetwork>::from_str(
            r"
program freeze_vote_check.aleo;

struct freeze_vote:
    aleo_protocol_controls as boolean;
    network_id as u16;
    action as u8;
    duration as u32;
    nonce as u64;
    expires as u32;

function check:
    input r0 as signature.public;
    input r1 as address.public;
    input r2 as freeze_vote.public;
    sign.verify r0 r1 r2 into r3;
    output r3 as boolean.public;
",
        )
        .unwrap();
        let process = Process::<CurrentNetwork>::load().unwrap();
        process.lock().add_program(&program).unwrap();

        let literal = "{ aleo_protocol_controls: true, network_id: 0u16, action: 1u8, duration: 28800u32, nonce: 0u64, expires: 23500000u32 }";
        // Exactly what `snarkos account sign` does for a non-raw message.
        let sign = |private_key: &PrivateKey<CurrentNetwork>, message: &str, rng: &mut TestRng| {
            let fields = Value::<CurrentNetwork>::from_str(message).unwrap().to_fields().unwrap();
            private_key.sign(&fields, rng).unwrap()
        };
        let signer = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let other = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
        let signer_address = Address::try_from(&signer).unwrap();

        let check = |signature: Signature<CurrentNetwork>, address: Address<CurrentNetwork>, rng: &mut TestRng| {
            let inputs = [
                Value::<CurrentNetwork>::from_str(&signature.to_string()).unwrap(),
                Value::from_str(&address.to_string()).unwrap(),
                Value::from_str(literal).unwrap(),
            ];
            let authorization = process
                .authorize::<AleoV0, _>(
                    &other,
                    program.id(),
                    Identifier::from_str("check").unwrap(),
                    inputs.iter(),
                    rng,
                )
                .unwrap();
            let evaluated = process.evaluate::<AleoV0>(authorization.replicate()).unwrap().outputs()[0].clone();
            let (response, _) = process.execute::<AleoV0, _>(authorization, rng).unwrap();
            assert_eq!(evaluated, response.outputs()[0], "evaluate and execute disagree");
            evaluated == Value::from_str("true").unwrap()
        };

        // The signer's signature over the literal verifies.
        assert!(check(sign(&signer, literal, rng), signer_address, rng));
        // Another signer's signature does not.
        assert!(!check(sign(&other, literal, rng), signer_address, rng));
        // A signature over a different value does not.
        let other_value = literal.replace("nonce: 0u64", "nonce: 1u64");
        assert!(!check(sign(&signer, &other_value, rng), signer_address, rng));
        // A signature over the same members in another order does not: struct fields include the
        // member names and their order.
        let reordered = "{ network_id: 0u16, aleo_protocol_controls: true, action: 1u8, duration: 28800u32, nonce: 0u64, expires: 23500000u32 }";
        assert!(!check(sign(&signer, reordered, rng), signer_address, rng));
    }

    #[test]
    fn test_freeze_vote_parse_and_validate() {
        let vote = FreezeVote { network_id: 0, action: ACTION_FREEZE, duration: 28_800, nonce: 3, expires: 1_000_000 };
        let literal = vote.literal();
        assert_eq!(FreezeVote::parse::<CurrentNetwork>(&literal).unwrap(), vote);
        assert!(vote.validate().is_ok());
        // Reordered members, a false tag, a missing member or a wrong type are refused.
        let reordered = literal.replace("network_id: 0u16, action: 1u8", "action: 1u8, network_id: 0u16");
        assert!(FreezeVote::parse::<CurrentNetwork>(&reordered).is_err());
        let untagged = literal.replace("aleo_protocol_controls: true", "aleo_protocol_controls: false");
        assert!(FreezeVote::parse::<CurrentNetwork>(&untagged).is_err());
        let missing = literal.replace(", expires: 1000000u32", "");
        assert!(FreezeVote::parse::<CurrentNetwork>(&missing).is_err());
        let wrong_type = literal.replace("nonce: 3u64", "nonce: 3u32");
        assert!(FreezeVote::parse::<CurrentNetwork>(&wrong_type).is_err());
        // The action and duration rules.
        let with = |action, duration| FreezeVote { action, duration, ..vote }.validate();
        assert!(with(ACTION_FREEZE, FREEZE_DELAY).is_err());
        assert!(with(ACTION_FREEZE, FREEZE_DELAY + 1).is_ok());
        assert!(with(ACTION_FREEZE, MAX_FREEZE_BLOCKS).is_ok());
        assert!(with(ACTION_FREEZE, MAX_FREEZE_BLOCKS + 1).is_err());
        assert!(with(ACTION_THAW, 0).is_ok());
        assert!(with(ACTION_THAW, 1).is_err());
        assert!(with(3, 0).is_err());
    }

    #[test]
    fn test_committee_list_and_submit_votes_inputs() {
        let rng = &mut TestRng::default();
        let keys: Vec<_> = (0..7).map(|_| PrivateKey::<CurrentNetwork>::new(rng).unwrap()).collect();
        let members: Vec<_> = keys.iter().map(|key| Address::try_from(key).unwrap()).collect();
        let (list, count) = committee_list(members.clone()).unwrap();
        assert_eq!(count, 7);
        assert_eq!(list.len(), COMMITTEE_LIST_LENGTH);
        // The members come first, strictly increasing by field cast; the rest is the zero address.
        let fields: Vec<_> = list[..7].iter().map(|address| address.to_field().unwrap()).collect();
        assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(list[7..].iter().all(|address| *address == Address::zero()));
        // Bad committees are refused.
        assert!(committee_list::<CurrentNetwork>(vec![]).is_err());
        assert!(committee_list(vec![members[0], members[0]]).is_err());
        let too_many: Vec<_> = (0..=COMMITTEE_LIST_LENGTH)
            .map(|_| Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap())
            .collect();
        assert!(committee_list(too_many).is_err());

        // Members 0 and 3 sign: their slots' bits are set, and every other slot carries the filler.
        let literal = FreezeVote { network_id: 0, action: ACTION_THAW, duration: 0, nonce: 0, expires: 10 }.literal();
        let fields = Value::<CurrentNetwork>::from_str(&literal).unwrap().to_fields().unwrap();
        let signers = [0, 3];
        let (mask, signatures) = signed_slots(&list, |member| {
            signers
                .iter()
                .find(|index| members[**index] == *member)
                .map(|index| keys[*index].sign(&fields, rng).unwrap())
        })
        .unwrap();
        assert_eq!(mask.count_ones(), 2);
        let filler = filler_signature::<CurrentNetwork>().unwrap();
        assert_eq!(filler, filler_signature::<CurrentNetwork>().unwrap());
        for (slot, member) in list.iter().enumerate() {
            let signed = mask & (1 << slot) != 0;
            assert_eq!(signed, signers.iter().any(|index| members[*index] == *member), "slot {slot}");
            assert_eq!(signed, signatures[slot].verify(member, &fields), "slot {slot}");
            if !signed {
                assert_eq!(signatures[slot], filler);
            }
        }
        // The inputs have the program's types and lengths.
        let inputs = submit_votes_inputs(&list[..7], count, mask, &signatures[..7], &literal).unwrap();
        assert_eq!(inputs.len(), 5);
        for index in [0, 3] {
            assert!(
                matches!(&inputs[index], Value::Plaintext(Plaintext::Array(elements, _)) if elements.len() == COMMITTEE_LIST_LENGTH)
            );
        }
        assert_eq!(inputs[1].to_string(), "7u32");
        assert_eq!(inputs[2].to_string(), format!("{mask}u64"));
        assert_eq!(FreezeVote::from_value(&inputs[4]).unwrap(), FreezeVote::parse::<CurrentNetwork>(&literal).unwrap());
    }

    /// The stakes of the committee of `sample_controls_store`.
    const STAKES: [u64; 4] = [10_000_000_000_001, 10_000_000_000_001, 20_000_000_000_001, 20_000_000_000_000];

    type ControlsStore = FinalizeStore<CurrentNetwork, FinalizeMemory<CurrentNetwork>>;
    /// The entries of the `freeze` mapping and of the `nonce` mapping.
    type ControlsState = Vec<Vec<(Plaintext<CurrentNetwork>, Value<CurrentNetwork>)>>;

    /// Returns a finalize store in which `members` are the committee of `credits.aleo`, with `STAKES`,
    /// and `freeze[0u8]` and `nonce[0u8]` hold the given values, if any.
    fn sample_controls_store(
        members: &[Address<CurrentNetwork>],
        window: Option<FreezeWindow>,
        nonce: Option<u64>,
    ) -> ControlsStore {
        let store = ControlsStore::open(StorageMode::new_test(None)).unwrap();
        let identifier = |name: &str| Identifier::<CurrentNetwork>::from_str(name).unwrap();
        let credits = ProgramID::credits();
        for mapping in ["committee", "delegated", "metadata"] {
            store.initialize_mapping(credits, identifier(mapping)).unwrap();
        }
        for (member, stake) in members.iter().zip_eq(STAKES) {
            let key = Plaintext::from(Literal::Address(*member));
            let state = Value::from_str("{ is_open: true, commission: 0u8 }").unwrap();
            store.insert_key_value(credits, identifier("committee"), key.clone(), state).unwrap();
            let stake = Value::from(Literal::U64(U64::new(stake)));
            store.insert_key_value(credits, identifier("delegated"), key, stake).unwrap();
        }
        // The number of committee members is under the zero address.
        let size = Value::from_str(&format!("{}u32", members.len())).unwrap();
        let key = Plaintext::from(Literal::Address(Address::zero()));
        store.insert_key_value(credits, identifier("metadata"), key, size).unwrap();

        let controls = protocol_controls_program_id::<CurrentNetwork>();
        for mapping in [FREEZE_MAPPING, NONCE_MAPPING] {
            store.initialize_mapping(controls, identifier(mapping)).unwrap();
        }
        let key = control_key::<CurrentNetwork>(DEPLOYMENT_FREEZE_KEY);
        if let Some(window) = window {
            let window = window.to_value().unwrap();
            store.insert_key_value(controls, identifier(FREEZE_MAPPING), key.clone(), window).unwrap();
        }
        if let Some(nonce) = nonce {
            let nonce = Value::from(Literal::U64(U64::new(nonce)));
            store.insert_key_value(controls, identifier(NONCE_MAPPING), key, nonce).unwrap();
        }
        store
    }

    /// Returns the committed `freeze` and `nonce` mappings.
    fn controls_state(store: &ControlsStore) -> ControlsState {
        let controls = protocol_controls_program_id::<CurrentNetwork>();
        [FREEZE_MAPPING, NONCE_MAPPING]
            .map(|mapping| store.get_mapping_confirmed(controls, Identifier::from_str(mapping).unwrap()).unwrap())
            .to_vec()
    }

    /// `apply_freeze_vote` is a faithful port of the finalize scope of `submit_votes`. On the same
    /// vote message, block height, `freeze[0u8]` and `nonce[0u8]`, with the whole committee signing,
    /// the scope fails exactly where `apply_freeze_vote` returns `None`, and otherwise its finalize
    /// operations are the writes of the window and the nonce that `apply_freeze_vote` returns, in
    /// that order. The cases cover each failure, a new freeze, a renewal, a thaw, absent state, and
    /// the heights and the nonce at which the additions of the scope overflow.
    #[test]
    fn test_apply_freeze_vote_matches_submit_votes_finalize() {
        let rng = &mut TestRng::default();
        let process = Process::<CurrentNetwork>::load().unwrap();
        let controls = protocol_controls_program_id::<CurrentNetwork>();
        let stack = process.get_stack(controls).unwrap();
        let function_name = Identifier::from_str(SUBMIT_VOTES_FUNCTION).unwrap();
        let identifier = |name: &str| Identifier::<CurrentNetwork>::from_str(name).unwrap();
        let members: Vec<_> = STAKES
            .iter()
            .map(|_| Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap())
            .collect();
        let (list, count) = committee_list(members.clone()).unwrap();

        // Runs the finalize scope of `submit_votes` with the slots of `mask` signed, and `apply_freeze_vote`, on
        // the same vote, height and state. Returns the result of the scope as the finalize operations and the
        // state it leaves, and the result of the port as the operations and the state that its writes give.
        type Outcome = Option<(Vec<FinalizeOperation<CurrentNetwork>>, ControlsState)>;
        let run = |vote: &FreezeVote, height: u32, window: Option<FreezeWindow>, nonce: Option<u64>, mask: u64| {
            let state = FinalizeGlobalState::from(u64::from(height), height, None, [0u8; 32], None, None);
            // The arguments of the scope are the inputs of the function, without the signatures.
            let mut arguments = submit_votes_inputs(&list, count, mask, &[], &vote.literal()).unwrap();
            arguments.remove(3);
            let store = sample_controls_store(&members, window, nonce);
            let program: Outcome = finalize_function_scope(state, &store, &stack, &function_name, arguments)
                .ok()
                .map(|operations| (operations, controls_state(&store)));

            let (current_window, current_nonce) = (window.unwrap_or_default(), nonce.unwrap_or(0));
            let ported: Outcome = apply_freeze_vote::<CurrentNetwork>(vote, height, current_nonce, current_window).map(
                |(new_window, new_nonce)| {
                    // Write what the port returns, as the VM does for a built-in vote, on the same state.
                    let store = sample_controls_store(&members, window, nonce);
                    let key = control_key::<CurrentNetwork>(DEPLOYMENT_FREEZE_KEY);
                    let new_window = new_window.to_value().unwrap();
                    let new_nonce = Value::from(Literal::U64(U64::new(new_nonce)));
                    let operations = vec![
                        store.update_key_value(controls, identifier(FREEZE_MAPPING), key.clone(), new_window).unwrap(),
                        store.update_key_value(controls, identifier(NONCE_MAPPING), key, new_nonce).unwrap(),
                    ];
                    (operations, controls_state(&store))
                },
            );
            (program, ported)
        };
        // Every member signs.
        let all = (1u64 << count) - 1;
        // Asserts that the scope and the port agree, and returns `freeze[0u8]` and `nonce[0u8]` after a vote that passes.
        let compare = |vote: FreezeVote, height: u32, window: Option<FreezeWindow>, nonce: Option<u64>| {
            let (program, ported) = run(&vote, height, window, nonce, all);
            assert_eq!(program, ported, "{} at height {height} on {window:?} and nonce {nonce:?}", vote.literal());
            ported.map(|(operations, state)| {
                assert_eq!(operations.len(), 2);
                let window = FreezeWindow::from_value(&state[0][0].1).unwrap();
                let Value::Plaintext(Plaintext::Literal(Literal::U64(nonce), _)) = &state[1][0].1 else {
                    panic!("The nonce is not a u64")
                };
                (window, **nonce)
            })
        };
        let vote = |action: u8, duration: u32, nonce: u64, expires: u32| FreezeVote {
            network_id: CurrentNetwork::ID,
            action,
            duration,
            nonce,
            expires,
        };
        let window = |start: u32, end: u32| Some(FreezeWindow { start, end });
        let passes = |start: u32, end: u32, nonce: u64| Some((FreezeWindow { start, end }, nonce));

        // A new freeze, on absent state and on a thawed window. It starts after the delay.
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 0, 101), 100, None, None), passes(160, 300, 1));
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 4, 101), 100, window(0, 0), Some(4)), passes(160, 300, 5));
        // The shortest and the longest freeze.
        let (shortest, longest) = (FREEZE_DELAY + 1, MAX_FREEZE_BLOCKS);
        assert_eq!(compare(vote(ACTION_FREEZE, shortest, 0, 101), 100, None, None), passes(160, 161, 1));
        assert_eq!(compare(vote(ACTION_FREEZE, longest, 0, 101), 100, None, None), passes(160, 100 + longest, 1));
        // A renewal keeps the start of a freeze that is in force, or that waits for its start. It may shorten the
        // freeze, and it may end before a start that it keeps.
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 1, 101), 100, window(50, 400), Some(1)), passes(50, 300, 2));
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 1, 101), 100, window(150, 400), Some(1)), passes(150, 300, 2));
        assert_eq!(compare(vote(ACTION_FREEZE, 61, 1, 101), 100, window(170, 400), Some(1)), passes(170, 161, 2));
        // A freeze in its last block is renewed. One that has ended is replaced by a new freeze.
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 1, 101), 100, window(50, 101), Some(1)), passes(50, 300, 2));
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 1, 101), 100, window(50, 100), Some(1)), passes(160, 300, 2));
        // A thaw, of a freeze and of no freeze.
        assert_eq!(compare(vote(ACTION_THAW, 0, 1, 101), 100, window(50, 400), Some(1)), passes(0, 0, 2));
        assert_eq!(compare(vote(ACTION_THAW, 0, 0, 101), 100, None, None), passes(0, 0, 1));
        // A window without a nonce, and a nonce without a window.
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 0, 101), 100, window(50, 400), None), passes(50, 300, 1));
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 7, 101), 100, None, Some(7)), passes(160, 300, 8));

        // Each failure on the message: the network, the expiry, the nonce, the action and the duration.
        let good = vote(ACTION_FREEZE, 200, 3, 101);
        assert!(compare(good, 100, window(50, 400), Some(3)).is_some());
        let failing = [
            FreezeVote { network_id: CurrentNetwork::ID + 1, ..good },
            FreezeVote { expires: 100, ..good },
            FreezeVote { expires: 0, ..good },
            FreezeVote { nonce: 2, ..good },
            FreezeVote { nonce: 4, ..good },
            FreezeVote { action: 0, ..good },
            FreezeVote { action: 3, ..good },
            FreezeVote { duration: 0, ..good },
            FreezeVote { duration: FREEZE_DELAY, ..good },
            FreezeVote { duration: MAX_FREEZE_BLOCKS + 1, ..good },
            FreezeVote { duration: u32::MAX, ..good },
            FreezeVote { action: ACTION_THAW, ..good },
            FreezeVote { action: ACTION_THAW, duration: 1, ..good },
        ];
        for vote in failing {
            assert_eq!(compare(vote, 100, window(50, 400), Some(3)), None, "{}", vote.literal());
        }
        // A vote on nonce 0 fails on a nonce that is not 0, and a vote on another nonce fails on an absent nonce.
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 0, 101), 100, None, Some(1)), None);
        assert_eq!(compare(vote(ACTION_FREEZE, 200, 1, 101), 100, None, None), None);

        // The scope adds the delay and the duration to the height for a freeze and for a thaw, and one to the
        // nonce, so each of them fails where an addition overflows.
        let last = u32::MAX;
        let no_expiry = |action: u8, duration: u32, nonce: u64| vote(action, duration, nonce, last);
        let highest = last - MAX_FREEZE_BLOCKS;
        assert_eq!(compare(no_expiry(ACTION_FREEZE, longest, 0), highest, None, None), passes(highest + 60, last, 1));
        assert_eq!(compare(no_expiry(ACTION_FREEZE, longest, 0), highest + 1, None, None), None);
        assert_eq!(compare(no_expiry(ACTION_FREEZE, 61, 0), last - 61, None, None), passes(last - 1, last, 1));
        assert_eq!(compare(no_expiry(ACTION_FREEZE, 61, 0), last - 60, None, None), None);
        assert_eq!(compare(no_expiry(ACTION_FREEZE, 61, 0), last - 60, window(5, last), None), None);
        assert_eq!(compare(no_expiry(ACTION_THAW, 0, 0), last - 60, window(5, last), None), passes(0, 0, 1));
        assert_eq!(compare(no_expiry(ACTION_THAW, 0, 0), last - 59, window(5, last), None), None);
        assert_eq!(compare(no_expiry(ACTION_THAW, 0, 0), last - 1, None, None), None);
        let nonce = u64::MAX;
        assert_eq!(
            compare(vote(ACTION_FREEZE, 200, nonce - 1, 101), 100, None, Some(nonce - 1)),
            passes(160, 300, nonce)
        );
        assert_eq!(compare(vote(ACTION_FREEZE, 200, nonce, 101), 100, None, Some(nonce)), None);
        assert_eq!(compare(vote(ACTION_THAW, 0, nonce, 101), 100, window(50, 400), Some(nonce)), None);

        // The tally is not part of the port: with a signed stake below the threshold, the scope fails on a vote
        // that the port accepts. The members with the two largest stakes hold less than two thirds.
        let largest_two = list
            .iter()
            .enumerate()
            .filter(|(_, member)| **member == members[2] || **member == members[3])
            .fold(0u64, |mask, (slot, _)| mask | (1 << slot));
        let (program, ported) = run(&good, 100, window(50, 400), Some(3), largest_two);
        assert!(program.is_none() && ported.is_some());

        // Random votes, heights and states, drawn from values on both sides of each rule.
        let mut passed = 0;
        for _ in 0..2_000 {
            let height = match rng.random_range(0..8) {
                0 => rng.random(),
                1 => last - rng.random_range(0..=MAX_FREEZE_BLOCKS + 2),
                2 => last - rng.random_range(0..=FREEZE_DELAY + 2),
                _ => rng.random_range(0..1_000),
            };
            let current_nonce = match rng.random_range(0..8) {
                0 => None,
                1 => Some(u64::MAX - rng.random_range(0..2)),
                _ => Some(rng.random_range(0..3)),
            };
            let current_window = match rng.random_range(0..6) {
                0 => None,
                1 => window(0, 0),
                2 => window(rng.random(), rng.random()),
                _ => {
                    window(rng.random_range(0..1_200), height.saturating_sub(2).saturating_add(rng.random_range(0..5)))
                }
            };
            let action = match rng.random_range(0..10) {
                0 => rng.random(),
                1..=5 => ACTION_FREEZE,
                _ => ACTION_THAW,
            };
            let duration = match rng.random_range(0..10) {
                0 => rng.random(),
                1 => FREEZE_DELAY + rng.random_range(0..3),
                2 => MAX_FREEZE_BLOCKS - 1 + rng.random_range(0..3),
                3 => rng.random_range(0..2),
                _ if action == ACTION_THAW => 0,
                _ => rng.random_range(FREEZE_DELAY + 1..=MAX_FREEZE_BLOCKS),
            };
            let nonce = match rng.random_range(0..8) {
                0 => rng.random_range(0..3),
                1 => u64::MAX,
                _ => current_nonce.unwrap_or(0),
            };
            let expires = match rng.random_range(0..8) {
                0 => height.saturating_sub(rng.random_range(0..2)),
                1 => rng.random(),
                _ => height.saturating_add(1 + rng.random_range(0..2)),
            };
            let network_id = CurrentNetwork::ID + u16::from(rng.random_range(0..16) == 0);
            let vote = FreezeVote { network_id, action, duration, nonce, expires };
            passed += usize::from(compare(vote, height, current_window, current_nonce).is_some());
        }
        // Both outcomes are common among the random cases.
        assert!((200..1_800).contains(&passed), "{passed} random votes passed");
    }

    /// The proof switch vote has a tag and a member set that differ from the freeze vote's, so a
    /// signature over one never parses as the other.
    #[test]
    fn test_proof_switch_vote_is_not_a_freeze_vote() {
        let vote = ProofSwitchVote {
            network_id: 0,
            system: ProofSystem::Varuna,
            action: ProofSwitchVote::ACTION_DISABLE,
            nonce: 0,
            expires: 10,
        };
        assert!(FreezeVote::parse::<CurrentNetwork>(&vote.literal()).is_err());
        let freeze = FreezeVote { network_id: 0, action: ACTION_FREEZE, duration: 100, nonce: 0, expires: 10 };
        assert!(ProofSwitchVote::parse::<CurrentNetwork>(&freeze.literal()).is_err());
        assert_ne!(ProofSwitchVote::MEMBERS[0], FreezeVote::MEMBERS[0]);
        assert_eq!(ProofSwitchVote::ACTION_DISABLE, ACTION_FREEZE);
        assert_eq!(ProofSwitchVote::ACTION_ENABLE, ACTION_THAW);
        assert_eq!(MAX_PROTOCOL_VOTE_ENTRIES, COMMITTEE_LIST_LENGTH);
        // No proof system has the key of the deployment freeze.
        for system in ProofSystem::ALL {
            assert_ne!(system.control_key(), DEPLOYMENT_FREEZE_KEY, "{system}");
        }
        assert_eq!(control_key::<CurrentNetwork>(ProofSystem::Varuna.control_key()).to_string(), "1u8");
    }

    #[test]
    fn test_freeze_window_value_round_trip() {
        for window in [FreezeWindow { start: 31, end: u32::MAX }, FreezeWindow { start: 0, end: 0 }] {
            let value = window.to_value::<CurrentNetwork>().unwrap();
            assert_eq!(FreezeWindow::from_value(&value).unwrap(), window);
        }
        // The members are the program's `freeze_window` members, in order.
        let value = FreezeWindow { start: 1, end: 2 }.to_value::<CurrentNetwork>().unwrap();
        let Value::Plaintext(Plaintext::Struct(members, _)) = value else { panic!("not a struct") };
        assert_eq!(members.keys().map(ToString::to_string).collect::<Vec<_>>(), ["start", "end"]);
    }

    #[test]
    fn test_freeze_window() {
        let window = FreezeWindow { start: 20, end: 30 };
        assert!(!window.is_frozen_at(19));
        assert!(window.is_frozen_at(20));
        assert!(window.is_frozen_at(29));
        assert!(!window.is_frozen_at(30));
        assert!(window.is_policy_active_at(11));
        assert!(window.is_policy_active_at(29));
        assert!(!window.is_policy_active_at(30));
        // A thawed freeze is never in force.
        let thawed = FreezeWindow { start: 0, end: 0 };
        assert!(!thawed.is_frozen_at(0));
        assert!(!thawed.is_policy_active_at(0));
    }
}
