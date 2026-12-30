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

//! Proves and verifies executions and fees with inclusion V2, against a real record commitments tree.

use crate::{Authorization, InclusionVersion, Process, Trace};
use circuit::network::AleoV0;
use console::{
    account::{Address, PrivateKey},
    network::{MainnetV0, prelude::*},
    program::{
        COMMITMENTS_DEPTH,
        DynamicRecord,
        Identifier,
        InputID,
        Plaintext,
        ProgramID,
        Record,
        StatePath,
        Value,
        state_path::test_helpers::sample_global_state_path,
    },
    types::{Field, Group},
};
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_ledger_block::{Execution, Fee, InclusionRoot, Output};
use snarkvm_ledger_query::StaticQuery;
use snarkvm_synthesizer_program::Program;

use std::collections::{HashMap, HashSet};

type CurrentNetwork = MainnetV0;
type CurrentAleo = AleoV0;

/// The tip is still at V24 when the VM verifies transactions for the first V25 block.
const CONSENSUS_VERSION: ConsensusVersion = ConsensusVersion::V24;
/// The Varuna version of `CONSENSUS_VERSION`.
const VARUNA_VERSION: VarunaVersion = VarunaVersion::V3;

/// Returns a `credits.aleo` record of `microcredits` owned by `private_key`.
fn sample_credits(
    private_key: &PrivateKey<CurrentNetwork>,
    microcredits: u64,
    rng: &mut TestRng,
) -> Record<CurrentNetwork, Plaintext<CurrentNetwork>> {
    let address = Address::try_from(private_key).unwrap();
    let nonce = Group::<CurrentNetwork>::rand(rng);
    Record::from_str(&format!(
        "{{ owner: {address}.private, microcredits: {microcredits}u64.private, _nonce: {nonce}.public, _version: 1u8.public }}"
    ))
    .unwrap()
}

/// Returns a static query over a record commitments tree of `num_leaves` leaves, that holds `commitments` from
/// `leaf_index` on, with random commitments elsewhere. It serves a path for each of `commitments`.
fn sample_query(
    commitments: &[Field<CurrentNetwork>],
    leaf_index: usize,
    num_leaves: usize,
    upgrade_leaf_index: u32,
    rng: &mut TestRng,
) -> Result<(StaticQuery<CurrentNetwork>, Field<CurrentNetwork>)> {
    ensure!(leaf_index + commitments.len() <= num_leaves);
    let mut leaves = (0..num_leaves).map(|_| Field::<CurrentNetwork>::rand(rng)).collect::<Vec<_>>();
    leaves[leaf_index..leaf_index + commitments.len()].copy_from_slice(commitments);
    let leaves = leaves.iter().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
    let tree = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves)?;
    let paths = commitments
        .iter()
        .enumerate()
        .map(|(i, commitment)| Ok((*commitment, tree.prove(leaf_index + i, &leaves[leaf_index + i])?)))
        .collect::<Result<HashMap<_, _>>>()?;
    let query = StaticQuery::new(0, Default::default(), HashMap::new()).with_commitments(
        CommitmentsRoot::from(*tree.root()),
        paths,
        upgrade_leaf_index,
    );
    Ok((query, *tree.root()))
}

/// Executes `authorization`. Returns the trace, and the commitments of the records it spends that no transition of
/// the execution outputs, in order.
fn execute(
    process: &Process<CurrentNetwork>,
    authorization: Authorization<CurrentNetwork>,
    rng: &mut TestRng,
) -> Result<(Trace<CurrentNetwork>, Vec<Field<CurrentNetwork>>)> {
    let requests = authorization.to_vec_deque();
    let (_, trace) = process.execute::<CurrentAleo, _>(authorization, rng)?;
    let outputs = trace
        .transitions()
        .iter()
        .flat_map(|transition| transition.outputs().iter().filter_map(|output| output.commitment().copied()))
        .collect::<HashSet<_>>();
    let global = requests
        .iter()
        .flat_map(|request| request.input_ids())
        .filter_map(|input_id| match input_id {
            InputID::Record(commitment, ..) if !outputs.contains(commitment) => Some(*commitment),
            _ => None,
        })
        .collect();
    Ok((trace, global))
}

/// The error of the inclusion V2 verifier for a global state root with a record input.
const STATE_ROOT_ERROR: &str = "Inclusion V2 does not take a global state root for a record input";
/// The error of the inclusion V0 and V1 verifier for a record commitments root.
const COMMITMENTS_ROOT_ERROR: &str = "Inclusion V0 and V1 do not take a record commitments root";

/// Returns `root` as a root of the other kind, with the same field element.
fn flip_root_kind(root: InclusionRoot<CurrentNetwork>) -> InclusionRoot<CurrentNetwork> {
    match root {
        InclusionRoot::State(root) => InclusionRoot::Commitments((*root).into()),
        InclusionRoot::Commitments(root) => InclusionRoot::State((*root).into()),
    }
}

/// Returns `execution` with its root as a root of the other kind, and the same transitions and proof.
fn flip_kind(execution: &Execution<CurrentNetwork>) -> Result<Execution<CurrentNetwork>> {
    let root = flip_root_kind(execution.inclusion_root());
    Execution::from(execution.transitions().cloned(), root, execution.proof().cloned())
}

/// Returns `fee` with its root as a root of the other kind, and the same transition and proof.
fn flip_fee_kind(fee: &Fee<CurrentNetwork>) -> Result<Fee<CurrentNetwork>> {
    Fee::from(fee.transition().clone(), flip_root_kind(fee.inclusion_root()), fee.authorization().clone())
}

/// Verifies `execution` with the given inclusion version.
fn verify(
    process: &Process<CurrentNetwork>,
    execution: &Execution<CurrentNetwork>,
    inclusion_version: InclusionVersion,
) -> Result<()> {
    Process::verify_execution(
        CONSENSUS_VERSION,
        VARUNA_VERSION,
        inclusion_version,
        execution,
        &process.get_stacks(execution.transitions(), false)?,
    )
}

/// Authorizes `credits.aleo/{function}` on a new record, places the record at `leaf_index`, and returns `true` if
/// the execution proves and verifies with the upgrade leaf index `upgrade_leaf_index`.
fn credits_accepts(
    process: &Process<CurrentNetwork>,
    function: &str,
    leaf_index: usize,
    upgrade_leaf_index: u32,
    rng: &mut TestRng,
) -> Result<bool> {
    let private_key = PrivateKey::new(rng)?;
    let record = Value::Record(sample_credits(&private_key, 1_000_000, rng));
    let inputs = match function {
        "upgrade" => vec![record],
        _ => vec![record, Value::from_str(&Address::try_from(&private_key)?.to_string())?, Value::from_str("1u64")?],
    };
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        ProgramID::from_str("credits.aleo")?,
        Identifier::from_str(function)?,
        inputs.iter(),
        rng,
    )?;
    let (mut trace, global) = execute(process, authorization, rng)?;
    let (query, _) = sample_query(&global, leaf_index, leaf_index + 3, upgrade_leaf_index, rng)?;
    trace.prepare_v2(&query)?;
    // An unsatisfied circuit fails to prove.
    let Ok(execution) = trace.prove_execution::<CurrentAleo, _>(function, VARUNA_VERSION, rng) else {
        return Ok(false);
    };
    Ok(verify(process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) }).is_ok())
}

#[test]
fn test_transfer_private_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load()?;
    let private_key = PrivateKey::new(rng)?;
    let recipient = Address::try_from(&PrivateKey::<CurrentNetwork>::new(rng)?)?;

    let inputs = [
        Value::Record(sample_credits(&private_key, 1_000_000, rng)),
        Value::from_str(&recipient.to_string())?,
        Value::from_str("100u64")?,
    ];
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        ProgramID::from_str("credits.aleo")?,
        Identifier::from_str("transfer_private")?,
        inputs.iter(),
        rng,
    )?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    assert_eq!(global.len(), 1);

    // A record at leaf index 4 of 6, after the upgrade leaf index.
    let upgrade_leaf_index = 3;
    let (query, root) = sample_query(&global, 4, 6, upgrade_leaf_index, rng)?;
    trace.prepare_v2(&query)?;
    let execution = trace.prove_execution::<CurrentAleo, _>("credits.aleo/transfer_private", VARUNA_VERSION, rng)?;

    // The execution holds the record commitments root, as that kind of root.
    assert_eq!(execution.inclusion_root(), InclusionRoot::Commitments(root.into()));
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) })?;
    // Its bytes have the version of a record commitments root, and its JSON has the member of one.
    assert_eq!(execution.to_bytes_le()?[0], 2);
    let json = serde_json::to_value(&execution)?;
    assert_eq!(json["commitments_root"], serde_json::json!(CommitmentsRoot::<CurrentNetwork>::from(root)));
    assert!(json.get("global_state_root").is_none());

    // It does not verify with another upgrade leaf index past the record.
    assert!(verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(5) }).is_err());
    // It does not verify as inclusion V1.
    assert!(verify(&process, &execution, InclusionVersion::V1).is_err());
    // It does not verify against another root.
    let other_root = InclusionRoot::Commitments(Field::<CurrentNetwork>::rand(rng).into());
    let moved = Execution::from(execution.transitions().cloned(), other_root, execution.proof().cloned())?;
    assert!(verify(&process, &moved, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) }).is_err());
    // It does not verify with its root as a global state root.
    let flipped = flip_kind(&execution)?;
    assert_eq!(flipped.inclusion_root(), InclusionRoot::State(root.into()));
    let error =
        verify(&process, &flipped, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) }).unwrap_err();
    assert!(error.to_string().contains(STATE_ROOT_ERROR), "{error}");
    Ok(())
}

#[test]
fn test_upgrade_leaf_index_boundary_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load()?;

    // A `credits.aleo` record below the upgrade leaf index can only be spent by `upgrade`.
    let upgrade_leaf_index = 5;
    for (leaf_index, needs_upgrade) in [(4, true), (5, false), (6, false)] {
        assert_eq!(
            credits_accepts(&process, "transfer_private", leaf_index, upgrade_leaf_index, rng)?,
            !needs_upgrade,
            "transfer_private at leaf index {leaf_index}"
        );
        assert_eq!(
            credits_accepts(&process, "upgrade", leaf_index, upgrade_leaf_index, rng)?,
            needs_upgrade,
            "upgrade at leaf index {leaf_index}"
        );
    }
    Ok(())
}

#[test]
fn test_local_spend_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let program = Program::<CurrentNetwork>::from_str(
        r"
import credits.aleo;
program local_spend.aleo;
function local_transfer:
    input r0 as credits.aleo/credits.record;
    input r1 as address.private;
    input r2 as u64.private;
    call credits.aleo/transfer_private r0 r1 r2 into r3 r4;
    call credits.aleo/transfer_private r3 r1 r2 into r5 r6;
    output r4 as credits.aleo/credits.record;
    output r5 as credits.aleo/credits.record;
    output r6 as credits.aleo/credits.record;",
    )?;
    let process = crate::test_helpers::sample_process(&program);
    let private_key = PrivateKey::new(rng)?;
    let address = Address::try_from(&private_key)?;

    let inputs = [
        Value::Record(sample_credits(&private_key, 1_000_000, rng)),
        Value::from_str(&address.to_string())?,
        Value::from_str("100u64")?,
    ];
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        *program.id(),
        Identifier::from_str("local_transfer")?,
        inputs.iter(),
        rng,
    )?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    // The second transfer spends a record output by the first.
    assert_eq!(trace.transitions().len(), 3);
    assert_eq!(global.len(), 1);

    // The query serves only the global record. The upgrade check applies to it, and not to the local record.
    let upgrade_leaf_index = 2;
    let (query, _) = sample_query(&global, 2, 3, upgrade_leaf_index, rng)?;
    trace.prepare_v2(&query)?;
    let execution = trace.prove_execution::<CurrentAleo, _>("local_spend.aleo/local_transfer", VARUNA_VERSION, rng)?;
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) })?;
    assert!(verify(&process, &execution, InclusionVersion::V1).is_err());
    Ok(())
}

/// A `credits.aleo` transition whose only record input is local still takes the upgrade leaf index as a public
/// input, because the verifier cannot tell a local record from a global one. Its prover must therefore get the
/// index from its query, and its proof verifies only with the index the verifier has.
#[test]
fn test_local_credits_spend_needs_upgrade_leaf_index_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let program = Program::<CurrentNetwork>::from_str(
        r"
import credits.aleo;
program local_credits.aleo;
function mint_and_transfer:
    input r0 as address.private;
    input r1 as u64.public;
    call credits.aleo/transfer_public_to_private r0 r1 into r2 r3;
    call credits.aleo/transfer_private r2 r0 r1 into r4 r5;
    async mint_and_transfer r3 into r6;
    output r4 as credits.aleo/credits.record;
    output r5 as credits.aleo/credits.record;
    output r6 as local_credits.aleo/mint_and_transfer.future;
finalize mint_and_transfer:
    input r0 as credits.aleo/transfer_public_to_private.future;
    await r0;",
    )?;
    let process = crate::test_helpers::sample_process(&program);
    let private_key = PrivateKey::<CurrentNetwork>::new(rng)?;
    let inputs = [Value::from_str(&Address::try_from(&private_key)?.to_string())?, Value::from_str("100u64")?];
    let function = Identifier::from_str("mint_and_transfer")?;

    // The query cannot serve the upgrade leaf index, so the prover cannot prove the local spend.
    let authorization =
        process.authorize::<CurrentAleo, _>(&private_key, *program.id(), function, inputs.iter(), rng)?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    assert!(global.is_empty());
    let (query, _) = root_only_query(rng)?;
    let error = trace.prepare_v2(&query).unwrap_err();
    assert!(error.to_string().contains("upgrade leaf index"), "{error}");

    // With the index, the proof verifies with that index only.
    let authorization =
        process.authorize::<CurrentAleo, _>(&private_key, *program.id(), function, inputs.iter(), rng)?;
    let (mut trace, _) = execute(&process, authorization, rng)?;
    let upgrade_leaf_index = 2;
    let (query, _) = sample_query(&[], 0, 3, upgrade_leaf_index, rng)?;
    trace.prepare_v2(&query)?;
    let execution =
        trace.prove_execution::<CurrentAleo, _>("local_credits.aleo/mint_and_transfer", VARUNA_VERSION, rng)?;
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) })?;
    for other in [0, 1, 3, u32::MAX] {
        assert!(verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(other) }).is_err());
    }
    let error = verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: None }).unwrap_err();
    assert!(error.to_string().contains("needs the upgrade leaf index"), "{error}");
    Ok(())
}

#[test]
fn test_fee_private_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load()?;
    let private_key = PrivateKey::new(rng)?;

    let execution_id = Field::rand(rng);
    let authorization = process.authorize_fee_private::<CurrentAleo, _>(
        &private_key,
        sample_credits(&private_key, 1_000_000, rng),
        1_000,
        10,
        execution_id,
        rng,
    )?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    assert_eq!(global.len(), 1);

    let upgrade_leaf_index = 1;
    let (query, root) = sample_query(&global, 1, 2, upgrade_leaf_index, rng)?;
    trace.prepare_v2(&query)?;
    let fee = trace.prove_fee::<CurrentAleo, _>(VARUNA_VERSION, rng)?;
    assert_eq!(fee.inclusion_root(), InclusionRoot::Commitments(root.into()));
    assert_eq!(fee.to_bytes_le()?[0], 2);
    let json = serde_json::to_value(&fee)?;
    assert_eq!(json["commitments_root"], serde_json::json!(CommitmentsRoot::<CurrentNetwork>::from(root)));
    assert!(json.get("global_state_root").is_none());

    let verify_fee = |fee: &Fee<CurrentNetwork>, inclusion_version| {
        process.verify_fee(CONSENSUS_VERSION, VARUNA_VERSION, inclusion_version, fee, execution_id)
    };
    verify_fee(&fee, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) })?;
    // A fee record below the upgrade leaf index cannot be spent.
    assert!(verify_fee(&fee, InclusionVersion::V2 { upgrade_leaf_index: Some(2) }).is_err());
    let error = verify_fee(&fee, InclusionVersion::V1).unwrap_err();
    assert!(error.to_string().contains(COMMITMENTS_ROOT_ERROR), "{error}");
    // The fee does not verify with its root as a global state root.
    let flipped = flip_fee_kind(&fee)?;
    let error =
        verify_fee(&flipped, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) }).unwrap_err();
    assert!(error.to_string().contains(STATE_ROOT_ERROR), "{error}");
    assert!(verify_fee(&flipped, InclusionVersion::V1).is_err());
    Ok(())
}

/// Returns a static query that serves only a record commitments root: no commitment path and no upgrade leaf index.
fn root_only_query(rng: &mut TestRng) -> Result<(StaticQuery<CurrentNetwork>, Field<CurrentNetwork>)> {
    let root = Field::<CurrentNetwork>::rand(rng);
    let commitments_root = CommitmentsRoot::<CurrentNetwork>::from(root);
    let state_root = <CurrentNetwork as Network>::StateRoot::from(Field::rand(rng));
    let query = StaticQuery::from_str(&format!(
        r#"{{"state_root": "{state_root}", "height": 0, "commitments_root": "{commitments_root}"}}"#
    ))?;
    assert!(snarkvm_ledger_query::QueryTrait::upgrade_leaf_index(&query).is_err());
    Ok((query, root))
}

/// A `credits.aleo` transition without record inputs proves with inclusion V2, and its query is asked only for the
/// record commitments root. It has no inclusion proof, so it also verifies with its root as a global state root: the
/// caller checks the root against the ledger.
#[test]
fn test_credits_without_records_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load()?;
    let private_key = PrivateKey::new(rng)?;

    // `transfer_public_to_private` outputs a record, and spends none.
    let recipient = Address::<CurrentNetwork>::try_from(&private_key)?;
    let inputs = [Value::<CurrentNetwork>::from_str(&recipient.to_string())?, Value::from_str("100u64")?];
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        ProgramID::from_str("credits.aleo")?,
        Identifier::from_str("transfer_public_to_private")?,
        inputs.iter(),
        rng,
    )?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    assert!(global.is_empty());
    let (query, root) = root_only_query(rng)?;
    trace.prepare_v2(&query)?;
    let execution =
        trace.prove_execution::<CurrentAleo, _>("credits.aleo/transfer_public_to_private", VARUNA_VERSION, rng)?;
    assert_eq!(execution.inclusion_root(), InclusionRoot::Commitments(root.into()));
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(3) })?;
    verify(&process, &flip_kind(&execution)?, InclusionVersion::V2 { upgrade_leaf_index: Some(3) })?;
    // Inclusion V1 takes the global state root alone.
    let error = verify(&process, &execution, InclusionVersion::V1).unwrap_err();
    assert!(error.to_string().contains(COMMITMENTS_ROOT_ERROR), "{error}");
    verify(&process, &flip_kind(&execution)?, InclusionVersion::V1)?;

    // `fee_public` spends no record.
    let execution_id = Field::rand(rng);
    let authorization = process.authorize_fee_public::<CurrentAleo, _>(&private_key, 1_000, 10, execution_id, rng)?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    assert!(global.is_empty());
    let (query, root) = root_only_query(rng)?;
    trace.prepare_v2(&query)?;
    let fee = trace.prove_fee::<CurrentAleo, _>(VARUNA_VERSION, rng)?;
    assert_eq!(fee.inclusion_root(), InclusionRoot::Commitments(root.into()));
    let verify_fee = |fee: &Fee<CurrentNetwork>, inclusion_version| {
        process.verify_fee(CONSENSUS_VERSION, VARUNA_VERSION, inclusion_version, fee, execution_id)
    };
    verify_fee(&fee, InclusionVersion::V2 { upgrade_leaf_index: Some(3) })?;
    verify_fee(&flip_fee_kind(&fee)?, InclusionVersion::V2 { upgrade_leaf_index: Some(3) })?;
    let error = verify_fee(&fee, InclusionVersion::V1).unwrap_err();
    assert!(error.to_string().contains(COMMITMENTS_ROOT_ERROR), "{error}");
    verify_fee(&flip_fee_kind(&fee)?, InclusionVersion::V1)?;
    Ok(())
}

/// A record with a dynamic ID, spent from the commitments tree and from the local commitments tree.
#[test]
fn test_dynamic_records_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let field = |name: &str| Identifier::<CurrentNetwork>::from_str(name).unwrap().to_field().unwrap();
    let (token, aleo, mint, spend) = (field("token"), field("aleo"), field("mint"), field("spend"));
    let programs = [
        r"
        program token.aleo;
        record note: owner as address.private; amount as u64.private;
        function mint: input r0 as u64.private; cast self.signer r0 into r1 as note.record; output r1 as note.record;
        function spend: input r0 as note.record; add r0.amount 0u64 into r1; output r1 as u64.private;"
            .to_string(),
        format!(
            r"
        program caller.aleo;
        function main:
            input r0 as dynamic.record;
            call.dynamic {token} {aleo} {mint} with 5u64 (as u64.private) into r1 (as dynamic.record);
            call.dynamic {token} {aleo} {spend} with r1 (as dynamic.record) into r2 (as u64.private);
            call.dynamic {token} {aleo} {spend} with r0 (as dynamic.record) into r3 (as u64.private);
            add r2 r3 into r4;
            output r4 as u64.private;"
        ),
    ]
    .map(|source| Program::<CurrentNetwork>::from_str(&source).unwrap());
    let process = Process::<CurrentNetwork>::load()?;
    for program in &programs {
        process.lock().add_program(program)?;
    }

    let private_key = PrivateKey::<CurrentNetwork>::new(rng)?;
    let address = Address::try_from(&private_key)?;
    let nonce = Group::<CurrentNetwork>::rand(rng);
    let record = Record::<CurrentNetwork, Plaintext<CurrentNetwork>>::from_str(&format!(
        "{{ owner: {address}.private, amount: 1u64.private, _nonce: {nonce}.public, _version: 1u8.public }}"
    ))?;
    let input = Value::DynamicRecord(DynamicRecord::from_record(&record)?);
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        ProgramID::from_str("caller.aleo")?,
        Identifier::from_str("main")?,
        [input].iter(),
        rng,
    )?;
    let (mut trace, global) = execute(&process, authorization, rng)?;
    // One record is spent from the commitments tree, and the minted record from the local commitments tree.
    assert_eq!(global.len(), 1);
    assert!(
        trace
            .transitions()
            .iter()
            .flat_map(|transition| transition.outputs())
            .any(|output| matches!(output, Output::RecordWithDynamicID(..))),
        "Expected a record output with a dynamic ID"
    );
    assert_eq!(
        trace
            .transitions()
            .iter()
            .flat_map(|transition| transition.inputs())
            .filter(|input| input.serial_number().is_some())
            .count(),
        2
    );

    let (query, _) = sample_query(&global, 0, 1, 0, rng)?;
    trace.prepare_v2(&query)?;
    let execution = trace.prove_execution::<CurrentAleo, _>("caller.aleo/main", VARUNA_VERSION, rng)?;
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(0) })?;
    Ok(())
}

/// A commitment that is in neither tree cannot be proven.
#[test]
fn test_unknown_commitment_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load()?;
    let private_key = PrivateKey::new(rng)?;
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        ProgramID::from_str("credits.aleo")?,
        Identifier::from_str("upgrade")?,
        [Value::Record(sample_credits(&private_key, 1_000_000, rng))].iter(),
        rng,
    )?;
    let (trace, global) = execute(&process, authorization, rng)?;

    // A query without the commitment.
    let (query, _) = sample_query(&[], 0, 3, 10, rng)?;
    assert!(trace.clone().prepare_v2(&query).is_err());
    // A query that answers with the path of another commitment.
    let outsider = Field::rand(rng);
    let (query, _) = sample_query(&[outsider], 1, 3, 10, rng)?;
    let (_, outsider_path) = snarkvm_ledger_query::QueryTrait::get_commitment_paths(&query, &[outsider])?;
    let lying = StaticQuery::new(0, Default::default(), HashMap::new()).with_commitments(
        snarkvm_ledger_query::QueryTrait::current_commitments_root(&query)?,
        HashMap::from([(global[0], outsider_path[0].clone())]),
        10,
    );
    assert!(trace.clone().prepare_v2(&lying).is_err());
    Ok(())
}

/// An inclusion V1 proof does not verify as inclusion V2, and an inclusion V2 proof does not verify as inclusion V1,
/// with either kind of root.
#[test]
fn test_inclusion_v1_proof_is_not_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let program = Program::<CurrentNetwork>::from_str(
        r"
program token.aleo;
record coin: owner as address.private; amount as u64.private;
function spend: input r0 as coin.record; add r0.amount 0u64 into r1; output r1 as u64.private;",
    )?;
    let process = crate::test_helpers::sample_process(&program);
    let private_key = PrivateKey::<CurrentNetwork>::new(rng)?;
    let address = Address::try_from(&private_key)?;
    let nonce = Group::<CurrentNetwork>::rand(rng);
    let record = Value::from_str(&format!(
        "{{ owner: {address}.private, amount: 1u64.private, _nonce: {nonce}.public, _version: 1u8.public }}"
    ))?;
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        *program.id(),
        Identifier::from_str("spend")?,
        [record].iter(),
        rng,
    )?;
    let (trace, global) = execute(&process, authorization, rng)?;

    // Prove with inclusion V1, against a state path that holds the commitment. The query is at the last height
    // whose next block is below `ConsensusVersion::V25`.
    let state_path: StatePath<CurrentNetwork> = sample_global_state_path(Some(global[0]), rng)?;
    let height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?.saturating_sub(2);
    assert!(!InclusionVersion::is_v2_for_next_block::<CurrentNetwork>(height)?);
    let query = StaticQuery::new(height, state_path.global_state_root(), HashMap::from([(global[0], state_path)]));
    let mut v1_trace = trace.clone();
    v1_trace.prepare(&query)?;
    let execution = v1_trace.prove_execution::<CurrentAleo, _>("token.aleo/spend", VARUNA_VERSION, rng)?;
    verify(&process, &execution, InclusionVersion::V1)?;
    assert!(matches!(execution.inclusion_root(), InclusionRoot::State(..)));
    let error = verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(0) }).unwrap_err();
    assert!(error.to_string().contains(STATE_ROOT_ERROR), "{error}");
    let error =
        verify(&process, &flip_kind(&execution)?, InclusionVersion::V2 { upgrade_leaf_index: Some(0) }).unwrap_err();
    assert!(error.to_string().contains("Failed to verify proof"), "{error}");

    // The same execution with inclusion V2 verifies only as inclusion V2.
    let (query, _) = sample_query(&global, 0, 1, 0, rng)?;
    let mut v2_trace = trace;
    v2_trace.prepare_v2(&query)?;
    let execution = v2_trace.prove_execution::<CurrentAleo, _>("token.aleo/spend", VARUNA_VERSION, rng)?;
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(0) })?;
    let error = verify(&process, &execution, InclusionVersion::V1).unwrap_err();
    assert!(error.to_string().contains(COMMITMENTS_ROOT_ERROR), "{error}");
    let error = verify(&process, &flip_kind(&execution)?, InclusionVersion::V1).unwrap_err();
    assert!(error.to_string().contains("Failed to verify proof"), "{error}");
    Ok(())
}

/// Returns the output of `future`, which must complete without waiting, as a future over a `StaticQuery` does.
#[cfg(feature = "async")]
fn poll_ready<F: Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};

    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("Expected a future that completes without waiting"),
    }
}

/// `Trace::prepare_async` selects inclusion V2 for the block at `ConsensusVersion::V25`, and not for the block below it.
#[cfg(feature = "async")]
#[test]
fn test_prepare_async_selects_inclusion_v2() -> Result<()> {
    let rng = &mut TestRng::default();
    let process = Process::<CurrentNetwork>::load()?;
    let private_key = PrivateKey::new(rng)?;
    let inputs = [
        Value::Record(sample_credits(&private_key, 1_000_000, rng)),
        Value::from_str(&Address::try_from(&private_key)?.to_string())?,
        Value::from_str("100u64")?,
    ];
    let authorization = process.authorize::<CurrentAleo, _>(
        &private_key,
        ProgramID::from_str("credits.aleo")?,
        Identifier::from_str("transfer_private")?,
        inputs.iter(),
        rng,
    )?;
    let (mut trace, global) = execute(&process, authorization, rng)?;

    // A query at `height` that serves the commitment path of the record, and no state path.
    let upgrade_leaf_index = 3;
    let (query, root) = sample_query(&global, 4, 6, upgrade_leaf_index, rng)?;
    let (commitments_root, paths) = snarkvm_ledger_query::QueryTrait::get_commitment_paths(&query, &global)?;
    let query_at = |height| {
        StaticQuery::new(height, Default::default(), HashMap::new()).with_commitments(
            commitments_root,
            HashMap::from([(global[0], paths[0].clone())]),
            upgrade_leaf_index,
        )
    };

    // For the block below `ConsensusVersion::V25`, the record needs a state path.
    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25)?;
    let error = poll_ready(trace.clone().prepare_async(&query_at(v25_height - 2))).unwrap_err().to_string();
    assert!(error.contains("Could not find state path"), "{error}");

    // For the block at `ConsensusVersion::V25`, the execution proves against the commitments root.
    poll_ready(trace.prepare_async(&query_at(v25_height - 1)))?;
    let execution = trace.prove_execution::<CurrentAleo, _>("credits.aleo/transfer_private", VARUNA_VERSION, rng)?;
    assert_eq!(execution.inclusion_root(), InclusionRoot::Commitments(root.into()));
    verify(&process, &execution, InclusionVersion::V2 { upgrade_leaf_index: Some(upgrade_leaf_index) })
}
