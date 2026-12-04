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

use super::*;

/// The issuer of `ticket`, and of `twin`, which has the same layout as `ticket`. Its `read` and `lookup` declare
/// their input with the local record name.
const ISSUER: &str = r"
program issuer.aleo;

record ticket:
    owner as address.private;
    id as u64.private;

record twin:
    owner as address.private;
    id as u64.private;

function mint:
    input r0 as u64.private;
    cast self.signer r0 into r1 as ticket.record;
    output r1 as ticket.record;

function read:
    input r0 as ticket.record;
    output r0.id as u64.private;

closure lookup:
    input r0 as ticket.record;
    add r0.id 0u64 into r1;
    output r1 as u64;

constructor:
    assert.eq true true;
";

/// A program whose `read` and `lookup` declare their input as `issuer.aleo/ticket`.
const READER: &str = r"
import issuer.aleo;

program reader.aleo;

function read:
    input r0 as issuer.aleo/ticket.record;
    output r0.id as u64.private;

closure lookup:
    input r0 as issuer.aleo/ticket.record;
    add r0.id 0u64 into r1;
    output r1 as u64;

constructor:
    assert.eq true true;
";

/// The error that verification returns for a static call that expects an `issuer.aleo/ticket` and gets another record.
const REJECTION: &str = "expects record 'issuer.aleo/ticket'";

/// The bodies of `foo` that pass a record that is not an `issuer.aleo/ticket` to a callee that expects one. Each
/// callee declares its input as `issuer.aleo/ticket` or, in `issuer.aleo`, as `ticket`. The first body mints a local
/// record with the layout of `issuer.aleo/ticket` and outputs it, so that its execution passes the record checks.
const FORGERIES: [(&str, &str); 6] = [
    (
        "local_to_fn",
        "    input r0 as u64.private;
    cast self.signer r0 into r1 as ticket.record;
    call reader.aleo/read r1 into r2;
    output r1 as ticket.record;
    output r2 as u64.private;",
    ),
    (
        "twin_to_fn",
        "    input r0 as issuer.aleo/twin.record;
    call reader.aleo/read r0 into r1;
    output r1 as u64.private;",
    ),
    (
        "twin_to_local_fn",
        "    input r0 as issuer.aleo/twin.record;
    call issuer.aleo/read r0 into r1;
    output r1 as u64.private;",
    ),
    (
        "twin_to_closure",
        "    input r0 as issuer.aleo/twin.record;
    call lookup r0 into r1;
    output r1 as u64.private;",
    ),
    (
        "twin_to_ext_closure",
        "    input r0 as issuer.aleo/twin.record;
    call reader.aleo/lookup r0 into r1;
    output r1 as u64.private;",
    ),
    (
        "twin_to_local_ext_closure",
        "    input r0 as issuer.aleo/twin.record;
    call issuer.aleo/lookup r0 into r1;
    output r1 as u64.private;",
    ),
];

/// Returns a program named `{name}.aleo` with a local `ticket` that has the layout of `issuer.aleo/ticket`, a local
/// closure `lookup` that expects an `issuer.aleo/ticket`, and a function `foo` with `body`.
fn caller(name: &str, body: &str) -> Result<Program<CurrentNetwork>> {
    Program::from_str(&format!(
        r"
import issuer.aleo;
import reader.aleo;

program {name}.aleo;

record ticket:
    owner as address.private;
    id as u64.private;

closure lookup:
    input r0 as issuer.aleo/ticket.record;
    add r0.id 0u64 into r1;
    output r1 as u64;

function foo:
{body}

constructor:
    assert.eq true true;
"
    ))
}

/// Returns the consensus version that `check_transaction` applies to the next transaction.
fn next_consensus_version(vm: &VM<CurrentNetwork, LedgerType>) -> Result<ConsensusVersion> {
    CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height())
}

// Before V24, a static call can pass a record of another type to a callee that expects an `issuer.aleo/ticket`: a
// local record with the same layout, or another record of the issuer. Each such program deploys, and the one that
// mints the local record executes. From V24, that execution is rejected, each such program is rejected as a new
// program and as an upgrade, and a program that passes an `issuer.aleo/ticket` deploys and executes.
#[test]
#[ignore = "slow"]
fn test_static_call_record_types_across_v24() -> Result<()> {
    let rng = &mut TestRng::default();
    let private_key = sample_genesis_private_key();

    // Start early enough for the callees and every forgery to be deployed, and one forgery executed, before V24.
    let blocks_before = 2 + u32::try_from(FORGERIES.len())? + 1;
    let vm = sample_vm_at_height(CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V24)? - blocks_before, rng);

    for program in [Program::from_str(ISSUER)?, Program::from_str(READER)?] {
        let tx = vm.deploy(&private_key, &program, None, 0, None, rng)?;
        add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);
    }

    for (name, body) in FORGERIES {
        assert!(next_consensus_version(&vm)? < ConsensusVersion::V24);
        let tx = vm.deploy(&private_key, &caller(name, body)?, None, 0, None, rng)?;
        add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);
    }

    // Before V24, the callee accepts the local record as an `issuer.aleo/ticket`.
    assert!(next_consensus_version(&vm)? < ConsensusVersion::V24);
    let (executed, _) = FORGERIES[0];
    let inputs = [Value::<CurrentNetwork>::from_str("7u64")?];
    let tx =
        vm.execute(&private_key, (format!("{executed}.aleo").as_str(), "foo"), inputs.iter(), None, 0, None, rng)?;
    assert!(tx.transitions().any(|transition| transition.program_id().to_string() == "reader.aleo"));
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);

    // From V24, that execution is rejected: the record-type check of the execution finds the local record at the
    // call boundary before the static call check runs.
    assert_eq!(next_consensus_version(&vm)?, ConsensusVersion::V24);
    let error = vm
        .execute(&private_key, (format!("{executed}.aleo").as_str(), "foo"), inputs.iter(), None, 0, None, rng)
        .map_err(|error| anyhow!("{error}"))
        .and_then(|tx| vm.check_transaction(&tx, None, rng))
        .unwrap_err()
        .to_string();
    let rejection = "the record is a 'local_to_fn.aleo/ticket' record, but a 'issuer.aleo/ticket' record is expected";
    assert!(error.contains(rejection), "{executed}: unexpected error: {error}");

    // From V24, each forgery is rejected as a new program and as an upgrade of the deployed one.
    for (name, body) in FORGERIES {
        for name in [format!("{name}_v24"), name.to_string()] {
            let tx = vm.deploy(&private_key, &caller(&name, body)?, None, 0, None, rng)?;
            let error = vm.check_transaction(&tx, None, rng).unwrap_err().to_string();
            assert!(error.contains(REJECTION), "{name}: unexpected error: {error}");
        }
    }

    // From V24, a program that passes an `issuer.aleo/ticket` to each callee deploys and executes.
    let honest = caller(
        "honest",
        "    input r0 as u64.private;
    call issuer.aleo/mint r0 into r1;
    call reader.aleo/read r1 into r2;
    call issuer.aleo/read r1 into r3;
    call lookup r1 into r4;
    call reader.aleo/lookup r1 into r5;
    call issuer.aleo/lookup r1 into r6;
    output r1 as issuer.aleo/ticket.record;
    output r2 as u64.private;",
    )?;
    let tx = vm.deploy(&private_key, &honest, None, 0, None, rng)?;
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);
    let tx = vm.execute(&private_key, ("honest.aleo", "foo"), inputs.iter(), None, 0, None, rng)?;
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);

    Ok(())
}
