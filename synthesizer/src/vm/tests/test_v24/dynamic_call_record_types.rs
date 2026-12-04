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

use console::{account::ViewKey, program::DynamicRecord};

/// The issuer of `ticket`, and of `twin`, which has the same layout as `ticket`.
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

function mint_twin:
    input r0 as u64.private;
    cast self.signer r0 into r1 as twin.record;
    output r1 as twin.record;

function burn_twin:
    input r0 as twin.record;
    output r0.id as u64.private;

constructor:
    assert.eq true true;
";

/// A program whose `read` declares its input as `issuer.aleo/ticket`.
const READER: &str = r"
import issuer.aleo;

program reader.aleo;

function read:
    input r0 as issuer.aleo/ticket.record;
    output r0.id as u64.private;

constructor:
    assert.eq true true;
";

/// Returns the field that names `name` in a `call.dynamic` target.
fn field(name: &str) -> Field<CurrentNetwork> {
    Identifier::<CurrentNetwork>::from_str(name).unwrap().to_field().unwrap()
}

/// Returns a program named `{name}.aleo` with a local `fake` that has the layout of `issuer.aleo/ticket`, and a
/// function `forge` with `body`, which may make dynamic calls to `{issuer}`, `{reader}`, `{aleo}`, `{mint}`, `{read}`
/// and `{burn_twin}`.
fn caller(name: &str, body: &str) -> Result<Program<CurrentNetwork>> {
    let body = body
        .replace("{issuer}", &field("issuer").to_string())
        .replace("{reader}", &field("reader").to_string())
        .replace("{aleo}", &field("aleo").to_string())
        .replace("{mint}", &field("mint").to_string())
        .replace("{read}", &field("read").to_string())
        .replace("{burn_twin}", &field("burn_twin").to_string());
    Program::from_str(&format!(
        r"
import issuer.aleo;
import reader.aleo;

program {name}.aleo;

record fake:
    owner as address.private;
    id as u64.private;

function forge:
{body}

constructor:
    assert.eq true true;
"
    ))
}

/// Mints a local `fake`, casts it to a dynamic record, and passes it to `reader.aleo/read` by a dynamic call.
const FAKE_TO_READ: &str = "    input r0 as u64.private;
    cast self.signer r0 into r1 as fake.record;
    cast r1 into r2 as dynamic.record;
    call.dynamic {reader} {aleo} {read} with r2 (as dynamic.record) into r3 (as u64.private);
    output r1 as fake.record;
    output r3 as u64.private;";

/// Passes a dynamic record to `reader.aleo/read` as an `issuer.aleo/ticket`, and then has `issuer.aleo/burn_twin`
/// consume it as a `twin`, which satisfies the record-existence check.
const TWIN_TO_READ: &str = "    input r0 as dynamic.record;
    call.dynamic {reader} {aleo} {read} with r0 (as dynamic.record) into r1 (as u64.private);
    call.dynamic {issuer} {aleo} {burn_twin} with r0 (as dynamic.record) into r2 (as u64.private);
    output r1 as u64.private;
    output r2 as u64.private;";

/// Mints an `issuer.aleo/ticket` by a dynamic call, and passes it to `reader.aleo/read` by a dynamic call.
const TICKET_TO_READ: &str = "    input r0 as u64.private;
    call.dynamic {issuer} {aleo} {mint} with r0 (as u64.private) into r1 (as dynamic.record);
    call.dynamic {reader} {aleo} {read} with r1 (as dynamic.record) into r2 (as u64.private);
    output r1 as dynamic.record;
    output r2 as u64.private;";

/// Executes `{program}.aleo/forge` with `inputs` and checks the transaction.
fn forge(
    vm: &VM<CurrentNetwork, LedgerType>,
    private_key: &PrivateKey<CurrentNetwork>,
    program: &str,
    inputs: &[Value<CurrentNetwork>],
    rng: &mut TestRng,
) -> Result<Transaction<CurrentNetwork>> {
    let tx =
        vm.execute(private_key, (format!("{program}.aleo").as_str(), "forge"), inputs.iter(), None, 0, None, rng)?;
    vm.check_transaction(&tx, None, rng)?;
    Ok(tx)
}

/// Returns the consensus version that `check_transaction` applies to the next transaction.
fn next_consensus_version(vm: &VM<CurrentNetwork, LedgerType>) -> Result<ConsensusVersion> {
    CurrentNetwork::CONSENSUS_VERSION(vm.block_store().current_block_height())
}

// Before V24, a dynamic call can pass a record of another type to a callee that expects an `issuer.aleo/ticket`: a
// locally minted look-alike cast to a dynamic record, or a dynamic record of another type of the issuer. From V24,
// those executions are rejected, and a dynamic record minted as an `issuer.aleo/ticket` still reaches the callee.
#[test]
#[ignore = "slow"]
fn test_dynamic_call_record_types_across_v24() -> Result<()> {
    let rng = &mut TestRng::default();
    let private_key = sample_genesis_private_key();
    let view_key = ViewKey::try_from(&private_key)?;

    // Start seven blocks before V24, so that the forgers are deployed and executed before V24.
    let mut vm = sample_vm_at_height(CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V24)? - 7, rng);

    for program in [
        Program::from_str(ISSUER)?,
        Program::from_str(READER)?,
        caller("fake_forger", FAKE_TO_READ)?,
        caller("twin_forger", TWIN_TO_READ)?,
    ] {
        let tx = vm.deploy(&private_key, &program, None, 0, None, rng)?;
        add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);
    }

    // A twin of the issuer, as a dynamic record.
    let inputs = [Value::<CurrentNetwork>::from_str("7u64")?];
    let tx = vm.execute(&private_key, ("issuer.aleo", "mint_twin"), inputs.iter(), None, 0, None, rng)?;
    let twin = tx.records().next().unwrap().1.decrypt(&view_key)?;
    let twin = [Value::<CurrentNetwork>::DynamicRecord(DynamicRecord::from_record(&twin)?)];
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);

    // Before V24, `reader.aleo/read` accepts the fake and the twin as an `issuer.aleo/ticket`.
    assert!(next_consensus_version(&vm)? < ConsensusVersion::V24);
    let tx = forge(&vm, &private_key, "fake_forger", &inputs, rng)?;
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);
    let tx = forge(&vm, &private_key, "twin_forger", &twin, rng)?;
    // The twin is consumed, so a copy of the VM state is not needed: this transaction is checked but not added.
    assert!(tx.transitions().any(|transition| transition.program_id().to_string() == "reader.aleo"));

    // From V24, both executions are rejected.
    advance_vm_to_height(&mut vm, private_key, CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V24)?, rng);
    assert_eq!(next_consensus_version(&vm)?, ConsensusVersion::V24);
    // The fake is rejected by `reader.aleo/read`. The twin is accepted there as a ticket, and then rejected by
    // `issuer.aleo/burn_twin`, which expects the twin it is.
    for (program, inputs, rejection) in [
        ("fake_forger", &inputs, "the record is a 'fake_forger.aleo/fake' record, but a 'issuer.aleo/ticket' record"),
        ("twin_forger", &twin, "the record is a 'issuer.aleo/ticket' record, but a 'issuer.aleo/twin' record"),
    ] {
        let error = forge(&vm, &private_key, program, inputs, rng).unwrap_err().to_string();
        assert!(error.contains(rejection), "{program}: unexpected error: {error}");
    }

    // From V24, a dynamic record minted as an `issuer.aleo/ticket` reaches `reader.aleo/read`.
    let tx = vm.deploy(&private_key, &caller("honest", TICKET_TO_READ)?, None, 0, None, rng)?;
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);
    let tx = forge(&vm, &private_key, "honest", &inputs, rng)?;
    add_and_test_with_costs(&vm, &private_key, None, &[tx], rng);

    Ok(())
}
