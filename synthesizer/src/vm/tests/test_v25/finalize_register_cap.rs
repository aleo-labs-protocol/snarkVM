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

//! From `ConsensusVersion::V25`, the declared sizes of the values that one transaction stores in finalize
//! registers add up to at most `N::MAX_FINALIZE_REGISTER_BITS`.

use super::*;

use console::program::PlaintextType;

/// The type of the mapping values that the tests load into registers.
const VALUE_TYPE: &str = "[u8; 2048u32]";

/// Returns the declared size in bits of a type without structs.
fn type_bits(plaintext_type: &str) -> u64 {
    let plaintext_type = PlaintextType::<CurrentNetwork>::from_str(plaintext_type).unwrap();
    let no_struct = |_: &Identifier<CurrentNetwork>| bail!("The type has no structs");
    let no_external_struct = |_: &Locator<CurrentNetwork>| bail!("The type has no structs");
    plaintext_type.size_in_bits(&no_struct, &no_external_struct).unwrap() as u64
}

/// Returns the number of `VALUE_TYPE` values that fit in the budget next to one `boolean`.
fn capacity() -> usize {
    let capacity = (CurrentNetwork::MAX_FINALIZE_REGISTER_BITS - type_bits("boolean")) / type_bits(VALUE_TYPE);
    usize::try_from(capacity).unwrap()
}

/// Returns `count` commands that load `mapping[key]` into the registers from `first` on.
fn gets(mapping: &str, key: &str, first: usize, count: usize) -> String {
    (first..first + count).map(|register| format!("    get {mapping}[{key}] into r{register};\n")).collect()
}

/// Returns a program with a mapping of `VALUE_TYPE` values, a function that stores one, and `functions`.
fn program_with_mapping(name: &str, functions: &str) -> Program<CurrentNetwork> {
    Program::from_str(&format!(
        r"
program {name};

mapping m:
    key as boolean.public;
    value as {VALUE_TYPE}.public;

function store:
    input r0 as {VALUE_TYPE}.public;
    async store r0 into r1;
    output r1 as {name}/store.future;

finalize store:
    input r0 as {VALUE_TYPE}.public;
    set r0 into m[true];

constructor:
    assert.eq true true;
{functions}"
    ))
    .unwrap()
}

/// Returns a function whose finalize takes one `boolean` and runs `body`.
fn function(program: &str, name: &str, body: &str) -> String {
    format!(
        r"
function {name}:
    input r0 as boolean.public;
    async {name} r0 into r1;
    output r1 as {program}/{name}.future;

finalize {name}:
    input r0 as boolean.public;
{body}"
    )
}

/// Adds a block with `transaction`, and returns the numbers of accepted and rejected transactions.
fn add_block(
    vm: &VM<CurrentNetwork, LedgerType>,
    transaction: Transaction<CurrentNetwork>,
    rng: &mut TestRng,
) -> (usize, usize) {
    let block = sample_next_block(vm, &sample_genesis_private_key(), &[transaction], rng).unwrap();
    assert!(block.aborted_transaction_ids().is_empty());
    vm.add_next_block(&block).unwrap();
    (block.transactions().num_accepted(), block.transactions().num_rejected())
}

/// Executes `program/function` on `input`, and returns the numbers of accepted and rejected transactions.
fn execute_on(
    vm: &VM<CurrentNetwork, LedgerType>,
    program: &str,
    function: &str,
    input: Value<CurrentNetwork>,
    rng: &mut TestRng,
) -> (usize, usize) {
    let transaction =
        vm.execute(&sample_genesis_private_key(), (program, function), [input].iter(), None, 0, None, rng).unwrap();
    add_block(vm, transaction, rng)
}

/// Executes `program/function` on `true`, and returns the numbers of accepted and rejected transactions.
fn execute(vm: &VM<CurrentNetwork, LedgerType>, program: &str, function: &str, rng: &mut TestRng) -> (usize, usize) {
    execute_on(vm, program, function, Value::from_str("true").unwrap(), rng)
}

/// Deploys `program`, and returns the numbers of accepted and rejected transactions.
fn deploy(vm: &VM<CurrentNetwork, LedgerType>, program: &Program<CurrentNetwork>, rng: &mut TestRng) -> (usize, usize) {
    let transaction = vm.deploy(&sample_genesis_private_key(), program, None, 0, None, rng).unwrap();
    add_block(vm, transaction, rng)
}

/// Stores one `VALUE_TYPE` value in `program`'s mapping.
fn store(vm: &VM<CurrentNetwork, LedgerType>, program: &str, rng: &mut TestRng) {
    let elements = (0..2048).map(|_| Plaintext::from(Literal::U8(U8::rand(rng)))).collect();
    let value = Value::Plaintext(Plaintext::Array(elements, Default::default()));
    assert_eq!(execute_on(vm, program, "store", value, rng), (1, 0));
}

#[test]
#[ignore = "slow"]
fn finalize_register_total_over_cap_is_rejected_from_v25() {
    let rng = &mut TestRng::default();
    let capacity = capacity();
    let name = "register_cap.aleo";
    let functions = [
        function(name, "under", &gets("m", "r0", 1, capacity)),
        function(name, "over", &gets("m", "r0", 1, capacity + 1)),
    ]
    .concat();
    let program = program_with_mapping(name, &functions);

    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height - 4, rng);
    assert_eq!(deploy(&vm, &program, rng), (1, 0));
    store(&vm, name, rng);

    // Before V25, the total is not capped.
    assert_eq!(vm.block_store().current_block_height(), v25_height - 2);
    assert_eq!(execute(&vm, name, "over", rng), (1, 0));

    // From V25, a total at the cap is accepted, and a total over it is rejected.
    assert_eq!(execute(&vm, name, "under", rng), (1, 0));
    assert_eq!(execute(&vm, name, "over", rng), (0, 1));
}

#[test]
#[ignore = "slow"]
fn finalize_register_total_is_shared_across_awaits() {
    let rng = &mut TestRng::default();
    // Each scope holds 3/5 of the capacity, so one scope fits and two do not.
    let count = capacity() * 3 / 5;
    let child = "register_cap_child.aleo";
    let parent = "register_cap_parent.aleo";
    let child_program = program_with_mapping(child, &function(child, "fill", &gets("m", "r0", 1, count)));

    // The parent loads the child's mapping after the `await`, or before it.
    let parent_function = |name: &str, before: bool| {
        let gets = gets(&format!("{child}/m"), "r1", 2, count);
        let (before, after) = if before { (gets, String::new()) } else { (String::new(), gets) };
        format!(
            r"
function {name}:
    input r0 as boolean.public;
    call {child}/fill r0 into r1;
    async {name} r1 r0 into r2;
    output r2 as {parent}/{name}.future;

finalize {name}:
    input r0 as {child}/fill.future;
    input r1 as boolean.public;
{before}    await r0;
{after}"
        )
    };
    let parent_program = Program::<CurrentNetwork>::from_str(&format!(
        r"
import {child};

program {parent};

function noop:
    input r0 as boolean.public;
    output r0 as boolean.public;

constructor:
    assert.eq true true;
{}{}{}",
        function(parent, "fill_alone", &gets(&format!("{child}/m"), "r0", 1, count)),
        parent_function("fill_after", false),
        parent_function("fill_before", true),
    ))
    .unwrap();

    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height, rng);
    assert_eq!(deploy(&vm, &child_program, rng), (1, 0));
    assert_eq!(deploy(&vm, &parent_program, rng), (1, 0));
    store(&vm, child, rng);

    // Each scope fits on its own.
    assert_eq!(execute(&vm, child, "fill", rng), (1, 0));
    assert_eq!(execute(&vm, parent, "fill_alone", rng), (1, 0));
    // The two scopes of one transaction share the budget, in either order.
    assert_eq!(execute(&vm, parent, "fill_after", rng), (0, 1));
    assert_eq!(execute(&vm, parent, "fill_before", rng), (0, 1));
}

#[test]
#[ignore = "slow"]
fn finalize_register_total_counts_the_awaited_future() {
    let rng = &mut TestRng::default();
    let capacity = capacity();
    let child = "register_cap_future_child.aleo";
    let parent = "register_cap_future_parent.aleo";
    let child_program = program_with_mapping(child, "");

    // The parent holds the child's future, which carries one value, while the child stores the value again.
    // The child's input and the `count` loads fill `count + 1` values, so the parent's copy decides whether
    // `capacity - 1` loads fit.
    let parent_function = |name: &str, count: usize| {
        format!(
            r"
function {name}:
    input r0 as {VALUE_TYPE}.public;
    call {child}/store r0 into r1;
    async {name} r1 into r2;
    output r2 as {parent}/{name}.future;

finalize {name}:
    input r0 as {child}/store.future;
    await r0;
{}",
            gets(&format!("{child}/m"), "true", 1, count)
        )
    };
    let parent_program = Program::<CurrentNetwork>::from_str(&format!(
        r"
import {child};

program {parent};

function noop:
    input r0 as boolean.public;
    output r0 as boolean.public;

constructor:
    assert.eq true true;
{}{}",
        parent_function("fits", capacity - 3),
        parent_function("over", capacity - 1),
    ))
    .unwrap();

    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height, rng);
    assert_eq!(deploy(&vm, &child_program, rng), (1, 0));
    assert_eq!(deploy(&vm, &parent_program, rng), (1, 0));

    let value = |rng: &mut TestRng| {
        let elements = (0..2048).map(|_| Plaintext::from(Literal::U8(U8::rand(rng)))).collect();
        Value::Plaintext(Plaintext::Array(elements, Default::default()))
    };
    let fits = value(rng);
    assert_eq!(execute_on(&vm, parent, "fits", fits, rng), (1, 0));
    let over = value(rng);
    assert_eq!(execute_on(&vm, parent, "over", over, rng), (0, 1));
}

#[test]
#[ignore = "slow"]
fn finalize_register_total_is_shared_with_views() {
    let rng = &mut TestRng::default();
    // The view holds 3/5 of the capacity, so one call fits and two do not.
    let count = capacity() * 3 / 5;
    let name = "register_cap_view.aleo";
    let functions = format!(
        "{}{}
view fill:
    input r0 as boolean.public;
{}    output r0 as boolean.public;
",
        function(name, "call_once", "    call fill r0 into r1;\n"),
        function(name, "call_twice", "    call fill r0 into r1;\n    call fill r0 into r2;\n"),
        gets("m", "r0", 1, count),
    );
    let program = program_with_mapping(name, &functions);

    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height, rng);
    assert_eq!(deploy(&vm, &program, rng), (1, 0));
    store(&vm, name, rng);

    assert_eq!(execute(&vm, name, "call_once", rng), (1, 0));
    assert_eq!(execute(&vm, name, "call_twice", rng), (0, 1));
}

#[test]
#[ignore = "slow"]
fn finalize_register_total_over_cap_in_constructor_is_rejected() {
    let rng = &mut TestRng::default();
    let value_bits = type_bits(VALUE_TYPE);
    // The constructor stores one value with `cast`, then `count` copies of it with `get.or_use`.
    let constructor_program = |name: &str, count: usize| {
        let elements = vec!["0u8"; 2048].join(" ");
        let copies: String =
            (1..=count).map(|register| format!("    get.or_use m[true] r0 into r{register};\n")).collect();
        Program::<CurrentNetwork>::from_str(&format!(
            r"
program {name};

mapping m:
    key as boolean.public;
    value as {VALUE_TYPE}.public;

function noop:
    input r0 as boolean.public;
    output r0 as boolean.public;

constructor:
    cast {elements} into r0 as {VALUE_TYPE};
{copies}"
        ))
        .unwrap()
    };
    let fits = usize::try_from(CurrentNetwork::MAX_FINALIZE_REGISTER_BITS / value_bits).unwrap();

    let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();
    let vm = sample_vm_at_height(v25_height, rng);
    assert_eq!(deploy(&vm, &constructor_program("register_cap_under.aleo", fits - 1), rng), (1, 0));
    assert_eq!(deploy(&vm, &constructor_program("register_cap_over.aleo", fits), rng), (0, 1));
}
